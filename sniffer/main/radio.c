// Receives only: Wi-Fi promiscuous mode and a passive Bluetooth LE scan never transmit.
#include "radio.h"

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_bt.h"
#include "esp_check.h"
#include "esp_event.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#define TAG "radio"
#define FCS_LEN 4

// ---------------------------------------------------------------------------
// Wi-Fi
// ---------------------------------------------------------------------------
static void on_promiscuous(void *buf, wifi_promiscuous_pkt_type_t type)
{
    const wifi_promiscuous_pkt_t *p = buf;
    if ((type == WIFI_PKT_MGMT || type == WIFI_PKT_DATA) && p->rx_ctrl.rx_state == 0 && p->rx_ctrl.sig_len > FCS_LEN) {
        on_wifi_frame(p->payload, p->rx_ctrl.sig_len - FCS_LEN, p->rx_ctrl.channel, p->rx_ctrl.rssi);
    }
}

static esp_err_t wifi_init(void)
{
    ESP_RETURN_ON_ERROR(esp_event_loop_create_default(), TAG, "event loop");
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&cfg), TAG, "init");
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM), TAG, "storage");
    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_NULL), TAG, "mode");
    ESP_RETURN_ON_ERROR(esp_wifi_start(), TAG, "start");
    // Listening is allowed on 12 and 13 everywhere; this only lifts the driver's limit.
    const wifi_country_t country = {.cc = "01", .schan = 1, .nchan = 13, .policy = WIFI_COUNTRY_POLICY_MANUAL};
    ESP_RETURN_ON_ERROR(esp_wifi_set_country(&country), TAG, "country");
    const wifi_promiscuous_filter_t filter = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA};
    ESP_RETURN_ON_ERROR(esp_wifi_set_promiscuous_filter(&filter), TAG, "filter");
    return esp_wifi_set_promiscuous_rx_cb(on_promiscuous);
}

esp_err_t radio_wifi_on(void) { return esp_wifi_set_promiscuous(true); }
esp_err_t radio_wifi_channel(int channel) { return esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE); }
esp_err_t radio_wifi_off(void) { return esp_wifi_set_promiscuous(false); }

// ---------------------------------------------------------------------------
// Bluetooth LE: HCI commands straight to the controller
// ---------------------------------------------------------------------------
static SemaphoreHandle_t s_can_send, s_done;
static volatile uint16_t s_opcode;
static volatile uint8_t s_status;

static void can_send(void) { xSemaphoreGive(s_can_send); }

static int on_hci(uint8_t *p, uint16_t len)
{
    if (len >= 7 && p[0] == 0x04 && p[1] == 0x0E) { // event: command complete
        if ((p[4] | p[5] << 8) == s_opcode) {
            s_status = p[6];
            xSemaphoreGive(s_done);
        }
    } else if (len >= 4 && p[0] == 0x04 && p[1] == 0x3E && p[3] == 0x02) { // LE advertising report
        on_ble_packet(p, len);
    }
    return 0;
}

static esp_err_t command(uint16_t opcode, const void *params, uint8_t len)
{
    uint8_t p[4 + 16] = {0x01, (uint8_t)opcode, (uint8_t)(opcode >> 8), len};
    if (len) {
        memcpy(p + 4, params, len);
    }
    while (!esp_vhci_host_check_send_available()) {
        if (!xSemaphoreTake(s_can_send, pdMS_TO_TICKS(1000))) {
            return ESP_ERR_TIMEOUT;
        }
    }
    xSemaphoreTake(s_done, 0); // left over from a command that timed out
    s_opcode = opcode;
    esp_vhci_host_send_packet(p, 4 + len);
    if (!xSemaphoreTake(s_done, pdMS_TO_TICKS(1000))) {
        return ESP_ERR_TIMEOUT;
    }
    return s_status ? ESP_FAIL : ESP_OK;
}

static esp_err_t ble_init(void)
{
    static const esp_vhci_host_callback_t cb = {.notify_host_send_available = can_send, .notify_host_recv = on_hci};
    s_can_send = xSemaphoreCreateBinary();
    s_done = xSemaphoreCreateBinary();
    ESP_RETURN_ON_FALSE(s_can_send && s_done, ESP_ERR_NO_MEM, TAG, "memory");
    ESP_RETURN_ON_ERROR(esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT), TAG, "release");
    esp_bt_controller_config_t cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_bt_controller_init(&cfg), TAG, "init");
    ESP_RETURN_ON_ERROR(esp_bt_controller_enable(ESP_BT_MODE_BLE), TAG, "enable");
    ESP_RETURN_ON_ERROR(esp_vhci_host_register_callback(&cb), TAG, "callback");
    ESP_RETURN_ON_ERROR(command(0x0C03, NULL, 0), TAG, "reset");
    const uint8_t events[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F, 0x00, 0x20}; // the default ones and LE events
    ESP_RETURN_ON_ERROR(command(0x0C01, events, sizeof(events)), TAG, "event mask");
    // Passive scan, listening all the time: interval and window are both 100 ms (units of 0.625 ms).
    const uint8_t scan[7] = {0x00, 0xA0, 0x00, 0xA0, 0x00, 0x00, 0x00};
    return command(0x200B, scan, sizeof(scan));
}

esp_err_t radio_ble_on(void) { return command(0x200C, (const uint8_t[]){1, 0}, 2); } // 0: also repeated ones
esp_err_t radio_ble_off(void) { return command(0x200C, (const uint8_t[]){0, 0}, 2); }

esp_err_t radio_init(void)
{
    esp_err_t err = nvs_flash_init(); // holds the radio's calibration
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_RETURN_ON_ERROR(nvs_flash_erase(), TAG, "erase");
        err = nvs_flash_init();
    }
    ESP_RETURN_ON_ERROR(err, TAG, "nvs");
    ESP_RETURN_ON_ERROR(wifi_init(), TAG, "Wi-Fi");
    return ble_init();
}
