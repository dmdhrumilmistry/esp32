// Sentinel: a small network guard for ESP32. See ../README.md.
#include <string.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_system.h"
#include "mdns.h"
#include "nvs_flash.h"

#include "sn_alert.h"
#include "sn_guard.h"
#include "sn_log.h"
#include "sn_net.h"
#include "sn_store.h"
#include "sn_web.h"

static const char *TAG = "sentinel";

#if !CONFIG_SENTINEL_EMULATOR
// Hold the button for 5 s while running to erase everything. (Held at power-up it selects download mode.)
static void reset_button_task(void *arg)
{
    const gpio_num_t pin = (gpio_num_t)CONFIG_SENTINEL_RESET_GPIO;
    gpio_config_t io = {.pin_bit_mask = 1ULL << pin, .mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE};
    gpio_config(&io);
    for (int held = 0;; vTaskDelay(pdMS_TO_TICKS(100))) {
        held = gpio_get_level(pin) == 0 ? held + 1 : 0;
        if (held >= 50) {
            ESP_LOGW(TAG, "factory reset");
            sn_store_factory_reset();
            esp_restart();
        }
    }
}
#endif

static const char *start_reason(void)
{
    switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "power on";
    case ESP_RST_SW: return "restart requested";
    case ESP_RST_BROWNOUT: return "unstable power supply";
    case ESP_RST_PANIC:
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT: return "crash";
    default: return "reset";
    }
}

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    sn_log_init();
    ESP_ERROR_CHECK(sn_store_load());
    ESP_ERROR_CHECK(sn_alert_init());
#if !CONFIG_SENTINEL_EMULATOR
    xTaskCreate(reset_button_task, "reset_btn", 2560, NULL, 2, NULL);
#endif

    if (!sn_store()->ssid[0] || !sn_store()->admin_set) {
        ESP_ERROR_CHECK(sn_net_start_setup());
        ESP_ERROR_CHECK(sn_web_start(true));
        return;
    }

    ESP_ERROR_CHECK(sn_net_start());
    while (!sn_net_up()) {
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    esp_netif_sntp_init(&sntp); // only for timestamps in the log
    // Being unplugged and moved, or crashing, is worth knowing about for a security device.
    sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "start", "Sentinel started (%s)", start_reason());
    ESP_ERROR_CHECK(sn_guard_start());
    ESP_ERROR_CHECK(sn_web_start(false));
    if (CONFIG_SENTINEL_HOSTNAME[0] && mdns_init() == ESP_OK) {
        mdns_hostname_set(CONFIG_SENTINEL_HOSTNAME);
        mdns_service_add("Sentinel", "_http", "_tcp", 80, NULL, 0);
    }
    ESP_LOGI(TAG, "ready: http://%s.local/ (free memory: %lu bytes)", CONFIG_SENTINEL_HOSTNAME,
             (unsigned long)esp_get_free_heap_size());
}
