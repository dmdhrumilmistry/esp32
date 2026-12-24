// QEMU has no radio: this one makes up traffic, so tests can check everything behind it.
#include "radio.h"

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static volatile int s_channel; // 0 = Wi-Fi off
static volatile bool s_wifi, s_ble;

static size_t header(uint8_t *f, uint8_t type, uint8_t flags, const char a1[6], const char a2[6], const char a3[6])
{
    memset(f, 0, 24);
    f[0] = type;
    f[1] = flags;
    memcpy(f + 4, a1, 6);
    memcpy(f + 10, a2, 6);
    memcpy(f + 16, a3, 6);
    return 24;
}

#define ALL "\xff\xff\xff\xff\xff\xff"
#define PHONE "\x00\x11\x22\x33\x44\x55"

static void wifi_traffic(int ch)
{
    static uint8_t f[1500];
    char ap[7] = "\x00\xAA\xBB\xCC\xDD";
    ap[5] = (char)ch;
    size_t n = header(f, 0x80, 0, ALL, ap, ap);
    static const uint8_t fixed[12] = {[8] = 100, [10] = 0x11}; // timestamp, interval, capabilities: encrypted
    memcpy(f + n, fixed, 12);
    n += 12;
    f[n++] = 0;
    f[n] = (uint8_t)sprintf((char *)f + n + 1, "Net-%d", ch);
    n += f[n] + 1;
    static const uint8_t rsn[] = {48, 20, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 2, 0, 0};
    memcpy(f + n, rsn, sizeof(rsn));
    on_wifi_frame(f, n + sizeof(rsn), ch, -40 - ch);

    n = header(f, 0x40, 0, ALL, PHONE, ALL);
    memcpy(f + n, "\x00\x04" "Cafe", 6);
    on_wifi_frame(f, n + 6, ch, -60);

    n = header(f, 0x88, 0x01, ap, PHONE, ap); // QoS data to the access point
    n += 2;
    memcpy(f + n, "PRIVATE PAYLOAD", 15);
    on_wifi_frame(f, n + 15, ch, -61);

    if (ch == 13) { // more than the serial port can take
        memset(f + n, 0x42, sizeof(f) - n);
        for (int i = 0; i < 100; i++) {
            on_wifi_frame(f, sizeof(f), ch, -62);
        }
    }
}

static void task(void *arg)
{
    static const uint8_t adv[] = {0x04, 0x3E, 24, 0x02, 1, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0xC6, 12,
                                  0x02, 0x01, 0x06, 0x08, 0x09, 'H', 'e', 'a', 'r', 't', '-', '1', 0xC9};
    for (;; vTaskDelay(pdMS_TO_TICKS(50))) {
        if (s_wifi && s_channel) {
            wifi_traffic(s_channel);
        }
        if (s_ble) {
            on_ble_packet(adv, sizeof(adv));
        }
    }
}

esp_err_t radio_init(void) { return xTaskCreate(task, "radio", 4096, NULL, 6, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM; }
esp_err_t radio_wifi_on(void) { s_wifi = true; return s_ble ? ESP_ERR_INVALID_STATE : ESP_OK; }
esp_err_t radio_wifi_channel(int channel) { s_channel = channel; return ESP_OK; }
esp_err_t radio_wifi_off(void) { s_wifi = false; return ESP_OK; }
esp_err_t radio_ble_on(void) { s_ble = true; return s_wifi ? ESP_ERR_INVALID_STATE : ESP_OK; }
esp_err_t radio_ble_off(void) { s_ble = false; return ESP_OK; }
