// What the sniffer needs from the radio. radio.c is the real one, radio_emulator.c makes traffic up for tests.
// Wi-Fi and Bluetooth share one radio, so only one of them is on at a time.
#pragma once

#include <stdint.h>
#include "esp_err.h"

esp_err_t radio_init(void);
esp_err_t radio_wifi_on(void);
esp_err_t radio_wifi_channel(int channel);
esp_err_t radio_wifi_off(void);
esp_err_t radio_ble_on(void);
esp_err_t radio_ble_off(void);

// Implemented in main.c, called from the radio's tasks.
void on_wifi_frame(const uint8_t *frame, size_t len, int channel, int rssi);
void on_ble_packet(const uint8_t *packet, size_t len);
