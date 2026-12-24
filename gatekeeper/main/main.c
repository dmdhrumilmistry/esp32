// A person must press a button on this board before a computer (or an AI agent on it) may do something.
//
// Setup over USB (a serial chip on UART0 or the chip's own USB port), one command per line (see gatekeeper.py setup);
// answers start with "@gk ":
//   status                      -> "new" or "ready"
//   setup <ssid hex> <pass hex> -> "ok <public key> <token> <view key>", later "ip <address>". Only when new. "-" = empty
//   reset                       -> wipes everything and restarts
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/uart.h"
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
#include "driver/usb_serial_jtag.h"
#endif
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "gk_ask.h"
#include "gk_key.h"
#include "gk_net.h"
#include "gk_text.h"
#include "gk_web.h"
#include "mdns.h"

#define PORT UART_NUM_0

static void on_ip(const char *ip)
{
    static bool started;
    if (!started) {
        ESP_ERROR_CHECK(gk_web_start());
        if (mdns_init() == ESP_OK) {
            mdns_hostname_set(CONFIG_GATEKEEPER_HOSTNAME);
            mdns_service_add("Gatekeeper", "_http", "_tcp", 80, NULL, 0);
        }
        started = true;
    }
    printf("\n@gk ip %s\n", ip);
}

#if CONFIG_GATEKEEPER_EMULATOR
static int64_t s_down_until; // "press <ms>" on the serial port
static bool button_down(void) { return esp_timer_get_time() < s_down_until; }
#else
static bool button_down(void) { return gpio_get_level(CONFIG_GATEKEEPER_BUTTON) == 0; }
#endif

// printf() reaches both ports by itself, but commands have to be read from each.
static void port_open(void)
{
    ESP_ERROR_CHECK(uart_driver_install(PORT, 512, 0, 0, NULL, 0));
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
    usb_serial_jtag_driver_config_t usb = {.tx_buffer_size = 256, .rx_buffer_size = 512};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
#endif
}

static bool port_read(char *c)
{
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
    if (usb_serial_jtag_read_bytes(c, 1, 0) == 1) {
        return true;
    }
#endif
    return uart_read_bytes(PORT, c, 1, pdMS_TO_TICKS(10)) == 1;
}

static void command(char *line)
{
    char ssid_hex[65], pass_hex[127];
    uint8_t ssid[32], pass[63];
    if (!strcmp(line, "status")) {
        printf("\n@gk %s\n", gk_config()->ready ? "ready" : "new");
    } else if (!strcmp(line, "reset")) {
        printf("\n@gk %s\n", gk_key_wipe() == ESP_OK ? "wiped" : "failed");
        vTaskDelay(pdMS_TO_TICKS(100));
        esp_restart();
    } else if (!gk_config()->ready && sscanf(line, "setup %64s %126s", ssid_hex, pass_hex) == 2) {
        int s = gk_unhex(ssid_hex, strlen(ssid_hex), ssid, sizeof(ssid));
        int p = strcmp(pass_hex, "-") ? gk_unhex(pass_hex, strlen(pass_hex), pass, sizeof(pass)) : 0;
        if (s < 1 || memchr(ssid, 0, s) || p < 0 || (p > 0 && (p < 8 || memchr(pass, 0, p)))) {
            printf("\n@gk bad\n");
        } else if (gk_key_setup(ssid, s, pass, p) != ESP_OK) {
            printf("\n@gk failed\n");
        } else {
            printf("\n@gk ok %s %s %s\n", gk_config()->pub, gk_config()->token, gk_config()->view);
            ESP_ERROR_CHECK(gk_net_start(on_ip));
        }
#if CONFIG_GATEKEEPER_EMULATOR
    } else if (!strncmp(line, "press ", 6)) {
        s_down_until = esp_timer_get_time() + atoi(line + 6) * 1000LL;
#endif
    } else if (line[0]) {
        printf("\n@gk bad\n");
    }
}

void app_main(void)
{
    port_open();
    ESP_ERROR_CHECK(gk_key_load());
    gk_ask_init();
#if !CONFIG_GATEKEEPER_EMULATOR
    const gpio_config_t button = {.pin_bit_mask = 1ULL << CONFIG_GATEKEEPER_BUTTON, .mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE};
    ESP_ERROR_CHECK(gpio_config(&button));
#endif
#if CONFIG_GATEKEEPER_LED >= 0
    const gpio_config_t led = {.pin_bit_mask = 1ULL << CONFIG_GATEKEEPER_LED, .mode = GPIO_MODE_OUTPUT};
    ESP_ERROR_CHECK(gpio_config(&led));
#endif
    if (gk_config()->ready) {
        ESP_ERROR_CHECK(gk_net_start(on_ip));
    } else {
        printf("\n@gk new\n");
    }
    static char line[210];
    size_t len = 0;
    for (;;) {
        gk_ask_step(button_down());
#if CONFIG_GATEKEEPER_LED >= 0
        gpio_set_level(CONFIG_GATEKEEPER_LED, gk_ask_waiting() && esp_timer_get_time() / 200000 % 2);
#endif
        char c;
        if (!port_read(&c) || c == '\r') {
            continue;
        }
        if (c != '\n') {
            line[len < sizeof(line) - 1 ? len++ : len] = c;
            continue;
        }
        line[len] = '\0';
        command(line);
        memset(line, 0, sizeof(line)); // had the Wi-Fi password
        len = 0;
    }
}
