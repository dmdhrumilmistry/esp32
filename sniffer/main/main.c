// Listens to Wi-Fi and Bluetooth LE and passes what it hears to sniff.py over the serial port.
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/task.h"
#include "driver/uart.h"
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
#include "driver/usb_serial_jtag.h"
#endif
#include "esp_log.h"
#include "esp_timer.h"
#include "link.h"
#include "radio.h"

#define PORT UART_NUM_0
#define QUEUE_BYTES (32 * 1024)
#define MAX_FRAME 1536 // the Wi-Fi driver's receive buffers hold 1600 bytes including its own header
#define MAX_RECORD (MAX_FRAME + 16)
#define RESERVE 512 // of the queue, for status records: when it overflows, they report the loss
#define MIN_TURN_MS 1000 // Wi-Fi and Bluetooth take turns of at least this long

static RingbufHandle_t s_queue;
static link_go_t s_go;
static bool s_running;
static atomic_bool s_full;
static atomic_uint s_wifi_heard, s_ble_heard, s_lost;

// ---------------------------------------------------------------------------
// the port: a serial chip on UART0, or the chip's own USB. Answers go to where the last command came from.
// ---------------------------------------------------------------------------
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
static atomic_bool s_usb;
#endif

static void port_open(void)
{
    ESP_ERROR_CHECK(uart_driver_install(PORT, 256, 4096, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_wait_tx_idle_polling(PORT));
    ESP_ERROR_CHECK(uart_set_baudrate(PORT, CONFIG_SNIFFER_BAUD));
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
    usb_serial_jtag_driver_config_t usb = {.tx_buffer_size = 4096, .rx_buffer_size = 256};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
#endif
}

static bool port_read(char *c, int ms)
{
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
    if (usb_serial_jtag_read_bytes(c, 1, 0) == 1) {
        s_usb = true;
        return true;
    }
    ms = ms < 10 ? ms : 10; // then look at the USB port again
#endif
    if (uart_read_bytes(PORT, c, 1, pdMS_TO_TICKS(ms)) != 1) {
        return false;
    }
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
    s_usb = false;
#endif
    return true;
}

static void port_write(const uint8_t *data, size_t len)
{
#if CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED
    if (s_usb) {
        // Not forever: nobody reads after the computer is gone, and the next one may use the other port.
        if (usb_serial_jtag_write_bytes(data, len, pdMS_TO_TICKS(200)) != (int)len) {
            s_lost++;
        }
        return;
    }
#endif
    uart_write_bytes(PORT, data, len);
}

// ---------------------------------------------------------------------------
// records to the computer
// ---------------------------------------------------------------------------
// Starts a record: type and time. NULL if the queue is full (the serial port is too slow).
static uint8_t *start(char type, size_t body)
{
    void *p;
    if (type != 'S' && xRingbufferGetCurFreeSize(s_queue) < 9 + body + RESERVE) {
        return NULL;
    }
    if (xRingbufferSendAcquire(s_queue, &p, 9 + body, 0) != pdTRUE) {
        return NULL;
    }
    uint8_t *r = p;
    int64_t t = esp_timer_get_time();
    r[0] = (uint8_t)type;
    memcpy(r + 1, &t, 8);
    return r;
}

void on_wifi_frame(const uint8_t *frame, size_t len, int channel, int rssi)
{
    s_wifi_heard++;
    size_t keep = link_wifi_keep(frame, len, s_full);
    keep = keep < MAX_FRAME ? keep : MAX_FRAME;
    uint8_t *r = start('W', 4 + keep);
    if (!r) {
        s_lost++;
        return;
    }
    uint16_t on_air = (uint16_t)len;
    r[9] = (uint8_t)channel;
    r[10] = (uint8_t)rssi;
    memcpy(r + 11, &on_air, 2);
    memcpy(r + 13, frame, keep);
    xRingbufferSendComplete(s_queue, r);
}

void on_ble_packet(const uint8_t *packet, size_t len)
{
    s_ble_heard++;
    uint8_t *r = len <= MAX_FRAME ? start('B', len) : NULL;
    if (!r) {
        s_lost++;
        return;
    }
    memcpy(r + 9, packet, len);
    xRingbufferSendComplete(s_queue, r);
}

static void send_hello(void)
{
    uint8_t r[10] = {'H', LINK_VERSION};
    int64_t t = esp_timer_get_time();
    memcpy(r + 2, &t, 8);
    xRingbufferSend(s_queue, r, sizeof(r), pdMS_TO_TICKS(1000));
}

static void send_status(int channel)
{
    uint8_t *r = start('S', 13);
    if (r) {
        uint32_t n[3] = {s_wifi_heard, s_ble_heard, s_lost};
        r[9] = (uint8_t)channel;
        memcpy(r + 10, n, 12);
        xRingbufferSendComplete(s_queue, r);
    }
}

static void check(const char *what, esp_err_t err)
{
    if (err != ESP_OK) {
        char r[80];
        int n = snprintf(r, sizeof(r), "E%s: %s", what, esp_err_to_name(err));
        xRingbufferSend(s_queue, r, (size_t)n < sizeof(r) ? (size_t)n : sizeof(r) - 1, pdMS_TO_TICKS(1000));
    }
}

static void writer_task(void *arg)
{
    static uint8_t out[LINK_ENCODED(MAX_RECORD)];
    for (;;) {
        size_t n;
        uint8_t *r = xRingbufferReceive(s_queue, &n, portMAX_DELAY);
        if (r) {
            size_t len = link_encode(r, n, out);
            vRingbufferReturnItem(s_queue, r);
            port_write(out, len);
        }
    }
}

// ---------------------------------------------------------------------------
// commands from the computer, and taking turns
// ---------------------------------------------------------------------------
// Handles commands for this long. True as soon as the job changed.
static bool wait_ms(int ms, int channel)
{
    static char line[48];
    static size_t len;
    static int64_t next_status;
    int64_t end = esp_timer_get_time() + ms * 1000LL, now;
    while ((now = esp_timer_get_time()) < end) {
        if (now >= next_status) {
            next_status = now + 1000000;
            send_status(channel);
        }
        char c;
        int left = (int)((end - now) / 1000) + 1;
        if (!port_read(&c, left < 100 ? left : 100)) {
            continue;
        }
        if (c != '\n') {
            line[len < sizeof(line) - 1 ? len++ : len] = c; // too long: never valid
            continue;
        }
        line[len] = '\0';
        len = 0;
        if (strcmp(line, "hi") == 0) {
            send_hello();
        } else if (strcmp(line, "stop") == 0) {
            s_running = false;
            return true;
        } else if (link_parse_go(line, &s_go)) {
            s_running = true;
            s_full = s_go.full;
            return true;
        }
    }
    return false;
}

static bool wifi_turn(void)
{
    check("Wi-Fi on", radio_wifi_on());
    bool changed = false;
    int64_t end = esp_timer_get_time() + MIN_TURN_MS * 1000LL;
    do {
        for (int ch = 1; ch <= LINK_MAX_CHANNEL && !changed; ch++) {
            if (s_go.channels & 1 << (ch - 1)) {
                check("Wi-Fi channel", radio_wifi_channel(ch));
                changed = wait_ms(s_go.dwell_ms, ch);
            }
        }
    } while (!changed && (!s_go.ble || esp_timer_get_time() < end)); // alone: keep going
    check("Wi-Fi off", radio_wifi_off());
    return changed;
}

static bool ble_turn(int ms)
{
    check("Bluetooth on", radio_ble_on());
    bool changed;
    do {
        changed = wait_ms(ms, 0);
    } while (!changed && !s_go.wifi);
    check("Bluetooth off", radio_ble_off());
    return changed;
}

void app_main(void)
{
    s_queue = xRingbufferCreate(QUEUE_BYTES, RINGBUF_TYPE_NOSPLIT);
    ESP_ERROR_CHECK(s_queue ? ESP_OK : ESP_ERR_NO_MEM);
    port_open();
    esp_log_level_set("*", ESP_LOG_NONE); // log lines would end up inside records
    ESP_ERROR_CHECK(xTaskCreate(writer_task, "writer", 3072, NULL, 5, NULL) == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
    check("Radio start-up", radio_init());
    send_hello();
    vTaskPrioritySet(NULL, 7); // above the writer: commands and status must get through when everything is busy
    for (;;) {
        if (!s_running) {
            wait_ms(1000, 255);
            continue;
        }
        int64_t began = esp_timer_get_time();
        if (s_go.wifi && wifi_turn()) {
            continue;
        }
        if (s_go.ble) {
            int ms = (int)((esp_timer_get_time() - began) / 1000); // as long as Wi-Fi had
            ble_turn(ms > MIN_TURN_MS ? ms : MIN_TURN_MS);
        }
    }
}
