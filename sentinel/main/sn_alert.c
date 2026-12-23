#include "sn_alert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"

#include "sn_log.h"
#include "sn_net.h"
#include "sn_store.h"

static const char *TAG = "alert";
#define TEXT_LEN (SN_ALERT_TEXT + 40)
#define MOVED "Alerts from this Sentinel were turned off or moved to another address. If that wasn't you, someone has " \
              "your admin password."

static SemaphoreHandle_t s_mutex; // guards everything below
static sn_alertq_t s_q;
static bool s_enabled, s_test;
static bool s_changed; // new address: try it right away
static char s_status[48];
static TaskHandle_t s_task;

// One delivery attempt. *result: "ok" or a short error.
static bool post(const char *url, const char *text, char result[48])
{
    static char body[(TEXT_LEN + sizeof(MOVED)) * 2];
    sn_alert_fmt_t fmt = sn_alert_format(url);
    if (!sn_alert_body(fmt, text, body, sizeof(body))) {
        strcpy(result, "message too long");
        return false;
    }
    esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 15000,
        .disable_auto_redirect = true,
    };
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) {
        strcpy(result, "out of memory");
        return false;
    }
    esp_http_client_set_header(c, "Content-Type", fmt == SN_FMT_TEXT ? "text/plain" : "application/json");
    if (fmt == SN_FMT_TEXT) {
        esp_http_client_set_header(c, "Title", "Sentinel"); // shown by ntfy, ignored by others
    }
    esp_http_client_set_post_field(c, body, strlen(body));
    esp_err_t err = esp_http_client_perform(c);
    int code = err == ESP_OK ? esp_http_client_get_status_code(c) : 0;
    esp_http_client_cleanup(c);
    bool ok = code >= 200 && code <= 299;
    if (err != ESP_OK) {
        strlcpy(result, esp_err_to_name(err), 48);
    } else if (ok) {
        strcpy(result, "ok");
    } else {
        snprintf(result, 48, "HTTP %d", code);
    }
    return ok;
}

// A message on its way out: retried after 10 s, 40 s, … and dropped after the last try (the event stays in
// the log). Without a network nothing is tried, so messages wait until it is back.
typedef struct {
    int tries;
    uint32_t next;
} retry_t;

static bool attempt(retry_t *r, int max_tries, const char *url, const char *text, char result[48])
{
    if (post(url, text, result)) {
        return true;
    }
    if (!sn_net_up()) {
        return false; // that's why: doesn't count
    }
    r->next = sn_uptime() + (10u << (2 * r->tries));
    ESP_LOGW(TAG, "delivery failed (%s), attempt %d", result, ++r->tries);
    return r->tries >= max_tries;
}

// Tells the previous address about the change. It is remembered across restarts until that worked.
static void tell_old_address(void)
{
    static char url[SN_ALERT_URL], text[TEXT_LEN + sizeof(MOVED)];
    static retry_t retry;
    char result[48];
    sn_lock();
    bool same = strcmp(url, sn_store()->alert_old) == 0;
    strlcpy(url, sn_store()->alert_old, sizeof(url));
    sn_unlock();
    if (!url[0]) {
        return;
    }
    if (!same) {
        // What was still waiting belongs to the old address too: it may be the login of whoever changed it.
        retry = (retry_t){.next = sn_uptime()};
        text[0] = '\0';
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        if (sn_alertq_flush(&s_q, SN_Q_DEVICE, text, TEXT_LEN)) {
            strlcat(text, "\n", sizeof(text));
        }
        xSemaphoreGive(s_mutex);
        strlcat(text, MOVED, sizeof(text));
    }
    if ((int32_t)(sn_uptime() - retry.next) >= 0 && attempt(&retry, 6, url, text, result)) {
        if (sn_store_save_alert_old("") == ESP_OK) {
            url[0] = '\0';
        } else {
            retry = (retry_t){.next = sn_uptime() + 3600}; // flash trouble: don't repeat the message every second
        }
    }
}

static void alert_task(void *arg)
{
    static char url[SN_ALERT_URL], text[TEXT_LEN];
    char result[48];
    retry_t retry = {0};
    bool have = false;
    for (;; vTaskDelay(pdMS_TO_TICKS(1000))) {
        if (!sn_net_up()) {
            continue;
        }
        tell_old_address();
        sn_lock();
        strlcpy(url, sn_store()->alert_url, sizeof(url)); // read every time: it may have been corrected
        sn_unlock();
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        bool enabled = s_enabled && url[0], test = s_test;
        s_test = false;
        have = have && enabled;
        if (s_changed) {
            s_changed = false;
            retry = (retry_t){.next = sn_uptime()};
        }
        if (!have && enabled) {
            have = sn_alertq_take(&s_q, sn_uptime(), text, sizeof(text)) >= 0;
            retry = (retry_t){.next = sn_uptime()};
        }
        xSemaphoreGive(s_mutex);
        if (!enabled) {
            continue;
        }
        bool due = have && (int32_t)(sn_uptime() - retry.next) >= 0;
        if (test) {
            due = post(url, "Test: Sentinel can reach you here.", result) && have;
        }
        if (due && attempt(&retry, 4, url, text, result)) {
            have = false;
        }
        if (test || due) {
            xSemaphoreTake(s_mutex, portMAX_DELAY);
            if (!s_changed) {
                strlcpy(s_status, result, sizeof(s_status));
            }
            xSemaphoreGive(s_mutex);
        }
    }
}

// The task (and its stack) exists only once alerts have been configured.
static esp_err_t start_task(void)
{
    if (!s_task && xTaskCreate(alert_task, "alert", 7168, NULL, 3, &s_task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

esp_err_t sn_alert_init(void)
{
    s_mutex = xSemaphoreCreateMutex();
    if (!s_mutex) {
        return ESP_ERR_NO_MEM;
    }
    s_enabled = sn_store()->alert_url[0] != '\0';
    return s_enabled || sn_store()->alert_old[0] ? start_task() : ESP_OK;
}

void sn_alert_queue(int queue, const char *line)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_enabled) {
        sn_alertq_add(&s_q, queue, line, sn_uptime());
    }
    xSemaphoreGive(s_mutex);
}

esp_err_t sn_alert_set_url(const char *url)
{
    char old[SN_ALERT_URL];
    sn_lock();
    strlcpy(old, sn_store()->alert_url, sizeof(old));
    esp_err_t err = ESP_OK;
    if (strcmp(old, url) != 0) {
        // Keep the first address that hasn't been told yet: a second change must not silence it.
        if (old[0] && !sn_store()->alert_old[0]) {
            err = sn_store_save_alert_old(old);
        }
        if (err == ESP_OK) {
            err = sn_store_save_alert_url(url);
        }
    }
    sn_unlock();
    if (err != ESP_OK) {
        return err;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_enabled = url[0] != '\0';
    s_status[0] = '\0';
    s_changed = true;
    xSemaphoreGive(s_mutex);
    return url[0] || old[0] ? start_task() : ESP_OK;
}

void sn_alert_test(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_test = true;
    xSemaphoreGive(s_mutex);
}

void sn_alert_status(char *out, size_t len)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    strlcpy(out, s_status, len);
    xSemaphoreGive(s_mutex);
}
