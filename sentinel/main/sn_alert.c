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

static SemaphoreHandle_t s_mutex; // guards everything below
static sn_alertq_t s_q;
static bool s_enabled, s_test;
static char s_old_url[SN_ALERT_URL]; // gets one last message after the address was changed
static char s_status[48];
static TaskHandle_t s_task;

static void set_status(const char *s)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    strlcpy(s_status, s, sizeof(s_status));
    xSemaphoreGive(s_mutex);
}

static esp_err_t post(const char *url, const char *text)
{
    static char body[TEXT_LEN * 2];
    sn_alert_fmt_t fmt = sn_alert_format(url);
    if (!sn_alert_body(fmt, text, body, sizeof(body))) {
        return ESP_ERR_INVALID_SIZE;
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
        set_status("out of memory");
        return ESP_ERR_NO_MEM;
    }
    esp_http_client_set_header(c, "Content-Type", fmt == SN_FMT_TEXT ? "text/plain" : "application/json");
    if (fmt == SN_FMT_TEXT) {
        esp_http_client_set_header(c, "Title", "Sentinel"); // shown by ntfy, ignored by others
    }
    esp_http_client_set_post_field(c, body, strlen(body));
    esp_err_t err = esp_http_client_perform(c);
    int code = err == ESP_OK ? esp_http_client_get_status_code(c) : 0;
    esp_http_client_cleanup(c);
    if (err != ESP_OK) {
        set_status(esp_err_to_name(err));
    } else if (code < 200 || code > 299) {
        char s[24];
        snprintf(s, sizeof(s), "HTTP %d", code);
        set_status(s);
        err = ESP_FAIL;
    } else {
        set_status("ok");
    }
    return err;
}

static void alert_task(void *arg)
{
    static char url[SN_ALERT_URL], text[TEXT_LEN];
    for (;; vTaskDelay(pdMS_TO_TICKS(1000))) {
        if (!sn_net_up()) {
            continue; // keep messages until the network is back
        }
        bool have = true;
        sn_lock();
        strlcpy(url, sn_store()->alert_url, sizeof(url));
        sn_unlock();
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        if (s_old_url[0]) {
            strlcpy(url, s_old_url, sizeof(url));
            s_old_url[0] = '\0';
            strcpy(text, "Alerts from this Sentinel were turned off or moved to another address. "
                         "If that wasn't you, someone has your admin password.");
        } else if (s_enabled && s_test) {
            s_test = false;
            strcpy(text, "Test: Sentinel can reach you here.");
        } else {
            have = s_enabled && sn_alertq_take(&s_q, sn_uptime(), text, sizeof(text)) >= 0;
        }
        xSemaphoreGive(s_mutex);
        // Retry for a few minutes, then give up: the event is still in the log.
        for (int attempt = 0; have && attempt < 4; attempt++) {
            if (post(url, text) == ESP_OK) {
                break;
            }
            ESP_LOGW(TAG, "delivery failed (%s), attempt %d", s_status, attempt + 1);
            if (attempt < 3) {
                vTaskDelay(pdMS_TO_TICKS(10000 << (2 * attempt)));
            }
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
    return s_enabled ? start_task() : ESP_OK;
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
    esp_err_t err = strcmp(old, url) ? sn_store_save_alert_url(url) : ESP_OK;
    sn_unlock();
    if (err != ESP_OK) {
        return err;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_enabled = url[0] != '\0';
    s_status[0] = '\0';
    if (strcmp(old, url) != 0) {
        strlcpy(s_old_url, old, sizeof(s_old_url));
    }
    xSemaphoreGive(s_mutex);
    return s_enabled ? start_task() : ESP_OK;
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
