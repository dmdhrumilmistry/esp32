#include "sn_log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"

#include "sn_alert.h"
#include "sn_alertq.h"

static sn_log_entry_t s_ring[SN_Q_COUNT][SN_LOG_LEN];
static uint32_t s_written[SN_Q_COUNT], s_seq, s_counts[3];
static SemaphoreHandle_t s_mutex;

void sn_log_init(void) { s_mutex = xSemaphoreCreateMutex(); }
uint32_t sn_uptime(void) { return (uint32_t)(esp_timer_get_time() / 1000000); }

void sn_event(int queue, int severity, const char *kind, const char *fmt, ...)
{
    char msg[SN_LOG_MSG];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    int sev = severity & 3;
    ESP_LOGW("event", "[%s] %s", kind, msg);

    time_t now = time(NULL);
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    sn_log_entry_t *e = &s_ring[queue][s_written[queue]++ % SN_LOG_LEN];
    e->t = now > 1700000000 ? now : 0;
    e->up = sn_uptime();
    e->seq = ++s_seq;
    e->severity = sev;
    e->kind = kind;
    strcpy(e->msg, msg);
    s_counts[sev]++;
    xSemaphoreGive(s_mutex);

    if (sev >= SN_WARNING || (severity & SN_PUSH)) {
        sn_alert_queue(queue, msg);
    }
}

bool sn_log_next(uint32_t *before, int min_severity, sn_log_entry_t *out)
{
    const sn_log_entry_t *best = NULL;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int q = 0; q < SN_Q_COUNT; q++) {
        for (int i = 0; i < SN_LOG_LEN; i++) {
            const sn_log_entry_t *e = &s_ring[q][i];
            if (e->seq && e->seq < *before && e->severity >= min_severity && (!best || e->seq > best->seq)) {
                best = e;
            }
        }
    }
    if (best) {
        *out = *best;
        *before = best->seq;
    }
    xSemaphoreGive(s_mutex);
    return best != NULL;
}

void sn_log_counts(uint32_t out[3])
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    memcpy(out, s_counts, sizeof(s_counts));
    xSemaphoreGive(s_mutex);
}
