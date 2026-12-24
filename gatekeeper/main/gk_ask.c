#include "gk_ask.h"

#include <string.h>
#include "cJSON.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "gk_key.h"
#include "gk_press.h"
#include "gk_text.h"
#include "mbedtls/sha256.h"

static SemaphoreHandle_t s_lock;
static const char *s_state = "idle"; // idle, waiting, approved, denied, expired, error
static char s_nonce[GK_NONCE_LEN + 1], s_text[GK_MAX_TEXT + 1], s_sig[161];
static uint8_t s_hash[32];
static uint64_t s_counter;
static int64_t s_deadline, s_decided;
static gk_press_t s_press;

static uint32_t ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }
static void lock(void) { xSemaphoreTake(s_lock, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGive(s_lock); }

void gk_ask_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    configASSERT(s_lock);
}

bool gk_ask_waiting(void)
{
    lock();
    bool w = !strcmp(s_state, "waiting");
    unlock();
    return w;
}

esp_err_t gk_ask_start(const char *nonce, const char *text, int timeout_s)
{
    lock();
    bool busy = !strcmp(s_state, "waiting");
    if (!busy) {
        strlcpy(s_nonce, nonce, sizeof(s_nonce));
        strlcpy(s_text, text, sizeof(s_text));
        mbedtls_sha256((const uint8_t *)s_text, strlen(s_text), s_hash, 0);
        s_deadline = esp_timer_get_time() + timeout_s * 1000000LL;
        gk_press_begin(&s_press, ms());
        s_state = "waiting";
    }
    unlock();
    return busy ? ESP_ERR_INVALID_STATE : ESP_OK;
}

void gk_ask_step(bool button_down)
{
    lock();
    if (!strcmp(s_state, "waiting")) {
        gk_press_result_t r = gk_press_step(&s_press, button_down, ms());
        const char *decision = r == GK_APPROVE ? "approved" : r == GK_DENY ? "denied" : esp_timer_get_time() > s_deadline ? "expired" : NULL;
        if (decision) {
            s_state = gk_key_sign(decision, s_nonce, s_hash, &s_counter, s_sig) == ESP_OK ? decision : "error";
            s_decided = esp_timer_get_time();
            ESP_LOGI("ask", "%s", s_state);
        }
    }
    unlock();
}

static char *print(cJSON *j)
{
    char *s = cJSON_PrintUnformatted(j);
    cJSON_Delete(j);
    return s;
}

char *gk_ask_result(const char *nonce)
{
    cJSON *j = cJSON_CreateObject();
    lock();
    if (strcmp(nonce, s_nonce) != 0) {
        cJSON_AddStringToObject(j, "state", "unknown"); // the board restarted, or somebody else asked since
    } else {
        cJSON_AddStringToObject(j, "state", s_state);
        if (strcmp(s_state, "waiting") != 0 && strcmp(s_state, "error") != 0) {
            cJSON_AddNumberToObject(j, "counter", (double)s_counter);
            cJSON_AddStringToObject(j, "signature", s_sig);
        }
    }
    unlock();
    return print(j);
}

char *gk_ask_current(void)
{
    cJSON *j = cJSON_CreateObject();
    lock();
    int64_t now = esp_timer_get_time();
    bool waiting = !strcmp(s_state, "waiting");
    cJSON_AddStringToObject(j, "state", s_state);
    cJSON_AddStringToObject(j, "text", s_text);
    cJSON_AddNumberToObject(j, "seconds", (double)((waiting ? s_deadline - now : now - s_decided) / 1000000));
    unlock();
    return print(j);
}
