#include "p2p_ddns.h"

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/platform_util.h"

#include "p2p_config.h"
#include "p2p_ddns_core.h"
#include "p2p_events.h"
#include "p2p_ip6.h"
#include "p2p_portmap.h"
#include "p2p_tunnel.h"

#define CHECK_MS 15000

static const char *TAG = "ddns";
static SemaphoreHandle_t s_lock; // guards the two below
static p2p_ddns_sched_t s_sched;
static uint32_t s_generation;    // of the settings: an answer to a request with older ones is ignored
static TaskHandle_t s_task;

static int64_t now_s(void) { return esp_timer_get_time() / 1000000; }

static bool settings(char host[P2P_DDNS_HOST_LEN], char token[P2P_DDNS_TOKEN_LEN])
{
    p2p_config_lock();
    strlcpy(host, p2p_config()->ddns.host, P2P_DDNS_HOST_LEN);
    if (token) strlcpy(token, p2p_config()->ddns.token, P2P_DDNS_TOKEN_LEN);
    p2p_config_unlock();
    return host[0] != '\0';
}

// What clients can reach right now. port: of the IPv4 mapping if there is one. False for a manual endpoint, which
// is advertised as it is; its address is still published, as the admin may use the same name there.
static bool reachable(p2p_ddns_addr_t *a, uint16_t *port)
{
    char ep[80];
    const char *via = "";
    unsigned b[4], p;
    memset(a, 0, sizeof(*a));
    *port = CONFIG_P2PTUN_WG_PORT;
    bool known = p2p_reach_endpoint(ep, sizeof(ep), &via);
    bool manual = known && !strcmp(via, "manual");
    bool forwarded = known && strcmp(via, "stun") != 0;
    if (manual) {
        forwarded = p2p_tunnel_public_endpoint(ep, sizeof(ep));
    }
    if (forwarded && sscanf(ep, "%u.%u.%u.%u:%u", &b[0], &b[1], &b[2], &b[3], &p) == 5) {
        snprintf(a->ip4, sizeof(a->ip4), "%u.%u.%u.%u", b[0] & 255, b[1] & 255, b[2] & 255, b[3] & 255);
        if (!manual) *port = (uint16_t)p;
    }
    char ep6[P2P_EP6_LEN];
    if (p2p_tunnel_public_endpoint6(ep6, sizeof(ep6))) { // "[address]:port"
        strlcpy(a->ip6, ep6 + 1, sizeof(a->ip6));
        a->ip6[strcspn(a->ip6, "]")] = '\0';
    }
    return !manual;
}

static p2p_ddns_result_t update(const char *host, const char *token, const p2p_ddns_addr_t *a)
{
    char url[sizeof(CONFIG_P2PTUN_DDNS_URL) + 1 + P2P_DDNS_QUERY_LEN];
    int n = snprintf(url, sizeof(url), "%s?", CONFIG_P2PTUN_DDNS_URL);
    if (!p2p_ddns_query(url + n, sizeof(url) - n, host, token, a)) {
        return P2P_DDNS_REFUSED;
    }
    esp_http_client_config_t cfg = {
        .url = url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 10000,
        .disable_auto_redirect = true, // the token is for this server only
        .buffer_size_tx = 768,
    };
    int status = 0;
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (c && esp_http_client_open(c, 0) == ESP_OK && esp_http_client_fetch_headers(c) >= 0) {
        status = esp_http_client_get_status_code(c);
    }
    if (c) esp_http_client_cleanup(c);
    mbedtls_platform_zeroize(url, sizeof(url));
    ESP_LOGD(TAG, "HTTP status %d", status);
    return p2p_ddns_result(status);
}

static void step(void)
{
    char host[P2P_DDNS_HOST_LEN], token[P2P_DDNS_TOKEN_LEN];
    p2p_ddns_addr_t a;
    uint16_t port;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint32_t generation = s_generation;
    xSemaphoreGive(s_lock);
    if (!settings(host, token)) {
        return;
    }
    reachable(&a, &port);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool due = p2p_ddns_due(&s_sched, now_s(), &a);
    xSemaphoreGive(s_lock);
    if (due) {
        p2p_ddns_result_t r = update(host, token, &a);
        xSemaphoreTake(s_lock, portMAX_DELAY);
        bool valid = generation == s_generation, moved = false, first_failure = false;
        if (valid) {
            moved = !p2p_ddns_current(&s_sched, &a);
            first_failure = s_sched.failures == 0;
            p2p_ddns_done(&s_sched, now_s(), &a, r, esp_random());
        }
        xSemaphoreGive(s_lock);
        if (valid && r == P2P_DDNS_OK && moved) {
            p2p_event("%s now points to %s%s%s", host, a.ip4, a.ip4[0] && a.ip6[0] ? " and " : "", a.ip6);
        } else if (valid && r != P2P_DDNS_OK && first_failure) {
            p2p_event("updating %s failed: %s", host, r == P2P_DDNS_REFUSED ? "name or token refused" : "no answer from the DNS service");
        }
    }
    mbedtls_platform_zeroize(token, sizeof(token));
}

static void ddns_task(void *arg)
{
    vTaskDelay(pdMS_TO_TICKS(2000 + esp_random() % 8000)); // after a power cut, not every device at once
    for (;;) {
        step();
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(CHECK_MS));
    }
}

esp_err_t p2p_ddns_apply(void)
{
    char host[P2P_DDNS_HOST_LEN];
    if (!s_lock && !(s_lock = xSemaphoreCreateMutex())) {
        return ESP_ERR_NO_MEM;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memset(&s_sched, 0, sizeof(s_sched));
    s_generation++;
    xSemaphoreGive(s_lock);
    if (s_task) {
        xTaskNotifyGive(s_task);
    } else if (settings(host, NULL) && xTaskCreate(ddns_task, "ddns", 7168, NULL, 3, &s_task) != pdPASS) {
        s_task = NULL;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

bool p2p_ddns_endpoint(char *out, size_t len)
{
    char host[P2P_DDNS_HOST_LEN];
    p2p_ddns_addr_t a;
    uint16_t port;
    if (!s_lock || !settings(host, NULL) || !reachable(&a, &port)) {
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = p2p_ddns_current(&s_sched, &a);
    xSemaphoreGive(s_lock);
    return ok && snprintf(out, len, "%s:%u", host, port) < (int)len;
}

void p2p_ddns_status(char *out, size_t len)
{
    char host[P2P_DDNS_HOST_LEN];
    p2p_ddns_addr_t a;
    uint16_t port;
    if (!s_lock || !settings(host, NULL)) {
        strlcpy(out, "off", len);
        return;
    }
    reachable(&a, &port);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    p2p_ddns_sched_t s = s_sched;
    xSemaphoreGive(s_lock);
    int64_t wait = s.next_s - now_s();
    int minutes = wait > 0 ? (int)((wait + 59) / 60) : 0;
    if (!a.ip4[0] && !a.ip6[0]) {
        strlcpy(out, "waiting for an address that clients can reach", len);
    } else if (s.failures) {
        snprintf(out, len, "%s, next try in %d min", s.last == P2P_DDNS_REFUSED ? "dynv6 refused the name or token"
                                                                                : "no answer from dynv6", minutes);
    } else if (p2p_ddns_current(&s, &a)) {
        snprintf(out, len, "up to date: %s%s%s", a.ip4, a.ip4[0] && a.ip6[0] ? ", " : "", a.ip6);
    } else {
        strlcpy(out, "updating", len);
    }
}
