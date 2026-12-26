#include "p2p_ddns.h"

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "mbedtls/platform_util.h"

#include "p2p_config.h"
#include "p2p_crypto.h"
#include "p2p_ddns_core.h"
#include "p2p_events.h"
#include "p2p_ip6.h"
#include "p2p_portmap.h"
#include "p2p_tunnel.h"

#define CHECK_MS 15000

static SemaphoreHandle_t s_lock; // guards everything below except s_task
static p2p_ddns_sched_t s_sched;
static uint32_t s_generation;    // of the settings: an answer to a request with older ones is ignored
static char s_reply[P2P_DDNS_REPLY_LEN]; // to the last request
static bool s_old_ip4;           // the name has an IPv4 address that doesn't lead here
static int64_t s_check_s;        // when to look for one again
static TaskHandle_t s_task;

static int64_t now_s(void) { return esp_timer_get_time() / 1000000; }

static bool host_name(char host[P2P_DDNS_HOST_LEN])
{
    p2p_config_lock();
    strlcpy(host, p2p_config()->ddns.host, P2P_DDNS_HOST_LEN);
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

// reply: the start of the answer.
static p2p_ddns_result_t update(const p2p_ddns_cfg_t *cfg, const p2p_ddns_addr_t *a, char reply[P2P_DDNS_REPLY_LEN])
{
    char url[P2P_DDNS_REQUEST_LEN], agent[64], auth[8 + 4 * ((sizeof(cfg->user) + sizeof(cfg->secret)) / 3 + 1) + 1] = "";
    reply[0] = '\0';
    if (!p2p_ddns_request(url, sizeof(url), cfg, a)) {
        return P2P_DDNS_REFUSED;
    }
    snprintf(agent, sizeof(agent), "p2ptun-ESP32/%s", esp_app_get_description()->version); // DynDNS2 wants product and version
    esp_http_client_config_t http = {
        .url = url,
        .user_agent = agent,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 10000,
        .disable_auto_redirect = true, // the password is for this server only
        .buffer_size_tx = P2P_DDNS_REQUEST_LEN + 512,
    };
    int status = 0;
    esp_http_client_handle_t c = esp_http_client_init(&http);
    if (c && cfg->user[0]) {
        char plain[sizeof(cfg->user) + sizeof(cfg->secret)];
        int n = snprintf(plain, sizeof(plain), "%s:%s", cfg->user, cfg->secret);
        strcpy(auth, "Basic ");
        p2p_b64_encode((const uint8_t *)plain, n, auth + 6, sizeof(auth) - 6);
        esp_http_client_set_header(c, "Authorization", auth);
        mbedtls_platform_zeroize(plain, sizeof(plain));
    }
    if (c && esp_http_client_open(c, 0) == ESP_OK && esp_http_client_fetch_headers(c) >= 0) {
        status = esp_http_client_get_status_code(c);
        int n = esp_http_client_read_response(c, reply, P2P_DDNS_REPLY_LEN - 1);
        reply[n > 0 ? n : 0] = '\0';
    }
    if (c) esp_http_client_cleanup(c);
    mbedtls_platform_zeroize(url, sizeof(url));
    mbedtls_platform_zeroize(auth, sizeof(auth));
    p2p_ddns_result_t r = p2p_ddns_result(status, reply);
    reply[strspn(reply, "!0123456789abcdefghijklmnopqrstuvwxyzKO")] = '\0'; // shown to the admin: the code only
    if (!reply[0] || status < 200 || status > 299) {
        snprintf(reply, P2P_DDNS_REPLY_LEN, "HTTP %d", status);
    }
    return r;
}

// Phones prefer IPv4 whenever a name has it. Several services can't remove an old IPv4 address in an update, so
// look: without a way in over IPv4, such a name would lead nowhere.
static bool has_ip4(const char *host)
{
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM};
    struct addrinfo *res = NULL;
    bool found = getaddrinfo(host, NULL, &hints, &res) == 0 && res;
    if (res) freeaddrinfo(res);
    return found;
}

static void step(void)
{
    static p2p_ddns_cfg_t cfg; // only this task uses it
    p2p_ddns_addr_t a;
    uint16_t port;
    char reply[P2P_DDNS_REPLY_LEN] = "";
    xSemaphoreTake(s_lock, portMAX_DELAY);
    uint32_t generation = s_generation;
    xSemaphoreGive(s_lock);
    p2p_config_lock();
    cfg = p2p_config()->ddns;
    p2p_config_unlock();
    if (!cfg.host[0]) {
        return;
    }
    reachable(&a, &port);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool due = p2p_ddns_due(&s_sched, now_s(), &a);
    bool check = !due && p2p_ddns_current(&s_sched, &a) && !a.ip4[0] && now_s() >= s_check_s;
    xSemaphoreGive(s_lock);
    if (due || check) {
        p2p_ddns_result_t r = due ? update(&cfg, &a, reply) : P2P_DDNS_OK;
        bool old_ip4 = r == P2P_DDNS_OK && !a.ip4[0] && has_ip4(cfg.host);
        bool moved = false, first_failure = false, conflict = false;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        if (generation == s_generation) {
            if (due) {
                moved = r == P2P_DDNS_OK && !p2p_ddns_current(&s_sched, &a);
                first_failure = r != P2P_DDNS_OK && s_sched.failures == 0;
                p2p_ddns_done(&s_sched, now_s(), &a, r, esp_random());
                strlcpy(s_reply, reply, sizeof(s_reply));
            }
            if (r == P2P_DDNS_OK) {
                conflict = old_ip4 && !s_old_ip4;
                s_old_ip4 = old_ip4;
                s_check_s = now_s() + (old_ip4 ? 60 : 3600);
            }
        }
        xSemaphoreGive(s_lock);
        if (moved) {
            p2p_event("%s now points to %s%s%s", cfg.host, a.ip4, a.ip4[0] && a.ip6[0] ? " and " : "", a.ip6);
        }
        if (first_failure) {
            p2p_event("updating %s failed: %s", cfg.host, r == P2P_DDNS_NO_ANSWER ? "no answer from the DNS service" : reply);
        }
        if (conflict) {
            p2p_event("%s also has an IPv4 address, which doesn't lead here: remove it at the DNS service", cfg.host);
        }
    }
    mbedtls_platform_zeroize(&cfg, sizeof(cfg));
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
    s_old_ip4 = false;
    s_check_s = 0;
    s_generation++;
    xSemaphoreGive(s_lock);
    if (s_task) {
        xTaskNotifyGive(s_task);
    } else if (host_name(host) && xTaskCreate(ddns_task, "ddns", 8192, NULL, 3, &s_task) != pdPASS) {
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
    if (!s_lock || !host_name(host) || !reachable(&a, &port)) {
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = p2p_ddns_current(&s_sched, &a) && !(s_old_ip4 && !a.ip4[0]);
    xSemaphoreGive(s_lock);
    return ok && snprintf(out, len, "%s:%u", host, port) < (int)len;
}

void p2p_ddns_status(char *out, size_t len)
{
    char host[P2P_DDNS_HOST_LEN];
    p2p_ddns_addr_t a;
    uint16_t port;
    if (!s_lock || !host_name(host)) {
        strlcpy(out, "off", len);
        return;
    }
    reachable(&a, &port);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    p2p_ddns_sched_t s = s_sched;
    bool old_ip4 = s_old_ip4;
    char reply[P2P_DDNS_REPLY_LEN];
    strlcpy(reply, s_reply, sizeof(reply));
    xSemaphoreGive(s_lock);
    int64_t wait = s.next_s - now_s();
    int minutes = wait > 0 ? (int)((wait + 59) / 60) : 0;
    if (!a.ip4[0] && !a.ip6[0]) {
        strlcpy(out, "waiting for an address that clients can reach", len);
    } else if (s.failures && s.last == P2P_DDNS_REFUSED) {
        snprintf(out, len, "refused by the DNS service (%s): check the settings and save them again", reply);
    } else if (s.failures && s.last == P2P_DDNS_LATER) {
        snprintf(out, len, "the DNS service has trouble (%s), next try in %d min", reply, minutes);
    } else if (s.failures) {
        snprintf(out, len, "no answer from the DNS service, next try in %d min", minutes);
    } else if (!p2p_ddns_current(&s, &a)) {
        strlcpy(out, "updating", len);
    } else if (old_ip4 && !a.ip4[0]) {
        strlcpy(out, "not used yet: the name also has an IPv4 address, which phones would prefer. Remove it (the A record) at the DNS service", len);
    } else {
        snprintf(out, len, "up to date: %s%s%s", a.ip4, a.ip4[0] && a.ip6[0] ? ", " : "", a.ip6);
    }
}
