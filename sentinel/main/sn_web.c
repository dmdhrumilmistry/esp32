#include "sn_web.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "lwip/sockets.h"

#include "sn_alert.h"
#include "sn_auth.h"
#include "sn_guard.h"
#include "sn_log.h"
#include "sn_mcp.h"
#include "sn_report.h"
#include "sn_store.h"

#define MAX_BODY 2048
#define MAX_WAIT_US (10LL * 1000000) // per request, for its headers and again for its body

static bool s_setup_mode;

extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[] asm("_binary_index_html_end");

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
static void headers(httpd_req_t *req, const char *type)
{
    httpd_resp_set_type(req, type);
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    httpd_resp_set_hdr(req, "Content-Security-Policy",
                       "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                       "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'");
}

static esp_err_t reply(httpd_req_t *req, const char *status, const char *json)
{
    headers(req, "application/json");
    httpd_resp_set_status(req, status);
    return httpd_resp_sendstr(req, json);
}

static esp_err_t ok(httpd_req_t *req) { return reply(req, "200 OK", "{\"ok\":true}"); }

// msg: fixed text without characters that need JSON escaping.
static esp_err_t fail(httpd_req_t *req, const char *status, const char *msg)
{
    char b[160];
    snprintf(b, sizeof(b), "{\"error\":\"%s\"}", msg);
    return reply(req, status, b);
}

static esp_err_t bad(httpd_req_t *req, const char *msg) { return fail(req, "400 Bad Request", msg); }

static esp_err_t saved(httpd_req_t *req, esp_err_t err)
{
    return err == ESP_OK ? ok(req) : fail(req, "500 Internal Server Error", "saving failed");
}

// Requires Content-Type: application/json, which other websites can't send here without a CORS
// preflight that this server never approves (protects against cross-site requests).
static char *read_body(httpd_req_t *req)
{
    char type[24] = "";
    httpd_req_get_hdr_value_str(req, "Content-Type", type, sizeof(type)); // may be truncated, that's fine
    if (strncmp(type, "application/json", 16) != 0 || req->content_len == 0) {
        return NULL;
    }
    char *buf = malloc(req->content_len + 1);
    size_t got = 0;
    while (buf && got < req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            continue; // bounded by timed_recv()
        }
        if (r <= 0) {
            free(buf);
            return NULL;
        }
        got += r;
    }
    if (buf) {
        buf[got] = '\0';
    }
    return buf;
}

static const char *str(const cJSON *j, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, key);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static uint32_t client_ip(httpd_req_t *req)
{
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    uint32_t ip = 0;
    if (getpeername(httpd_req_to_sockfd(req), (struct sockaddr *)&ss, &len) == 0) {
        if (ss.ss_family == AF_INET) {
            ip = ((struct sockaddr_in *)&ss)->sin_addr.s_addr;
        }
#if LWIP_IPV6
        else if (ss.ss_family == AF_INET6) { // the server socket is dual-stack: ::ffff:a.b.c.d
            memcpy(&ip, (const uint8_t *)&((struct sockaddr_in6 *)&ss)->sin6_addr + 12, 4);
        }
#endif
    }
    return ntohl(ip);
}

// Reports a refused client: each address once an hour, a few addresses per kind, then one summary. Someone
// who keeps trying, or keeps changing address, can't push other events out of the log.
static void refused(httpd_req_t *req, int severity, const char *what)
{
    static sn_limit_t limits[3]; // web server task only
    uint32_t ip = client_ip(req), repeats;
    char text[16];
    sn_format_ip(ip, text);
    switch (sn_limit_hit(&limits[severity], (1ULL << 32) | ip, sn_uptime(), SN_LIMIT_WINDOW_S, 5, &repeats)) {
    case SN_REPORT: sn_event(SN_Q_DEVICE, severity, "login", "%s from %s", what, text); break;
    case SN_SUMMARY: sn_event(SN_Q_DEVICE, SN_ALERT, "login", "%s from many addresses", what); break;
    case SN_QUIET: break;
    }
}

// The server has a single task, so a client that stalls or drips its request would block everyone
// else. This limits how long each request may keep the server waiting, wherever it is waiting:
// headers, body, or discarding a body that no handler wanted.
static int64_t s_waited_us[CONFIG_LWIP_MAX_SOCKETS];

static int64_t *waited(int fd)
{
    static int64_t other;
    int i = fd - LWIP_SOCKET_OFFSET;
    return i >= 0 && i < CONFIG_LWIP_MAX_SOCKETS ? &s_waited_us[i] : &other;
}

static int timed_recv(httpd_handle_t hd, int fd, char *buf, size_t len, int flags)
{
    int64_t *w = waited(fd);
    if (*w > MAX_WAIT_US) {
        return HTTPD_SOCK_ERR_FAIL; // closes the connection
    }
    int64_t start = esp_timer_get_time();
    int r = recv(fd, buf, len, flags);
    int err = errno;
    *w += esp_timer_get_time() - start;
    return r >= 0 ? r : err == EAGAIN || err == EINTR ? HTTPD_SOCK_ERR_TIMEOUT : HTTPD_SOCK_ERR_FAIL;
}

static esp_err_t on_open(httpd_handle_t hd, int fd)
{
    *waited(fd) = 0;
    return httpd_sess_set_recv_override(hd, fd, timed_recv);
}

// Before refusing a request that is too large: closing a connection with unread data resets it, and the
// client may never see the answer. So read a reasonable amount; larger bodies take their chances.
static void discard(httpd_req_t *req)
{
    char buf[256];
    for (int i = 0; i < 64 && httpd_req_recv(req, buf, sizeof(buf)) > 0; i++) {
    }
}

// Every handler starts here. False if the request was already answered: return ESP_FAIL then, which
// closes the connection instead of reading the rest of the body.
static bool begin(httpd_req_t *req)
{
    *waited(httpd_req_to_sockfd(req)) = 0;
    if (req->content_len > MAX_BODY) {
        discard(req);
        fail(req, "413 Content Too Large", "request too large");
        return false;
    }
    return true;
}

static bool session(httpd_req_t *req, char tok[SN_TOKEN_HEX + 1])
{
    size_t n = SN_TOKEN_HEX + 1;
    return httpd_req_get_cookie_val(req, "sid", tok, &n) == ESP_OK && sn_auth_session_valid(tok);
}

static bool valid_name(const char *s)
{
    size_t n = s ? strlen(s) : SN_DEV_NAME;
    if (n >= SN_DEV_NAME) {
        return false;
    }
    for (; *s; s++) {
        if (!isalnum((unsigned char)*s) && !strchr(" -_.'", *s)) return false;
    }
    return true;
}

static void restart_task(void *arg)
{
    vTaskDelay(pdMS_TO_TICKS(1000)); // let the response go out
    esp_restart();
}

// ---------------------------------------------------------------------------
// pages and state
// ---------------------------------------------------------------------------
static esp_err_t h_index(httpd_req_t *req)
{
    if (!begin(req)) return ESP_FAIL;
    headers(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, index_html_start, index_html_end - index_html_start - 1); // without the NUL
}

static esp_err_t send_part(httpd_req_t *req, const char *label, char *json)
{
    esp_err_t err = httpd_resp_sendstr_chunk(req, label);
    if (err == ESP_OK) {
        err = httpd_resp_sendstr_chunk(req, json ? json : "null");
    }
    free(json);
    return err;
}

static esp_err_t h_state(httpd_req_t *req)
{
    if (!begin(req)) return ESP_FAIL;
    char tok[SN_TOKEN_HEX + 1];
    if (s_setup_mode || !session(req, tok)) {
        return reply(req, "200 OK", s_setup_mode ? "{\"mode\":\"setup\"}" : "{\"mode\":\"login\"}");
    }
    headers(req, "application/json");
    esp_err_t err = send_part(req, "{\"mode\":\"admin\",\"status\":", sn_report_status());
    if (err == ESP_OK) err = send_part(req, ",\"log\":", sn_report_events(2 * SN_LOG_LEN, 0));
    if (err == ESP_OK) err = send_part(req, ",\"lan\":", sn_report_devices(false));
    if (err == ESP_OK) err = send_part(req, ",\"wifi\":", sn_report_networks());
    if (err == ESP_OK) err = httpd_resp_sendstr_chunk(req, sn_store()->token_set ? ",\"mcp\":true}" : ",\"mcp\":false}");
    return err == ESP_OK ? httpd_resp_sendstr_chunk(req, NULL) : err;
}

// ---------------------------------------------------------------------------
// setup and login
// ---------------------------------------------------------------------------
static bool valid_password(const char *s) { return s && strlen(s) >= 10 && strlen(s) <= 128; }

static esp_err_t h_setup(httpd_req_t *req, const cJSON *j)
{
    const char *ssid = str(j, "ssid"), *wpass = str(j, "wifi_pass"), *admin = str(j, "admin_pass");
    size_t wl = wpass ? strlen(wpass) : 999;
    if (!ssid || !*ssid || strlen(ssid) > 32) return bad(req, "Wi-Fi name must be 1-32 characters");
    if (wl != 0 && (wl < 8 || wl > 63)) return bad(req, "Wi-Fi password must be empty or 8-63 characters");
    if (!valid_password(admin)) return bad(req, "admin password must be 10-128 characters");
    esp_err_t err = sn_auth_set_password(admin);
    if (err == ESP_OK) {
        err = sn_store_save_wifi(ssid, wpass);
    }
    if (err == ESP_OK) {
        xTaskCreate(restart_task, "restart", 2048, NULL, 5, NULL);
    }
    return saved(req, err);
}

static esp_err_t h_login(httpd_req_t *req, const cJSON *j)
{
    const char *pw = str(j, "password");
    char ip[16];
    int locked;
    if (!pw || strlen(pw) > 128) {
        return bad(req, "password missing");
    }
    if (!sn_auth_check_password(pw, client_ip(req), &locked)) {
        refused(req, locked ? SN_ALERT : SN_INFO, locked ? "Repeated wrong admin passwords" : "Wrong admin password");
        if (locked) {
            char msg[64];
            snprintf(msg, sizeof(msg), "too many attempts, try again in %d s", locked);
            return fail(req, "429 Too Many Requests", msg);
        }
        return fail(req, "401 Unauthorized", "wrong password");
    }
    sn_format_ip(client_ip(req), ip);
    char tok[SN_TOKEN_HEX + 1], cookie[SN_TOKEN_HEX + 64];
    sn_auth_new_session(tok);
    snprintf(cookie, sizeof(cookie), "sid=%s; Path=/; HttpOnly; SameSite=Strict", tok);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "login", "Admin logged in from %s", ip);
    return ok(req);
}

static esp_err_t h_logout(httpd_req_t *req, const cJSON *j)
{
    char tok[SN_TOKEN_HEX + 1];
    if (session(req, tok)) {
        sn_auth_end_session(tok);
    }
    return ok(req);
}

static esp_err_t h_password(httpd_req_t *req, const cJSON *j)
{
    const char *cur = str(j, "current"), *next = str(j, "new");
    int locked;
    if (!cur || !valid_password(next)) return bad(req, "new password must be 10-128 characters");
    if (!sn_auth_check_password(cur, client_ip(req), &locked)) return fail(req, "403 Forbidden", "current password is wrong");
    esp_err_t err = sn_auth_set_password(next);
    if (err == ESP_OK) {
        sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "settings", "Admin password changed");
    }
    return saved(req, err);
}

// ---------------------------------------------------------------------------
// settings
// ---------------------------------------------------------------------------
static esp_err_t h_device(httpd_req_t *req, const cJSON *j)
{
    const char *macs = str(j, "mac"), *action = str(j, "action"), *name = str(j, "name");
    uint8_t mac[6];
    if (!sn_parse_mac(macs, mac) || !action) return bad(req, "expected mac and action");
    bool review = !strcmp(action, "review");
    if (!review && strcmp(action, "forget") != 0) return bad(req, "action must be review or forget");
    if (review && !valid_name(name)) return bad(req, "name: up to 16 letters, digits, spaces or - _ . '");
    sn_lock();
    sn_devices_t *d = &sn_store()->devices;
    int i = sn_dev_find(d, mac);
    esp_err_t err = ESP_ERR_NOT_FOUND;
    if (i >= 0) {
        if (review) {
            d->id[i].state = SN_DEV_KNOWN;
            strlcpy(d->id[i].name, name, sizeof(d->id[i].name));
        } else {
            memset(&d->id[i], 0, sizeof(d->id[i]));
            memset(&d->live[i], 0, sizeof(d->live[i]));
        }
        err = sn_store_save_devices();
    }
    sn_unlock();
    return err == ESP_ERR_NOT_FOUND ? fail(req, "404 Not Found", "unknown device") : saved(req, err);
}

static esp_err_t h_ap(httpd_req_t *req, const cJSON *j)
{
    uint8_t mac[6];
    const cJSON *trust = cJSON_GetObjectItemCaseSensitive(j, "trusted");
    if (!sn_parse_mac(str(j, "bssid"), mac) || !cJSON_IsBool(trust)) return bad(req, "expected bssid and trusted");
    esp_err_t err = ESP_ERR_NOT_FOUND;
    sn_lock();
    for (int i = 0; i < SN_MAX_APS; i++) {
        sn_ap_t *a = &sn_store()->aps[i];
        if (a->used && memcmp(a->bssid, mac, 6) == 0) {
            a->trusted = cJSON_IsTrue(trust);
            err = sn_store_save_aps();
        }
    }
    sn_unlock();
    return err == ESP_ERR_NOT_FOUND ? fail(req, "404 Not Found", "unknown access point") : saved(req, err);
}

static esp_err_t h_alerts(httpd_req_t *req, const cJSON *j)
{
    const char *url = str(j, "url");
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(j, "test"))) {
        if (!sn_store()->alert_url[0]) return bad(req, "no address configured");
        sn_alert_test();
        return ok(req);
    }
    if (!url || (url[0] && !sn_alert_url_valid(url))) return bad(req, "expected an https:// address");
    esp_err_t err = sn_alert_set_url(url);
    if (err == ESP_OK) {
        sn_event(SN_Q_DEVICE, SN_INFO, "settings", url[0] ? "Push notification address changed" : "Push notifications turned off");
    }
    return saved(req, err);
}

static esp_err_t h_honeypot(httpd_req_t *req, const cJSON *j)
{
    const char *ports = str(j, "ports");
    if (!ports || strlen(ports) >= SN_PORTS_TEXT || !sn_guard_set_ports(ports)) {
        return bad(req, "ports: up to 4 numbers such as 22, 23 (not 80)");
    }
    esp_err_t err = sn_store_save_ports(ports);
    if (err == ESP_OK) {
        sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "settings", "Honeypot ports changed to: %s", ports[0] ? ports : "off");
    }
    return saved(req, err);
}

static esp_err_t h_mcp_token(httpd_req_t *req, const cJSON *j)
{
    const cJSON *on = cJSON_GetObjectItemCaseSensitive(j, "enabled");
    if (!cJSON_IsBool(on)) return bad(req, "expected enabled");
    if (cJSON_IsFalse(on)) {
        esp_err_t err = sn_store_save_token(NULL);
        if (err == ESP_OK) {
            sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "settings", "AI access turned off");
        }
        return saved(req, err);
    }
    char tok[SN_TOKEN_HEX + 1], body[SN_TOKEN_HEX + 16];
    esp_err_t err = sn_auth_new_mcp_token(tok);
    if (err != ESP_OK) return saved(req, err);
    sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "settings", "New AI access token created (read-only)");
    snprintf(body, sizeof(body), "{\"token\":\"%s\"}", tok);
    return reply(req, "200 OK", body);
}

static esp_err_t h_reboot(httpd_req_t *req, const cJSON *j)
{
    sn_store_save_devices();
    xTaskCreate(restart_task, "restart", 2048, NULL, 5, NULL);
    return ok(req);
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------
static const char *header(httpd_req_t *req, const char *name, char *buf, size_t len)
{
    return httpd_req_get_hdr_value_str(req, name, buf, len) == ESP_ERR_NOT_FOUND ? NULL : buf;
}

static esp_err_t h_mcp(httpd_req_t *req)
{
    char auth[SN_TOKEN_HEX + 16] = "", version[24] = "", method[48] = "", name[48] = "";
    if (!begin(req)) return ESP_FAIL;
    // MCP clients are programs; a browser sending Origin means some website is trying to reach in.
    if (httpd_req_get_hdr_value_len(req, "Origin") > 0) {
        return fail(req, "403 Forbidden", "requests from web pages are not allowed");
    }
    header(req, "Authorization", auth, sizeof(auth));
    if (s_setup_mode || strncasecmp(auth, "Bearer ", 7) != 0 || !sn_auth_mcp_token_valid(auth + 7)) {
        if (!s_setup_mode && auth[0]) {
            refused(req, SN_WARNING, "AI access with a wrong token");
        }
        httpd_resp_set_hdr(req, "WWW-Authenticate", "Bearer");
        return fail(req, "401 Unauthorized", "valid access token required");
    }
    if (req->method != HTTP_POST) {
        httpd_resp_set_hdr(req, "Allow", "POST");
        return fail(req, "405 Method Not Allowed", "use POST");
    }
    char *body = read_body(req);
    if (!body) {
        return bad(req, "expected a JSON body of at most 2048 bytes");
    }
    sn_mcp_headers_t h = {
        .version = header(req, "MCP-Protocol-Version", version, sizeof(version)),
        .method = header(req, "Mcp-Method", method, sizeof(method)),
        .name = header(req, "Mcp-Name", name, sizeof(name)),
    };
    char *out;
    int status = sn_mcp_handle(body, &h, sn_report_run, &out);
    free(body);
    if (status == 202) {
        httpd_resp_set_status(req, "202 Accepted");
        return httpd_resp_send(req, NULL, 0);
    }
    if (!out) {
        return fail(req, "500 Internal Server Error", "out of memory");
    }
    esp_err_t err = reply(req, status == 200 ? "200 OK" : status == 404 ? "404 Not Found" : "400 Bad Request", out);
    free(out);
    return err;
}

// ---------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------
typedef struct {
    const char *uri;
    esp_err_t (*fn)(httpd_req_t *, const cJSON *);
    enum { SETUP_ONLY, PUBLIC, ADMIN } access;
} action_t;

static const action_t ACTIONS[] = {
    {"/api/setup", h_setup, SETUP_ONLY},   {"/api/login", h_login, PUBLIC},       {"/api/logout", h_logout, PUBLIC},
    {"/api/password", h_password, ADMIN},  {"/api/device", h_device, ADMIN},      {"/api/ap", h_ap, ADMIN},
    {"/api/alerts", h_alerts, ADMIN},      {"/api/honeypot", h_honeypot, ADMIN},  {"/api/mcp-token", h_mcp_token, ADMIN},
    {"/api/reboot", h_reboot, ADMIN},
};

// Every action passes here: access is decided before the body is read.
static esp_err_t h_action(httpd_req_t *req)
{
    const action_t *a = req->user_ctx;
    char tok[SN_TOKEN_HEX + 1];
    if (!begin(req)) return ESP_FAIL;
    if (s_setup_mode != (a->access == SETUP_ONLY)) {
        return fail(req, "403 Forbidden", s_setup_mode ? "finish setup first" : "already set up");
    }
    if (a->access == ADMIN && !session(req, tok)) {
        return fail(req, "401 Unauthorized", "login required");
    }
    char *body = read_body(req);
    cJSON *j = body ? cJSON_Parse(body) : NULL;
    free(body);
    esp_err_t err = cJSON_IsObject(j) ? a->fn(req, j) : bad(req, "expected a JSON object");
    cJSON_Delete(j);
    return err;
}

esp_err_t sn_web_start(bool setup_mode)
{
    s_setup_mode = setup_mode;
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 16;
    cfg.stack_size = 8192;
    cfg.lru_purge_enable = true;
    cfg.max_open_sockets = 5;
    cfg.open_fn = on_open;
    httpd_handle_t srv = NULL;
    esp_err_t err = httpd_start(&srv, &cfg);
    const httpd_uri_t fixed[] = {
        {.uri = "/", .method = HTTP_GET, .handler = h_index},
        {.uri = "/api/state", .method = HTTP_GET, .handler = h_state},
        {.uri = "/mcp", .method = HTTP_POST, .handler = h_mcp},
        {.uri = "/mcp", .method = HTTP_GET, .handler = h_mcp},
        {.uri = "/mcp", .method = HTTP_DELETE, .handler = h_mcp},
    };
    for (size_t i = 0; err == ESP_OK && i < sizeof(fixed) / sizeof(fixed[0]); i++) {
        err = httpd_register_uri_handler(srv, &fixed[i]);
    }
    for (size_t i = 0; err == ESP_OK && i < sizeof(ACTIONS) / sizeof(ACTIONS[0]); i++) {
        httpd_uri_t u = {.uri = ACTIONS[i].uri, .method = HTTP_POST, .handler = h_action, .user_ctx = (void *)&ACTIONS[i]};
        err = httpd_register_uri_handler(srv, &u);
    }
    return err;
}
