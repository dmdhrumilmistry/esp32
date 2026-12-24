#include "gk_web.h"

#include <stdlib.h>
#include <string.h>
#include "esp_http_server.h"
#include "gk_ask.h"
#include "gk_key.h"
#include "gk_text.h"

extern const char page_start[] asm("_binary_index_html_start");

static esp_err_t reply(httpd_req_t *req, const char *status, const char *json)
{
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_sendstr(req, json);
}

static esp_err_t reply_free(httpd_req_t *req, char *json)
{
    esp_err_t err = json ? reply(req, "200 OK", json) : reply(req, "500 Internal Server Error", "{\"error\":\"out of memory\"}");
    free(json);
    return err;
}

static bool header_is(httpd_req_t *req, const char *name, const char *want)
{
    char v[64] = "";
    return httpd_req_get_hdr_value_str(req, name, v, sizeof(v)) == ESP_OK && gk_same(v, want);
}

static esp_err_t h_page(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Content-Security-Policy",
                       "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
                       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    return httpd_resp_sendstr(req, page_start);
}

static esp_err_t h_current(httpd_req_t *req)
{
    if (!header_is(req, "X-View", gk_config()->view)) {
        return reply(req, "401 Unauthorized", "{\"error\":\"wrong view key\"}");
    }
    return reply_free(req, gk_ask_current());
}

static bool may_ask(httpd_req_t *req) { return header_is(req, "X-Token", gk_config()->token); }

// Closing a connection with unread data resets it, and the client may never see the answer. So read a reasonable
// amount of the request before refusing it.
static esp_err_t refuse(httpd_req_t *req, const char *status, const char *json)
{
    char buf[256];
    for (int i = 0; i < 64 && httpd_req_recv(req, buf, sizeof(buf)) > 0; i++) {
    }
    reply(req, status, json);
    return ESP_FAIL; // closes the connection
}

static esp_err_t h_ask(httpd_req_t *req)
{
    char nonce[GK_NONCE_LEN + 1] = "", timeout[8] = "";
    if (!may_ask(req)) {
        return refuse(req, "401 Unauthorized", "{\"error\":\"wrong token\"}");
    }
    httpd_req_get_hdr_value_str(req, "X-Nonce", nonce, sizeof(nonce));
    httpd_req_get_hdr_value_str(req, "X-Timeout", timeout, sizeof(timeout));
    int seconds = atoi(timeout);
    if (!gk_is_nonce(nonce) || seconds < GK_MIN_TIMEOUT_S || seconds > GK_MAX_TIMEOUT_S || req->content_len == 0 ||
        req->content_len > GK_MAX_TEXT) {
        return refuse(req, "400 Bad Request", "{\"error\":\"bad nonce, timeout or length\"}");
    }
    char *text = malloc(req->content_len + 1);
    if (!text) {
        return refuse(req, "500 Internal Server Error", "{\"error\":\"out of memory\"}");
    }
    size_t got = 0;
    while (got < req->content_len) {
        int n = httpd_req_recv(req, text + got, req->content_len - got);
        if (n <= 0) {
            free(text);
            return ESP_FAIL;
        }
        got += n;
    }
    text[got] = '\0';
    esp_err_t err = strlen(text) == got ? gk_ask_start(nonce, text, seconds) : ESP_ERR_INVALID_ARG; // NUL would hide the rest
    free(text);
    return err == ESP_OK                  ? reply(req, "200 OK", "{\"state\":\"waiting\"}")
           : err == ESP_ERR_INVALID_STATE ? reply(req, "409 Conflict", "{\"error\":\"another request is waiting\"}")
                                          : reply(req, "400 Bad Request", "{\"error\":\"bad text\"}");
}

static esp_err_t h_result(httpd_req_t *req)
{
    char nonce[GK_NONCE_LEN + 1] = "";
    if (!may_ask(req)) {
        return reply(req, "401 Unauthorized", "{\"error\":\"wrong token\"}");
    }
    httpd_req_get_hdr_value_str(req, "X-Nonce", nonce, sizeof(nonce));
    return reply_free(req, gk_ask_result(gk_is_nonce(nonce) ? nonce : "-"));
}

esp_err_t gk_web_start(void)
{
    static const httpd_uri_t uris[] = {{.uri = "/", .method = HTTP_GET, .handler = h_page},
                                       {.uri = "/current", .method = HTTP_GET, .handler = h_current},
                                       {.uri = "/ask", .method = HTTP_POST, .handler = h_ask},
                                       {.uri = "/result", .method = HTTP_GET, .handler = h_result}};
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.stack_size = 6144;
    cfg.lru_purge_enable = true;
    httpd_handle_t h;
    esp_err_t err = httpd_start(&h, &cfg);
    for (size_t i = 0; err == ESP_OK && i < sizeof(uris) / sizeof(uris[0]); i++) {
        err = httpd_register_uri_handler(h, &uris[i]);
    }
    return err;
}
