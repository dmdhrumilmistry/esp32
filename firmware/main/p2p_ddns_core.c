#include "p2p_ddns_core.h"

#include <stdio.h>
#include <string.h>

#define MIN_INTERVAL_S 60
#define MAX_BACKOFF_S 3600
#define REFRESH_S (24 * 3600)

bool p2p_ddns_valid_host(const char *s)
{
    size_t n = strlen(s), label = 0;
    bool dot = false, letter = false; // letter: in the last label
    if (n == 0 || n >= P2P_DDNS_HOST_LEN) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '.') {
            if (label == 0 || s[i - 1] == '-') return false;
            label = 0;
            dot = true;
            letter = false;
            continue;
        }
        bool alpha = c >= 'a' && c <= 'z';
        if (!alpha && !(c >= '0' && c <= '9') && !(c == '-' && label > 0)) {
            return false;
        }
        letter |= alpha;
        label++;
    }
    return dot && letter && label > 0 && s[n - 1] != '-';
}

bool p2p_ddns_valid_token(const char *s)
{
    size_t n = strlen(s);
    if (n < 8 || n >= P2P_DDNS_TOKEN_LEN) {
        return false;
    }
    for (; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

bool p2p_ddns_query(char *out, size_t len, const char *host, const char *token, const p2p_ddns_addr_t *a)
{
    int n = snprintf(out, len, "hostname=%s&token=%s&ipv4=%s%s%s", host, token, a->ip4[0] ? a->ip4 : "-",
                     a->ip6[0] ? "&ipv6=" : "", a->ip6);
    return n > 0 && (size_t)n < len;
}

p2p_ddns_result_t p2p_ddns_result(int http_status)
{
    if (http_status >= 200 && http_status < 300) {
        return P2P_DDNS_OK;
    }
    if (http_status >= 400 && http_status < 500 && http_status != 408 && http_status != 429) {
        return P2P_DDNS_REFUSED;
    }
    return P2P_DDNS_RETRY;
}

bool p2p_ddns_current(const p2p_ddns_sched_t *s, const p2p_ddns_addr_t *a)
{
    return s->published && !strcmp(s->sent.ip4, a->ip4) && !strcmp(s->sent.ip6, a->ip6);
}

bool p2p_ddns_due(const p2p_ddns_sched_t *s, int64_t now_s, const p2p_ddns_addr_t *a)
{
    if ((!a->ip4[0] && !a->ip6[0]) || now_s < s->next_s) {
        return false; // offline for a moment: keep the last address instead of publishing none
    }
    return !p2p_ddns_current(s, a) || now_s >= s->refresh_s;
}

void p2p_ddns_done(p2p_ddns_sched_t *s, int64_t now_s, const p2p_ddns_addr_t *a, p2p_ddns_result_t r, uint32_t rnd)
{
    s->last = r;
    if (r == P2P_DDNS_OK) {
        s->sent = *a;
        s->published = true;
        s->failures = 0;
        s->next_s = now_s + MIN_INTERVAL_S;
        s->refresh_s = now_s + REFRESH_S + rnd % 3600;
        return;
    }
    int64_t wait = MAX_BACKOFF_S;
    if (r == P2P_DDNS_RETRY && s->failures < 6) {
        wait = (int64_t)MIN_INTERVAL_S << s->failures;
        if (wait > MAX_BACKOFF_S) wait = MAX_BACKOFF_S;
    }
    if (s->failures < 255) {
        s->failures++;
    }
    s->next_s = now_s + wait + rnd % (wait / 4 + 1); // spread: many devices fail at the same moment
}
