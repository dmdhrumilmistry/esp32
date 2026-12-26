#include "p2p_ddns_core.h"

#include <stdio.h>
#include <string.h>

#define MIN_INTERVAL_S 60
#define MAX_BACKOFF_S 3600
#define LATER_S (30 * 60)            // DynDNS2 asks for this after "911"
#define REFUSED_S (24 * 3600)        // DynDNS2 asks clients to stop; once a day still recovers unattended
#define REFRESH_S (25 * 24 * 3600)   // services dislike updates without a change, but drop names unused for a month

static bool lower_alnum(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }

// Lower-case DNS name with at least two labels, not an IP address. Returns its length, 0 if invalid.
static size_t dns_name(const char *s, size_t n)
{
    size_t label = 0;
    bool dot = false, letter = false; // letter: in the last label
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '.') {
            if (label == 0 || s[i - 1] == '-') return 0;
            label = 0;
            dot = true;
            letter = false;
            continue;
        }
        if (!lower_alnum(c) && !(c == '-' && label > 0)) {
            return 0;
        }
        letter |= c >= 'a' && c <= 'z';
        label++;
    }
    return dot && letter && label > 0 && s[n - 1] != '-' ? n : 0;
}

static bool printable(const char *s)
{
    for (; *s; s++) {
        if (*s < 0x20 || *s > 0x7e) return false;
    }
    return true;
}

typedef enum { VAR_BAD, VAR_HOST, VAR_LABEL, VAR_TOKEN, VAR_IP4, VAR_IP6, VAR_IPS } var_t;

// s points at '{'. *end: behind '}'. fallback: text after '|', NULL if there is none.
static var_t placeholder(const char *s, const char **end, const char **fallback, size_t *fallback_len)
{
    static const struct { const char *name; var_t var; } vars[] = {
        {"host", VAR_HOST}, {"label", VAR_LABEL}, {"token", VAR_TOKEN}, {"ipv4", VAR_IP4}, {"ipv6", VAR_IP6}, {"ips", VAR_IPS}};
    const char *close = strchr(s, '}'), *name = s + 1;
    if (!close) {
        return VAR_BAD;
    }
    const char *bar = memchr(name, '|', close - name);
    size_t n = (bar ? bar : close) - name;
    *end = close + 1;
    *fallback = bar ? bar + 1 : NULL;
    *fallback_len = bar ? (size_t)(close - bar - 1) : 0;
    for (size_t i = 0; i < *fallback_len; i++) {
        char c = (*fallback)[i];
        if (!lower_alnum(c) && !strchr(".:-", c)) return VAR_BAD;
    }
    for (size_t i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
        if (strlen(vars[i].name) == n && !memcmp(vars[i].name, name, n)) {
            return bar && vars[i].var < VAR_IP4 ? VAR_BAD : vars[i].var;
        }
    }
    return VAR_BAD;
}

const char *p2p_ddns_check(const p2p_ddns_cfg_t *c, bool allow_http)
{
    if (!dns_name(c->host, strlen(c->host))) {
        return "the name must look like myhome.example.org (lower case)";
    }
    if (!c->secret[0] || !printable(c->secret)) {
        return "enter the password or token of the DNS service";
    }
    if (!printable(c->user) || strchr(c->user, ':')) {
        return "the user name has characters that don't work";
    }
    const char *u = c->url;
    if (!strncmp(u, "https://", 8)) u += 8;
    else if (allow_http && !strncmp(u, "http://", 7)) u += 7;
    else return "the update URL must start with https://";
    // Nothing but a server name and port before the path: no user name, and no placeholder that could move it.
    size_t n = strspn(u, "abcdefghijklmnopqrstuvwxyz0123456789.-");
    if (!n || (!allow_http && !dns_name(u, n))) {
        return "the update URL needs a server name (lower case)";
    }
    u += n;
    if (*u == ':') {
        size_t digits = strspn(u + 1, "0123456789");
        if (!digits || digits > 5) return "the update URL has a bad port";
        u += 1 + digits;
    }
    if (*u != '/') {
        return "the update URL needs a path after the server name";
    }
    bool address = false, secret = false;
    while (*u) {
        if (*u == '{') {
            const char *end, *fallback;
            size_t len;
            var_t v = placeholder(u, &end, &fallback, &len);
            if (v == VAR_BAD) {
                return "unknown placeholder in the update URL (use {host} {label} {token} {ipv4} {ipv6} {ips})";
            }
            address |= v >= VAR_IP4;
            secret |= v == VAR_TOKEN;
            u = end;
        } else if (*u <= 0x20 || *u > 0x7e || strchr("\"<>\\^`|}#", *u)) {
            return "the update URL has characters that don't work";
        } else {
            u++;
        }
    }
    if (!address) {
        return "the update URL must contain {ipv4}, {ipv6} or {ips}";
    }
    if (!secret && !c->user[0]) {
        return "enter a user name, or put {token} into the update URL";
    }
    return NULL;
}

typedef struct {
    char *out;
    size_t len, n;
    bool full;
} buf_t;

static void put(buf_t *b, char c)
{
    if (b->n + 1 < b->len) b->out[b->n++] = c;
    else b->full = true;
}

static void put_encoded(buf_t *b, const char *s, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (lower_alnum(c) || (c >= 'A' && c <= 'Z') || strchr("-._~:,", c)) {
            put(b, c);
        } else {
            put(b, '%');
            put(b, hex[(uint8_t)c >> 4]);
            put(b, hex[(uint8_t)c & 15]);
        }
    }
}

bool p2p_ddns_request(char *out, size_t len, const p2p_ddns_cfg_t *c, const p2p_ddns_addr_t *a)
{
    buf_t b = {.out = out, .len = len};
    char ips[sizeof(a->ip4) + sizeof(a->ip6)];
    snprintf(ips, sizeof(ips), "%s%s%s", a->ip4, a->ip4[0] && a->ip6[0] ? "," : "", a->ip6);
    size_t param = 0;   // where the current query parameter starts in out, 0 = not in the query
    bool drop = false;  // it has no value
    for (const char *u = c->url;;) {
        if (*u == '{') {
            const char *end, *fallback, *v = "";
            size_t fallback_len;
            switch (placeholder(u, &end, &fallback, &fallback_len)) {
            case VAR_BAD: return false;
            case VAR_HOST: v = c->host; break;
            case VAR_LABEL: v = c->host; break;
            case VAR_TOKEN: v = c->secret; break;
            case VAR_IP4: v = a->ip4; break;
            case VAR_IP6: v = a->ip6; break;
            case VAR_IPS: v = ips; break;
            }
            size_t n = !strncmp(u, "{label", 6) ? strcspn(v, ".") : strlen(v);
            if (n) put_encoded(&b, v, n);
            else if (fallback) put_encoded(&b, fallback, fallback_len);
            else drop = true;
            u = end;
            continue;
        }
        if ((*u == '&' || *u == '\0') && param && drop) {
            b.n = param; // take back what was written of it; its separator stays for the next one
            drop = false;
            if (*u == '&') {
                u++;
                continue;
            }
            b.n--; // last one: its separator goes as well
        }
        if (*u == '\0') {
            break;
        }
        put(&b, *u);
        if (*u == '&' || (*u == '?' && !param)) {
            param = b.n;
            drop = false;
        }
        u++;
    }
    out[b.n] = '\0';
    return !b.full;
}

p2p_ddns_result_t p2p_ddns_result(int http_status, const char *reply)
{
    if (http_status <= 0) {
        return P2P_DDNS_NO_ANSWER;
    }
    if (http_status == 408 || http_status == 429 || http_status >= 500) {
        return P2P_DDNS_LATER;
    }
    if (http_status < 200 || http_status >= 300) {
        return P2P_DDNS_REFUSED; // includes redirects, which aren't followed
    }
    // DynDNS2 reports errors with status 200, and so does DuckDNS ("KO").
    static const char *const later[] = {"911", "dnserr", "servererror"};
    static const char *const refused[] = {"badauth", "!donator", "!yours", "notfqdn", "nohost", "numhost", "abuse", "badagent", "badsys",
                                          "unknown", "KO", "good 127.0.0.1"};
    for (size_t i = 0; i < sizeof(later) / sizeof(later[0]); i++) {
        if (!strncmp(reply, later[i], strlen(later[i]))) return P2P_DDNS_LATER;
    }
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        if (!strncmp(reply, refused[i], strlen(refused[i]))) return P2P_DDNS_REFUSED;
    }
    return P2P_DDNS_OK;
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
    int64_t wait = r == P2P_DDNS_REFUSED ? REFUSED_S : r == P2P_DDNS_LATER ? LATER_S : MAX_BACKOFF_S;
    if (r == P2P_DDNS_NO_ANSWER && s->failures < 6) {
        wait = (int64_t)MIN_INTERVAL_S << s->failures;
        if (wait > MAX_BACKOFF_S) wait = MAX_BACKOFF_S;
    }
    if (s->failures < 255) {
        s->failures++;
    }
    s->next_s = now_s + wait + rnd % (wait / 4 + 1); // spread: many devices fail at the same moment
}
