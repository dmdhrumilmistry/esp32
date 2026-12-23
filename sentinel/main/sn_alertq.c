#include "sn_alertq.h"

#include <stdio.h>
#include <string.h>

void sn_alertq_add(sn_alertq_t *a, int q, const char *line, uint32_t now)
{
    size_t have = strlen(a->q[q].text), n = strlen(line);
    if (!have && !a->q[q].dropped) {
        a->q[q].first = now;
    }
    if (have + n + 2 > SN_ALERT_TEXT) {
        a->q[q].dropped++;
        return;
    }
    if (have) {
        a->q[q].text[have++] = '\n';
    }
    memcpy(a->q[q].text + have, line, n + 1);
}

bool sn_alertq_flush(sn_alertq_t *a, int q, char *out, size_t out_len)
{
    if (!a->q[q].text[0] && !a->q[q].dropped) {
        return false;
    }
    if (a->q[q].dropped) {
        snprintf(out, out_len, "%s\n(+%lu more, see the event log)", a->q[q].text, (unsigned long)a->q[q].dropped);
    } else {
        snprintf(out, out_len, "%s", a->q[q].text);
    }
    a->q[q].text[0] = '\0';
    a->q[q].dropped = 0;
    return true;
}

int sn_alertq_take(sn_alertq_t *a, uint32_t now, char *out, size_t out_len)
{
    for (int i = 0; i < SN_Q_COUNT; i++) {
        uint32_t periods = (now - a->q[i].refill_at) / SN_ALERT_REFILL_S;
        if (a->q[i].used == 0) {
            a->q[i].refill_at = now;
        } else if (periods) {
            a->q[i].used -= periods < a->q[i].used ? periods : a->q[i].used;
            a->q[i].refill_at += periods * SN_ALERT_REFILL_S;
        }
        if ((!a->q[i].text[0] && !a->q[i].dropped) || now - a->q[i].first < SN_ALERT_SETTLE_S ||
            a->q[i].used >= SN_ALERT_BURST) {
            continue;
        }
        sn_alertq_flush(a, i, out, out_len);
        a->q[i].used++;
        return i;
    }
    return -1;
}

static size_t host_len(const char *url) { return strcspn(url + 8, "/:?#"); }

bool sn_alert_url_valid(const char *url)
{
    if (!url || strncmp(url, "https://", 8) != 0 || strlen(url) >= SN_ALERT_URL) {
        return false;
    }
    for (const char *p = url; *p; p++) {
        if (*p <= 0x20 || *p >= 0x7F || strchr("\"'<>\\@", *p)) {
            return false;
        }
    }
    size_t n = host_len(url);
    return n >= 3 && n < 64 && url[8] != '.' && memchr(url + 8, '.', n) != NULL;
}

static bool host_is(const char *url, const char *host)
{
    return host_len(url) == strlen(host) && strncmp(url + 8, host, strlen(host)) == 0;
}

sn_alert_fmt_t sn_alert_format(const char *url)
{
    if (host_is(url, "hooks.slack.com")) return SN_FMT_SLACK;
    if (host_is(url, "discord.com") || host_is(url, "discordapp.com")) return SN_FMT_DISCORD;
    return SN_FMT_TEXT;
}

bool sn_alert_body(sn_alert_fmt_t fmt, const char *text, char *out, size_t out_len)
{
    if (fmt == SN_FMT_TEXT) {
        return (size_t)snprintf(out, out_len, "%s", text) < out_len;
    }
    size_t o = (size_t)snprintf(out, out_len, "{\"%s\":\"", fmt == SN_FMT_SLACK ? "text" : "content");
    for (const char *p = text; *p; p++) {
        char esc[7];
        unsigned char c = (unsigned char)*p;
        if (c == '\n') strcpy(esc, "\\n");
        else if (c == '"' || c == '\\') snprintf(esc, sizeof(esc), "\\%c", c);
        else if (c < 0x20) snprintf(esc, sizeof(esc), "\\u%04x", c);
        else snprintf(esc, sizeof(esc), "%c", c);
        size_t n = strlen(esc);
        if (o + n + 3 > out_len) {
            return false;
        }
        memcpy(out + o, esc, n);
        o += n;
    }
    memcpy(out + o, "\"}", 3);
    return true;
}

void sn_alert_host(const char *url, char *out, size_t out_len)
{
    out[0] = '\0';
    if (sn_alert_url_valid(url)) {
        snprintf(out, out_len, "%.*s", (int)host_len(url), url + 8);
    }
}
