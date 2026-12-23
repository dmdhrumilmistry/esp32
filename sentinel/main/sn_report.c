#include "sn_report.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "sdkconfig.h"

#include "sn_alert.h"
#include "sn_guard.h"
#include "sn_log.h"
#include "sn_store.h"

// Growing string. Built by hand rather than with cJSON, whose tree would need several times the memory.
typedef struct {
    char *s;
    size_t len, cap;
    bool failed;
} text_t;

static void add(text_t *t, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void add(text_t *t, const char *fmt, ...)
{
    for (int pass = 0; pass < 2 && !t->failed; pass++) {
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(t->s ? t->s + t->len : NULL, t->cap - t->len, fmt, ap);
        va_end(ap);
        if (n >= 0 && t->len + n < t->cap) {
            t->len += n;
            return;
        }
        size_t cap = t->len + n + 512;
        char *s = realloc(t->s, cap);
        if (!s) {
            t->failed = true;
            return;
        }
        t->s = s;
        t->cap = cap;
    }
}

// Quoted JSON string. Input is already limited to printable ASCII (see sn_sanitize()).
static void add_str(text_t *t, const char *s)
{
    char q[2 * SN_LOG_MSG + 1];
    size_t o = 0;
    for (; *s && o + 2 < sizeof(q); s++) {
        if (*s == '"' || *s == '\\') q[o++] = '\\';
        q[o++] = *s;
    }
    q[o] = '\0';
    add(t, "\"%s\"", q);
}

static char *finish(text_t *t)
{
    if (t->failed) {
        free(t->s);
        return NULL;
    }
    return t->s;
}

static const char *yes(bool b) { return b ? "true" : "false"; }
static uint32_t online_window(void) { return 2 * CONFIG_SENTINEL_SCAN_S + 60; }

static bool online(const sn_dev_live_t *l) { return l->ip && sn_uptime() - l->last_seen < online_window(); }

char *sn_report_status(void)
{
    text_t t = {0};
    sn_net_info_t net;
    sn_guard_status_t g;
    uint32_t ev[3];
    char ip[16], gw[16], host[64], push[48], ports[SN_PORTS_TEXT], ssid[33];
    sn_net_info(&net);
    sn_guard_status(&g);
    sn_log_counts(ev);
    sn_alert_status(push, sizeof(push));
    sn_format_ip(net.ip, ip);
    sn_format_ip(net.gw, gw);
    sn_lock();
    const sn_store_t *st = sn_store();
    int on = 0, known = sn_dev_count(&st->devices, SN_DEV_KNOWN), fresh = sn_dev_count(&st->devices, SN_DEV_NEW);
    for (int i = 0; i < SN_MAX_DEVICES; i++) {
        on += st->devices.id[i].state != SN_DEV_FREE && online(&st->devices.live[i]);
    }
    sn_alert_host(st->alert_url, host, sizeof(host));
    strcpy(ports, st->ports);
    bool encrypted = st->wifi_pass[0] != '\0';
    sn_sanitize((const uint8_t *)st->ssid, strlen(st->ssid), ssid, sizeof(ssid));
    sn_unlock();

    time_t now = time(NULL);
    add(&t, "{\"uptime_s\":%lu,\"unix_time\":%lld,\"network\":{\"ssid\":", (unsigned long)sn_uptime(),
        now > 1700000000 ? (long long)now : 0LL);
    add_str(&t, ssid);
    add(&t, ",\"encrypted\":%s", yes(encrypted));
    add(&t, ",\"ip\":\"%s\",\"router\":\"%s\"},", ip, gw);
    add(&t, "\"sensors\":{\"wifi_monitor\":%s,\"lan_watch\":%s,\"honeypot_ports\":\"%s\",\"learning_left_s\":%d},",
        yes(g.wifi_monitor), yes(g.lan_watch), ports, g.learning_left_s);
    add(&t, "\"devices\":{\"online\":%d,\"reviewed\":%d,\"unreviewed\":%d,\"capacity\":%d},", on, known, fresh,
        SN_MAX_DEVICES);
    add(&t, "\"events_since_boot\":{\"info\":%lu,\"warning\":%lu,\"alert\":%lu},", (unsigned long)ev[0],
        (unsigned long)ev[1], (unsigned long)ev[2]);
    add(&t, "\"push_notifications\":{\"service\":");
    add_str(&t, host);
    add(&t, ",\"last_result\":");
    add_str(&t, push);
    add(&t, "}}");
    return finish(&t);
}

char *sn_report_events(int limit, int min_severity)
{
    static const char *const SEVERITY[] = {"info", "warning", "alert"};
    text_t t = {0};
    sn_log_entry_t e;
    uint32_t before = UINT32_MAX;
    add(&t, "{\"events\":[");
    for (int i = 0; i < limit && sn_log_next(&before, min_severity, &e); i++) {
        add(&t, "%s{\"unix_time\":%lld,\"uptime_s\":%lu,\"severity\":\"%s\",\"kind\":\"%s\",\"message\":", i ? "," : "",
            (long long)e.t, (unsigned long)e.up, SEVERITY[e.severity], e.kind);
        add_str(&t, e.msg);
        add(&t, "}");
    }
    add(&t, "]}");
    return finish(&t);
}

char *sn_report_devices(bool unreviewed_only)
{
    text_t t = {0};
    int n = 0;
    add(&t, "{\"devices\":[");
    for (int i = 0; i < SN_MAX_DEVICES; i++) {
        sn_lock(); // per entry: formatting may have to wait for memory
        sn_dev_id_t id = sn_store()->devices.id[i];
        sn_dev_live_t live = sn_store()->devices.live[i];
        sn_unlock();
        if (id.state == SN_DEV_FREE || (unreviewed_only && id.state != SN_DEV_NEW)) {
            continue;
        }
        char mac[18], ip[16] = "";
        sn_format_mac(id.mac, mac);
        if (live.ip) {
            sn_format_ip(live.ip, ip);
        }
        add(&t, "%s{\"mac\":\"%s\",\"name\":", n++ ? "," : "", mac);
        add_str(&t, id.name);
        add(&t, ",\"ip\":\"%s\",\"online\":%s,\"reviewed\":%s,\"random_mac\":%s,\"last_seen_s_ago\":%ld}", ip,
            yes(online(&live)), yes(id.state == SN_DEV_KNOWN), yes(sn_mac_is_random(id.mac)),
            live.ip ? (long)(sn_uptime() - live.last_seen) : -1L);
    }
    add(&t, "]}");
    return finish(&t);
}

char *sn_report_networks(void)
{
    text_t t = {0};
    sn_wifi_net_t *nets = malloc(sizeof(*nets) * SN_MAX_NETS);
    if (!nets) {
        return NULL;
    }
    int n = sn_guard_networks(nets);
    add(&t, "{\"networks\":[");
    for (int i = 0; i < n; i++) {
        char mac[18];
        bool trusted = false;
        sn_format_mac(nets[i].bssid, mac);
        add(&t, "%s{\"ssid\":", i ? "," : "");
        add_str(&t, nets[i].ssid);
        add(&t, ",\"bssid\":\"%s\",\"signal_dbm\":%d,\"channel\":%u,\"encrypted\":%s,\"own_network\":%s", mac,
            nets[i].rssi, nets[i].channel, yes(!nets[i].open), yes(nets[i].own));
        if (nets[i].own) {
            sn_lock();
            for (int k = 0; k < SN_MAX_APS; k++) {
                const sn_ap_t *a = &sn_store()->aps[k];
                trusted |= a->used && a->trusted && memcmp(a->bssid, nets[i].bssid, 6) == 0;
            }
            trusted &= !(nets[i].open && sn_store()->wifi_pass[0]);
            sn_unlock();
            add(&t, ",\"trusted\":%s", yes(trusted));
        }
        add(&t, "}");
    }
    add(&t, "]}");
    free(nets);
    return finish(&t);
}

char *sn_report_run(sn_mcp_tool_t tool, const sn_mcp_args_t *a)
{
    switch (tool) {
    case SN_TOOL_STATUS: return sn_report_status();
    case SN_TOOL_EVENTS: return sn_report_events(a->limit, a->min_severity);
    case SN_TOOL_DEVICES: return sn_report_devices(a->unreviewed_only);
    case SN_TOOL_APS: return sn_report_networks();
    default: return NULL;
    }
}
