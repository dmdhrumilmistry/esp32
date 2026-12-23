#include "sn_detect.h"

#include <stdlib.h>
#include <string.h>

bool sn_mute_hit(sn_mute_t *m, uint64_t key, uint32_t now, uint32_t window, uint32_t *repeats)
{
    int slot = 0;
    *repeats = 0;
    for (int i = 0; i < SN_MUTE_SLOTS; i++) {
        if (m->s[i].key == key) {
            if (now - m->s[i].since < window) {
                m->s[i].repeats++;
                return false;
            }
            *repeats = m->s[i].repeats;
            slot = i;
            goto report;
        }
        // Reuse a free slot, else the one reported longest ago.
        if (m->s[slot].key && (!m->s[i].key || now - m->s[i].since > now - m->s[slot].since)) {
            slot = i;
        }
    }
report:
    m->s[slot].key = key;
    m->s[slot].since = now;
    m->s[slot].repeats = 0;
    return true;
}

bool sn_rate_hit(sn_rate_t *r, uint32_t now, uint32_t window, uint32_t limit)
{
    if (r->count == 0 || now - r->start >= window) {
        r->start = now;
        r->count = 0;
    }
    if (r->count < UINT32_MAX) {
        r->count++;
    }
    return r->count == limit;
}

sn_ap_verdict_t sn_ap_check(sn_ap_t t[SN_MAX_APS], const uint8_t bssid[6], bool open, bool learning, bool *changed)
{
    *changed = false;
    if (open) {
        return SN_AP_WEAKER; // even with a trusted (cloned) BSSID, and never learned
    }
    int slot = -1;
    for (int i = 0; i < SN_MAX_APS; i++) {
        if (t[i].used && memcmp(t[i].bssid, bssid, 6) == 0) {
            if (!t[i].trusted && learning) {
                t[i].trusted = 1;
                *changed = true;
            }
            return t[i].trusted ? SN_AP_OK : SN_AP_UNKNOWN;
        }
        if (slot < 0 && !t[i].used) {
            slot = i;
        }
    }
    for (int i = 0; slot < 0 && i < SN_MAX_APS; i++) {
        if (!t[i].trusted) {
            slot = i; // table full: drop an untrusted entry, never a trusted one
        }
    }
    if (slot >= 0) {
        memcpy(t[slot].bssid, bssid, 6);
        t[slot].used = 1;
        t[slot].trusted = learning;
        *changed = true;
    }
    return learning && slot >= 0 ? SN_AP_LEARNED : SN_AP_UNKNOWN;
}

bool sn_gw_check(sn_gw_t *g, uint32_t gw_ip, uint32_t ip, const uint8_t mac[6], uint32_t now)
{
    if (!gw_ip || ip != gw_ip) {
        return false;
    }
    if (!g->known || g->ip != gw_ip) { // first sighting, or we moved to another network
        g->known = 1;
        g->ip = gw_ip;
        memcpy(g->mac, mac, 6);
        g->last_ok = now;
        return false;
    }
    if (memcmp(g->mac, mac, 6) == 0) {
        g->last_ok = now;
        return false;
    }
    memcpy(g->rival, mac, 6);
    if (now - g->last_ok > SN_GW_ADOPT_S) {
        memcpy(g->mac, mac, 6);
        g->last_ok = now;
    }
    return true;
}

int sn_parse_ports(const char *text, uint16_t reserved, uint16_t out[SN_MAX_PORTS])
{
    int n = 0;
    const char *p = text;
    while (*p == ' ') p++;
    if (!*p) {
        return 0;
    }
    for (;;) {
        while (*p == ' ') p++;
        if (*p < '0' || *p > '9' || n == SN_MAX_PORTS) {
            return -1;
        }
        char *end;
        unsigned long v = strtoul(p, &end, 10);
        if (end - p > 5 || v == 0 || v > 65535 || v == reserved) {
            return -1;
        }
        for (int i = 0; i < n; i++) {
            if (out[i] == v) return -1;
        }
        out[n++] = (uint16_t)v;
        p = end;
        while (*p == ' ') p++;
        if (!*p) {
            return n;
        }
        if (*p++ != ',') {
            return -1;
        }
    }
}
