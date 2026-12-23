// Detection logic: turns observations into "should this be reported?" decisions.
// Portable, no allocation, no clock of its own (callers pass seconds since boot).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// --- repeat suppression -----------------------------------------------------------------------
// Reports the first hit from a source, then stays quiet for `window` seconds and counts.
#define SN_MUTE_SLOTS 16
typedef struct {
    struct {
        uint64_t key;      // 0 = free
        uint32_t since;    // when it was last reported
        uint32_t repeats;  // hits since then
    } s[SN_MUTE_SLOTS];
} sn_mute_t;

// True if this hit should be reported. *repeats = hits swallowed since the previous report.
bool sn_mute_hit(sn_mute_t *m, uint64_t key, uint32_t now, uint32_t window, uint32_t *repeats);

// --- deauthentication floods ------------------------------------------------------------------
typedef struct {
    uint32_t start;
    uint32_t count;
} sn_rate_t;

// Counts one event; true exactly once per window, when the count reaches `limit`.
bool sn_rate_hit(sn_rate_t *r, uint32_t now, uint32_t window, uint32_t limit);

// --- access points broadcasting our network name ----------------------------------------------
#define SN_MAX_APS 16
typedef struct {
    uint8_t bssid[6];
    uint8_t used;
    uint8_t trusted;
} sn_ap_t;

typedef enum {
    SN_AP_OK = 0,      // a trusted access point
    SN_AP_LEARNED,     // added to the trusted list (baseline)
    SN_AP_UNKNOWN,     // same name, hardware address never seen before
    SN_AP_WEAKER,      // same name without the encryption ours has: classic evil twin
} sn_ap_verdict_t;

// `open` = this AP has no encryption although our network does. *changed is set when the table was modified.
sn_ap_verdict_t sn_ap_check(sn_ap_t t[SN_MAX_APS], const uint8_t bssid[6], bool open, bool learning, bool *changed);

// --- gateway address takeover (ARP spoofing) --------------------------------------------------
#define SN_GW_ADOPT_S 1800
typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    uint8_t known;
    uint8_t rival[6];
    uint32_t last_ok;  // last time the known MAC answered
} sn_gw_t;

// True when a different MAC claims the gateway address. Repeats must be muted by the caller.
// If the original MAC stays silent for SN_GW_ADOPT_S the new one becomes the baseline (router replaced).
bool sn_gw_check(sn_gw_t *g, uint32_t gw_ip, uint32_t ip, const uint8_t mac[6], uint32_t now);

// --- honeypot ports ---------------------------------------------------------------------------
#define SN_MAX_PORTS 4
// "22, 23" -> {22, 23}. Returns the number of ports or -1 (bad number, duplicate, reserved, too many).
int sn_parse_ports(const char *text, uint16_t reserved, uint16_t out[SN_MAX_PORTS]);
