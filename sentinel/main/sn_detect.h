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

// --- counting ---------------------------------------------------------------------------------
typedef struct {
    uint32_t start;
    uint32_t count;
} sn_rate_t;

// Counts one event; true exactly once per window, when the count reaches `limit`.
bool sn_rate_hit(sn_rate_t *r, uint32_t now, uint32_t window, uint32_t limit);

// --- flood-proof reporting --------------------------------------------------------------------
// One per kind of report: mutes repeats from one source, and caps the total, so that someone who fakes
// a new source address for every packet can't fill the log or use up the notifications.
#define SN_LIMIT_WINDOW_S 3600
typedef struct {
    sn_mute_t mute;
    sn_rate_t total;
} sn_limit_t;

typedef enum {
    SN_QUIET = 0,
    SN_REPORT,
    SN_SUMMARY,  // the cap was just exceeded: say once that there is more
} sn_limit_verdict_t;

sn_limit_verdict_t sn_limit_hit(sn_limit_t *l, uint64_t key, uint32_t now, uint32_t window, uint32_t max,
                                uint32_t *repeats);

// Counts deauthentication frames per access point, so noise about one can't hide an attack on another.
// True once per window when `bssid` reaches `limit`.
#define SN_FLOOD_SLOTS 8
typedef struct {
    struct {
        uint8_t bssid[6];
        sn_rate_t rate;
    } s[SN_FLOOD_SLOTS];
} sn_flood_t;
bool sn_flood_hit(sn_flood_t *f, const uint8_t bssid[6], uint32_t now, uint32_t window, uint32_t limit);

// --- password guessing ------------------------------------------------------------------------
// Locks out the guessing address, not everyone: otherwise anyone on the network could keep the owner
// out. After many failures from many addresses, only addresses that logged in before may still try.
#define SN_GUESS_SLOTS 16
#define SN_GUESS_MAX 5
#define SN_GUESS_LOCK_S 60   // doubles with each further lockout, up to about an hour
#define SN_GUESS_TOTAL 100   // per hour, all addresses together
typedef struct {
    struct {
        uint32_t ip, last, locked_until;
        uint8_t fails, locks;
        bool good;           // logged in from here before
        bool used;
    } s[SN_GUESS_SLOTS];
    sn_rate_t total;
} sn_guess_t;

uint32_t sn_guess_locked(const sn_guess_t *g, uint32_t ip, uint32_t now);         // seconds left, 0 = may try
void sn_guess_result(sn_guess_t *g, uint32_t ip, uint32_t now, bool correct);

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
