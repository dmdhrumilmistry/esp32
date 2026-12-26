// A fixed name for a changing address: what to ask the DNS service for, and when.
// Portable (no ESP-IDF includes): host-tested by tests/test_ddns.py. The task is in p2p_ddns.c.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define P2P_DDNS_HOST_LEN 64
#define P2P_DDNS_TOKEN_LEN 65
#define P2P_DDNS_QUERY_LEN 256

typedef struct {
    char ip4[16]; // "" = clients can't reach the device over IPv4
    char ip6[46]; // "" = none
} p2p_ddns_addr_t;

typedef enum {
    P2P_DDNS_OK,
    P2P_DDNS_REFUSED, // wrong name or token: retrying soon is pointless
    P2P_DDNS_RETRY,   // network or server trouble
} p2p_ddns_result_t;

typedef struct {
    p2p_ddns_addr_t sent; // valid if published
    bool published;
    p2p_ddns_result_t last;
    uint8_t failures;     // in a row
    int64_t next_s;       // no request before this
    int64_t refresh_s;    // repeat an unchanged address after this
} p2p_ddns_sched_t;

// Lower-case DNS name with at least two labels, not an IP address.
bool p2p_ddns_valid_host(const char *s);
bool p2p_ddns_valid_token(const char *s);

// Query string of a dynv6 update. Without an IPv4 address the name's old one is removed: the WireGuard apps
// prefer IPv4 whenever a name has it. False if it doesn't fit.
bool p2p_ddns_query(char *out, size_t len, const char *host, const char *token, const p2p_ddns_addr_t *a);

p2p_ddns_result_t p2p_ddns_result(int http_status); // <= 0: no answer

// Does the name point to exactly these addresses?
bool p2p_ddns_current(const p2p_ddns_sched_t *s, const p2p_ddns_addr_t *a);
// Zero-initialized schedule: due at once. now_s only has to be monotonic.
bool p2p_ddns_due(const p2p_ddns_sched_t *s, int64_t now_s, const p2p_ddns_addr_t *a);
void p2p_ddns_done(p2p_ddns_sched_t *s, int64_t now_s, const p2p_ddns_addr_t *a, p2p_ddns_result_t r, uint32_t rnd);
