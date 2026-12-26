// A fixed name for a changing address: what to ask a dynamic DNS service for, and when.
//
// Works with any service that takes an HTTPS GET, which includes the DynDNS2 protocol most of them share. The
// service is described by a URL with placeholders, so the firmware knows no provider:
//   {host} full name   {label} its first part   {token} the password or token
//   {ipv4} {ipv6} current address   {ips} both, comma separated
// A parameter whose address doesn't exist is left out. {ipv4|x} sends x instead ({ipv4|}: an empty value).
//
// Portable (no ESP-IDF includes): host-tested by tests/test_ddns.py. The task is in p2p_ddns.c.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define P2P_DDNS_HOST_LEN 64
#define P2P_DDNS_URL_LEN 201
#define P2P_DDNS_REQUEST_LEN 900 // expanded URL
#define P2P_DDNS_REPLY_LEN 32    // the part of the answer that matters

typedef struct {
    char host[P2P_DDNS_HOST_LEN]; // "" = off
    char user[65];                // "" = no HTTP Basic authentication
    char secret[129];             // password or token
    char url[P2P_DDNS_URL_LEN];
} p2p_ddns_cfg_t;

typedef struct {
    char ip4[16]; // "" = clients can't reach the device over IPv4
    char ip6[46]; // "" = none
} p2p_ddns_addr_t;

typedef enum {
    P2P_DDNS_OK,
    P2P_DDNS_NO_ANSWER,
    P2P_DDNS_LATER,   // the service has trouble
    P2P_DDNS_REFUSED, // needs the owner: wrong name, password or URL
} p2p_ddns_result_t;

typedef struct {
    p2p_ddns_addr_t sent; // valid if published
    bool published;
    p2p_ddns_result_t last;
    uint8_t failures;     // in a row
    int64_t next_s;       // no request before this
    int64_t refresh_s;    // repeat an unchanged address after this
} p2p_ddns_sched_t;

// NULL if the settings can be used, else what's wrong with them. allow_http: tests only.
const char *p2p_ddns_check(const p2p_ddns_cfg_t *c, bool allow_http);

// The URL to request. False if it doesn't fit.
bool p2p_ddns_request(char *out, size_t len, const p2p_ddns_cfg_t *c, const p2p_ddns_addr_t *a);

// http_status <= 0: no answer. reply: start of the body, NUL-terminated.
p2p_ddns_result_t p2p_ddns_result(int http_status, const char *reply);

// Does the name point to exactly these addresses, as far as the service told us?
bool p2p_ddns_current(const p2p_ddns_sched_t *s, const p2p_ddns_addr_t *a);
// Zero-initialized schedule: due at once. now_s only has to be monotonic.
bool p2p_ddns_due(const p2p_ddns_sched_t *s, int64_t now_s, const p2p_ddns_addr_t *a);
void p2p_ddns_done(p2p_ddns_sched_t *s, int64_t now_s, const p2p_ddns_addr_t *a, p2p_ddns_result_t r, uint32_t rnd);
