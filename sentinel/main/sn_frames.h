// Parsers for the raw frames Sentinel looks at. Input is attacker-controlled: every read is bounds-checked.
// Portable (no ESP-IDF dependencies), unit-tested on the host.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t mac[6];  // ARP sender hardware address
    uint32_t ip;     // ARP sender protocol address, host byte order
} sn_arp_t;

typedef struct {
    uint8_t mac[6];  // Ethernet source
    uint32_t src;    // host byte order
    uint32_t dst;
    uint16_t dport;
} sn_syn_t;

typedef struct {
    bool disassoc;     // false: deauthentication
    uint8_t dst[6];    // victim (ff:ff:ff:ff:ff:ff = everyone)
    uint8_t bssid[6];
} sn_deauth_t;

// Ethernet frame carrying an IPv4-over-Ethernet ARP request or reply with a usable unicast sender.
bool sn_parse_arp(const uint8_t *f, size_t len, sn_arp_t *out);

// Ethernet frame carrying a TCP connection attempt (SYN without ACK).
bool sn_parse_syn(const uint8_t *f, size_t len, sn_syn_t *out);

// 802.11 management frame: deauthentication or disassociation.
bool sn_parse_deauth(const uint8_t *f, size_t len, sn_deauth_t *out);

void sn_format_mac(const uint8_t mac[6], char out[18]);
void sn_format_ip(uint32_t ip, char out[16]);
bool sn_parse_mac(const char *s, uint8_t mac[6]);

// Phones randomise their MAC address; such addresses have the "locally administered" bit set.
static inline bool sn_mac_is_random(const uint8_t mac[6]) { return (mac[0] & 0x02) != 0; }

// Copies text from the network (e.g. an SSID) keeping printable ASCII only; everything else becomes '?'.
void sn_sanitize(const uint8_t *in, size_t n, char *out, size_t out_len);
