// IPv6 for the tunnel's outer connection. Many providers put IPv4 behind carrier-grade NAT, but
// give out public IPv6 addresses, so both ends can reach each other without a port mapping.
// Portable (no ESP-IDF includes): host-tested by tests/test_ip6.py.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define P2P_EP6_LEN 54 // "[" + 45 + "]:65535" + NUL

// "[2001:db8::1]:51821" -> address and port. Accepts only global unicast addresses (2000::/3).
bool p2p_ip6_parse_ep(const char *s, uint8_t ip[16], uint16_t *port);

bool p2p_ip6_is_global(const uint8_t ip[16]);

// Firewall: a public IPv6 address has no NAT in front of it, so nothing but WireGuard may be reachable.
// pkt is a packet from the network, starting at its IPv6 header. Lets through ICMPv6 (needed to have
// an address at all), UDP to the WireGuard port, and TCP that isn't a new incoming connection.
bool p2p_ip6_allowed(const uint8_t *pkt, size_t len, uint16_t wg_port);
