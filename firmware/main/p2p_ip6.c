#include "p2p_ip6.h"

#include <stdlib.h>
#include <string.h>

#define PROTO_HOPOPTS 0
#define PROTO_TCP     6
#define PROTO_UDP     17
#define PROTO_ICMPV6  58
#define TCP_SYN       0x02
#define TCP_ACK       0x10

bool p2p_ip6_is_global(const uint8_t ip[16])
{
    return (ip[0] & 0xE0) == 0x20;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Hex groups with at most one "::". The dotted form (::ffff:1.2.3.4) is never global, so it's left out.
static bool parse_ip6(const char *s, const char *end, uint8_t out[16])
{
    uint8_t ip[16] = {0};
    int n = 0, gap = -1;
    if (end - s >= 2 && s[0] == ':' && s[1] == ':') {
        gap = 0;
        s += 2;
    }
    while (s < end) {
        unsigned v = 0;
        int digits = 0;
        while (s < end && hexval(*s) >= 0) {
            v = v << 4 | (unsigned)hexval(*s++);
            if (++digits > 4) return false;
        }
        if (!digits || n == 16) return false;
        ip[n++] = (uint8_t)(v >> 8);
        ip[n++] = (uint8_t)v;
        if (s == end) break;
        if (*s++ != ':' || s == end) return false;
        if (*s == ':') {
            if (gap >= 0) return false;
            gap = n;
            s++;
        }
    }
    if (gap >= 0) {
        if (n == 16) return false;
        memmove(ip + 16 - (n - gap), ip + gap, (size_t)(n - gap));
        memset(ip + gap, 0, (size_t)(16 - n));
    } else if (n != 16) {
        return false;
    }
    memcpy(out, ip, 16);
    return true;
}

bool p2p_ip6_parse_ep(const char *s, uint8_t ip[16], uint16_t *port)
{
    const char *end = s && s[0] == '[' ? strchr(s, ']') : NULL;
    if (!end || end[1] != ':' || end[2] < '1' || end[2] > '9' || strlen(end + 2) > 5 ||
        !parse_ip6(s + 1, end, ip) || !p2p_ip6_is_global(ip)) {
        return false;
    }
    char *tail;
    unsigned long p = strtoul(end + 2, &tail, 10);
    if (*tail || p > 65535) {
        return false;
    }
    *port = (uint16_t)p;
    return true;
}

bool p2p_ip6_allowed(const uint8_t *pkt, size_t len, uint16_t wg_port)
{
    if (len < 40 || pkt[0] >> 4 != 6) {
        return false;
    }
    const uint8_t *l4 = pkt + 40;
    size_t l4_len = len - 40;
    switch (pkt[6]) {
    case PROTO_ICMPV6:
        return true;
    case PROTO_HOPOPTS: // routers ask for multicast listeners this way
        return l4_len >= 8 && l4[0] == PROTO_ICMPV6;
    case PROTO_UDP:
        return l4_len >= 8 && (l4[2] << 8 | l4[3]) == wg_port;
    case PROTO_TCP:
        return l4_len >= 20 && (l4[13] & (TCP_SYN | TCP_ACK)) != TCP_SYN;
    default: // including fragments and other extension headers, which could hide a port
        return false;
    }
}
