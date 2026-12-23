#include "sn_frames.h"

#include <stdio.h>
#include <string.h>

#define ETH_HDR 14

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static bool usable_mac(const uint8_t mac[6])
{
    static const uint8_t zero[6];
    return !(mac[0] & 0x01) && memcmp(mac, zero, 6) != 0; // unicast and not empty
}

bool sn_parse_arp(const uint8_t *f, size_t len, sn_arp_t *out)
{
    if (len < ETH_HDR + 28 || be16(f + 12) != 0x0806) {
        return false;
    }
    const uint8_t *a = f + ETH_HDR;
    uint16_t op = be16(a + 6);
    if (be16(a) != 1 || be16(a + 2) != 0x0800 || a[4] != 6 || a[5] != 4 || (op != 1 && op != 2)) {
        return false;
    }
    if (!usable_mac(a + 8)) {
        return false;
    }
    memcpy(out->mac, a + 8, 6);
    out->ip = be32(a + 14);
    return out->ip != 0; // 0.0.0.0 = address probe, the device has no address yet
}

bool sn_parse_syn(const uint8_t *f, size_t len, sn_syn_t *out)
{
    if (len < ETH_HDR + 20 || be16(f + 12) != 0x0800) {
        return false;
    }
    const uint8_t *ip = f + ETH_HDR;
    size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
    if ((ip[0] >> 4) != 4 || ihl < 20 || ip[9] != 6 || (be16(ip + 6) & 0x1FFF) != 0 ||
        len < ETH_HDR + ihl + 14) {
        return false;
    }
    const uint8_t *tcp = ip + ihl;
    if ((tcp[13] & 0x12) != 0x02) { // SYN set, ACK clear
        return false;
    }
    memcpy(out->mac, f + 6, 6);
    out->src = be32(ip + 12);
    out->dst = be32(ip + 16);
    out->dport = be16(tcp + 2);
    return true;
}

bool sn_parse_deauth(const uint8_t *f, size_t len, sn_deauth_t *out)
{
    if (len < 24) {
        return false;
    }
    uint8_t fc = f[0] & 0xFC; // type + subtype, protocol version ignored
    if (fc != 0xC0 && fc != 0xA0) {
        return false;
    }
    out->disassoc = fc == 0xA0;
    memcpy(out->dst, f + 4, 6);
    memcpy(out->bssid, f + 16, 6);
    return true;
}

void sn_format_mac(const uint8_t m[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

void sn_format_ip(uint32_t ip, char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u", (unsigned)(ip >> 24), (unsigned)(ip >> 16 & 255), (unsigned)(ip >> 8 & 255),
             (unsigned)(ip & 255));
}

static int hexv(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool sn_parse_mac(const char *s, uint8_t mac[6])
{
    if (!s || strlen(s) != 17) {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        int hi = hexv(s[i * 3]), lo = hexv(s[i * 3 + 1]);
        if (hi < 0 || lo < 0 || (i < 5 && s[i * 3 + 2] != ':')) {
            return false;
        }
        mac[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

void sn_sanitize(const uint8_t *in, size_t n, char *out, size_t out_len)
{
    size_t o = 0;
    for (size_t i = 0; i < n && in[i] && o + 1 < out_len; i++) {
        out[o++] = in[i] >= 0x20 && in[i] < 0x7F ? (char)in[i] : '?';
    }
    out[o] = '\0';
}
