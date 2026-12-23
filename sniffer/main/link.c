#include "link.h"

#include <stdio.h>
#include <string.h>

static uint16_t crc16(uint16_t crc, uint8_t b) // CCITT, like Python's binascii.crc_hqx
{
    crc ^= (uint16_t)(b << 8);
    for (int i = 0; i < 8; i++) {
        crc = (uint16_t)(crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1);
    }
    return crc;
}

size_t link_encode(const uint8_t *rec, size_t n, uint8_t *out)
{
    uint16_t crc = 0xFFFF;
    size_t o = 0;
    out[o++] = 0; // ends whatever noise came before
    size_t code = o++;
    uint8_t run = 1;
    for (size_t i = 0; i < n + 2; i++) {
        uint8_t b;
        if (i < n) {
            b = rec[i];
            crc = crc16(crc, b);
        } else {
            b = (uint8_t)(i == n ? crc : crc >> 8);
        }
        if (b) {
            out[o++] = b;
            run++;
        }
        if (!b || run == 0xFF) {
            out[code] = run;
            code = o++;
            run = 1;
        }
    }
    out[code] = run;
    out[o++] = 0;
    return o;
}

bool link_parse_go(const char *line, link_go_t *out)
{
    unsigned wifi, ble, channels, dwell, full;
    char extra;
    if (strlen(line) > 40 || strchr(line, '-') ||
        sscanf(line, "go %u %u %u %u %u %c", &wifi, &ble, &channels, &dwell, &full, &extra) != 5) {
        return false;
    }
    if (wifi > 1 || ble > 1 || full > 1 || !(wifi || ble) || channels >= 1u << LINK_MAX_CHANNEL ||
        (wifi && !channels) || dwell < 50 || dwell > 60000) {
        return false;
    }
    *out = (link_go_t){.wifi = wifi, .ble = ble, .full = full, .channels = (uint16_t)channels, .dwell_ms = (uint16_t)dwell};
    return true;
}

size_t link_wifi_keep(const uint8_t *frame, size_t len, bool full)
{
    if (full || len < 2 || (frame[0] & 0x0C) != 0x08) {
        return len;
    }
    size_t n = 24;
    if ((frame[1] & 0x03) == 0x03) {
        n += 6; // fourth address, between access points
    }
    if (frame[0] & 0x80) {
        n += 2; // QoS control
        if (frame[1] & 0x80) {
            n += 4; // HT control
        }
    }
    return n < len ? n : len;
}
