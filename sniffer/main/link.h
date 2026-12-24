// Serial protocol between the board and sniff.py. Portable: tested on the host.
//
// Computer to board, one command per line:
//   hi                                               answered with a 'H' record
//   go <wifi> <ble> <channel mask> <dwell ms> <full>  start; bit 0 of the mask is channel 1
//   stop
//
// Board to computer: records, each sent as 0x00, COBS(type, body, CRC-16), 0x00. Integers are little-endian,
// t is microseconds since start-up.
//   'H' version(1) t(8)                                                   ready
//   'W' t(8) channel(1) rssi(1, signed) length on air(2) frame            Wi-Fi frame without checksum, maybe cut
//   'B' t(8) packet                                                       HCI packet from the Bluetooth controller
//   'S' t(8) channel(1) wifi heard(4) ble heard(4) lost(4)                every second; channel 0 = Bluetooth, 255 = idle
//   'E' text                                                              something failed
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LINK_VERSION 1
#define LINK_MAX_CHANNEL 13

typedef struct {
    bool wifi, ble;
    bool full; // whole data frames instead of just their headers
    uint16_t channels;
    uint16_t dwell_ms;
} link_go_t;

// Room needed for a record of n bytes (type and body).
#define LINK_ENCODED(n) ((n) + 2 + ((n) + 2) / 254 + 3)
size_t link_encode(const uint8_t *rec, size_t n, uint8_t *out);

bool link_parse_go(const char *line, link_go_t *out);

// How much of a Wi-Fi frame to keep: everything of management frames, but only the header of data frames,
// because what follows can be somebody's traffic.
size_t link_wifi_keep(const uint8_t *frame, size_t len, bool full);
