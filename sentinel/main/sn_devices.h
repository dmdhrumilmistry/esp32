// Table of devices seen on the LAN. Portable; the caller provides locking and persistence.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SN_MAX_DEVICES 64
#define SN_DEV_NAME 17

enum { SN_DEV_FREE = 0, SN_DEV_NEW = 1, SN_DEV_KNOWN = 2 };

// Persisted part. Changing it changes the NVS blob size, and an old blob is then discarded.
typedef struct {
    uint8_t mac[6];
    uint8_t state;
    char name[SN_DEV_NAME];
} sn_dev_id_t;

typedef struct {
    uint32_t ip;         // host byte order, 0 = not seen since boot
    uint32_t last_seen;  // seconds since boot
} sn_dev_live_t;

typedef struct {
    sn_dev_id_t id[SN_MAX_DEVICES];
    sn_dev_live_t live[SN_MAX_DEVICES];
} sn_devices_t;

typedef enum { SN_SEEN_BEFORE = 0, SN_SEEN_NEW, SN_SEEN_NO_ROOM } sn_seen_t;

// Records a sighting. SN_SEEN_NEW: never seen before (table changed). SN_SEEN_NO_ROOM: not in the table,
// which is full of reviewed devices.
// While learning, new devices are stored as known. When the table is full the unreviewed device seen
// longest ago is replaced; reviewed ones never are, so an attacker cycling MACs can't push them out.
sn_seen_t sn_dev_seen(sn_devices_t *d, const uint8_t mac[6], uint32_t ip, uint32_t now, bool learning);

int sn_dev_find(const sn_devices_t *d, const uint8_t mac[6]); // index or -1
int sn_dev_count(const sn_devices_t *d, uint8_t state);
