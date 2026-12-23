#include "sn_devices.h"

#include <string.h>

int sn_dev_find(const sn_devices_t *d, const uint8_t mac[6])
{
    for (int i = 0; i < SN_MAX_DEVICES; i++) {
        if (d->id[i].state != SN_DEV_FREE && memcmp(d->id[i].mac, mac, 6) == 0) {
            return i;
        }
    }
    return -1;
}

int sn_dev_count(const sn_devices_t *d, uint8_t state)
{
    int n = 0;
    for (int i = 0; i < SN_MAX_DEVICES; i++) {
        n += d->id[i].state == state;
    }
    return n;
}

sn_seen_t sn_dev_seen(sn_devices_t *d, const uint8_t mac[6], uint32_t ip, uint32_t now, bool learning)
{
    int i = sn_dev_find(d, mac);
    bool added = false;
    if (i < 0) {
        for (int k = 0; k < SN_MAX_DEVICES; k++) {
            if (d->id[k].state == SN_DEV_FREE) {
                i = k;
                break;
            }
            if (d->id[k].state == SN_DEV_NEW && (i < 0 || d->live[k].last_seen < d->live[i].last_seen)) {
                i = k;
            }
        }
        if (i < 0) {
            return SN_SEEN_NO_ROOM;
        }
        memset(&d->id[i], 0, sizeof(d->id[i]));
        memcpy(d->id[i].mac, mac, 6);
        d->id[i].state = learning ? SN_DEV_KNOWN : SN_DEV_NEW;
        added = true;
    }
    d->live[i].ip = ip;
    d->live[i].last_seen = now;
    return added ? SN_SEEN_NEW : SN_SEEN_BEFORE;
}
