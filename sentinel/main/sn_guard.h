// The detection task: consumes observations, keeps the device and access point lists, raises events.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sn_frames.h"
#include "sn_net.h"

esp_err_t sn_guard_start(void);
void sn_guard_deauth(const sn_deauth_t *d, bool ours); // from the Wi-Fi task

// Applies a new port list ("22, 23", "" = off). False if it isn't valid.
bool sn_guard_set_ports(const char *text);

typedef struct {
    bool wifi_monitor;
    bool lan_watch;
    int learning_left_s; // 0 = finished
} sn_guard_status_t;
void sn_guard_status(sn_guard_status_t *out);

// Last Wi-Fi scan. Returns the number of networks.
int sn_guard_networks(sn_wifi_net_t out[SN_MAX_NETS]);
