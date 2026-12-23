// Network connection (Wi-Fi, or Ethernet in the emulator), Wi-Fi monitoring and access point scans.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "lwip/netif.h"

typedef struct {
    uint32_t ip, mask, gw; // host byte order, 0 while offline
    uint8_t mac[6];
} sn_net_info_t;

#define SN_MAX_NETS 24
typedef struct {
    char ssid[33];   // sanitised; chosen by whoever runs that network
    uint8_t bssid[6];
    int8_t rssi;
    uint8_t channel;
    bool open;       // no encryption, or WEP
    bool own;        // uses our network's name
} sn_wifi_net_t;

esp_err_t sn_net_start_setup(void);   // setup access point (password on the serial console)
esp_err_t sn_net_start(void);         // join the configured network; reconnects forever
bool sn_net_up(void);
bool sn_net_info(sn_net_info_t *out);
struct netif *sn_net_lwip(void);

// Watches 802.11 management frames on the connected channel and reports floods through
// sn_guard_deauth(). Returns false when this build has no radio.
bool sn_net_start_monitor(void);

// Blocking scan of all 2.4 GHz channels. Returns the number of networks, or -1.
int sn_net_scan(sn_wifi_net_t out[SN_MAX_NETS]);
