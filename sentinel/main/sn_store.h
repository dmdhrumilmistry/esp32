// Settings and learned state, persisted in NVS.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sn_alertq.h"
#include "sn_detect.h"
#include "sn_devices.h"

#define SN_PORTS_TEXT 32

typedef struct {
    char ssid[33];
    char wifi_pass[65];
    bool admin_set;
    uint8_t admin_salt[16];
    uint8_t admin_hash[32];
    bool token_set;            // MCP access enabled
    uint8_t token_hash[32];    // SHA-256 of the MCP token; the token itself is never stored
    char alert_url[SN_ALERT_URL];
    char alert_old[SN_ALERT_URL]; // previous address that still has to be told about the change
    char ports[SN_PORTS_TEXT]; // honeypot ports, "" = off
    bool learned;              // learning period completed
    struct {
        uint32_t ip;           // 0 = not known yet
        uint8_t mac[6];
    } gw;                      // the router, as first seen
    sn_ap_t aps[SN_MAX_APS];
    sn_devices_t devices;
} sn_store_t;

esp_err_t sn_store_load(void);
sn_store_t *sn_store(void);   // hold sn_lock() while using it
void sn_lock(void);           // recursive
void sn_unlock(void);

esp_err_t sn_store_save_wifi(const char *ssid, const char *pass);
esp_err_t sn_store_save_admin(const uint8_t salt[16], const uint8_t hash[32]);
esp_err_t sn_store_save_token(const uint8_t *hash); // NULL = disable MCP
esp_err_t sn_store_save_alert_url(const char *url);
esp_err_t sn_store_save_alert_old(const char *url);
esp_err_t sn_store_save_gw(uint32_t ip, const uint8_t mac[6]);
esp_err_t sn_store_save_ports(const char *ports);
esp_err_t sn_store_save_learned(void);
esp_err_t sn_store_save_aps(void);
esp_err_t sn_store_save_devices(void);
esp_err_t sn_store_factory_reset(void);
