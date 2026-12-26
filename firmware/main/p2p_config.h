// Persistent device configuration (NVS) and the authorized-peer list.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sdkconfig.h"
#include "p2p_acl.h"
#include "p2p_ddns_core.h"

#define P2P_MAX_PEERS CONFIG_WIREGUARD_MAX_PEERS
#define P2P_NAME_LEN 24

#define P2P_MAX_WOL 8

typedef struct {
    char name[P2P_NAME_LEN];
    uint8_t mac[6];
} p2p_wol_t;

typedef struct {
    char name[P2P_NAME_LEN];
    uint8_t pub[32];   // client's WireGuard public key
    uint8_t host;      // tunnel address = <prefix>.<host>; 0 = empty slot
    uint8_t enabled;   // 0 = blocked (not loaded into WireGuard)
    uint8_t reserved[2];
    uint32_t expires;  // unix seconds after which access is revoked automatically; 0 = never
    char acl[P2P_ACL_TEXT_LEN]; // access rules (see p2p_acl.h); "" = full access
} p2p_peer_t;

// Wi-Fi settings that still have to prove themselves: the device goes back to the old ones if they don't work.
typedef struct {
    char ssid[33];
    char pass[65];
    uint8_t state;       // p2p_wifi_try_t
    uint8_t recovery;    // entered in Wi-Fi recovery: if they fail, offer that page again
} p2p_new_wifi_t;

typedef enum { P2P_WIFI_TRY_NONE, P2P_WIFI_TRY_NEXT, P2P_WIFI_TRY_FAILED } p2p_wifi_try_t;

typedef struct {
    char ssid[33];
    char wifi_pass[65];
    p2p_new_wifi_t new_wifi;
    char setup_code[13];    // password of the setup and recovery Wi-Fi
    bool admin_set;
    uint8_t admin_salt[16];
    uint8_t admin_hash[32];
    uint8_t wg_priv[32];
    char relays[256];
    char ep_override[72];
    p2p_ddns_cfg_t ddns;    // saved as one blob, so that a power cut can't send an old password to a new server
    char web_client[128];   // browser client URL for invite links
    bool ui_tunnel_only;    // admin UI reachable only from inside the tunnel
    p2p_wol_t wol[P2P_MAX_WOL]; // Wake-on-LAN targets (name[0] == 0: empty)   // "host:port" advertised instead of auto-detected endpoint ("" = auto)
    p2p_peer_t peers[P2P_MAX_PEERS];
} p2p_config_t;

esp_err_t p2p_config_load(void);           // also generates the device key on first boot
p2p_config_t *p2p_config(void);            // global config; hold p2p_config_lock() while touching peers
void p2p_config_lock(void);
void p2p_config_unlock(void);

esp_err_t p2p_config_save_wifi(const char *ssid, const char *pass);
esp_err_t p2p_config_save_new_wifi(const p2p_new_wifi_t *w); // NULL: forget
esp_err_t p2p_config_save_setup_code(const char *code);
// Wi-Fi recovery at the next start, once.
esp_err_t p2p_config_request_recovery(void);
bool p2p_config_take_recovery(void);
esp_err_t p2p_config_save_admin(const uint8_t salt[16], const uint8_t hash[32]);
esp_err_t p2p_config_save_relays(const char *relays);
esp_err_t p2p_config_save_ep_override(const char *ep);
esp_err_t p2p_config_save_ddns(const p2p_ddns_cfg_t *ddns);
esp_err_t p2p_config_save_web_client(const char *url);
esp_err_t p2p_config_save_ui_tunnel_only(bool on);
esp_err_t p2p_config_save_wol(void);       // caller holds the lock
esp_err_t p2p_config_save_peers(void);     // caller holds the lock
esp_err_t p2p_config_factory_reset(void);

// Add an enabled peer with the next free tunnel host and save. Takes the lock itself.
// On failure returns NULL and sets *err; on success copies the new entry to *out.
const char *p2p_config_add_peer(const char *name, const uint8_t pub[32], const char *acl, uint32_t expires,
                                p2p_peer_t *out);
// Index of the peer with this key, or -1. Caller holds the lock.
int p2p_config_find_peer(const uint8_t pub[32]);

// Snapshot of the peer table (copy taken under the lock).
void p2p_config_peers_snapshot(p2p_peer_t out[P2P_MAX_PEERS]);
