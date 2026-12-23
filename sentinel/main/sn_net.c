#include "sn_net.h"

#include <stdio.h>
#include <string.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/inet.h"

#include "sn_detect.h"
#include "sn_frames.h"
#include "sn_guard.h"
#include "sn_log.h"
#include "sn_store.h"

static const char *TAG = "net";
static esp_netif_t *s_netif;
static volatile bool s_up;

bool sn_net_up(void) { return s_up; }
struct netif *sn_net_lwip(void) { return s_netif ? esp_netif_get_netif_impl(s_netif) : NULL; }

bool sn_net_info(sn_net_info_t *out)
{
    esp_netif_ip_info_t i;
    memset(out, 0, sizeof(*out));
    if (!s_netif || !s_up || esp_netif_get_ip_info(s_netif, &i) != ESP_OK || !i.ip.addr) {
        return false;
    }
    out->ip = ntohl(i.ip.addr);
    out->mask = ntohl(i.netmask.addr);
    out->gw = ntohl(i.gw.addr);
    return esp_netif_get_mac(s_netif, out->mac) == ESP_OK;
}

static void on_ip(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    ESP_LOGI(TAG, "got IP " IPSTR, IP2STR(&((ip_event_got_ip_t *)data)->ip_info.ip));
    s_up = true;
}

#if CONFIG_SENTINEL_EMULATOR
// ---------------------------------------------------------------------------
// QEMU: emulated Ethernet, no radio
// ---------------------------------------------------------------------------
#include "esp_eth.h"

esp_err_t sn_net_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_ETH();
    s_netif = esp_netif_new(&cfg);
    eth_mac_config_t mac = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy = ETH_PHY_DEFAULT_CONFIG();
    phy.autonego_timeout_ms = 100;
    esp_eth_config_t eth = ETH_DEFAULT_CONFIG(esp_eth_mac_new_openeth(&mac), esp_eth_phy_new_dp83848(&phy));
    esp_eth_handle_t h = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&eth, &h));
    ESP_ERROR_CHECK(esp_netif_attach(s_netif, esp_eth_new_netif_glue(h)));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, on_ip, NULL));
    return esp_eth_start(h);
}

esp_err_t sn_net_start_setup(void) { return sn_net_start(); }
bool sn_net_start_monitor(void) { return false; }
int sn_net_scan(sn_wifi_net_t out[SN_MAX_NETS]) { return -1; }

#else
// ---------------------------------------------------------------------------
// Wi-Fi
// ---------------------------------------------------------------------------
#include "esp_random.h"
#include "esp_wifi.h"

#define FLOOD_WINDOW_S 10

static uint8_t s_bssid[6]; // access point we're connected to

static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    static bool lost;
    if (id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (id == WIFI_EVENT_STA_CONNECTED) {
        memcpy(s_bssid, ((wifi_event_sta_connected_t *)data)->bssid, 6);
        if (lost) {
            sn_event(SN_Q_NETWORK, SN_INFO, "wifi", "Wi-Fi connection restored");
        }
        lost = false;
    } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
        if (s_up && !lost) { // once per outage, not per retry
            sn_event(SN_Q_NETWORK, SN_WARNING, "wifi", "Sentinel lost its Wi-Fi connection (reason %d)",
                     ((wifi_event_sta_disconnected_t *)data)->reason);
            lost = true;
        }
        s_up = false;
        esp_wifi_connect(); // each attempt takes seconds, so this doesn't spin
    }
}

static void common_init(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM)); // credentials live only in our own NVS namespace
}

esp_err_t sn_net_start(void)
{
    common_init();
    s_netif = esp_netif_create_default_wifi_sta();
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_ip, NULL));

    const sn_store_t *st = sn_store();
    wifi_config_t cfg = {0};
    memcpy(cfg.sta.ssid, st->ssid, strlen(st->ssid)); // up to 32 bytes, not NUL-terminated
    memcpy(cfg.sta.password, st->wifi_pass, strlen(st->wifi_pass));
    // Never fall back to an unencrypted copy of the network.
    cfg.sta.threshold.authmode = st->wifi_pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    cfg.sta.pmf_cfg.capable = true;
    cfg.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE)); // keep the radio on, or it would miss frames
    return esp_wifi_start();
}

esp_err_t sn_net_start_setup(void)
{
    static const char alphabet[] = "abcdefghjkmnpqrstuvwxyz23456789"; // no look-alikes
    common_init();
    s_netif = esp_netif_create_default_wifi_ap();
    uint8_t mac[6];
    ESP_ERROR_CHECK(esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP));
    wifi_config_t cfg = {.ap = {.authmode = WIFI_AUTH_WPA2_PSK, .max_connection = 2, .channel = 6}};
    cfg.ap.ssid_len = snprintf((char *)cfg.ap.ssid, sizeof(cfg.ap.ssid), "sentinel-setup-%02x%02x", mac[4], mac[5]);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_start()); // the radio must run before esp_random() is truly random
    for (int i = 0; i < 12; i++) {
        cfg.ap.password[i] = alphabet[esp_random() % (sizeof(alphabet) - 1)];
    }
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &cfg));
    ESP_LOGW(TAG, "SETUP MODE: join Wi-Fi '%s' with password '%s', then open http://192.168.4.1/",
             (char *)cfg.ap.ssid, (char *)cfg.ap.password);
    return ESP_OK;
}

// Runs in the Wi-Fi task for every management frame on the channel: count and get out.
static void on_frame(void *buf, wifi_promiscuous_pkt_type_t type)
{
    static sn_rate_t own, other;
    const wifi_promiscuous_pkt_t *p = buf;
    sn_deauth_t d;
    if (type != WIFI_PKT_MGMT || !sn_parse_deauth(p->payload, p->rx_ctrl.sig_len, &d)) {
        return;
    }
    bool ours = memcmp(d.bssid, s_bssid, 6) == 0;
    if (sn_rate_hit(ours ? &own : &other, sn_uptime(), FLOOD_WINDOW_S, CONFIG_SENTINEL_DEAUTH_LIMIT)) {
        sn_guard_deauth(&d, ours);
    }
}

bool sn_net_start_monitor(void)
{
    const wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    return esp_wifi_set_promiscuous_filter(&f) == ESP_OK && esp_wifi_set_promiscuous_rx_cb(on_frame) == ESP_OK &&
           esp_wifi_set_promiscuous(true) == ESP_OK;
}

int sn_net_scan(sn_wifi_net_t out[SN_MAX_NETS])
{
    static wifi_ap_record_t rec[SN_MAX_NETS];
    uint16_t n = SN_MAX_NETS;
    if (!s_up || esp_wifi_scan_start(NULL, true) != ESP_OK) {
        return -1;
    }
    if (esp_wifi_scan_get_ap_records(&n, rec) != ESP_OK) { // strongest first; also frees the driver's list
        return -1;
    }
    const char *ours = sn_store()->ssid;
    for (int i = 0; i < n; i++) {
        size_t len = strnlen((const char *)rec[i].ssid, 32);
        sn_sanitize(rec[i].ssid, len, out[i].ssid, sizeof(out[i].ssid));
        memcpy(out[i].bssid, rec[i].bssid, 6);
        out[i].rssi = rec[i].rssi;
        out[i].channel = rec[i].primary;
        out[i].open = rec[i].authmode == WIFI_AUTH_OPEN || rec[i].authmode == WIFI_AUTH_WEP ||
                      rec[i].authmode == WIFI_AUTH_OWE;
        out[i].own = len == strlen(ours) && memcmp(rec[i].ssid, ours, len) == 0;
    }
    return n;
}
#endif
