#include "gk_net.h"

#include <string.h>
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "gk_key.h"

static void (*s_on_ip)(const char *ip);

static void on_ip(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    char ip[16];
    esp_ip4addr_ntoa(&((ip_event_got_ip_t *)data)->ip_info.ip, ip, sizeof(ip));
    s_on_ip(ip);
}

#if CONFIG_GATEKEEPER_EMULATOR
#include "esp_eth.h"

esp_err_t gk_net_start(void (*cb)(const char *ip))
{
    s_on_ip = cb;
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *netif = esp_netif_new(&cfg);
    eth_mac_config_t mac = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy = ETH_PHY_DEFAULT_CONFIG();
    phy.autonego_timeout_ms = 100;
    esp_eth_config_t eth = ETH_DEFAULT_CONFIG(esp_eth_mac_new_openeth(&mac), esp_eth_phy_new_dp83848(&phy));
    esp_eth_handle_t h = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&eth, &h));
    ESP_ERROR_CHECK(esp_netif_attach(netif, esp_eth_new_netif_glue(h)));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, on_ip, NULL));
    return esp_eth_start(h);
}

#else
#include "esp_timer.h"
#include "esp_wifi.h"

#define RECONNECT_US (3 * 1000000)

static esp_timer_handle_t s_reconnect;

static void reconnect(void *arg)
{
    if (esp_wifi_connect() != ESP_OK) {
        esp_timer_start_once(s_reconnect, RECONNECT_US);
    }
}

static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (id == WIFI_EVENT_STA_START) {
        reconnect(NULL);
    } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW("net", "not connected (reason %d), trying again", ((wifi_event_sta_disconnected_t *)data)->reason);
        esp_timer_start_once(s_reconnect, RECONNECT_US);
    }
}

esp_err_t gk_net_start(void (*cb)(const char *ip))
{
    s_on_ip = cb;
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    const esp_timer_create_args_t timer = {.callback = reconnect, .name = "reconnect"};
    ESP_ERROR_CHECK(esp_timer_create(&timer, &s_reconnect));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_ip, NULL));
    const gk_config_t *c = gk_config();
    wifi_config_t cfg = {0};
    memcpy(cfg.sta.ssid, c->ssid, strlen(c->ssid)); // all 32 bytes may be used, without a NUL
    memcpy(cfg.sta.password, c->pass, strlen(c->pass));
    // Never fall back to an unencrypted copy of the network.
    cfg.sta.threshold.authmode = c->pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    cfg.sta.pmf_cfg.capable = true;
    cfg.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));
    return esp_wifi_start();
}
#endif
