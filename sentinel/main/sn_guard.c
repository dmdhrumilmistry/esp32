#include "sn_guard.h"

#include <stdio.h>
#include <string.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "lwip/etharp.h"

#include "sn_detect.h"
#include "sn_honeypot.h"
#include "sn_log.h"
#include "sn_store.h"

static const char *TAG = "guard";

// Repeats from one source are reported once an hour. Each kind of report also has an hourly cap, followed
// by one summary (see sn_limit_t).
#define MUTE_S 3600
#define NEW_DEVICE_LIMIT 10
#define SAVE_EVERY_S 300      // limits flash wear when someone cycles through MAC addresses
#define MAX_SCAN_HOSTS 1024

typedef struct {
    enum { OBS_ARP, OBS_SYN, OBS_DEAUTH } type;
    union {
        sn_arp_t arp;
        sn_syn_t syn;
        struct {
            sn_deauth_t frame;
            bool ours;
        } deauth;
    };
} obs_t;

#define QUEUE_LEN 40
// The last slots are reserved, so that ARP chatter can't crowd out attacks, nor a port scan deauth reports.
#define RESERVED_ARP 12
#define RESERVED_SYN 6

static QueueHandle_t s_queue;
static uint16_t s_ports[SN_MAX_PORTS];
static int s_nports;
static volatile uint32_t s_my_ip, s_my_mask; // host byte order
static uint8_t s_my_mac[6];
static netif_input_fn s_next_input;
static sn_guard_status_t s_status;
static uint32_t s_learn_until;
static sn_wifi_net_t s_nets[SN_MAX_NETS];
static int s_nnets;

// ---------------------------------------------------------------------------
// observing received frames
// ---------------------------------------------------------------------------
// Sits in front of lwIP and sees every frame first. Runs in the driver's task: must be quick, never blocks.
static err_t tap_input(struct pbuf *p, struct netif *n)
{
    obs_t o;
    uint32_t ip = s_my_ip;
    if (ip) {
        if (sn_parse_arp(p->payload, p->len, &o.arp)) {
            o.type = OBS_ARP;
            if ((o.arp.ip & s_my_mask) == (ip & s_my_mask) && memcmp(o.arp.mac, s_my_mac, 6) != 0 &&
                uxQueueSpacesAvailable(s_queue) > RESERVED_ARP) {
                xQueueSend(s_queue, &o, 0);
            }
        } else if (sn_parse_syn(p->payload, p->len, &o.syn) && o.syn.dst == ip) {
            o.type = OBS_SYN;
            for (int i = 0; i < s_nports; i++) {
                if (s_ports[i] == o.syn.dport) {
                    if (uxQueueSpacesAvailable(s_queue) > RESERVED_SYN) xQueueSend(s_queue, &o, 0);
                    break;
                }
            }
        }
    }
    return s_next_input(p, n);
}

static esp_err_t install_tap(void *arg)
{
    struct netif *n = sn_net_lwip();
    if (!n) {
        return ESP_ERR_INVALID_STATE;
    }
    if (n->input != tap_input) { // also re-installs it if the interface was recreated
        s_next_input = n->input;
        n->input = tap_input;
    }
    return ESP_OK;
}

void sn_guard_deauth(const sn_deauth_t *d, bool ours)
{
    obs_t o = {.type = OBS_DEAUTH, .deauth = {.frame = *d, .ours = ours}};
    if (s_queue) {
        xQueueSend(s_queue, &o, 0);
    }
}

// ---------------------------------------------------------------------------
// reactions
// ---------------------------------------------------------------------------
static bool learning(void) { return !sn_store()->learned; }

static uint64_t mac_key(int kind, const uint8_t mac[6])
{
    uint64_t k = (uint64_t)(kind + 1) << 56;
    for (int i = 0; i < 6; i++) {
        k |= (uint64_t)mac[i] << (8 * i);
    }
    return k;
}

static void on_arp(const sn_arp_t *a, bool *save)
{
    static sn_gw_t gw;
    static sn_limit_t gw_limit, new_limit, full_limit;
    char mac[18], ip[16], old[18];
    uint32_t now = sn_uptime(), rep;
    sn_net_info_t net;
    sn_format_mac(a->mac, mac);
    sn_format_ip(a->ip, ip);

    if (sn_net_info(&net)) {
        if (!gw.known && sn_store()->gw.ip) { // remembered across restarts, or an attack in progress would be trusted
            gw = (sn_gw_t){.ip = sn_store()->gw.ip, .known = 1, .last_ok = now};
            memcpy(gw.mac, sn_store()->gw.mac, 6);
        }
        sn_format_mac(gw.mac, old); // before the check may adopt the new address
        sn_limit_verdict_t v = SN_QUIET;
        if (sn_gw_check(&gw, net.gw, a->ip, a->mac, now)) {
            v = sn_limit_hit(&gw_limit, mac_key(0, a->mac), now, MUTE_S, 3, &rep);
        }
        if (v == SN_REPORT) {
            sn_event(SN_Q_NETWORK, SN_ALERT, "gateway_spoofing",
                     "%s claims to be your router (%s, normally %s). Possible interception of traffic", mac, ip, old);
        } else if (v == SN_SUMMARY) {
            sn_event(SN_Q_NETWORK, SN_ALERT, "gateway_spoofing",
                     "Even more addresses claim to be your router: someone is attacking your network right now");
        }
        if (gw.known && (gw.ip != sn_store()->gw.ip || memcmp(gw.mac, sn_store()->gw.mac, 6) != 0)) {
            sn_store_save_gw(gw.ip, gw.mac);
        }
    }

    sn_lock();
    sn_seen_t seen = sn_dev_seen(&sn_store()->devices, a->mac, a->ip, now, learning());
    sn_unlock();
    if (seen == SN_SEEN_NO_ROOM &&
        sn_limit_hit(&full_limit, 1, now, 24 * 3600, 1, &rep) == SN_REPORT) {
        sn_event(SN_Q_NETWORK, SN_WARNING, "device_list_full",
                 "The device list is full (%d), so new devices can't be reported. Forget the ones you don't need",
                 SN_MAX_DEVICES);
    }
    if (seen != SN_SEEN_NEW) {
        return;
    }
    *save = true;
    if (learning()) {
        return;
    }
    // A device that was forgotten and comes back is news again, hence no muting (window 0).
    sn_limit_verdict_t v = sn_limit_hit(&new_limit, mac_key(0, a->mac), now, 0, NEW_DEVICE_LIMIT, &rep);
    if (v == SN_SUMMARY) {
        sn_event(SN_Q_NETWORK, SN_ALERT, "new_device",
                 "More than %d new devices within an hour: someone may be faking addresses. See the device list",
                 NEW_DEVICE_LIMIT);
    } else if (v == SN_REPORT) {
        sn_event(SN_Q_NETWORK, SN_WARNING, "new_device", "New device on your network: %s at %s%s", mac, ip,
                 sn_mac_is_random(a->mac) ? " (private address, likely a phone or laptop)" : "");
    }
}

static const char *service_name(uint16_t port)
{
    switch (port) {
    case 21: return " (FTP)";
    case 22: return " (SSH)";
    case 23: return " (Telnet)";
    case 445: return " (Windows file sharing)";
    case 3389: return " (Remote Desktop)";
    default: return "";
    }
}

static void on_syn(const sn_syn_t *s)
{
    char mac[18], ip[16], name[SN_DEV_NAME + 3] = "";
    static sn_limit_t limit;
    uint32_t rep;
    // Keyed by hardware address: the source IP of a single packet is trivial to fake.
    sn_limit_verdict_t v = sn_limit_hit(&limit, mac_key(0, s->mac), sn_uptime(), MUTE_S, 5, &rep);
    if (v == SN_SUMMARY) {
        sn_event(SN_Q_NETWORK, SN_ALERT, "honeypot",
                 "Even more devices touched the honeypot: someone is scanning your network with changing addresses");
    }
    if (v != SN_REPORT) {
        return;
    }
    sn_format_mac(s->mac, mac);
    sn_format_ip(s->src, ip);
    sn_lock();
    int i = sn_dev_find(&sn_store()->devices, s->mac);
    if (i >= 0 && sn_store()->devices.id[i].name[0]) {
        snprintf(name, sizeof(name), "%s, ", sn_store()->devices.id[i].name);
    }
    sn_unlock();
    char more[48] = "";
    if (rep) {
        snprintf(more, sizeof(more), ", %lu more tries since the last alert", (unsigned long)rep);
    }
    sn_event(SN_Q_NETWORK, SN_ALERT, "honeypot", "%s (%s%s) touched honeypot port %u%s%s", ip, name, mac, s->dport,
             service_name(s->dport), more);
}

static void on_deauth(const sn_deauth_t *d, bool ours)
{
    char bssid[18], dst[18];
    static sn_limit_t limit[2]; // noise about other networks can't use up the reports about ours
    uint32_t rep;
    sn_lock();
    for (int i = 0; !ours && i < SN_MAX_APS; i++) { // another access point of our own network
        const sn_ap_t *a = &sn_store()->aps[i];
        ours = a->used && a->trusted && memcmp(a->bssid, d->bssid, 6) == 0;
    }
    sn_unlock();
    if (sn_limit_hit(&limit[ours], mac_key(0, d->bssid), sn_uptime(), MUTE_S, 3, &rep) != SN_REPORT) {
        return;
    }
    sn_format_mac(d->bssid, bssid);
    sn_format_mac(d->dst, dst);
    if (ours) {
        sn_event(SN_Q_NETWORK, SN_ALERT, "deauth_attack", "Devices are being kicked off your Wi-Fi (target %s)",
                 (d->dst[0] & 1) ? "everyone" : dst);
    } else {
        sn_event(SN_Q_NETWORK, SN_INFO, "deauth_attack", "Deauthentication flood against a nearby network (%s)", bssid);
    }
}

// ---------------------------------------------------------------------------
// periodic scans
// ---------------------------------------------------------------------------
typedef struct {
    uint32_t first, count;
} arp_batch_t;

static esp_err_t send_arp(void *arg)
{
    const arp_batch_t *b = arg;
    for (uint32_t i = 0; i < b->count; i++) {
        ip4_addr_t ip = {.addr = lwip_htonl(b->first + i)};
        if (b->first + i != s_my_ip) {
            etharp_request(sn_net_lwip(), &ip); // the reply is picked up by tap_input()
        }
    }
    return ESP_OK;
}

static void drain(TickType_t wait, bool *save);

static void scan_lan(bool *save)
{
    uint32_t mask = s_my_mask, net = s_my_ip & mask, hosts = ~mask;
    if (hosts > MAX_SCAN_HOSTS) { // very large network: only the /24 around us
        net = s_my_ip & 0xFFFFFF00u;
        hosts = 255;
    }
    for (uint32_t h = 1; h < hosts; h += 8) {
        arp_batch_t b = {.first = net + h, .count = hosts - h < 8 ? hosts - h : 8};
        esp_netif_tcpip_exec(send_arp, &b);
        drain(pdMS_TO_TICKS(60), save); // spread the requests out and keep the queue empty
    }
}

static void scan_wifi(void)
{
    static sn_wifi_net_t found[SN_MAX_NETS];
    static sn_limit_t limit;
    int n = sn_net_scan(found);
    if (n < 0) {
        return;
    }
    bool encrypted = sn_store()->wifi_pass[0] != '\0', save = false;
    for (int i = 0; i < n; i++) {
        if (!found[i].own) {
            continue;
        }
        char mac[18];
        uint32_t rep;
        bool changed;
        sn_lock();
        sn_ap_verdict_t v = sn_ap_check(sn_store()->aps, found[i].bssid, encrypted && found[i].open, learning(), &changed);
        sn_unlock();
        save |= changed;
        sn_format_mac(found[i].bssid, mac);
        if (v != SN_AP_WEAKER && v != SN_AP_UNKNOWN) {
            continue;
        }
        sn_limit_verdict_t r = sn_limit_hit(&limit, mac_key(v, found[i].bssid), sn_uptime(),
                                            v == SN_AP_WEAKER ? MUTE_S : 24 * 3600, 5, &rep);
        if (r == SN_SUMMARY) {
            sn_event(SN_Q_NETWORK, SN_ALERT, "evil_twin",
                     "Even more access points use your Wi-Fi name: someone nearby is faking your network");
        } else if (r == SN_REPORT && v == SN_AP_WEAKER) {
            sn_event(SN_Q_NETWORK, SN_ALERT, "evil_twin",
                     "Fake copy of your Wi-Fi: %s uses its name without your password (channel %u, %d dBm)", mac,
                     found[i].channel, found[i].rssi);
        } else if (r == SN_REPORT) {
            sn_event(SN_Q_NETWORK, SN_ALERT, "evil_twin",
                     "Unknown access point uses your Wi-Fi name: %s (channel %u, %d dBm). Trust it if it's yours", mac,
                     found[i].channel, found[i].rssi);
        }
    }
    sn_lock();
    memcpy(s_nets, found, sizeof(s_nets));
    s_nnets = n;
    if (save) {
        sn_store_save_aps();
    }
    sn_unlock();
}

// Handles observations until the queue stayed empty for `wait` ticks or that time has passed.
static void drain(TickType_t wait, bool *save)
{
    TickType_t start = xTaskGetTickCount(), used = 0;
    obs_t o;
    while (used <= wait && xQueueReceive(s_queue, &o, wait - used) == pdTRUE) {
        switch (o.type) {
        case OBS_ARP: on_arp(&o.arp, save); break;
        case OBS_SYN: on_syn(&o.syn); break;
        case OBS_DEAUTH: on_deauth(&o.deauth.frame, o.deauth.ours); break;
        }
        used = xTaskGetTickCount() - start;
    }
}

static void finish_learning(void)
{
    sn_store_save_learned();
    sn_store_save_devices();
    sn_lock();
    int devices = sn_dev_count(&sn_store()->devices, SN_DEV_KNOWN), aps = 0;
    for (int i = 0; i < SN_MAX_APS; i++) {
        aps += sn_store()->aps[i].used && sn_store()->aps[i].trusted;
    }
    sn_unlock();
    sn_event(SN_Q_DEVICE, SN_INFO | SN_PUSH, "learning",
             "Learning finished: %d devices and %d access points are now trusted. Please check the list", devices, aps);
}

static void guard_task(void *arg)
{
    uint32_t next_scan = 0, last_save = 0;
    bool save = false, monitoring = false;
    s_learn_until = sn_uptime() + CONFIG_SENTINEL_LEARN_S;
    for (;;) {
        drain(pdMS_TO_TICKS(500), &save);
        uint32_t now = sn_uptime();
        sn_net_info_t net;
        bool up = sn_net_info(&net);
        memcpy(s_my_mac, net.mac, 6);
        s_my_mask = net.mask;
        s_my_ip = net.ip; // 0 while offline: tap_input() then ignores everything
        s_status.lan_watch = up && esp_netif_tcpip_exec(install_tap, NULL) == ESP_OK;
        if (up && !monitoring) {
            monitoring = true; // stays on across reconnects
            s_status.wifi_monitor = sn_net_start_monitor();
        }
        if (up && now >= next_scan) {
            // More often while learning, so devices that sleep are caught too.
            next_scan = now + (learning() ? 20 : CONFIG_SENTINEL_SCAN_S);
            scan_wifi();
            scan_lan(&save);
        }
        if (learning() && now >= s_learn_until) {
            finish_learning();
            save = false;
        }
        if (save && now - last_save >= SAVE_EVERY_S && sn_store_save_devices() == ESP_OK) {
            save = false;
            last_save = now;
        }
    }
}

// ---------------------------------------------------------------------------
bool sn_guard_set_ports(const char *text)
{
    uint16_t p[SN_MAX_PORTS];
    int n = sn_parse_ports(text, 80, p); // 80 is our own web interface
    if (n < 0) {
        return false;
    }
    s_nports = 0;
    memcpy(s_ports, p, sizeof(p[0]) * n);
    s_nports = n;
    if (sn_honeypot_listen(p, n) != ESP_OK) {
        ESP_LOGW(TAG, "some honeypot ports could not be opened"); // contact with them is still reported
    }
    return true;
}

void sn_guard_status(sn_guard_status_t *out)
{
    *out = s_status;
    uint32_t now = sn_uptime();
    out->learning_left_s = !learning() ? 0 : now < s_learn_until ? (int)(s_learn_until - now) : 1;
}

int sn_guard_networks(sn_wifi_net_t out[SN_MAX_NETS])
{
    sn_lock();
    memcpy(out, s_nets, sizeof(s_nets));
    int n = s_nnets;
    sn_unlock();
    return n;
}

esp_err_t sn_guard_start(void)
{
    s_queue = xQueueCreate(QUEUE_LEN, sizeof(obs_t));
    if (!s_queue || xTaskCreate(guard_task, "guard", 5120, NULL, 6, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    sn_guard_set_ports(sn_store()->ports);
    return ESP_OK;
}
