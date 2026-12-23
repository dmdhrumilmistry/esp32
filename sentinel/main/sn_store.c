#include "sn_store.h"

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"

static const char *NS = "sentinel";
static sn_store_t s;
static SemaphoreHandle_t s_mutex;

sn_store_t *sn_store(void) { return &s; }
void sn_lock(void) { xSemaphoreTakeRecursive(s_mutex, portMAX_DELAY); }
void sn_unlock(void) { xSemaphoreGiveRecursive(s_mutex); }

static bool get_blob(nvs_handle_t h, const char *key, void *out, size_t len)
{
    size_t n = 0;
    if (nvs_get_blob(h, key, NULL, &n) != ESP_OK || n != len) {
        return false; // missing, or written by a version with another layout
    }
    return nvs_get_blob(h, key, out, &n) == ESP_OK;
}

static void get_str(nvs_handle_t h, const char *key, char *out, size_t len, const char *def)
{
    if (nvs_get_str(h, key, out, &len) != ESP_OK) {
        strcpy(out, def);
    }
}

esp_err_t sn_store_load(void)
{
    s_mutex = xSemaphoreCreateRecursiveMutex();
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (!s_mutex || err != ESP_OK) {
        return s_mutex ? err : ESP_ERR_NO_MEM;
    }
    get_str(h, "ssid", s.ssid, sizeof(s.ssid), "");
    get_str(h, "wifi_pass", s.wifi_pass, sizeof(s.wifi_pass), "");
    get_str(h, "alert_url", s.alert_url, sizeof(s.alert_url), "");
    get_str(h, "ports", s.ports, sizeof(s.ports), "22, 23");
    get_str(h, "alert_old", s.alert_old, sizeof(s.alert_old), "");
    get_blob(h, "gw", &s.gw, sizeof(s.gw));
    uint8_t admin[48];
    s.admin_set = get_blob(h, "admin", admin, sizeof(admin));
    if (s.admin_set) {
        memcpy(s.admin_salt, admin, 16);
        memcpy(s.admin_hash, admin + 16, 32);
    } else { // written by the first version
        s.admin_set = get_blob(h, "adm_salt", s.admin_salt, 16) && get_blob(h, "adm_hash", s.admin_hash, 32);
    }
    s.token_set = get_blob(h, "token", s.token_hash, 32);
    get_blob(h, "aps", s.aps, sizeof(s.aps));
    get_blob(h, "devices", s.devices.id, sizeof(s.devices.id));
    uint8_t v = 0;
    s.learned = nvs_get_u8(h, "learned", &v) == ESP_OK && v;
    nvs_close(h);
    return ESP_OK;
}

typedef enum { STR, BLOB, U8, ERASE } kind_t;

static esp_err_t put(const char *key, kind_t kind, const void *data, size_t len)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    switch (kind) {
    case STR: err = nvs_set_str(h, key, data); break;
    case BLOB: err = nvs_set_blob(h, key, data, len); break;
    case U8: err = nvs_set_u8(h, key, *(const uint8_t *)data); break;
    case ERASE:
        err = nvs_erase_key(h, key);
        if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;
        break;
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

// Saves to flash first, so a failed write never leaves RAM and flash disagreeing.
static esp_err_t set_str(const char *key, char *dst, size_t len, const char *v)
{
    if (strlen(v) >= len) {
        return ESP_ERR_INVALID_SIZE;
    }
    sn_lock();
    esp_err_t err = put(key, STR, v, 0);
    if (err == ESP_OK && dst != v) {
        strcpy(dst, v);
    }
    sn_unlock();
    return err;
}

esp_err_t sn_store_save_wifi(const char *ssid, const char *pass)
{
    esp_err_t err = set_str("wifi_pass", s.wifi_pass, sizeof(s.wifi_pass), pass);
    return err == ESP_OK ? set_str("ssid", s.ssid, sizeof(s.ssid), ssid) : err;
}

esp_err_t sn_store_save_admin(const uint8_t salt[16], const uint8_t hash[32])
{
    // One blob: losing power between two writes would leave a password that never matches.
    uint8_t admin[48];
    memcpy(admin, salt, 16);
    memcpy(admin + 16, hash, 32);
    sn_lock();
    esp_err_t err = put("admin", BLOB, admin, sizeof(admin));
    if (err == ESP_OK) {
        memcpy(s.admin_salt, salt, 16);
        memcpy(s.admin_hash, hash, 32);
        s.admin_set = true;
    }
    sn_unlock();
    return err;
}

esp_err_t sn_store_save_token(const uint8_t *hash)
{
    sn_lock();
    esp_err_t err = hash ? put("token", BLOB, hash, 32) : put("token", ERASE, NULL, 0);
    if (err == ESP_OK) {
        s.token_set = hash != NULL;
        if (hash) memcpy(s.token_hash, hash, 32);
    }
    sn_unlock();
    return err;
}

esp_err_t sn_store_save_alert_url(const char *url) { return set_str("alert_url", s.alert_url, sizeof(s.alert_url), url); }
esp_err_t sn_store_save_alert_old(const char *url) { return set_str("alert_old", s.alert_old, sizeof(s.alert_old), url); }
esp_err_t sn_store_save_ports(const char *ports) { return set_str("ports", s.ports, sizeof(s.ports), ports); }

esp_err_t sn_store_save_learned(void)
{
    uint8_t v = 1;
    sn_lock();
    s.learned = true;
    esp_err_t err = put("learned", U8, &v, 1);
    sn_unlock();
    return err;
}

esp_err_t sn_store_save_gw(uint32_t ip, const uint8_t mac[6])
{
    sn_lock();
    s.gw.ip = ip;
    memcpy(s.gw.mac, mac, 6);
    esp_err_t err = put("gw", BLOB, &s.gw, sizeof(s.gw));
    sn_unlock();
    return err;
}

esp_err_t sn_store_save_aps(void)
{
    sn_lock();
    esp_err_t err = put("aps", BLOB, s.aps, sizeof(s.aps));
    sn_unlock();
    return err;
}

esp_err_t sn_store_save_devices(void)
{
    sn_lock();
    esp_err_t err = put("devices", BLOB, s.devices.id, sizeof(s.devices.id));
    sn_unlock();
    return err;
}

esp_err_t sn_store_factory_reset(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_erase_all(h);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}
