#include "gk_key.h"

#include <string.h>
#include "bootloader_random.h"
#include "esp_check.h"
#include "esp_random.h"
#include "gk_text.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "nvs_flash.h"

#define TAG "key"

static gk_config_t s_cfg;
static nvs_handle_t s_nvs;

const gk_config_t *gk_config(void) { return &s_cfg; }

static int rng(void *ctx, unsigned char *out, size_t n)
{
    esp_fill_random(out, n);
    return 0;
}

// Computes the public key from the private one, or makes a new pair first.
static bool key_pair(bool create)
{
    mbedtls_ecdsa_context k;
    mbedtls_ecdsa_init(&k);
    uint8_t pub[65];
    size_t n = 0;
    int err = create ? mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &k, rng, NULL)
                     : mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &k, s_cfg.priv, 32);
    if (!err && create) {
        err = mbedtls_mpi_write_binary(&k.MBEDTLS_PRIVATE(d), s_cfg.priv, 32);
    }
    if (!err) {
        err = mbedtls_ecp_mul(&k.MBEDTLS_PRIVATE(grp), &k.MBEDTLS_PRIVATE(Q), &k.MBEDTLS_PRIVATE(d), &k.MBEDTLS_PRIVATE(grp).G, rng, NULL);
    }
    if (!err) {
        err = mbedtls_ecp_point_write_binary(&k.MBEDTLS_PRIVATE(grp), &k.MBEDTLS_PRIVATE(Q), MBEDTLS_ECP_PF_UNCOMPRESSED, &n, pub, sizeof(pub));
    }
    mbedtls_ecdsa_free(&k);
    if (err || n != sizeof(pub)) {
        return false;
    }
    gk_hex(pub, sizeof(pub), s_cfg.pub);
    return true;
}

esp_err_t gk_key_load(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_RETURN_ON_ERROR(nvs_flash_erase(), TAG, "erase");
        err = nvs_flash_init();
    }
    ESP_RETURN_ON_ERROR(err, TAG, "nvs");
    ESP_RETURN_ON_ERROR(nvs_open("gatekeeper", NVS_READWRITE, &s_nvs), TAG, "open");
    size_t n = sizeof(s_cfg);
    if (nvs_get_blob(s_nvs, "config", &s_cfg, &n) != ESP_OK || n != sizeof(s_cfg) || !key_pair(false)) {
        memset(&s_cfg, 0, sizeof(s_cfg));
        return ESP_OK;
    }
    nvs_get_u64(s_nvs, "counter", &s_cfg.counter);
    return ESP_OK;
}

esp_err_t gk_key_setup(const uint8_t *ssid, int ssid_len, const uint8_t *pass, int pass_len)
{
    static const char alphabet[] = "abcdefghijkmnpqrstuvwxyz23456789"; // 32, no look-alikes
    memset(&s_cfg, 0, sizeof(s_cfg));
    memcpy(s_cfg.ssid, ssid, ssid_len);
    memcpy(s_cfg.pass, pass, pass_len);
    uint8_t r[16];
    bootloader_random_enable(); // without a running radio, the generator needs another source of noise
    bool ok = key_pair(true);
    esp_fill_random(r, sizeof(r));
    gk_hex(r, sizeof(r), s_cfg.token);
    esp_fill_random(r, 12);
    bootloader_random_disable();
    for (int i = 0; i < 12; i++) {
        s_cfg.view[i] = alphabet[r[i] % 32];
    }
    s_cfg.ready = true;
    esp_err_t err = ok ? nvs_set_blob(s_nvs, "config", &s_cfg, sizeof(s_cfg)) : ESP_FAIL;
    err = err == ESP_OK ? nvs_set_u64(s_nvs, "counter", 0) : err;
    err = err == ESP_OK ? nvs_commit(s_nvs) : err;
    if (err != ESP_OK) {
        memset(&s_cfg, 0, sizeof(s_cfg));
    }
    return err;
}

esp_err_t gk_key_wipe(void)
{
    nvs_close(s_nvs);
    mbedtls_platform_zeroize(&s_cfg, sizeof(s_cfg));
    return nvs_flash_erase(); // really erases, where deleting an entry would leave the key in flash
}

esp_err_t gk_key_sign(const char *decision, const char *nonce, const uint8_t hash[32], uint64_t *counter, char sig[161])
{
    // Saved first: a number must never be used twice, not even after a power cut.
    ESP_RETURN_ON_ERROR(nvs_set_u64(s_nvs, "counter", s_cfg.counter + 1), TAG, "counter");
    ESP_RETURN_ON_ERROR(nvs_commit(s_nvs), TAG, "counter");
    *counter = ++s_cfg.counter;
    char text[GK_STATEMENT_LEN];
    gk_statement(text, decision, *counter, nonce, hash);
    uint8_t h[32], der[80]; // a P-256 signature has at most 72 bytes
    size_t n = 0;
    mbedtls_sha256((const uint8_t *)text, strlen(text), h, 0);
    mbedtls_ecdsa_context k;
    mbedtls_ecdsa_init(&k);
    int err = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &k, s_cfg.priv, 32);
    if (!err) {
        err = mbedtls_ecdsa_write_signature(&k, MBEDTLS_MD_SHA256, h, sizeof(h), der, sizeof(der), &n, rng, NULL);
    }
    mbedtls_ecdsa_free(&k);
    if (err) {
        return ESP_FAIL;
    }
    gk_hex(der, n, sig);
    return ESP_OK;
}
