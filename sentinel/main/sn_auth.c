#include "sn_auth.h"

#include <stdio.h>
#include <string.h>
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#include "sn_store.h"

#define ITERATIONS 20000
#define MAX_SESSIONS 4
#define SESSION_IDLE_US (30LL * 60 * 1000000)
#define MAX_FAILS 5
#define LOCKOUT_US (60LL * 1000000)

// Only the web server task touches this state, so it needs no lock.
static struct {
    uint8_t hash[32];
    int64_t expires;
} s_sessions[MAX_SESSIONS];
static int s_fails;
static int64_t s_locked_until;

static bool derive(const char *password, const uint8_t salt[16], uint8_t out[32])
{
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)password, strlen(password), salt,
                                         16, ITERATIONS, 32, out) == 0;
}

// Tokens are 256 random bits, so a plain hash is enough to store or compare them safely.
static bool hash_token(const char *token, uint8_t out[32])
{
    return strlen(token) == SN_TOKEN_HEX &&
           mbedtls_sha256((const unsigned char *)token, SN_TOKEN_HEX, out, 0) == 0;
}

static void random_token(char out[SN_TOKEN_HEX + 1])
{
    uint8_t r[SN_TOKEN_HEX / 2];
    esp_fill_random(r, sizeof(r)); // true random numbers: Wi-Fi is always running at this point
    for (size_t i = 0; i < sizeof(r); i++) {
        snprintf(out + 2 * i, 3, "%02x", r[i]);
    }
    mbedtls_platform_zeroize(r, sizeof(r));
}

esp_err_t sn_auth_set_password(const char *password)
{
    uint8_t salt[16], hash[32];
    esp_fill_random(salt, sizeof(salt));
    if (!derive(password, salt, hash)) {
        return ESP_FAIL;
    }
    esp_err_t err = sn_store_save_admin(salt, hash);
    mbedtls_platform_zeroize(hash, sizeof(hash));
    if (err == ESP_OK) {
        memset(s_sessions, 0, sizeof(s_sessions));
    }
    return err;
}

bool sn_auth_check_password(const char *password, int *locked_s)
{
    int64_t now = esp_timer_get_time();
    *locked_s = 0;
    if (now < s_locked_until) {
        *locked_s = (int)((s_locked_until - now) / 1000000) + 1;
        return false;
    }
    const sn_store_t *st = sn_store();
    uint8_t hash[32];
    bool ok = st->admin_set && derive(password, st->admin_salt, hash) &&
              mbedtls_ct_memcmp(hash, st->admin_hash, 32) == 0;
    mbedtls_platform_zeroize(hash, sizeof(hash));
    if (ok) {
        s_fails = 0;
    } else if (++s_fails >= MAX_FAILS) {
        s_fails = 0;
        s_locked_until = now + LOCKOUT_US;
        *locked_s = (int)(LOCKOUT_US / 1000000);
    }
    return ok;
}

void sn_auth_new_session(char token[SN_TOKEN_HEX + 1])
{
    int slot = 0;
    for (int i = 1; i < MAX_SESSIONS; i++) {
        if (s_sessions[i].expires < s_sessions[slot].expires) slot = i; // expired or oldest
    }
    random_token(token);
    hash_token(token, s_sessions[slot].hash);
    s_sessions[slot].expires = esp_timer_get_time() + SESSION_IDLE_US;
}

static int find(const char *token)
{
    uint8_t h[32];
    int64_t now = esp_timer_get_time();
    for (int i = 0; hash_token(token, h) && i < MAX_SESSIONS; i++) {
        if (s_sessions[i].expires > now && mbedtls_ct_memcmp(s_sessions[i].hash, h, 32) == 0) {
            return i;
        }
    }
    return -1;
}

bool sn_auth_session_valid(const char *token)
{
    int i = find(token);
    if (i >= 0) {
        s_sessions[i].expires = esp_timer_get_time() + SESSION_IDLE_US;
    }
    return i >= 0;
}

void sn_auth_end_session(const char *token)
{
    int i = find(token);
    if (i >= 0) {
        memset(&s_sessions[i], 0, sizeof(s_sessions[i]));
    }
}

esp_err_t sn_auth_new_mcp_token(char token[SN_TOKEN_HEX + 1])
{
    uint8_t h[32];
    random_token(token);
    return hash_token(token, h) ? sn_store_save_token(h) : ESP_FAIL;
}

bool sn_auth_mcp_token_valid(const char *token)
{
    uint8_t h[32];
    return sn_store()->token_set && hash_token(token, h) && mbedtls_ct_memcmp(h, sn_store()->token_hash, 32) == 0;
}
