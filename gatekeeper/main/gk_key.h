// Everything that is kept in flash: signing key, access tokens, Wi-Fi settings and the counter.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct {
    bool ready;        // set up
    char ssid[33], pass[64];
    char token[33];    // lets a computer ask
    char view[13];     // lets a phone see the request
    char pub[131];     // public key: 04, X, Y in hex
    uint8_t priv[32];
    uint64_t counter;  // of the last decision
} gk_config_t;

const gk_config_t *gk_config(void);
esp_err_t gk_key_load(void);
// Makes a new key and new tokens. Call before the radio starts.
esp_err_t gk_key_setup(const uint8_t *ssid, int ssid_len, const uint8_t *pass, int pass_len);
esp_err_t gk_key_wipe(void);
// Signs a decision with the next counter value. sig: hex of the DER signature.
esp_err_t gk_key_sign(const char *decision, const char *nonce, const uint8_t hash[32], uint64_t *counter, char sig[161]);
