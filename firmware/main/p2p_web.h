#pragma once

#include <stdbool.h>
#include "esp_err.h"

typedef enum {
    P2P_WEB_ADMIN,
    P2P_WEB_SETUP,    // first start: Wi-Fi and admin password
    P2P_WEB_RECOVERY, // someone pressed the button on the device: Wi-Fi settings without a login, and nothing else
} p2p_web_mode_t;

// Serves the single-page UI and its JSON API.
esp_err_t p2p_web_start(p2p_web_mode_t mode);
