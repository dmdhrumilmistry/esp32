#pragma once

#include "esp_err.h"

// Connects with the saved settings and stays connected. on_ip runs each time an address was received.
esp_err_t gk_net_start(void (*on_ip)(const char *ip));
