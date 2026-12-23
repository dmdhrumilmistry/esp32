// The honeypot's bait: ports that look open and greet like a real service. Nothing a visitor sends is
// parsed, stored or answered. Detection happens in sn_guard.c on the first packet, which also catches
// scanners that never complete a connection.
#pragma once

#include <stdint.h>
#include "esp_err.h"

esp_err_t sn_honeypot_listen(const uint16_t *ports, int n); // replaces the previous list
