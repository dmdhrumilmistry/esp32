// What the BOOT button means: three short presses ask for new Wi-Fi settings, holding it wipes the device.
// Portable: host-tested by tests/test_button.py.
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum { P2P_BUTTON_NONE, P2P_BUTTON_WIFI, P2P_BUTTON_RESET_SOON, P2P_BUTTON_RESET } p2p_button_event_t;

typedef struct {
    bool raw, down;        // last sample; debounced state
    int64_t raw_ms;        // when raw last changed
    int64_t down_ms;       // start of this press
    int64_t first_ms;      // start of the first press of the group
    int presses;
    bool warned, held;     // held: too long for a short press
} p2p_button_t;

// Call every 10-50 ms. Each event is reported once; WIFI on the release, when the pin is safe for a restart.
p2p_button_event_t p2p_button_sample(p2p_button_t *b, bool pressed, int64_t now_ms);
