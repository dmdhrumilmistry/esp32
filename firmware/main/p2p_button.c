#include "p2p_button.h"

#define DEBOUNCE_MS 30
#define SHORT_MS 800
#define GROUP_MS 3000
#define WARN_MS 1500
#define RESET_MS 5000

p2p_button_event_t p2p_button_sample(p2p_button_t *b, bool pressed, int64_t now_ms)
{
    if (pressed != b->raw) {
        b->raw = pressed;
        b->raw_ms = now_ms;
    }
    if (b->raw != b->down && now_ms - b->raw_ms >= DEBOUNCE_MS) {
        b->down = b->raw;
        if (b->down) {
            b->down_ms = b->raw_ms;
            b->warned = b->held = false;
            if (b->presses == 0 || b->raw_ms - b->first_ms > GROUP_MS) {
                b->first_ms = b->raw_ms;
                b->presses = 0;
            }
            return P2P_BUTTON_NONE;
        }
        if (b->raw_ms - b->down_ms > SHORT_MS || b->raw_ms - b->first_ms > GROUP_MS) {
            b->presses = 0;
        } else if (++b->presses == 3) {
            b->presses = 0;
            return P2P_BUTTON_WIFI;
        }
        return P2P_BUTTON_NONE;
    }
    if (b->down && !b->warned && now_ms - b->down_ms >= WARN_MS) {
        b->warned = true;
        return P2P_BUTTON_RESET_SOON;
    }
    if (b->down && !b->held && now_ms - b->down_ms >= RESET_MS) {
        b->held = true;
        return P2P_BUTTON_RESET;
    }
    return P2P_BUTTON_NONE;
}
