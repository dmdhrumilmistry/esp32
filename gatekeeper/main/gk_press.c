#include "gk_press.h"

void gk_press_begin(gk_press_t *p, uint32_t now) { *p = (gk_press_t){.asked = now}; }

gk_press_result_t gk_press_step(gk_press_t *p, bool down, uint32_t now)
{
    if (!p->ready) {
        p->ready = now - p->asked >= GK_ARM_MS && !down;
        return GK_NOTHING;
    }
    if (down && !p->down) {
        p->down = true;
        p->since = now;
    } else if (down && now - p->since >= GK_HOLD_MS) {
        return GK_DENY;
    } else if (!down && p->down) {
        p->down = false;
        return now - p->since >= GK_MIN_MS ? GK_APPROVE : GK_NOTHING;
    }
    return GK_NOTHING;
}
