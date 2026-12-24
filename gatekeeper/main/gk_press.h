// Turns the button into a decision: a short press approves, holding it refuses. Portable.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define GK_ARM_MS 2000 // ignored after a request appears: a press then was meant for something else
#define GK_MIN_MS 50
#define GK_HOLD_MS 1500

typedef enum { GK_NOTHING, GK_APPROVE, GK_DENY } gk_press_result_t;

typedef struct {
    uint32_t asked, since;
    bool ready, down; // ready: seen released after the arming time
} gk_press_t;

void gk_press_begin(gk_press_t *p, uint32_t now);
gk_press_result_t gk_press_step(gk_press_t *p, bool down, uint32_t now); // call every few milliseconds
