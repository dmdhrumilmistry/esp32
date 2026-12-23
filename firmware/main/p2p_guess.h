// Limits password guessing. Portable: the caller passes seconds since boot.
#pragma once

#include <stdbool.h>
#include <stdint.h>

// Locks out the guessing address, not everyone: otherwise anyone on the network could keep the owner
// out. After many failures from many addresses, only addresses that logged in before may still try.
#define P2P_GUESS_SLOTS 16
#define P2P_GUESS_MAX 5
#define P2P_GUESS_LOCK_S 60   // doubles with each further lockout, up to about an hour
#define P2P_GUESS_TOTAL 100   // per hour, all addresses together
#define P2P_GUESS_WINDOW_S 3600
typedef struct {
    struct {
        uint32_t ip, last, locked_until;
        uint8_t fails, locks;
        bool good;           // logged in from here before
        bool used;
    } s[P2P_GUESS_SLOTS];
    uint32_t total, total_since;  // failures in the current hour
} p2p_guess_t;

uint32_t p2p_guess_locked(const p2p_guess_t *g, uint32_t ip, uint32_t now);         // seconds left, 0 = may try
void p2p_guess_result(p2p_guess_t *g, uint32_t ip, uint32_t now, bool correct);
