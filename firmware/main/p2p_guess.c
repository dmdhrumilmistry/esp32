#include "p2p_guess.h"

#include <string.h>

static int guess_find(const p2p_guess_t *g, uint32_t ip)
{
    for (int i = 0; i < P2P_GUESS_SLOTS; i++) {
        if (g->s[i].used && g->s[i].ip == ip) return i;
    }
    return -1;
}

uint32_t p2p_guess_locked(const p2p_guess_t *g, uint32_t ip, uint32_t now)
{
    int i = guess_find(g, ip);
    if (i >= 0 && now < g->s[i].locked_until) {
        return g->s[i].locked_until - now;
    }
    uint32_t age = now - g->total_since;
    if (g->total >= P2P_GUESS_TOTAL && age < P2P_GUESS_WINDOW_S && (i < 0 || !g->s[i].good)) {
        return P2P_GUESS_WINDOW_S - age;
    }
    return 0;
}

void p2p_guess_result(p2p_guess_t *g, uint32_t ip, uint32_t now, bool correct)
{
    int i = guess_find(g, ip);
    for (int k = 0; i < 0 && k < P2P_GUESS_SLOTS; k++) {
        if (!g->s[k].used) i = k;
    }
    if (i < 0) { // table full: replace the oldest entry, but keep good addresses against failing ones
        for (int k = 0; k < P2P_GUESS_SLOTS; k++) {
            if (g->s[k].good && !correct) continue;
            if (i < 0 || g->s[k].last < g->s[i].last) i = k;
        }
    }
    if (!correct) {
        if (g->total == 0 || now - g->total_since >= P2P_GUESS_WINDOW_S) {
            g->total_since = now;
            g->total = 0;
        }
        g->total++;
    }
    if (i < 0) {
        return; // only good addresses in the table: the total above still counts
    }
    if (!g->s[i].used || g->s[i].ip != ip) {
        memset(&g->s[i], 0, sizeof(g->s[i]));
        g->s[i].used = true;
        g->s[i].ip = ip;
    }
    g->s[i].last = now;
    if (correct) {
        g->s[i].good = true;
        g->s[i].fails = g->s[i].locks = 0;
    } else if (++g->s[i].fails >= P2P_GUESS_MAX) {
        g->s[i].fails = 0;
        g->s[i].locked_until = now + (P2P_GUESS_LOCK_S << g->s[i].locks);
        if (g->s[i].locks < 6) g->s[i].locks++;
    }
}
