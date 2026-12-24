#include "gk_text.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

void gk_hex(const uint8_t *in, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) {
        sprintf(out + 2 * i, "%02x", in[i]);
    }
    out[2 * n] = '\0';
}

static int digit(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }

int gk_unhex(const char *s, size_t len, uint8_t *out, size_t max)
{
    if (len % 2 || len / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < len; i += 2) {
        int a = digit(s[i]), b = digit(s[i + 1]);
        if (a < 0 || b < 0) {
            return -1;
        }
        out[i / 2] = (uint8_t)(a << 4 | b);
    }
    return (int)(len / 2);
}

bool gk_is_nonce(const char *s)
{
    uint8_t b[GK_NONCE_LEN / 2];
    return strlen(s) == GK_NONCE_LEN && gk_unhex(s, GK_NONCE_LEN, b, sizeof(b)) > 0;
}

bool gk_same(const char *a, const char *b)
{
    size_t n = strlen(b);
    unsigned diff = strlen(a) != n;
    for (size_t i = 0; i < n && !(diff && i >= strlen(a)); i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return !diff;
}

void gk_statement(char out[GK_STATEMENT_LEN], const char *decision, uint64_t counter, const char *nonce, const uint8_t hash[32])
{
    char h[65];
    gk_hex(hash, 32, h);
    snprintf(out, GK_STATEMENT_LEN, "gatekeeper 1\n%s\n%" PRIu64 "\n%s\n%s\n", decision, counter, nonce, h);
}
