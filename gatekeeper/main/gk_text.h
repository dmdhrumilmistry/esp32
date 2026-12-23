// What gets signed, and input checks. Portable.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GK_NONCE_LEN 32 // hex digits
#define GK_STATEMENT_LEN 160

// "gatekeeper 1\n<decision>\n<counter>\n<nonce>\n<SHA-256 of the text, hex>\n"
void gk_statement(char out[GK_STATEMENT_LEN], const char *decision, uint64_t counter, const char *nonce, const uint8_t hash[32]);
bool gk_is_nonce(const char *s); // lower-case hex of the right length
void gk_hex(const uint8_t *in, size_t n, char *out); // 2n + 1 characters
int gk_unhex(const char *s, size_t len, uint8_t *out, size_t max); // bytes, or -1
bool gk_same(const char *a, const char *b); // takes equally long whatever differs
