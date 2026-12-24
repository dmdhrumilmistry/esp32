// press START: "until down" lines on stdin, sampled every 10 ms | statement DECISION COUNTER NONCE HASH | nonce S | same A B
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gk_press.h"
#include "gk_text.h"

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "press")) {
        gk_press_t p;
        uint32_t start = (uint32_t)strtoul(argv[2], NULL, 10), t = 0, until;
        int down;
        gk_press_begin(&p, start);
        while (scanf("%" SCNu32 " %d", &until, &down) == 2) {
            for (; t < until; t += 10) {
                gk_press_result_t r = gk_press_step(&p, down, start + t);
                if (r != GK_NOTHING) {
                    printf("%s %u\n", r == GK_APPROVE ? "approve" : "deny", (unsigned)t);
                    return 0;
                }
            }
        }
        puts("nothing");
    } else if (argc == 6 && !strcmp(argv[1], "statement")) {
        uint8_t h[32];
        char out[GK_STATEMENT_LEN];
        if (gk_unhex(argv[5], strlen(argv[5]), h, 32) != 32) return 1;
        gk_statement(out, argv[2], strtoull(argv[3], NULL, 10), argv[4], h);
        fputs(out, stdout);
    } else if (argc == 3 && !strcmp(argv[1], "nonce")) {
        puts(gk_is_nonce(argv[2]) ? "yes" : "no");
    } else if (argc == 4 && !strcmp(argv[1], "same")) {
        char *a = strdup(argv[2]), *b = strdup(argv[3]); // own allocations: ASan catches overruns
        puts(gk_same(a, b) ? "yes" : "no");
        free(a);
        free(b);
    } else {
        return 2;
    }
    return 0;
}
