// encode: length-prefixed records on stdin, encoded on stdout | go LINE | keep HEX FULL
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "link.h"

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "encode")) {
        unsigned char h[2];
        while (fread(h, 1, 2, stdin) == 2) {
            size_t n = h[0] | (size_t)h[1] << 8;
            uint8_t *in = malloc(n ? n : 1), *out = malloc(LINK_ENCODED(n)); // exact sizes: ASan catches overruns
            if (fread(in, 1, n, stdin) != n) return 2;
            fwrite(out, 1, link_encode(in, n, out), stdout);
            free(in);
            free(out);
        }
    } else if (argc == 3 && !strcmp(argv[1], "go")) {
        link_go_t g;
        if (!link_parse_go(argv[2], &g)) return 1;
        printf("%d %d %u %u %d\n", g.wifi, g.ble, g.channels, g.dwell_ms, g.full);
    } else if (argc == 4 && !strcmp(argv[1], "keep")) {
        size_t n = strlen(argv[2]) / 2;
        uint8_t *f = malloc(n ? n : 1);
        for (size_t i = 0; i < n; i++) {
            unsigned v;
            sscanf(argv[2] + 2 * i, "%2x", &v);
            f[i] = (uint8_t)v;
        }
        printf("%zu\n", link_wifi_keep(f, n, atoi(argv[3])));
        free(f);
    } else {
        return 2;
    }
    return 0;
}
