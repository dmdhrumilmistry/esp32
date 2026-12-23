// Host CLI around Sentinel's portable modules, driven by tests/test_core.py. Built with ASan + UBSan.
//   sn_host arp|syn|deauth <frame_hex>          parsed fields, or "none"
//   sn_host mac <text> | sanitize <hex> | ports <text>
//   sn_host mute|rate|limit|flood|guess|ap|gw|dev|alertq   reads one operation per line from stdin
//   sn_host url <url> | body <url> <text>
//   sn_host mcp <version|-> <method|-> <name|-> JSON-RPC body on stdin: "<http status>\n<body>"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sn_alertq.h"
#include "sn_detect.h"
#include "sn_devices.h"
#include "sn_frames.h"
#include "sn_mcp.h"

static uint8_t *unhex(const char *s, size_t *n)
{
    *n = strlen(s) / 2;
    uint8_t *b = malloc(*n ? *n : 1); // exact size, so ASan catches any over-read
    for (size_t i = 0; i < *n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) exit(2);
        b[i] = (uint8_t)v;
    }
    return b;
}

static char *fake_run(sn_mcp_tool_t tool, const sn_mcp_args_t *a)
{
    char buf[128];
    snprintf(buf, sizeof(buf), "{\"tool\":%d,\"limit\":%d,\"min\":%d,\"new\":%d}", tool, a->limit, a->min_severity,
             a->unreviewed_only);
    return strdup(buf);
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "";
    char line[1024], m1[18], m2[18], ip[16];
    if (argc == 3 && (!strcmp(cmd, "arp") || !strcmp(cmd, "syn") || !strcmp(cmd, "deauth"))) {
        size_t n;
        uint8_t *f = unhex(argv[2], &n);
        sn_arp_t a;
        sn_syn_t s;
        sn_deauth_t d;
        if (cmd[0] == 'a' && sn_parse_arp(f, n, &a)) {
            sn_format_mac(a.mac, m1);
            sn_format_ip(a.ip, ip);
            printf("%s %s\n", m1, ip);
        } else if (cmd[0] == 's' && sn_parse_syn(f, n, &s)) {
            char dst[16];
            sn_format_mac(s.mac, m1);
            sn_format_ip(s.src, ip);
            sn_format_ip(s.dst, dst);
            printf("%s %s %s %u\n", m1, ip, dst, s.dport);
        } else if (cmd[0] == 'd' && sn_parse_deauth(f, n, &d)) {
            sn_format_mac(d.dst, m1);
            sn_format_mac(d.bssid, m2);
            printf("%s %s %s\n", d.disassoc ? "disassoc" : "deauth", m1, m2);
        } else {
            puts("none");
        }
        free(f);
    } else if (!strcmp(cmd, "mac") && argc == 3) {
        uint8_t mac[6];
        if (!sn_parse_mac(argv[2], mac)) return 3;
        sn_format_mac(mac, m1);
        printf("%s %d\n", m1, sn_mac_is_random(mac));
    } else if (!strcmp(cmd, "sanitize") && argc == 3) {
        size_t n;
        char out[33];
        uint8_t *b = unhex(argv[2], &n);
        sn_sanitize(b, n, out, sizeof(out));
        puts(out);
        free(b);
    } else if (!strcmp(cmd, "ports") && argc == 3) {
        uint16_t p[SN_MAX_PORTS];
        int n = sn_parse_ports(argv[2], 80, p);
        printf("%d", n);
        for (int i = 0; i < n; i++) printf(" %u", p[i]);
        puts("");
    } else if (!strcmp(cmd, "mute")) { // key now
        static sn_mute_t m;
        uint64_t key;
        uint32_t now, rep;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%" SCNu64 " %" SCNu32, &key, &now) == 2) {
            bool r = sn_mute_hit(&m, key, now, 600, &rep);
            printf("%d %" PRIu32 "\n", r, rep);
        }
    } else if (!strcmp(cmd, "rate")) { // now
        static sn_rate_t r;
        uint32_t now;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%" SCNu32, &now) == 1) {
            printf("%d\n", sn_rate_hit(&r, now, 10, 5));
        }
    } else if (!strcmp(cmd, "limit")) { // key now
        static sn_limit_t l;
        uint64_t key;
        uint32_t now, rep;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%" SCNu64 " %" SCNu32, &key, &now) == 2) {
            printf("%d\n", sn_limit_hit(&l, key, now, 600, 3, &rep));
        }
    } else if (!strcmp(cmd, "flood")) { // bssid now
        static sn_flood_t f;
        uint32_t now;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%17s %" SCNu32, m1, &now) == 2) {
            uint8_t b[6];
            if (!sn_parse_mac(m1, b)) return 2;
            printf("%d\n", sn_flood_hit(&f, b, now, 10, 5));
        }
    } else if (!strcmp(cmd, "guess")) { // ip now correct: prints seconds locked before the try; a locked try isn't checked
        static sn_guess_t g;
        uint32_t i, now, wait;
        int correct;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%" SCNu32 " %" SCNu32 " %d", &i, &now, &correct) == 3) {
            if (!(wait = sn_guess_locked(&g, i, now))) sn_guess_result(&g, i, now, correct);
            printf("%" PRIu32 "\n", wait);
        }
    } else if (!strcmp(cmd, "ap")) { // bssid open learning
        static sn_ap_t t[SN_MAX_APS];
        int open, learn;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%17s %d %d", m1, &open, &learn) == 3) {
            uint8_t b[6];
            bool ch;
            if (!sn_parse_mac(m1, b)) return 2;
            int v = sn_ap_check(t, b, open, learn, &ch);
            printf("%d %d\n", v, ch);
        }
    } else if (!strcmp(cmd, "gw")) { // gw_ip ip mac now
        static sn_gw_t g;
        uint32_t gw, i, now;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%" SCNu32 " %" SCNu32 " %17s %" SCNu32, &gw, &i, m1, &now) == 4) {
            uint8_t b[6];
            if (!sn_parse_mac(m1, b)) return 2;
            printf("%d\n", sn_gw_check(&g, gw, i, b, now));
        }
    } else if (!strcmp(cmd, "dev")) { // mac ip now learning
        static sn_devices_t d;
        uint32_t i, now;
        int learn;
        while (fgets(line, sizeof(line), stdin) && sscanf(line, "%17s %" SCNu32 " %" SCNu32 " %d", m1, &i, &now, &learn) == 4) {
            uint8_t b[6];
            if (!sn_parse_mac(m1, b)) return 2;
            int seen = sn_dev_seen(&d, b, i, now, learn);
            printf("%d %d %d\n", seen, sn_dev_count(&d, SN_DEV_NEW), sn_dev_count(&d, SN_DEV_KNOWN));
        }
    } else if (!strcmp(cmd, "alertq")) { // "add q now text" | "take now" | "flush q"
        static sn_alertq_t a;
        char out[SN_ALERT_TEXT + 32], text[600];
        int q;
        uint32_t now;
        while (fgets(line, sizeof(line), stdin)) {
            if (sscanf(line, "add %d %" SCNu32 " %599[^\n]", &q, &now, text) == 3) {
                sn_alertq_add(&a, q, text, now);
            } else if (sscanf(line, "take %" SCNu32, &now) == 1) {
                int r = sn_alertq_take(&a, now, out, sizeof(out));
                for (char *p = r < 0 ? strcpy(out, "") : out; *p; p++) if (*p == '\n') *p = '|';
                printf("%d %s\n", r, out);
            } else if (sscanf(line, "flush %d", &q) == 1) {
                printf("%d %s\n", sn_alertq_flush(&a, q, out, sizeof(out)), out);
            } else return 2;
        }
    } else if (!strcmp(cmd, "url") && argc == 3) {
        sn_alert_host(argv[2], line, sizeof(line));
        printf("%d %s\n", sn_alert_url_valid(argv[2]), line);
    } else if (!strcmp(cmd, "body") && argc == 4) {
        char out[SN_ALERT_TEXT * 2];
        if (!sn_alert_body(sn_alert_format(argv[2]), argv[3], out, sizeof(out))) return 3;
        fputs(out, stdout);
    } else if (!strcmp(cmd, "mcp") && argc == 5) {
        static char body[8192];
        body[fread(body, 1, sizeof(body) - 1, stdin)] = '\0';
        sn_mcp_headers_t h = {strcmp(argv[2], "-") ? argv[2] : NULL, strcmp(argv[3], "-") ? argv[3] : NULL,
                              strcmp(argv[4], "-") ? argv[4] : NULL};
        char *out;
        int st = sn_mcp_handle(body, &h, fake_run, &out);
        printf("%d\n%s", st, out ? out : "");
        free(out);
    } else {
        fprintf(stderr, "bad usage\n");
        return 2;
    }
    return 0;
}
