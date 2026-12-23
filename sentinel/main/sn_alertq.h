// Rate-limited batching of push notifications, and the message format each service expects.
// Portable: the caller provides locking, the clock and the HTTPS request.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_ALERT_TEXT 512
#define SN_ALERT_BURST 5
#define SN_ALERT_REFILL_S 600   // one more message every 10 minutes after the burst: at most ~150 a day
#define SN_ALERT_SETTLE_S 4     // wait a little so related events share one message
#define SN_ALERT_URL 192

// Two queues with separate budgets: noise an attacker makes on the network can't delay or drown a
// notification about the device itself (logins, configuration).
enum { SN_Q_DEVICE = 0, SN_Q_NETWORK = 1, SN_Q_COUNT = 2 };

typedef struct {
    struct {
        char text[SN_ALERT_TEXT];
        uint32_t dropped;     // lines that didn't fit
        uint32_t first;       // when the oldest pending line was added
        uint32_t used;        // spent budget (0 = full burst available)
        uint32_t refill_at;   // start of the current refill period
    } q[SN_Q_COUNT];
} sn_alertq_t;

void sn_alertq_add(sn_alertq_t *a, int q, const char *line, uint32_t now);

// If a message is due, moves it to out (at least SN_ALERT_TEXT + 32 bytes) and returns its queue, else -1.
int sn_alertq_take(sn_alertq_t *a, uint32_t now, char *out, size_t out_len);

// Moves everything pending in q to out at once, ignoring settle time and budget. False if there is nothing.
bool sn_alertq_flush(sn_alertq_t *a, int q, char *out, size_t out_len);

typedef enum { SN_FMT_TEXT = 0, SN_FMT_SLACK, SN_FMT_DISCORD } sn_alert_fmt_t;

// https:// URL with a plain host name and no characters that could split a header.
bool sn_alert_url_valid(const char *url);
sn_alert_fmt_t sn_alert_format(const char *url);
// Request body for the service (plain text for ntfy and generic webhooks, JSON for Slack and Discord).
bool sn_alert_body(sn_alert_fmt_t fmt, const char *text, char *out, size_t out_len);
// Host only: the path usually contains the secret and must not be shown again.
void sn_alert_host(const char *url, char *out, size_t out_len);
