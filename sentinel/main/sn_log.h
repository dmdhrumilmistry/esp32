// In-memory event log. Events about the device and events about the network live in separate rings,
// so noise an attacker makes on the network can't push out logins and configuration changes.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SN_LOG_LEN 32
#define SN_LOG_MSG 144

enum { SN_INFO = 0, SN_WARNING = 1, SN_ALERT = 2, SN_PUSH = 4 };

typedef struct {
    int64_t t;        // unix time, 0 if the clock wasn't set yet
    uint32_t up;      // seconds since boot
    uint32_t seq;
    uint8_t severity;
    const char *kind; // static string
    char msg[SN_LOG_MSG];
} sn_log_entry_t;

void sn_log_init(void);
uint32_t sn_uptime(void);

// queue: SN_Q_DEVICE or SN_Q_NETWORK. Warnings and alerts are pushed to the phone; add SN_PUSH to an
// SN_INFO event to push it too. msg must not contain unsanitised text from the network.
void sn_event(int queue, int severity, const char *kind, const char *fmt, ...) __attribute__((format(printf, 4, 5)));

// Walks the log from newest to oldest. *before is the position: start with UINT32_MAX.
// Returns false when no older event has at least this severity.
bool sn_log_next(uint32_t *before, int min_severity, sn_log_entry_t *out);
void sn_log_counts(uint32_t out[3]); // since boot, by severity
