// Push notifications over HTTPS (ntfy, Slack, Discord or any webhook that accepts text).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

esp_err_t sn_alert_init(void);
void sn_alert_queue(int queue, const char *line); // no-op while no URL is configured
esp_err_t sn_alert_set_url(const char *url);      // "" turns alerts off; the old address is told about it
void sn_alert_test(void);
// Outcome of the last delivery: "", "ok" or a short error.
void sn_alert_status(char *out, size_t len);
