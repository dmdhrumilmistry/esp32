// The one request that can be open, and the decision on it.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#define GK_MAX_TEXT 4000
#define GK_MIN_TIMEOUT_S 5
#define GK_MAX_TIMEOUT_S 300

void gk_ask_init(void);
// ESP_ERR_INVALID_STATE while another request is open. text is copied.
esp_err_t gk_ask_start(const char *nonce, const char *text, int timeout_s);
void gk_ask_step(bool button_down);
bool gk_ask_waiting(void);
// JSON to be freed by the caller, or NULL.
char *gk_ask_result(const char *nonce); // for the computer that asked
char *gk_ask_current(void);             // for the phone
