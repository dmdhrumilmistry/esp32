// Keeps a DNS name pointed at this device, so client configs survive address changes. Off until an admin
// sets a name and the service that serves it. See docs/design/stable-address.md.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

// Starts the task if a name is configured. Also call it after the settings changed: applies them at once.
esp_err_t p2p_ddns_apply(void);

// "name:port" for clients. False unless the name points to the current addresses.
bool p2p_ddns_endpoint(char *out, size_t len);

// Status for the admin page. Never contains the password.
void p2p_ddns_status(char *out, size_t len);
