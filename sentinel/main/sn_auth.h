// Admin password, login sessions, and the read-only MCP token.
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define SN_TOKEN_HEX 64

esp_err_t sn_auth_set_password(const char *password); // also ends every session
// Repeated failures lock out the client address (*locked_s = seconds left, 0 = not locked).
bool sn_auth_check_password(const char *password, uint32_t client_ip, int *locked_s);
void sn_auth_new_session(char token[SN_TOKEN_HEX + 1]);
bool sn_auth_session_valid(const char *token);
void sn_auth_end_session(const char *token);

esp_err_t sn_auth_new_mcp_token(char token[SN_TOKEN_HEX + 1]); // replaces the previous one
bool sn_auth_mcp_token_valid(const char *token);
