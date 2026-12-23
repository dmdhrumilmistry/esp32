// Minimal, stateless, read-only MCP server core (JSON-RPC in, JSON-RPC out).
// Speaks the handshake versions 2025-06-18 / 2025-11-25 and the handshake-free 2026-07-28.
// Portable (needs only cJSON); HTTP and authentication are the caller's job.
#pragma once

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    const char *version; // MCP-Protocol-Version, NULL if absent
    const char *method;  // Mcp-Method
    const char *name;    // Mcp-Name
} sn_mcp_headers_t;

typedef struct {
    int limit;           // 1..64
    int min_severity;    // 0 info, 1 warning, 2 alert
    bool unreviewed_only;
} sn_mcp_args_t;

typedef enum { SN_TOOL_STATUS = 0, SN_TOOL_EVENTS, SN_TOOL_DEVICES, SN_TOOL_APS, SN_TOOL_COUNT } sn_mcp_tool_t;

// Runs a tool: returns malloc'd JSON text, or NULL if memory ran out.
typedef char *(*sn_mcp_run_t)(sn_mcp_tool_t tool, const sn_mcp_args_t *args);

// Handles one POST body. Returns the HTTP status; *out is the malloc'd response body, or NULL for none.
int sn_mcp_handle(const char *body, const sn_mcp_headers_t *h, sn_mcp_run_t run, char **out);
