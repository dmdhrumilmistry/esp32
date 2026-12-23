// JSON views of the current state, shared by the web interface and the MCP tools.
// Each returns malloc'd text, or NULL if memory ran out.
#pragma once

#include <stdbool.h>
#include "sn_mcp.h"

char *sn_report_status(void);
char *sn_report_events(int limit, int min_severity);
char *sn_report_devices(bool unreviewed_only);
char *sn_report_networks(void);
char *sn_report_run(sn_mcp_tool_t tool, const sn_mcp_args_t *args); // for sn_mcp_handle()
