#ifndef NC_CONFIG_LINE_H
#define NC_CONFIG_LINE_H

#include "nc/base.h"

#define NC_CONFIG_LINE_MAX 87384u
#define NC_CONFIG_TEXT_MAX 65536u

typedef struct { const char *reason; } nc_config_line_error;

/* Decode awg1 or vpn:// into caller-owned storage, without config parsing.
 * One temporary heap block is wiped and freed before return; no JSON nodes
 * are allocated. Compressed JSON is limited to 262144 bytes, text to 65536.
 * On error, written output is wiped and out->len is zero. Diagnostics are
 * fixed symbolic strings only. All temporary storage is wiped on return. */
nc_status nc_config_line_decode(nc_span line, nc_buf *out,
                                nc_config_line_error *error);

#endif
