#ifndef NC_CONFIG_H
#define NC_CONFIG_H

#include "nc/crypto.h"
#include "nc/cps.h"

typedef struct nc_config nc_config;
typedef struct { size_t line; const char *field, *reason; } nc_config_error;
enum { NC_REKEY_AFTER, NC_REKEY_TIMEOUT, NC_REJECT_AFTER,
       NC_KEEPALIVE_TIMEOUT, NC_MAX_ATTEMPTS, NC_TIMER_COUNT };
typedef struct {
    uint8_t sk[32], server_pk[32], psk[32], hp_key[32];
    bool header_protection, random_trailers, disable_cookies;
    uint16_t listen_port, persistent_keepalive, mtu;
    nc_endpoint endpoint;
    nc_range endpoint_ports;
    char endpoint_host[256];
    nc_cidr addresses[8], allowed[64];
    size_t address_count, allowed_count;
    uint16_t s[4]; nc_range h[4], cpa, timers[NC_TIMER_COUNT];
    uint32_t jc, jmin, jmax;
    const nc_cps *cps[5];
} nc_settings;

/* No I/O. On failure *out=NULL, diagnostics contain only fixed symbolic strings.
 * Input remains caller-owned and unmodified. The parser wipes its owned copy.
 * All view pointers (including secret fields/CPS) belong to config; never log
 * secrets. View lifetime ends at free; free(NULL) is permitted. */
nc_status nc_config_parse(nc_span text, nc_config **out, nc_config_error *err);
const nc_settings *nc_config_view(const nc_config *c);
/* Update resolved IPv4 and/or picked port inside an owned config. */
nc_status nc_config_set_endpoint(nc_config *c, nc_endpoint endpoint);
void nc_config_free(nc_config *c);
/* Strict unsigned decimal scalar or lo-hi, inclusive. Output unchanged on error. */
nc_status nc_range_parse(nc_span text, uint32_t max, nc_range *out);
/* Uniform inclusive sampling, including full uint32 domain; checked CSPRNG.
 * Output unchanged on error. Singleton ranges need no entropy. */
nc_status nc_pick_range(nc_crypto *c, nc_range r, uint32_t *out);

#endif
