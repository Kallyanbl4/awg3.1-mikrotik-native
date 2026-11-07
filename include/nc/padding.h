#ifndef NC_PADDING_H
#define NC_PADDING_H

#include "nc/config.h"

typedef struct { uint32_t bytes; } nc_udp_window;
enum { NC_UDP_WINDOW_INITIAL = 500, NC_UDP_WINDOW_MAX = 65507 };
/* Initialize/reset to {NC_UDP_WINDOW_INITIAL}. Caller gates TX on validated IP,
 * RX on validated authenticated IP/keepalive AND successful WG ticket accept.
 * Never pass an attacker datagram length. Saturating monotonic growth; no I/O. */
void nc_window_tx(nc_udp_window *w, uint16_t s4, size_t ip_len);
void nc_window_rx(nc_udp_window *w, uint16_t s4, size_t authenticated_plain_len);
/* Failure sets extra=0. Checked RNG; singleton choices need no entropy.
 * Active CPA samples before clamp when base==window, but not base>window.
 * Random trailers sample only when base<window.
 * CPA (including 0-N) wins over trailers, then WG16 bounded by MTU. Transport
 * caller appends zeroes INSIDE AEAD. Handshake caller appends random bytes
 * OUTSIDE body; cookie caller must supply fixed {500}, init/response peer window.
 * base includes the full handshake body and S prefix. Settings parser-validated;
 * locally checked length/range bounds also guard direct callers. */
nc_status nc_padding_size(nc_crypto *c, const nc_settings *s, nc_udp_window w, size_t ip_len, size_t *extra);
nc_status nc_trailer_size(nc_crypto *c, bool enabled, nc_udp_window w, size_t handshake_wire_base, size_t *extra);

#endif
