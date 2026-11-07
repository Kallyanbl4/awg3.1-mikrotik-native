#ifndef NC_ENGINE_H
#define NC_ENGINE_H
#include "nc/config.h"
#include "nc/wg.h"

typedef struct nc_engine nc_engine;
typedef enum { NC_IDLE, NC_HANDSHAKING, NC_ESTABLISHED, NC_REKEYING } nc_state;
typedef struct { bool accept_endpoint, handshake_complete, keepalive; } nc_rx_result;
typedef struct {
    nc_state state;
    uint64_t tx, rx, drops, retries, handshakes, rekeys, queue_drops;
    /* Engine-committed outgoing datagrams, authenticated incoming datagrams.
     * TX may mean sender FIFO admission; it does not guarantee delivery.
     * Byte counters include AWG/WG framing, as do the existing packet counts. */
    uint64_t tx_bytes, rx_bytes;
    uint64_t handshake_ms; /* Last completed handshake, monotonic milliseconds. */
    bool handshake_seen;
    size_t queued, keypairs;
    nc_endpoint endpoint;
} nc_stats;
/* One event-loop owner, no I/O. Crypto and immutable CPS objects must outlive
 * the engine; scalar settings/secrets are copied and wiped at free. Call tick
 * once per poll (at most eight send construction actions until the next tick,
 * including failed work). Polling must advance to the returned deadline.
 * NC_OK from next transfers exactly data+len to the caller. Retain that span
 * unchanged until sent/rebind/free. While pending next returns AGAIN/len0,
 * never fresh output. sent(AGAIN) retains it; only sent(OK) commits accounting.
 * Other send results consume the reserved nonce and drop that output.
 * receive publishes copied IP/metadata only AFTER checked WG accept.
 * receive(AGAIN) reserves exactly one cookie challenge to that call's from:
 * caller retains that destination for the next COOKIE output, not as an
 * authenticated endpoint. Until that output resolves no other challenge is
 * admitted. Rebind cancels both the output and this destination association. */
nc_status nc_engine_new(nc_crypto *c, const nc_settings *s, nc_time now, nc_engine **out);
void nc_engine_free(nc_engine *e);
/* Initiate the normal bounded handshake without queuing an IP packet.
 * Idempotent while negotiating or while an authenticated key is usable. */
nc_status nc_engine_connect(nc_engine *e, nc_time now);
nc_status nc_engine_enqueue(nc_engine *e, nc_span ip, nc_time now);
/* Available bounded queue slots; read-only, NULL returns zero. */
size_t nc_engine_queue_space(const nc_engine *e);
nc_status nc_engine_next(nc_engine *e, nc_time now, nc_buf *datagram, nc_kind *kind);
void nc_engine_sent(nc_engine *e, nc_status send_result, nc_time now);
nc_status nc_engine_receive(nc_engine *e, nc_span datagram, nc_endpoint from,
                            nc_time now, nc_buf *ip, nc_rx_result *result);
uint64_t nc_engine_deadline(const nc_engine *e);
void nc_engine_tick(nc_engine *e, nc_time now);
void nc_engine_rebind(nc_engine *e);
void nc_engine_stats(const nc_engine *e, nc_stats *out);
#endif
