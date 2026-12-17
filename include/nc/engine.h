#ifndef NC_ENGINE_H
#define NC_ENGINE_H
#include "nc/config.h"
#include "nc/wg.h"

typedef struct nc_engine nc_engine;
typedef enum { NC_IDLE, NC_HANDSHAKING, NC_ESTABLISHED, NC_REKEYING } nc_state;
typedef struct {
    bool accept_endpoint, handshake_complete, keepalive, transport;
    /* Accepted transport only, including keepalive. epoch starts at one and
     * increases whenever the accepted receive key changes (also to previous).
     * Handshake, cookie and refused input leave all three fields zero. */
    uint64_t counter, epoch;
} nc_rx_result;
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
/* NC_OK means the IP was admitted. An error starting the handshake is
 * reported by next(), with the head still queued for the scheduled retry. */
nc_status nc_engine_enqueue(nc_engine *e, nc_span ip, nc_time now);
/* Available bounded queue slots; read-only, NULL returns zero. */
size_t nc_engine_queue_space(const nc_engine *e);
/* Byte length of the head queued IP packet, or zero when empty. */
size_t nc_engine_queue_head_len(const nc_engine *e);
/* Is the next action sendable IP of at least min_bytes, rather than
 * control, a retained datagram, or a wait? Owner only, after tick/sent. */
bool nc_engine_tx_can_offload(const nc_engine *e, size_t min_bytes);
/* Outgoing IP or a locally initiated exchange may still need a peer reply. */
bool nc_engine_peer_waiting(const nc_engine *e);
/* Owner-only observations. A deferred error can precede an unrelated
 * cookie challenge or remain unread when shutdown wins the last poll. */
nc_status nc_engine_deferred_error(const nc_engine *e);
bool nc_engine_cookie_waiting(const nc_engine *e);
nc_status nc_engine_next(nc_engine *e, nc_time now, nc_buf *datagram, nc_kind *kind);
void nc_engine_sent(nc_engine *e, nc_status send_result, nc_time now);
/* datagram is borrowed read-only until this synchronous call returns; the
 * engine retains no pointer into it. It may refer to an owned packet-ring
 * frame, returned to the kernel after the call and before IP delivery.
 * ip is caller-owned storage, including an unpublished reserved TUN slot;
 * its data must be separate from engine storage and the ip/result descriptors.
 * Reset ip->len/result on entry; write only the accepted, unpadded IP after
 * authentication, IP policy checks and WG accept. No fallible work follows
 * that copy. With valid caller storage, any refusal leaves ip->len=0 and
 * ip->data bytes unchanged. Handshake/cookie/keepalive write no IP bytes.
 * Private tentative plaintext is wiped on accept/discard. The caller owns
 * publication and wiping of successful output; receive does not wipe data
 * from prior calls. */
nc_status nc_engine_receive(nc_engine *e, nc_span datagram, nc_endpoint from,
                            nc_time now, nc_buf *ip, nc_rx_result *result);
typedef enum {
    NC_RX_PREPARE_OFFLOAD = 0,
    NC_RX_PREPARE_FALLBACK = 1,
    NC_RX_PREPARE_REPLAY = 2,
    NC_RX_PREPARE_DROP = 3,
    NC_RX_PREPARE_ERROR = 4
} nc_rx_prepare_outcome;
/* Decoded framing only, never a key, replay decision or authenticated IP.
 * The body is the restored 16-byte transport header or fixed control message.
 * Only the transport suffix borrows bytes from the immutable UDP datagram. */
typedef struct {
    nc_kind kind;
    size_t wire_len, body_len;
    nc_span cipher_tag;
    uint8_t body[148];
} nc_rx_frame;
typedef struct {
    nc_rx_key_handle *key_ref;
    uint64_t key_serial, key_birth, counter;
    uint32_t key_local;
    nc_status error;
    nc_rx_frame frame;
} nc_rx_prepared;
/* Enable per-key parallel RX AEAD handles (0 disables; 1..2). Owner-only. */
nc_status nc_engine_set_rx_workers(nc_engine *e, unsigned workers);
typedef struct {
    nc_tx_key_handle *key_ref; /* owned reference: caller releases via nc_tx_key_release */
    uint64_t counter;
    size_t plain_offset;       /* offset of plaintext inside wire_buf (s[3] + 16) */
    size_t plain_len;          /* ip_len + padding */
    size_t wire_len;           /* s[3] + 16 + plain_len + 16 */
    nc_endpoint endpoint;
} nc_tx_prepared;
/* Enable per-key parallel TX AEAD handles (0 disables; 1..2). Owner-only. */
nc_status nc_engine_set_tx_workers(nc_engine *e, unsigned workers);
/* Offload gate for established current-key TX transport data packets.
 * Writes AWG prefix, protected 16B WG header, and padded IP plaintext into
 * wire_buf, reserves monotonic counter, pops the engine queue, and commits TX
 * accounting/timers. Returns NC_AGAIN when control/keepalive/inline path is
 * required, NC_EMPTY when idle, or NC_OK with owned out->key_ref. */
nc_status nc_engine_tx_prepare(nc_engine *e, nc_time now, uint8_t *wire_buf,
                               size_t wire_cap, nc_tx_prepared *out);
/* Direct zero-copy TUN -> tx_encrypt fast-path: returns true and sets
 * *plain_offset_out = s[3] + 16 when the engine queue is empty and a valid
 * sendable current TX key is ready without owner control work. */
bool nc_engine_tx_direct_offset(const nc_engine *e, nc_time now, size_t *plain_offset_out);
/* Validate and prepare an IP packet already sitting at wire_buf + plain_offset
 * (length ip_raw_len) directly in place, avoiding intermediate queue copies.
 * Returns NC_OK (committed), NC_DROP (invalid IP, caller wipes), NC_AGAIN
 * (owner/rekey path needed, wire_buf + plain_offset untouched), or error. */
nc_status nc_engine_tx_prepare_inplace(nc_engine *e, nc_time now, uint8_t *wire_buf,
                                       size_t wire_cap, size_t plain_offset,
                                       size_t ip_raw_len, nc_tx_prepared *out);
/* True when tick(e, now) would expire a keypair or zero session keys. */
bool nc_engine_key_expiring(const nc_engine *e, nc_time now);
/* Strict offload gate for established current-key transport data packets.
 * OFFLOAD alone borrows key_ref for this turn; retain before worker handoff.
 * OFFLOAD and FALLBACK return a frame: wipe body[0..body_len) after use.
 * REPLAY, DROP and decode ERROR already count one drop; never retry ERROR
 * via receive(), propagate out->error. No frame is returned on refusal. */
nc_rx_prepare_outcome nc_engine_rx_prepare(nc_engine *e, nc_span datagram,
                                           nc_endpoint from, nc_time now,
                                           size_t max_cipher_len, nc_rx_prepared *out);
/* Owner-only alternative to offload. Use the unchanged frame from the same
 * engine's prepare (or an owned copy including the suffix) in FIFO order.
 * Uses receive()'s full WG authentication and commit at the current time. */
nc_status nc_engine_rx_receive(nc_engine *e, const nc_rx_frame *frame, nc_endpoint from,
                               nc_time now, nc_buf *ip, nc_rx_result *result);
/* Authoritative owner-side in-order commit of a worker-decrypted transport
 * packet. Re-checks key identity, runs replay_prepare/ip_unpad/replay_commit,
 * updates endpoint/stats/timers, and copies validated IP into *ip. */
nc_status nc_engine_rx_commit(nc_engine *e, bool auth_ok, nc_span plain,
                              uint64_t key_serial, uint64_t key_birth,
                              uint32_t key_local, uint64_t counter,
                              size_t wire_len, nc_endpoint from, nc_time now,
                              nc_buf *ip, nc_rx_result *result);
uint64_t nc_engine_deadline(const nc_engine *e);
/* With older TX worker sends outstanding, inline output must wait for their
 * completion fd. Timers still run, and a non-full ring can accept more IP. */
uint64_t nc_engine_tx_backlog_deadline(const nc_engine *e, bool full);
void nc_engine_tick(nc_engine *e, nc_time now);
void nc_engine_rebind(nc_engine *e);
/* Cold-path endpoint/profile updates; owner-only while workers are quiescent. */
nc_status nc_engine_set_endpoint(nc_engine *e, nc_endpoint endpoint);
nc_status nc_engine_pick_port(nc_engine *e, nc_range ports, uint16_t exclude_port, uint16_t *out);
nc_status nc_engine_set_profile(nc_engine *e, const nc_settings *s);
void nc_engine_stats(const nc_engine *e, nc_stats *out);
#endif
