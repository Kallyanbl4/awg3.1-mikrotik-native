#ifndef NC_WG_H
#define NC_WG_H
#include "nc/crypto.h"

typedef struct nc_wg nc_wg;
typedef struct nc_wg_rx nc_wg_rx;
typedef struct { nc_wg_rx *state; uint64_t generation; } nc_wg_ticket;
typedef struct { nc_wg *owner; uint64_t generation; } nc_wg_tx_ticket;

/* Single event-loop owner, one peer. c must outlive w. H is the actual full
 * LE32 wire type; kind comes from the caller's classifier. No outer HP/prefix.
 * NC_AGAIN from receive under load means a cookie challenge is pending;
 * handshake(NC_COOKIE) emits it. NC_OK for NC_COOKIE is NOT authenticated
 * endpoint evidence. Only successful Noise INIT/RESPONSE authenticates a peer.
 * Packet outputs len=0 on error; transport counters reserved before crypto
 * are consumed on all crypto/send errors, with no rollback API. */

nc_status nc_wg_new(nc_crypto *c, const uint8_t sk[32], const uint8_t server_pk[32],
                    const uint8_t psk[32], nc_wg **out);
/* Configure per-key multi-worker RX/TX OpenSSL handles (0 disables; 1..2).
 * Must be called before installing keys if changing from zero. */
nc_status nc_wg_set_rx_workers(nc_wg *w, unsigned rx_workers);
nc_status nc_wg_set_tx_workers(nc_wg *w, unsigned tx_workers);
void nc_wg_free(nc_wg *w);
/* Legacy RESPONSE publishes/retire roles immediately, with no rollback for
 * later framing/send failure. Composed send paths must use the checked
 * prepare_response/commit_response/discard_response transaction below. */
nc_status nc_wg_handshake(nc_wg *w, nc_kind kind, uint32_t wire_type, nc_time now, nc_buf *out);
nc_status nc_wg_receive_handshake(nc_wg *w, nc_kind kind, nc_span body, nc_endpoint source,
                                nc_time now, bool disable_cookies, bool underload);
nc_status nc_wg_seal(nc_wg *w, uint32_t wire_type, nc_span padded_ip, nc_time now,
                     uint64_t reject_ms, nc_buf *out);
/* Reserve a monotonic transport nonce and retained per-worker TX key handle
 * for offloaded encryption. Writes the 16-byte unprotected WG transport header
 * to header_out. Caller must release *key_out via nc_tx_key_release. */
nc_status nc_wg_tx_prepare(nc_wg *w, uint32_t wire_type, size_t plain_len,
                           nc_time now, uint64_t reject_ms, uint8_t header_out[16],
                           nc_tx_key_handle **key_out, uint64_t *counter_out);
nc_status nc_wg_open(nc_wg *w, nc_span body, nc_time now, uint64_t reject_ms,
                     nc_buf *plain, nc_wg_ticket *pending);
/* open replaces plain with BORROWED PRIVATE storage (max 65535 bytes), not
 * caller-supplied output memory. Do not release it or retain it after resolution.
 * Validate IP while active, then accept or use checked accept_copy to publish
 * exactly the validated IP prefix. Public IP length/TUN delivery is permitted
 * only AFTER successful accept.
 * No replay/key/endpoint
 * promotion is permitted before that validation. accept/discard, any next
 * receive, session publication, expire and free invalidate/wipe the plaintext.
 * The ticket is copied by value; only this owner/state/generation/active tuple
 * resolves it. Foreign/stale/consumed tickets cannot affect a newer receive.
 * Generation exhaustion fails closed; it never wraps. Tickets must not be used
 * after nc_wg_free (the owner and its storage lifetime have ended). */
nc_status nc_wg_accept(nc_wg *w, nc_wg_ticket pending);
/* Commit and copy the caller-validated IP prefix before wiping private RX.
 * Both the output descriptor and its declared data capacity must be disjoint
 * from w; the data capacity must also be disjoint from the descriptor. A NULL
 * data pointer is allowed only with cap=0 (for a zero-length keepalive).
 * Refusal preserves caller bytes, key/replay state and the live ticket; len=0
 * except when the descriptor itself aliases w, in which case it is untouched.
 * Output capacity/address/alias checks and test-only refusal precede commit.
 * No fallible work occurs between commit, copy, private wipe and publication. */
nc_status nc_wg_accept_copy(nc_wg *w, nc_wg_ticket pending, nc_buf *out, size_t ip_len);
void nc_wg_discard(nc_wg *w, nc_wg_ticket pending);
bool nc_wg_ready(const nc_wg *w);
uint64_t nc_wg_key_birth(const nc_wg *w);
uint64_t nc_wg_tx_counter(const nc_wg *w);
bool nc_wg_sendable(const nc_wg *w, nc_time now, uint64_t reject_ms);
uint64_t nc_wg_deadline(const nc_wg *w, uint64_t reject_ms);
void nc_wg_expire(nc_wg *w, nc_time now, uint64_t reject_ms);
/* RESPONSE only: stage crypto output without publishing roles or invalidating
 * borrowed RX/tickets. Framing and actual send must succeed before commit.
 * Current/previous survive prepare/abort and publication until confirmation.
 * Discard wipes only
 * staged response. One live TX ticket; foreign/stale tickets never resolve it.
 * Successful commit is session publication and invalidates borrowed RX. */
nc_status nc_wg_prepare_response(nc_wg *w, uint32_t wire_type, nc_time now,
                                  nc_buf *out, nc_wg_tx_ticket *pending);
nc_status nc_wg_commit_response(nc_wg *w, nc_wg_tx_ticket pending);
void nc_wg_discard_response(nc_wg *w, nc_wg_tx_ticket pending);
size_t nc_wg_keypairs(const nc_wg *w);
bool nc_wg_initiator(const nc_wg *w);
bool nc_wg_confirms(const nc_wg *w, nc_wg_ticket pending);
void nc_wg_abort_handshake(nc_wg *w);
void nc_wg_discard_challenge(nc_wg *w);
#endif
