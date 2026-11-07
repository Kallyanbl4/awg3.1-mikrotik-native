#ifndef NC_PRELUDE_H
#define NC_PRELUDE_H

#include "nc/config.h"

typedef struct { uint8_t next_i; uint32_t junk_sent; bool pending, done; } nc_prelude;
/* Non-owning cursor, no fd/endpoint/allocation. Settings/CPS remain immutable
 * and alive for the attempt. start cancels prior cursor state; caller discards
 * any prior pending span itself. Scratch must not overlap p/settings/CPS/c. */
void nc_prelude_start(nc_prelude *p);
/* NC_OK is exactly one item, even len0; I1..I5 (including gaps), then Jc junk.
 * Caller captures {out->data,out->len} independently and keeps that scratch
 * unchanged until successful send. NETWORK NC_AGAIN is not a commit: retry
 * the captured span. next while pending returns NC_AGAIN/out.len0 (no new
 * output), WITHOUT changing packet bytes/cursor or consuming entropy. Never
 * replace the captured pending length with this no-new-output len0.
 * NC_EMPTY means ready for initiation, not that initiation was sent. Caller
 * owns initiation generation/send and forbids transport interleaving; limit
 * send actions to 8 per poll before servicing receive/timers in the engine.
 * Errors set len0, do not advance cursor or mark done; caller aborts the
 * attempt on RNG error. Length selection failure leaves scratch untouched;
 * failure while emitting wipes that attempted packet. Capacity/validation
 * failures leave bytes untouched. A new attempt starts with fresh emission. */
nc_status nc_prelude_next(nc_prelude *p, const nc_settings *s, nc_crypto *c,
                          nc_time now, nc_buf *out);
/* Call ONLY after successful datagram send (including a zero-byte datagram).
 * Advances one item; no pending item means no-op. Does not touch scratch. */
void nc_prelude_commit(nc_prelude *p);

#endif
