#ifndef NC_CODEC_H
#define NC_CODEC_H

#include "nc/config.h"

/* Settings are parser-validated. Body producer owns actual H and MACs; framing
 * never normalizes H or recomputes MACs. Sampling uses checked inclusive RNG. */
nc_status nc_header_pick(nc_crypto *c, const nc_settings *s, nc_kind kind, uint32_t *h);
/* Input and attempted output must be disjoint, including settings. Output is
 * caller-owned. Failure sets len=0; validation leaves bytes untouched; after
 * starting an output operation any error wipes its whole attempted output.
 * UDP payload <=65507. Handshake bodies are exactly 148/92/64; transport >=32
 * and trailer_len=0 (its entire suffix belongs to AEAD). HP covers 148/92/64/16.
 * Decode returns metadata, NOT authentication, and preserves original H/MAC.
 * kind is unchanged on failure. Caller must wipe secret scratch on release. */
nc_status nc_envelope_encode(nc_crypto *c, const nc_settings *s, nc_kind kind,
                             nc_span body, size_t trailer_len, nc_buf *wire);
nc_status nc_envelope_decode(nc_crypto *c, const nc_settings *s, nc_span wire,
                             nc_kind *kind, nc_buf *body);

#endif
