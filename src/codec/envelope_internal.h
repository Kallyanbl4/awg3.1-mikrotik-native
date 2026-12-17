#ifndef NC_ENVELOPE_INTERNAL_H
#define NC_ENVELOPE_INTERNAL_H
#include "nc/codec.h"
/* Synchronous receive only. Transport writes a restored header16 and borrows
 * the immutable wire suffix, including the full AEAD tag. Handshakes write
 * their complete fixed body and leave cipher_tag empty. Retain wire until
 * synchronous open returns or the suffix has been copied for a worker/defer.
 * Header storage must be disjoint from wire and settings. On any error the
 * body length and borrowed descriptor are empty; kind is unchanged. */
nc_status nc_envelope_decode_split(nc_crypto *c,const nc_settings *s,nc_span wire,
                                    nc_kind *kind,nc_buf *header,nc_span *cipher_tag);
#endif
