#ifndef NC_CPS_H
#define NC_CPS_H

#include "nc/base.h"
#include "nc/crypto.h"

typedef struct nc_cps nc_cps;
/* Pure compilation, no entropy/time/I/O. On failure *out=NULL. Empty text -> NULL;
 * configured zero-output tags retain an object (distinct from an absent slot).
 * Owned and bounded by the IPv4 UDP capacity; free(NULL) is permitted. */
nc_status nc_cps_compile(nc_span text, nc_cps **out);
size_t nc_cps_length(const nc_cps *p);
void nc_cps_free(nc_cps *p);
/* Emit one immutable compiled object into caller scratch (disjoint from p/c).
 * NULL p is invalid; configured zero-output objects return NC_OK/len0.
 * Time is BE32(low32 unix_sec); random chars/digits use pinned byte modulo.
 * No allocation/I/O. Validation failure leaves bytes untouched. Once emission
 * begins, any error wipes the full attempted packet, not the unused capacity.
 * All failures set len=0; caller must abort that attempt on RNG failure. */
nc_status nc_cps_emit(const nc_cps *p, nc_crypto *c, nc_time now, nc_buf *out);

#endif
