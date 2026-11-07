#ifndef NC_REPLAY_H
#define NC_REPLAY_H

#include <stdbool.h>
#include <stdint.h>

/* Zero-initialized, single-owner filter. Call accept only after successful AEAD. */
typedef struct { uint64_t last, ring[128]; } nc_replay;

/* Empty state; full clearing is behavior-equivalent to Go's lazy Reset. */
void nc_replay_reset(nc_replay *r);
/* Inclusive distance 8128; counter >= limit is rejected without mutation. */
bool nc_replay_accept(nc_replay *r, uint64_t counter, uint64_t limit);

#endif
