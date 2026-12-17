#ifndef NC_REPLAY_INTERNAL_H
#define NC_REPLAY_INTERNAL_H

#include "nc/replay.h"

/* Private single-owner transaction, never a bitmap snapshot. Pointers are
 * valid and update must not overlap r. Rejection zeros the whole update.
 * Commit requires an accepted prepare and unchanged replay state since it;
 * WG guarantees this with its active, generation-checked receive ticket. */
typedef struct {
    uint64_t last, value, clear_first, clear_count, index;
} nc_replay_update;
_Static_assert(sizeof(nc_replay_update)<=64, "replay temporary budget");
bool nc_replay_prepare(const nc_replay *r, uint64_t counter, uint64_t limit,
                       nc_replay_update *update);
void nc_replay_commit(nc_replay *r, const nc_replay_update *update);
/* Read-only pre-filter matching !nc_replay_prepare(r, counter, limit, ...). */
bool nc_replay_is_rejected(const nc_replay *r, uint64_t counter, uint64_t limit);

#endif
