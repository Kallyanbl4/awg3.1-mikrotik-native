/* SPDX-License-Identifier: MIT
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 *
 * Adapted from AWG-Go replay/replay.go, RFC6479 algorithm, at
 * b5928efb6ca19f0153958460c3d141f04abc5c2e.
 * Upstream license: licenses/amneziawg-go.MIT.txt.
 */
#include "replay_internal.h"
#include <string.h>

void nc_replay_reset(nc_replay *r) {
    /* Go clears block zero and lazily clears the rest on forward movement.
     * Full clearing gives the same accept/reject behavior after Reset. */
    *r = (nc_replay){0};
}

bool nc_replay_prepare(const nc_replay *r, uint64_t counter, uint64_t limit,
                       nc_replay_update *update) {
    memset(update,0,sizeof *update);
    if (counter>=limit) return false;

    const uint64_t block=counter>>6, current=r->last>>6;
    uint64_t count=0, last=r->last;
    if (counter>r->last) {
        count=block-current;
        if (count>UINT64_C(128)) count=UINT64_C(128);
        last=counter;
    } else if (r->last-counter>UINT64_C(8128)) return false;

    const uint64_t first=(current+1)&UINT64_C(127);
    const uint64_t index=block&UINT64_C(127);
    /* The target may wrap into any cleared word, including a full ring.
     * Never retain its old bits when the pending clear covers that word. */
    const uint64_t old=((index-first)&UINT64_C(127))<count ? 0 : r->ring[index];
    const uint64_t bit=UINT64_C(1)<<(counter&UINT64_C(63));
    if (old&bit) return false;
    *update=(nc_replay_update){last,old|bit,first,count,index};
    return true;
}

void nc_replay_commit(nc_replay *r, const nc_replay_update *update) {
    for (uint64_t i=0;i<update->clear_count;++i)
        r->ring[(update->clear_first+i)&UINT64_C(127)]=0;
    r->ring[update->index]=update->value;
    r->last=update->last;
}

bool nc_replay_is_rejected(const nc_replay *r, uint64_t counter, uint64_t limit) {
    if (counter>=limit) return true;
    if (counter>r->last) return false;
    if (r->last-counter>UINT64_C(8128)) return true;
    const uint64_t index=(counter>>6)&UINT64_C(127);
    const uint64_t bit=UINT64_C(1)<<(counter&UINT64_C(63));
    return (r->ring[index]&bit)!=0;
}

bool nc_replay_accept(nc_replay *r, uint64_t counter, uint64_t limit) {
    nc_replay_update update;
    if (!nc_replay_prepare(r,counter,limit,&update)) return false;
    nc_replay_commit(r,&update);
    return true;
}
