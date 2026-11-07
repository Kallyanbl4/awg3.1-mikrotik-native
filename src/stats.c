#include "engine_internal.h"
void nc_engine_stats(const nc_engine *e, nc_stats *out) {
    if (!out) return;
    *out=e ? e->stats : (nc_stats){0};
    if (e) { out->queued=e->count; out->keypairs=nc_wg_keypairs(e->wg); }
}
