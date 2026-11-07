#include "nc/prelude.h"

void nc_prelude_start(nc_prelude *p) { if (p) *p = (nc_prelude){0}; }
nc_status nc_prelude_next(nc_prelude *p, const nc_settings *s, nc_crypto *c,
                          nc_time now, nc_buf *out) {
    if (out) out->len = 0;
    if (!p || !s || !c || !out || (!out->data && out->cap)) return NC_INVALID;
    if (p->pending) return NC_AGAIN;
    if (p->done) return NC_EMPTY;
    /* At most five gaps, never a Jc-sized scan. Publish cursor only on success. */
    uint8_t slot = p->next_i;
    while (slot < 5 && !s->cps[slot]) ++slot;
    if (slot < 5) {
        nc_status status = nc_cps_emit(s->cps[slot],c,now,out);
        if (status != NC_OK) return status;
        p->next_i = slot; p->pending = true;
        return NC_OK;
    }
    if (p->junk_sent < s->jc) {
        /* Generic picker is inclusive; unequal junk bounds are half-open. */
        nc_range range = {s->jmin,s->jmax > s->jmin ? s->jmax-1 : s->jmax};
        uint32_t length;
        nc_status status = nc_pick_range(c,range,&length);
        if (status != NC_OK) return status;
        if (length > out->cap) return NC_LIMIT;
        status = nc_random(c,out->data,length,false);
        if (status != NC_OK) return status; /* nc_random wipes its full output. */
        out->len = length; p->next_i = 5; p->pending = true;
        return NC_OK;
    }
    p->next_i = 5; p->done = true;
    return NC_EMPTY;
}
void nc_prelude_commit(nc_prelude *p) {
    if (!p || !p->pending) return;
    if (p->next_i < 5) ++p->next_i;
    else ++p->junk_sent;
    p->pending = false;
}
