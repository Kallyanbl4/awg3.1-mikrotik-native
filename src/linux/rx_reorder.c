#include "rx_reorder.h"
#include "nc/ip.h"
#include <inttypes.h>
#include <string.h>

static void add(uint64_t *value,uint64_t amount) {
    *value=amount>UINT64_MAX-*value ? UINT64_MAX : *value+amount;
}
void nc_rx_reorder_init(nc_rx_reorder *r,nc_rx_reorder_mode mode,
        unsigned hold_ms,unsigned depth,unsigned distance) {
    nc_wipe(r,sizeof *r);r->mode=mode;
    r->hold_ms=hold_ms ? hold_ms : 1;r->depth=depth ? depth : 32;
    r->distance=distance ? distance : 8;
}
void nc_rx_reorder_reset(nc_rx_reorder *r) {
    if (!r) return;
    nc_wipe(r->slots,sizeof r->slots);nc_wipe(r->data,sizeof r->data);
    r->epoch=r->next_expected=r->seen=0;r->count=0;
    r->started=r->exhausted=r->blocked=r->skip_pending=false;r->skip_counter=0;
    r->reason=NC_RO_GAP;
}
/* Move only forward, preserving any delivered counters still in the window. */
static void jump(nc_rx_reorder *r,uint64_t counter) {
    if (counter<=r->next_expected) return;
    uint64_t distance=counter-r->next_expected;
    r->seen=distance>=64 ? 0 : r->seen>>distance;
    r->next_expected=counter;
}
static void advance(nc_rx_reorder *r) {
    while (r->seen&1) {
        r->seen>>=1;
        if (r->next_expected==UINT64_MAX) {r->exhausted=true;break;}
        ++r->next_expected;
    }
}
static void seen(nc_rx_reorder *r,uint64_t counter) {
    if (r->exhausted || counter<r->next_expected) return;
    uint64_t distance=counter-r->next_expected;
    if (distance<64) r->seen|=UINT64_C(1)<<distance;
    advance(r);
}
static nc_rx_reorder_slot *minimum(nc_rx_reorder *r) {
    nc_rx_reorder_slot *lowest=NULL;
    for (unsigned i=0;i<r->depth;++i)
        if (r->slots[i].len && (!lowest || r->slots[i].counter<lowest->counter)) lowest=&r->slots[i];
    return lowest;
}
static void histogram(nc_rx_reorder *r,uint64_t start,uint64_t now) {
    uint64_t delay=now>=start ? now-start : 0;
    unsigned bucket=delay<50 ? 0 : delay<200 ? 1 : delay<500 ? 2 :
        delay<1000 ? 3 : delay<2000 ? 4 : 5;
    add(&r->stats.hold_us[bucket],1);
}
/* A suspended drain retains its reason, including an in-order drain. Only
 * NC_AGAIN preserves the exact plaintext and counter in the selected slot. */
nc_status nc_rx_reorder_resume(nc_rx_reorder *r,uint64_t now_us,
        nc_rx_reorder_deliver deliver,void *context) {
    if (!r || !r->blocked) return NC_OK;
    for (;;) {
        nc_rx_reorder_slot *slot=minimum(r);
        if (!slot || (r->reason==NC_RO_GAP && !r->exhausted && slot->counter>r->next_expected)) break;
        uint64_t counter=slot->counter;size_t row=(size_t)(slot-r->slots);
        nc_status status=deliver(context,(nc_span){r->data[row],slot->len});
        if (status==NC_AGAIN) return status;
        histogram(r,slot->arrival_us,now_us);add(&r->stats.released[r->reason],1);
        nc_wipe(r->data[row],slot->len);slot->len=0;slot->counter=slot->arrival_us=0;--r->count;
        jump(r,counter);seen(r,counter);
        if (status!=NC_OK && status!=NC_DROP) return status;
    }
    r->blocked=false;
    if (r->skip_pending) {
        jump(r,r->skip_counter);seen(r,r->skip_counter);
        r->skip_pending=false;r->skip_counter=0;
    }
    return NC_OK;
}
static nc_status flush(nc_rx_reorder *r,nc_rx_reorder_reason reason,uint64_t now_us,
        nc_rx_reorder_deliver deliver,void *context) {
    if (r->blocked) return nc_rx_reorder_resume(r,now_us,deliver,context);
    /* Nothing held: skip the release scan. This runs after every in-order or
     * bypassing packet, so an empty buffer must cost no slot reads. */
    if (!r->count) {
        if (r->skip_pending) {
            jump(r,r->skip_counter);seen(r,r->skip_counter);
            r->skip_pending=false;r->skip_counter=0;
        }
        return NC_OK;
    }
    r->reason=reason;r->blocked=true;
    return nc_rx_reorder_resume(r,now_us,deliver,context);
}
/* Accepted current input must never be offered twice merely because its
 * successor is backpressured. The blocked bit carries that successor. */
static nc_status after_accept(nc_status status) {return status==NC_AGAIN ? NC_OK : status;}

nc_status nc_rx_reorder_offer(nc_rx_reorder *r,const nc_rx_result *result,
        nc_span ip,uint64_t now_us,nc_rx_reorder_deliver deliver,void *context) {
    if (!r || !result || !deliver || (ip.len && !ip.data) ||
        ip.len>NC_RX_REORDER_PACKET_MAX || r->depth>NC_RX_REORDER_MAX_DEPTH) return NC_INVALID;
    if (r->mode==NC_RX_REORDER_OFF || !result->transport)
        return ip.len ? deliver(context,ip) : NC_OK;
    if (r->blocked) {
        nc_status status=nc_rx_reorder_resume(r,now_us,deliver,context);
        if (status!=NC_OK) return status;
    }
    if (r->started && result->epoch<r->epoch) {
        nc_status status=ip.len ? deliver(context,ip) : NC_OK;
        if (status!=NC_AGAIN && ip.len) add(&r->stats.late,1);
        return status;
    }
    if (!r->started || result->epoch>r->epoch) {
        nc_status status=flush(r,NC_RO_EPOCH,now_us,deliver,context);
        if (status!=NC_OK) return status;
        r->epoch=result->epoch;r->next_expected=result->counter;r->seen=0;
        r->exhausted=false;r->started=true;
    }
    uint64_t counter=result->counter;
    bool late=r->exhausted || counter<r->next_expected;
    bool tcp=nc_ip_tcp_has_payload(ip);
    if (!ip.len || !tcp || late || counter==r->next_expected) {
        nc_status status=ip.len ? deliver(context,ip) : NC_OK;
        if (status==NC_AGAIN) return status;
        if (late) add(&r->stats.late,1);
        else if (!ip.len) add(&r->stats.keepalive,1);
        else if (!tcp) add(&r->stats.non_tcp,1);
        if (status!=NC_OK && status!=NC_DROP) return status;
        if (late) return status;
        if (counter-r->next_expected>=64) {
            r->skip_pending=true;r->skip_counter=counter;
            return after_accept(flush(r,NC_RO_DISTANCE,now_us,deliver,context));
        }
        seen(r,counter);
        return after_accept(flush(r,NC_RO_GAP,now_us,deliver,context));
    }
    /* Full buffers are normally already draining after the final insertion.
     * The defensive branch also handles a manually resumed suspended drain. */
    if (r->count==r->depth) {
        nc_status status=flush(r,NC_RO_DEPTH,now_us,deliver,context);
        if (status!=NC_OK) return status;
        return nc_rx_reorder_offer(r,result,ip,now_us,deliver,context);
    }
    nc_rx_reorder_slot *slot=NULL;unsigned row=0;
    for (unsigned i=0;i<r->depth;++i) if (!r->slots[i].len) {slot=&r->slots[i];row=i;break;}
    if (!slot) return NC_INVALID;
    memcpy(r->data[row],ip.data,ip.len);slot->len=ip.len;
    slot->counter=counter;slot->arrival_us=now_us;++r->count;
    add(&r->stats.held,1);
    if (r->count>r->stats.max_depth) r->stats.max_depth=r->count;
    if (counter-r->next_expected>r->distance)
        return after_accept(flush(r,NC_RO_DISTANCE,now_us,deliver,context));
    if (r->count==r->depth)
        return after_accept(flush(r,NC_RO_DEPTH,now_us,deliver,context));
    return NC_OK;
}
static uint64_t deadline_us(const nc_rx_reorder *r) {
    uint64_t first=UINT64_MAX;
    for (unsigned i=0;i<r->depth;++i)
        if (r->slots[i].len && r->slots[i].arrival_us<first) first=r->slots[i].arrival_us;
    uint64_t delay=(uint64_t)r->hold_ms*1000;
    return delay>UINT64_MAX-first ? UINT64_MAX : first+delay;
}
uint64_t nc_rx_reorder_deadline_ms(const nc_rx_reorder *r) {
    if (!r || r->mode!=NC_RX_REORDER_HOLD || !r->count || r->blocked) return UINT64_MAX;
    uint64_t deadline=deadline_us(r);
    return deadline/1000+(deadline%1000!=0);
}
bool nc_rx_reorder_inline_allowed(const nc_rx_reorder *r) {return !r || !r->count;}
nc_status nc_rx_reorder_expire(nc_rx_reorder *r,uint64_t now_us,
        nc_rx_reorder_deliver deliver,void *context) {
    if (!r) return NC_OK;
    if (r->blocked) return nc_rx_reorder_resume(r,now_us,deliver,context);
    if (r->mode==NC_RX_REORDER_HOLD && r->count && deadline_us(r)<=now_us)
        return flush(r,NC_RO_DEADLINE,now_us,deliver,context);
    return NC_OK;
}
nc_status nc_rx_reorder_service_end(nc_rx_reorder *r,bool exhausted,uint64_t now_us,
        nc_rx_reorder_deliver deliver,void *context) {
    if (!r) return NC_OK;
    nc_status status=nc_rx_reorder_expire(r,now_us,deliver,context);
    if (status!=NC_OK) return status;
    if (r->mode==NC_RX_REORDER_SERVICE && exhausted && r->count)
        return flush(r,NC_RO_SERVICE,now_us,deliver,context);
    return NC_OK;
}
void nc_rx_reorder_row(FILE *stream,const nc_rx_reorder *r,bool tick,uint64_t mono_ms) {
    if (!r || r->mode==NC_RX_REORDER_OFF) return;
    const nc_rx_reorder_stats *s=&r->stats;
    fputs(tick ? "io_diag_tick_reorder" : "io_diag rx_reorder",stream);
    if (tick) fprintf(stream," mono_ms=%" PRIu64,mono_ms);
    fprintf(stream," ro_held=%" PRIu64 " ro_gap=%" PRIu64 " ro_service=%" PRIu64
        " ro_deadline=%" PRIu64 " ro_distance=%" PRIu64 " ro_depth=%" PRIu64
        " ro_epoch=%" PRIu64 " ro_late=%" PRIu64 " ro_non_tcp=%" PRIu64
        " ro_keepalive=%" PRIu64 " ro_max_depth=%" PRIu64 " ro_hold_us=",
        s->held,s->released[NC_RO_GAP],s->released[NC_RO_SERVICE],s->released[NC_RO_DEADLINE],
        s->released[NC_RO_DISTANCE],s->released[NC_RO_DEPTH],s->released[NC_RO_EPOCH],
        s->late,s->non_tcp,s->keepalive,s->max_depth);
    for (unsigned i=0;i<6;++i) fprintf(stream,"%s%" PRIu64,i ? "," : "",s->hold_us[i]);
    fputc('\n',stream);
}
