#include "engine_internal.h"
#include <string.h>
nc_span nc_queue_head(const nc_engine *e) {
    return e->count ? (nc_span){e->queue+e->head*e->s.mtu,e->lengths[e->head]} : (nc_span){0};
}
void nc_queue_pop(nc_engine *e) {
    if (!e->count) return;
    nc_wipe(e->queue+e->head*e->s.mtu,e->lengths[e->head]); e->lengths[e->head]=0;
    e->head=(e->head+1)%NC_QUEUE_CAP; --e->count;
}
void nc_queue_flush(nc_engine *e) {
    /* A retained wire datagram can complete after a new head is enqueued. */
    e->pending_queue=false;
    while (e->count) {
#ifdef NC_STARTUP_TRACE
        nc_startup_trace_packet(e->startup_trace,NC_STARTUP_QUEUE_FLUSH,nc_queue_head(e),NC_DROP,e->count);
#endif
        nc_queue_pop(e);
    }
}
nc_status nc_queue_push(nc_engine *e, nc_span ip) {
    if (e->count==NC_QUEUE_CAP) return NC_DROP;
    size_t tail=(e->head+e->count)%NC_QUEUE_CAP;
    memcpy(e->queue+tail*e->s.mtu,ip.data,ip.len); e->lengths[tail]=ip.len; ++e->count;
    return NC_OK;
}
