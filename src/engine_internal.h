#ifndef NC_ENGINE_INTERNAL_H
#define NC_ENGINE_INTERNAL_H
#include "nc/engine.h"
#include "nc/prelude.h"
#include "nc/codec.h"
#include "nc/ip.h"
#include "nc/padding.h"
#ifdef NC_STARTUP_TRACE
#include "startup_trace.h"
#endif
#define NC_QUEUE_CAP 64
#define NC_WIRE_MAX 65507
#define NC_NEVER UINT64_MAX
typedef struct {
    uint64_t retry, new_handshake, refresh;
    bool refresh_key;
    bool start_rekey;
    uint32_t attempts;
} nc_send_timing;
struct nc_engine {
#ifdef NC_STARTUP_TRACE
    nc_startup_trace *startup_trace; /* owner-only, never accessed by workers */
#endif
    nc_crypto *c; nc_settings s; nc_wg *wg; nc_stats stats;
    uint8_t *queue; size_t lengths[NC_QUEUE_CAP], head, count;
    nc_prelude prelude; nc_udp_window window;
    uint8_t body[NC_WIRE_MAX], plain[NC_WIRE_MAX];
    nc_time now;
    /* work_due bounds active prelude/INIT work, or schedules the next draw
     * of the attempt limit if no attempt could be started yet. */
    uint64_t retry_due, start_due, work_due, response_due, cookie_due, keepalive_due, new_due, zero_due, persistent_due, backoff_due;
    uint64_t last_init, attempts, bucket_time, bucket_drops;
    uint64_t session_epoch, pending_epoch;
    uint64_t rx_key_id, rx_epoch;
    uint32_t max_attempts;
    unsigned actions;
    bool active, gate, had_init, want_response, want_cookie, want_keepalive, another_keepalive, sent_minute;
    bool pending, pending_queue;
    bool restart_waiting;
    bool had_session;
    nc_wg_tx_ticket pending_tx;
    nc_kind pending_kind;
    size_t pending_len, pending_ip_len;
    nc_send_timing pending_timing;
    nc_status error;
};
nc_span nc_queue_head(const nc_engine *e);
void nc_queue_pop(nc_engine *e);
void nc_queue_flush(nc_engine *e);
nc_status nc_queue_push(nc_engine *e, nc_span ip);
uint64_t nc_sched_add(uint64_t now, uint64_t interval);
nc_range nc_sched_range(const nc_engine *e, unsigned timer);
uint64_t nc_sched_expiry(const nc_engine *e);
nc_status nc_sched_pick(nc_engine *e, unsigned timer, uint64_t *out);
nc_status nc_sched_start(nc_engine *e, nc_time now);
void nc_sched_request(nc_engine *e, nc_time now);
void nc_sched_start_with(nc_engine *e, uint32_t attempts, nc_time now);
nc_status nc_sched_prepare_send(nc_engine *e, nc_kind kind, bool data, nc_send_timing *out);
void nc_sched_sent(nc_engine *e, nc_kind kind, bool data, nc_send_timing plan, nc_time now);
void nc_sched_abort(nc_engine *e, bool flush, nc_time now);
void nc_engine_pending_clear(nc_engine *e);
void nc_engine_state(nc_engine *e);
static inline bool nc_tx_needs_owner(const nc_engine *e) {
    return e->pending || e->error!=NC_OK || e->backoff_due!=NC_NEVER ||
           e->want_cookie || e->want_response || (e->active && e->gate);
}
static inline void nc_count(uint64_t *n) { if (*n<UINT64_MAX) ++*n; }
static inline void nc_count_add(uint64_t *n,uint64_t add) {
    *n=add>UINT64_MAX-*n ? UINT64_MAX : *n+add;
}
#endif
