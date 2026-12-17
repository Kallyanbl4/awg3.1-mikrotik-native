#include "engine_internal.h"
static const uint32_t defaults[NC_TIMER_COUNT]={120,5,180,10,18};
uint64_t nc_sched_add(uint64_t now, uint64_t interval) {
    /* UINT64_MAX is reserved for an absent timer. Saturate live deadlines. */
    return now>=UINT64_MAX-1 || interval>=UINT64_MAX-1-now ? UINT64_MAX-1 : now+interval;
}
nc_range nc_sched_range(const nc_engine *e, unsigned timer) {
    nc_range r=e->s.timers[timer];
    return r.hi ? r : (nc_range){defaults[timer],defaults[timer]};
}
uint64_t nc_sched_expiry(const nc_engine *e) { return (uint64_t)nc_sched_range(e,NC_REJECT_AFTER).hi*1000; }
nc_status nc_sched_pick(nc_engine *e, unsigned timer, uint64_t *out) {
    uint32_t n; nc_status status=nc_pick_range(e->c,nc_sched_range(e,timer),&n);
    if (status==NC_OK) *out=(uint64_t)n*(timer==NC_MAX_ATTEMPTS ? 1 : 1000);
    return status;
}
static nc_status jitter(nc_engine *e, uint64_t *out) {
    uint32_t n; nc_status status=nc_pick_range(e->c,(nc_range){0,333},&n);
    if (status==NC_OK) *out=n;
    return status;
}
void nc_engine_state(nc_engine *e) {
    bool negotiating=e->active || e->want_response || (e->pending && e->pending_kind==NC_RESPONSE) || (nc_wg_keypairs(e->wg) && !nc_wg_ready(e->wg));
    e->stats.state=negotiating ? (nc_wg_ready(e->wg) ? NC_REKEYING : NC_HANDSHAKING) :
                              (nc_wg_ready(e->wg) ? NC_ESTABLISHED : NC_IDLE);
}
static void attempt_gate(nc_engine *e, nc_time now) {
    uint64_t min=(uint64_t)nc_sched_range(e,NC_REKEY_TIMEOUT).lo*1000;
    uint64_t earliest=e->had_init ? nc_sched_add(e->last_init,min ? min : 1) : now.mono_ms;
    e->start_due=earliest>now.mono_ms ? earliest : now.mono_ms;
    uint64_t bound=(uint64_t)nc_sched_range(e,NC_REKEY_TIMEOUT).hi*1000+333;
    e->work_due=nc_sched_add(e->start_due,bound ? bound : 1);
    e->gate=true;
    if (e->pending) e->restart_waiting=true;
    else nc_prelude_start(&e->prelude);
}
nc_status nc_sched_start(nc_engine *e, nc_time now) {
    if (e->active || (e->work_due!=NC_NEVER && now.mono_ms<e->work_due)) return NC_OK;
    uint64_t attempts;
    nc_status status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&attempts);
    if (status!=NC_OK) return status;
    nc_sched_start_with(e,(uint32_t)attempts,now);
    return NC_OK;
}
void nc_sched_start_with(nc_engine *e,uint32_t attempts,nc_time now) {
    e->attempts=0; e->max_attempts=attempts;
    e->active=true; e->retry_due=NC_NEVER; attempt_gate(e,now); nc_engine_state(e);
}
void nc_sched_abort(nc_engine *e, bool flush, nc_time now) {
    e->active=e->gate=false; e->retry_due=e->start_due=e->work_due=NC_NEVER;
    e->keepalive_due=NC_NEVER; e->want_keepalive=false; e->another_keepalive=false;
    if (flush) nc_queue_flush(e);
    if (e->zero_due==NC_NEVER) e->zero_due=nc_sched_add(now.mono_ms,3*nc_sched_expiry(e));
    nc_engine_state(e);
}
/* Admission, timers and rebind report a failed MaxHandshakeAttempts
 * draw via next(), never substitute a limit. Retry even without
 * further traffic, until the original wipe deadline. The current transport
 * key remains usable in the meantime, unlike during a packet backoff. */
void nc_sched_request(nc_engine *e,nc_time now) {
    nc_status status=nc_sched_start(e,now);
    if (status!=NC_OK) {
        e->error=status;
        nc_sched_abort(e,false,now);
        e->work_due=nc_sched_add(now.mono_ms,1000);
    }
}
nc_status nc_sched_prepare_send(nc_engine *e, nc_kind kind, bool data, nc_send_timing *out) {
    nc_send_timing plan={0}; nc_status status; uint64_t n,j;
    if (kind==NC_INIT) {
        status=nc_sched_pick(e,NC_REKEY_TIMEOUT,&n); if (status!=NC_OK) return status;
        status=jitter(e,&j); if (status!=NC_OK) return status;
        plan.retry=n+j; if (!plan.retry) plan.retry=1;
    }
    if (kind==NC_TRANSPORT && data && e->new_due==NC_NEVER) {
        status=nc_sched_pick(e,NC_REKEY_TIMEOUT,&n); if (status!=NC_OK) return status;
        status=jitter(e,&j); if (status!=NC_OK) return status;
        plan.new_handshake=(uint64_t)nc_sched_range(e,NC_KEEPALIVE_TIMEOUT).hi*1000+n+j;
        if (!plan.new_handshake) plan.new_handshake=1;
    }
    if (kind==NC_TRANSPORT) {
        /* Sequential Go sender tests the post-reservation counter. */
        if (nc_wg_tx_counter(e->wg)>=(UINT64_C(1)<<60)) plan.refresh_key=true;
        else if (nc_wg_initiator(e->wg)) {
            status=nc_sched_pick(e,NC_REKEY_AFTER,&plan.refresh); if (status!=NC_OK) return status;
            plan.refresh_key=e->now.mono_ms>=nc_wg_key_birth(e->wg) && e->now.mono_ms-nc_wg_key_birth(e->wg)>plan.refresh;
        }
        if (plan.refresh_key && !e->active) {
            status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&n); if (status!=NC_OK) return status;
            plan.attempts=(uint32_t)n; plan.start_rekey=true;
        }
    }
    *out=plan; return NC_OK;
}
void nc_sched_sent(nc_engine *e, nc_kind kind, bool data, nc_send_timing plan, nc_time now) {
    if (kind==0 || kind==NC_COOKIE) return;
    e->keepalive_due=NC_NEVER;
    e->persistent_due=e->s.persistent_keepalive ? nc_sched_add(now.mono_ms,(uint64_t)e->s.persistent_keepalive*1000) : NC_NEVER;
    if (kind==NC_INIT && e->active && !e->restart_waiting && e->pending_epoch==e->session_epoch) {
        e->had_init=true; e->last_init=now.mono_ms; e->gate=false;
        e->work_due=e->start_due=NC_NEVER; e->retry_due=nc_sched_add(now.mono_ms,plan.retry);
    }
    /* Only a committed response arms zero_due (see nc_engine_sent). */
    if (kind==NC_TRANSPORT && data && e->new_due==NC_NEVER)
        e->new_due=nc_sched_add(now.mono_ms,plan.new_handshake);
    if (kind==NC_TRANSPORT && plan.start_rekey && !e->active && nc_wg_ready(e->wg)) nc_sched_start_with(e,plan.attempts,now);
    nc_engine_state(e);
}
static void retry(nc_engine *e, nc_time now) {
    if (e->attempts>e->max_attempts) { nc_sched_abort(e,true,now); return; }
    ++e->attempts;
    if (e->stats.retries<UINT64_MAX) ++e->stats.retries;
    e->retry_due=NC_NEVER; attempt_gate(e,now);
}
static bool needs_exchange(const nc_engine *e) {
    return e->count && !e->active && !e->want_response && !e->pending &&
           e->work_due==NC_NEVER && e->backoff_due==NC_NEVER && !nc_wg_keypairs(e->wg);
}
void nc_engine_tick(nc_engine *e, nc_time now) {
    if (!e || now.mono_ms<e->now.mono_ms || now.mono_ms==NC_NEVER) return;
    e->now=now; e->actions=0;
    if (now.mono_ms-e->bucket_time>=1000) { e->bucket_time=now.mono_ms; e->bucket_drops=e->stats.drops; }
    nc_wg_expire(e->wg,now,nc_sched_expiry(e));
    if (e->cookie_due<=now.mono_ms) {
        nc_wg_discard_challenge(e->wg); e->cookie_due=NC_NEVER; e->want_cookie=false;
    }
    if (e->response_due<=now.mono_ms) {
        nc_wg_abort_handshake(e->wg); e->response_due=NC_NEVER; e->want_response=false;
        /* Retained caller output stays pending; an expired TX ticket cannot
         * publish if its delayed send later resolves successfully. */
    }
    if (e->zero_due<=now.mono_ms) {
        nc_wg_abort_handshake(e->wg); nc_wg_expire(e->wg,now,0); nc_queue_flush(e);
        nc_sched_abort(e,false,now); e->zero_due=NC_NEVER;
        e->want_response=e->want_cookie=false;
    }
    if (e->active && (e->retry_due<=now.mono_ms || e->work_due<=now.mono_ms)) retry(e,now);
    if (e->backoff_due<=now.mono_ms) e->backoff_due=NC_NEVER;
    bool start=e->new_due<=now.mono_ms;
    if (start) e->new_due=NC_NEVER;
    if (!e->active && e->work_due<=now.mono_ms) start=true;
    if (e->keepalive_due<=now.mono_ms) {
        e->keepalive_due=NC_NEVER; e->want_keepalive=true;
        if (e->another_keepalive) {
            uint64_t interval; nc_status status=nc_sched_pick(e,NC_KEEPALIVE_TIMEOUT,&interval);
            if (status!=NC_OK) e->error=status;
            else e->keepalive_due=nc_sched_add(now.mono_ms,interval ? interval : 1);
            e->another_keepalive=false;
        }
    }
    if (e->persistent_due<=now.mono_ms) {
        e->persistent_due=NC_NEVER;
        if (e->s.persistent_keepalive) {
            e->want_keepalive=true;
            e->persistent_due=nc_sched_add(now.mono_ms,(uint64_t)e->s.persistent_keepalive*1000);
            if (!nc_wg_ready(e->wg)) start=true;
        }
    }
    /* Recheck demand, not just the edge on which the last key expired:
     * backoff, a retained send or a failed response can outlive that edge.
     * A staged responder key still waits for authenticated confirmation. */
    if (start || needs_exchange(e)) nc_sched_request(e,now);
    nc_engine_state(e);
}
static uint64_t timer_deadline(const nc_engine *e) {
    uint64_t next=nc_wg_deadline(e->wg,nc_sched_expiry(e));
    const uint64_t timers[]={e->retry_due,e->work_due,e->response_due,e->cookie_due,e->keepalive_due,e->new_due,e->zero_due,e->persistent_due,e->backoff_due};
    for (size_t i=0;i<sizeof timers/sizeof *timers;++i) if (timers[i]<next) next=timers[i];
    return next;
}
bool nc_engine_tx_can_offload(const nc_engine *e,size_t min_bytes) {
    return e && e->count && e->lengths[e->head]>=min_bytes && !nc_tx_needs_owner(e) &&
        nc_wg_sendable(e->wg,e->now,nc_sched_expiry(e));
}
uint64_t nc_engine_tx_backlog_deadline(const nc_engine *e,bool full) {
    if (!e) return NC_NEVER;
    uint64_t next=timer_deadline(e);
    /* A queued IP supersedes a keepalive, but cannot bypass a handshake,
     * response or cookie. Use the same admission gate as tx_prepare. */
    if (!full && e->now.mono_ms<next && nc_engine_tx_can_offload(e,0)) next=e->now.mono_ms;
    return next;
}
uint64_t nc_engine_deadline(const nc_engine *e) {
    if (!e) return NC_NEVER;
    uint64_t next=timer_deadline(e);
    if (e->pending) return next;
    if (e->error!=NC_OK) return e->now.mono_ms<next ? e->now.mono_ms : next;
    if (e->backoff_due!=NC_NEVER) return next;
    uint64_t ready=NC_NEVER;
    if (e->want_response || e->want_cookie) ready=e->now.mono_ms;
    else if (e->active && e->gate) ready=e->start_due;
    else if (e->count || e->want_keepalive) {
        /* A retained send can outlive its key. Conversely a pair at its
         * counter limit cannot send again while a new exchange is pending. */
        if (nc_wg_ready(e->wg) ? ((!e->active && e->work_due==NC_NEVER) ||
                                  nc_wg_sendable(e->wg,e->now,nc_sched_expiry(e))) :
                                 needs_exchange(e))
            ready=e->now.mono_ms;
    }
    if (e->actions>=8 && ready<=e->now.mono_ms) ready=nc_sched_add(e->now.mono_ms,1);
    return ready<next ? ready : next;
}
