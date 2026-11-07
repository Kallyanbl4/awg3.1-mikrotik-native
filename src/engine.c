#include "engine_internal.h"
#include "codec/envelope_internal.h"
#include "wg/core.h"
#include <stdlib.h>
#include <string.h>
#ifdef NC_PIPELINE_PROFILE
#include "linux/pipeline_profile.h"
#endif
#ifdef NC_TESTING
extern void *nc_test_owner_calloc(size_t count,size_t size);
extern void nc_test_owner_free(void *p);
extern void nc_test_engine_wipe(void *p,size_t len);
#define E_CALLOC nc_test_owner_calloc
#define E_FREE nc_test_owner_free
#define E_WIPE nc_test_engine_wipe
#else
#define E_CALLOC calloc
#define E_FREE free
#define E_WIPE nc_wipe
#endif
#ifdef NC_STARTUP_TRACE
void nc_startup_trace_attach(nc_engine *e,nc_startup_trace *trace) {if(e)e->startup_trace=trace;}
#endif
static bool valid_settings(const nc_settings *s) {
    if (!s || s->mtu<68 || !s->address_count || s->address_count>8 || !s->allowed_count || s->allowed_count>64 || !s->endpoint.port) return false;
    const size_t sizes[]={148,92,64,32};
    for (size_t i=0;i<4;++i) {
        if (s->h[i].lo>s->h[i].hi || (size_t)s->s[i]+sizes[i]+(i==3 ? s->mtu : 0)>NC_WIRE_MAX || (s->header_protection && s->s[i]<12)) return false;
        for (size_t j=i+1;j<4;++j) if (s->h[i].lo<=s->h[j].hi && s->h[j].lo<=s->h[i].hi) return false;
    }
    for (size_t i=0;i<NC_TIMER_COUNT;++i) if (s->timers[i].lo>s->timers[i].hi || s->timers[i].hi>UINT16_MAX) return false;
    if (s->cpa.lo>s->cpa.hi || s->cpa.hi>UINT16_MAX || s->jmin>s->jmax || s->jmax>NC_WIRE_MAX) return false;
    for (size_t i=0;i<s->address_count+s->allowed_count;++i) {
        const nc_cidr *cidr=i<s->address_count ? &s->addresses[i] : &s->allowed[i-s->address_count];
        if ((cidr->family!=4 && cidr->family!=6) || cidr->prefix>(cidr->family==4 ? 32 : 128) || (cidr->family==6 && s->mtu<1280)) return false;
    }
    return true;
}
static bool valid_time(const nc_engine *e,nc_time now) { return now.mono_ms!=NC_NEVER && now.mono_ms>=e->now.mono_ms && now.unix_nsec<1000000000; }
nc_status nc_engine_new(nc_crypto *c, const nc_settings *s, nc_time now, nc_engine **out) {
    if (!out) return NC_INVALID;
    *out=NULL;
    if (!c || !valid_settings(s) || now.mono_ms==NC_NEVER || now.unix_nsec>=1000000000) return NC_INVALID;
    nc_engine *e=E_CALLOC(1,sizeof *e); if (!e) return NC_NOMEM;
    e->c=c; e->s=*s; e->now=now; e->window.bytes=NC_UDP_WINDOW_INITIAL; e->stats.endpoint=s->endpoint; e->bucket_time=now.mono_ms;
    e->retry_due=e->start_due=e->work_due=e->response_due=e->cookie_due=e->keepalive_due=e->new_due=e->zero_due=e->persistent_due=e->backoff_due=NC_NEVER;
    e->queue=E_CALLOC(NC_QUEUE_CAP,s->mtu);
    nc_status status=e->queue ? nc_wg_new(c,s->sk,s->server_pk,s->psk,&e->wg) : NC_NOMEM;
    uint64_t attempts;
    if (status==NC_OK) status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&attempts);
    if (status!=NC_OK) { nc_engine_free(e); return status; }
    e->max_attempts=(uint32_t)attempts;
    if (s->persistent_keepalive) e->persistent_due=nc_sched_add(now.mono_ms,(uint64_t)s->persistent_keepalive*1000);
    *out=e; return NC_OK;
}
void nc_engine_free(nc_engine *e) {
    if (!e) return;
    nc_wg_free(e->wg);
    if (e->queue) { E_WIPE(e->queue,NC_QUEUE_CAP*e->s.mtu); E_FREE(e->queue); }
    E_WIPE(e,sizeof *e); E_FREE(e);
}
void nc_engine_pending_clear(nc_engine *e) {
    if (e->pending_kind==NC_COOKIE) e->cookie_due=NC_NEVER;
    nc_wg_discard_response(e->wg,e->pending_tx); e->pending_tx=(nc_wg_tx_ticket){0};
    e->pending=e->pending_queue=false; e->pending_kind=0; e->pending_len=e->pending_ip_len=0;
    e->pending_timing=(nc_send_timing){0}; e->pending_epoch=0;
}
nc_status nc_engine_connect(nc_engine *e, nc_time now) {
    if (!e || !valid_time(e,now)) return NC_INVALID;
    bool negotiating=e->active || e->want_response ||
        (e->pending && e->pending_kind==NC_RESPONSE) || nc_wg_keypairs(e->wg);
    nc_status status=negotiating ? NC_OK : nc_sched_start(e,now);
    if (status==NC_OK) e->now=now;
    return status;
}
nc_status nc_engine_enqueue(nc_engine *e, nc_span ip, nc_time now) {
    if (!e || !valid_time(e,now)) return NC_INVALID;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_IP_VALIDATE);
#endif
    size_t n; nc_status status=nc_ip_validate(ip,&e->s,true,&n);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    if (status!=NC_OK) { nc_count(&e->stats.drops); return status; }
#ifdef NC_STARTUP_TRACE
    if (e->count==NC_QUEUE_CAP) { nc_count(&e->stats.queue_drops); nc_count(&e->stats.drops);
        nc_startup_trace_packet(e->startup_trace,NC_STARTUP_ENQUEUE,(nc_span){ip.data,n},NC_DROP,e->count);
        return NC_DROP; }
#else
    if (e->count==NC_QUEUE_CAP) { nc_count(&e->stats.queue_drops); nc_count(&e->stats.drops); return NC_DROP; }
#endif
    bool awaiting=e->want_response || (e->pending && e->pending_kind==NC_RESPONSE) || nc_wg_keypairs(e->wg);
    if (!nc_wg_ready(e->wg) && !e->active && !awaiting) { status=nc_sched_start(e,now); if (status!=NC_OK) return status; }
    e->now=now; status=nc_queue_push(e,(nc_span){ip.data,n});
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_packet(e->startup_trace,NC_STARTUP_ENQUEUE,(nc_span){ip.data,n},status,e->count);
#endif
    return status;
}
size_t nc_engine_queue_space(const nc_engine *e) {
    return e && e->count<NC_QUEUE_CAP ? NC_QUEUE_CAP-e->count : 0;
}
nc_status nc_engine_next(nc_engine *e, nc_time now, nc_buf *out, nc_kind *kind) {
    if (out) out->len=0;
    if (!e || !out || !kind || (!out->data && out->cap) || !valid_time(e,now)) return NC_INVALID;
    if (e->pending) return NC_AGAIN;
    if (e->error!=NC_OK) { nc_status error=e->error; e->error=NC_OK; return error; }
    if (e->actions>=8 || e->backoff_due!=NC_NEVER) return NC_AGAIN;
    e->now=now; nc_status status; nc_kind k=0; size_t ip_len=0,plain_dirty=0,body_dirty=0;
    nc_send_timing timing={0}; nc_wg_tx_ticket tx={0};
    nc_udp_window send_window=e->window;
    if (e->want_cookie) k=NC_COOKIE;
    else if (e->want_response) k=NC_RESPONSE;
    else if (e->active && e->gate) {
        if (now.mono_ms<e->start_due) return NC_AGAIN;
        ++e->actions;
        status=nc_prelude_next(&e->prelude,&e->s,e->c,now,out);
        if (status==NC_OK) goto emitted;
        if (status!=NC_EMPTY) goto failed;
        k=NC_INIT;
    } else if (nc_wg_ready(e->wg) && (e->count || e->want_keepalive)) k=NC_TRANSPORT;
    else return e->active || (nc_wg_keypairs(e->wg) && !nc_wg_ready(e->wg)) ? NC_AGAIN : NC_EMPTY;
    if (k!=NC_INIT) ++e->actions;
    if (k==NC_TRANSPORT && !nc_wg_sendable(e->wg,now,nc_sched_expiry(e))) {
        status=nc_sched_start(e,now); if (status==NC_OK) status=NC_LIMIT;
        goto failed;
    }
    nc_span ip=nc_queue_head(e);
    if (k==NC_TRANSPORT) ip_len=ip.len;
    status=nc_sched_prepare_send(e,k,ip_len!=0,&timing); if (status!=NC_OK) goto failed;
    uint32_t h;
    status=nc_header_pick(e->c,&e->s,k,&h); if (status!=NC_OK) goto failed;
    size_t extra=0;
    nc_buf body={e->body,sizeof e->body,0};
    if (k==NC_TRANSPORT) {
        /* Only this transport head participates. Keep growth private until
         * framing succeeds, so failed builds do not publish a new window. */
        nc_window_tx(&send_window,e->s.s[3],ip_len);
        status=nc_padding_size(e->c,&e->s,send_window,ip_len,&extra); if (status!=NC_OK) goto failed;
        size_t padded=ip_len+extra;
        if (padded>sizeof e->plain || padded>sizeof e->body-32 ||
            (size_t)e->s.s[3]+padded+32>out->cap) { status=NC_LIMIT; goto failed; }
        /* Reserve the whole possible write BEFORE the crypto call. Its len
         * can be reset to zero after a partial write or provider failure. */
        body_dirty=padded+32; body.cap=body_dirty;
        nc_span plain={ip.data,padded};
        /* A queue slot is calloc-zeroed, and pop wipes the entire MTU before
         * reuse. The occupied IP span therefore already has a zero tail.
         * Keepalive and padding beyond the slot still need owned scratch. */
        if (!ip_len || padded>e->s.mtu) {
            plain_dirty=padded;
            if (ip_len) memcpy(e->plain,ip.data,ip_len);
            memset(e->plain+ip_len,0,extra);
            plain.data=e->plain;
        }
        status=nc_wg_seal(e->wg,h,plain,now,nc_sched_expiry(e),&body);
    } else {
        size_t len=k==NC_INIT ? 148 : k==NC_RESPONSE ? 92 : 64;
        nc_udp_window window=k==NC_COOKIE ? (nc_udp_window){NC_UDP_WINDOW_INITIAL} : e->window;
        status=nc_trailer_size(e->c,e->s.random_trailers,window,e->s.s[k-1]+len,&extra);
        if (status!=NC_OK) goto failed;
        if (e->s.s[k-1]+len+extra>out->cap) { status=NC_LIMIT; goto failed; }
        body_dirty=len; body.cap=body_dirty;
        status=k==NC_RESPONSE ? nc_wg_prepare_response(e->wg,h,now,&body,&tx) : nc_wg_handshake(e->wg,k,h,now,&body);
    }
    if (status!=NC_OK) goto failed;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_ENGINE_ENCODE);
#endif
    status=nc_envelope_encode(e->c,&e->s,k,(nc_span){body.data,body.len},k==NC_TRANSPORT ? 0 : extra,out);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    if (status!=NC_OK) goto failed;
    if (k==NC_RESPONSE) {
        e->pending_tx=tx; e->want_response=false;
    }
    if (k==NC_COOKIE) e->want_cookie=false;
    if (k==NC_TRANSPORT) e->window=send_window;
emitted:
    e->pending=true; e->pending_kind=k; e->pending_len=out->len; e->pending_ip_len=ip_len;
    e->pending_queue=k==NC_TRANSPORT && ip_len!=0; e->pending_timing=timing; e->pending_epoch=e->session_epoch;
    *kind=k; nc_engine_state(e); E_WIPE(e->plain,plain_dirty); E_WIPE(e->body,body_dirty); return NC_OK;
failed:
    nc_wg_discard_response(e->wg,tx);
    E_WIPE(e->plain,plain_dirty); E_WIPE(e->body,body_dirty); out->len=0;
    if (status==NC_CRYPTO || status==NC_NOMEM || status==NC_SYS) {
        nc_wg_abort_handshake(e->wg); nc_sched_abort(e,false,now); e->want_response=e->want_cookie=false;
        e->response_due=e->cookie_due=NC_NEVER;
        e->backoff_due=nc_sched_add(now.mono_ms,1);
    }
    nc_engine_state(e);
    return status;
}
void nc_engine_sent(nc_engine *e, nc_status status, nc_time now) {
#ifdef NC_STARTUP_TRACE
    /* Observe the retained head before the existing sent/pop contract. AGAIN
     * stays pending; a failed send is explicitly distinct from successful TX. */
    if(e && e->pending && valid_time(e,now)) {
        if(e->pending_kind==NC_TRANSPORT && e->pending_ip_len)
            nc_startup_trace_packet(e->startup_trace,NC_STARTUP_TRANSPORT_TX,nc_queue_head(e),status,e->count);
        else if(e->pending_kind==NC_INIT || e->pending_kind==NC_RESPONSE)
            nc_startup_trace_event(e->startup_trace,e->pending_kind==NC_INIT ? NC_STARTUP_INIT_TX : NC_STARTUP_RESPONSE_TX,status,e->count);
    }
#endif
    if (!e || !e->pending || status==NC_AGAIN || !valid_time(e,now)) return;
    nc_kind k=e->pending_kind; bool data=e->pending_ip_len!=0; nc_send_timing timing=e->pending_timing;
    bool restart=e->restart_waiting;
    if (e->pending_epoch!=e->session_epoch || e->session_epoch==UINT64_MAX) timing.start_rekey=false;
    if (e->pending_queue) nc_queue_pop(e);
    if (status==NC_OK) {
        nc_count(&e->stats.tx);
        nc_count_add(&e->stats.tx_bytes,e->pending_len);
        if (k==NC_INIT || k==NC_RESPONSE) nc_count(&e->stats.handshakes);
        if (k==NC_RESPONSE) {
            nc_status committed=nc_wg_commit_response(e->wg,e->pending_tx);
            if (committed!=NC_OK) e->error=committed;
            else { nc_count(&e->session_epoch); e->zero_due=nc_sched_add(now.mono_ms,3*nc_sched_expiry(e)); }
            e->pending_tx=(nc_wg_tx_ticket){0};
            e->response_due=NC_NEVER;
        }
        if (k==0 && e->active && !restart) nc_prelude_commit(&e->prelude);
        nc_sched_sent(e,k,data,timing,now);
        if (k==NC_TRANSPORT) e->want_keepalive=false;
    } else {
        nc_count(&e->stats.drops); e->backoff_due=nc_sched_add(now.mono_ms,1);
        if (k==0 || k==NC_INIT || k==NC_RESPONSE) { nc_wg_abort_handshake(e->wg); nc_sched_abort(e,false,now); }
        if (k==NC_RESPONSE) e->response_due=NC_NEVER;
    }
    e->now=now; nc_engine_pending_clear(e); e->restart_waiting=false;
    if (restart && e->active) nc_prelude_start(&e->prelude);
    nc_engine_state(e);
}
nc_status nc_engine_receive(nc_engine *e, nc_span in, nc_endpoint from, nc_time now,
                            nc_buf *out, nc_rx_result *r) {
    if (out) out->len=0;
    if (r) *r=(nc_rx_result){0};
    if (!e || !out || !r || (!out->data && out->cap) || !from.port || !valid_time(e,now)) return NC_INVALID;
    /* A failed handshake HP transform can leave a copied body with len0.
     * Before classification reserve at most the largest fixed body. Once
     * decoded, transport only owns header16; cipher/tag remain in input. */
    size_t body_dirty=in.len<148 ? in.len : 148;
    nc_buf body={e->body,body_dirty,0}; nc_span cipher_tag={0}; nc_kind k; nc_wg_ticket ticket={0};
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_ENGINE_DECODE);
#endif
    nc_status status=nc_envelope_decode_split(e->c,&e->s,in,&k,&body,&cipher_tag);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    size_t n=0,authenticated_len=0; bool keepalive=false,complete=false,refresh=false; uint64_t max_attempts=0,keepalive_ms=0;
    if (status!=NC_OK) goto done;
    body_dirty=body.len;
    if (k!=NC_TRANSPORT) {
        if (e->want_response || e->want_cookie || (e->pending && (e->pending_kind==NC_RESPONSE || e->pending_kind==NC_COOKIE))) { status=NC_DROP; goto done; }
        if (k==NC_RESPONSE) { status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&max_attempts); if (status!=NC_OK) goto done; }
        bool underload=e->stats.drops-e->bucket_drops>=32 && now.mono_ms>=e->bucket_time && now.mono_ms-e->bucket_time<1000;
        status=nc_wg_receive_handshake(e->wg,k,(nc_span){body.data,body.len},from,now,e->s.disable_cookies,underload);
        if (status==NC_AGAIN) { e->want_cookie=true; e->cookie_due=nc_sched_add(now.mono_ms,120000); goto done; }
        if (status!=NC_OK || k==NC_COOKIE) goto done;
        if (k==NC_INIT) {
            e->want_response=true;
            /* A crossed initiation replaces the Noise transcript, not the
             * bounded retry of our already-sent INIT. Confirmation cancels it. */
            if (e->retry_due==NC_NEVER) {
                e->active=e->gate=false; e->work_due=e->start_due=NC_NEVER;
            }
            e->response_due=nc_sched_add(now.mono_ms,nc_sched_expiry(e));
        } else complete=true;
    } else {
        nc_buf private;
        status=nc_wg_open_split(e->wg,(nc_span){body.data,body.len},cipher_tag,now,nc_sched_expiry(e),&private,&ticket); if (status!=NC_OK) goto done;
#ifdef NC_PIPELINE_PROFILE
        token=nc_pipeline_enter(profile,NC_PIPELINE_IP_VALIDATE);
#endif
        status=nc_ip_unpad((nc_span){private.data,private.len},&e->s,&n,&keepalive);
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_leave(profile,token);
#endif
        if (status!=NC_OK) goto done;
        authenticated_len=private.len; complete=nc_wg_confirms(e->wg,ticket);
        if (complete) { status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&max_attempts); if (status!=NC_OK) goto done; }
        if (n && e->keepalive_due==NC_NEVER) { status=nc_sched_pick(e,NC_KEEPALIVE_TIMEOUT,&keepalive_ms); if (status!=NC_OK) goto done; }
        if (!complete && !e->sent_minute && nc_wg_initiator(e->wg)) {
            uint64_t reject;
            status=nc_sched_pick(e,NC_REJECT_AFTER,&reject); if (status!=NC_OK) goto done;
            uint64_t margin=((uint64_t)nc_sched_range(e,NC_KEEPALIVE_TIMEOUT).lo+nc_sched_range(e,NC_REKEY_TIMEOUT).lo)*1000;
            uint64_t age=now.mono_ms-nc_wg_key_birth(e->wg),threshold=reject>margin ? reject-margin : 0;
            refresh=age>threshold;
            if (refresh && !e->active) { status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&max_attempts); if (status!=NC_OK) goto done; }
        }
        status=nc_wg_accept_copy(e->wg,ticket,out,n); if (status!=NC_OK) goto done;
        ticket=(nc_wg_ticket){0};
        /* One native receive is a singleton fresh-endpoint event. Pinned Go
         * resets before growth on next-key confirmation; ordinary transport
         * resets at the accepted container tail, before TUN delivery. */
        if (complete) e->window.bytes=NC_UDP_WINDOW_INITIAL;
        nc_window_rx(&e->window,e->s.s[3],authenticated_len);
        if (!complete) e->window.bytes=NC_UDP_WINDOW_INITIAL;
        if (n) {
            if (e->keepalive_due==NC_NEVER) e->keepalive_due=nc_sched_add(now.mono_ms,keepalive_ms ? keepalive_ms : 1);
            else e->another_keepalive=true;
        }
    }
    /* No fallible work after the accept/authentication boundary. Cookies and
     * rejected input never reach this authenticated endpoint publication. */
    if (k!=NC_TRANSPORT) e->window.bytes=NC_UDP_WINDOW_INITIAL;
    if (complete) {
        if (e->had_session) nc_count(&e->stats.rekeys);
        e->stats.handshake_ms=now.mono_ms; e->stats.handshake_seen=true;
        e->had_session=true;
        e->active=e->gate=false; e->retry_due=e->work_due=e->start_due=NC_NEVER;
        e->attempts=0; e->max_attempts=(uint32_t)max_attempts; e->sent_minute=false;
        e->zero_due=nc_sched_add(now.mono_ms,3*nc_sched_expiry(e)); nc_count(&e->session_epoch);
        if (k==NC_RESPONSE && !e->count) e->want_keepalive=true;
    }
    if (refresh) { e->sent_minute=true; if (!e->active) nc_sched_start_with(e,(uint32_t)max_attempts,now); }
    e->new_due=NC_NEVER;
    if (e->s.persistent_keepalive) e->persistent_due=nc_sched_add(now.mono_ms,(uint64_t)e->s.persistent_keepalive*1000);
    e->stats.endpoint=from; nc_count(&e->stats.rx); nc_count_add(&e->stats.rx_bytes,in.len);
    e->now=now; nc_engine_state(e);
    #ifdef NC_STARTUP_TRACE
    if(complete)nc_startup_trace_event(e->startup_trace,NC_STARTUP_SESSION,NC_OK,e->count);
    nc_startup_trace_packet(e->startup_trace,NC_STARTUP_AUTH_IP,(nc_span){out->data,n},NC_OK,e->count);
#endif
    out->len=n; *r=(nc_rx_result){true,complete,keepalive};
done:
    if (ticket.state) nc_wg_discard(e->wg,ticket);
    E_WIPE(e->body,body_dirty);
    if (status!=NC_OK) { out->len=0; *r=(nc_rx_result){0}; nc_count(&e->stats.drops); }
    return status;
}
void nc_engine_rebind(nc_engine *e) {
    if (!e) return;
    nc_engine_pending_clear(e); nc_wg_abort_handshake(e->wg); e->active=e->gate=e->restart_waiting=false;
    e->retry_due=e->work_due=e->start_due=e->backoff_due=NC_NEVER; e->want_response=e->want_cookie=false;
    e->response_due=e->cookie_due=NC_NEVER;
    nc_status status=nc_sched_start(e,e->now);
    if (status!=NC_OK) { e->error=status; nc_sched_abort(e,false,e->now); }
}
