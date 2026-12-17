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
    if ((s->endpoint_ports.lo || s->endpoint_ports.hi) &&
        (!s->endpoint_ports.lo || s->endpoint_ports.lo>s->endpoint_ports.hi || s->endpoint_ports.hi>UINT16_MAX ||
         s->endpoint.port<s->endpoint_ports.lo || s->endpoint.port>s->endpoint_ports.hi)) return false;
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
    size_t n; nc_status status=nc_ip_validate_trusted(ip,&e->s,true,&n);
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
    if (!nc_wg_ready(e->wg) && !e->active && !awaiting && e->backoff_due==NC_NEVER && e->work_due==NC_NEVER)
        nc_sched_request(e,now);
    e->now=now; status=nc_queue_push(e,(nc_span){ip.data,n});
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_packet(e->startup_trace,NC_STARTUP_ENQUEUE,(nc_span){ip.data,n},status,e->count);
#endif
    return status;
}
size_t nc_engine_queue_space(const nc_engine *e) {
    return e && e->count<NC_QUEUE_CAP ? NC_QUEUE_CAP-e->count : 0;
}
size_t nc_engine_queue_head_len(const nc_engine *e) {
    return e && e->count ? nc_queue_head(e).len : 0;
}
bool nc_engine_peer_waiting(const nc_engine *e) {
    return e && (e->count || e->new_due!=NC_NEVER ||
        e->work_due!=NC_NEVER || e->retry_due!=NC_NEVER ||
        (e->pending && e->pending_kind==NC_INIT));
}
nc_status nc_engine_deferred_error(const nc_engine *e) { return e ? e->error : NC_OK; }
bool nc_engine_cookie_waiting(const nc_engine *e) { return e && e->want_cookie; }
/* Discard the incomplete transcript, not the attempt budget. A live attempt
 * already owns either work_due (prelude/INIT) or retry_due (sent INIT).
 * Its timer restarts the entire prelude, even with no further TUN input.
 * In the meantime an unexpired current pair can still carry transport. */
static void failed_exchange(nc_engine *e,nc_time now) {
    nc_wg_abort_handshake(e->wg);
    e->want_response=e->want_cookie=false;
    e->response_due=e->cookie_due=NC_NEVER;
    if (e->active && !e->restart_waiting) {
        e->gate=false; e->start_due=NC_NEVER;
    } else if (!e->active) nc_sched_abort(e,false,now);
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
        /* Sealing old-key traffic is independent of a sent INIT. Do not
         * discard its transcript or poll a broken provider every millisecond. */
        if (k==NC_COOKIE) {
            nc_wg_discard_challenge(e->wg);
            e->want_cookie=false; e->cookie_due=NC_NEVER;
        } else if (k!=NC_TRANSPORT) failed_exchange(e,now);
        e->backoff_due=nc_sched_add(now.mono_ms,k==NC_TRANSPORT ? 1000 : 1);
    }
    nc_engine_state(e);
    return status;
}
void nc_engine_sent(nc_engine *e, nc_status status, nc_time now) {
#ifdef NC_STARTUP_TRACE
    /* Observe the retained head before the existing sent/pop contract. AGAIN
     * stays pending; a failed send is explicitly distinct from successful TX. */
    if(e && e->pending && valid_time(e,now)) {
        if(e->pending_queue)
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
        if (k==0 || k==NC_INIT || k==NC_RESPONSE) failed_exchange(e,now);
    }
    e->now=now; nc_engine_pending_clear(e); e->restart_waiting=false;
    if (restart && e->active) nc_prelude_start(&e->prelude);
    nc_engine_state(e);
}
static nc_status decode_frame(nc_engine *e,nc_span in,nc_kind *kind,nc_buf *body,nc_span *cipher_tag) {
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_ENGINE_DECODE);
#endif
    nc_status status=nc_envelope_decode_split(e->c,&e->s,in,kind,body,cipher_tag);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    return status;
}
static bool receive_begin(nc_engine *e,nc_endpoint from,nc_time now,nc_buf *out,nc_rx_result *r) {
    if (out) out->len=0;
    if (r) *r=(nc_rx_result){0};
    return e && out && r && (out->data || !out->cap) && from.port && valid_time(e,now);
}
/* Both synchronous paths enter here with framing only. In particular a
 * deferred frame has no authority over key selection, expiry or replay. */
static nc_status receive_decoded(nc_engine *e,nc_kind k,nc_span body,nc_span cipher_tag,
                                 size_t wire_len,nc_endpoint from,nc_time now,nc_buf *out,nc_rx_result *r) {
    nc_wg_ticket ticket={0};
    nc_status status;
    size_t n=0,authenticated_len=0; bool keepalive=false,complete=false,refresh=false; uint64_t max_attempts=0,keepalive_ms=0,counter=0,epoch=0;
    if (k!=NC_TRANSPORT) {
        if (e->want_response || e->want_cookie || (e->pending && (e->pending_kind==NC_RESPONSE || e->pending_kind==NC_COOKIE))) { status=NC_DROP; goto done; }
        if (k==NC_RESPONSE) { status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&max_attempts); if (status!=NC_OK) goto done; }
        bool underload=e->stats.drops-e->bucket_drops>=32 && now.mono_ms>=e->bucket_time && now.mono_ms-e->bucket_time<1000;
        status=nc_wg_receive_handshake(e->wg,k,body,from,now,e->s.disable_cookies,underload);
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
        status=nc_wg_open_split(e->wg,body,cipher_tag,now,nc_sched_expiry(e),&private,&ticket); if (status!=NC_OK) goto done;
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_profile *profile=nc_pipeline_current();
        nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_IP_VALIDATE);
#endif
        status=nc_ip_unpad_trusted((nc_span){private.data,private.len},&e->s,&n,&keepalive);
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
        nc_key *rx_key=ticket.state->key;
        uint64_t rx_id=rx_key->rx_id ? rx_key->rx_id : ticket.generation;
        status=nc_wg_accept_copy(e->wg,ticket,out,n); if (status!=NC_OK) goto done;
        /* The existing RX generation is unique and nonzero. Fix the first
         * accepted ticket's value to this pair so role changes and slot reuse
         * remain distinguishable without changing WG or replay decisions. */
        rx_key->rx_id=rx_id;
        if (e->rx_key_id!=rx_id) { e->rx_key_id=rx_id; nc_count(&e->rx_epoch); }
        counter=nc_load_le64(body.data+8); epoch=e->rx_epoch;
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
    e->stats.endpoint=from; nc_count(&e->stats.rx); nc_count_add(&e->stats.rx_bytes,wire_len);
    e->now=now; nc_engine_state(e);
    #ifdef NC_STARTUP_TRACE
    if(complete)nc_startup_trace_event(e->startup_trace,NC_STARTUP_SESSION,NC_OK,e->count);
    nc_startup_trace_packet(e->startup_trace,NC_STARTUP_AUTH_IP,(nc_span){out->data,n},NC_OK,e->count);
#endif
    out->len=n; *r=(nc_rx_result){.accept_endpoint=true,.handshake_complete=complete,
        .keepalive=keepalive,.transport=k==NC_TRANSPORT,.counter=counter,.epoch=epoch};
done:
    if (ticket.state) nc_wg_discard(e->wg,ticket);
    if (status!=NC_OK) { out->len=0; *r=(nc_rx_result){0}; nc_count(&e->stats.drops); }
    return status;
}
nc_status nc_engine_receive(nc_engine *e, nc_span in, nc_endpoint from, nc_time now,
                            nc_buf *out, nc_rx_result *r) {
    if (!receive_begin(e,from,now,out,r)) return NC_INVALID;
    /* A failed handshake HP transform can leave a copied body with len0.
     * Before classification reserve at most the largest fixed body. Once
     * decoded, transport only owns header16; cipher/tag remain in input. */
    size_t dirty=in.len<148 ? in.len : 148;
    nc_buf body={e->body,dirty,0}; nc_span cipher_tag; nc_kind k;
    nc_status status=decode_frame(e,in,&k,&body,&cipher_tag);
    if (status==NC_OK) {
        dirty=body.len;
        status=receive_decoded(e,k,(nc_span){body.data,body.len},cipher_tag,in.len,from,now,out,r);
    } else nc_count(&e->stats.drops);
    E_WIPE(e->body,dirty);
    return status;
}
nc_status nc_engine_rx_receive(nc_engine *e,const nc_rx_frame *frame,nc_endpoint from,nc_time now,
                               nc_buf *out,nc_rx_result *r) {
    if (!receive_begin(e,from,now,out,r) || !frame || !frame->body_len || frame->body_len>sizeof frame->body ||
        frame->kind<NC_INIT || frame->kind>NC_TRANSPORT || frame->wire_len>NC_WIRE_MAX ||
        frame->body_len>frame->wire_len || frame->cipher_tag.len>frame->wire_len-frame->body_len) return NC_INVALID;
    return receive_decoded(e,frame->kind,(nc_span){frame->body,frame->body_len},frame->cipher_tag,
                           frame->wire_len,from,now,out,r);
}
void nc_engine_rebind(nc_engine *e) {
    if (!e) return;
    nc_engine_pending_clear(e); nc_wg_abort_handshake(e->wg); e->active=e->gate=e->restart_waiting=false;
    e->retry_due=e->work_due=e->start_due=e->backoff_due=NC_NEVER; e->want_response=e->want_cookie=false;
    e->response_due=e->cookie_due=NC_NEVER;
    nc_sched_request(e,e->now);
}
static bool cidrs_equal(const nc_cidr *a,const nc_cidr *b,size_t count) {
    for (size_t i=0;i<count;++i) {
        if (a[i].family!=b[i].family || a[i].prefix!=b[i].prefix) return false;
        if (memcmp(a[i].addr,b[i].addr,a[i].family==4 ? 4 : 16)!=0) return false;
    }
    return true;
}
nc_status nc_engine_set_endpoint(nc_engine *e, nc_endpoint endpoint) {
    if (!e || !endpoint.port) return NC_INVALID;
    if ((endpoint.ipv4[0]|endpoint.ipv4[1]|endpoint.ipv4[2]|endpoint.ipv4[3])==0) return NC_INVALID;
    e->s.endpoint=endpoint;
    e->stats.endpoint=endpoint;
    return NC_OK;
}
nc_status nc_engine_pick_port(nc_engine *e, nc_range ports, uint16_t exclude_port, uint16_t *out) {
    if (!e || !out || !ports.lo || ports.lo>ports.hi || ports.hi>UINT16_MAX) return NC_INVALID;
    if (ports.lo==ports.hi) { *out=(uint16_t)ports.lo; return NC_OK; }
    if (exclude_port>=ports.lo && exclude_port<=ports.hi) {
        uint32_t r=0;
        nc_status status=nc_pick_range(e->c,(nc_range){0,ports.hi-ports.lo-1},&r);
        if (status!=NC_OK) return status;
        uint32_t picked=ports.lo+r;
        if (picked>=exclude_port) ++picked;
        *out=(uint16_t)picked;
        return NC_OK;
    }
    uint32_t picked=0;
    nc_status status=nc_pick_range(e->c,ports,&picked);
    if (status!=NC_OK) return status;
    *out=(uint16_t)picked;
    return NC_OK;
}
nc_status nc_engine_set_profile(nc_engine *e, const nc_settings *s) {
    if (!e || !valid_settings(s)) return NC_INVALID;
    if ((s->endpoint.ipv4[0]|s->endpoint.ipv4[1]|s->endpoint.ipv4[2]|s->endpoint.ipv4[3])==0) return NC_INVALID;
    if (s->mtu!=e->s.mtu || s->address_count!=e->s.address_count || s->allowed_count!=e->s.allowed_count ||
        !cidrs_equal(s->addresses,e->s.addresses,s->address_count) ||
        !cidrs_equal(s->allowed,e->s.allowed,s->allowed_count) ||
        !nc_equal((nc_span){s->sk,sizeof s->sk},(nc_span){e->s.sk,sizeof e->s.sk}) ||
        !nc_equal((nc_span){s->server_pk,sizeof s->server_pk},(nc_span){e->s.server_pk,sizeof e->s.server_pk}) ||
        !nc_equal((nc_span){s->psk,sizeof s->psk},(nc_span){e->s.psk,sizeof e->s.psk}))
        return NC_INVALID;
    E_WIPE(e->s.hp_key,sizeof e->s.hp_key);
    e->s=*s;
    e->stats.endpoint=s->endpoint;
    e->window.bytes=NC_UDP_WINDOW_INITIAL;
    nc_wg_expire(e->wg,e->now,0);
    E_WIPE(e->wg->cookie,sizeof e->wg->cookie);
    e->wg->has_cookie=false;
    e->had_init=false;
    e->last_init=0;
    e->zero_due=e->new_due=e->keepalive_due=NC_NEVER;
    e->want_keepalive=e->another_keepalive=e->sent_minute=false;
    e->persistent_due=e->s.persistent_keepalive ?
        nc_sched_add(e->now.mono_ms,(uint64_t)e->s.persistent_keepalive*1000) : NC_NEVER;
    nc_engine_rebind(e);
    return NC_OK;
}

nc_status nc_engine_set_rx_workers(nc_engine *e, unsigned workers) {
    if (!e) return NC_INVALID;
    return nc_wg_set_rx_workers(e->wg, workers);
}

bool nc_engine_key_expiring(const nc_engine *e, nc_time now) {
    if (!e || now.mono_ms==NC_NEVER) return false;
    return now.mono_ms>=nc_wg_deadline(e->wg,nc_sched_expiry(e)) || now.mono_ms>=e->zero_due;
}

nc_rx_prepare_outcome nc_engine_rx_prepare(nc_engine *e, nc_span in, nc_endpoint from,
                                           nc_time now, size_t max_cipher_len,
                                           nc_rx_prepared *out) {
    if (!out) return NC_RX_PREPARE_ERROR;
    /* Reset the descriptors, not 148 bytes of worst-case control storage
     * on the per-packet path. The decoder owns just body[0..body_len). */
    memset(out,0,offsetof(nc_rx_prepared,frame.body));
    nc_rx_frame *frame=&out->frame;
    if (!e || !from.port || !valid_time(e,now)) {
        out->error=NC_INVALID;
        return NC_RX_PREPARE_ERROR;
    }
    nc_buf body={frame->body,sizeof frame->body,0}; nc_span cipher_tag; nc_kind k;
    nc_status status=decode_frame(e,in,&k,&body,&cipher_tag);
    if (status!=NC_OK) {
        E_WIPE(body.data,in.len<body.cap ? in.len : body.cap);
        nc_count(&e->stats.drops);
        if (status==NC_DROP || status==NC_LIMIT) return NC_RX_PREPARE_DROP;
        out->error=status;
        return NC_RX_PREPARE_ERROR;
    }
    frame->kind=k;
    frame->body_len=body.len;
    frame->cipher_tag=cipher_tag;
    frame->wire_len=in.len;
    nc_rx_prepare_outcome result=NC_RX_PREPARE_FALLBACK;
    if (k==NC_TRANSPORT && body.len==16 && cipher_tag.len>16 &&
        cipher_tag.len<=max_cipher_len && cipher_tag.len-16<=NC_WG_PLAIN_MAX) {
        nc_wg *w=e->wg;
        nc_key *key=w->current;
        uint32_t index=nc_load_le32(body.data+4);
        uint64_t counter=nc_load_le64(body.data+8);
        uint64_t reject=nc_sched_expiry(e);
        if (key && key->aead && key->rx_handle && key->local==index &&
            now.mono_ms>=key->birth && now.mono_ms-key->birth<reject &&
            counter<NC_WG_LIMIT) {
            bool might_refresh=false;
            if (!e->sent_minute && nc_wg_initiator(w)) {
                uint64_t reject_lo=(uint64_t)nc_sched_range(e,NC_REJECT_AFTER).lo*1000;
                uint64_t margin=((uint64_t)nc_sched_range(e,NC_KEEPALIVE_TIMEOUT).lo+
                                 nc_sched_range(e,NC_REKEY_TIMEOUT).lo)*1000;
                uint64_t age=now.mono_ms-key->birth;
                uint64_t min_threshold=reject_lo>margin ? reject_lo-margin : 0;
                might_refresh=age>min_threshold;
            }
            if (!might_refresh) {
                if (nc_replay_is_rejected(&key->replay,counter,NC_WG_LIMIT)) {
                    nc_count(&e->stats.drops);
                    E_WIPE(frame->body,frame->body_len);
                    memset(out,0,offsetof(nc_rx_prepared,frame.body));
                    return NC_RX_PREPARE_REPLAY;
                } else {
                    out->key_ref=key->rx_handle;
                    out->key_serial=key->serial;
                    out->key_birth=key->birth;
                    out->counter=counter;
                    out->key_local=key->local;
                    result=NC_RX_PREPARE_OFFLOAD;
                }
            }
        }
    }
    return result;
}

nc_status nc_engine_rx_commit(nc_engine *e, bool auth_ok, nc_span plain,
                              uint64_t key_serial, uint64_t key_birth,
                              uint32_t key_local, uint64_t counter,
                              size_t wire_len, nc_endpoint from, nc_time now,
                              nc_buf *out, nc_rx_result *r) {
    if (out) out->len=0;
    if (r) *r=(nc_rx_result){0};
    if (!e || !out || !r || (!out->data && out->cap) || !from.port || !valid_time(e,now))
        return NC_INVALID;
    if (!auth_ok) { nc_count(&e->stats.drops); return NC_AUTH; }
    nc_wg *w=e->wg;
    nc_key *key=w->current;
    if (!key || !key->aead || key->serial!=key_serial || key->birth!=key_birth || key->local!=key_local) {
        nc_count(&e->stats.drops); return NC_AUTH;
    }
    uint64_t reject=nc_sched_expiry(e);
    if (now.mono_ms<key->birth || now.mono_ms-key->birth>=reject) {
        nc_count(&e->stats.drops); return NC_LIMIT;
    }
    nc_replay_update update;
    if (!nc_replay_prepare(&key->replay,counter,NC_WG_LIMIT,&update)) {
        nc_count(&e->stats.drops); return NC_REPLAY;
    }
    size_t n=0; bool keepalive=false;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_IP_VALIDATE);
#endif
    nc_status status=nc_ip_unpad_trusted(plain,&e->s,&n,&keepalive);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    if (status!=NC_OK) { nc_count(&e->stats.drops); return status; }
    if (n>out->cap) { nc_count(&e->stats.drops); return NC_LIMIT; }
    if (n && !out->data) { nc_count(&e->stats.drops); return NC_INVALID; }
    if (!key->rx_id && w->rx.generation==UINT64_MAX) { nc_count(&e->stats.drops); return NC_LIMIT; }
    uint64_t keepalive_ms=0, max_attempts=0; bool refresh=false;
    if (n && e->keepalive_due==NC_NEVER) {
        status=nc_sched_pick(e,NC_KEEPALIVE_TIMEOUT,&keepalive_ms);
        if (status!=NC_OK) { nc_count(&e->stats.drops); return status; }
    }
    if (!e->sent_minute && nc_wg_initiator(w)) {
        uint64_t reject_lo=(uint64_t)nc_sched_range(e,NC_REJECT_AFTER).lo*1000;
        uint64_t margin=((uint64_t)nc_sched_range(e,NC_KEEPALIVE_TIMEOUT).lo+
                         nc_sched_range(e,NC_REKEY_TIMEOUT).lo)*1000;
        uint64_t age=now.mono_ms-key->birth;
        uint64_t min_threshold=reject_lo>margin ? reject_lo-margin : 0;
        if (age>min_threshold) {
            uint64_t reject_pick=0;
            status=nc_sched_pick(e,NC_REJECT_AFTER,&reject_pick);
            if (status!=NC_OK) { nc_count(&e->stats.drops); return status; }
            uint64_t threshold=reject_pick>margin ? reject_pick-margin : 0;
            refresh=age>threshold;
            if (refresh && !e->active) {
                status=nc_sched_pick(e,NC_MAX_ATTEMPTS,&max_attempts);
                if (status!=NC_OK) { nc_count(&e->stats.drops); return status; }
            }
        }
    }
    /* No fallible work after this commit boundary. */
    nc_replay_commit(&key->replay,&update);
    if (n && out->data!=plain.data) memcpy(out->data,plain.data,n);
    if (!key->rx_id) key->rx_id=++w->rx.generation;
    if (e->rx_key_id!=key->rx_id) { e->rx_key_id=key->rx_id; nc_count(&e->rx_epoch); }
    nc_window_rx(&e->window,e->s.s[3],plain.len);
    e->window.bytes=NC_UDP_WINDOW_INITIAL;
    if (n) {
        if (e->keepalive_due==NC_NEVER) e->keepalive_due=nc_sched_add(now.mono_ms,keepalive_ms ? keepalive_ms : 1);
        else e->another_keepalive=true;
    }
    if (refresh) { e->sent_minute=true; if (!e->active) nc_sched_start_with(e,(uint32_t)max_attempts,now); }
    e->new_due=NC_NEVER;
    if (e->s.persistent_keepalive) e->persistent_due=nc_sched_add(now.mono_ms,(uint64_t)e->s.persistent_keepalive*1000);
    e->stats.endpoint=from; nc_count(&e->stats.rx); nc_count_add(&e->stats.rx_bytes,wire_len);
    e->now=now; nc_engine_state(e);
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_packet(e->startup_trace,NC_STARTUP_AUTH_IP,(nc_span){out->data,n},NC_OK,e->count);
#endif
    out->len=n;
    *r=(nc_rx_result){.accept_endpoint=true,.handshake_complete=false,.keepalive=keepalive,
        .transport=true,.counter=counter,.epoch=e->rx_epoch};
    return NC_OK;
}
nc_status nc_engine_set_tx_workers(nc_engine *e, unsigned workers) {
    if (!e || workers>NC_TX_ENCRYPT_MAX_WORKERS) return NC_INVALID;
    return nc_wg_set_tx_workers(e->wg,workers);
}
static nc_status engine_tx_prepare_common(nc_engine *e, nc_time now, uint8_t *wire_buf,
                                          size_t wire_cap, nc_span ip, bool from_queue,
                                          nc_tx_prepared *out) {
    size_t ip_len=ip.len;
    nc_send_timing timing={0};
    nc_tx_key_handle *key_ref=NULL;
    size_t dirty=0;
    nc_status status=nc_sched_prepare_send(e,NC_TRANSPORT,true,&timing);
    if (status!=NC_OK) goto failed;
    uint32_t h=0;
    status=nc_header_pick(e->c,&e->s,NC_TRANSPORT,&h);
    if (status!=NC_OK) goto failed;
    nc_udp_window send_window=e->window;
    nc_window_tx(&send_window,e->s.s[3],ip_len);
    size_t extra=0;
    status=nc_padding_size(e->c,&e->s,send_window,ip_len,&extra);
    if (status!=NC_OK) goto failed;
    size_t padded=ip_len+extra;
    size_t prefix=e->s.s[3];
    if (padded>sizeof e->plain || padded>sizeof e->body-32 ||
        (e->s.header_protection && prefix<12)) { status=NC_LIMIT; goto failed; }
    size_t plain_offset=prefix+16;
    size_t wire_len=plain_offset+padded+16;
    if (wire_len>wire_cap || wire_len>65507u) { status=NC_LIMIT; goto failed; }
    dirty=plain_offset+padded;
    if (prefix) {
        status=nc_random(e->c,wire_buf,prefix,false);
        if (status!=NC_OK) goto failed;
    }
    uint64_t counter=0;
    status=nc_wg_tx_prepare(e->wg,h,padded,now,nc_sched_expiry(e),
        wire_buf+prefix,&key_ref,&counter);
    if (status!=NC_OK) goto failed;
    if (e->s.header_protection) {
        nc_buf part={wire_buf+prefix,16,0};
        status=nc_chacha_xor(e->c,e->s.hp_key,wire_buf,0,(nc_span){part.data,16},&part);
        if (status!=NC_OK) goto failed;
    }
    if (from_queue) memcpy(wire_buf+plain_offset,ip.data,ip_len);
    if (extra) memset(wire_buf+plain_offset+ip_len,0,extra);
    /* No fallible work after this commit boundary. */
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_packet(e->startup_trace,NC_STARTUP_TRANSPORT_TX,ip,NC_OK,e->count);
#endif
    if (from_queue) nc_queue_pop(e);
    e->window=send_window;
    nc_count(&e->stats.tx);
    nc_count_add(&e->stats.tx_bytes,wire_len);
    if (e->session_epoch==UINT64_MAX) timing.start_rekey=false;
    nc_sched_sent(e,NC_TRANSPORT,true,timing,now);
    e->want_keepalive=false;
    nc_engine_state(e);
    *out=(nc_tx_prepared){
        .key_ref=key_ref,
        .counter=counter,
        .plain_offset=plain_offset,
        .plain_len=padded,
        .wire_len=wire_len,
        .endpoint=e->stats.endpoint
    };
    return NC_OK;
failed:
    nc_tx_key_release(key_ref);
    if (dirty) nc_wipe(wire_buf,dirty);
    if (status==NC_CRYPTO || status==NC_NOMEM || status==NC_SYS)
        e->backoff_due=nc_sched_add(now.mono_ms,1000);
    nc_engine_state(e);
    return status;
}
nc_status nc_engine_tx_prepare(nc_engine *e, nc_time now, uint8_t *wire_buf,
                               size_t wire_cap, nc_tx_prepared *out) {
    if (out) *out=(nc_tx_prepared){0};
    if (!e || !wire_buf || !out || !valid_time(e,now)) return NC_INVALID;
    if (nc_tx_needs_owner(e)) return NC_AGAIN;
    if (!nc_wg_ready(e->wg))
        return e->active || nc_wg_keypairs(e->wg) ? NC_AGAIN : NC_EMPTY;
    if (!e->count) return e->want_keepalive ? NC_AGAIN : NC_EMPTY;
    if (!nc_wg_sendable(e->wg,now,nc_sched_expiry(e))) {
        nc_status start_status=nc_sched_start(e,now);
        if (start_status!=NC_OK) e->backoff_due=nc_sched_add(now.mono_ms,1000);
        nc_engine_state(e);
        return start_status==NC_OK ? NC_AGAIN : start_status;
    }
    e->now=now;
    nc_span ip=nc_queue_head(e);
    if (!ip.len) return NC_AGAIN;
    return engine_tx_prepare_common(e,now,wire_buf,wire_cap,ip,true,out);
}
bool nc_engine_tx_direct_offset(const nc_engine *e, nc_time now, size_t *plain_offset_out) {
    if (!e || !plain_offset_out || e->count || nc_tx_needs_owner(e) || !nc_wg_ready(e->wg) ||
        !nc_wg_sendable(e->wg,now,nc_sched_expiry(e))) return false;
    size_t prefix=e->s.s[3];
    if (e->s.header_protection && prefix<12) return false;
    *plain_offset_out=prefix+16u;
    return true;
}
nc_status nc_engine_tx_prepare_inplace(nc_engine *e, nc_time now, uint8_t *wire_buf,
                                       size_t wire_cap, size_t plain_offset,
                                       size_t ip_raw_len, nc_tx_prepared *out) {
    if (out) *out=(nc_tx_prepared){0};
    if (!e || !wire_buf || !out || !valid_time(e,now)) return NC_INVALID;
    if (e->count || nc_tx_needs_owner(e) || !nc_wg_ready(e->wg) ||
        !nc_wg_sendable(e->wg,now,nc_sched_expiry(e))) return NC_AGAIN;
    size_t prefix=e->s.s[3];
    if ((e->s.header_protection && prefix<12) || plain_offset!=prefix+16u ||
        plain_offset>wire_cap || ip_raw_len>wire_cap-plain_offset) return NC_INVALID;
    size_t ip_len=0;
    nc_status vst=nc_ip_validate_trusted((nc_span){wire_buf+plain_offset,ip_raw_len},&e->s,true,&ip_len);
    if (vst!=NC_OK) { nc_count(&e->stats.drops); return vst; }
    e->now=now;
    nc_status status=engine_tx_prepare_common(e,now,wire_buf,wire_cap,
        (nc_span){wire_buf+plain_offset,ip_len},false,out);
    if (status==NC_OK && ip_raw_len>out->plain_len)
        nc_wipe(wire_buf+plain_offset+out->plain_len,ip_raw_len-out->plain_len);
    return status;
}
