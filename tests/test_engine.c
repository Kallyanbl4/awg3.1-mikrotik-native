#include "engine_support.h"
#include "fixtures.h"
#include "../src/engine_internal.h"
#include "../src/wg/core.h"
#include <inttypes.h>
#include <stdio.h>
/* Engine-local instrumentation; the actual wipe remains the real crypto API.
 * Tail sentinels make the pre-instrumentation implementation fail on its
 * full-buffer clears, independently of these counters. */
static nc_engine *wipe_owner;
static size_t wipe_plain, wipe_body, wipe_hp;
void nc_test_engine_wipe(void *p, size_t len) {
    if (wipe_owner) {
        if (p==wipe_owner->plain) wipe_plain+=len;
        if (p==wipe_owner->body) wipe_body+=len;
        if (p==wipe_owner->s.hp_key) wipe_hp+=len;
    }
    nc_wipe(p,len);
}
static void observe_wipes(nc_engine *e) {
    wipe_owner=e; wipe_plain=wipe_body=wipe_hp=0;
    e->plain[NC_WIRE_MAX-1]=e->body[NC_WIRE_MAX-1]=0xa5;
}
static void bounded_tails(const nc_engine *e) {
    NC_ASSERT(e->plain[NC_WIRE_MAX-1]==0xa5);
    NC_ASSERT(e->body[NC_WIRE_MAX-1]==0xa5);
}
static void zero_prefix(const uint8_t *p, size_t len) {
    for (size_t i=0;i<len;++i) NC_ASSERT(p[i]==0);
}
static void wipe_test_ip(uint8_t *p, size_t len, bool outbound) {
    NC_ASSERT(len>=24 && len<=1280);
    memset(p,0x51,len); nc_test_ip4(p,outbound); p[2]=(uint8_t)(len>>8); p[3]=(uint8_t)len;
}
/* Lifecycle fixtures use real paired engines and public encrypted lengths.
 * The packet is ACK-sized; no TCP stack or throughput model is simulated. */
static void window_settings(nc_engine *a,nc_engine *b) {
    a->s.s[3]=b->s.s[3]=16;
    a->s.cpa=b->s.cpa=(nc_range){0,0};
    a->s.random_trailers=true; b->s.random_trailers=false;
}
static nc_rx_result window_receive_ip(nc_engine *from,nc_engine *to,nc_time now,size_t len,bool outbound) {
    uint8_t packet[1280],wire[4096],delivered[1280];
    wipe_test_ip(packet,len,outbound); nc_engine_tick(from,now);
    nc_buf out={wire,sizeof wire,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
    NC_ASSERT(nc_engine_enqueue(from,(nc_span){packet,len},now)==NC_OK);
    NC_ASSERT(nc_engine_next(from,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(from,NC_OK,now);
    NC_ASSERT(nc_engine_receive(to,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(r.accept_endpoint && ip.len==len && !memcmp(ip.data,packet,len));
    return r;
}
static size_t window_ack_wire(nc_crypto *c,nc_engine *from,nc_engine *to,nc_time now,bool outbound) {
    uint8_t packet[52],wire[4096],bodybytes[4096],tape[256];
    wipe_test_ip(packet,sizeof packet,outbound); nc_engine_tick(from,now);
    NC_ASSERT(nc_engine_enqueue(from,(nc_span){packet,sizeof packet},now)==NC_OK);
    for (size_t i=0;i<sizeof tape;i+=4) nc_store_le32(tape+i,1000);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape})==NC_OK);
    nc_buf out={wire,sizeof wire,0},body={bodybytes,sizeof bodybytes,0},plain;
    nc_kind kind; nc_wg_ticket ticket;
    nc_status status=nc_engine_next(from,now,&out,&kind);
    if (status!=NC_OK) fprintf(stderr,"EVIDENCE window ACK construction status=%d active=%d gate=%d actions=%u pending=%d\n",(int)status,(int)from->active,(int)from->gate,from->actions,(int)from->pending);
    NC_ASSERT(status==NC_OK && kind==NC_TRANSPORT);
    nc_test_crypto_random(c,(nc_span){0});
    size_t len=out.len;
    NC_ASSERT(nc_envelope_decode(c,&to->s,(nc_span){wire,len},&kind,&body)==NC_OK && kind==NC_TRANSPORT);
    NC_ASSERT(nc_wg_open(to->wg,(nc_span){body.data,body.len},now,nc_sched_expiry(to),&plain,&ticket)==NC_OK);
    NC_ASSERT(plain.len>=sizeof packet && !memcmp(plain.data,packet,sizeof packet));
    zero_prefix(plain.data+sizeof packet,plain.len-sizeof packet);
    NC_ASSERT(nc_wg_accept(to->wg,ticket)==NC_OK);
    nc_engine_sent(from,NC_OK,now);
    return len;
}
static void current_transport_resets_window_before_ack_wire(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now); window_settings(a,b);
    nc_rx_result r=window_receive_ip(b,a,now,1280,false); NC_ASSERT(!r.handshake_complete);
    size_t len=window_ack_wire(c,a,b,now,true);
    NC_ASSERT(nc_fixture_padding_task21_window_lifecycle_input_case_id[0]==0 &&
              !nc_fixture_padding_task21_window_lifecycle_input_key_confirmation[0] &&
              !nc_fixture_padding_task21_window_lifecycle_input_reused_pointer[0]);
    fprintf(stderr,"EVIDENCE current-window same-address ACK wire=%zu Go-bound=%" PRIu64 "..%" PRIu64 "\n",len,
            nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_min[0],
            nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_max[0]);
    NC_ASSERT(len>=nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_min[0] &&
              len<=nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_max[0]);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void window_seed_tx(nc_engine *e,nc_time now,bool outbound) {
    uint8_t packet[1280],wire[4096]; wipe_test_ip(packet,sizeof packet,outbound);
    nc_engine_tick(e,now); nc_buf out={wire,sizeof wire,0}; nc_kind kind;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(e,NC_OK,now);
}
static void confirmation_window_growth_precedes_singleton_delivery(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned small=0;small<2;++small) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        a->s.s[3]=b->s.s[3]=16; a->s.random_trailers=b->s.random_trailers=false;
        now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now); nc_engine_rebind(a);
        uint8_t packet[1280],wire[4096],delivered[1280]; size_t len=small ? 24 : 1280;
        wipe_test_ip(packet,len,true);
        nc_buf out={wire,sizeof wire,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,len},now)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.accept_endpoint);
        NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
        /* Old current remains sendable until next-key confirmation. A real
         * successful old-key TX raises W before the new-key singleton. */
        window_seed_tx(b,now,false); NC_ASSERT(b->window.bytes>500);
        NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK &&
                  r.handshake_complete && ip.len==len && !memcmp(ip.data,packet,len));
        NC_ASSERT(b->window.bytes==(small ? NC_UDP_WINDOW_INITIAL :
                  nc_fixture_padding_task21_window_lifecycle_expected_at_tun_write[3]));
        NC_ASSERT(nc_fixture_padding_task21_window_lifecycle_input_case_id[3]==3 &&
                  nc_fixture_padding_task21_window_lifecycle_input_key_confirmation[3]);
        b->s.random_trailers=true;
        size_t ack=window_ack_wire(c,b,a,now,false);
        if (small) NC_ASSERT(ack<=nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_max[0]);
        else NC_ASSERT(ack>nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_max[0] &&
                       ack<=nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_max[3]);
        nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c);
}
static void authenticated_handshake_resets_and_rebind_does_not(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now); window_settings(a,b);
    uint8_t packet[1280],wire[4096],delivered[1280]; wipe_test_ip(packet,sizeof packet,true);
    nc_buf out={wire,sizeof wire,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
    window_seed_tx(a,now,true);
    uint32_t before=a->window.bytes; NC_ASSERT(before>500);
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    nc_engine_rebind(a); NC_ASSERT(a->window.bytes==before);
    /* Raise the responder through a successful transport too. */
    window_seed_tx(b,now,false); NC_ASSERT(b->window.bytes>500); a->s.random_trailers=b->s.random_trailers=false;
    now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.accept_endpoint);
    NC_ASSERT(b->window.bytes==NC_UDP_WINDOW_INITIAL);
    NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && r.accept_endpoint);
    NC_ASSERT(a->window.bytes==NC_UDP_WINDOW_INITIAL);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void normal_keepalive_resets_and_pending_wire_is_immutable(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now); window_settings(a,b);
    uint8_t packet[1280],pending[4096],saved[4096],incoming[4096],delivered[1280]; wipe_test_ip(packet,sizeof packet,true);
    nc_buf out={pending,sizeof pending,0},rx={incoming,sizeof incoming,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    size_t len=out.len; memcpy(saved,pending,len); uint64_t counter=nc_wg_tx_counter(a->wg);
    nc_engine_sent(a,NC_AGAIN,now);
    b->want_keepalive=true; NC_ASSERT(nc_engine_next(b,now,&rx,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){incoming,rx.len},nc_test_source,now,&ip,&r)==NC_OK && r.keepalive && !r.handshake_complete);
    NC_ASSERT(a->window.bytes==500 && a->pending && a->count==1 && !memcmp(pending,saved,len));
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_AGAIN && !out.len && nc_wg_tx_counter(a->wg)==counter && !memcmp(pending,saved,len));
    nc_engine_sent(a,NC_OK,now); NC_ASSERT(!a->pending && !a->count);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void tx_window_case(bool tail) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now); window_settings(a,b);
        uint8_t large[1280],small[52],wire[4096],tape[256]; wipe_test_ip(large,sizeof large,true); wipe_test_ip(small,sizeof small,true);
        if (tail) NC_ASSERT(nc_engine_enqueue(a,(nc_span){small,sizeof small},now)==NC_OK);
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){large,sizeof large},now)==NC_OK);
        if (!tail) { nc_rx_result r=window_receive_ip(b,a,now,24,false); NC_ASSERT(!r.handshake_complete); }
        for (size_t i=0;i<sizeof tape;i+=4) nc_store_le32(tape+i,1000);
        NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape})==NC_OK);
        nc_buf out={wire,sizeof wire,0}; nc_kind kind;
        NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT); nc_test_crypto_random(c,(nc_span){0});
        size_t len=out.len;
        NC_ASSERT(a->window.bytes==(tail ? NC_UDP_WINDOW_INITIAL :
                  nc_fixture_padding_task21_window_lifecycle_expected_large_tx_window));
        nc_engine_sent(a,NC_OK,now);
        if (tail) {
            fprintf(stderr,"EVIDENCE small-head/large-tail wire=%zu bound=%" PRIu64 "\n",len,nc_fixture_padding_task21_window_lifecycle_expected_small_head_wire_max);
            NC_ASSERT(len>=nc_fixture_padding_task21_window_lifecycle_expected_small_head_wire_min && len<=nc_fixture_padding_task21_window_lifecycle_expected_small_head_wire_max);
        } else {
            NC_ASSERT(len==nc_fixture_padding_task21_window_lifecycle_expected_large_tx_window);
            size_t ack=window_ack_wire(c,a,b,now,true);
            fprintf(stderr,"EVIDENCE queued-large/RX-reset/build-large/ACK wire=%zu bound=%" PRIu64 "\n",ack,nc_fixture_padding_task21_window_lifecycle_expected_after_large_ack_wire_max);
            NC_ASSERT(ack>nc_fixture_padding_task21_window_lifecycle_expected_ack_wire_max[0] && ack>=nc_fixture_padding_task21_window_lifecycle_expected_after_large_ack_wire_min && ack<=nc_fixture_padding_task21_window_lifecycle_expected_after_large_ack_wire_max);
        }
        nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c);
}
static void tx_window_follows_encryption_head_after_receive_reset(void) { tx_window_case(false); }
static void queued_large_tail_does_not_grow_small_head_window(void) { tx_window_case(true); }
static void failed_transport_build_does_not_publish_window(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK); bool ended=false,late=false;
    for (unsigned nth=1;nth<=64 && !ended;++nth) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now); window_settings(a,b);
        uint8_t packet[1280],wire[4096]; wipe_test_ip(packet,sizeof packet,true);
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
        NC_ASSERT(a->window.bytes==500); uint64_t counter=nc_wg_tx_counter(a->wg);
        nc_buf out={wire,sizeof wire,0}; nc_kind kind; nc_test_crypto_fault(c,NC_CRYPTO,nth);
        nc_status status=nc_engine_next(a,now,&out,&kind); nc_test_crypto_fault(c,NC_CRYPTO,0);
        if (status==NC_OK) { NC_ASSERT(kind==NC_TRANSPORT && a->window.bytes==1328); ended=true; }
        else { NC_ASSERT(status==NC_CRYPTO && !out.len && !a->pending && a->window.bytes==500 && a->count==1); if (nc_wg_tx_counter(a->wg)>counter) late=true; }
        nc_engine_free(a); nc_engine_free(b);
    }
    NC_ASSERT(ended && late); nc_crypto_free(c);
}
static void transport_wipes_follow_large_then_small_packet_bounds(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f);
    uint8_t packet[1200],wire[1600]; nc_buf out={wire,sizeof wire,0}; nc_kind kind;
    const size_t sizes[]={1200,24};
    for (size_t i=0;i<2;++i) {
        size_t n=sizes[i], padded=(n+15)&~(size_t)15;
        wipe_test_ip(packet,n,true);
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,n},f.now)==NC_OK);
        observe_wipes(e);
        NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
        bounded_tails(e); /* RED: old full-size clears destroy these sentinels. */
        NC_ASSERT(wipe_plain==0 && wipe_body==padded+32);
        zero_prefix(e->plain,1200); zero_prefix(e->body,1232);
        nc_engine_sent(e,NC_OK,f.now);
    }
    wipe_owner=NULL;
    /* Existing owner allocator checks every byte, including untouched tails,
     * immediately before freeing both the entire engine and its queue. */
    memset(e->plain,0x51,sizeof e->plain); memset(e->body,0x52,sizeof e->body);
    nc_engine_free(e); nc_crypto_free(c);
}
static void transmit_faults_wipe_reserved_capacity_even_with_zero_output_len(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    bool ended=false, late_failure=false;
    for (unsigned nth=1;nth<=64 && !ended;++nth) {
        nc_settings s; nc_wg_fixture f; nc_engine *e=nc_test_established(c,&s,&f);
        for (size_t i=0;i<4;++i) e->s.s[i]=12;
        e->s.header_protection=true; memset(e->s.hp_key,0x51,32);
        uint8_t packet[24],wire[1600]; nc_test_ip4(packet,true);
        nc_buf out={wire,sizeof wire,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},f.now)==NC_OK);
        observe_wipes(e); nc_test_crypto_fault(c,NC_CRYPTO,nth);
        nc_status status=nc_engine_next(e,f.now,&out,&kind);
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        bounded_tails(e); zero_prefix(e->plain,32); zero_prefix(e->body,64);
        NC_ASSERT(wipe_plain==0 && wipe_body<=64);
        if (status==NC_OK) {
            NC_ASSERT(wipe_plain==0 && wipe_body==64); ended=true;
        } else {
            NC_ASSERT(status==NC_CRYPTO && out.len==0);
            if (wipe_body) {
                NC_ASSERT(wipe_plain==0 && wipe_body==64);
                late_failure=true;
            }
        }
        wipe_owner=NULL; nc_engine_free(e);
    }
    NC_ASSERT(ended && late_failure); nc_crypto_free(c);
}
static void receive_faults_and_failed_accept_clear_private_dirty_bounds(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    bool ended=false; unsigned failures=0;
    for (unsigned nth=1;nth<=64 && !ended;++nth) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        for (size_t i=0;i<4;++i) a->s.s[i]=b->s.s[i]=12;
        a->s.header_protection=b->s.header_protection=true;
        memset(a->s.hp_key,0x51,32); memcpy(b->s.hp_key,a->s.hp_key,32);
        uint8_t packet[24],wire[1600],delivered[1600]; nc_test_ip4(packet,false);
        nc_buf out={wire,sizeof wire,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
        NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,sizeof packet},now)==NC_OK);
        NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(b,NC_OK,now); memset(delivered,0xa5,sizeof delivered);
        memset(a->body,0xa5,sizeof a->body);
        observe_wipes(a); nc_test_crypto_fault(c,NC_CRYPTO,nth);
        nc_status status=nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&r);
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        size_t dirty=nth<=2 ? (out.len<148 ? out.len : 148) : 16; /* HP: Init, Update. */
        bounded_tails(a); zero_prefix(a->body,dirty); zero_prefix(a->wg->rx.plain,sizeof packet);
        for (size_t j=dirty;j<sizeof a->body;++j) NC_ASSERT(a->body[j]==0xa5);
        /* Failed classification retains the conservative bound; once decoded,
         * AEAD/scheduler/accept failures own only the restored header16. */
        NC_ASSERT(wipe_body==dirty && wipe_plain==0);
        if (status==NC_OK) {
            NC_ASSERT(ip.len==sizeof packet && !memcmp(delivered,packet,sizeof packet)); ended=true;
        } else {
            NC_ASSERT(status==NC_CRYPTO && !ip.len && !r.accept_endpoint);
            for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
            ++failures;
        }
        if (ended) {
            /* Fresh nonce, then refusal before publishing output. Private RX
             * still has to be wiped when the engine discards this ticket. */
            nc_engine_tick(b,now);
            NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,sizeof packet},now)==NC_OK);
            NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK);
            nc_engine_sent(b,NC_OK,now); memset(delivered,0xa5,sizeof delivered);
            memset(a->body,0xa5,sizeof a->body);
            observe_wipes(a); nc_test_wg_accept_fault(true);
            NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_INVALID);
            NC_ASSERT(!ip.len && !r.accept_endpoint && wipe_body==16);
            bounded_tails(a); zero_prefix(a->body,16); zero_prefix(a->wg->rx.plain,sizeof packet);
            for (size_t j=16;j<sizeof a->body;++j) NC_ASSERT(a->body[j]==0xa5);
            for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
        }
        wipe_owner=NULL; nc_engine_free(a); nc_engine_free(b);
    }
    NC_ASSERT(ended && failures>=3); nc_crypto_free(c);
}
static void receive_large_then_small_and_keepalive_wipes_private_bytes(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    uint8_t packet[1200],wire[1600],delivered[1600];
    nc_buf out={wire,sizeof wire,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
    const size_t sizes[]={1200,24,0};
    for (size_t i=0;i<3;++i) {
        size_t n=sizes[i]; nc_engine_tick(b,now);
        if (n) {
            wipe_test_ip(packet,n,false);
            NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,n},now)==NC_OK);
        } else b->want_keepalive=true;
        NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(b,NC_OK,now); memset(a->body,0xa5,sizeof a->body); observe_wipes(a);
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==n);
        bounded_tails(a); zero_prefix(a->body,16); zero_prefix(a->wg->rx.plain,1200);
        for (size_t j=16;j<sizeof a->body;++j) NC_ASSERT(a->body[j]==0xa5);
        NC_ASSERT(wipe_plain==0 && wipe_body==16);
    }
    wipe_owner=NULL; nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
/* Unclassified datagrams cannot dirty a transport-sized body. This catches
 * conservative cleanup accidentally growing back to the whole input size. */
static void receive_unclassified_datagrams_bound_dirty_prefix_to_handshake(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_settings s;
    nc_time now={0,1,0}; nc_engine *e=nc_test_empty(c,&s,now);
    uint8_t wire[1600]={0},delivered[24]; nc_buf out={delivered,sizeof delivered,99}; nc_rx_result r;
    const size_t lengths[]={0,31,148,149,1600};
    for (size_t i=0;i<sizeof lengths/sizeof *lengths;++i) {
        size_t len=lengths[i],dirty=len<148 ? len : 148;
        memset(e->body,0xa5,sizeof e->body); memset(delivered,0xa5,sizeof delivered); observe_wipes(e);
        NC_ASSERT(nc_engine_receive(e,(nc_span){wire,len},nc_test_source,now,&out,&r)==NC_DROP);
        NC_ASSERT(!out.len && !r.accept_endpoint && !r.handshake_complete && !r.keepalive);
        NC_ASSERT(!r.transport && !r.counter && !r.epoch);
        NC_ASSERT(wipe_body==dirty && !wipe_plain); zero_prefix(e->body,dirty);
        for (size_t j=dirty;j<sizeof e->body;++j) NC_ASSERT(e->body[j]==0xa5);
        for (size_t j=0;j<sizeof delivered;++j) NC_ASSERT(delivered[j]==0xa5);
    }
    wipe_owner=NULL; nc_engine_free(e); nc_crypto_free(c);
}
/* Copying or wiping any borrowed ciphertext in body scratch violates the
 * receive budget even when plaintext and wire bytes still match. */
static void receive_transport_borrows_ciphertext_and_preserves_scratch_tail(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    size_t touched=0;
    for (unsigned hp=0;hp<2;++hp) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        for (unsigned j=0;j<4;++j) a->s.s[j]=b->s.s[j]=12;
        a->s.header_protection=b->s.header_protection=hp;
        memset(a->s.hp_key,0x51,32); memcpy(b->s.hp_key,a->s.hp_key,32);
        uint8_t packet[1280],storage[4098],saved[4096],delivered[1280];
        nc_buf out={storage+1,sizeof storage-2,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result r;
        const size_t sizes[]={24,1200,1280,24,0};
        for (size_t i=0;i<sizeof sizes/sizeof *sizes;++i) {
            size_t n=sizes[i]; nc_engine_tick(b,now);
            if (n) { wipe_test_ip(packet,n,false); NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,n},now)==NC_OK); }
            else b->want_keepalive=true;
            NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
            nc_engine_sent(b,NC_OK,now); memcpy(saved,out.data,out.len);
            memset(a->body,0xa5,sizeof a->body); observe_wipes(a);
            NC_ASSERT(nc_engine_receive(a,(nc_span){out.data,out.len},nc_test_source,now,&ip,&r)==NC_OK);
            NC_ASSERT(r.accept_endpoint && ip.len==n && r.keepalive==!n);
            NC_ASSERT(r.transport && r.counter==i && r.epoch==1);
            NC_ASSERT(!memcmp(out.data,saved,out.len) && (!n || !memcmp(ip.data,packet,n)));
            zero_prefix(a->body,16);
            size_t changed=0;
            for (size_t j=16;j<sizeof a->body;++j) if (a->body[j]!=0xa5) ++changed;
            if (changed || wipe_body!=16) ++touched;
            fprintf(stderr,"EVIDENCE split receive hp=%u ip=%zu wire=%zu body-wipe=%zu tail-changed=%zu\n",hp,n,out.len,wipe_body,changed);
            NC_ASSERT(wipe_plain==0);
        }
        wipe_owner=NULL; nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c); NC_ASSERT(touched==0);
}
/* A stale reused slot tail, any copy into direct-path scratch, wrong fallback
 * span, or retry resealing changes observable bytes/counters here. */
static void slot_plaintext_reuse_fallback_and_pending_retry(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    uint8_t packet[1200],wire[4096],saved[4096];
    nc_buf out={wire,sizeof wire,0}; nc_kind kind;
    const size_t lengths[]={1200,24,24,1200,0};
    const size_t padded[]={1200,32,1280,2200,1000};
    for (size_t i=0;i<5;++i) {
        nc_engine_tick(a,now);
        if (i==1) {
            /* Complete the ring: small packet reuses the exact large slot. */
            for (size_t j=1;j<NC_QUEUE_CAP;++j) {
                NC_ASSERT(nc_queue_push(a,(nc_span){packet,24})==NC_OK); nc_queue_pop(a);
            }
        }
        if (i==2) { a->s.cpa=(nc_range){1256,1256}; a->window.bytes=3000; }
        if (i==3) a->s.cpa=(nc_range){1000,1000};
        size_t n=lengths[i]; wipe_test_ip(packet,n ? n : 24,true);
        if (n) NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,n},now)==NC_OK);
        else a->want_keepalive=true;
        size_t head=a->head;
        memset(a->plain,0xa5,sizeof a->plain); observe_wipes(a);
        uint64_t counter=nc_wg_tx_counter(a->wg);
        NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
        size_t wire_len=out.len; memcpy(saved,wire,wire_len);
        NC_ASSERT(out.len==padded[i]+32 && nc_load_le64(wire+8)==counter);
        NC_ASSERT(wipe_plain==(i<3 ? 0 : padded[i]) && wipe_body==padded[i]+32);
        if (i<3) for (size_t j=0;j<sizeof a->plain;++j) NC_ASSERT(a->plain[j]==0xa5);
        else zero_prefix(a->plain,padded[i]);
        nc_buf plain={0}; nc_wg_ticket ticket;
        NC_ASSERT(nc_wg_open(b->wg,(nc_span){wire,wire_len},now,nc_sched_expiry(b),&plain,&ticket)==NC_OK);
        NC_ASSERT(plain.len==padded[i] && !memcmp(plain.data,packet,n));
        zero_prefix(plain.data+n,plain.len-n); NC_ASSERT(nc_wg_accept(b->wg,ticket)==NC_OK);
        nc_engine_sent(a,NC_AGAIN,now);
        NC_ASSERT(a->pending && a->count==(n ? 1u : 0u) && a->head==head);
        NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_AGAIN && !out.len);
        NC_ASSERT(nc_wg_tx_counter(a->wg)==counter+1 && !memcmp(wire,saved,wire_len));
        if (n) NC_ASSERT(!memcmp(nc_queue_head(a).data,packet,n));
        nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(!a->pending && !a->count);
        if (n) zero_prefix(a->queue+head*a->s.mtu,a->s.mtu);
        wipe_owner=NULL;
    }
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void fallback_transmit_faults_clear_scratch_and_preserve_queue(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK); bool ended=false,late=false;
    for (unsigned nth=1;nth<=64 && !ended;++nth) {
        nc_settings s; nc_wg_fixture f; nc_engine *e=nc_test_established(c,&s,&f);
        e->s.cpa=(nc_range){1500,1500}; e->window.bytes=3000;
        uint8_t packet[24],wire[4096]; nc_test_ip4(packet,true);
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,24},f.now)==NC_OK);
        nc_buf out={wire,sizeof wire,0}; nc_kind kind;
        observe_wipes(e); nc_test_crypto_fault(c,NC_CRYPTO,nth);
        nc_status status=nc_engine_next(e,f.now,&out,&kind); nc_test_crypto_fault(c,NC_OK,0);
        NC_ASSERT(e->count==1 && !memcmp(nc_queue_head(e).data,packet,24));
        bounded_tails(e);
        if (wipe_plain) {
            NC_ASSERT(wipe_plain==1524 && wipe_body==1556);
            zero_prefix(e->plain,1524); zero_prefix(e->body,1556);
        }
        if (status==NC_OK) ended=true;
        else { NC_ASSERT(status==NC_CRYPTO && !out.len && !e->pending); if (wipe_plain) late=true; }
        wipe_owner=NULL; nc_engine_free(e);
    }
    NC_ASSERT(ended && late); nc_crypto_free(c);
}
static void queue_space_query_is_read_only_and_tracks_full_queue(void) {
    NC_ASSERT(nc_engine_queue_space(NULL)==0);
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={0,1,0}; nc_engine *e=nc_test_empty(c,&s,now);
    uint8_t packet[24]; nc_test_ip4(packet,true);
    for (size_t i=0;i<NC_QUEUE_CAP;++i) {
        NC_ASSERT(nc_engine_queue_space(e)==NC_QUEUE_CAP-i);
        packet[20]=(uint8_t)i;
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
    }
    size_t head=e->head; uint64_t deadline=nc_engine_deadline(e);
    for (unsigned i=0;i<3;++i) {
        NC_ASSERT(nc_engine_queue_space(e)==0 && e->head==head && e->count==NC_QUEUE_CAP);
        NC_ASSERT(nc_engine_deadline(e)==deadline && nc_queue_head(e).data[20]==0);
    }
    nc_queue_pop(e);
    NC_ASSERT(nc_engine_queue_space(e)==1 && e->count==NC_QUEUE_CAP-1 && nc_queue_head(e).data[20]==1);
    nc_engine_free(e); nc_crypto_free(c);
}
static void empty_engine_does_not_emit_plaintext(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_empty(c,&s,(nc_time){0,1,0});
    nc_stats stats; nc_engine_stats(e,&stats);
    NC_ASSERT(stats.state==NC_IDLE && !stats.queued && !stats.keypairs);
    uint8_t bytes[1600]; nc_buf out={bytes,sizeof bytes,0}; nc_kind kind=NC_INIT;
    NC_ASSERT(nc_engine_next(e,(nc_time){0,1,0},&out,&kind)==NC_EMPTY && !out.len);
    nc_engine_free(e); nc_crypto_free(c);
}
/* Breaks on treating len0/AGAIN as a commit, consuming new entropy, or
 * interleaving transport before actual initiation send. */
static void stored_span_prelude_gate_and_poll_budget(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f);
    e->s.jc=10; e->s.jmin=e->s.jmax=4;
    nc_engine_rebind(e); uint8_t bytes[1600], saved[1600]; nc_buf out={bytes,sizeof bytes,0}; nc_kind kind;
    for (size_t i=0;i<8;++i) {
        NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_OK && kind==0 && out.len==4);
        size_t retained=out.len; memcpy(saved,bytes,retained);
        nc_test_crypto_fault(c,NC_CRYPTO,1);
        NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_AGAIN && out.len==0);
        NC_ASSERT(!memcmp(bytes,saved,retained));
        nc_engine_sent(e,NC_AGAIN,f.now);
        NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_AGAIN && out.len==0);
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        nc_engine_sent(e,NC_OK,f.now);
    }
    NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_AGAIN && !out.len);
    nc_engine_tick(e,f.now);
    for (size_t i=0;i<2;++i) {
        NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_OK && kind==0);
        nc_engine_sent(e,NC_OK,f.now);
    }
    NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_OK && kind==NC_INIT);
    nc_stats st; nc_engine_stats(e,&st); NC_ASSERT(st.handshakes==0 && st.tx==10 && st.keypairs==1);
    nc_engine_sent(e,NC_AGAIN,f.now); nc_engine_stats(e,&st); NC_ASSERT(st.handshakes==0);
    nc_engine_sent(e,NC_OK,f.now); nc_engine_stats(e,&st); NC_ASSERT(st.handshakes==1);
    nc_engine_free(e); nc_crypto_free(c);
}
static void successful_noise_flush_and_keepalive_confirmation(void) {
    nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_stats x,y; nc_engine_stats(a,&x); nc_engine_stats(b,&y);
    NC_ASSERT(x.state==NC_ESTABLISHED && y.state==NC_ESTABLISHED && !x.queued && !y.queued);
    NC_ASSERT(x.keypairs==1 && y.keypairs==1 && x.handshakes==1 && y.handshakes==1);
    NC_ASSERT(x.endpoint.port==nc_test_source.port);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static size_t metadata_transport(nc_engine *from,nc_time now,uint8_t wire[1600]) {
    uint8_t packet[24]; nc_test_ip4(packet,true);
    nc_buf out={wire,1600,0}; nc_kind kind;
    nc_engine_tick(from,now);
    NC_ASSERT(nc_engine_enqueue(from,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(from,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(from,NC_OK,now); return out.len;
}
static void receive_metadata_tracks_accepted_key_transitions(void) {
    nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    NC_ASSERT(b->rx_epoch==1);
    uint8_t old[2][1600],current[2][1600],delivered[24];
    size_t old_len[2],current_len[2];
    for (unsigned i=0;i<2;++i) old_len[i]=metadata_transport(a,now,old[i]);
    now.mono_ms+=6000; ++now.unix_sec; nc_engine_rebind(a); nc_test_exchange(a,b,now);
    NC_ASSERT(b->rx_epoch==2);
    for (unsigned i=0;i<2;++i) current_len[i]=metadata_transport(a,now,current[i]);
    nc_buf ip={delivered,sizeof delivered,0}; nc_rx_result r;
    NC_ASSERT(nc_engine_receive(b,(nc_span){current[0],current_len[0]},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(r.transport && r.counter==1 && r.epoch==2 && !r.keepalive);
    NC_ASSERT(nc_engine_receive(b,(nc_span){old[0],old_len[0]},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(r.transport && r.counter==1 && r.epoch==3);
    NC_ASSERT(nc_engine_receive(b,(nc_span){old[0],old_len[0]},nc_test_source,now,&ip,&r)==NC_REPLAY);
    NC_ASSERT(!r.transport && !r.counter && !r.epoch && b->rx_epoch==3);
    /* Both late packets use the same previous pair, so no second transition. */
    NC_ASSERT(nc_engine_receive(b,(nc_span){old[1],old_len[1]},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(r.transport && r.counter==2 && r.epoch==3);
    NC_ASSERT(nc_engine_receive(b,(nc_span){current[1],current_len[1]},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(r.transport && r.counter==2 && r.epoch==4);
    /* Further rekeys recycle the fixed key slots, retaining distinct epochs. */
    for (unsigned i=0;i<3;++i) {
        now.mono_ms+=6000; ++now.unix_sec; nc_engine_rebind(a); nc_test_exchange(a,b,now);
        NC_ASSERT(b->rx_epoch==5+i);
    }
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void rejected_send_gap_hard_counter_and_rebind(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); uint8_t ip[24],bytes[1600];
    nc_test_ip4(ip,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind kind;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},f.now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    uint64_t n=nc_load_le64(bytes+8); nc_engine_sent(e,NC_SYS,f.now);
    nc_time later=f.now; later.mono_ms+=1000; nc_engine_tick(e,later);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},later)==NC_OK);
    NC_ASSERT(nc_engine_next(e,later,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    NC_ASSERT(nc_load_le64(bytes+8)>n); nc_engine_rebind(e);
    nc_engine_sent(e,NC_OK,later); nc_stats st; nc_engine_stats(e,&st); NC_ASSERT(!st.tx && st.keypairs==1);
    NC_ASSERT(nc_engine_next(e,later,&out,&kind)==NC_OK && kind==NC_INIT);
    nc_engine_sent(e,NC_OK,later);
    nc_test_engine_counter(e,NC_WG_LIMIT);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},later)==NC_OK);
    NC_ASSERT(nc_engine_next(e,later,&out,&kind)==NC_LIMIT && !out.len);
    NC_ASSERT(nc_wg_tx_counter(e->wg)==NC_WG_LIMIT);
    nc_engine_free(e); nc_crypto_free(c);
}
static void response_transaction_spans_framing_pending_send_and_confirmation(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned mode=0;mode<4;++mode) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        uint8_t packet[24],bytes[1600],old[1600],saved[1600],ipbytes[1600]; nc_test_ip4(packet,true);
        nc_buf out={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind k; nc_rx_result r;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_TRANSPORT);
        size_t old_len=out.len; memcpy(old,bytes,old_len); nc_engine_sent(a,NC_OK,now);
        now.mono_ms+=6000; ++now.unix_sec; nc_engine_rebind(a); nc_test_exchange(a,b,now);
        NC_ASSERT(nc_wg_keypairs(b->wg)==2 && b->wg->previous);
        now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now); nc_engine_rebind(a);
        NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
        b->s.s[1]=1; nc_key *current=b->wg->current,*previous=b->wg->previous;
        uint8_t tape[36]; memset(tape,0x71,sizeof tape);
        if (!mode) NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape})==NC_OK);
        nc_status status=nc_engine_next(b,now,&out,&k);
        nc_test_crypto_random(c,(nc_span){0});
        if (!mode) {
            NC_ASSERT(status==NC_CRYPTO && !out.len && !b->wg->tx.active && !b->wg->hs.state);
        } else {
            NC_ASSERT(status==NC_OK && k==NC_RESPONSE && b->wg->tx.active && !b->wg->next);
            NC_ASSERT(nc_wg_keypairs(b->wg)==3);
            nc_stats staged; nc_engine_stats(b,&staged); NC_ASSERT(staged.keypairs==3 && staged.state==NC_REKEYING);
            size_t retained=out.len; memcpy(saved,bytes,retained);
            nc_test_crypto_fault(c,NC_CRYPTO,1);
            nc_engine_sent(b,NC_AGAIN,now);
            NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_AGAIN && !out.len && !memcmp(saved,bytes,retained));
            nc_test_crypto_fault(c,NC_CRYPTO,0);
            NC_ASSERT(b->wg->tx.active && b->wg->current==current && b->wg->previous==previous);
            if (mode==1) nc_engine_sent(b,NC_SYS,now);
            else if (mode==2) { nc_engine_rebind(b); nc_engine_sent(b,NC_OK,now); }
            else {
                nc_engine_sent(b,NC_OK,now);
                NC_ASSERT(b->wg->next && !b->wg->tx.active && nc_wg_keypairs(b->wg)==3);
                /* The receiver uses the same synthetic prefix setting. */
                a->s.s[1]=1;
                NC_ASSERT(nc_engine_receive(a,(nc_span){saved,retained},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
            }
        }
        NC_ASSERT(b->wg->current==current && b->wg->previous==previous);
        NC_ASSERT(nc_engine_receive(b,(nc_span){old,old_len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==24 && !r.handshake_complete);
        NC_ASSERT(nc_engine_receive(b,(nc_span){old,old_len},nc_test_source,now,&ip,&r)==NC_REPLAY && !ip.len);
        if (mode==3) {
            NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
            NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && r.keepalive);
            NC_ASSERT(nc_wg_keypairs(b->wg)==2 && !b->wg->next);
            NC_ASSERT(nc_engine_receive(b,(nc_span){old,old_len},nc_test_source,now,&ip,&r)==NC_AUTH && !ip.len);
        } else NC_ASSERT(nc_wg_keypairs(b->wg)==2 && !b->wg->tx.active);
        nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c);
}
static void queued_responder_waits_for_checked_confirmation(void) {
    nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0}; nc_test_pair(c,&sa,&sb,&a,&b,now);
    uint8_t p[24],bytes[1600],ipbytes[1600]; nc_buf out={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind kind; nc_rx_result r;
    nc_test_ip4(p,true); NC_ASSERT(nc_engine_enqueue(a,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
    nc_test_ip4(p,false); NC_ASSERT(nc_engine_enqueue(b,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(b->want_response && !b->active);
    NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
    NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_AGAIN && !out.len);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
    NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==24);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void counter_refresh_after_reservation_strict_boundary(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); uint8_t p[24],bytes[1600]; nc_test_ip4(p,true);
    nc_buf out={bytes,sizeof bytes,0}; nc_kind kind;
    nc_test_engine_counter(e,(UINT64_C(1)<<60)-1);
    for (unsigned i=0;i<2;++i) {
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},f.now)==NC_OK);
        NC_ASSERT(nc_engine_next(e,f.now,&out,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(e,NC_OK,f.now);
        NC_ASSERT(e->active==nc_fixture_timers_callsite_strict_refresh_expected_refresh[i+2]);
    }
    nc_engine_free(e); nc_crypto_free(c);
}
static void previous_current_windows_and_expired_index_retirement(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    uint8_t p[24],bytes[1600],old[1600],ipbytes[1600]; nc_test_ip4(p,true);
    nc_buf out={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind kind; nc_rx_result r;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK); size_t old_len=out.len; memcpy(old,bytes,old_len); nc_engine_sent(a,NC_OK,now);
    now.mono_ms+=6000; ++now.unix_sec; nc_engine_rebind(a); nc_test_exchange(a,b,now);
    window_seed_tx(b,now,false); NC_ASSERT(b->window.bytes>500);
    NC_ASSERT(nc_engine_receive(b,(nc_span){old,old_len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==24);
    NC_ASSERT(b->window.bytes==NC_UDP_WINDOW_INITIAL && !r.handshake_complete);
    NC_ASSERT(b->wg->current->replay.last==0 && b->wg->previous->replay.last==1);
    NC_ASSERT(nc_engine_receive(b,(nc_span){old,old_len},nc_test_source,now,&ip,&r)==NC_REPLAY);
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK); nc_engine_sent(a,NC_OK,now);
    nc_key *retired=b->wg->previous; now.mono_ms=181000; nc_engine_tick(b,now);
    NC_ASSERT(!b->wg->previous && nc_wg_keypairs(b->wg)==1 && nc_engine_deadline(b)==now.mono_ms);
    NC_ASSERT(!retired->aead && !retired->local && !retired->send_counter);
    NC_ASSERT(nc_engine_receive(b,(nc_span){old,old_len},nc_test_source,now,&ip,&r)==NC_AUTH && !ip.len && !r.accept_endpoint);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==24 && b->wg->current->replay.last==1);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_REPLAY);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void crossed_initiations_recover_through_bounded_retry(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0}; nc_test_pair(c,&sa,&sb,&a,&b,now);
    uint8_t p[24],wa[1600],wb[1600],ipbytes[1600],tape[40];
    nc_buf oa={wa,sizeof wa,0},ob={wb,sizeof wb,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind kind; nc_rx_result r;
    nc_test_ip4(p,true); NC_ASSERT(nc_engine_enqueue(a,(nc_span){p,24},now)==NC_OK);
    nc_test_ip4(p,false); NC_ASSERT(nc_engine_enqueue(b,(nc_span){p,24},now)==NC_OK);
    memset(tape,0x61,sizeof tape); nc_store_le32(tape,0); nc_store_le32(tape+36,10);
    nc_test_crypto_random(c,(nc_span){tape,sizeof tape});
    NC_ASSERT(nc_engine_next(a,now,&oa,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
    memset(tape,0x62,sizeof tape); nc_store_le32(tape,333); nc_store_le32(tape+36,11);
    nc_test_crypto_random(c,(nc_span){tape,sizeof tape});
    NC_ASSERT(nc_engine_next(b,now,&ob,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(b,NC_OK,now);
    nc_test_crypto_random(c,(nc_span){0});
    NC_ASSERT(a->retry_due==6000 && b->retry_due==6333);
    NC_ASSERT(nc_engine_receive(a,(nc_span){wb,ob.len},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(nc_engine_receive(b,(nc_span){wa,oa.len},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(a->active && b->active && a->retry_due==6000 && b->retry_due==6333);
    NC_ASSERT(nc_engine_next(a,now,&oa,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_next(b,now,&ob,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){wb,ob.len},nc_test_source,now,&ip,&r)==NC_AUTH && !r.accept_endpoint);
    NC_ASSERT(nc_engine_receive(b,(nc_span){wa,oa.len},nc_test_source,now,&ip,&r)==NC_AUTH && !r.accept_endpoint);
    now.mono_ms=6000; now.unix_sec+=5; nc_engine_tick(a,now); nc_engine_tick(b,now);
    NC_ASSERT(nc_engine_next(a,now,&oa,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){wa,oa.len},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(nc_engine_next(b,now,&ob,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){wb,ob.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
    NC_ASSERT(nc_engine_next(a,now,&oa,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){wa,oa.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && ip.len==24);
    NC_ASSERT(nc_engine_next(b,now,&ob,&kind)==NC_OK && kind==NC_TRANSPORT); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){wb,ob.len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==24);
    NC_ASSERT(a->stats.state==NC_ESTABLISHED && b->stats.state==NC_ESTABLISHED && !a->active && !b->active && a->retry_due==NC_NEVER && b->retry_due==NC_NEVER);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
/* Breaks if production RX snapshots or wipes the 1032-byte replay window.
 * Each probe is a real paired-engine packet; observers delegate all work. */
/* A caller destination must not overwrite the ticket's owner/private storage
 * or its own descriptor. Refusal cannot consume this authenticated packet or
 * publish a forged endpoint; the ordinary destination still receives it once. */
static void receive_rejects_output_aliases_before_commit(void) {
    for (unsigned which=0;which<3;++which) {
        nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        uint8_t packet[24],wire[1600],delivered[64]; nc_test_ip4(packet,false);
        nc_buf out={wire,sizeof wire,0}; nc_kind kind; nc_rx_result r;
        NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,sizeof packet},now)==NC_OK);
        NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(b,NC_OK,now);
        nc_key *key=a->wg->current; nc_replay replay=key->replay;
        nc_endpoint endpoint=a->stats.endpoint,forged={{203,0,113,99},4567};
        nc_buf ip={NULL,sizeof packet,17};
        ip.data=which==0 ? a->wg->rx.plain : which==1 ? (uint8_t *)a->wg->slots : (uint8_t *)&ip;
        uint8_t *destination=ip.data;
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},forged,now,&ip,&r)==NC_INVALID);
        NC_ASSERT(!ip.len && ip.data==destination && ip.cap==sizeof packet);
        NC_ASSERT(!r.accept_endpoint && !r.handshake_complete && !r.keepalive);
        NC_ASSERT(a->wg->current==key && !memcmp(&key->replay,&replay,sizeof replay));
        NC_ASSERT(!memcmp(&a->stats.endpoint,&endpoint,sizeof endpoint));
        zero_prefix(a->wg->rx.plain,sizeof packet);
        memset(delivered,0xa5,sizeof delivered); ip=(nc_buf){delivered,sizeof delivered,0};
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&r)==NC_OK);
        NC_ASSERT(ip.len==sizeof packet && r.accept_endpoint && !memcmp(delivered,packet,sizeof packet));
        for (size_t j=sizeof packet;j<sizeof delivered;++j) NC_ASSERT(delivered[j]==0xa5);
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},forged,now,&ip,&r)==NC_REPLAY && !ip.len && !r.accept_endpoint);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
    }
}
/* Regression for full replay-ring stack copies/clears on the packet path.
 * Each probe is a real paired-engine packet; observers delegate all work. */
static void receive_replay_temporary_budget(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    uint8_t packet[1280],wire[4096],delivered[1280];
    nc_buf out={wire,sizeof wire,0},ip={delivered,sizeof delivered,0}; nc_kind kind; nc_rx_result result;
    const size_t sizes[]={0,24,1200,1280}; unsigned exceeded=0;
    NC_ASSERT(a->s.mtu==1280 && b->s.mtu==1280);
    for (size_t i=0;i<sizeof sizes/sizeof *sizes;++i) {
        size_t n=sizes[i]; nc_engine_tick(b,now);
        if (n) {
            wipe_test_ip(packet,n,false);
            NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,n},now)==NC_OK);
        } else b->want_keepalive=true;
        NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(b,NC_OK,now);
        nc_test_wg_replay_observe(true);
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire,out.len},nc_test_source,now,&ip,&result)==NC_OK);
        nc_test_replay_ops ops=nc_test_wg_replay_operations(); nc_test_wg_replay_observe(false);
        NC_ASSERT(result.accept_endpoint && result.keepalive==!n && ip.len==n);
        if (n) NC_ASSERT(!memcmp(ip.data,packet,n));
        fprintf(stderr,"EVIDENCE replay RX plain=%zu copies=%zu max-copy=%zu wipes=%zu max-wipe=%zu budget=64\n",
                n,ops.copies,ops.max_copy,ops.wipes,ops.max_wipe);
        NC_ASSERT(ops.wipes>0);
        exceeded+=ops.max_copy>64 || ops.max_wipe>64;
    }
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
    NC_ASSERT(exceeded==0);
}
static void connect_without_ip_confirms_with_keepalive(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now);
    uint8_t bytes[1600],plain[1600]; nc_buf out={bytes,sizeof bytes,0},ip={plain,sizeof plain,0};
    nc_kind kind; nc_rx_result r;
    NC_ASSERT(nc_engine_connect(NULL,now)==NC_INVALID);
    NC_ASSERT(nc_engine_connect(a,(nc_time){999,1700000000,0})==NC_INVALID);
    NC_ASSERT(nc_engine_connect(a,now)==NC_OK && !a->count);
    uint64_t start=a->start_due;
    NC_ASSERT(nc_engine_connect(a,now)==NC_OK && a->start_due==start && !a->count);
    nc_engine_tick(a,now); nc_engine_tick(b,now);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT);
    nc_engine_sent(a,NC_OK,now);
    uint64_t retry=nc_engine_deadline(a);
    NC_ASSERT(retry>now.mono_ms && retry!=NC_NEVER);
    NC_ASSERT(nc_engine_connect(a,now)==NC_OK && nc_engine_deadline(a)==retry);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && !ip.len);
    NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_RESPONSE);
    nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && !ip.len);
    NC_ASSERT(nc_engine_connect(a,now)==NC_OK && !a->active && !a->count);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && r.keepalive && !ip.len);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_EMPTY);
    ++now.mono_ms;
    NC_ASSERT(nc_engine_connect(a,now)==NC_OK);
    NC_ASSERT(nc_engine_connect(a,(nc_time){now.mono_ms-1,now.unix_sec,0})==NC_INVALID);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void connect_rng_failure_leaves_idle_engine(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings settings; nc_test_settings(&settings);
    settings.timers[NC_MAX_ATTEMPTS]=(nc_range){18,20};
    nc_time now={1000,1700000000,0}; nc_engine *engine=NULL;
    NC_ASSERT(nc_engine_new(c,&settings,now,&engine)==NC_OK);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_engine_connect(engine,now)==NC_CRYPTO);
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    nc_stats stats; nc_engine_stats(engine,&stats);
    NC_ASSERT(stats.state==NC_IDLE && !stats.queued && !stats.handshakes);
    NC_ASSERT(nc_engine_connect(engine,now)==NC_OK);
    nc_engine_stats(engine,&stats); NC_ASSERT(stats.state==NC_HANDSHAKING && !stats.queued);
    nc_engine_free(engine); nc_crypto_free(c);
}
static void stats_wire_bytes_and_handshake_time_follow_committed_events(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={0,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now);
    nc_stats x,y; nc_engine_stats(a,&x);
    NC_ASSERT(!x.tx_bytes && !x.rx_bytes && !x.handshake_seen);
    nc_test_exchange(a,b,now); nc_engine_stats(a,&x); nc_engine_stats(b,&y);
    NC_ASSERT(x.handshake_seen && y.handshake_seen && !x.handshake_ms && !y.handshake_ms);
    NC_ASSERT(x.tx==2 && x.rx==1 && y.tx==1 && y.rx==2);
    NC_ASSERT(x.tx_bytes==212 && x.rx_bytes==92 && x.tx_bytes==y.rx_bytes && y.tx_bytes==x.rx_bytes);
    uint8_t packet[24],bytes[1600],plain[1600]; nc_test_ip4(packet,true);
    nc_buf out={bytes,sizeof bytes,0},ip={plain,sizeof plain,0}; nc_kind kind; nc_rx_result r;
    ++now.mono_ms; nc_engine_tick(a,now); nc_engine_tick(b,now);
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(a,NC_AGAIN,now); nc_stats pending; nc_engine_stats(a,&pending);
    NC_ASSERT(pending.tx==x.tx && pending.tx_bytes==x.tx_bytes);
    nc_engine_sent(a,NC_OK,now); nc_engine_stats(a,&pending);
    NC_ASSERT(pending.tx==x.tx+1 && pending.tx_bytes==x.tx_bytes+out.len);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
    nc_stats accepted; nc_engine_stats(b,&accepted);
    NC_ASSERT(accepted.rx==y.rx+1 && accepted.rx_bytes==y.rx_bytes+out.len && accepted.handshake_seen && !accepted.handshake_ms);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_REPLAY);
    nc_engine_stats(b,&y); NC_ASSERT(y.rx==accepted.rx && y.rx_bytes==accepted.rx_bytes && y.drops==accepted.drops+1);
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK);
    nc_engine_sent(a,NC_SYS,now); nc_engine_stats(a,&x);
    NC_ASSERT(x.tx==pending.tx && x.tx_bytes==pending.tx_bytes && x.handshake_seen && !x.handshake_ms);
    ++now.mono_ms; nc_engine_tick(a,now);
    a->stats.tx_bytes=UINT64_MAX-3; b->stats.rx_bytes=UINT64_MAX-3;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
    nc_engine_stats(a,&x); nc_engine_stats(b,&y);
    NC_ASSERT(x.tx_bytes==UINT64_MAX && y.rx_bytes==UINT64_MAX);
    nc_engine_rebind(a); nc_engine_stats(a,&x); NC_ASSERT(x.handshake_seen && !x.handshake_ms);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void endpoint_and_port_pick_cover_range_and_exclude_current(void) {
    nc_crypto *c; nc_settings a_s,b_s; nc_engine *a,*b; nc_time now={1000,1700000001,0};
    NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_test_pair(c,&a_s,&b_s,&a,&b,now);
    NC_ASSERT(nc_engine_set_endpoint(NULL,(nc_endpoint){{1,2,3,4},51820})==NC_INVALID);
    NC_ASSERT(nc_engine_set_endpoint(a,(nc_endpoint){{0,0,0,0},51820})==NC_INVALID);
    NC_ASSERT(nc_engine_set_endpoint(a,(nc_endpoint){{1,2,3,4},0})==NC_INVALID);
    nc_endpoint updated={{203,0,113,9},51999};
    NC_ASSERT(nc_engine_set_endpoint(a,updated)==NC_OK);
    nc_stats st; nc_engine_stats(a,&st);
    NC_ASSERT(st.endpoint.port==51999 && !memcmp(st.endpoint.ipv4,updated.ipv4,4));
    uint16_t picked=0;
    NC_ASSERT(nc_engine_pick_port(a,(nc_range){0,10},0,&picked)==NC_INVALID);
    NC_ASSERT(nc_engine_pick_port(a,(nc_range){100,99},0,&picked)==NC_INVALID);
    NC_ASSERT(nc_engine_pick_port(a,(nc_range){10,70000},0,&picked)==NC_INVALID);
    NC_ASSERT(nc_engine_pick_port(a,(nc_range){51820,51820},51820,&picked)==NC_OK && picked==51820);
    for (unsigned i=0;i<16;++i) {
        NC_ASSERT(nc_engine_pick_port(a,(nc_range){51820,51821},51820,&picked)==NC_OK && picked==51821);
        NC_ASSERT(nc_engine_pick_port(a,(nc_range){51820,51821},51821,&picked)==NC_OK && picked==51820);
        NC_ASSERT(nc_engine_pick_port(a,(nc_range){51820,51829},51825,&picked)==NC_OK &&
                  picked>=51820 && picked<=51829 && picked!=51825);
    }
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_engine_pick_port(a,(nc_range){51820,51829},51825,&picked)==NC_CRYPTO);
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void set_profile_swaps_obfuscation_wipes_hp_and_rejects_identity_mismatch(void) {
    nc_crypto *c; nc_settings a1,b1,a2,b2; nc_engine *a,*b_first,*b_second;
    nc_time now={1000,1700000001,0};
    NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_test_pair(c,&a1,&b1,&a,&b_first,now);
    nc_engine_free(a); nc_engine_free(b_first);
    memset(a1.hp_key,0x33,sizeof a1.hp_key); a1.header_protection=true;
    for (size_t i=0;i<4;++i) { a1.s[i]=16; a1.h[i]=(nc_range){100+i*10,100+i*10}; }
    b1.header_protection=true; memcpy(b1.hp_key,a1.hp_key,sizeof b1.hp_key);
    for (size_t i=0;i<4;++i) { b1.s[i]=a1.s[i]; b1.h[i]=a1.h[i]; }
    NC_ASSERT(nc_engine_new(c,&a1,now,&a)==NC_OK && nc_engine_new(c,&b1,now,&b_first)==NC_OK);
    uint8_t packet[24]; nc_test_ip4(packet,true);
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    nc_test_exchange(a,b_first,now);
    nc_stats st; nc_engine_stats(a,&st);
    NC_ASSERT(st.state==NC_ESTABLISHED && st.keypairs>=1);

    /* Reject identity mismatches without mutating live engine. */
    nc_settings bad=a1;
    bad.mtu=a1.mtu+16; NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    bad=a1; bad.sk[5]^=1; NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    bad=a1; bad.server_pk[5]^=1; NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    bad=a1; bad.psk[5]^=1; NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    bad=a1; bad.addresses[0].addr[3]^=1; NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    bad=a1; bad.allowed[0].prefix=16; NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    bad=a1; memset(bad.endpoint.ipv4,0,4); NC_ASSERT(nc_engine_set_profile(a,&bad)==NC_INVALID);
    nc_engine_stats(a,&st);
    NC_ASSERT(st.state==NC_ESTABLISHED && a->s.s[0]==16 && a->s.hp_key[0]==0x33);

    /* Valid switch to profile 2: different obfuscation, HP key and endpoint. */
    a2=a1; b2=b1;
    memset(a2.hp_key,0x77,sizeof a2.hp_key); a2.header_protection=true;
    for (size_t i=0;i<4;++i) { a2.s[i]=24; a2.h[i]=(nc_range){500+i*10,500+i*10}; }
    a2.endpoint=(nc_endpoint){{198,51,100,22},443};
    a2.endpoint_ports=(nc_range){443,443};
    memcpy(b2.hp_key,a2.hp_key,sizeof b2.hp_key); b2.header_protection=true;
    for (size_t i=0;i<4;++i) { b2.s[i]=a2.s[i]; b2.h[i]=a2.h[i]; }
    NC_ASSERT(nc_engine_new(c,&b2,now,&b_second)==NC_OK);

    observe_wipes(a);
    NC_ASSERT(nc_engine_set_profile(a,&a2)==NC_OK);
    NC_ASSERT(wipe_hp==sizeof a1.hp_key);
    wipe_owner=NULL;
    nc_engine_stats(a,&st);
    NC_ASSERT(st.state==NC_HANDSHAKING && st.keypairs==0 && st.endpoint.port==443 && st.endpoint.ipv4[0]==198);
    now.mono_ms+=1000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b_second,now);
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    nc_test_exchange(a,b_second,now);
    nc_engine_stats(a,&st);
    NC_ASSERT(st.state==NC_ESTABLISHED && st.rx>=1);
    nc_engine_free(a); nc_engine_free(b_first); nc_engine_free(b_second); nc_crypto_free(c);
}
const nc_test_case nc_engine_tests[]={
    {"engine","endpoint_and_port_pick_cover_range_and_exclude_current",endpoint_and_port_pick_cover_range_and_exclude_current},
    {"engine","set_profile_swaps_obfuscation_wipes_hp_and_rejects_identity_mismatch",set_profile_swaps_obfuscation_wipes_hp_and_rejects_identity_mismatch},
    {"engine","stats_wire_bytes_and_handshake_time_follow_committed_events",stats_wire_bytes_and_handshake_time_follow_committed_events},
    {"engine","connect_without_ip_confirms_with_keepalive",connect_without_ip_confirms_with_keepalive},
    {"engine","connect_rng_failure_leaves_idle_engine",connect_rng_failure_leaves_idle_engine},
    {"engine","receive_rejects_output_aliases_before_commit",receive_rejects_output_aliases_before_commit},
    {"engine","receive-replay-temporary-budget",receive_replay_temporary_budget},
    {"engine","receive_unclassified_datagrams_bound_dirty_prefix_to_handshake",receive_unclassified_datagrams_bound_dirty_prefix_to_handshake},
    {"engine","receive_transport_borrows_ciphertext_and_preserves_scratch_tail",receive_transport_borrows_ciphertext_and_preserves_scratch_tail},
    {"engine","current_transport_resets_window_before_ack_wire",current_transport_resets_window_before_ack_wire},
    {"engine","tx_window_follows_encryption_head_after_receive_reset",tx_window_follows_encryption_head_after_receive_reset},
    {"engine","queued_large_tail_does_not_grow_small_head_window",queued_large_tail_does_not_grow_small_head_window},
    {"engine","failed_transport_build_does_not_publish_window",failed_transport_build_does_not_publish_window},
    {"engine","confirmation_window_growth_precedes_singleton_delivery",confirmation_window_growth_precedes_singleton_delivery},
    {"engine","authenticated_handshake_resets_and_rebind_does_not",authenticated_handshake_resets_and_rebind_does_not},
    {"engine","normal_keepalive_resets_and_pending_wire_is_immutable",normal_keepalive_resets_and_pending_wire_is_immutable},
    {"engine","slot_plaintext_reuse_fallback_and_pending_retry",slot_plaintext_reuse_fallback_and_pending_retry},
    {"engine","fallback_transmit_faults_clear_scratch_and_preserve_queue",fallback_transmit_faults_clear_scratch_and_preserve_queue},
    {"engine","transport_wipes_follow_large_then_small_packet_bounds",transport_wipes_follow_large_then_small_packet_bounds},
    {"engine","transmit_faults_wipe_reserved_capacity_even_with_zero_output_len",transmit_faults_wipe_reserved_capacity_even_with_zero_output_len},
    {"engine","receive_faults_and_failed_accept_clear_private_dirty_bounds",receive_faults_and_failed_accept_clear_private_dirty_bounds},
    {"engine","receive_large_then_small_and_keepalive_wipes_private_bytes",receive_large_then_small_and_keepalive_wipes_private_bytes},
    {"engine","queue_space_query_is_read_only_and_tracks_full_queue",queue_space_query_is_read_only_and_tracks_full_queue},
    {"engine","empty_engine_does_not_emit_plaintext",empty_engine_does_not_emit_plaintext},
    {"engine","stored_span_prelude_gate_and_poll_budget",stored_span_prelude_gate_and_poll_budget},
    {"engine","successful_noise_flush_and_keepalive_confirmation",successful_noise_flush_and_keepalive_confirmation},
    {"engine","receive_metadata_tracks_accepted_key_transitions",receive_metadata_tracks_accepted_key_transitions},
    {"engine","rejected_send_gap_hard_counter_and_rebind",rejected_send_gap_hard_counter_and_rebind},
    {"engine","response_transaction_spans_framing_pending_send_and_confirmation",response_transaction_spans_framing_pending_send_and_confirmation},
    {"engine","queued_responder_waits_for_checked_confirmation",queued_responder_waits_for_checked_confirmation},
    {"engine","counter_refresh_after_reservation_strict_boundary",counter_refresh_after_reservation_strict_boundary},
    {"engine","previous_current_windows_and_expired_index_retirement",previous_current_windows_and_expired_index_retirement},
    {"engine","crossed_initiations_recover_through_bounded_retry",crossed_initiations_recover_through_bounded_retry},
};
const size_t nc_engine_test_count=sizeof nc_engine_tests/sizeof *nc_engine_tests;
