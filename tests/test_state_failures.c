#include "engine_support.h"
#include "../src/engine_internal.h"
#include "../src/wg/core.h"
#include <stdio.h>
static nc_wg *fixture_sender(nc_crypto *c, const nc_wg_fixture *fa) {
    nc_wg_fixture fb; nc_test_wg_fixture(c,false,true,&fb); nc_wg *b=NULL;
    NC_ASSERT(nc_wg_new(c,fb.sk,fb.server_pk,fb.psk,&b)==NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,fa->initiation,nc_test_source,fa->now,false,false)==NC_OK);
    NC_ASSERT(nc_test_wg_load(b,&fb)==NC_OK);
    uint8_t bytes[148]; nc_buf out={bytes,sizeof bytes,0};
    NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,nc_load_le32(fb.response.data),fa->now,&out)==NC_OK);
    nc_test_crypto_random(c,(nc_span){0});
    /* Explicit established-state fixture, not a production promotion path. */
    b->current=b->next; b->next=NULL; return b;
}
static void accepted_large_tx(nc_crypto *c,nc_engine *e,nc_time now,bool outbound) {
    uint8_t large[1280]={0},wire[1600],tape[256]={0}; nc_test_ip4(large,outbound); large[2]=5; large[3]=0;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){large,sizeof large},now)==NC_OK);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape})==NC_OK);
    nc_buf out={wire,sizeof wire,0}; nc_kind kind;
    NC_ASSERT(nc_engine_next(e,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_test_crypto_random(c,(nc_span){0}); nc_engine_sent(e,NC_OK,now);
    NC_ASSERT(e->window.bytes>500);
}
static void malformed_receive_clears_all_public_output(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_empty(c,&s,(nc_time){0,1,0}); uint8_t bytes[32]={0};
    nc_buf ip={bytes,sizeof bytes,32}; nc_rx_result r={.accept_endpoint=true,
        .handshake_complete=true,.keepalive=true,.transport=true,.counter=42,.epoch=42};
    NC_ASSERT(nc_engine_receive(e,(nc_span){bytes,3},nc_test_source,(nc_time){0,1,0},&ip,&r)==NC_DROP);
    NC_ASSERT(!ip.len && !r.accept_endpoint && !r.handshake_complete && !r.keepalive);
    NC_ASSERT(!r.transport && !r.counter && !r.epoch);
    nc_engine_free(e); nc_crypto_free(c);
}
/* Breaks if forged full64 counters, AEAD-valid invalid IP, or failed accept
 * poison replay, key confirmation, endpoint/window/authenticated timers. */
static void forged_and_invalid_ip_snapshot_then_legitimate_once(void) {
    nc_crypto *c=NULL; nc_settings s,t; nc_wg_fixture f,g; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *a=nc_test_established(c,&s,&f),*b=nc_test_established(c,&t,&g);
    /* A real successful TX makes erroneous failure-path reset observable. */
    accepted_large_tx(c,a,f.now,true); accepted_large_tx(c,b,g.now,true);
    NC_ASSERT(b->window.bytes==a->window.bytes);
    nc_wg *sender=fixture_sender(c,&f); uint8_t bytes[1600],bad[1600],p[24],delivered[1600];
    nc_buf wire={bytes,sizeof bytes,0},ip={delivered,sizeof delivered,0}; nc_rx_result r;
    nc_endpoint forged={{203,0,113,99},4567}; nc_test_ip4(p,false);
    /* Caller storage can be an unpublished TUN slot. No failed receive may
     * expose tentative plaintext there, even when AEAD already succeeded. */
    memset(delivered,0xa5,sizeof delivered);
    sender->current->send_counter=UINT64_C(4294967300);
    NC_ASSERT(nc_wg_seal(sender,4,(nc_span){p,24},f.now,180000,&wire)==NC_OK);
    memcpy(bad,bytes,wire.len); bad[wire.len-1]^=1;
    NC_ASSERT(nc_test_engine_same_state(a,b));
    NC_ASSERT(nc_engine_receive(b,(nc_span){bad,wire.len},forged,f.now,&ip,&r)==NC_AUTH && !ip.len);
    for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
    NC_ASSERT(!r.accept_endpoint && !r.keepalive && !r.handshake_complete && nc_test_engine_same_state(a,b));
    for (unsigned which=0;which<4;++which) {
        nc_test_ip4(p,false);
        if (which==0) p[15]=9;
        if (which==1) p[19]=9;
        if (which==2) p[3]=25;
        if (which==3) p[0]=0;
        NC_ASSERT(nc_wg_seal(sender,4,(nc_span){p,24},f.now,180000,&wire)==NC_OK);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},forged,f.now,&ip,&r)==NC_DROP && !ip.len && !r.accept_endpoint);
        for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
        NC_ASSERT(nc_test_engine_same_state(a,b));
    }
    nc_test_ip4(p,false);
    NC_ASSERT(nc_wg_seal(sender,4,(nc_span){p,24},f.now,180000,&wire)==NC_OK);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},forged,f.now,&ip,&r)==NC_CRYPTO && !ip.len && !r.accept_endpoint);
    for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
    nc_test_crypto_fault(c,NC_CRYPTO,0); NC_ASSERT(nc_test_engine_same_state(a,b));
    ip.cap=23;
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},forged,f.now,&ip,&r)==NC_LIMIT && !ip.len && !r.accept_endpoint && nc_test_engine_same_state(a,b));
    for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
    ip.cap=sizeof delivered;
    memset(delivered,0xa5,sizeof delivered); nc_test_wg_accept_fault(true);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},forged,f.now,&ip,&r)==NC_INVALID && !ip.len && !r.accept_endpoint);
    for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
    NC_ASSERT(!b->wg->rx.active && !b->wg->rx.len && nc_test_engine_same_state(a,b));
    for (size_t i=0;i<24;++i) NC_ASSERT(!b->wg->rx.plain[i]);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},nc_test_source,f.now,&ip,&r)==NC_OK && ip.len==24 && r.accept_endpoint);
    NC_ASSERT(!memcmp(ip.data,p,24) && !b->wg->rx.active && !b->wg->rx.len);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},forged,f.now,&ip,&r)==NC_REPLAY && !ip.len && !r.accept_endpoint);
    /* Resetting len is not permission to erase a caller's previous result. */
    NC_ASSERT(!memcmp(delivered,p,24));
    for (size_t i=24;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
    nc_engine_free(a); nc_engine_free(b); nc_wg_free(sender); nc_crypto_free(c);
}
static void owner_calloc_failures_and_final_generation_ticket(void) {
    nc_crypto *c=NULL; nc_settings s; nc_test_settings(&s); NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    size_t baseline=nc_test_owner_live();
    for (size_t nth=1;nth<=3;++nth) {
        nc_test_owner_fault(nth); nc_engine *e=(nc_engine *)1;
        NC_ASSERT(nc_engine_new(c,&s,(nc_time){0,1,0},&e)==NC_NOMEM && !e);
        NC_ASSERT(nc_test_owner_live()==baseline);
    }
    nc_test_owner_fault(1); nc_wg *w=(nc_wg *)1;
    NC_ASSERT(nc_wg_new(c,s.sk,s.server_pk,s.psk,&w)==NC_NOMEM && !w);
    nc_test_owner_fault(0);
    uint8_t empty_tape=0; nc_engine *refused=(nc_engine *)1;
    s.timers[NC_MAX_ATTEMPTS]=(nc_range){2,4};
    nc_test_crypto_random(c,(nc_span){&empty_tape,0});
    NC_ASSERT(nc_engine_new(c,&s,(nc_time){0,1,0},&refused)==NC_CRYPTO && !refused && nc_test_owner_live()==baseline);
    nc_test_crypto_random(c,(nc_span){0}); nc_wg_fixture f;
    nc_engine *e=nc_test_established(c,&s,&f); nc_wg *sender=fixture_sender(c,&f);
    uint8_t p[24],bytes[1600]; nc_test_ip4(p,false); nc_buf wire={bytes,sizeof bytes,0},plain; nc_wg_ticket ticket,stale;
    for (unsigned discard=0;discard<2;++discard) {
        NC_ASSERT(nc_wg_seal(sender,4,(nc_span){p,24},f.now,180000,&wire)==NC_OK);
        e->wg->rx.generation=UINT64_MAX-1;
        NC_ASSERT(nc_wg_open(e->wg,(nc_span){bytes,wire.len},f.now,180000,&plain,&ticket)==NC_OK && ticket.generation==UINT64_MAX);
        uint8_t *borrowed=plain.data; stale=ticket;
        if (discard) nc_wg_discard(e->wg,ticket); else NC_ASSERT(nc_wg_accept(e->wg,ticket)==NC_OK);
        for (size_t i=0;i<24;++i) NC_ASSERT(!borrowed[i]);
        NC_ASSERT(nc_wg_open(e->wg,(nc_span){bytes,wire.len},f.now,180000,&plain,&ticket)==NC_LIMIT && !plain.len && !ticket.state);
        NC_ASSERT(nc_wg_accept(e->wg,stale)==NC_INVALID && e->wg->rx.generation==UINT64_MAX);
        nc_wg_discard(e->wg,stale);
    }
    nc_engine_free(e); nc_wg_free(sender); nc_crypto_free(c); NC_ASSERT(nc_test_owner_live()==baseline);
}
static void cookie_challenge_and_reply_never_authenticate_endpoint(void) {
    nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={1000,1700000000,0}; nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    accepted_large_tx(c,a,now,true); accepted_large_tx(c,b,now,false);
    now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now); nc_engine_rebind(a);
    uint8_t p[24],bytes[1600],challenge[1600],ipbytes[1600]; nc_test_ip4(p,true);
    nc_buf out={bytes,sizeof bytes,0},reply={challenge,sizeof challenge,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind k; nc_rx_result r;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT); nc_engine_sent(a,NC_OK,now);
    const uint8_t junk[3]={0};
    for (unsigned i=0;i<32;++i) NC_ASSERT(nc_engine_receive(b,(nc_span){junk,3},nc_test_source,now,&ip,&r)==NC_DROP);
    uint32_t before_window=b->window.bytes; NC_ASSERT(before_window>500);
    nc_endpoint before=b->stats.endpoint;
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_AGAIN && !r.accept_endpoint);
    NC_ASSERT(b->window.bytes==before_window);
    NC_ASSERT(!memcmp(&b->stats.endpoint,&before,sizeof before));
    NC_ASSERT(nc_engine_next(b,now,&reply,&k)==NC_OK && k==NC_COOKIE); nc_engine_sent(b,NC_OK,now);
    before_window=a->window.bytes; NC_ASSERT(before_window>500);
    before=a->stats.endpoint; uint64_t retry=a->retry_due;
    NC_ASSERT(nc_engine_receive(a,(nc_span){challenge,reply.len},nc_test_source,now,&ip,&r)==NC_OK && !r.accept_endpoint && !r.handshake_complete && !r.keepalive);
    NC_ASSERT(a->window.bytes==before_window);
    NC_ASSERT(a->stats.state==NC_REKEYING && a->retry_due==retry && !memcmp(&a->stats.endpoint,&before,sizeof before));
    now.mono_ms=a->retry_due; ++now.unix_sec; nc_engine_tick(a,now);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.accept_endpoint);
    nc_engine_free(a); nc_engine_free(b);
    nc_test_pair(c,&sa,&sb,&a,&b,now); b->s.disable_cookies=true;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK); nc_engine_sent(a,NC_OK,now);
    for (unsigned i=0;i<32;++i) NC_ASSERT(nc_engine_receive(b,(nc_span){junk,3},nc_test_source,now,&ip,&r)==NC_DROP);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.accept_endpoint);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
typedef struct { uint64_t epoch,counter; bool reverse; } nonce_observation;
static void response_provider_allocation_fault_sweep_preserves_live_pairs(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    size_t owners=nc_test_owner_live(),crypto=nc_test_crypto_live();
    for (unsigned allocation=0;allocation<2;++allocation) {
        bool ended=false;
        for (unsigned nth=1;nth<=256;++nth) {
            nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
            nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
            now.mono_ms+=6000; ++now.unix_sec; nc_engine_rebind(a); nc_test_exchange(a,b,now);
            for (unsigned i=0;i<4;++i) a->s.s[i]=b->s.s[i]=12;
            a->s.header_protection=b->s.header_protection=true; memset(a->s.hp_key,0x51,32); memcpy(b->s.hp_key,a->s.hp_key,32);
            a->s.random_trailers=b->s.random_trailers=true;
            now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now); nc_engine_rebind(a);
            uint8_t bytes[1600],ipbytes[1600]; nc_buf out={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind kind; nc_rx_result r;
            NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
            NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
            nc_key old_current=*b->wg->current,old_previous=*b->wg->previous;
            nc_status error=allocation ? NC_NOMEM : NC_CRYPTO; nc_test_crypto_fault(c,error,nth);
            nc_status status=nc_engine_next(b,now,&out,&kind); nc_test_crypto_fault(c,error,0);
            NC_ASSERT(!memcmp(b->wg->current,&old_current,sizeof old_current) && !memcmp(b->wg->previous,&old_previous,sizeof old_previous));
            if (status==NC_OK) {
                NC_ASSERT(kind==NC_RESPONSE && b->wg->tx.active && nc_wg_keypairs(b->wg)==3);
                nc_engine_sent(b,NC_SYS,now); ended=true;
            } else NC_ASSERT(status==error && !out.len && !b->wg->tx.active && nc_wg_keypairs(b->wg)==2 && b->stats.state==NC_ESTABLISHED);
            nc_engine_free(a); nc_engine_free(b);
            NC_ASSERT(nc_test_owner_live()==owners && nc_test_crypto_live()==crypto);
            if (ended) {
                printf("EVIDENCE response-fault-sweep %s boundaries=%u preserved-pairs=2 peak-pairs=3\n",allocation ? "NOMEM" : "CRYPTO",nth-1);
                break;
            }
        }
        NC_ASSERT(ended);
    }
    nc_crypto_free(c);
}
static void receive_provider_rng_sweep_never_commits_failed_candidates(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK); bool ended=false;
    size_t owners=nc_test_owner_live(),crypto=nc_test_crypto_live();
    for (unsigned nth=1;nth<=64;++nth) {
        nc_settings s,t; nc_wg_fixture f,g;
        nc_engine *a=nc_test_established(c,&s,&f),*b=nc_test_established(c,&t,&g); nc_wg *sender=fixture_sender(c,&f);
        a->s.timers[NC_KEEPALIVE_TIMEOUT]=b->s.timers[NC_KEEPALIVE_TIMEOUT]=(nc_range){8,12};
        a->s.timers[NC_REJECT_AFTER]=b->s.timers[NC_REJECT_AFTER]=(nc_range){150,190};
        uint8_t p[24],bytes[1600],delivered[1600]; nc_test_ip4(p,false);
        nc_buf wire={bytes,sizeof bytes,0},ip={delivered,sizeof delivered,0}; nc_rx_result r;
        NC_ASSERT(nc_wg_seal(sender,4,(nc_span){p,24},f.now,190000,&wire)==NC_OK);
        memset(delivered,0xa5,sizeof delivered); nc_test_crypto_fault(c,NC_CRYPTO,nth);
        nc_status status=nc_engine_receive(b,(nc_span){bytes,wire.len},nc_test_source,f.now,&ip,&r);
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        if (status==NC_OK) { ended=true; NC_ASSERT(ip.len==24 && r.accept_endpoint); }
        else {
            NC_ASSERT(status==NC_CRYPTO && !ip.len && !r.accept_endpoint && !r.handshake_complete && !r.keepalive && nc_test_engine_same_state(a,b));
            for (size_t i=0;i<sizeof delivered;++i) NC_ASSERT(delivered[i]==0xa5);
            NC_ASSERT(!b->wg->rx.active && !b->wg->rx.len);
            for (size_t i=0;i<24;++i) NC_ASSERT(!b->wg->rx.plain[i]);
            NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},nc_test_source,f.now,&ip,&r)==NC_OK && ip.len==24);
        }
        nc_engine_free(a); nc_engine_free(b); nc_wg_free(sender);
        NC_ASSERT(nc_test_owner_live()==owners && nc_test_crypto_live()==crypto);
        if (ended) { printf("EVIDENCE receive-provider-rng-sweep boundaries=%u\n",nth-1); break; }
    }
    NC_ASSERT(ended); nc_crypto_free(c);
}
static void observe_nonce(nc_engine *e,nc_span wire,bool reverse,nonce_observation seen[32],size_t *count) {
    uint8_t body[1600]; nc_buf out={body,sizeof body,0}; nc_kind kind;
    NC_ASSERT(nc_envelope_decode(e->c,&e->s,wire,&kind,&out)==NC_OK && kind==NC_TRANSPORT);
    nonce_observation next={e->session_epoch,nc_load_le64(body+8),reverse};
    for (size_t i=0;i<*count;++i) NC_ASSERT(seen[i].epoch!=next.epoch || seen[i].reverse!=reverse || seen[i].counter!=next.counter);
    NC_ASSERT(*count<32); seen[(*count)++]=next;
}
static void thousand_fresh_loss_two_rekeys_fault_cycles(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    size_t owners=nc_test_owner_live(),crypto=nc_test_crypto_live(),steady=0;
    for (unsigned cycle=0;cycle<1000;++cycle) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        nc_time now={UINT64_C(4294968000),1700000000+(uint64_t)cycle*100,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now);
        if (cycle%3) {
            a->s.random_trailers=b->s.random_trailers=true;
            a->s.cpa=b->s.cpa=(nc_range){1,3};
            for (unsigned i=0;i<4;++i) a->s.s[i]=b->s.s[i]=cycle%3==2 ? 12 : 3;
            if (cycle%3==2) {
                a->s.header_protection=b->s.header_protection=true;
                memset(a->s.hp_key,0x51,32); memcpy(b->s.hp_key,a->s.hp_key,32);
            }
        }
        nonce_observation seen[32]; size_t used=0;
        uint8_t packet[24],bytes[1600],ipbytes[1600]; nc_buf out={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind kind; nc_rx_result r;
        for (unsigned session=0;session<3;++session) {
            if (session) { now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now); nc_engine_rebind(a); }
            nc_test_ip4(packet,true); NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK);
            nc_engine_tick(a,now); nc_engine_tick(b,now);
            NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
            if (!session) {
                /* Actual lost initiation, not a replay of a recorded result. */
                now.mono_ms=a->retry_due; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now);
                NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
            }
            NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
            if (session==2) {
                nc_key *current=b->wg->current,*previous=b->wg->previous;
                nc_test_crypto_fault(c,cycle%2 ? NC_CRYPTO : NC_NOMEM,1);
                NC_ASSERT(nc_engine_next(b,now,&out,&kind)==(cycle%2 ? NC_CRYPTO : NC_NOMEM) && !out.len);
                nc_test_crypto_fault(c,NC_CRYPTO,0);
                NC_ASSERT(b->wg->current==current && b->wg->previous==previous && nc_wg_keypairs(b->wg)==2 && !b->wg->tx.active);
                now.mono_ms+=6000; ++now.unix_sec; nc_engine_tick(a,now); nc_engine_tick(b,now); nc_engine_rebind(a);
                NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
                NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
            }
            NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_RESPONSE);
            NC_ASSERT(nc_wg_keypairs(b->wg)<=3); nc_engine_sent(b,NC_AGAIN,now); nc_engine_sent(b,NC_OK,now);
            NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
            NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
            observe_nonce(a,(nc_span){bytes,out.len},false,seen,&used); nc_engine_sent(a,NC_SYS,now);
            ++now.mono_ms; nc_engine_tick(a,now); nc_engine_tick(b,now);
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK);
            NC_ASSERT(nc_engine_next(a,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
            observe_nonce(a,(nc_span){bytes,out.len},false,seen,&used); nc_engine_sent(a,NC_OK,now);
            NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && ip.len==24);
            nc_test_ip4(packet,false); NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,24},now)==NC_OK);
            NC_ASSERT(nc_engine_next(b,now,&out,&kind)==NC_OK && kind==NC_TRANSPORT);
            observe_nonce(b,(nc_span){bytes,out.len},true,seen,&used); nc_engine_sent(b,NC_OK,now);
            NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && ip.len==24);
            nc_stats x,y; nc_engine_stats(a,&x); nc_engine_stats(b,&y);
            NC_ASSERT(x.state==NC_ESTABLISHED && y.state==NC_ESTABLISHED && x.keypairs<=2 && y.keypairs<=2 && !x.queued && !y.queued && x.rekeys==session && y.rekeys==session);
        }
        NC_ASSERT(used==9); nc_engine_free(a); nc_engine_free(b);
        NC_ASSERT(nc_test_owner_live()==owners && nc_test_crypto_live()==crypto);
        size_t allocations=nc_test_crypto_counts().openssl_live;
        if (cycle==2) steady=allocations;
        if (cycle>2) NC_ASSERT(allocations==steady);
    }
    printf("EVIDENCE fresh-cycles=1000 sessions=3000 rekeys=2000 loss=1000 response-faults=1000 rejected-send-gaps=3000 nonce-observations=9000 queue-max<=64 pairs-max<=3 owned-live-stable=1 openssl-live-stable=1\n");
    nc_crypto_free(c);
}
const nc_test_case nc_state_failure_tests[]={
    {"state-failures","malformed_receive_clears_all_public_output",malformed_receive_clears_all_public_output},
    {"state-failures","forged_and_invalid_ip_snapshot_then_legitimate_once",forged_and_invalid_ip_snapshot_then_legitimate_once},
    {"state-failures","owner_calloc_failures_and_final_generation_ticket",owner_calloc_failures_and_final_generation_ticket},
    {"state-failures","cookie_challenge_and_reply_never_authenticate_endpoint",cookie_challenge_and_reply_never_authenticate_endpoint},
    {"state-failures","thousand_fresh_loss_two_rekeys_fault_cycles",thousand_fresh_loss_two_rekeys_fault_cycles},
    {"state-failures","response_provider_allocation_fault_sweep_preserves_live_pairs",response_provider_allocation_fault_sweep_preserves_live_pairs},
    {"state-failures","receive_provider_rng_sweep_never_commits_failed_candidates",receive_provider_rng_sweep_never_commits_failed_candidates},
};
const size_t nc_state_failure_test_count=sizeof nc_state_failure_tests/sizeof *nc_state_failure_tests;
