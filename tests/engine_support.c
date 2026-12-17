#ifndef NC_TESTING
#error "engine fixtures are test-only"
#endif
#include "engine_support.h"
#include "../src/engine_internal.h"
#include "../src/wg/core.h"
#include <stdlib.h>
typedef union { max_align_t align; size_t size; } owner_allocation;
static size_t fault_n, calls, live;
void nc_test_owner_fault(size_t nth) { fault_n=nth; calls=0; }
bool nc_test_owner_refuse(void) { return ++calls==fault_n; }
size_t nc_test_owner_live(void) { return live; }
void *nc_test_owner_calloc(size_t count, size_t size) {
    if (nc_test_owner_refuse()) return NULL;
    NC_ASSERT(!count || size<=(SIZE_MAX-sizeof(owner_allocation))/count);
    owner_allocation *p=calloc(1,sizeof *p+count*size);
    if (!p) return NULL;
    p->size=count*size; ++live; return p+1;
}
void nc_test_owner_free(void *ptr) {
    if (!ptr) return;
    owner_allocation *p=(owner_allocation *)ptr-1;
    for (size_t i=0;i<p->size;++i) NC_ASSERT(((uint8_t *)ptr)[i]==0);
    NC_ASSERT(live); --live; free(p);
}
nc_engine *nc_test_established(nc_crypto *c, nc_settings *s, nc_wg_fixture *f) {
    nc_test_settings(s); nc_test_wg_fixture(c,false,false,f);
    memcpy(s->sk,f->sk,32); memcpy(s->server_pk,f->server_pk,32); memcpy(s->psk,f->psk,32);
    nc_engine *e=NULL; NC_ASSERT(nc_engine_new(c,s,f->now,&e)==NC_OK);
    NC_ASSERT(nc_test_engine_load(e,f)==NC_OK); return e;
}
nc_status nc_test_engine_load(nc_engine *e, const nc_wg_fixture *f) {
    if (!e || !f || nc_wg_keypairs(e->wg)) return NC_INVALID;
    nc_status status=nc_test_wg_load(e->wg,f);
    uint8_t bytes[148]; nc_buf out={bytes,sizeof bytes,0};
    if (status==NC_OK) status=nc_wg_handshake(e->wg,NC_INIT,nc_load_le32(f->initiation.data),f->now,&out);
    nc_test_crypto_random(e->c,(nc_span){0});
    if (status==NC_OK) status=nc_wg_receive_handshake(e->wg,NC_RESPONSE,f->response,nc_test_source,f->now,false,false);
    nc_wipe(bytes,sizeof bytes);
    if (status==NC_OK) { e->had_session=true; e->zero_due=nc_sched_add(f->now.mono_ms,3*nc_sched_expiry(e)); nc_engine_state(e); }
    return status;
}
void nc_test_engine_counter(nc_engine *e, uint64_t next) { NC_ASSERT(nc_wg_ready(e->wg)); e->wg->current->send_counter=next; }
/* EVP contexts are opaque: compare their real encryption behavior on a fixed
 * synthetic probe, not addresses. This helper never emits key material. */
static bool same_aead(nc_aead *a, nc_aead *b) {
    if (!a || !b) return a==b;
    uint8_t x[32],y[32],nonce[12]={0}; nc_buf bx={x,sizeof x,0},by={y,sizeof y,0};
    const uint8_t probe[1]={1};
    bool same=nc_aead_seal(a,nonce,(nc_span){0},(nc_span){probe,1},&bx)==NC_OK &&
              nc_aead_seal(b,nonce,(nc_span){0},(nc_span){probe,1},&by)==NC_OK && bx.len==by.len && !memcmp(x,y,bx.len);
    nc_wipe(x,sizeof x); nc_wipe(y,sizeof y); return same;
}
static int role(const nc_wg *w,const nc_key *k) { return k ? (int)(k-w->slots) : -1; }
bool nc_test_engine_same_state(const nc_engine *a, const nc_engine *b) {
    if (!a || !b) return a==b;
    nc_engine x=*a,y=*b;
    x.c=y.c=NULL; x.wg=y.wg=NULL; x.queue=y.queue=NULL; x.pending_tx.owner=y.pending_tx.owner=NULL;
    x.stats.drops=y.stats.drops=0; x.stats.queue_drops=y.stats.queue_drops=0;
    memset(x.body,0,sizeof x.body); memset(y.body,0,sizeof y.body);
    memset(x.plain,0,sizeof x.plain); memset(y.plain,0,sizeof y.plain);
    bool same=!memcmp(&x,&y,sizeof x) && !memcmp(a->queue,b->queue,NC_QUEUE_CAP*a->s.mtu);
    nc_wg wa=*a->wg,wb=*b->wg;
    same &= role(a->wg,wa.current)==role(b->wg,wb.current) && role(a->wg,wa.previous)==role(b->wg,wb.previous) && role(a->wg,wa.next)==role(b->wg,wb.next);
    wa.c=wb.c=NULL; wa.current=wb.current=wa.previous=wb.previous=wa.next=wb.next=NULL;
    same &= role(a->wg,wa.tx.key)==role(b->wg,wb.tx.key); wa.tx.key=wb.tx.key=NULL;
    /* Ephemeral receive generation is ticket liveness, not accepted state. */
    memset(&wa.rx,0,sizeof wa.rx); memset(&wb.rx,0,sizeof wb.rx);
    for (size_t i=0;i<3;++i) { same &= same_aead(wa.slots[i].aead,wb.slots[i].aead); wa.slots[i].aead=wb.slots[i].aead=NULL; }
    same &= !memcmp(&wa,&wb,sizeof wa);
    nc_wipe(&x,sizeof x); nc_wipe(&y,sizeof y); nc_wipe(&wa,sizeof wa); nc_wipe(&wb,sizeof wb);
    return same;
}
void nc_test_pair(nc_crypto *c, nc_settings *sa, nc_settings *sb, nc_engine **a,nc_engine **b,nc_time now) {
    nc_wg_fixture fa,fb; nc_test_wg_fixture(c,false,false,&fa); nc_test_wg_fixture(c,false,true,&fb);
    nc_test_settings(sa); nc_test_settings(sb);
    memcpy(sa->sk,fa.sk,32); memcpy(sa->server_pk,fa.server_pk,32); memcpy(sa->psk,fa.psk,32);
    memcpy(sb->sk,fb.sk,32); memcpy(sb->server_pk,fb.server_pk,32); memcpy(sb->psk,fb.psk,32);
    sb->addresses[0]=sa->allowed[0]; sb->allowed[0]=sa->addresses[0];
    NC_ASSERT(nc_engine_new(c,sa,now,a)==NC_OK && nc_engine_new(c,sb,now,b)==NC_OK);
}
void nc_test_exchange(nc_engine *a, nc_engine *b, nc_time now) {
    uint8_t packet[24];nc_test_ip4(packet,true);
    nc_test_exchange_packet(a,b,now,(nc_span){packet,sizeof packet},nc_test_source);
}
void nc_test_exchange_packet(nc_engine *a, nc_engine *b, nc_time now, nc_span packet, nc_endpoint responder) {
    uint8_t bytes[1600],ipbytes[1600]; nc_buf out={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_kind k; nc_rx_result r;
    NC_ASSERT(nc_engine_enqueue(a,packet,now)==NC_OK);
    nc_engine_tick(a,now); nc_engine_tick(b,now);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT);
    nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.accept_endpoint && !ip.len);
    NC_ASSERT(!r.transport && !r.counter && !r.epoch);
    NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_OK && k==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},responder,now,&ip,&r)==NC_OK && r.handshake_complete && r.accept_endpoint);
    NC_ASSERT(!r.transport && !r.counter && !r.epoch);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete && ip.len==packet.len && !memcmp(ip.data,packet.data,packet.len));
    NC_ASSERT(r.transport && !r.counter && r.epoch);
}
