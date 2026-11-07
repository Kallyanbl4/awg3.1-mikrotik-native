#include "engine_support.h"
#include "../src/engine_internal.h"
static void queue65_drop_new_preserves64(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_empty(c,&s,(nc_time){0,1,0}); uint8_t ip[24]; nc_test_ip4(ip,true);
    for (size_t i=0;i<64;++i) {
        ip[20]=(uint8_t)i;
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},(nc_time){0,1,0})==NC_OK);
    }
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},(nc_time){0,1,0})==NC_DROP);
    nc_stats st; nc_engine_stats(e,&st);
    NC_ASSERT(st.queued==64 && st.queue_drops==1 && st.state==NC_HANDSHAKING);
    for (size_t i=0;i<64;++i) {
        nc_span head=nc_queue_head(e); NC_ASSERT(head.len==24 && head.data[20]==i);
        size_t slot=e->head; nc_queue_pop(e);
        for (size_t j=0;j<s.mtu;++j) NC_ASSERT(e->queue[slot*s.mtu+j]==0);
    }
    nc_engine_free(e); nc_crypto_free(c);
}
static void invalid_packet_never_queues_or_starts(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_empty(c,&s,(nc_time){0,1,0}); uint8_t ip[24]; nc_test_ip4(ip,true); ip[19]=9;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},(nc_time){0,1,0})==NC_DROP);
    nc_stats st; nc_engine_stats(e,&st); NC_ASSERT(st.state==NC_IDLE && !st.queued && !st.keypairs);
    nc_engine_free(e); nc_crypto_free(c);
}
const nc_test_case nc_queue_tests[]={
    {"queue","queue65_drop_new_preserves64",queue65_drop_new_preserves64},
    {"queue","invalid_packet_never_queues_or_starts",invalid_packet_never_queues_or_starts},
};
const size_t nc_queue_test_count=sizeof nc_queue_tests/sizeof *nc_queue_tests;
