#include "support.h"
#include "../src/linux/io.h"
#include <string.h>

static void put16(uint8_t *p,uint16_t n) {p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n;}
static void put32(uint8_t *p,uint32_t n) {
    p[0]=(uint8_t)(n>>24);p[1]=(uint8_t)(n>>16);p[2]=(uint8_t)(n>>8);p[3]=(uint8_t)n;
}
static size_t segment(uint8_t packet[128],unsigned flow,uint32_t sequence,size_t data) {
    size_t length=40+data;memset(packet,0,128);
    packet[0]=0x45;put16(packet+2,(uint16_t)length);packet[8]=64;packet[9]=6;
    packet[12]=10;packet[15]=(uint8_t)flow;packet[16]=10;packet[19]=99;
    put16(packet+20,(uint16_t)(1000+flow));put16(packet+22,443);
    put32(packet+24,sequence);packet[32]=0x50;packet[33]=0x10;
    return length;
}
static void observe(nc_tcp_rx_diag *diag,unsigned flow,uint32_t sequence,size_t data) {
    uint8_t packet[128];size_t length=segment(packet,flow,sequence,data);
    NC_ASSERT(nc_tcp_diag_receive(diag,packet,length));
}
static void sequence_classes_and_maximum(void) {
    nc_tcp_rx_diag diag={0};
    observe(&diag,1,100,10); /* expected 110 */
    observe(&diag,1,110,10); /* in order, 120 */
    observe(&diag,1,130,10); /* gap, 140 */
    observe(&diag,1,100,10); /* old, expected stays 140 */
    observe(&diag,1,130,10); /* end equals expected is also old */
    observe(&diag,1,135,10); /* overlap extends to 145 */
    observe(&diag,1,145,10); /* in order */
    NC_ASSERT(diag.new_flow==1 && diag.in_order==2 && diag.gap==1 &&
        diag.old==2 && diag.overlap==1);
}
static void sequence_wraps_forward_and_back(void) {
    nc_tcp_rx_diag diag={0};
    observe(&diag,1,UINT32_MAX-15,10); /* expected fffffffa */
    observe(&diag,1,UINT32_MAX-5,10);  /* in order, expected 4 */
    observe(&diag,1,10,10);           /* gap, expected 20 */
    observe(&diag,1,UINT32_MAX-10,10);/* old across wrap */
    observe(&diag,1,15,10);           /* overlap, expected 25 */
    observe(&diag,1,25,10);
    NC_ASSERT(diag.new_flow==1 && diag.in_order==2 && diag.gap==1 &&
        diag.old==1 && diag.overlap==1);
    nc_tcp_rx_diag overlap={0};
    observe(&overlap,1,UINT32_MAX-15,10);
    observe(&overlap,1,UINT32_MAX-7,16);/* starts before expected, ends at 8 */
    observe(&overlap,1,8,10);
    NC_ASSERT(overlap.overlap==1 && overlap.in_order==1);
}
static void eight_flows_evict_least_recently_observed(void) {
    nc_tcp_rx_diag diag={0};
    for (unsigned flow=1;flow<=8;++flow) observe(&diag,flow,100,10);
    for (unsigned i=0;i<300;++i) observe(&diag,1,110+10*i,10);
    observe(&diag,9,100,10); /* 2, rather than recently touched 1, is oldest. */
    observe(&diag,1,3110,10);
    observe(&diag,2,100,10);
    NC_ASSERT(diag.new_flow==10 && diag.in_order==301 && !diag.gap && !diag.old);
}
static void tuple_uses_both_addresses_and_both_ports(void) {
    nc_tcp_rx_diag diag={0};uint8_t packet[128];
    size_t length=segment(packet,1,100,10);
    NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    packet[15]++;NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    packet[15]--;packet[19]++;NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    packet[19]--;packet[21]++;NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    packet[21]--;packet[23]++;NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    NC_ASSERT(diag.new_flow==5 && !diag.old);
}
static void invalid_packets_do_not_change_diagnostics(void) {
    nc_tcp_rx_diag diag={0},zero={0};uint8_t packet[128];
    size_t length=segment(packet,1,100,10);
    NC_ASSERT(!nc_tcp_diag_receive(NULL,packet,length));
    NC_ASSERT(!nc_tcp_diag_receive(&diag,NULL,length));
    for (size_t i=0;i<length;++i) NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,i));
    packet[0]=0x65;NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[0]=0x45;
    packet[9]=17;NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[9]=6;
    packet[6]=0x20;NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[6]=0;
    packet[7]=1;NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[7]=0;
    packet[0]=0x44;NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[0]=0x4f;
    NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[0]=0x45;
    packet[32]=0x40;NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[32]=0xf0;
    NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));packet[32]=0x50;
    length=segment(packet,1,100,0);NC_ASSERT(!nc_tcp_diag_receive(&diag,packet,length));
    NC_ASSERT(!memcmp(&diag,&zero,sizeof diag));
}
static void ipv4_and_tcp_options_and_data_flags(void) {
    nc_tcp_rx_diag diag={0};uint8_t packet[128];
    size_t length=segment(packet,1,100,10);
    memmove(packet+24,packet+20,length-20);memset(packet+20,0,4);
    packet[0]=0x46;length+=4;put16(packet+2,(uint16_t)length);
    memmove(packet+48,packet+44,length-44);memset(packet+44,1,4);
    packet[36]=0x60;length+=4;put16(packet+2,(uint16_t)length);
    packet[37]=0x19; /* FIN and PSH with a payload still contribute data. */
    NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    put32(packet+28,110);
    NC_ASSERT(nc_tcp_diag_receive(&diag,packet,length));
    NC_ASSERT(diag.new_flow==1 && diag.in_order==1);
}
static void histograms_cover_boundaries_and_saturate(void) {
    uint64_t histogram[6]={0};
    const size_t counts[]={0,1,2,3,4,5,8,9,16,17,SIZE_MAX};
    for (unsigned i=0;i<sizeof counts/sizeof counts[0];++i)
        nc_tcp_diag_histogram(histogram,counts[i]);
    const uint64_t expected[]={1,1,2,2,2,2};
    NC_ASSERT(!memcmp(histogram,expected,sizeof histogram));
    histogram[0]=UINT64_MAX;nc_tcp_diag_histogram(histogram,1);
    NC_ASSERT(histogram[0]==UINT64_MAX);
    nc_tcp_diag_histogram(NULL,1);
    nc_tcp_rx_diag diag={0};diag.new_flow=UINT64_MAX;diag.in_order=UINT64_MAX;
    observe(&diag,1,100,10);observe(&diag,1,110,10);
    NC_ASSERT(diag.new_flow==UINT64_MAX && diag.in_order==UINT64_MAX);
}

static void wg_counter(nc_wg_rx_diag *diag,uint64_t epoch,uint64_t counter) {
    const uint8_t ip[20]={0x45};
    nc_rx_result result={.transport=true,.counter=counter,.epoch=epoch};
    NC_ASSERT(!nc_wg_diag_receive(diag,&result,ip,sizeof ip,NULL));
}
static void wg_tcp(nc_wg_rx_diag *diag,nc_tcp_rx_diag *tcp,uint64_t counter,
        unsigned flow,uint32_t sequence,size_t data) {
    uint8_t ip[128];size_t length=segment(ip,flow,sequence,data);
    nc_rx_result result={.transport=true,.counter=counter,.epoch=1};
    NC_ASSERT(nc_wg_diag_receive(diag,&result,ip,length,tcp)==(data!=0));
}
static void wg_in_order_and_nontransport(void) {
    nc_wg_rx_diag diag={0};nc_tcp_rx_diag tcp={0};
    nc_wg_diag_service(&diag,0,true);
    wg_counter(&diag,1,0);wg_counter(&diag,1,1);
    nc_wg_diag_service(&diag,10,true);wg_counter(&diag,1,2);
    NC_ASSERT(diag.in_order==2 && !diag.ahead && !diag.late && !diag.epochs);
    NC_ASSERT(diag.max_seen==2 && diag.count==3);
    nc_wg_rx_diag before=diag;nc_tcp_rx_diag tcp_before=tcp;
    uint8_t ip[128];size_t length=segment(ip,1,100,10);
    nc_rx_result handshake={.accept_endpoint=true};
    NC_ASSERT(!nc_wg_diag_receive(&diag,&handshake,ip,length,&tcp));
    NC_ASSERT(!nc_wg_diag_receive(&diag,NULL,ip,length,&tcp));
    NC_ASSERT(!nc_wg_diag_receive(NULL,&handshake,ip,length,&tcp));
    nc_wg_diag_service(NULL,1,true);
    NC_ASSERT(!memcmp(&diag,&before,sizeof diag) && !memcmp(&tcp,&tcp_before,sizeof tcp));
}
static void wg_neighbors_in_same_and_next_service(void) {
    for (unsigned separate=0;separate<2;++separate) {
        nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,1000,true);
        wg_counter(&diag,1,0);wg_counter(&diag,1,2);
        if (separate) nc_wg_diag_service(&diag,1050,true);
        wg_counter(&diag,1,1);
        NC_ASSERT(diag.ahead==1 && diag.late==1 && !diag.in_order);
        NC_ASSERT(diag.dist[0]==1 && diag.delay[separate ? 1 : 0]==1);
        NC_ASSERT(diag.same==(separate ? 0u : 1u));
    }
}
static void wg_distance_and_earliest_overtaker(void) {
    nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,0,true);wg_counter(&diag,1,0);
    nc_wg_diag_service(&diag,100,true);wg_counter(&diag,1,4);
    nc_wg_diag_service(&diag,200,true);wg_counter(&diag,1,3);
    nc_wg_diag_service(&diag,800,true);wg_counter(&diag,1,1);
    /* Counter 4, not the more recent counter 3, first overtook counter 1. */
    NC_ASSERT(diag.dist[0]==1 && diag.dist[2]==1 && diag.delay[1]==1 && diag.delay[3]==1);
    nc_wg_diag_service(&diag,1000,true);wg_counter(&diag,1,30);
    nc_wg_diag_service(&diag,1100,true);wg_counter(&diag,1,10);
    NC_ASSERT(diag.dist[5]==1 && diag.delay[1]==2 && diag.late==3 && !diag.same);
}
static void wg_keepalive_overtakes_and_fills_gap(void) {
    nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,100,true);wg_counter(&diag,1,0);
    nc_rx_result keepalive={.transport=true,.keepalive=true,.counter=2,.epoch=1};
    NC_ASSERT(!nc_wg_diag_receive(&diag,&keepalive,NULL,0,NULL));
    wg_counter(&diag,1,1);
    NC_ASSERT(diag.keepalive==1 && diag.ahead==1 && diag.late==1 && diag.same==1);
    keepalive.counter=4;NC_ASSERT(!nc_wg_diag_receive(&diag,&keepalive,NULL,0,NULL));
    keepalive.counter=3;NC_ASSERT(!nc_wg_diag_receive(&diag,&keepalive,NULL,0,NULL));
    NC_ASSERT(diag.keepalive==3 && diag.ahead==2 && diag.late==2 && !diag.late_tcp);
}
static void wg_epoch_change_discards_gap_history(void) {
    nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,100,true);
    wg_counter(&diag,1,100);wg_counter(&diag,1,105);
    wg_counter(&diag,2,0);wg_counter(&diag,2,1);
    NC_ASSERT(diag.epochs==1 && diag.ahead==1 && diag.in_order==1 && !diag.late);
    NC_ASSERT(diag.max_seen==1 && diag.count==2 && !diag.evicted);
    /* A different key can have a higher starting counter; it still seeds. */
    wg_counter(&diag,3,300);wg_counter(&diag,3,299);
    NC_ASSERT(diag.epochs==2 && diag.ahead==1 && diag.late==1 && diag.same==1);
    NC_ASSERT(diag.delay[0]==1 && !diag.delay[6]);
}
static void wg_overwritten_overtaker_has_unknown_delay(void) {
    nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,100,true);
    wg_counter(&diag,1,0);wg_counter(&diag,1,2);
    for (uint64_t counter=3;counter<=66;++counter) wg_counter(&diag,1,counter);
    nc_wg_diag_service(&diag,300,true);wg_counter(&diag,1,1);
    /* Later overtakers remain, but the earliest counter 2 is gone. */
    NC_ASSERT(diag.late==1 && diag.delay[6]==1 && !diag.same && diag.dist[5]==1);
    /* Evicted counters below this gap do not invalidate a retained first
     * overtaker, even after the ring has wrapped multiple times. */
    wg_counter(&diag,1,68);nc_wg_diag_service(&diag,499,true);wg_counter(&diag,1,67);
    NC_ASSERT(diag.late==2 && diag.delay[1]==1 && diag.delay[6]==1);
}
static void wg_histogram_boundaries_and_missing_clock(void) {
    const uint64_t distances[]={1,2,3,4,5,8,9,16,17,UINT64_MAX};
    uint64_t buckets[6]={0};
    for (unsigned i=0;i<sizeof distances/sizeof distances[0];++i) {
        nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,0,true);
        wg_counter(&diag,1,distances[i]);wg_counter(&diag,1,0);
        for (unsigned b=0;b<6;++b) buckets[b]+=diag.dist[b];
    }
    const uint64_t expected[]={1,1,2,2,2,2};NC_ASSERT(!memcmp(buckets,expected,sizeof buckets));
    const uint64_t delays[]={0,49,50,199,200,499,500,999,1000,1999,2000,UINT64_MAX};
    uint64_t times[7]={0};
    for (unsigned i=0;i<sizeof delays/sizeof delays[0];++i) {
        nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,0,true);wg_counter(&diag,1,1);
        nc_wg_diag_service(&diag,delays[i],true);wg_counter(&diag,1,0);
        for (unsigned b=0;b<7;++b) times[b]+=diag.delay[b];
    }
    const uint64_t expected_times[]={2,2,2,2,2,2,0};
    NC_ASSERT(!memcmp(times,expected_times,sizeof times));
    for (unsigned missing=0;missing<3;++missing) {
        nc_wg_rx_diag diag={0};nc_wg_diag_service(&diag,100,missing!=0);wg_counter(&diag,1,1);
        nc_wg_diag_service(&diag,missing==2 ? 99u : 200u,missing!=1);wg_counter(&diag,1,0);
        NC_ASSERT(diag.delay[6]==1 && !diag.same);
    }
}
static void wg_late_tcp_old_uses_classification_once(void) {
    nc_wg_rx_diag diag={0};nc_tcp_rx_diag tcp={0};nc_wg_diag_service(&diag,100,true);
    wg_tcp(&diag,&tcp,0,1,100,10);wg_tcp(&diag,&tcp,2,1,120,10);
    wg_tcp(&diag,&tcp,1,1,110,10);
    NC_ASSERT(diag.late==1 && diag.late_tcp==1 && diag.late_tcp_old==1);
    NC_ASSERT(tcp.new_flow==1 && tcp.gap==1 && tcp.old==1 && !tcp.in_order);
    wg_tcp(&diag,&tcp,5,1,150,10);
    wg_tcp(&diag,&tcp,3,2,100,10); /* Late WG, new TCP flow, not old. */
    wg_tcp(&diag,&tcp,4,1,160,0);  /* ACK does not enter TCP data counters. */
    NC_ASSERT(diag.late==3 && diag.late_tcp==2 && diag.late_tcp_old==1);
    tcp.old=UINT64_MAX;
    wg_tcp(&diag,&tcp,7,1,170,10);wg_tcp(&diag,&tcp,6,1,160,10);
    NC_ASSERT(tcp.old==UINT64_MAX && diag.late_tcp==3 && diag.late_tcp_old==2);
}
static void wg_counters_saturate_and_service_wraps_safely(void) {
    nc_wg_rx_diag diag={0};nc_tcp_rx_diag tcp={0};nc_wg_diag_service(&diag,0,true);
    wg_tcp(&diag,&tcp,0,1,100,10);
    diag.in_order=diag.ahead=diag.late=diag.same=UINT64_MAX;
    diag.late_tcp=diag.late_tcp_old=diag.keepalive=diag.epochs=UINT64_MAX;
    for (unsigned i=0;i<6;++i) diag.dist[i]=UINT64_MAX;
    for (unsigned i=0;i<7;++i) diag.delay[i]=UINT64_MAX;
    wg_tcp(&diag,&tcp,1,1,110,10);wg_tcp(&diag,&tcp,3,1,130,10);
    wg_tcp(&diag,&tcp,2,1,120,10);
    nc_rx_result keepalive={.transport=true,.keepalive=true,.counter=4,.epoch=1};
    NC_ASSERT(!nc_wg_diag_receive(&diag,&keepalive,NULL,0,&tcp));
    wg_counter(&diag,2,0);
    NC_ASSERT(diag.in_order==UINT64_MAX && diag.ahead==UINT64_MAX && diag.late==UINT64_MAX);
    NC_ASSERT(diag.same==UINT64_MAX && diag.late_tcp==UINT64_MAX && diag.late_tcp_old==UINT64_MAX);
    NC_ASSERT(diag.keepalive==UINT64_MAX && diag.epochs==UINT64_MAX);
    NC_ASSERT(diag.dist[0]==UINT64_MAX && diag.delay[0]==UINT64_MAX);
    nc_wg_rx_diag wrap={0};wrap.service=UINT64_MAX-1;
    nc_wg_diag_service(&wrap,0,true);wg_counter(&wrap,1,1);
    nc_wg_diag_service(&wrap,10,true);wg_counter(&wrap,1,0);
    NC_ASSERT(wrap.service==1 && wrap.late==1 && wrap.delay[6]==1 && !wrap.same);
}

const nc_test_case nc_tcp_order_diag_tests[]={
    {"tcp_order_diag","sequence_classes_and_maximum",sequence_classes_and_maximum},
    {"tcp_order_diag","sequence_wraps_forward_and_back",sequence_wraps_forward_and_back},
    {"tcp_order_diag","eight_flows_evict_least_recently_observed",eight_flows_evict_least_recently_observed},
    {"tcp_order_diag","tuple_uses_both_addresses_and_both_ports",tuple_uses_both_addresses_and_both_ports},
    {"tcp_order_diag","invalid_packets_do_not_change_diagnostics",invalid_packets_do_not_change_diagnostics},
    {"tcp_order_diag","ipv4_and_tcp_options_and_data_flags",ipv4_and_tcp_options_and_data_flags},
    {"tcp_order_diag","histograms_cover_boundaries_and_saturate",histograms_cover_boundaries_and_saturate},
    {"tcp_order_diag","wg_in_order_and_nontransport",wg_in_order_and_nontransport},
    {"tcp_order_diag","wg_neighbors_in_same_and_next_service",wg_neighbors_in_same_and_next_service},
    {"tcp_order_diag","wg_distance_and_earliest_overtaker",wg_distance_and_earliest_overtaker},
    {"tcp_order_diag","wg_keepalive_overtakes_and_fills_gap",wg_keepalive_overtakes_and_fills_gap},
    {"tcp_order_diag","wg_epoch_change_discards_gap_history",wg_epoch_change_discards_gap_history},
    {"tcp_order_diag","wg_overwritten_overtaker_has_unknown_delay",wg_overwritten_overtaker_has_unknown_delay},
    {"tcp_order_diag","wg_histogram_boundaries_and_missing_clock",wg_histogram_boundaries_and_missing_clock},
    {"tcp_order_diag","wg_late_tcp_old_uses_classification_once",wg_late_tcp_old_uses_classification_once},
    {"tcp_order_diag","wg_counters_saturate_and_service_wraps_safely",wg_counters_saturate_and_service_wraps_safely},
};
const size_t nc_tcp_order_diag_test_count=sizeof nc_tcp_order_diag_tests/sizeof nc_tcp_order_diag_tests[0];
