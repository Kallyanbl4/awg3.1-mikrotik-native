#include "support.h"
#include "../src/linux/rx_reorder.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t ids[256];
    unsigned count,calls,again_call;
} output;
static nc_status accept(void *context,nc_span packet) {
    output *out=context;++out->calls;
    if (out->calls==out->again_call) return NC_AGAIN;
    NC_ASSERT((packet.len==40 || packet.len==48) && out->count<256);
    out->ids[out->count++]=nc_load_le64(packet.data+(packet.len==40 ? 20 : 40));
    return NC_OK;
}
static nc_rx_reorder *create(nc_rx_reorder_mode mode,unsigned depth,unsigned distance) {
    nc_rx_reorder *r=malloc(sizeof *r);NC_ASSERT(r);
    nc_rx_reorder_init(r,mode,0,depth,distance);return r;
}
static nc_status offer(nc_rx_reorder *r,output *out,uint64_t epoch,uint64_t counter,
        unsigned protocol,uint64_t now_us) {
    uint8_t packet[48]={0x45,0,0,48,0,0,0,0,64};packet[9]=(uint8_t)protocol;
    packet[32]=0x50;nc_store_le64(packet+40,counter);
    nc_rx_result result={.transport=true,.counter=counter,.epoch=epoch};
    return nc_rx_reorder_offer(r,&result,(nc_span){packet,protocol ? sizeof packet : 0},
        now_us,accept,out);
}
static void tcp(nc_rx_reorder *r,output *out,uint64_t counter,uint64_t now_us) {
    NC_ASSERT(offer(r,out,1,counter,6,now_us)==NC_OK);
}
static nc_status control(nc_rx_reorder *r,output *out,uint64_t counter,uint8_t flags,uint64_t now_us) {
    uint8_t packet[40]={0x45,0,0,40,0,0,0,0,64,6};
    nc_store_le64(packet+20,counter);packet[32]=0x50;packet[33]=flags;
    nc_rx_result result={.transport=true,.counter=counter,.epoch=1};
    return nc_rx_reorder_offer(r,&result,(nc_span){packet,sizeof packet},now_us,accept,out);
}
static void destroy(nc_rx_reorder *r) {nc_rx_reorder_reset(r);free(r);}
static void payloadless_tcp_bypasses_and_closes_seen_counters(void) {
    const uint8_t flags[]={0x10,0x02,0x01,0x04}; /* ACK, SYN, FIN, RST. */
    const nc_rx_reorder_mode modes[]={NC_RX_REORDER_SERVICE,NC_RX_REORDER_HOLD};
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode)
        for (unsigned flag=0;flag<sizeof flags/sizeof flags[0];++flag) {
            nc_rx_reorder *r=create(modes[mode],0,0);output out={0};
            tcp(r,&out,0,0);tcp(r,&out,4,10);
            NC_ASSERT(r->count==1 && out.count==1 && r->next_expected==1);
            NC_ASSERT(control(r,&out,2,flags[flag],20)==NC_OK);
            NC_ASSERT(out.count==2 && out.ids[1]==2 && r->count==1 &&
                r->next_expected==1 && r->seen==2 && r->stats.non_tcp==1 && r->stats.held==1);
            tcp(r,&out,1,30);
            NC_ASSERT(out.count==3 && out.ids[2]==1 && r->next_expected==3 && r->count==1);
            NC_ASSERT(control(r,&out,3,flags[flag],40)==NC_OK);
            NC_ASSERT(out.count==5 && out.ids[3]==3 && out.ids[4]==4 &&
                r->next_expected==5 && !r->seen && !r->count && r->stats.non_tcp==2 &&
                r->stats.held==1 && r->stats.released[NC_RO_GAP]==1);
            destroy(r);
        }
}
static void adjacent_swap_restores_order(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_SERVICE,0,0);output out={0};
    NC_ASSERT(r->hold_ms==1 && r->depth==32 && r->distance==8);
    tcp(r,&out,10,0);tcp(r,&out,12,10);
    NC_ASSERT(out.count==1 && r->count==1 && r->next_expected==11 && !nc_rx_reorder_inline_allowed(r));
    tcp(r,&out,11,40);
    NC_ASSERT(out.count==3 && out.ids[0]==10 && out.ids[1]==11 && out.ids[2]==12);
    NC_ASSERT(!r->count && r->next_expected==13 && nc_rx_reorder_inline_allowed(r));
    NC_ASSERT(r->stats.held==1 && r->stats.released[NC_RO_GAP]==1 && r->stats.hold_us[0]==1);
    destroy(r);
}
static void distances_two_through_eight(void) {
    for (unsigned distance=2;distance<=8;++distance) {
        nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};tcp(r,&out,0,0);
        for (unsigned counter=distance+1;counter>1;--counter) tcp(r,&out,counter,100);
        NC_ASSERT(out.count==1 && r->count==distance);
        tcp(r,&out,1,200);
        NC_ASSERT(out.count==distance+2 && !r->count);
        for (unsigned i=0;i<out.count;++i) NC_ASSERT(out.ids[i]==i);
        NC_ASSERT(r->stats.released[NC_RO_GAP]==distance);
        destroy(r);
    }
}
static void missing_packet_service_drain_and_late_bypass(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_SERVICE,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,3,10);tcp(r,&out,2,20);
    NC_ASSERT(nc_rx_reorder_service_end(r,false,100,accept,&out)==NC_OK && r->count==2);
    NC_ASSERT(nc_rx_reorder_service_end(r,true,200,accept,&out)==NC_OK && !r->count);
    NC_ASSERT(out.count==3 && out.ids[1]==2 && out.ids[2]==3 && r->next_expected==4);
    tcp(r,&out,1,300);NC_ASSERT(out.count==4 && out.ids[3]==1 && r->stats.late==1);
    NC_ASSERT(r->stats.released[NC_RO_SERVICE]==2);
    destroy(r);
}
static void missing_packet_hold_deadline_is_ceiled_and_oldest(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,3,1001);tcp(r,&out,2,1500);
    NC_ASSERT(nc_rx_reorder_deadline_ms(r)==3);
    NC_ASSERT(nc_rx_reorder_service_end(r,true,1999,accept,&out)==NC_OK && r->count==2);
    NC_ASSERT(nc_rx_reorder_expire(r,2000,accept,&out)==NC_OK && r->count==2);
    NC_ASSERT(nc_rx_reorder_expire(r,2001,accept,&out)==NC_OK && !r->count);
    NC_ASSERT(out.count==3 && out.ids[1]==2 && out.ids[2]==3);
    NC_ASSERT(r->stats.released[NC_RO_DEADLINE]==2 && nc_rx_reorder_deadline_ms(r)==UINT64_MAX);
    destroy(r);
}
static void distance_and_depth_pressure_release_in_counter_order(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,8,32);output out={0};tcp(r,&out,0,0);
    for (unsigned i=9;i>=2;--i) tcp(r,&out,i,i);
    NC_ASSERT(!r->count && out.count==9 && r->stats.max_depth==8 && r->stats.released[NC_RO_DEPTH]==8);
    for (unsigned i=1;i<out.count;++i) NC_ASSERT(out.ids[i]==i+1);
    destroy(r);
    r=create(NC_RX_REORDER_HOLD,8,2);out=(output){0};tcp(r,&out,0,0);
    tcp(r,&out,3,0);NC_ASSERT(r->count==1);tcp(r,&out,4,1);
    NC_ASSERT(!r->count && out.ids[1]==3 && out.ids[2]==4 && r->next_expected==5);
    NC_ASSERT(r->stats.released[NC_RO_DISTANCE]==2);destroy(r);
}
static void keepalive_and_non_tcp_close_seen_counters(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,4,10);
    NC_ASSERT(offer(r,&out,1,2,17,20)==NC_OK && out.ids[1]==2);
    NC_ASSERT(offer(r,&out,1,3,0,30)==NC_OK && out.count==2 && r->next_expected==1);
    tcp(r,&out,1,40);
    NC_ASSERT(out.count==4 && out.ids[2]==1 && out.ids[3]==4 && r->next_expected==5);
    NC_ASSERT(r->stats.non_tcp==1 && r->stats.keepalive==1 && r->stats.released[NC_RO_GAP]==1);
    destroy(r);
}
static void far_non_tcp_uses_bounded_seen_pressure(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,3,10);
    NC_ASSERT(offer(r,&out,1,1000,17,20)==NC_OK);
    NC_ASSERT(out.count==3 && out.ids[1]==1000 && out.ids[2]==3 && !r->count);
    NC_ASSERT(r->next_expected==1001 && !r->seen && r->stats.released[NC_RO_DISTANCE]==1);
    tcp(r,&out,1001,30);NC_ASSERT(out.count==4 && !r->count);
    destroy(r);
}
static void far_bypass_with_empty_buffer_advances_seen_without_blocking(void) {
    const nc_rx_reorder_mode modes[]={NC_RX_REORDER_SERVICE,NC_RX_REORDER_HOLD};
    const unsigned protocols[]={17,0}; /* UDP and keepalive use the same skip. */
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode)
        for (unsigned protocol=0;protocol<sizeof protocols/sizeof protocols[0];++protocol) {
            nc_rx_reorder *r=create(modes[mode],0,0);output out={0};
            tcp(r,&out,0,0);
            NC_ASSERT(offer(r,&out,1,3,17,10)==NC_OK && r->seen==4 && !r->count);
            unsigned calls=out.calls;
            /* Exactly 64 ahead of next_expected takes the empty flush path.
             * The old seen bit must not survive the jump to counter 65. */
            NC_ASSERT(offer(r,&out,1,65,protocols[protocol],20)==NC_OK);
            NC_ASSERT(r->next_expected==66 && !r->seen && !r->count && !r->blocked &&
                !r->skip_pending && !r->skip_counter && !r->stats.held &&
                !r->stats.released[NC_RO_DISTANCE] && out.calls==calls+(protocols[protocol]!=0));
            NC_ASSERT(r->stats.non_tcp==(protocols[protocol] ? 2u : 1u) &&
                r->stats.keepalive==(protocols[protocol] ? 0u : 1u));
            tcp(r,&out,67,30);NC_ASSERT(r->count==1 && r->next_expected==66);
            tcp(r,&out,66,40);
            unsigned bypass_count=protocols[protocol] ? 3u : 2u;
            NC_ASSERT(out.count==bypass_count+2 && out.ids[0]==0 && out.ids[1]==3 &&
                out.ids[bypass_count]==66 && out.ids[bypass_count+1]==67 &&
                !r->count && !r->blocked && !r->seen && r->next_expected==68 &&
                r->stats.released[NC_RO_GAP]==1);
            if (protocols[protocol]) NC_ASSERT(out.ids[2]==65);
            destroy(r);
        }
}
static void far_bypass_skip_waits_for_again_mid_flush(void) {
    const nc_rx_reorder_mode modes[]={NC_RX_REORDER_SERVICE,NC_RX_REORDER_HOLD};
    for (unsigned mode=0;mode<sizeof modes/sizeof modes[0];++mode) {
        nc_rx_reorder *r=create(modes[mode],0,0);output out={0};
        tcp(r,&out,0,0);tcp(r,&out,4,10);tcp(r,&out,2,20);tcp(r,&out,3,30);
        out.again_call=4;
        /* The bypass is accepted once; AGAIN belongs to the held counter 3. */
        NC_ASSERT(offer(r,&out,1,1000,17,40)==NC_OK);
        NC_ASSERT(out.count==3 && out.ids[1]==1000 && out.ids[2]==2 &&
            r->blocked && r->reason==NC_RO_DISTANCE && r->count==2 &&
            r->next_expected==3 && !r->seen && r->skip_pending && r->skip_counter==1000 &&
            r->stats.non_tcp==1 && r->stats.released[NC_RO_DISTANCE]==1);
        NC_ASSERT(!r->slots[1].len && r->slots[0].counter==4 && r->slots[2].counter==3);
        for (unsigned i=0;i<48;++i) NC_ASSERT(!r->data[1][i]);
        NC_ASSERT(nc_load_le64(r->data[0]+40)==4 && nc_load_le64(r->data[2]+40)==3);
        /* Another input cannot overtake a still-blocked distance drain. */
        out.again_call=out.calls+1;
        NC_ASSERT(offer(r,&out,1,1001,6,50)==NC_AGAIN && out.count==3 &&
            r->count==2 && r->blocked && r->skip_pending && r->next_expected==3);
        NC_ASSERT(nc_rx_reorder_resume(r,60,accept,&out)==NC_OK);
        NC_ASSERT(out.count==5 && out.ids[3]==3 && out.ids[4]==4 &&
            !r->count && !r->blocked && !r->skip_pending && !r->skip_counter &&
            !r->seen && r->next_expected==1001 && r->stats.released[NC_RO_DISTANCE]==3);
        for (unsigned row=0;row<3;++row) {
            NC_ASSERT(!r->slots[row].len);
            for (unsigned i=0;i<48;++i) NC_ASSERT(!r->data[row][i]);
        }
        tcp(r,&out,1001,70);
        NC_ASSERT(out.count==6 && out.ids[5]==1001 && !r->count && r->next_expected==1002 &&
            r->stats.held==3 && r->stats.non_tcp==1);
        destroy(r);
    }
}
static void epoch_change_flushes_and_previous_epoch_bypasses(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,3,10);tcp(r,&out,2,20);
    NC_ASSERT(offer(r,&out,2,0,6,100)==NC_OK);
    NC_ASSERT(out.count==4 && out.ids[1]==2 && out.ids[2]==3 && out.ids[3]==0);
    NC_ASSERT(r->epoch==2 && r->next_expected==1 && r->stats.released[NC_RO_EPOCH]==2);
    NC_ASSERT(offer(r,&out,2,3,6,110)==NC_OK && r->count==1);
    NC_ASSERT(offer(r,&out,1,99,6,120)==NC_OK && out.ids[4]==99);
    NC_ASSERT(r->epoch==2 && r->next_expected==1 && r->count==1 && r->stats.late==1);
    destroy(r);
}
static void again_mid_flush_preserves_remaining_and_wipes_released(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_SERVICE,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,4,10);tcp(r,&out,2,20);tcp(r,&out,3,30);
    out.again_call=3;
    NC_ASSERT(nc_rx_reorder_service_end(r,true,100,accept,&out)==NC_AGAIN);
    NC_ASSERT(out.count==2 && out.ids[1]==2 && r->count==2 && r->blocked);
    NC_ASSERT(r->stats.released[NC_RO_SERVICE]==1 && nc_rx_reorder_deadline_ms(r)==UINT64_MAX);
    NC_ASSERT(!r->slots[1].len);
    for (unsigned i=0;i<48;++i) NC_ASSERT(r->data[1][i]==0);
    NC_ASSERT(nc_rx_reorder_resume(r,200,accept,&out)==NC_OK);
    NC_ASSERT(!r->blocked && !r->count && out.count==4 && out.ids[2]==3 && out.ids[3]==4);
    NC_ASSERT(r->stats.released[NC_RO_SERVICE]==3);
    destroy(r);
}
static void accepted_gap_closer_is_not_reoffered_after_successor_again(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,2,10);out.again_call=3;
    tcp(r,&out,1,20);
    NC_ASSERT(out.count==2 && out.ids[1]==1 && r->blocked && r->count==1);
    NC_ASSERT(nc_rx_reorder_resume(r,30,accept,&out)==NC_OK && !r->blocked && !r->count);
    NC_ASSERT(out.count==3 && out.ids[2]==2);destroy(r);
}
static void new_epoch_again_retains_unaccepted_input_for_retry(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,2,10);out.again_call=2;
    NC_ASSERT(offer(r,&out,2,0,6,20)==NC_AGAIN && r->epoch==1 && r->blocked && r->count==1);
    NC_ASSERT(offer(r,&out,2,0,6,30)==NC_OK && r->epoch==2 && !r->count);
    NC_ASSERT(out.count==3 && out.ids[1]==2 && out.ids[2]==0);destroy(r);
}
static void again_direct_input_never_marks_seen(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={.again_call=1};
    NC_ASSERT(offer(r,&out,1,42,17,0)==NC_AGAIN);
    NC_ASSERT(!r->seen && r->next_expected==42 && !r->stats.non_tcp && !out.count);
    NC_ASSERT(offer(r,&out,1,42,17,1)==NC_OK && r->next_expected==43 && r->stats.non_tcp==1);
    destroy(r);
}
static void wipe_on_reset_preserves_totals_and_configuration(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,8,16);output out={0};
    tcp(r,&out,0,0);tcp(r,&out,2,10);tcp(r,&out,3,20);
    NC_ASSERT(r->data[0][0]==0x45 && r->count==2);
    nc_rx_reorder_reset(r);
    const unsigned char *bytes=(const unsigned char *)r->slots;
    for (size_t i=0;i<sizeof r->slots;++i) NC_ASSERT(bytes[i]==0);
    bytes=(const unsigned char *)r->data;
    for (size_t i=0;i<sizeof r->data;++i) NC_ASSERT(bytes[i]==0);
    NC_ASSERT(!r->started && !r->count && !r->blocked && !r->seen && !r->epoch);
    NC_ASSERT(r->stats.held==2 && r->depth==8 && r->distance==16 && r->mode==NC_RX_REORDER_HOLD);
    destroy(r);
}
static void histogram_boundaries_and_counter_saturation(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_SERVICE,0,0);output out={0};
    const uint64_t delays[]={0,49,50,199,200,499,500,999,1000,1999,2000,UINT64_MAX};
    for (unsigned i=0;i<sizeof delays/sizeof delays[0];++i) {
        nc_rx_reorder_reset(r);tcp(r,&out,0,0);tcp(r,&out,2,0);
        NC_ASSERT(nc_rx_reorder_service_end(r,true,delays[i],accept,&out)==NC_OK);
    }
    for (unsigned i=0;i<6;++i) NC_ASSERT(r->stats.hold_us[i]==2);
    r->stats.held=UINT64_MAX;r->stats.released[NC_RO_GAP]=UINT64_MAX;
    r->stats.hold_us[0]=UINT64_MAX;
    nc_rx_reorder_reset(r);tcp(r,&out,0,0);tcp(r,&out,2,1);tcp(r,&out,1,2);
    NC_ASSERT(r->stats.held==UINT64_MAX && r->stats.released[NC_RO_GAP]==UINT64_MAX && r->stats.hold_us[0]==UINT64_MAX);
    destroy(r);
}
static void maximum_counter_never_wraps(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);output out={0};
    tcp(r,&out,UINT64_MAX-2,0);tcp(r,&out,UINT64_MAX,10);tcp(r,&out,UINT64_MAX-1,20);
    NC_ASSERT(out.count==3 && out.ids[2]==UINT64_MAX && !r->count && r->exhausted && r->next_expected==UINT64_MAX);
    tcp(r,&out,UINT64_MAX-3,30);NC_ASSERT(r->stats.late==1 && r->exhausted);
    destroy(r);
}
static void disabled_is_passthrough_without_state_or_output(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_OFF,0,0);output out={0};
    tcp(r,&out,10,0);tcp(r,&out,12,10);tcp(r,&out,11,20);
    NC_ASSERT(out.count==3 && out.ids[0]==10 && out.ids[1]==12 && out.ids[2]==11);
    NC_ASSERT(!r->count && !r->started && !r->stats.held && !r->stats.late);
    char *row=NULL;size_t length=0;FILE *stream=open_memstream(&row,&length);NC_ASSERT(stream);
    nc_rx_reorder_row(stream,r,false,0);nc_rx_reorder_row(stream,r,true,0);
    NC_ASSERT(!fclose(stream) && !length);free(row);destroy(r);
}
static void maximum_diagnostic_rows_are_numeric_and_fit_without_s1_names(void) {
    nc_rx_reorder *r=create(NC_RX_REORDER_HOLD,0,0);
    r->stats=(nc_rx_reorder_stats){.held=UINT64_MAX,.late=UINT64_MAX,.non_tcp=UINT64_MAX,
        .keepalive=UINT64_MAX,.max_depth=UINT64_MAX};
    for (unsigned i=0;i<6;++i) r->stats.released[i]=r->stats.hold_us[i]=UINT64_MAX;
    const char *forbidden[]={" handshakes="," rekeys="," udp_rx_drops="," tun_tx_dropped=",
        " tun_rx_dropped="," udp_rx_drops_ok="," tun_stats_ok="};
    for (unsigned tick=0;tick<2;++tick) {
        char *row=NULL;size_t length=0;FILE *stream=open_memstream(&row,&length);NC_ASSERT(stream);
        nc_rx_reorder_row(stream,r,tick!=0,UINT64_MAX);NC_ASSERT(!fclose(stream));
        NC_ASSERT(length<960 && length && row[length-1]=='\n');
        const char *prefix=tick ? "io_diag_tick_reorder mono_ms=18446744073709551615 " : "io_diag rx_reorder ";
        NC_ASSERT(!strncmp(row,prefix,strlen(prefix)));
        for (unsigned i=0;i<sizeof forbidden/sizeof forbidden[0];++i) NC_ASSERT(!strstr(row,forbidden[i]));
        char *field=row+strlen(prefix);
        while (*field && *field!='\n') {
            NC_ASSERT(!strncmp(field,"ro_",3));char *value=strchr(field,'=');NC_ASSERT(value);
            ++value;NC_ASSERT(*value>='0' && *value<='9');
            while ((*value>='0' && *value<='9') || *value==',') ++value;
            NC_ASSERT(*value==' ' || *value=='\n');field=value+(*value==' ');
        }
        NC_ASSERT(strstr(row,"ro_held=18446744073709551615") && strstr(row,"ro_epoch=18446744073709551615"));
        free(row);
    }
    destroy(r);
}
#define TEST(name) {"rx_reorder",#name,name}
const nc_test_case nc_rx_reorder_tests[]={
    TEST(payloadless_tcp_bypasses_and_closes_seen_counters),
    TEST(adjacent_swap_restores_order),TEST(distances_two_through_eight),
    TEST(missing_packet_service_drain_and_late_bypass),TEST(missing_packet_hold_deadline_is_ceiled_and_oldest),
    TEST(distance_and_depth_pressure_release_in_counter_order),TEST(keepalive_and_non_tcp_close_seen_counters),
    TEST(far_non_tcp_uses_bounded_seen_pressure),TEST(epoch_change_flushes_and_previous_epoch_bypasses),
    TEST(far_bypass_with_empty_buffer_advances_seen_without_blocking),TEST(far_bypass_skip_waits_for_again_mid_flush),
    TEST(again_mid_flush_preserves_remaining_and_wipes_released),TEST(accepted_gap_closer_is_not_reoffered_after_successor_again),
    TEST(new_epoch_again_retains_unaccepted_input_for_retry),TEST(again_direct_input_never_marks_seen),
    TEST(wipe_on_reset_preserves_totals_and_configuration),TEST(histogram_boundaries_and_counter_saturation),
    TEST(maximum_counter_never_wraps),TEST(disabled_is_passthrough_without_state_or_output),
    TEST(maximum_diagnostic_rows_are_numeric_and_fit_without_s1_names),
};
const size_t nc_rx_reorder_test_count=sizeof nc_rx_reorder_tests/sizeof nc_rx_reorder_tests[0];
