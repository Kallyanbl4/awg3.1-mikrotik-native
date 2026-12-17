#include "support.h"
#include "engine_support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include "../src/engine_internal.h"
#include <stdlib.h>
#include <string.h>

extern int nc_test_cli_plan(int argc,char **argv,FILE *err,nc_netplan *out);
extern nc_status nc_test_linux_receive_udp(nc_linux *io,nc_engine *e,nc_time now);

static nc_netplan parse_flags(char **argv,int argc,int expected,const char *reason) {
    nc_test_linux_reset();
    char *message=NULL;size_t length=0;
    FILE *err=open_memstream(&message,&length);NC_ASSERT(err);
    nc_netplan plan={0};
    NC_ASSERT(nc_test_cli_plan(argc,argv,err,&plan)==expected);
    NC_ASSERT(!fclose(err));
    if (reason) NC_ASSERT(strstr(message,reason));
    else NC_ASSERT(!length);
    NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());
    free(message);return plan;
}

static void tcp_diag_flags_default_and_single_flag(void) {
    char *args[]={"nc","--config","synthetic","--diag-tcp"};
    nc_netplan plan=parse_flags(args,3,0,NULL);
    NC_ASSERT(!plan.diag_tcp && !plan.diag_interval_ms);
    plan=parse_flags(args,4,0,NULL);
    NC_ASSERT(plan.diag_tcp && !plan.diag_interval_ms);
}

static void tcp_diag_flags_values_and_order(void) {
    const char *values[]={"1000","10000","60000"};
    const unsigned expected[]={1000,10000,60000};
    for (unsigned value=0;value<3;++value) for (unsigned order=0;order<2;++order) {
        char *args[6]={"nc","--config","synthetic"};
        if (!order) {
            args[3]="--diag-tcp";args[4]="--diag-interval-ms";args[5]=(char *)values[value];
        } else {
            args[3]="--diag-interval-ms";args[4]=(char *)values[value];args[5]="--diag-tcp";
        }
        nc_netplan plan=parse_flags(args,6,0,NULL);
        NC_ASSERT(plan.diag_tcp && plan.diag_interval_ms==expected[value]);
    }
}

static void tcp_diag_flags_reject_invalid_and_dependencies(void) {
    const char *invalid[]={"","0","999","60001","4294967296","99999999999999999999999",
        "-1000","+1000","01000","1000x"," 1000","1000 ","1000\n"};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        char *args[]={"nc","--config","synthetic","--diag-tcp","--diag-interval-ms",(char *)invalid[i]};
        parse_flags(args,6,2,"reason=range");
    }
    char *missing[]={"nc","--config","synthetic","--diag-interval-ms"};
    parse_flags(missing,4,2,"reason=required");
    char *dependency[]={"nc","--config","synthetic","--diag-interval-ms","1000"};
    parse_flags(dependency,5,2,"reason=diag_tcp_required");
    char *duplicate_tcp[]={"nc","--config","synthetic","--diag-tcp","--diag-tcp"};
    parse_flags(duplicate_tcp,5,2,"reason=duplicate");
    char *duplicate_interval[]={"nc","--config","synthetic","--diag-tcp",
        "--diag-interval-ms","1000","--diag-interval-ms","60000"};
    parse_flags(duplicate_interval,8,2,"reason=duplicate");
    char *check_connect[]={"nc","--config","synthetic","--check-connect","--diag-tcp"};
    parse_flags(check_connect,5,2,"reason=incompatible_option");
}

static nc_netplan valid_plan(nc_settings *settings) {
    nc_test_settings(settings);
    return (nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}}};
}

static void tcp_diag_plan_range_and_dependency(void) {
    nc_settings settings;nc_netplan plan=valid_plan(&settings);
    NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_OK);
    plan.diag_tcp=true;NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_OK);
    const unsigned intervals[]={1,999,1000,10000,60000,60001,UINT32_MAX};
    for (unsigned i=0;i<sizeof intervals/sizeof intervals[0];++i) {
        plan.diag_interval_ms=intervals[i];
        bool valid=intervals[i]>=1000 && intervals[i]<=60000;
        plan.diag_tcp=true;
        NC_ASSERT(nc_netplan_validate(&settings,&plan)==(valid ? NC_OK : NC_INVALID));
        plan.diag_tcp=false;
        NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_INVALID);
    }
}

static void tcp_diag_open_copies_only_requested_options(void) {
    for (unsigned enabled=0;enabled<2;++enabled) {
        nc_test_linux_reset();nc_settings settings;nc_netplan plan=valid_plan(&settings);
        plan.diag_tcp=enabled!=0;plan.diag_interval_ms=enabled ? 1000u : 0;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
        NC_ASSERT(io->tunnel.diag_tcp==plan.diag_tcp && io->tunnel.diag_interval_ms==plan.diag_interval_ms);
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}

static int run_diagnostic_log(nc_linux *io,nc_engine *engine,char *log,size_t capacity) {
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture && saved);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engine);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(saved),STDERR_FILENO)>=0 && !fclose(saved));
    rewind(capture);size_t length=fread(log,1,capacity-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));return result;
}

static void tcp_data_packet(uint8_t packet[50],uint32_t seq,bool data) {
    memset(packet,0,50);packet[0]=0x45;packet[3]=data ? 50 : 40;
    packet[8]=64;packet[9]=6;
    memcpy(packet+12,"\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01",8);
    packet[20]=0x12;packet[21]=0x34;packet[23]=80;
    for (unsigned i=0;i<4;++i) packet[24+i]=(uint8_t)(seq>>(24-8*i));
    packet[32]=0x50;packet[33]=0x10;
}

/* The crypto engine and real receive/deliver path run unchanged. Packet
 * fixtures exercise all sequence classes; an ACK and rejected ciphertext
 * must not enter either data counter or service histogram. */
static void enqueue_tcp_arrival_fixture(nc_engine *sender,nc_time now) {
    const uint32_t sequence[]={100,110,130,105,135,145,155};
    for (unsigned i=0;i<7;++i) {
        uint8_t packet[50],bytes[1600];tcp_data_packet(packet,sequence[i],i!=6);
        /* Model a producer service per fixture packet: the handshake has
         * already consumed part of the engine's eight-action turn budget. */
        nc_engine_tick(sender,now);
        nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(sender,(nc_span){packet,i==6 ? 40u : 50u},now)==NC_OK);
        NC_ASSERT(nc_engine_next(sender,now,&wire,&kind)==NC_OK);
        nc_engine_sent(sender,NC_OK,now);nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        if (i==6) {
            bytes[wire.len-1]^=1;
            nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        }
    }
}

static void assert_arrival_classes(const nc_tcp_rx_diag *diag) {
    NC_ASSERT(diag->new_flow==1 && diag->in_order==2 && diag->gap==1 &&
        diag->old==1 && diag->overlap==1);
}

static void tcp_diag_loop_receive_and_disabled_syscalls(void) {
    struct trace {char name[24];int arg;unsigned flags;} baseline[256];
    size_t baseline_count=0,baseline_clocks=0;
    for (unsigned enabled=0;enabled<2;++enabled) {
        nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        nc_settings sender_settings,receiver_settings;nc_engine *sender=NULL,*receiver=NULL;
        nc_time now={1000,1700000000,0};
        nc_test_pair(crypto,&sender_settings,&receiver_settings,&sender,&receiver,now);
        nc_test_exchange(sender,receiver,now);
        nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},
            .router_gateway4={4,{172,31,32,1}},.diag_tcp=enabled!=0};
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&receiver_settings,&plan,&io)==NC_OK);
        enqueue_tcp_arrival_fixture(sender,now);
        size_t first_call=nc_test_journal_count;
        nc_tcp_rx_diag before=io->tunnel.tcp_rx_diag;nc_wg_rx_diag wg_before=io->tunnel.wg_rx_diag;
        char log[65536];
        nc_test_poll_script(1,NULL);NC_ASSERT(!run_diagnostic_log(io,receiver,log,sizeof log));
        NC_ASSERT(nc_test_tun_writes()==7 && io->tunnel.engine_rx_rejects==1 && !strstr(log,"io_diag_tick"));
        if (!enabled) {
            NC_ASSERT(!memcmp(&before,&io->tunnel.tcp_rx_diag,sizeof before) && !strstr(log,"io_diag tcp_diag"));
            NC_ASSERT(!memcmp(&wg_before,&io->tunnel.wg_rx_diag,sizeof wg_before) && !strstr(log," wg_"));
            for (size_t i=first_call;i<nc_test_journal_count;++i) {
                const nc_test_call *call=&nc_test_journal[i];
                if (!strcmp(call->name,"diag_clock_gettime")) {++baseline_clocks;continue;}
                NC_ASSERT(baseline_count<sizeof baseline/sizeof baseline[0]);
                memcpy(baseline[baseline_count].name,call->name,sizeof baseline[baseline_count].name);
                baseline[baseline_count].arg=call->arg;baseline[baseline_count].flags=call->flags;
                ++baseline_count;
            }
        } else {
            assert_arrival_classes(&io->tunnel.tcp_rx_diag);
            NC_ASSERT(strstr(log,"io_diag tcp_diag") && strstr(log,"order=2,1,1,1,1") &&
                strstr(log,"rx=0,0,0,1,0,0"));
            NC_ASSERT(io->tunnel.wg_rx_diag.in_order==6 && !io->tunnel.wg_rx_diag.ahead && !io->tunnel.wg_rx_diag.late);
            NC_ASSERT(strstr(log," wg_in=6 wg_ahead=0 wg_late=0"));
            size_t clocks=0,position=0;
            for (size_t i=first_call;i<nc_test_journal_count;++i) {
                const nc_test_call *call=&nc_test_journal[i];
                if (!strcmp(call->name,"diag_clock_gettime")) {++clocks;continue;}
                NC_ASSERT(position<baseline_count && !strcmp(baseline[position].name,call->name) &&
                    baseline[position].arg==call->arg && baseline[position].flags==call->flags);
                ++position;
            }
            NC_ASSERT(position==baseline_count && clocks==baseline_clocks+io->tunnel.wg_rx_diag.service);
        }
        nc_linux_close(io);nc_engine_free(sender);nc_engine_free(receiver);nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
    }
}

static void tcp_diag_loop_retry_does_not_repeat_arrival(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings sender_settings,receiver_settings;nc_engine *sender=NULL,*receiver=NULL;
    nc_time now={1000,1700000000,0};
    nc_test_pair(crypto,&sender_settings,&receiver_settings,&sender,&receiver,now);
    nc_test_exchange(sender,receiver,now);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},
        .router_gateway4={4,{172,31,32,1}},.diag_tcp=true};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&receiver_settings,&plan,&io)==NC_OK);
    enqueue_tcp_arrival_fixture(sender,now);char log[65536];
    nc_test_syscall_fail("write",EAGAIN,1);nc_test_poll_script(2,NULL);
    NC_ASSERT(!run_diagnostic_log(io,receiver,log,sizeof log));
    assert_arrival_classes(&io->tunnel.tcp_rx_diag);
    NC_ASSERT(nc_test_tun_writes()==8 && io->tun_write_again==1 && io->tunnel.engine_rx_rejects==1);
    NC_ASSERT(io->tunnel.wg_rx_diag.in_order==6 && !io->tunnel.wg_rx_diag.ahead && !io->tunnel.wg_rx_diag.late);
    NC_ASSERT(io->tunnel.tcp_rx_diag.service_hist[0]==1 && io->tunnel.tcp_rx_diag.service_hist[3]==1);
    for (unsigned i=0;i<6;++i) if (i!=0 && i!=3) NC_ASSERT(!io->tunnel.tcp_rx_diag.service_hist[i]);
    nc_linux_close(io);nc_engine_free(sender);nc_engine_free(receiver);nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
}

/* Real encrypted transports are delivered out of counter order through the
 * production receive service. The keepalive also overtakes the late TCP IP. */
static void tcp_diag_loop_wireguard_reordering_and_keepalive(void) {
    for (unsigned separate=0;separate<2;++separate) {
        nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        nc_settings sender_settings,receiver_settings;nc_engine *sender=NULL,*receiver=NULL;
        nc_time now={1000,1700000000,0};
        nc_test_pair(crypto,&sender_settings,&receiver_settings,&sender,&receiver,now);
        nc_test_exchange(sender,receiver,now);
        nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},
            .router_gateway4={4,{172,31,32,1}},.diag_tcp=true,
            .disable_udp_service_diagnostics=true};
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&receiver_settings,&plan,&io)==NC_OK);
        uint8_t bytes[4][1600];size_t lengths[4];
        for (unsigned i=0;i<4;++i) {
            nc_engine_tick(sender,now);
            if (i<3) {
                uint8_t packet[50];tcp_data_packet(packet,100+10*i,true);
                NC_ASSERT(nc_engine_enqueue(sender,(nc_span){packet,sizeof packet},now)==NC_OK);
            } else sender->want_keepalive=true;
            nc_buf wire={bytes[i],sizeof bytes[i],0};nc_kind kind;
            NC_ASSERT(nc_engine_next(sender,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
            lengths[i]=wire.len;nc_engine_sent(sender,NC_OK,now);
        }
        nc_test_rx((nc_span){bytes[0],lengths[0]},nc_test_source,0);
        nc_test_rx((nc_span){bytes[2],lengths[2]},nc_test_source,0);
        nc_test_rx((nc_span){bytes[3],lengths[3]},nc_test_source,0);
        if (!separate) nc_test_rx((nc_span){bytes[1],lengths[1]},nc_test_source,0);
        nc_test_diag_clock(1000000,0);
        size_t first_call=nc_test_journal_count;
        NC_ASSERT(nc_test_linux_receive_udp(io,receiver,now)==NC_OK);
        if (separate) {
            NC_ASSERT(io->tunnel.wg_rx_diag.ahead==1 && !io->tunnel.wg_rx_diag.late && io->tunnel.wg_rx_diag.keepalive==1);
            nc_test_rx((nc_span){bytes[1],lengths[1]},nc_test_source,0);
            nc_test_diag_clock(1250000,0);
            NC_ASSERT(nc_test_linux_receive_udp(io,receiver,now)==NC_OK);
        }
        const nc_wg_rx_diag *wg=&io->tunnel.wg_rx_diag;
        NC_ASSERT(wg->in_order==1 && wg->ahead==1 && wg->late==1 && wg->keepalive==1);
        NC_ASSERT(wg->late_tcp==1 && wg->late_tcp_old==1 && !wg->epochs);
        NC_ASSERT(wg->dist[1]==1 && wg->delay[separate ? 2 : 0]==1);
        NC_ASSERT(wg->same==(separate ? 0u : 1u) && wg->service==1+separate);
        NC_ASSERT(io->tunnel.tcp_rx_diag.new_flow==1 && io->tunnel.tcp_rx_diag.gap==1 && io->tunnel.tcp_rx_diag.old==1);
        NC_ASSERT(nc_test_tun_writes()==3 && !io->tunnel.engine_rx_rejects);
        size_t clocks=0;
        for (size_t i=first_call;i<nc_test_journal_count;++i)
            if (!strcmp(nc_test_journal[i].name,"diag_clock_gettime")) ++clocks;
        NC_ASSERT(clocks==wg->service);
        nc_linux_close(io);nc_engine_free(sender);nc_engine_free(receiver);nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
    }
}

static bool interval_enabled;
static void tcp_diag_interval_poll(unsigned turn) {
    if (turn>5) return;
    const nc_test_call *call=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(!strcmp(call->name,"poll"));
    if (turn==2 || turn==4) NC_ASSERT(call->arg==(interval_enabled ? 1 : 1000));
    const uint64_t targets[]={1999,2000,2999,3000,5500};
    uint64_t target=targets[turn-1],advance=call->arg>0 ? (unsigned)call->arg : 1;
    nc_test_clock((nc_time){target-advance,1700000000+target/1000,(uint32_t)(target%1000)*1000000});
}

static void tcp_diag_loop_timer_deadlines_and_cumulative_ticks(void) {
    for (unsigned enabled=0;enabled<2;++enabled) {
        nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        nc_settings settings;nc_engine *engine=nc_test_empty(crypto,&settings,(nc_time){1000,1700000000,0});
        engine->active=engine->gate=false;
        engine->start_due=engine->retry_due=engine->work_due=engine->response_due=engine->new_due=NC_NEVER;
        engine->keepalive_due=engine->persistent_due=NC_NEVER;engine->want_keepalive=false;
        nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
            .router_gateway4={4,{172,31,32,1}},.diag_tcp=enabled!=0,.diag_interval_ms=enabled ? 1000u : 0};
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK);
        io->tunnel.tcp_rx_diag.in_order=23;io->tunnel.tcp_rx_diag.new_flow=7;
        interval_enabled=enabled!=0;char log[65536];nc_test_poll_script(5,tcp_diag_interval_poll);
        NC_ASSERT(!run_diagnostic_log(io,engine,log,sizeof log));
        if (!enabled) NC_ASSERT(!strstr(log,"io_diag_tick") && !strstr(log,"io_diag tcp_diag") && !strstr(log," wg_"));
        else {
            const uint64_t times[]={2000,3000,5500};const char *line=log;
            for (unsigned i=0;i<3;++i) {
                line=strstr(line,"io_diag_tick ");NC_ASSERT(line);
                char expected[80];NC_ASSERT(snprintf(expected,sizeof expected,
                    "io_diag_tick mono_ms=%llu real_ms=%llu",(unsigned long long)times[i],
                    (unsigned long long)(UINT64_C(1700000000000)+times[i]))>0);
                NC_ASSERT(!strncmp(line,expected,strlen(expected)));
                const char *end=strchr(line,'\n');NC_ASSERT(end && (size_t)(end-line)<960);
                const char *order=strstr(line,"order=23,0,0,0,7");NC_ASSERT(order && order<end);line=end+1;
            }
            NC_ASSERT(!strstr(line,"io_diag_tick "));
        }
        nc_linux_close(io);nc_engine_free(engine);nc_crypto_free(crypto);NC_ASSERT(!nc_test_open_fds());
    }
}

const nc_test_case nc_tcp_diag_flags_tests[]={
    {"tcp_diag_flags","default_and_single_flag",tcp_diag_flags_default_and_single_flag},
    {"tcp_diag_flags","values_and_order",tcp_diag_flags_values_and_order},
    {"tcp_diag_flags","invalid_and_dependencies",tcp_diag_flags_reject_invalid_and_dependencies},
    {"tcp_diag_flags","plan_validation",tcp_diag_plan_range_and_dependency},
    {"tcp_diag_flags","runtime_options",tcp_diag_open_copies_only_requested_options},
    {"tcp_diag_flags","loop_receive_and_disabled_syscalls",tcp_diag_loop_receive_and_disabled_syscalls},
    {"tcp_diag_flags","loop_retry_does_not_repeat_arrival",tcp_diag_loop_retry_does_not_repeat_arrival},
    {"tcp_diag_flags","loop_wireguard_reordering_and_keepalive",tcp_diag_loop_wireguard_reordering_and_keepalive},
    {"tcp_diag_flags","loop_timer_deadlines_and_cumulative_ticks",tcp_diag_loop_timer_deadlines_and_cumulative_ticks},
};
const size_t nc_tcp_diag_flags_test_count=sizeof nc_tcp_diag_flags_tests/sizeof nc_tcp_diag_flags_tests[0];
