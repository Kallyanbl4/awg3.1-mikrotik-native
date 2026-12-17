#include "support.h"
#include "linux_syscalls.h"
#include "../src/linux/io.h"
#include <stdlib.h>
#include <string.h>

extern int nc_test_cli_plan(int argc,char **argv,FILE *err,nc_netplan *out);
extern void nc_test_cli_counter_supported(bool supported);

/* Synthetic fixture scalars only, shared with the existing CLI tests. */
static const char first[]="[Interface]\nPrivateKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    "Address=10.10.31.3/32\nMTU=1280\nListenPort=51820\n"
    "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
    "AllowedIPs=0.0.0.0/0,::/0\nEndpoint=203.0.113.11:51820\n";
static void second_config(char *out,size_t cap,const char *key,const char *address,unsigned mtu,unsigned port) {
    int n=snprintf(out,cap,"[Interface]\nPrivateKey=%sAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address=%s\nMTU=%u\nListenPort=%u\n"
        "[Peer]\nPublicKey=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "AllowedIPs=0.0.0.0/0,::/0\nEndpoint=203.0.113.11:51820\n",key,address,mtu,port);
    NC_ASSERT(n>0 && (size_t)n<cap);
}
static void inputs(const char *second) {
    nc_test_linux_reset();nc_test_config_input((nc_span){(const uint8_t *)first,sizeof first-1});
    nc_test_second_config_input((nc_span){(const uint8_t *)second,strlen(second)});
}
static void execute(char **args,int count,int expected,const char *field,const char *reason) {
    char *out=NULL,*err=NULL;size_t olen=0,elen=0;
    FILE *o=open_memstream(&out,&olen),*e=open_memstream(&err,&elen);NC_ASSERT(o && e);
    NC_ASSERT(nc_cli_execute(count,args,o,e)==expected);NC_ASSERT(!fclose(o) && !fclose(e));
    if (field) { char text[80];int n=snprintf(text,sizeof text,"field=%s ",field);NC_ASSERT(n>0 && (size_t)n<sizeof text && strstr(err,text)); }
    if (reason) NC_ASSERT(strstr(err,reason));
    if (!expected) NC_ASSERT(!strcmp(out,"configuration group valid (no Linux I/O)\n") && !elen);
    NC_ASSERT(!strstr(err,"AQAAAAAAAA") && !strstr(err,"EAAAAAAAAA") && !strstr(out,"PrivateKey"));
    NC_ASSERT(!nc_test_calls("socket") && !nc_test_calls("open-tun") && !nc_test_calls("netlink"));
    NC_ASSERT(!nc_test_open_fds() && !nc_test_parser_live());free(out);free(err);
}
static void same_endpoint_and_one_stdin_are_allowed(void) {
    char second[512];second_config(second,sizeof second,"EA","10.10.32.3/32",1280,0);
    for (unsigned stdin_first=0;stdin_first<2;++stdin_first) {
        inputs(second);
        char *args[]={"nc","--config",stdin_first ? "-" : "synthetic","--config","synthetic-second",
            "--check-config","--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
        execute(args,sizeof args/sizeof args[0],0,NULL,NULL);
        NC_ASSERT(nc_test_calls("open")==2-stdin_first);
    }
}
static void final_invalid_config_prevents_runtime_startup(void) {
    inputs("[Interface]\nPrivateKey=invalid\n");
    char *args[]={"nc","--config","synthetic","--config","synthetic-second",
        "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
    execute(args,sizeof args/sizeof args[0],2,"PrivateKey",NULL);
    NC_ASSERT(nc_test_calls("open")==2);
}
static void group_collisions_and_mtu_fail_before_network(void) {
    const struct { const char *key,*address,*field,*reason;unsigned mtu,port; } cases[]={
        {"EA","10.10.32.3/32","MTU","multi_mismatch",1300,0},
        {"EA","10.10.31.3/32","Address","multi_collision",1280,0},
        {"EA","10.10.32.3/32","ListenPort","multi_collision",1280,51820},
        {"Ag","10.10.32.3/32","PrivateKey","multi_identity_collision",1280,0},
        {"EA","10.10.32.3/24","Address","multi_host_required",1280,0},
        {"EA","10.10.32.3/32,10.10.32.3/32","Address","multi_collision",1280,0}
    };
    for (size_t i=0;i<sizeof cases/sizeof cases[0];++i) {
        char second[512];second_config(second,sizeof second,cases[i].key,cases[i].address,cases[i].mtu,cases[i].port);inputs(second);
        char *args[]={"nc","--config","synthetic","--config","synthetic-second","--check-config",
            "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};
        execute(args,sizeof args/sizeof args[0],2,cases[i].field,cases[i].reason);
        NC_ASSERT(nc_test_calls("open")==2);
    }
}
static void unsupported_group_options_and_duplicate_stdin_precede_config_io(void) {
    const char *tails[][4]={
        {"--tun-writer","udp-thread"},{"--tun-writer","udp-hybrid"},
        {"--tun-writer","udp-adaptive"},{"--tun-writer","udp-packet8"},
        {"--udp-rx-reader","inline"},{"--udp-rx-reader","thread"},
        {"--udp-rx-ring","256"},{"--loop-wait","epoll"},
        {"--print-plan"},{"--check-connect"},
        {"--config-env","NC_TEST_UNREAD"},{"--profile","synthetic"}
    };
    for (size_t i=0;i<sizeof tails/sizeof tails[0];++i) {
        nc_test_linux_reset();char *args[12]={"nc","--config","synthetic","--config","synthetic-second"};int n=5;
        for (size_t j=0;j<4 && tails[i][j];++j) args[n++]=(char *)tails[i][j];
        execute(args,n,2,NULL,NULL);NC_ASSERT(!nc_test_journal_count);
    }
    nc_test_linux_reset();char *stdin_args[]={"nc","--config","-","--config","-","--check-config"};
    execute(stdin_args,sizeof stdin_args/sizeof stdin_args[0],2,"config","stdin_once");NC_ASSERT(!nc_test_journal_count);
}
static void group_hold_auto_and_diagnostics_are_refused_before_config_io(void) {
    const struct { const char *args[3],*field; } cases[]={
        {{"--rx-reorder","hold"},"rx_reorder"},
        {{"--cpu-affinity","auto"},"cpu_affinity"},
        {{"--diag-tcp"},"diag_tcp"},
        {{"--diag-interval-ms","1000"},"diag_interval_ms"},
        {{"--udp-flow-audit","10.22.33.44:5060"},"udp_flow_audit"}
    };
    for (size_t i=0;i<sizeof cases/sizeof cases[0];++i) {
        nc_test_linux_reset();char *args[8]={"nc","--config","synthetic","--config","synthetic-second"};int n=5;
        for (size_t j=0;j<3 && cases[i].args[j];++j) args[n++]=(char *)cases[i].args[j];
        execute(args,n,2,cases[i].field,"multi_unsupported");
        NC_ASSERT(!nc_test_journal_count);
    }
}
static void group_accepts_both_complete_production_flag_sets(void) {
    static const char *common[]={
        "--tun-writer","thread","--udp-sender","thread","--udp-gso","on",
        "--udp-service-diag","off","--udp-syscall","cheap","--clock-source","counter",
        "--tun-writer-resume","8","--tun-writers","2","--udp-connect",
        "--cpu-pin","owner=3","--cpu-pin","writer=0","--cpu-pin","sender=0",
        "--tun-writer-path","packet","--tun-writer-overflow","inline","--tun-writer-idle-inline","1500",
        "--udp-rx-budget","adaptive","--tun-writer-gso-tcp","8","--tun-packet-nohook",
        "--tun-writer-gso-psh","--rx-reorder","service","--tun-writer-gso-busy","50"
    };
    static const char *variants[][7]={
        {"--cpu-pin","writer2=1","--thread-sched","writer2=idle","--tun-writer-idle-busy-tcp","40"},
        {"--cpu-pin","writer2=2","--tun-writer-idle-busy","60","--tun-writer-idle-inline-proto","udp"}
    };
    char second[512];second_config(second,sizeof second,"EA","10.10.32.3/32",1280,0);
    nc_test_cli_counter_supported(true);
    for (size_t mode=0;mode<2;++mode) {
        inputs(second);
        char *args[80]={"nc","--config","synthetic","--config","synthetic-second","--check-config",
            "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};int n=10;
        for (size_t i=0;i<sizeof common/sizeof common[0];++i) args[n++]=(char *)common[i];
        for (size_t i=0;i<7 && variants[mode][i];++i) args[n++]=(char *)variants[mode][i];
        nc_netplan plan={0};char *text=NULL;size_t len=0;FILE *err=open_memstream(&text,&len);NC_ASSERT(err);
        NC_ASSERT(nc_test_cli_plan(n,args,err,&plan)==0 && !fclose(err) && !len);
        free(text);
        NC_ASSERT(plan.tun_writer_mode==NC_TUN_WRITER_THREAD && plan.tun_writers==2 &&
            plan.tun_writer_path==NC_TUN_WRITER_PATH_PACKET && plan.tun_packet_nohook &&
            plan.rx_reorder==NC_RX_REORDER_SERVICE && plan.udp_sender_mode==NC_UDP_SENDER_THREAD &&
            plan.udp_connect && plan.udp_syscall_cheap && plan.udp_gso && plan.clock_counter &&
            plan.disable_udp_service_diagnostics && plan.udp_rx_budget==1 &&
            plan.tun_writer_overflow==NC_TUN_OVERFLOW_INLINE &&
            plan.tun_writer_gso_tcp==8 && plan.tun_writer_gso_psh && plan.tun_writer_gso_busy==50 &&
            plan.tun_writer_idle_inline==1500 && plan.tun_writer_resume==8 &&
            plan.cpu_owner==3 && plan.cpu_writer==0 && plan.cpu_sender==0 && plan.cpu_writer2==mode+1 &&
            plan.sched_writer2_idle==(mode==0) && plan.tun_writer_idle_busy_tcp==(mode==0 ? 40u : 0u) &&
            plan.tun_writer_idle_busy==(mode==1 ? 60u : 0u) &&
            plan.tun_writer_idle_inline_proto==(mode==1 ? NC_TUN_IDLE_INLINE_UDP : NC_TUN_IDLE_INLINE_ANY));
        execute(args,n,0,NULL,NULL);
        NC_ASSERT(nc_test_calls("open")==2);
    }
    nc_test_cli_counter_supported(false);
}
static void group_sender_and_complete_egress_sources_are_allowed(void) {
    char second[512];second_config(second,sizeof second,"EA","10.10.32.3/32",1280,0);
    inputs(second);
    char *args[]={"nc","--config","synthetic","--config","synthetic-second","--check-config",
        "--route","10.10.31.1/32","--router-gateway","172.31.32.1",
        "--udp-sender","thread","--udp-connect","--udp-syscall","cheap","--udp-sender-inline","8",
        "--router-egress-source","10.10.32.3/32","--router-egress-source","10.10.31.3/32"};
    execute(args,sizeof args/sizeof args[0],0,NULL,NULL);
    NC_ASSERT(nc_test_calls("open")==2);
    for (unsigned fault=0;fault<4;++fault) {
        inputs(second);
        args[18]=fault==1 ? "10.10.31.3/32" : fault==2 ? "10.10.32.4/32" : "10.10.32.3/32";
        execute(args,(int)(sizeof args/sizeof args[0])-(fault==0 ? 2 : 0),
            fault==3 ? 0 : 2,fault==3 ? NULL : "netplan",fault==3 ? NULL : "routed_plan");
        NC_ASSERT(nc_test_calls("open")==2);
    }
}
static void tunnel_count_is_bounded_without_io(void) {
    char *args[]={"nc","--config","a","--config","b","--config","c","--config","d","--config","e"};
    for (int count=1;count<=5;++count) {
        nc_test_linux_reset();char *text=NULL;size_t len=0;FILE *err=open_memstream(&text,&len);NC_ASSERT(err);nc_netplan plan={0};
        NC_ASSERT(nc_test_cli_plan(1+2*count,args,err,&plan)==(count<=4 ? 0 : 2));
        NC_ASSERT(!fclose(err) && !nc_test_journal_count);free(text);
    }
}
/* The two measured worker modes (RB4011 priv-w2-3202i-n10o-rxd1-txd1-c2-dc and
 * RB5009 priv-rb5009-4c-rxd2-txd2-c12-s0-dc), unchanged, for two tunnels. */
static void group_accepts_both_worker_production_flag_sets(void) {
    static const char *rb4011[]={
        "--tun-writer","thread","--udp-sender","inline","--udp-gso","on","--udp-service-diag","off",
        "--udp-syscall","cheap","--clock-source","counter","--tun-writer-resume","8","--tun-writers","2",
        "--udp-connect","--cpu-pin","owner=3","--cpu-pin","writer=2","--cpu-pin","writer2=0",
        "--thread-sched","writer2=idle","--thread-nice","owner=-10",
        "--rx-decrypt-workers","1","--cpu-pin","decrypt=2","--rx-decrypt-min-bytes","128",
        "--tx-encrypt-workers","1","--tx-encrypt-spin","256","--tx-encrypt-min-bytes","128",
        "--cpu-pin","encrypt=2","--tun-writer-path","packet","--tun-writer-overflow","inline",
        "--tun-spill-depth","24","--tun-writer-idle-inline","1500","--udp-rx-budget","adaptive",
        "--tun-writer-idle-inline-proto","udp","--tun-packet-nohook","--drop-caps",NULL
    };
    static const char *rb5009[]={
        "--tun-writer","thread","--udp-sender","inline","--udp-gso","on","--udp-service-diag","off",
        "--udp-syscall","cheap","--clock-source","counter","--tun-writer-resume","8","--tun-writers","2",
        "--udp-connect","--rx-decrypt-workers","2","--rx-decrypt-spin","1536",
        "--tx-encrypt-workers","2","--tx-encrypt-spin","0","--tx-encrypt-min-bytes","128",
        "--cpu-pin","owner=3","--cpu-pin","writer=0","--cpu-pin","writer2=1",
        "--cpu-pin","decrypt=2","--cpu-pin","decrypt2=1","--cpu-pin","encrypt=1","--cpu-pin","encrypt2=2",
        "--tun-writer-path","packet","--tun-writer-overflow","inline","--tun-spill-depth","8",
        "--tun-writer-idle-inline","1500","--tun-writer-idle-busy","60","--udp-rx-budget","adaptive",
        "--tun-writer-idle-inline-proto","udp","--tun-writer-gso-tcp","16","--tun-writer-gso-flows","4",
        "--tun-packet-nohook","--tun-writer-gso-psh","--rx-reorder","service","--drop-caps",NULL
    };
    const char *const *modes[]={rb4011,rb5009};
    char second[512];second_config(second,sizeof second,"EA","10.10.32.3/32",1280,0);
    nc_test_cli_counter_supported(true);
    for (size_t mode=0;mode<2;++mode) {
        inputs(second);
        char *args[96]={"nc","--config","synthetic","--config","synthetic-second","--check-config",
            "--route","10.10.31.1/32","--router-gateway","172.31.32.1"};int n=10;
        for (size_t i=0;modes[mode][i];++i) { NC_ASSERT(n<96);args[n++]=(char *)modes[mode][i]; }
        nc_netplan plan={0};char *text=NULL;size_t len=0;FILE *err=open_memstream(&text,&len);NC_ASSERT(err);
        NC_ASSERT(nc_test_cli_plan(n,args,err,&plan)==0 && !fclose(err) && !len);
        free(text);
        NC_ASSERT(plan.rx_decrypt_workers==mode+1 && plan.tx_encrypt_workers==mode+1 &&
            plan.udp_sender_mode==NC_UDP_SENDER_INLINE && plan.udp_gso &&
            plan.rx_reorder==(mode ? NC_RX_REORDER_SERVICE : 0));
        execute(args,n,0,NULL,NULL);
        NC_ASSERT(nc_test_calls("open")==2);
    }
    nc_test_cli_counter_supported(false);
}
const nc_test_case nc_multi_config_tests[]={
    {"multi_config","group_accepts_both_worker_production_flag_sets",group_accepts_both_worker_production_flag_sets},
    {"multi_config","same_endpoint_and_one_stdin_are_allowed",same_endpoint_and_one_stdin_are_allowed},
    {"multi_config","final_invalid_config_prevents_runtime_startup",final_invalid_config_prevents_runtime_startup},
    {"multi_config","group_collisions_and_mtu_fail_before_network",group_collisions_and_mtu_fail_before_network},
    {"multi_config","unsupported_group_options_and_duplicate_stdin_precede_config_io",unsupported_group_options_and_duplicate_stdin_precede_config_io},
    {"multi_config","group_hold_auto_and_diagnostics_are_refused_before_config_io",group_hold_auto_and_diagnostics_are_refused_before_config_io},
    {"multi_config","group_accepts_both_complete_production_flag_sets",group_accepts_both_complete_production_flag_sets},
    {"multi_config","tunnel_count_is_bounded_without_io",tunnel_count_is_bounded_without_io},
    {"multi_config","group_sender_and_complete_egress_sources_are_allowed",group_sender_and_complete_egress_sources_are_allowed}
};
const size_t nc_multi_config_test_count=sizeof nc_multi_config_tests/sizeof nc_multi_config_tests[0];
