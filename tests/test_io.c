#include "engine_support.h"
#include "fixtures.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include "../src/wg/core.h"
#include "../src/engine_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <ctype.h>
#include <dirent.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/ioctl.h>
/* Pipeline cold reports have two owner-disjoint roles and separate first/
 * steady stage lines. Preserve ordinary fixture bounds, and retain every
 * diagnostic field plus the existing EOF/truncation assertion when enabled. */
#ifdef NC_PIPELINE_PROFILE
#define NC_TEST_LOOP_LOG_CAP(ordinary) 65536
#else
#define NC_TEST_LOOP_LOG_CAP(ordinary) ordinary
#endif
/* Reuse complete existing packet fixtures in both service modes. Override only
 * in the parity case; all ordinary tests keep their own explicit plan. */
static bool parity_service_off;
static bool parity_split;
static bool parity_epoll;
static unsigned clock_calls(clockid_t clock) {
    unsigned count=0;
    for (size_t i=0;i<nc_test_journal_count;++i)
        if (!strcmp(nc_test_journal[i].name,"clock_gettime") && nc_test_journal[i].arg==clock) ++count;
    return count;
}
static void clock_tick_cadence_carry_and_wall_step(void) {
    nc_test_linux_reset(); nc_clock_cache cache={0}; nc_time now={0};
    nc_test_clock_timespec((struct timespec){100,950000001},(struct timespec){1700000000,980000002});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==100950 &&
        now.unix_sec==1700000000 && now.unix_nsec==980000002);
    NC_ASSERT(clock_calls(CLOCK_MONOTONIC)==1 && clock_calls(CLOCK_REALTIME)==1);
    nc_test_clock_timespec((struct timespec){101,10000000},(struct timespec){42,0});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.mono_ms==101010 &&
        now.unix_sec==1700000001 && now.unix_nsec==40000001);
    NC_ASSERT(clock_calls(CLOCK_MONOTONIC)==2 && clock_calls(CLOCK_REALTIME)==1);
    nc_time previous=now;
    nc_test_clock_timespec((struct timespec){101,950000000},(struct timespec){42,0});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==1700000001 && now.unix_nsec==980000001);
    NC_ASSERT(now.unix_sec>previous.unix_sec || (now.unix_sec==previous.unix_sec && now.unix_nsec>=previous.unix_nsec));
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_nsec==980000001);
    NC_ASSERT(clock_calls(CLOCK_MONOTONIC)==4 && clock_calls(CLOCK_REALTIME)==1);
    nc_test_clock_timespec((struct timespec){101,950000001},(struct timespec){1699999990,123});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==1699999990 && now.unix_nsec==123);
    NC_ASSERT(clock_calls(CLOCK_MONOTONIC)==5 && clock_calls(CLOCK_REALTIME)==2);
    nc_test_clock_timespec((struct timespec){102,950000000},(struct timespec){42,0});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==1699999991 && now.unix_nsec==122);
    NC_ASSERT(clock_calls(CLOCK_MONOTONIC)==6 && clock_calls(CLOCK_REALTIME)==2 && now.unix_nsec<1000000000);
    nc_test_clock_timespec((struct timespec){104,0},(struct timespec){1700000100,7});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==1700000100 && now.unix_nsec==7);
    NC_ASSERT(clock_calls(CLOCK_MONOTONIC)==7 && clock_calls(CLOCK_REALTIME)==3);
}
static void clock_tick_failures_are_transactional(void) {
    for (unsigned initialized=0;initialized<2;++initialized) for (unsigned failed=1;failed<=2;++failed) {
        nc_test_linux_reset(); nc_clock_cache cache={0}; nc_time now={7,8,9};
        if (initialized) NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK);
        nc_clock_cache saved=cache; nc_time before=now;
        nc_test_clock((nc_time){2000,1700000010,11}); nc_test_syscall_fail("clock_gettime",EIO,failed);
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_SYS && errno==EIO);
        NC_ASSERT(!memcmp(&cache,&saved,sizeof cache) && now.mono_ms==before.mono_ms &&
            now.unix_sec==before.unix_sec && now.unix_nsec==before.unix_nsec);
        nc_test_syscall_fail(NULL,0,0);
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==1700000010 && now.unix_nsec==11);
    }
    nc_test_linux_reset(); nc_clock_cache cache={0}; nc_time now={0};
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK); nc_clock_cache saved=cache;
    nc_test_clock((nc_time){1500,1,0}); nc_test_syscall_fail("clock_gettime",EIO,1);
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_SYS && !memcmp(&cache,&saved,sizeof cache) && now.mono_ms==1000);
    unsigned calls=nc_test_calls("clock_gettime");
    NC_ASSERT(nc_clock_tick(NULL,&now)==NC_INVALID && nc_clock_tick(&cache,NULL)==NC_INVALID &&
        nc_test_calls("clock_gettime")==calls);
}
static void clock_tick_rejects_ranges_and_monotonic_rollback(void) {
    const struct timespec invalid[]={ {-1,0},{1,-1},{1,1000000000},
        {(time_t)((UINT64_MAX-1000)/1000+1),0} };
    for (unsigned real=0;real<2;++real) for (unsigned i=0;i<(real ? 3u : 4u);++i) {
        nc_test_linux_reset(); nc_clock_cache cache={0}; nc_time now={7,8,9};
        nc_test_clock_timespec(real ? (struct timespec){1,0} : invalid[i],real ? invalid[i] : (struct timespec){1,0});
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_SYS && !cache.valid && now.mono_ms==7 && now.unix_sec==8 && now.unix_nsec==9);
    }
    nc_test_linux_reset(); nc_clock_cache cache={0}; nc_time now={0};
    nc_test_clock_timespec((struct timespec){100,500000001},(struct timespec){1,999999999});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK); nc_clock_cache saved=cache;
    const struct timespec backwards[]={{99,999999999},{100,500000000}};
    for (unsigned i=0;i<2;++i) {
        nc_test_clock_timespec(backwards[i],(struct timespec){1,0});
        NC_ASSERT(nc_clock_tick(&cache,&now)==NC_SYS && !memcmp(&cache,&saved,sizeof cache) && now.unix_nsec==999999999);
    }
    nc_test_clock_timespec((struct timespec){100,500000002},(struct timespec){1,0});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==2 && !now.unix_nsec);
}
static void clock_tick_preserves_tai64n_precision_and_initiations(void) {
    nc_test_linux_reset(); nc_clock_cache cache={0}; nc_time now;
    uint8_t before[12],after[12];
    nc_test_clock_timespec((struct timespec){100,999999999},(struct timespec){1700000000,0xffffff});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && nc_core_timestamp(now,before)==NC_OK);
    NC_ASSERT(!before[8] && !before[9] && !before[10] && !before[11]);
    nc_test_clock_timespec((struct timespec){101,0},(struct timespec){1,0});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_nsec==0x1000000 && nc_core_timestamp(now,after)==NC_OK);
    NC_ASSERT(!memcmp(before,after,8) && after[8]==1 && !after[9] && !after[10] && !after[11] && memcmp(before,after,12)<0);
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && nc_core_timestamp(now,before)==NC_OK && !memcmp(before,after,12));
    nc_crypto *c=NULL; nc_wg *a=NULL,*b=NULL; nc_wg_fixture fa,fb;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_test_wg_fixture(c,false,false,&fa); nc_test_wg_fixture(c,false,true,&fb);
    NC_ASSERT(nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&a)==NC_OK && nc_wg_new(c,fb.sk,fb.server_pk,fb.psk,&b)==NC_OK);
    uint8_t bytes[148]; nc_buf wire={bytes,sizeof bytes,0};
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&wire)==NC_OK &&
        nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,wire.len},nc_test_source,now,false,false)==NC_OK);
    NC_ASSERT(!memcmp(b->greatest_timestamp,after,12));
    nc_test_clock_timespec((struct timespec){101,25000001},(struct timespec){1,0});
    NC_ASSERT(nc_clock_tick(&cache,&now)==NC_OK && now.unix_sec==1700000000 && now.unix_nsec==41777217);
    NC_ASSERT(nc_core_timestamp(now,before)==NC_OK && memcmp(after,before,12)<0);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&wire)==NC_OK &&
        nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,wire.len},nc_test_source,now,false,false)==NC_OK);
    NC_ASSERT(!memcmp(b->greatest_timestamp,before,12) && clock_calls(CLOCK_REALTIME)==1);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(!nc_test_crypto_live());
}
/* The split receive fixture must scatter through both iovecs and calculate
 * truncation from their combined capacity, or production overflow tests can
 * silently validate a different kernel contract. Guards catch either overrun. */
static void receive_fixture_scatter_preserves_capacity_and_guards(void) {
    const size_t lengths[]={0,1,2048,2049,65507,65536,65536};
    for (unsigned single=0;single<2;++single) for (unsigned c=0;c<7;++c) {
        nc_test_linux_reset();
        int fd=nc_test_socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP); NC_ASSERT(fd>=0);
        uint8_t source[65536],head[2050],tail[63490];
        for (size_t i=0;i<sizeof source;++i) source[i]=(uint8_t)(i%251+1);
        memset(head,0xa5,sizeof head); memset(tail,0xa5,sizeof tail);
        size_t tail_cap=c==6 ? 63487 : 63488,capacity=2048+tail_cap;
        nc_test_rx((nc_span){source,lengths[c]},nc_test_source,0);
        struct sockaddr_in from={0}; nc_udp_control control={0};
        struct iovec vectors[2]={{head+1,2048},{tail+1,tail_cap}};
        struct mmsghdr message={.msg_hdr={.msg_name=&from,.msg_namelen=sizeof from,
            .msg_iov=vectors,.msg_iovlen=2,.msg_control=control.bytes,.msg_controllen=sizeof control.bytes}};
        size_t want=lengths[c]<capacity ? lengths[c] : capacity;
        if (single) {
            ssize_t n=nc_test_recvmsg(fd,&message.msg_hdr,MSG_DONTWAIT);
            NC_ASSERT(n>=0 && (size_t)n==want);
        } else {
            NC_ASSERT(nc_test_recvmmsg(fd,&message,1,MSG_DONTWAIT,NULL)==1 && message.msg_len==want);
        }
        size_t head_used=want<2048 ? want : 2048,tail_used=want-head_used;
        NC_ASSERT(!memcmp(head+1,source,head_used) && !memcmp(tail+1,source+head_used,tail_used));
        for (size_t i=head_used+1;i<sizeof head;++i) NC_ASSERT(head[i]==0xa5);
        for (size_t i=tail_used+1;i<sizeof tail;++i) NC_ASSERT(tail[i]==0xa5);
        NC_ASSERT(head[0]==0xa5 && tail[0]==0xa5 && message.msg_hdr.msg_namelen==sizeof from);
        NC_ASSERT(from.sin_family==AF_INET && ntohs(from.sin_port)==nc_test_source.port);
        NC_ASSERT(!memcmp(&from.sin_addr,nc_test_source.ipv4,4));
        NC_ASSERT(message.msg_hdr.msg_flags==(lengths[c]>capacity ? MSG_TRUNC : 0) && !nc_test_rx_available());
        NC_ASSERT(nc_test_close(fd)==0 && !nc_test_open_fds());
    }
}
static nc_status parity_open(const nc_settings *s,const nc_netplan *p,nc_linux **out) {
    nc_netplan copy=*p;
    if (parity_service_off) copy.disable_udp_service_diagnostics=true;
    if (parity_split) copy.udp_rx_layout=NC_UDP_RX_SPLIT2K;
    if (parity_epoll) copy.loop_wait_mode=NC_LOOP_WAIT_EPOLL;
    return nc_linux_open(s,&copy,out);
}
#define nc_linux_open parity_open
static void settings(nc_settings *s,nc_netplan *p) {
    nc_test_settings(s); s->listen_port=0;
    *p=(nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}}};
}
static nc_linux *opened(nc_settings *s) {
    nc_netplan p; settings(s,&p); nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open(s,&p,&io)==NC_OK && io); return io;
}
/* Removing runtime accounting, confusing protocol rejects with I/O failures,
 * or treating failed/short readback as a measured zero must fail these tests. */
static int run_log(nc_linux *io,nc_engine *e,char *log,size_t cap) {
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && saved);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,e);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
    rewind(capture); size_t n=fread(log,1,cap-1,capture); log[n]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0); return result;
}
static uint64_t diagnostic(const char *log,const char *key) {
    char field[80]; NC_ASSERT(snprintf(field,sizeof field,"%s=",key)>0);
    const char *p=strstr(log,field); NC_ASSERT(p && (p==log || p[-1]==' ' || p[-1]=='\n'));
    p+=strlen(key); NC_ASSERT(*p=='='); ++p; NC_ASSERT(isdigit((unsigned char)*p));
    uint64_t n=0;
    do { unsigned d=(unsigned)(*p-'0'); NC_ASSERT(n<=(UINT64_MAX-d)/10); n=n*10+d; ++p; } while (isdigit((unsigned char)*p));
    NC_ASSERT(*p==' ' || *p=='\n'); return n;
}
static void close_log(nc_linux *io,char *log,size_t cap) {
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && saved);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
    nc_linux_close(io);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
    rewind(capture); size_t n=fread(log,1,cap-1,capture); log[n]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0);
}
/* Missing the final query, reading a foreign link, or querying before route
 * rollback must fail these tests. Values are independent kernel fixtures. */
static const uint64_t tun_snapshot_values[8]={4294967297ULL,4294967298ULL,4294967299ULL,
    4294967300ULL,4294967301ULL,4294967302ULL,4294967303ULL,UINT64_MAX};
static const char *const tun_snapshot_keys[8]={"tun_rx_packets","tun_tx_packets","tun_rx_bytes","tun_tx_bytes",
    "tun_rx_errors","tun_tx_errors","tun_rx_dropped","tun_tx_dropped"};
/* A missing attribute or unverified kernel application must fail real startup,
 * before creating routes. The fake changes device state only after its ACK. */
static void own_tun_txqlen1024_applied_and_read_before_routes(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    unsigned queue_attrs=0,readbacks=0; uint32_t queue=0,mtu=0; size_t link=0,ack=0,readback=0,first_route=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWLINK) {
            link=i; const struct nlmsghdr *h=(const void *)r->data; const struct ifinfomsg *m=NLMSG_DATA(h);
            NC_ASSERT(m->ifi_index==7 && m->ifi_flags==IFF_UP && m->ifi_change==IFF_UP && r->flags==(NLM_F_REQUEST|NLM_F_ACK));
            int left=IFLA_PAYLOAD(h);
            for (const struct rtattr *a=IFLA_RTA(m);RTA_OK(a,left);a=RTA_NEXT(a,left)) {
                if (a->rta_type==IFLA_TXQLEN) { ++queue_attrs; NC_ASSERT(RTA_PAYLOAD(a)==4); memcpy(&queue,RTA_DATA(a),4); }
                if (a->rta_type==IFLA_MTU) { NC_ASSERT(RTA_PAYLOAD(a)==4); memcpy(&mtu,RTA_DATA(a),4); }
            }
            NC_ASSERT(!left);
        }
        if (!strcmp(r->name,"link-ack")) ack=i;
        if (!strcmp(r->name,"ioctl") && r->flags==SIOCGIFTXQLEN) {
            readback=i; ++readbacks; NC_ASSERT(r->fd==io->udp && !strcmp((const char *)r->data,"ncawg0") && r->arg==1024);
        }
        if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWROUTE && !first_route) first_route=i;
    }
    NC_ASSERT(queue_attrs==1 && queue==1024 && mtu==s.mtu);
    NC_ASSERT(link<ack && ack<readback && readbacks==1 && readback<first_route && !nc_test_tun_writes());
    char log[NC_TEST_LOOP_LOG_CAP(2048)]; close_log(io,log,sizeof log);
    NC_ASSERT(diagnostic(log,"tun_txqlen_ok")==1 && diagnostic(log,"tun_txqlen")==1024 && !nc_test_open_fds());
}
static void tun_txqlen_mismatch_or_ioctl_failure_aborts_before_routes(void) {
    const struct { int value,error; } cases[]={{500,0},{-1,0},{0,0},{1025,0},{1024,EIO}};
    for (size_t i=0;i<sizeof cases/sizeof cases[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL;
        nc_test_txqlen_readback(cases[i].value,cases[i].error);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
        unsigned readbacks=0;
        for (size_t j=0;j<nc_test_journal_count;++j) {
            const nc_test_call *r=&nc_test_journal[j];
            if (!strcmp(r->name,"ioctl") && r->flags==SIOCGIFTXQLEN) { ++readbacks; NC_ASSERT(!strcmp((const char *)r->data,"ncawg0")); }
            if (!strcmp(r->name,"netlink")) NC_ASSERT(r->arg!=RTM_NEWROUTE && r->arg!=RTM_DELROUTE);
            NC_ASSERT(strcmp(r->name,"tun-read") && strcmp(r->name,"tun-write") && strcmp(r->name,"sendto"));
        }
        NC_ASSERT(readbacks==1 && !nc_test_calls("tun-attach"));
    }
}
static void tun_txqlen_link_ack_failure_skips_readback_and_routes(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL; nc_test_ack_at(2,2);
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        NC_ASSERT(strcmp(r->name,"ioctl") || r->flags!=SIOCGIFTXQLEN);
        if (!strcmp(r->name,"netlink")) NC_ASSERT(r->arg!=RTM_NEWROUTE && r->arg!=RTM_DELROUTE);
    }
    NC_ASSERT(!nc_test_tun_writes() && !nc_test_calls("tun-read") && !nc_test_calls("tun-attach"));
}
static void own_tun_snapshot_is_final_correlated_numeric_and_64bit(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    int nl=io->nl,tun=io->tun; unsigned sockets=nc_test_calls("socket");
    nc_test_link_reply(NC_TEST_LINK_OK,tun_snapshot_values,731); char log[NC_TEST_LOOP_LOG_CAP(2048)]; close_log(io,log,sizeof log);
    size_t last_delete=0,query=0,nl_closed=0,tun_closed=0; unsigned gets=0,deletes=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"netlink") && r->arg==RTM_DELROUTE) { last_delete=i; ++deletes; }
        if (!strcmp(r->name,"netlink") && r->arg==RTM_GETLINK) { query=i; ++gets; NC_ASSERT(r->fd==nl && r->oif==7 && r->flags==NLM_F_REQUEST); }
        if (!strcmp(r->name,"close") && r->fd==nl) nl_closed=i;
        if (!strcmp(r->name,"close") && r->fd==tun) tun_closed=i;
    }
    NC_ASSERT(gets==1 && deletes==2 && query>last_delete && nl_closed>query && tun_closed>query);
    for (size_t i=query+1;i<nc_test_journal_count;++i) NC_ASSERT(strcmp(nc_test_journal[i].name,"netlink"));
    NC_ASSERT(nc_test_calls("socket")==sockets && !nc_test_open_fds());
    NC_ASSERT(!strcmp(log,"io_diag tun_stats_ok=1 tun_rx_packets=4294967297 tun_tx_packets=4294967298"
        " tun_rx_bytes=4294967299 tun_tx_bytes=4294967300 tun_rx_errors=4294967301 tun_tx_errors=4294967302"
        " tun_rx_dropped=4294967303 tun_tx_dropped=18446744073709551615 tun_txqlen_ok=1 tun_txqlen=731\n"));
}
static void own_tun_zero_stats_and_optional_attributes_are_independent(void) {
    const struct { unsigned mode,stats_ok,txqlen_ok; } cases[]={
        {NC_TEST_LINK_OK,1,1},{NC_TEST_LINK_NO_STATS,0,1},{NC_TEST_LINK_SHORT_STATS,0,1},
        {NC_TEST_LINK_DUP_STATS,0,1},{NC_TEST_LINK_NO_TXQLEN,1,0},
        {NC_TEST_LINK_SHORT_TXQLEN,1,0},{NC_TEST_LINK_DUP_TXQLEN,1,0}};
    uint64_t zeros[8]={0};
    for (size_t i=0;i<sizeof cases/sizeof cases[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); char log[NC_TEST_LOOP_LOG_CAP(2048)];
        nc_test_link_reply(cases[i].mode,i ? tun_snapshot_values : zeros,0); close_log(io,log,sizeof log);
        NC_ASSERT(diagnostic(log,"tun_stats_ok")==cases[i].stats_ok && diagnostic(log,"tun_txqlen_ok")==cases[i].txqlen_ok);
        NC_ASSERT(diagnostic(log,"tun_txqlen")==0);
        for (unsigned field=0;field<8;++field) NC_ASSERT(diagnostic(log,tun_snapshot_keys[field])==(i && cases[i].stats_ok ? tun_snapshot_values[field] : 0));
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void own_tun_untrusted_or_incomplete_reply_is_unknown_not_zero(void) {
    const unsigned modes[]={NC_TEST_LINK_WRONG_SENDER,NC_TEST_LINK_WRONG_SEQ,NC_TEST_LINK_WRONG_PORT,
        NC_TEST_LINK_WRONG_INDEX,NC_TEST_LINK_WRONG_NAME,NC_TEST_LINK_TRUNCATED,NC_TEST_LINK_OVERSIZED,
        NC_TEST_LINK_BAD_LENGTH,NC_TEST_LINK_BAD_ATTR,NC_TEST_LINK_ERROR,NC_TEST_LINK_WRONG_FAMILY,
        NC_TEST_LINK_TRAILING,NC_TEST_LINK_WRONG_TYPE,NC_TEST_LINK_DUP_NAME,NC_TEST_LINK_SHORT_INFO,NC_TEST_LINK_NO_NAME};
    for (size_t i=0;i<sizeof modes/sizeof modes[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); char log[NC_TEST_LOOP_LOG_CAP(2048)];
        nc_test_link_reply(modes[i],tun_snapshot_values,731); close_log(io,log,sizeof log);
        NC_ASSERT(diagnostic(log,"tun_stats_ok")==0 && diagnostic(log,"tun_txqlen_ok")==0 && diagnostic(log,"tun_txqlen")==0);
        for (unsigned field=0;field<8;++field) NC_ASSERT(!diagnostic(log,tun_snapshot_keys[field]));
        NC_ASSERT(nc_test_calls("link-recv")<=8 && !nc_test_open_fds());
    }
}
static void unknown_link_snapshot(unsigned mode) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); char log[NC_TEST_LOOP_LOG_CAP(2048)];
    nc_test_link_reply(mode,tun_snapshot_values,731); close_log(io,log,sizeof log);
    NC_ASSERT(!diagnostic(log,"tun_stats_ok") && !diagnostic(log,"tun_txqlen_ok"));
    for (unsigned field=0;field<8;++field) NC_ASSERT(!diagnostic(log,tun_snapshot_keys[field]));
    NC_ASSERT(!diagnostic(log,"tun_txqlen") && !nc_test_open_fds());
}
static void own_tun_ancillary_truncation_is_unknown(void) { unknown_link_snapshot(NC_TEST_LINK_CTRUNC); }
static void own_tun_multicast_source_is_unknown(void) { unknown_link_snapshot(NC_TEST_LINK_MULTICAST); }
static void own_tun_snapshot_timeout_is_bounded_and_preserves_cleanup(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); char log[NC_TEST_LOOP_LOG_CAP(2048)];
    nc_test_link_reply(NC_TEST_LINK_TIMEOUT,tun_snapshot_values,731); close_log(io,log,sizeof log);
    NC_ASSERT(!diagnostic(log,"tun_stats_ok") && !diagnostic(log,"tun_txqlen_ok"));
    unsigned total=0,waits=0,deletes=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"poll")) { NC_ASSERT(r->arg>0 && r->arg<=1000); total+=(unsigned)r->arg; ++waits; }
        if (!strcmp(r->name,"netlink") && r->arg==RTM_DELROUTE) ++deletes;
    }
    NC_ASSERT(waits && waits<=8 && total<=1000 && nc_test_calls("link-recv")<=8 && deletes==2 && !nc_test_open_fds());
}
static void own_tun_snapshot_failure_keeps_primary_cleanup_error(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); char log[NC_TEST_LOOP_LOG_CAP(2048)];
    nc_test_ack_mode(2); nc_test_link_reply(NC_TEST_LINK_ERROR,tun_snapshot_values,731); close_log(io,log,sizeof log);
    NC_ASSERT(!diagnostic(log,"tun_stats_ok") && !diagnostic(log,"tun_txqlen_ok"));
    const char *first=strstr(log,"warning field=route_cleanup line=0 code=SYS\n"); NC_ASSERT(first);
    NC_ASSERT(strstr(first+1,"warning field=route_cleanup line=0 code=SYS\n"));
    NC_ASSERT(errno==EEXIST && !nc_test_open_fds());
}
static void own_tun_snapshot_preserves_runtime_rows_and_exit_result(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    nc_crypto *c=NULL; nc_engine *e=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    char log[NC_TEST_LOOP_LOG_CAP(8192)],tail[NC_TEST_LOOP_LOG_CAP(2048)]; int code=run_log(io,e,log,sizeof log); NC_ASSERT(code==0);
    unsigned rows=0; const char *p=log; while ((p=strstr(p,"io_diag "))) { ++rows; p+=8; }
    /* Original runtime rows (15), service availability (1), and the flow
     * schema (status + five outcomes + pending = 7). run_log asserts EOF,
     * so the fixed 8192-byte capture must contain every complete row. */
    NC_ASSERT(rows==23 && !strstr(log,"tun_stats_ok"));
    NC_ASSERT(diagnostic(log,"udp_service_diag_enabled")==1 && diagnostic(log,"udp_service_clock_available")==1 &&
        diagnostic(log,"udp_service_mem_available")==1);
    NC_ASSERT(!diagnostic(log,"udp_flow_enabled") && !diagnostic(log,"udp_flow_complete") &&
        !diagnostic(log,"udp_flow_overflow") && !diagnostic(log,"udp_flow_pinned") && !diagnostic(log,"udp_flow_balance_ok"));
    NC_ASSERT(!diagnostic(log,"udp_flow_source_ipv4") && !diagnostic(log,"udp_flow_source_port") &&
        !diagnostic(log,"udp_flow_destination_ipv4") && !diagnostic(log,"udp_flow_destination_port"));
    const char *const empty_flow[]={"accepted","delivered","failed","cancelled","retained_final","pending"};
    for (unsigned i=0;i<6;++i) {
        char key[80]; NC_ASSERT(snprintf(key,sizeof key,"udp_flow_%s_datagrams",empty_flow[i])>0);
        NC_ASSERT(!diagnostic(log,key));
        NC_ASSERT(snprintf(key,sizeof key,"udp_flow_%s_payload_bytes",empty_flow[i])>0);
        NC_ASSERT(!diagnostic(log,key));
    }
    nc_test_link_reply(NC_TEST_LINK_ERROR,tun_snapshot_values,731); close_log(io,tail,sizeof tail);
    NC_ASSERT(!diagnostic(tail,"tun_stats_ok") && code==0 && !nc_test_open_fds());
    nc_engine_free(e); nc_crypto_free(c);
}
/* This specifies the new prefetch contract, not the cause of observed network
 * loss. After the first receive, the remaining burst must belong to the same
 * runtime owner and survive TUN backpressure without another UDP POLLIN. The
 * scripted readiness distinguishes deep ownership from a shallow batch. */
static nc_linux *batch_backpressure_io;
static nc_engine *packed_sender_receiver;
static uint64_t packed_before_rx, packed_previous_rx;
static unsigned packed_previous_sends;
static unsigned packed_burst_count=96;
static uint8_t packed_cipher[512][1600]; static size_t packed_cipher_len[512];
static void packed_receive_before_crypto(void) {
    nc_stats st; nc_engine_stats(packed_sender_receiver,&st);
    NC_ASSERT(st.rx==packed_before_rx && !nc_test_tun_writes());
}
static void batch_backpressure_hook(unsigned n) {
    nc_stats st; nc_engine_stats(packed_sender_receiver,&st);
    NC_ASSERT(st.rx-packed_previous_rx<=8); packed_previous_rx=st.rx;
    unsigned sends=nc_test_calls("sendto"); NC_ASSERT(sends-packed_previous_sends<=8); packed_previous_sends=sends;
    if (n==4) NC_ASSERT(st.rx==packed_before_rx+9 && sends==8);
    if (n==5) NC_ASSERT(st.rx==packed_before_rx+17 && sends==16);
    if (n==2) nc_test_receive_hook(NULL);
    if (n==2 || n==3) {
        const nc_test_call *p=&nc_test_journal[nc_test_journal_count-1];
        NC_ASSERT(!strcmp(p->name,"poll") && p->arg>0 && nc_test_tun_writes()==1);
        NC_ASSERT(batch_backpressure_io->tun_pending_len==24 && batch_backpressure_io->udp_rx.next==1 && batch_backpressure_io->udp_rx.count==packed_burst_count);
        NC_ASSERT(!memcmp(batch_backpressure_io->tun_pending, (uint8_t[]){0x45},1));
        NC_ASSERT(!nc_test_rx_available() && batch_backpressure_io->udp_diag.refill.count==1);
        for (unsigned i=1;i<packed_burst_count;++i) {
            size_t start=batch_backpressure_io->udp_rx.start[i];
            NC_ASSERT(!memcmp(batch_backpressure_io->udp_rx.data+start,packed_cipher[i],packed_cipher_len[i]));
        }
    }
    if (n==2) nc_test_poll_ready(0,0);
    if (n==3) {
        uint8_t reply[24]; nc_test_ip4(reply,false); nc_time now; NC_ASSERT(nc_clock_read(&now)==NC_OK);
        for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(packed_sender_receiver,(nc_span){reply,24},now)==NC_OK);
        nc_test_poll_ready(0,POLLOUT);
    }
}
static void prefetched_burst_survives_tun_again_without_udp_readiness(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
    uint8_t packets[512][24],bytes[1600];
    for (unsigned i=0;i<packed_burst_count;++i) {
        nc_test_ip4(packets[i],true); packets[i][20]=(uint8_t)(71+i); packets[i][21]=(uint8_t)(i>>8); nc_engine_tick(a,now);
        nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packets[i],24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
        nc_engine_sent(a,NC_OK,now); memcpy(packed_cipher[i],bytes,wire.len); packed_cipher_len[i]=wire.len;
        nc_endpoint source=nc_test_source; source.port=(uint16_t)(19000+i);
        nc_test_rx((nc_span){bytes,wire.len},source,0);
    }
    nc_stats before; nc_engine_stats(b,&before);
    batch_backpressure_io=io; packed_sender_receiver=b; packed_before_rx=packed_previous_rx=before.rx; packed_previous_sends=0;
    nc_test_receive_hook(packed_receive_before_crypto);
    nc_test_syscall_fail("write",EAGAIN,1); nc_test_poll_script((packed_burst_count+7)/8+2,batch_backpressure_hook);
    NC_ASSERT(nc_linux_run(io,b)==0);
    unsigned writes=0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
        const nc_test_call *r=&nc_test_journal[i];
        NC_ASSERT(writes<packed_burst_count+1 && r->len==24 && !memcmp(r->data,packets[writes ? writes-1 : 0],24)); ++writes;
    }
    NC_ASSERT(writes==packed_burst_count+1 && nc_test_calls("sendto")==17);
    /* Each admitted loop turn now checks the kernel before RX8. Neither
     * non-writable TUN poll creates a receive or splits its blocked interval. */
    NC_ASSERT(io->udp_diag.refill.count==io->udp_diag.rx8.count && io->udp_diag.rx8.count>1 &&
        io->udp_diag.gaps[NC_UDP_ACTIVE].count>0 && io->udp_diag.gaps[NC_UDP_IDLE].count>0 &&
        io->udp_diag.gaps[NC_UDP_TUN_BLOCKED].count==1 && io->udp_diag.gaps[NC_UDP_TUN_BLOCKED].total_ns>0);

    nc_stats st; nc_engine_stats(b,&st); NC_ASSERT(st.rx==before.rx+packed_burst_count && st.endpoint.port==19000+packed_burst_count-1 && io->tun_write_again==1 && !io->drops);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); batch_backpressure_io=NULL; NC_ASSERT(!nc_test_open_fds());
}
static void packed_512_authenticated_messages_are_owned_before_crypto(void) {
    packed_burst_count=512; prefetched_burst_survives_tun_again_without_udp_readiness(); packed_burst_count=96;
}
static void gro_control(int segment) {
    union { struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    struct cmsghdr header={.cmsg_level=IPPROTO_UDP,.cmsg_type=UDP_GRO,.cmsg_len=CMSG_LEN(sizeof(int))};
    memcpy(control.bytes,&header,sizeof header); memcpy(control.bytes+CMSG_LEN(0),&segment,sizeof segment);
    nc_test_rx_control((nc_span){control.bytes,sizeof control.bytes},SIZE_MAX);
}
static nc_linux *gro_backpressure_io;
static size_t gro_backpressure_segment;
static void gro_backpressure_hook(unsigned n) {
    if (n==2 || n==3) {
        const nc_test_call *p=&nc_test_journal[nc_test_journal_count-1];
        NC_ASSERT(!strcmp(p->name,"poll") && p->arg>0 && nc_test_tun_writes()==1);
        NC_ASSERT(gro_backpressure_io->tun_pending_len==24 && gro_backpressure_io->udp_rx.offset[0]==gro_backpressure_segment);
        NC_ASSERT(gro_backpressure_io->udp_rx.next==0 && gro_backpressure_io->udp_rx.count==1 && nc_test_calls("recvmmsg")==1);
    }
    if (n==2) nc_test_poll_ready(0,0);
    if (n==3) nc_test_poll_ready(0,POLLOUT);
}
/* A kernel aggregate contains independently authenticated messages. This
 * asserts the real loop/engine split and backpressure behavior, not a mock
 * splitter, and does not reproduce the cause of the network loss benchmark. */
static void gro_transport_burst_retries_tun_and_drains_without_udp_readiness(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
    uint8_t packets[3][24],aggregate[4800]; size_t total=0,segment=0;
    for (unsigned i=0;i<3;++i) {
        nc_test_ip4(packets[i],true); packets[i][20]=(uint8_t)(81+i);
        nc_buf wire={aggregate+total,sizeof aggregate-total,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packets[i],24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
        nc_engine_sent(a,NC_OK,now); if (!i) segment=wire.len; else NC_ASSERT(wire.len==segment); total+=wire.len;
    }
    nc_endpoint source=nc_test_source; source.port=19001;
    nc_test_rx((nc_span){aggregate,total},source,0); gro_control((int)segment);
    nc_stats before; nc_engine_stats(b,&before);
    gro_backpressure_io=io; gro_backpressure_segment=segment;
    nc_test_syscall_fail("write",EAGAIN,1); nc_test_poll_script(3,gro_backpressure_hook);
    NC_ASSERT(nc_linux_run(io,b)==0);
    unsigned writes=0; const unsigned order[]={0,0,1,2};
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
        const nc_test_call *r=&nc_test_journal[i];
        NC_ASSERT(writes<4 && r->len==24 && !memcmp(r->data,packets[order[writes]],24)); ++writes;
    }
    NC_ASSERT(writes==4);
    nc_stats st; nc_engine_stats(b,&st); NC_ASSERT(st.rx==before.rx+3 && st.endpoint.port==19001 && io->tun_write_again==1 && !io->drops);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void zero_bytes(const void *data,size_t n) {
    const uint8_t *p=data; for (size_t i=0;i<n;++i) NC_ASSERT(!p[i]);
}
static void batch_metadata_zero(nc_linux *io,unsigned first) {
    for (unsigned i=first;i<NC_LINUX_RX_RECORDS;++i) {
        zero_bytes(&io->udp_rx.from[i],sizeof io->udp_rx.from[i]);
        zero_bytes(io->udp_rx.control[i].bytes,sizeof io->udp_rx.control[i].bytes);
        const struct mmsghdr *m=&io->udp_rx.messages[i];
        NC_ASSERT(!m->msg_len && !m->msg_hdr.msg_flags && !m->msg_hdr.msg_namelen && !m->msg_hdr.msg_controllen);
        NC_ASSERT(!io->udp_rx.offset[i] && !io->udp_rx.segment[i]);
        if (io->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
            NC_ASSERT(io->udp_rx.large_id[i]==UINT8_MAX);
            NC_ASSERT(io->udp_rx.split_vectors[i][0].iov_base==io->udp_rx.data+(size_t)i*2048 && io->udp_rx.split_vectors[i][0].iov_len==2048);
            NC_ASSERT(io->udp_rx.split_vectors[i][1].iov_base==io->udp_rx.data+1048576+2048 && io->udp_rx.split_vectors[i][1].iov_len==63488);
            NC_ASSERT(m->msg_hdr.msg_iov==io->udp_rx.split_vectors[i] && m->msg_hdr.msg_iovlen==2);
        } else {
            NC_ASSERT(io->udp_rx.vectors[i].iov_base==io->udp_rx.data && io->udp_rx.vectors[i].iov_len==NC_LINUX_AGGREGATE_MAX);
            NC_ASSERT(m->msg_hdr.msg_iov==&io->udp_rx.vectors[i] && m->msg_hdr.msg_iovlen==1);
        }
        NC_ASSERT(m->msg_hdr.msg_name==&io->udp_rx.from[i]);
        NC_ASSERT(m->msg_hdr.msg_control==io->udp_rx.control[i].bytes);
    }
}
/* Mutation caught: ignoring per-message sockaddr, reordering FIFO, reading
 * again for every output, or exposing stale metadata after a partial refill. */
static void batch_preserves_each_endpoint_bytes_and_partial_refill(void) {
    const unsigned counts[]={1,31,32,33,64},calls[]={1,1,2,2,3};
    for (unsigned mode=0;mode<5;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        (io->udp_rx.data)[2097151]=0xa5;
        uint8_t packets[64][80],bytes[96]; nc_endpoint peers[64];
        for (unsigned i=0;i<counts[mode];++i) {
            memset(packets[i],(int)(i+1),sizeof packets[i]); peers[i]=s.endpoint;
            peers[i].ipv4[3]=(uint8_t)(i+1); peers[i].port=(uint16_t)(10000+i);
            nc_test_rx((nc_span){packets[i],13+i%17},peers[i],0);
        }
        for (unsigned i=0;i<counts[mode];++i) {
            memset(bytes,0xa5,sizeof bytes); nc_buf out={bytes,sizeof bytes,88}; nc_endpoint from={0};
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==13+i%17);
            NC_ASSERT(!memcmp(bytes,packets[i],out.len) && !memcmp(&from,&peers[i],sizeof from));
            zero_bytes(io->udp_rx.data+i*64,out.len);
            /* The kernel filled only the reported slots; the rest carry no
             * retained message metadata and their payload was never touched. */
            batch_metadata_zero(io,io->udp_rx.count);
        }
        NC_ASSERT(nc_test_calls("recvmmsg")==calls[mode]);
        nc_buf out={bytes,sizeof bytes,88}; nc_endpoint from=s.endpoint;
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !out.len && !memcmp(&from,&s.endpoint,sizeof from));
        NC_ASSERT(!nc_udp_buffered(io)); batch_metadata_zero(io,0);
        NC_ASSERT((io->udp_rx.data)[2097151]==0xa5);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Mutation caught: validating a batch as one datagram, trusting msg_len/name
 * metadata, copying beyond caller capacity, or discarding good neighbours. */
static void batch_rejects_individual_malformed_messages_without_publication(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t source[65508],bytes[65523]; memset(source,0x39,sizeof source);
    for (unsigned i=0;i<11;++i) {
        nc_endpoint peer=s.endpoint; peer.port=(uint16_t)(9000+i); if (i==7) peer.port=0;
        size_t len=i==2 ? 0 : i==3 ? sizeof source : 17;
        nc_test_rx((nc_span){source,len},peer,i==1 ? MSG_TRUNC : 0);
        if (i==4) nc_test_rx_metadata(AF_INET6,sizeof(struct sockaddr_in),17);
        if (i==5 || i==6) nc_test_rx_metadata(AF_INET,(socklen_t)(sizeof(struct sockaddr_in)+(i==5 ? -1 : 1)),17);
        if (i==8) nc_test_rx_metadata(AF_INET,sizeof(struct sockaddr_in),65508);
    }
    for (unsigned i=0;i<11;++i) {
        memset(bytes,0xa5,sizeof bytes); size_t cap=i==9 ? 8 : 65507;
        nc_buf out={bytes,cap,77}; nc_endpoint from=s.endpoint;
        nc_status status=nc_udp_receive(io,&out,&from);
        if (i==0 || i==10) {
            NC_ASSERT(status==NC_OK && out.len==17 && from.port==9000+i && !memcmp(bytes,source,17));
        } else {
            NC_ASSERT(status==NC_DROP && !out.len && !memcmp(&from,&s.endpoint,sizeof from));
            size_t dirty=i==2 ? 0 : i==3 || i==8 ? 65507 : i==9 ? 8 : 17;
            zero_bytes(bytes,dirty); for (size_t j=dirty;j<sizeof bytes;++j) NC_ASSERT(bytes[j]==0xa5);
        }
    }
    NC_ASSERT(nc_udp_receive(io,&(nc_buf){bytes,65507,0},&(nc_endpoint){0})==NC_AGAIN && nc_test_calls("recvmmsg")==1 && !nc_udp_buffered(io));
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Mutation caught: treating ENOSYS/errors as empty success, retrying forever,
 * clearing 2 MiB on normal EAGAIN, or trusting an impossible returned count. */
static void batch_error_contract_is_bounded_and_cancels_unknown_count(void) {
    const int errors[]={EAGAIN,EINTR,EIO,ENOSYS};
    for (unsigned mode=0;mode<6;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        memset(io->udp_rx.data,0xa5,sizeof io->udp_rx.data);
        if (mode<4) nc_test_syscall_fail("recvmmsg",errors[mode],1);
        else nc_test_batch_result(mode==4 ? 0 : 33);
        uint8_t bytes[32]; memset(bytes,0xa5,sizeof bytes); nc_buf out={bytes,sizeof bytes,9}; nc_endpoint from=s.endpoint;
        NC_ASSERT(nc_udp_receive(io,&out,&from)==(mode<2 ? NC_AGAIN : NC_SYS) && !out.len);
        NC_ASSERT(!memcmp(&from,&s.endpoint,sizeof from) && bytes[0]==0xa5 && !nc_udp_buffered(io));
        NC_ASSERT(nc_test_calls("recvmmsg")==1); batch_metadata_zero(io,0);
        if (mode>=4) zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data);
        else for (unsigned i=0;i<32;++i) {
            NC_ASSERT(io->udp_rx.data[i*65536]==0xa5 && io->udp_rx.data[i*65536+NC_LINUX_WIRE_MAX-1]==0xa5);
        }
        nc_test_syscall_fail(NULL,0,0);
        uint8_t packet[5]={1,2,3,4,5}; nc_test_rx((nc_span){packet,5},s.endpoint,0);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==5 && !memcmp(bytes,packet,5));
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Mutation caught: clearing the old batch before new-first setup succeeds,
 * retaining old-socket ciphertext after success, or changing its destinations. */
static void batch_rebind_is_atomic_with_retained_rx_tun_and_tx(void) {
    for (unsigned failed=0;failed<2;++failed) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        uint8_t packets[4][23],bytes[32]; nc_endpoint peers[4];
        for (unsigned i=0;i<4;++i) {
            memset(packets[i],(int)(0x51+i),23); peers[i]=s.endpoint; peers[i].port=(uint16_t)(8000+i);
            nc_test_rx((nc_span){packets[i],23},peers[i],0);
        }
        nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==23 && from.port==8000);
        NC_ASSERT(nc_udp_buffered(io) && io->udp_rx.count==4 && io->udp_rx.next==1);
        memset(io->tx,0x91,19); memset(io->tun_pending,0x92,24);
        io->pending=io->writable=true; io->pending_len=19; io->tun_pending_len=24;
        io->pending_to=peers[1]; io->cookie_to=peers[2]; io->cookie_associated=true;
        int old=io->udp; uint64_t generation=io->generation;
        if (failed) nc_test_syscall_fail("bind",EIO,1);
        NC_ASSERT(nc_udp_rebind(io)==(failed ? NC_SYS : NC_OK));
        if (failed) {
            NC_ASSERT(io->udp==old && io->generation==generation && io->pending && io->writable);
            NC_ASSERT(io->pending_len==19 && io->tun_pending_len==24 && io->cookie_associated);
            for (unsigned i=0;i<19;++i) NC_ASSERT(io->tx[i]==0x91);
            for (unsigned i=0;i<24;++i) NC_ASSERT(io->tun_pending[i]==0x92);
            NC_ASSERT(io->pending_to.port==8001 && io->cookie_to.port==8002);
            for (unsigned i=1;i<4;++i) {
                NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==23 && from.port==8000+i && !memcmp(bytes,packets[i],23));
            }
        } else {
            NC_ASSERT(io->udp!=old && io->generation==generation+1 && !nc_udp_buffered(io));
            NC_ASSERT(!io->udp_rx.next && !io->udp_rx.count && !io->pending && !io->writable && !io->cookie_associated);
            NC_ASSERT(!io->pending_len && !io->tun_pending_len); zero_bytes(io->tx,19); zero_bytes(io->tun_pending,24);
            zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
            uint8_t fresh[]={9,8,7}; nc_test_rx((nc_span){fresh,3},s.endpoint,0);
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==3 && !memcmp(bytes,fresh,3) && from.port==s.endpoint.port);
        }
        nc_linux_pending_clear(io); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *batch_lifecycle_io;
static unsigned batch_lifecycle_mode;
static void batch_lifecycle_hook(unsigned n) {
    if (n!=1) return;
    const nc_test_call *p=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(!strcmp(p->name,"poll") && p->arg==0 && nc_udp_buffered(batch_lifecycle_io));
    if (batch_lifecycle_mode==1) nc_test_syscall_fail("poll",EIO,1);
    if (batch_lifecycle_mode==2) nc_test_syscall_fail("clock_gettime",EIO,1);
    if (batch_lifecycle_mode==3) nc_test_poll_fault(POLLERR);
}
/* Mutation caught: servicing buffered RX before signal/fd errors/clock,
 * retaining its bytes after exit, or requiring a second fd-readable event. */
static void batch_loop_services_buffered_data_and_cancels_on_exit(void) {
    for (batch_lifecycle_mode=0;batch_lifecycle_mode<5;++batch_lifecycle_mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&sb,&p,&batch_lifecycle_io)==NC_OK);
        uint8_t packets[3][24],bytes[1600];
        for (unsigned i=0;i<3;++i) {
            nc_test_ip4(packets[i],true); packets[i][20]=(uint8_t)(31+i);
            nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packets[i],24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
            nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        }
        /* The caller already took packet0; the kernel queue is now empty. */
        nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        NC_ASSERT(nc_udp_receive(batch_lifecycle_io,&out,&from)==NC_OK && nc_udp_buffered(batch_lifecycle_io));
        nc_stats before; nc_engine_stats(b,&before);
        unsigned receive_calls=nc_test_calls("recvmmsg");
        nc_test_poll_ready(0,0); nc_test_poll_script(batch_lifecycle_mode ? 1 : 0,batch_lifecycle_hook);
        bool fatal_exit=batch_lifecycle_mode>=1 && batch_lifecycle_mode<=3;
        NC_ASSERT(nc_linux_run(batch_lifecycle_io,b)==(fatal_exit ? 1 : 0));
        if (batch_lifecycle_mode<4) NC_ASSERT(nc_test_calls("recvmmsg")==receive_calls);
        unsigned writes=0;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
            const nc_test_call *r=&nc_test_journal[i];
            NC_ASSERT(writes<2 && r->len==24 && !memcmp(r->data,packets[1+writes],24)); ++writes;
        }
        NC_ASSERT(writes==(batch_lifecycle_mode==4 ? 2 : 0));
        nc_stats st; nc_engine_stats(b,&st); NC_ASSERT(st.rx==before.rx+writes);
        NC_ASSERT(!nc_udp_buffered(batch_lifecycle_io) && !batch_lifecycle_io->udp_rx.next && !batch_lifecycle_io->udp_rx.count);
        zero_bytes(batch_lifecycle_io->udp_rx.data,sizeof batch_lifecycle_io->udp_rx.data); batch_metadata_zero(batch_lifecycle_io,0);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(batch_lifecycle_io); batch_lifecycle_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}
/* Mutation caught: silently lowering the wire bound for batching, allowing
 * writes past a slot, allocating on refill, or failing to wipe a full batch. */
static void batch_accepts_full_wire_bound_with_fixed_storage(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    NC_ASSERT(!nc_udp_buffered(io) && !io->udp_rx.next && !io->udp_rx.count); batch_metadata_zero(io,0);
    uint8_t source[65507],bytes[65509]; memset(source,0x69,sizeof source);
    for (unsigned i=0;i<32;++i) nc_test_rx((nc_span){source,sizeof source},s.endpoint,0);
    void *reserve=io->udp_rx.data;
    for (unsigned i=0;i<32;++i) {
        memset(bytes,0xa5,sizeof bytes); nc_buf out={bytes,65507,0}; nc_endpoint from={0};
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==65507 && !memcmp(bytes,source,65507));
        NC_ASSERT(bytes[65507]==0xa5 && bytes[65508]==0xa5 && from.port==s.endpoint.port && reserve==io->udp_rx.data);
    }
    NC_ASSERT(nc_udp_receive(io,&(nc_buf){bytes,65507,0},&(nc_endpoint){0})==NC_AGAIN && nc_test_calls("recvmmsg")==1 && !nc_udp_buffered(io));
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static nc_linux *batch_budget_io;
static unsigned batch_budget_previous_sends;
static uint64_t batch_budget_previous_rejects;
static void batch_budget_hook(unsigned n) {
    unsigned sends=nc_test_calls("sendto");
    NC_ASSERT(sends-batch_budget_previous_sends<=8); batch_budget_previous_sends=sends;
    NC_ASSERT(batch_budget_io->engine_rx_rejects-batch_budget_previous_rejects<=8);
    batch_budget_previous_rejects=batch_budget_io->engine_rx_rejects;
    if (n==2) { NC_ASSERT(batch_budget_io->engine_rx_rejects==8 && sends==8 && nc_test_calls("recvmmsg")==4); nc_test_poll_ready(0,0); }
    if (n==3) NC_ASSERT(batch_budget_io->engine_rx_rejects==16 && sends==16);
    if (n==4) NC_ASSERT(batch_budget_io->engine_rx_rejects==24 && sends==17);
}
/* Mutation caught: draining all available UDP instead of the RX8 budget,
 * charging the budget per syscall, or exceeding eight actual sends per tick. */
static void batch_preserves_rx8_and_tx8_fairness(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    NC_ASSERT(nc_linux_open(&sb,&p,&batch_budget_io)==NC_OK);
    uint8_t bad[3]={1,2,3},reply[24]; nc_test_ip4(reply,false);
    for (unsigned i=0;i<96;++i) nc_test_rx((nc_span){bad,sizeof bad},nc_test_source,0);
    for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(b,(nc_span){reply,24},now)==NC_OK);
    batch_budget_previous_sends=0; batch_budget_previous_rejects=0; nc_test_poll_script(13,batch_budget_hook);
    NC_ASSERT(nc_linux_run(batch_budget_io,b)==0 && nc_test_calls("sendto")==17 && batch_budget_io->engine_rx_rejects==96);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(batch_budget_io); batch_budget_io=NULL;
    NC_ASSERT(!nc_test_open_fds());
}
static void socket_accounting_reports_numeric_values_and_retired_drops(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    int rcv=524288,snd=131072; uint32_t mem[SK_MEMINFO_VARS]={101,524288,202,131072,303,404,505,606,7};
    nc_test_socket_option(SO_RCVBUF,&rcv,sizeof rcv,0); nc_test_socket_option(SO_SNDBUF,&snd,sizeof snd,0);
    nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0); NC_ASSERT(nc_udp_rebind(io)==NC_OK);
    mem[SK_MEMINFO_DROPS]=11; nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_syscall_fail("bind",EIO,1); NC_ASSERT(nc_udp_rebind(io)==NC_SYS);
    nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,e,log,sizeof log)==0);
    NC_ASSERT(diagnostic(log,"udp_rcvbuf_ok")==1 && diagnostic(log,"udp_sndbuf_ok")==1 && diagnostic(log,"udp_mem_ok")==1);
    NC_ASSERT(diagnostic(log,"udp_rcvbuf")==524288 && diagnostic(log,"udp_sndbuf")==131072);
    NC_ASSERT(diagnostic(log,"udp_rmem")==101 && diagnostic(log,"udp_wmem")==202 && diagnostic(log,"udp_fwd_alloc")==303);
    NC_ASSERT(diagnostic(log,"udp_wmem_queued")==404 && diagnostic(log,"udp_optmem")==505 && diagnostic(log,"udp_backlog")==606);
    NC_ASSERT(diagnostic(log,"udp_rx_drops_ok")==1 && diagnostic(log,"udp_rx_drops")==18);
    const char *last=strstr(log,"io_drops="); NC_ASSERT(last);
    size_t line=0;
    const char *cpu_fields[]={" affinity_incoming_cpu="," affinity_owner_cpu="," affinity_writer_cpu="," affinity_writer2_cpu="," affinity_sender_cpu="};
    for (const char *p=last;*p;++p) {
        bool missing_cpu=false;
        if (*p=='-' && p[1]=='1' && (p[2]==' ' || p[2]=='\n')) {
            for (unsigned i=0;i<sizeof cpu_fields/sizeof cpu_fields[0];++i) {
                size_t len=strlen(cpu_fields[i]);
                if ((size_t)(p-last)>=len && !memcmp(p-len,cpu_fields[i],len)) missing_cpu=true;
            }
        }
        NC_ASSERT(islower((unsigned char)*p) || isdigit((unsigned char)*p) || *p=='_' || *p=='=' || *p==' ' || *p=='\n' || missing_cpu);
        /* Appended sender/GSO counters keep the same numeric schema. Allow
         * their bounded names and uint64 values without truncating a row. */
        if (*p=='\n') { NC_ASSERT(line<2048); line=0; } else ++line;
    }
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void socket_accounting_unavailable_is_explicit_and_nonfatal(void) {
    for (unsigned mode=0;mode<4;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
        int bad[2]={mode==3 ? -1 : 12345,54321}; uint32_t mem[SK_MEMINFO_VARS+1]={0}; mem[SK_MEMINFO_DROPS]=99;
        nc_test_socket_option(SO_RCVBUF,bad,mode==1 ? 1 : mode==2 ? sizeof bad : sizeof bad[0],mode==0 ? ENOPROTOOPT : 0);
        nc_test_socket_option(SO_SNDBUF,NULL,0,EIO);
        nc_test_socket_option(SO_MEMINFO,mem,mode==2 ? sizeof mem : sizeof mem-8,mode==0 ? ENOPROTOOPT : 0);
        if (mode==3) {
            int valid=2097152; nc_test_socket_option(SO_RCVBUF,&valid,sizeof valid,0);
            NC_ASSERT(nc_udp_rebind(io)==NC_OK);
            nc_test_socket_option(SO_RCVBUF,bad,sizeof bad[0],0);
            nc_test_socket_option(SO_MEMINFO,mem,sizeof mem-4,0);
        }
        nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,e,log,sizeof log)==0);
        NC_ASSERT(!diagnostic(log,"udp_rcvbuf_ok") && !diagnostic(log,"udp_rcvbuf") && !diagnostic(log,"udp_sndbuf_ok"));
        NC_ASSERT(diagnostic(log,"udp_mem_ok")== (mode==3) && !diagnostic(log,"udp_rx_drops_ok"));
        NC_ASSERT(diagnostic(log,"udp_rx_drops")== (mode==3 ? 99 : 0));
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void runtime_boundary_counters_separate_losses_and_tx_yields(void) {
    for (unsigned saturated=0;saturated<2;++saturated) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
        if (saturated) {
            io->drops=io->tx_budget_yields=io->tx_backlog_polls=UINT64_MAX-1;
            io->tun_read_again=io->tun_write_again=io->engine_rx_rejects=UINT64_MAX;
            io->udp_retired_drops=UINT64_MAX-5;
        }
        uint8_t packet[24],bytes[1600],bad[3]={0}; nc_test_ip4(packet,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&k)==NC_OK);
        nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        nc_test_rx((nc_span){bad,3},nc_test_source,0); nc_test_rx((nc_span){bad,3},nc_test_source,MSG_TRUNC);
        nc_test_ip4(packet,false);
        for (unsigned i=0;i<16;++i) NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,24},now)==NC_OK);
        nc_test_tun_rx((nc_span){packet,24}); nc_test_syscall_fail("write",saturated ? EINTR : EAGAIN,1);
        uint32_t mem[SK_MEMINFO_VARS]={0}; mem[SK_MEMINFO_DROPS]=9; nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
        nc_test_poll_script(3,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,b,log,sizeof log)==0);
        NC_ASSERT(nc_test_tun_writes()==2 && nc_test_calls("sendto")==17);
        NC_ASSERT(diagnostic(log,"io_drops")== (saturated ? UINT64_MAX : 1) &&
                  diagnostic(log,"engine_rx_rejects")== (saturated ? UINT64_MAX : 1) &&
                  diagnostic(log,"udp_rx_drops")== (saturated ? UINT64_MAX : 9));
        NC_ASSERT(diagnostic(log,"tun_read_again")== (saturated ? UINT64_MAX : 1) &&
                  diagnostic(log,"tun_write_again")== (saturated ? UINT64_MAX : 1));
        NC_ASSERT(diagnostic(log,"tx_budget_yields")== (saturated ? UINT64_MAX : 2) &&
                  diagnostic(log,"tx_backlog_polls")== (saturated ? UINT64_MAX : 3));
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* A consumed authenticated packet must survive TUN backpressure; replacing
 * pending bytes or accepting another prefetched datagram before retry fails. */
static void clean_prefix_only(const uint8_t *data,size_t dirty,size_t cap);
static unsigned tun_order_rx;
static void tun_order_hook(unsigned n) {
    if (n==2 || n==3) {
        if (n==2) tun_order_rx=nc_test_calls("recvmmsg");
        NC_ASSERT(nc_test_tun_writes()==1 && nc_test_calls("recvmmsg")==tun_order_rx);
        const nc_test_call *poll=&nc_test_journal[nc_test_journal_count-1];
        NC_ASSERT(!strcmp(poll->name,"poll") && !(poll->flags&POLLIN) && (poll->oif&POLLOUT));
        nc_test_poll_ready(POLLIN|POLLOUT,n==2 ? POLLIN : POLLIN|POLLOUT);
    }
}
static void tun_again_retries_exact_bytes_before_next_udp(void) {
    for (unsigned mode=0;mode<2;++mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
        uint8_t packets[2][24],bytes[1600];
        for (unsigned i=0;i<2;++i) {
            nc_test_ip4(packets[i],true); packets[i][20]=(uint8_t)(41+i);
            nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packets[i],24},now)==NC_OK && nc_engine_next(a,now,&wire,&k)==NC_OK);
            nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        }
        tun_order_rx=nc_test_calls("recvmmsg");
        nc_stats before; nc_engine_stats(b,&before);
        uint8_t reply[24]; nc_test_ip4(reply,false); nc_test_tun_rx((nc_span){reply,24});
        nc_test_syscall_fail("write",mode ? EINTR : EAGAIN,1); nc_test_poll_script(4,tun_order_hook);
        NC_ASSERT(nc_linux_run(io,b)==0);
        unsigned writes=0;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
            const nc_test_call *r=&nc_test_journal[i];
            NC_ASSERT(writes<3 && r->len==24 && !memcmp(r->data,packets[writes==2 ? 1 : 0],24)); ++writes;
        }
        NC_ASSERT(writes==3 && nc_test_calls("sendto")==1 && !io->drops && io->tun_write_again==1);
        nc_stats st; nc_engine_stats(b,&st); NC_ASSERT(st.rx==before.rx+2);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *tun_lifecycle_io; static unsigned tun_lifecycle_mode;
static uint8_t tun_lifecycle_packet[24];
static void tun_lifecycle_hook(unsigned n) {
    if (n!=2) return;
    nc_linux *io=tun_lifecycle_io;
    NC_ASSERT(io->tun_pending_len==24 && !memcmp(io->tun_pending,tun_lifecycle_packet,24));
    clean_prefix_only(io->ip,24,sizeof io->ip);
    if (tun_lifecycle_mode==1) nc_test_syscall_fail("poll",EIO,1);
    if (tun_lifecycle_mode==2) nc_test_send_short(true);
    if (tun_lifecycle_mode==3) nc_test_syscall_fail("write",EIO,1);
    if (tun_lifecycle_mode==4 || tun_lifecycle_mode==5) {
        int old=io->udp; uint64_t generation=io->generation;
        if (tun_lifecycle_mode==5) nc_test_syscall_fail("bind",EIO,1);
        NC_ASSERT(nc_udp_rebind(io)==(tun_lifecycle_mode==4 ? NC_OK : NC_SYS));
        if (tun_lifecycle_mode==4) {
            NC_ASSERT(io->udp!=old && io->generation==generation+1 && !io->tun_pending_len);
            clean_prefix_only(io->tun_pending,24,sizeof io->tun_pending);
        } else {
            NC_ASSERT(io->udp==old && io->generation==generation && io->tun_pending_len==24);
            NC_ASSERT(!memcmp(io->tun_pending,tun_lifecycle_packet,24));
            nc_test_syscall_fail(NULL,0,0);
        }
    }
}
static void tun_pending_signal_error_rebind_cleanup(void) {
    for (tun_lifecycle_mode=0;tun_lifecycle_mode<6;++tun_lifecycle_mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&sb,&p,&tun_lifecycle_io)==NC_OK);
        memset(tun_lifecycle_io->ip,0xa5,sizeof tun_lifecycle_io->ip);
        memset(tun_lifecycle_io->tun_pending,0xa5,sizeof tun_lifecycle_io->tun_pending);
        uint8_t bytes[1600]; nc_test_ip4(tun_lifecycle_packet,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){tun_lifecycle_packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&k)==NC_OK);
        nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        nc_test_syscall_fail("write",EAGAIN,1); nc_test_poll_script(tun_lifecycle_mode==0 ? 1 : 2,tun_lifecycle_hook);
        bool error=tun_lifecycle_mode>=1 && tun_lifecycle_mode<=3;
        NC_ASSERT(nc_linux_run(tun_lifecycle_io,b)==(error ? 1 : 0));
        NC_ASSERT(!tun_lifecycle_io->tun_pending_len && !tun_lifecycle_io->engine && tun_lifecycle_io->signal<0);
        clean_prefix_only(tun_lifecycle_io->tun_pending,24,sizeof tun_lifecycle_io->tun_pending);
        NC_ASSERT(nc_test_tun_writes()==(tun_lifecycle_mode==2 || tun_lifecycle_mode==3 || tun_lifecycle_mode==5 ? 2 : 1));
        NC_ASSERT(tun_lifecycle_io->drops==(tun_lifecycle_mode==2 || tun_lifecycle_mode==3 ? 1 : 0));
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(tun_lifecycle_io); tun_lifecycle_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}
static unsigned drain_packet_count, drain_previous_sends;
static uint8_t drain_reply_wire[1600]; static size_t drain_reply_len;
static void immediate_drain_hook(unsigned n) {
    unsigned sends=nc_test_calls("sendto"),batches=(drain_packet_count+7)/8;
    NC_ASSERT(sends-drain_previous_sends<=8); drain_previous_sends=sends;
    const nc_test_call *poll=&nc_test_journal[nc_test_journal_count-1]; NC_ASSERT(!strcmp(poll->name,"poll"));
    if (n>=2 && n<=batches) {
        NC_ASSERT(poll->arg==0 && sends==8*(n-1));
        NC_ASSERT(nc_test_calls("tun-read")>=drain_packet_count);
    } else NC_ASSERT(poll->arg>=1 && poll->arg<=1000);
    if (n==2) nc_test_rx((nc_span){drain_reply_wire,drain_reply_len},nc_test_source,0);
    if (n==3) NC_ASSERT(nc_test_tun_writes()==1);
}
static void ready_queue_continues_without_poll_delay_after_tun_exhausted(void) {
    const unsigned counts[]={17,64};
    for (unsigned t=0;t<2;++t) {
        drain_packet_count=counts[t]; nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}}};
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sa,&p,&io)==NC_OK);
        for (unsigned i=0;i<drain_packet_count;++i) {
            uint8_t ip[24]; nc_test_ip4(ip,true); ip[20]=(uint8_t)i; nc_test_tun_rx((nc_span){ip,24});
        }
        /* Inbound transport remains serviceable during the immediate drain. */
        uint8_t reply[24],bytes[1600]; nc_test_ip4(reply,false); nc_buf wire={drain_reply_wire,sizeof drain_reply_wire,0}; nc_kind k;
        NC_ASSERT(nc_engine_enqueue(b,(nc_span){reply,24},now)==NC_OK && nc_engine_next(b,now,&wire,&k)==NC_OK);
        nc_engine_sent(b,NC_OK,now); drain_reply_len=wire.len;
        drain_previous_sends=0; nc_test_poll_script((drain_packet_count+7)/8+1,immediate_drain_hook);
        NC_ASSERT(nc_linux_run(io,a)==0 && nc_test_calls("sendto")==drain_packet_count && nc_test_tun_writes()==1);
        unsigned delivered=0; nc_rx_result result; nc_buf ip={bytes,sizeof bytes,0};
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto")) {
            const nc_test_call *r=&nc_test_journal[i];
            NC_ASSERT(nc_engine_receive(b,(nc_span){r->data,r->len},nc_test_source,(nc_time){2000,1700000001,0},&ip,&result)==NC_OK);
            NC_ASSERT(result.accept_endpoint && ip.len==24 && ip.data[20]==delivered); ++delivered;
        }
        NC_ASSERT(delivered==drain_packet_count && io->tx_budget_yields==drain_packet_count/8);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_crypto *no_spin_crypto; static unsigned no_spin_mode;
static void no_spin_hook(unsigned n) {
    const nc_test_call *poll=&nc_test_journal[nc_test_journal_count-1]; NC_ASSERT(!strcmp(poll->name,"poll"));
    NC_ASSERT(poll->arg>=1 && poll->arg<=1000);
    if (n==1 && no_spin_mode==1) nc_test_crypto_fault(no_spin_crypto,NC_CRYPTO,1);
    if (n==1 && no_spin_mode==0) nc_test_syscall_fail("sendto",EAGAIN,1);
}
static void queued_blocked_failed_keyless_prelude_work_does_not_spin(void) {
    for (no_spin_mode=0;no_spin_mode<5;++no_spin_mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings s; nc_engine *e=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        if (no_spin_mode<2 || no_spin_mode==4) {
            nc_wg_fixture f; e=nc_test_established(c,&s,&f);
            if (no_spin_mode==4) nc_test_engine_counter(e,(UINT64_C(1)<<60)-7);
        }
        else { nc_test_settings(&s); if (no_spin_mode==3) { s.jc=8; s.jmin=s.jmax=4; }
            NC_ASSERT(nc_engine_new(c,&s,now,&e)==NC_OK); }
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}}};
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        uint8_t ip[24]; nc_test_ip4(ip,true);
        for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},now)==NC_OK);
        if (no_spin_mode==0) nc_test_poll_ready(POLLIN,POLLIN|POLLOUT);
        no_spin_crypto=c; nc_test_poll_script(no_spin_mode==1 || no_spin_mode==4 ? 1 : 2,no_spin_hook); NC_ASSERT(nc_linux_run(io,e)==0);
        if (no_spin_mode==0) NC_ASSERT(nc_test_calls("sendto")==1);
        if (no_spin_mode==4) {
            nc_stats st; nc_engine_stats(e,&st); NC_ASSERT(nc_test_calls("sendto")==8 && st.state==NC_REKEYING && st.queued==9);
        }
        nc_test_crypto_fault(c,NC_OK,0); no_spin_crypto=NULL;
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Buffer policy must change the socket's numeric runtime accounting while
 * retaining a usable bounded socket if FORCE is unavailable. */
static nc_status open_log(const nc_settings *s,const nc_netplan *p,nc_linux **io,char *log,size_t cap) {
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && saved);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
    nc_status result=nc_linux_open(s,p,io);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
    rewind(capture); size_t n=fread(log,1,cap-1,capture); log[n]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0); return result;
}
static uint32_t rps_diagnostic(const char *log,const char *key) {
    char field[80]; NC_ASSERT(snprintf(field,sizeof field,"%s=",key)>0);
    const char *p=strstr(log,field); NC_ASSERT(p && (p==log || p[-1]==' ' || p[-1]=='\n'));
    p+=strlen(field); uint32_t value=0; unsigned count=0;
    while (isxdigit((unsigned char)*p)) {
        unsigned digit=*p>='0' && *p<='9' ? (unsigned)(*p-'0') : (unsigned)(tolower((unsigned char)*p)-'a'+10);
        NC_ASSERT(++count<=8 && value<=(UINT32_MAX-digit)/16u); value=value*16u+digit; ++p;
    }
    NC_ASSERT(count && (*p==' ' || *p=='\n')); return value;
}
static void rps_assert_no_routes_or_data(void) {
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"netlink")) NC_ASSERT(r->arg!=RTM_NEWROUTE && r->arg!=RTM_DELROUTE);
        NC_ASSERT(strcmp(r->name,"tun-read") && strcmp(r->name,"tun-write") && strcmp(r->name,"send") && strcmp(r->name,"sendto"));
    }
    NC_ASSERT(!nc_test_open_fds() && !nc_test_open_dirs());
}
static void rps_default_never_accesses_sysfs_and_reports_zero(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    NC_ASSERT(!io->tun_rps_mask && !io->udp_rps_mask && !nc_test_calls("rps-open") && !nc_test_calls("dir-open"));
    NC_ASSERT(nc_udp_rebind(io)==NC_OK);
    nc_crypto *crypto=NULL; nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)];
    NC_ASSERT(run_log(io,engine,log,sizeof log)==0);
    NC_ASSERT(!rps_diagnostic(log,"tun_rps_mask") && !rps_diagnostic(log,"udp_rps_mask"));
    nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io);
    NC_ASSERT(!nc_test_calls("rps-open") && !nc_test_calls("rps-read") && !nc_test_calls("rps-write") && !nc_test_calls("dir-open"));
    NC_ASSERT(!nc_test_open_fds() && !nc_test_open_dirs());
}
/* Each mask is written exactly once after TUN creation and before routes;
 * rebind, the packet loop and cleanup must never repeat the sysfs operation. */
static void rps_masks_are_verified_once_before_routes_and_reported_as_hex(void) {
    const struct { uint32_t tun,udp; } cases[]={{2,0},{0,10},{UINT32_MAX,UINT32_C(0x80000000)},{15,11}};
    for (size_t c=0;c<sizeof cases/sizeof cases[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        p.tun_rps_mask=cases[c].tun; p.udp_rps_mask=cases[c].udp; p.tun_txqueuelen=4096;
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io);
        NC_ASSERT(io->tun_rps_mask==cases[c].tun && io->udp_rps_mask==cases[c].udp);
        unsigned writes[2]={0},opens[2]={0}; size_t created=0,queue=0,last_rps=0,first_route=SIZE_MAX;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (!strcmp(r->name,"ioctl") && r->flags==TUNSETIFF) created=i;
            if (!strcmp(r->name,"ioctl") && r->flags==SIOCGIFTXQLEN) queue=i;
            if (!strcmp(r->name,"rps-open")) {
                NC_ASSERT(r->arg==0 || r->arg==1); unsigned n=(unsigned)r->arg;
                ++opens[n]; last_rps=i;
                NC_ASSERT(!strcmp((const char *)r->data,n ? "/sys/class/net/eth0/queues/rx-0/rps_cpus" : "/sys/class/net/ncawg0/queues/rx-0/rps_cpus"));
                NC_ASSERT(r->flags==(unsigned)(O_CLOEXEC|(opens[n]==1 ? O_WRONLY : O_RDONLY)));
            }
            if (!strcmp(r->name,"rps-write")) {
                unsigned n=(unsigned)r->arg; NC_ASSERT(n<2); ++writes[n]; last_rps=i;
                char expected[10]; int length=snprintf(expected,sizeof expected,"%" PRIx32 "\n",n ? cases[c].udp : cases[c].tun);
                NC_ASSERT(length>0 && r->len==(size_t)length && !memcmp(r->data,expected,r->len));
            }
            if (!strcmp(r->name,"rps-read")) last_rps=i;
            if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWROUTE && first_route==SIZE_MAX) first_route=i;
        }
        unsigned count=(cases[c].tun ? 1u : 0u)+(cases[c].udp ? 1u : 0u);
        NC_ASSERT(writes[0]==(cases[c].tun ? 1u : 0u) && writes[1]==(cases[c].udp ? 1u : 0u));
        NC_ASSERT(opens[0]==writes[0]*2 && opens[1]==writes[1]*2 && created<queue && queue<last_rps && last_rps<first_route);
        NC_ASSERT(nc_test_calls("dir-open")== (cases[c].udp ? 1u : 0u) && !nc_test_open_dirs());
        NC_ASSERT(nc_udp_rebind(io)==NC_OK);
        nc_crypto *crypto=NULL; nc_engine *engine=NULL;
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)];
        NC_ASSERT(run_log(io,engine,log,sizeof log)==0);
        NC_ASSERT(rps_diagnostic(log,"tun_rps_mask")==cases[c].tun && rps_diagnostic(log,"udp_rps_mask")==cases[c].udp);
        nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io);
        NC_ASSERT(nc_test_calls("rps-write")==count && nc_test_calls("rps-open")==2*count && !nc_test_open_fds());
    }
}
static void rps_open_write_read_and_close_failures_are_strict_and_release_resources(void) {
    const struct { const char *call; int error; unsigned index; bool read; } cases[]={
        {"rps-open-write",ENOENT,1,false},{"rps-open-write",EACCES,1,false},
        {"rps-open-write",EROFS,1,false},{"rps-open-write",EPERM,1,false},
        {"rps-write",EACCES,1,false},{"rps-write",EROFS,1,false},{"rps-write",EPERM,1,false},
        {"rps-write",EIO,1,false},{"rps-open-read",EACCES,1,true},
        {"rps-read",EIO,1,true},{"rps-read",EIO,2,true},
        {"rps-close",EIO,1,false},{"rps-close",EIO,2,true},{NULL,EIO,0,false}};
    for (unsigned udp=0;udp<2;++udp) for (size_t c=0;c<sizeof cases/sizeof cases[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        if (udp) p.udp_rps_mask=10; else p.tun_rps_mask=10;
        if (cases[c].call) nc_test_syscall_fail(cases[c].call,cases[c].error,cases[c].index);
        else nc_test_rps_short_write(!udp);
        nc_linux *io=(void *)1; char log[NC_TEST_LOOP_LOG_CAP(2048)],field[64];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_SYS && !io);
        NC_ASSERT(snprintf(field,sizeof field,"field=%s_rps_%s ",udp ? "udp" : "tun",cases[c].read ? "readback" : "set")>0);
        NC_ASSERT(strstr(log,field) && diagnostic(log,"errno")== (unsigned)cases[c].error && !strstr(log,"/sys/"));
        NC_ASSERT(nc_test_calls("rps-write")<=1 && !nc_test_calls("tun-attach")); rps_assert_no_routes_or_data();
    }
}
static void rps_readback_parses_numeric_leading_zeros_and_comma_groups(void) {
    const struct { uint32_t mask; const char *value; } cases[]={
        {2,"00000002\n"},{10,"00000000,0000000a\n"},{15,"0,00000000,0000000F"},
        {UINT32_MAX,"00000000,FFFFFFFF\n"},{UINT32_C(0x80000000),"80000000"}};
    for (unsigned udp=0;udp<2;++udp) for (size_t c=0;c<sizeof cases/sizeof cases[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        if (udp) p.udp_rps_mask=cases[c].mask; else p.tun_rps_mask=cases[c].mask;
        nc_test_rps_readback(!udp,cases[c].value); nc_linux *io=NULL;
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io);
        NC_ASSERT((udp ? io->udp_rps_mask : io->tun_rps_mask)==cases[c].mask && nc_test_calls("rps-write")==1);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds() && !nc_test_open_dirs());
    }
}
static void rps_bad_or_mismatched_readback_aborts_before_routes(void) {
    const char *const values[]={"2\n","0\n","","\n","a\n\n","0xa\n"," a\n","a \n",
        "+a\n","g\n","000000000a\n","1,0000000a\n",",0000000a\n","0,,0000000a\n","00000000,a\n","a,\n","a\r\n"};
    for (unsigned udp=0;udp<2;++udp) for (size_t c=0;c<sizeof values/sizeof values[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        if (udp) p.udp_rps_mask=10; else p.tun_rps_mask=10;
        nc_test_rps_readback(!udp,values[c]); nc_linux *io=(void *)1; char log[NC_TEST_LOOP_LOG_CAP(2048)];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_SYS && !io);
        NC_ASSERT(strstr(log,udp ? "field=udp_rps_readback " : "field=tun_rps_readback ") && diagnostic(log,"errno")==EPROTO);
        NC_ASSERT(nc_test_calls("rps-write")==1); rps_assert_no_routes_or_data();
    }
    char oversized[4098]; memset(oversized,'0',sizeof oversized); oversized[sizeof oversized-1]=0;
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.tun_rps_mask=10;
    nc_test_rps_readback(true,oversized); nc_linux *io=(void *)1; char log[NC_TEST_LOOP_LOG_CAP(2048)];
    NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_SYS && !io);
    NC_ASSERT(strstr(log,"field=tun_rps_readback ") && diagnostic(log,"errno")==EOVERFLOW && nc_test_calls("rps-read")==1);
    rps_assert_no_routes_or_data();
}
static void udp_rps_requires_exactly_one_valid_external_interface(void) {
    const struct { const char *names[5]; size_t count; int error; } cases[]={
        {{".","..","lo","ncawg0"},4,ENODEV},
        {{"lo","ncawg0","eth0","veth1"},4,ENOTUNIQ},
        {{"lo","ncawg0","1234567890123456"},3,ENAMETOOLONG},
        {{"lo","ncawg0",""},3,EINVAL},{{"lo","ncawg0","bad/name"},3,EINVAL},
        {{"lo","ncawg0","e"},3,0},{{"lo","ncawg0","123456789012345"},3,0}};
    for (size_t c=0;c<sizeof cases/sizeof cases[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rps_mask=10;
        nc_test_net_interfaces(cases[c].names,cases[c].count); nc_linux *io=(void *)1; char log[NC_TEST_LOOP_LOG_CAP(2048)];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==(cases[c].error ? NC_SYS : NC_OK));
        NC_ASSERT(nc_test_calls("dir-open")==1 && nc_test_calls("dir-close")==1 && !nc_test_open_dirs());
        if (cases[c].error) {
            NC_ASSERT(!io && strstr(log,"field=udp_rps_interface ") && diagnostic(log,"errno")== (unsigned)cases[c].error);
            NC_ASSERT(!nc_test_calls("rps-open")); rps_assert_no_routes_or_data();
        } else {
            NC_ASSERT(io && io->udp_rps_mask==10 && nc_test_calls("rps-write")==1);
            const nc_test_call *opened_rps=NULL;
            for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"rps-open")) { opened_rps=&nc_test_journal[i]; break; }
            NC_ASSERT(opened_rps); char expected[96];
            NC_ASSERT(snprintf(expected,sizeof expected,"/sys/class/net/%s/queues/rx-0/rps_cpus",cases[c].names[cases[c].count-1])>0);
            NC_ASSERT(!strcmp((const char *)opened_rps->data,expected)); nc_linux_close(io);
            NC_ASSERT(!nc_test_open_fds());
        }
    }
}
static void udp_rps_directory_errors_are_strict_and_release_directory(void) {
    const struct { const char *call; int error; unsigned index; } cases[]={
        {"dir-open",EACCES,1},{"dir-read",EIO,1},{"dir-read",EIO,6},{"dir-close",EIO,1}};
    for (size_t c=0;c<sizeof cases/sizeof cases[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rps_mask=10;
        nc_test_syscall_fail(cases[c].call,cases[c].error,cases[c].index);
        nc_linux *io=(void *)1; char log[NC_TEST_LOOP_LOG_CAP(2048)];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_SYS && !io);
        NC_ASSERT(strstr(log,"field=udp_rps_interface ") && diagnostic(log,"errno")== (unsigned)cases[c].error);
        NC_ASSERT(!nc_test_calls("rps-open") && nc_test_calls("dir-close")== (c ? 1u : 0u)); rps_assert_no_routes_or_data();
    }
}
static void tun_txqueuelen_default_keeps_existing_ioctl_sequence(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    const unsigned expected[]={
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        TUNGETFEATURES,
#endif
        TUNSETIFF,
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        TUNGETIFF,
#endif
        SIOCGIFINDEX,SIOCGIFNAME,SIOCGIFTXQLEN};
    unsigned seen=0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"ioctl")) {
        NC_ASSERT(seen<sizeof expected/sizeof expected[0] && nc_test_journal[i].flags==expected[seen++]);
    }
    NC_ASSERT(seen==sizeof expected/sizeof expected[0] && io->tun_txqueuelen==1024);
    nc_crypto *crypto=NULL; nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)];
    NC_ASSERT(run_log(io,engine,log,sizeof log)==0 && diagnostic(log,"tun_txqueuelen")==1024);
    nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void tun_txqueuelen_range_rejected_before_io(void) {
    const unsigned invalid[]={1,63,16385,UINT_MAX};
    for (size_t i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.tun_txqueuelen=invalid[i];
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        nc_linux *io=(void *)1;
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count && !nc_test_open_fds());
    }
}
static void tun_txqueuelen_set_and_readback_use_existing_udp_fd_before_routes(void) {
    const unsigned values[]={64,65,1024,4096,16384};
    for (size_t c=0;c<sizeof values/sizeof values[0];++c) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.tun_txqueuelen=values[c];
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io->tun_txqueuelen==values[c]);
        unsigned sets=0,gets=0; size_t ack=0,set=0,get=0,first_route=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (!strcmp(r->name,"link-ack")) ack=i;
            if (!strcmp(r->name,"ioctl") && (r->flags==SIOCSIFTXQLEN || r->flags==SIOCGIFTXQLEN)) {
                NC_ASSERT(r->fd==io->udp && !strcmp((const char *)r->data,"ncawg0") && (unsigned)r->arg==values[c]);
                if (r->flags==SIOCSIFTXQLEN) { ++sets; set=i; } else { ++gets; get=i; }
            }
            if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWROUTE && !first_route) first_route=i;
        }
        NC_ASSERT(sets==1 && gets==1 && ack<set && set<get && get<first_route);
        unsigned sockets=nc_test_calls("socket"); NC_ASSERT(sockets==2);
        nc_crypto *crypto=NULL; nc_engine *engine=NULL;
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)];
        NC_ASSERT(run_log(io,engine,log,sizeof log)==0 && diagnostic(log,"tun_txqueuelen")==values[c]);
        NC_ASSERT(nc_test_calls("socket")==sockets);
        nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void tun_txqueuelen_ioctl_failures_and_mismatches_abort_before_routes(void) {
    unsigned set_call=0,get_call=0,ordinal=0;
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.tun_txqueuelen=4096;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"ioctl")) {
        ++ordinal;
        if (nc_test_journal[i].flags==SIOCSIFTXQLEN) set_call=ordinal;
        if (nc_test_journal[i].flags==SIOCGIFTXQLEN) get_call=ordinal;
    }
    NC_ASSERT(set_call && get_call==set_call+1); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    const int mismatches[]={0,-1,1024,4095,4097};
    for (unsigned c=0;c<2+sizeof mismatches/sizeof mismatches[0];++c) {
        nc_test_linux_reset(); io=(void *)1;
        if (c<2) nc_test_syscall_fail("ioctl",c ? EIO : EPERM,c ? get_call : set_call);
        else nc_test_txqlen_readback(mismatches[c-2],0);
        char log[NC_TEST_LOOP_LOG_CAP(2048)];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_SYS && !io && !nc_test_open_fds());
        NC_ASSERT(strstr(log,c ? "field=tun_txqueuelen_readback " : "field=tun_txqueuelen_set "));
        unsigned setters=0,readbacks=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (!strcmp(r->name,"ioctl")) { setters+=r->flags==SIOCSIFTXQLEN; readbacks+=r->flags==SIOCGIFTXQLEN; }
            if (!strcmp(r->name,"netlink")) NC_ASSERT(r->arg!=RTM_NEWROUTE && r->arg!=RTM_DELROUTE);
            NC_ASSERT(strcmp(r->name,"tun-read") && strcmp(r->name,"tun-write") && strcmp(r->name,"send") && strcmp(r->name,"sendto"));
        }
        NC_ASSERT(setters==1 && readbacks==(c ? 1u : 0u));
    }
}
static unsigned meminfo_calls(void) {
    unsigned n=0;
    for (size_t i=0;i<nc_test_journal_count;++i)
        if (!strcmp(nc_test_journal[i].name,"getsockopt") && nc_test_journal[i].arg==SO_MEMINFO) ++n;
    return n;
}
static uint64_t diag_refill_end_ns;
static void diag_refill_clock_boundary(void) { nc_test_diag_clock(diag_refill_end_ns,0); }
/* A buffered RX8 is not a new kernel service. One continuous 430us receive
 * gap must survive three short RX8 turns and their 10us loop gaps. */
static void rx_kernel_service_gap_spans_buffered_rx8_processing(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t packet[3]={1},bytes[8]; nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    for (unsigned i=0;i<25;++i) nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_test_diag_clock(1000000000,0); nc_udp_diag_wait(io);
    diag_refill_end_ns=1000010000; nc_test_receive_hook(diag_refill_clock_boundary);
    for (unsigned turn=0;turn<3;++turn) {
        uint64_t begin=1000000000+(uint64_t)turn*110000+(turn ? 10000 : 0);
        nc_test_diag_clock(begin,0); nc_udp_diag_wait(io);
        nc_udp_stamp start=nc_udp_diag_service_begin(io);
        for (unsigned i=0;i<8;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK);
        NC_ASSERT(nc_test_calls("recvmmsg")==1);
        nc_test_diag_clock(1000110000+(uint64_t)turn*110000,0); nc_udp_diag_service_end(io,start);
    }
    nc_test_diag_clock(1000340000,0); nc_udp_diag_wait(io); nc_udp_stamp start=nc_udp_diag_service_begin(io);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && nc_udp_receive(io,&out,&from)==NC_AGAIN);
    NC_ASSERT(nc_test_calls("recvmmsg")==1);
    nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_test_diag_clock(1000440000,0); diag_refill_end_ns=1000450000;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && nc_test_calls("recvmmsg")==2);
    nc_test_receive_hook(NULL); nc_udp_diag_service_end(io,start);
    NC_ASSERT(io->udp_diag.kernel_gap.count==1 && io->udp_diag.kernel_gap.max_ns==430000 &&
        io->udp_diag.kernel_gap.total_ns==430000 && io->udp_diag.kernel_gap.bins[3]==1);
    NC_ASSERT(io->udp_diag.kernel_gaps[NC_UDP_ACTIVE].max_ns==430000 &&
        io->udp_diag.gaps[NC_UDP_ACTIVE].max_ns==10000 && io->udp_diag.rx8.max_ns==110000);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Full intervals survive class changes; observed spans distinguish TUN and
 * idle time. A failed clock or retired generation must never bridge a gap. */
static void rx_kernel_service_gap_separates_classes_and_cancels_owner(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t packet[3]={1},bytes[8]; nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    for (unsigned i=0;i<2;++i) nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_test_diag_clock(1000000000,0); diag_refill_end_ns=1000010000;
    nc_test_receive_hook(diag_refill_clock_boundary);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK);
    io->tun_pending_len=24; nc_test_diag_clock(1000030000,0); nc_udp_diag_wait(io);
    nc_test_diag_clock(1000080000,0); nc_udp_diag_wait(io);
    io->tun_pending_len=0; nc_test_diag_clock(1000090000,0); nc_udp_diag_wait(io);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && nc_udp_receive(io,&out,&from)==NC_AGAIN);
    nc_test_diag_clock(1000100000,0); nc_udp_diag_wait(io);
    nc_test_diag_clock(1000190000,0); nc_udp_diag_wait(io);
    nc_test_diag_clock(1000200000,0); diag_refill_end_ns=1000210000;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN);
    NC_ASSERT(io->udp_diag.kernel_gap.count==1 && io->udp_diag.kernel_gap.max_ns==190000);
    NC_ASSERT(io->udp_diag.kernel_gaps[NC_UDP_ACTIVE].count==2 &&
        io->udp_diag.kernel_gaps[NC_UDP_ACTIVE].total_ns==30000 && io->udp_diag.kernel_gaps[NC_UDP_ACTIVE].max_ns==20000);
    NC_ASSERT(io->udp_diag.kernel_gaps[NC_UDP_TUN_BLOCKED].count==1 && io->udp_diag.kernel_gaps[NC_UDP_TUN_BLOCKED].max_ns==60000);
    NC_ASSERT(io->udp_diag.kernel_gaps[NC_UDP_IDLE].count==1 && io->udp_diag.kernel_gaps[NC_UDP_IDLE].max_ns==100000);
    nc_test_syscall_fail("diag_clock_gettime",EIO,1); errno=ENOSPC;
    NC_ASSERT(!nc_udp_diag_service_begin(io).ok && errno==ENOSPC && !io->udp_diag.kernel_gap_valid && io->udp_diag.kernel_gap_incomplete==1);
    nc_test_diag_clock(1000300000,0); diag_refill_end_ns=1000310000;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && io->udp_diag.kernel_gap.count==1);
    nc_test_syscall_fail("bind",EIO,1); NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp_diag.kernel_gap_valid);
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && !io->udp_diag.kernel_gap_valid && io->udp_diag.kernel_gap_incomplete==2);
    nc_test_diag_clock(1000400000,0); diag_refill_end_ns=1000410000;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && io->udp_diag.kernel_gap.count==1);
    nc_test_diag_clock(1000500000,0); diag_refill_end_ns=1000510000;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && io->udp_diag.kernel_gap.count==2 && io->udp_diag.kernel_gap.total_ns==280000);
    nc_test_receive_hook(NULL); io->udp_diag.kernel_gap_incomplete=UINT64_MAX;
    nc_udp_diag_stop(io); NC_ASSERT(!io->udp_diag.kernel_gap_valid && io->udp_diag.kernel_gap_incomplete==UINT64_MAX);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void diag_refill_finishes_at_70us(void) { nc_test_diag_clock(1150070000,0); }
/* Removing the 100ms gate, assigning lifetime drops to a packet, counting
 * terminal AGAIN as active backlog, or reading a clock per packet must fail. */
static void rx_service_times_gaps_and_observation_intervals(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint32_t mem[SK_MEMINFO_VARS]={0}; mem[SK_MEMINFO_DROPS]=10; mem[SK_MEMINFO_RMEM_ALLOC]=100;
    nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_diag_clock(1000000000,0); errno=ENOSPC; nc_udp_diag_wait(io); NC_ASSERT(errno==ENOSPC);
    nc_test_diag_clock(1099999999,0); nc_udp_diag_wait(io); NC_ASSERT(meminfo_calls()==1);
    mem[SK_MEMINFO_DROPS]=13; mem[SK_MEMINFO_RMEM_ALLOC]=200;
    nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_diag_clock(1100000000,0); nc_udp_diag_wait(io);
    NC_ASSERT(meminfo_calls()==2 && io->udp_diag.mem_samples==2 && io->udp_diag.drop_intervals==1 &&
        io->udp_diag.drop_delta==3 && io->udp_diag.drop_interval_ns==100000000 && io->udp_diag.rmem_max==200);
    nc_test_diag_clock(1150000000,0); nc_udp_stamp first=nc_udp_diag_service_begin(io);
    uint8_t packet[3]={1},bytes[8]; nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    for (unsigned i=0;i<9;++i) nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_test_receive_hook(diag_refill_finishes_at_70us);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK); nc_test_receive_hook(NULL);
    nc_test_diag_clock(1150100000,0); nc_udp_diag_service_end(io,first);
    nc_test_diag_clock(1250100000,0); first=nc_udp_diag_service_begin(io);
    io->tun_pending_len=24; nc_test_diag_clock(1250200000,0); nc_udp_diag_service_end(io,first);
    nc_test_diag_clock(1350200000,0); nc_udp_diag_wait(io);
    io->tun_pending_len=0; nc_test_diag_clock(1450200000,0); first=nc_udp_diag_service_begin(io);
    nc_test_diag_clock(1450300000,0); nc_udp_diag_service_end(io,first);
    unsigned clocks=nc_test_calls("diag_clock_gettime");
    for (unsigned i=0;i<8;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && nc_test_calls("diag_clock_gettime")==clocks);
    nc_test_diag_clock(1450400000,0); nc_udp_diag_stop(io);
    NC_ASSERT(io->udp_diag.gaps[NC_UDP_IDLE].count==1 && io->udp_diag.gaps[NC_UDP_IDLE].total_ns==150000000);
    NC_ASSERT(io->udp_diag.gaps[NC_UDP_ACTIVE].count==2 && io->udp_diag.gaps[NC_UDP_ACTIVE].total_ns==100100000);
    NC_ASSERT(io->udp_diag.gaps[NC_UDP_TUN_BLOCKED].count==1 && io->udp_diag.gaps[NC_UDP_TUN_BLOCKED].total_ns==200000000);
    NC_ASSERT(io->udp_diag.refill.count==1 && io->udp_diag.refill.total_ns==70000 && io->udp_diag.refill.bins[2]==1);
    NC_ASSERT(io->udp_diag.rx8.count==3 && io->udp_diag.rx8.total_ns==300000 && io->udp_diag.rx8.bins[2]==3);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Failed optional time/memory reads must preserve errno, stop only their own
 * interval, throttle repeated failures and never consume protocol clock faults. */
static void rx_optional_diagnostics_fail_without_changing_protocol_clock(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    nc_test_diag_clock(1000000000,0); nc_udp_diag_wait(io);
    nc_test_socket_option(SO_MEMINFO,NULL,0,EIO);
    nc_test_diag_clock(1100000000,0); errno=ENOBUFS; nc_udp_diag_wait(io); NC_ASSERT(errno==ENOBUFS);
    nc_test_diag_clock(1199999999,0); nc_udp_diag_wait(io); NC_ASSERT(meminfo_calls()==2);
    uint32_t mem[SK_MEMINFO_VARS]={0}; mem[SK_MEMINFO_DROPS]=77;
    nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_diag_clock(1200000000,0); nc_udp_diag_wait(io);
    NC_ASSERT(io->udp_diag.mem_errors==1 && io->udp_diag.drop_intervals==0 && io->udp_diag.drop_delta==0);
    nc_test_syscall_fail("diag_clock_gettime",EIO,1); nc_udp_stamp failed=nc_udp_diag_service_begin(io);
    NC_ASSERT(!failed.ok && io->udp_diag.clock_errors==1);
    nc_test_diag_clock(1199999999,0); nc_udp_diag_wait(io); NC_ASSERT(io->udp_diag.clock_errors==2);
    nc_test_syscall_fail("clock_gettime",EIO,1);
    nc_test_diag_clock(1300000000,0); nc_udp_diag_wait(io);
    nc_time protocol={0}; NC_ASSERT(nc_clock_read(&protocol)==NC_SYS && !protocol.mono_ms);
    nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    nc_test_syscall_fail("diag_clock_gettime",EIO,1); nc_test_poll_script(0,NULL);
    char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,e,log,sizeof log)==0 && diagnostic(log,"udp_diag_clock_errors")==3);
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Exact boundary fixtures catch overlapping/cumulative histogram buckets. */
static void rx_timing_histogram_has_bounded_disjoint_bins(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    const uint64_t durations[]={1000,10000,100000,1000000,10000000,10000001};
    uint64_t now=1000000000;
    for (unsigned i=0;i<6;++i) {
        nc_test_diag_clock(now,0); nc_udp_stamp start=nc_udp_diag_stamp(io);
        now+=durations[i]; nc_test_diag_clock(now,0); nc_udp_diag_elapsed(io,&io->udp_diag.refill,start);
    }
    NC_ASSERT(io->udp_diag.refill.count==6 && io->udp_diag.refill.total_ns==21111001 && io->udp_diag.refill.max_ns==10000001);
    for (unsigned i=0;i<6;++i) NC_ASSERT(io->udp_diag.refill.bins[i]==1);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Wrap subtraction is per socket/observation; failed rebind cannot reset the
 * baseline, successful rebind must, and all counters must saturate. */
static void rx_diagnostic_counters_saturate_and_rebind_resets_intervals(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint32_t mem[SK_MEMINFO_VARS]={0}; mem[SK_MEMINFO_DROPS]=UINT32_MAX-2;
    nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_diag_clock(1000000000,0); nc_udp_diag_wait(io);
    mem[SK_MEMINFO_DROPS]=4; nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_diag_clock(1100000000,0); nc_udp_diag_wait(io);
    NC_ASSERT(io->udp_diag.drop_delta==7 && io->udp_diag.drop_interval_ns==100000000);
    io->udp_diag.drop_delta=UINT64_MAX-1; io->udp_diag.drop_intervals=UINT64_MAX;
    io->udp_diag.drop_interval_ns=UINT64_MAX-1; io->udp_diag.mem_samples=UINT64_MAX;
    mem[SK_MEMINFO_DROPS]=9; nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_test_diag_clock(1200000000,0); nc_udp_diag_wait(io);
    NC_ASSERT(io->udp_diag.drop_delta==UINT64_MAX && io->udp_diag.drop_intervals==UINT64_MAX &&
        io->udp_diag.drop_interval_ns==UINT64_MAX && io->udp_diag.mem_samples==UINT64_MAX);
    nc_udp_timing *t=&io->udp_diag.refill; t->count=t->total_ns=t->bins[5]=UINT64_MAX-1;
    nc_udp_stamp started=nc_udp_diag_stamp(io); nc_test_diag_clock(1300000000,0); nc_udp_diag_elapsed(io,t,started);
    started=nc_udp_diag_stamp(io); nc_test_diag_clock(1400000000,0); nc_udp_diag_elapsed(io,t,started);
    NC_ASSERT(t->count==UINT64_MAX && t->total_ns==UINT64_MAX && t->bins[5]==UINT64_MAX && t->max_ns==100000000);
    nc_test_syscall_fail("bind",EIO,1); NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp_diag.drop_baseline);
    unsigned samples=meminfo_calls(); NC_ASSERT(nc_udp_rebind(io)==NC_OK);
    NC_ASSERT(meminfo_calls()==samples+1 && !io->udp_diag.drop_baseline && !io->udp_diag.gap_valid);
    io->udp_diag.drop_intervals=0; io->udp_diag.drop_delta=0;
    mem[SK_MEMINFO_DROPS]=1000; nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    nc_udp_diag_wait(io); NC_ASSERT(meminfo_calls()==samples+2 && !io->udp_diag.drop_intervals && !io->udp_diag.drop_delta);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Missing normal readback or publishing a failed replacement as current would
 * hide the actual kernel cap and must fail this setup-record test. */
static void rx_setup_records_actual_normal_force_and_current_generation(void) {
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset();
        if (mode) nc_test_rcvbuf_limits(180224,2097152,mode==2 ? EPERM : 0);
        nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
        nc_test_rcvbuf_limits(131072,2097152,EPERM);
        nc_test_syscall_fail("bind",EIO,1); NC_ASSERT(nc_udp_rebind(io)==NC_SYS);
        nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,e,log,sizeof log)==0);
        NC_ASSERT(diagnostic(log,"udp_setup_requested")==1048576 && diagnostic(log,"udp_setup_target")==2097152);
        NC_ASSERT(diagnostic(log,"udp_setup_normal_actual")== (mode ? 180224 : 2097152));
        NC_ASSERT(diagnostic(log,"udp_setup_force_attempted")== (mode!=0));
        NC_ASSERT(diagnostic(log,"udp_setup_force_errno")== (mode==2 ? EPERM : 0));
        NC_ASSERT(diagnostic(log,"udp_setup_final_actual")== (mode==2 ? 180224 : 2097152));
        nc_test_rcvbuf_limits(196608,2097152,0); NC_ASSERT(nc_udp_rebind(io)==NC_OK);
        NC_ASSERT(run_log(io,e,log,sizeof log)==0);
        NC_ASSERT(diagnostic(log,"udp_setup_normal_actual")==196608 && diagnostic(log,"udp_setup_final_actual")==2097152);
        NC_ASSERT(diagnostic(log,"udp_setup_generation")==1);
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void receive_buffer_normal_and_force_are_bounded_per_socket(void) {
    for (unsigned clamped=0;clamped<2;++clamped) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        if (clamped) nc_test_rcvbuf_limits(180224,2097152,0);
        nc_linux *io=NULL; char log[NC_TEST_LOOP_LOG_CAP(1024)];
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_OK && !strcmp(log,"tun_mode napi=1 verified=1\n"));
#else
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_OK && !log[0]);
#endif
        nc_udp_diagnostics d=nc_linux_udp_diagnostics(io); NC_ASSERT(d.rcvbuf_ok && d.rcvbuf==2097152);
        NC_ASSERT(d.sndbuf_ok && d.sndbuf==212992);
        unsigned normal=0,force=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i]; if (strcmp(r->name,"setsockopt") || r->flags!=SOL_SOCKET) continue;
            NC_ASSERT(r->fd==io->udp && r->oif==1048576 && (r->arg==SO_RCVBUF || r->arg==SO_RCVBUFFORCE));
            normal+=r->arg==SO_RCVBUF; force+=r->arg==SO_RCVBUFFORCE;
        }
        NC_ASSERT(normal==1 && force==clamped);
        uint8_t data=1; NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&data,1})==NC_OK);
        NC_ASSERT(nc_udp_rebind(io)==NC_OK); d=nc_linux_udp_diagnostics(io); NC_ASSERT(d.rcvbuf_ok && d.rcvbuf==2097152);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void receive_buffer_unavailable_force_warns_and_remains_usable(void) {
    const int errors[]={EPERM,ENOPROTOOPT,EOPNOTSUPP};
    for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i) {
        nc_test_linux_reset(); nc_test_rcvbuf_limits(180224,2097152,errors[i]);
        nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL; char log[NC_TEST_LOOP_LOG_CAP(8192)];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_OK);
        NC_ASSERT(strstr(log,"warning field=UDP_RCVBUF ") && diagnostic(log,"requested")==1048576 &&
                  diagnostic(log,"target")==2097152 && diagnostic(log,"actual")==180224 && diagnostic(log,"force_errno")== (unsigned)errors[i]);
        nc_crypto *c=NULL; nc_engine *e=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
        nc_test_poll_script(0,NULL); NC_ASSERT(run_log(io,e,log,sizeof log)==0);
        NC_ASSERT(diagnostic(log,"udp_rcvbuf_ok")==1 && diagnostic(log,"udp_rcvbuf")==180224);
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void receive_buffer_setup_errors_and_malformed_readback_unwind(void) {
    for (unsigned mode=0;mode<10;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=(void *)1;
        if (mode==0) nc_test_syscall_fail("setsockopt",EIO,2);
        if (mode==1) { nc_test_rcvbuf_limits(180224,2097152,EIO); }
        if (mode==2 || mode==3) {
            if (mode==3) nc_test_rcvbuf_limits(180224,2097152,0);
            nc_test_syscall_fail("getsockopt",EIO,mode==2 ? 1 : 2);
        }
        int value[2]={mode==4 ? -1 : mode==5 ? 0 : mode==6 ? 2097153 : 2097152,17};
        if (mode>=4) nc_test_socket_option(SO_RCVBUF,value,mode==7 ? 1 : mode==8 ? sizeof value : sizeof value[0],mode==9 ? EIO : 0);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
    }
}
static void receive_buffer_rebind_failure_preserves_old_owner(void) {
    for (unsigned mode=0;mode<4;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        int old=io->udp; uint64_t generation=io->generation;
        memset(io->tx,0xa5,sizeof io->tx); memset(io->tun_pending,0xa5,sizeof io->tun_pending);
        io->pending=io->writable=true; io->pending_len=27; io->tun_pending_len=24;
        uint32_t mem[SK_MEMINFO_VARS]={0}; mem[SK_MEMINFO_DROPS]=7; nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
        if (mode==0) nc_test_syscall_fail("setsockopt",EIO,2);
        if (mode==1) nc_test_rcvbuf_limits(180224,2097152,EIO);
        if (mode==2) nc_test_syscall_fail("getsockopt",EIO,1);
        int oversized=2097153; if (mode==3) nc_test_socket_option(SO_RCVBUF,&oversized,sizeof oversized,0);
        NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp==old && io->generation==generation && !io->udp_retired_drops && !io->udp_retired_unavailable && nc_test_open_fds()==3);
        NC_ASSERT(io->pending && io->writable && io->pending_len==27 && io->tun_pending_len==24);
        for (unsigned j=0;j<27;++j) NC_ASSERT(io->tx[j]==0xa5);
        for (unsigned j=0;j<24;++j) NC_ASSERT(io->tun_pending[j]==0xa5);
        uint8_t data=1; NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&data,1})==NC_OK);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void missing_tun_and_startup_faults_unwind(void) {
    const struct { const char *name; int error; unsigned at; } cases[]={
        {"open",ENOENT,2},{"open",EPERM,2},{"ioctl",EPERM,1},{"ioctl",EIO,2},
        {"socket",EMFILE,1},{"socket",EPERM,2},{"setsockopt",ENOPROTOOPT,1},{"bind",EADDRINUSE,1},{"netlink",EIO,1}};
    for (size_t i=0;i<sizeof cases/sizeof cases[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=(void *)1;
        nc_test_syscall_fail(cases[i].name,cases[i].error,cases[i].at);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
    }
}
static void preexisting_tun_collision_never_mutates_foreign_device(void) {
    nc_test_linux_reset(); int foreign=nc_test_preexisting_tun();
    nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=(void *)1;
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io);
    NC_ASSERT(!nc_test_calls("netlink") && !nc_test_tun_writes() && !nc_test_calls("tun-attach"));
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
    NC_ASSERT(nc_test_calls("ioctl")==2 && nc_test_open_fds()==1);
    unsigned ioctl_index=0;
#else
    NC_ASSERT(nc_test_calls("ioctl")==1 && nc_test_open_fds()==1);
#endif
    bool owned[256]={0}; unsigned opened_fds=0,closed_fds=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if ((!strcmp(r->name,"open") || !strcmp(r->name,"socket")) && r->fd>=0) {
            NC_ASSERT(r->fd<256 && r->fd!=foreign && !owned[r->fd]);
            owned[r->fd]=true; ++opened_fds;
        }
        if (!strcmp(r->name,"socket")) NC_ASSERT(r->arg!=AF_NETLINK);
        if (!strcmp(r->name,"ioctl")) {
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
            NC_ASSERT(r->flags==(ioctl_index++ ? TUNSETIFF : TUNGETFEATURES));
#else
            NC_ASSERT(r->flags==TUNSETIFF);
#endif
        }
        if (!strcmp(r->name,"close")) {
            NC_ASSERT(r->fd>=0 && r->fd<256 && r->fd!=foreign && owned[r->fd]);
            owned[r->fd]=false; ++closed_fds;
        }
    }
    NC_ASSERT(opened_fds==3 && closed_fds==opened_fds);
    for (size_t i=0;i<sizeof owned/sizeof owned[0];++i) NC_ASSERT(!owned[i]);
    NC_ASSERT(nc_test_close(foreign)==0 && !nc_test_open_fds());
}
static void df_fixed_port_nonpersistent_and_host_return(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); s.listen_port=51821; s.addresses[0].prefix=24;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    bool df=false,tun=false,fixed=false,server=false,peer=false;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"setsockopt")) df|=r->flags==IPPROTO_IP && r->arg==IP_MTU_DISCOVER && r->oif==IP_PMTUDISC_DONT;
        if (!strcmp(r->name,"ioctl")) {
            NC_ASSERT(r->flags!=TUNSETPERSIST);
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
            tun|=r->flags==TUNSETIFF && r->arg==(IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL|IFF_NAPI);
#else
            tun|=r->flags==TUNSETIFF && r->arg==(IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL);
#endif
        }
        if (!strcmp(r->name,"bind")) fixed|=r->arg==51821;
        if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWROUTE) {
            NC_ASSERT((r->flags&(NLM_F_EXCL|NLM_F_CREATE))==(NLM_F_EXCL|NLM_F_CREATE) && !(r->flags&NLM_F_REPLACE));
            NC_ASSERT(r->route.prefix==32);
            server|=r->route.addr[3]==1 && !r->gateway.family && r->oif==7;
            peer|=r->route.addr[3]==3 && r->gateway.family==4 && r->gateway.addr[3]==1 && r->oif==2;
        }
        NC_ASSERT(strcmp(r->name,"netlink") || r->arg!=RTM_NEWADDR);
    }
    NC_ASSERT(df && tun && fixed && server && peer); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void forwarding_is_required_not_written(void) {
    const struct { const char *path; unsigned family; bool disable; } cases[]={
        {"ipv4/ip_forward",4,false},{"ipv4/conf/ncawg0/forwarding",4,false},{"ipv4/conf/veth4/forwarding",4,false},
        {"ipv6/conf/all/forwarding",6,false},{"ipv6/conf/default/forwarding",6,false},
        {"ipv6/conf/ncawg0/forwarding",6,false},{"ipv6/conf/ncawg0/disable_ipv6",6,true},
        {"ipv6/conf/veth6/forwarding",6,false},{"ipv6/conf/veth6/disable_ipv6",6,true}};
    for (size_t i=0;i<sizeof cases/sizeof cases[0];++i) for (unsigned missing=0;missing<2;++missing) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        if (cases[i].family==6) { s.addresses[1]=(nc_cidr){6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3},128}; s.address_count=2; s.mtu=1280;
            p.router_gateway6=(nc_ipaddr){6,{0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}; }
        nc_test_forwarding(cases[i].path,missing ? NULL : cases[i].disable ? "1\n" : "0\n"); nc_linux *io=NULL;
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
        NC_ASSERT(!nc_test_tun_writes());
    }
}
static void structured_ack_and_only_successful_routes_rollback(void) {
    for (unsigned mode=1;mode<=6;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL;
        nc_test_ack_mode(mode); NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
        for (size_t i=0;i<nc_test_journal_count;++i) NC_ASSERT(strcmp(nc_test_journal[i].name,"netlink") || nc_test_journal[i].arg!=RTM_DELROUTE);
    }
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL;
    /* GETROUTE, NEWLINK, peer route, TUN route: fail the latter. */
    nc_test_ack_at(2,4); NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io);
    unsigned deleted=0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"netlink") && nc_test_journal[i].arg==RTM_DELROUTE) {
        ++deleted; NC_ASSERT(nc_test_journal[i].route.addr[3]==3 && nc_test_journal[i].gateway.family==4);
    }
    NC_ASSERT(deleted==1 && !nc_test_open_fds());
}
static void datagram_and_tun_partial_eagain_truncation_clock(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); uint8_t bytes[64]={1}; nc_buf b={bytes,sizeof bytes,0}; nc_endpoint from=s.endpoint;
    nc_test_send_short(false); NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){bytes,4})==NC_SYS && nc_test_calls("sendto")==1);
    NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){bytes,0})==NC_OK);
    nc_test_syscall_fail("sendto",EAGAIN,1); NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){bytes,4})==NC_AGAIN);
    nc_test_syscall_fail(NULL,0,0);
    nc_test_send_short(true); NC_ASSERT(nc_tun_write(io,(nc_span){bytes,24})==NC_SYS);
    nc_test_syscall_fail("write",EAGAIN,1); NC_ASSERT(nc_tun_write(io,(nc_span){bytes,24})==NC_AGAIN); nc_test_syscall_fail(NULL,0,0);
    nc_test_rx((nc_span){bytes,4},nc_test_source,MSG_TRUNC); nc_test_rx((nc_span){bytes,0},nc_test_source,0);
    uint8_t too_big[80]={0}; nc_test_rx((nc_span){too_big,sizeof too_big},nc_test_source,0);
    for (unsigned i=0;i<3;++i) NC_ASSERT(nc_udp_receive(io,&b,&from)==NC_DROP && !b.len && from.port==s.endpoint.port);
    NC_ASSERT(nc_udp_receive(io,&b,&from)==NC_AGAIN);
    nc_time now={0}; nc_test_syscall_fail("clock_gettime",EIO,2); NC_ASSERT(nc_clock_read(&now)==NC_SYS && !now.unix_sec);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void rebind_new_first_failure_preserves_and_fixed_collision(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); size_t start=nc_test_journal_count;
    NC_ASSERT(nc_udp_rebind(io)==NC_OK);
    int old=-1,newfd=-1; size_t bound=0,closed=0;
    for (size_t i=start;i<nc_test_journal_count;++i) {
        nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"socket")) newfd=r->fd;
        if (!strcmp(r->name,"bind")) bound=i;
        if (!strcmp(r->name,"close")) { old=r->fd; closed=i; }
    }
    NC_ASSERT(newfd!=old && bound<closed);
    nc_test_syscall_fail("bind",EIO,1); NC_ASSERT(nc_udp_rebind(io)==NC_SYS);
    uint8_t data=1; NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&data,1})==NC_OK);
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].fd==newfd);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    nc_test_linux_reset(); nc_netplan p; settings(&s,&p); s.listen_port=51821;
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && nc_udp_rebind(io)==NC_SYS);
    NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&data,1})==NC_OK); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void unauthenticated_receive_never_writes_tun(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=NULL; NC_ASSERT(nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    uint8_t bad[64]={4}; nc_test_rx((nc_span){bad,sizeof bad},nc_test_source,0); nc_test_poll_script(1,NULL);
    NC_ASSERT(nc_linux_run(io,e)==0 && !nc_test_tun_writes()); nc_stats st; nc_engine_stats(e,&st);
    NC_ASSERT(!memcmp(&st.endpoint,&s.endpoint,sizeof s.endpoint)); nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds());
}
static void authenticated_transport_writes_exact_ip_and_atomic_endpoint(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
    uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&k)==NC_OK);
    nc_engine_sent(a,NC_OK,now); nc_endpoint roam={{203,0,113,17},54321};
    nc_test_rx((nc_span){bytes,wire.len},roam,0); bytes[wire.len-1]^=1;
    uint8_t reply[24]; nc_test_ip4(reply,false); nc_test_tun_rx((nc_span){reply,24});
    nc_endpoint attack={{192,0,2,99},1111}; nc_test_rx((nc_span){bytes,wire.len},attack,0);
    nc_test_poll_script(1,NULL); NC_ASSERT(nc_linux_run(io,b)==0);
    NC_ASSERT(nc_test_tun_writes()==1);
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write"))
        NC_ASSERT(nc_test_journal[i].len==24 && !memcmp(nc_test_journal[i].data,packet,24));
    nc_stats st; nc_engine_stats(b,&st); NC_ASSERT(!memcmp(&st.endpoint,&roam,sizeof roam));
    NC_ASSERT(nc_test_calls("sendto")==1);
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto"))
        NC_ASSERT(!memcmp(&nc_test_journal[i].endpoint,&roam,sizeof roam));
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static unsigned previous_sends; static nc_linux *rebind_io; static int recycled_fd;
static void budget_hook(unsigned poll_number) {
    unsigned n=nc_test_calls("sendto"); NC_ASSERT(n-previous_sends<=8); previous_sends=n;
    if (poll_number==2) {
        nc_test_call *first=NULL;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto")) { first=&nc_test_journal[i]; break; }
        NC_ASSERT(first && n==1 && first->len==4);
    }
}
static void loop_retains_eagain_span_bounds_real_sends_and_yields(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); s.jc=20; s.jmin=s.jmax=4;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    nc_crypto *c=NULL; nc_engine *e=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={1000,1700000000,0}; NC_ASSERT(nc_engine_new(c,&s,now,&e)==NC_OK);
    uint8_t ip[24]; nc_test_ip4(ip,true); nc_test_tun_rx((nc_span){ip,24});
    nc_test_syscall_fail("sendto",EAGAIN,1); previous_sends=0; nc_test_poll_script(5,budget_hook);
    NC_ASSERT(nc_linux_run(io,e)==0); const nc_test_call *first=NULL,*second=NULL;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"sendto")) { if (!first) first=r; else if (!second) second=r; }
        if (!strcmp(r->name,"poll")) NC_ASSERT(r->arg>=1 && r->arg<=1000);
    }
    NC_ASSERT(first && second && first->len==second->len && !memcmp(first->data,second->data,first->len));
    NC_ASSERT(nc_test_calls("sendto")==22 && nc_test_calls("poll")==6);
    nc_stats st; nc_engine_stats(e,&st); NC_ASSERT(st.tx==21 && st.handshakes==1);
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void stale_fd_hook(unsigned n) {
    if (n!=2) return;
    NC_ASSERT(nc_test_calls("sendto")==1 && nc_udp_rebind(rebind_io)==NC_OK);
    nc_test_config_input((nc_span){(const uint8_t *)"synthetic",9}); recycled_fd=nc_test_open("synthetic",O_RDONLY);
}
static void rebind_cancels_pending_before_old_fd_reused(void) {
    nc_test_linux_reset(); nc_settings s; rebind_io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    uint8_t ip[24]; nc_test_ip4(ip,true); nc_test_tun_rx((nc_span){ip,24});
    nc_test_syscall_fail("sendto",EAGAIN,1); recycled_fd=-1; nc_test_poll_script(3,stale_fd_hook);
    NC_ASSERT(nc_linux_run(rebind_io,e)==0 && recycled_fd>=10);
    const nc_test_call *first=NULL;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto")) {
        if (!first) first=&nc_test_journal[i]; else NC_ASSERT(nc_test_journal[i].fd!=recycled_fd);
    }
    NC_ASSERT(first && first->fd==recycled_fd && nc_test_calls("sendto")>=2);
    nc_test_close(recycled_fd); nc_engine_free(e); nc_crypto_free(c); nc_linux_close(rebind_io); rebind_io=NULL;
    NC_ASSERT(!nc_test_open_fds());
}
static void cookie_destination_not_endpoint_and_not_later_recvfrom(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0}; nc_test_pair(c,&sa,&sb,&a,&b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
    uint8_t ip[24],bytes[1600],bad[3]={0}; nc_test_ip4(ip,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){ip,24},now)==NC_OK && nc_engine_next(a,now,&wire,&k)==NC_OK);
    nc_engine_sent(a,NC_OK,now); nc_endpoint challenger={{198,51,100,8},2222},later={{203,0,113,99},3333};
    for (unsigned i=0;i<32;++i) nc_test_rx((nc_span){bad,3},later,0);
    nc_test_rx((nc_span){bytes,wire.len},challenger,0); nc_test_rx((nc_span){bytes,wire.len},later,0);
    nc_test_syscall_fail("sendto",EAGAIN,1); nc_test_poll_script(6,NULL); NC_ASSERT(nc_linux_run(io,b)==0 && !nc_test_tun_writes());
    unsigned cookies=0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto")) {
        NC_ASSERT(nc_test_journal[i].len==64 && !memcmp(&nc_test_journal[i].endpoint,&challenger,sizeof challenger)); ++cookies;
    }
    NC_ASSERT(cookies==2); nc_stats st; nc_engine_stats(b,&st); NC_ASSERT(!memcmp(&st.endpoint,&sb.endpoint,sizeof sb.endpoint));
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* A packet operation may erase its touched bytes, never the unused 65 KiB
 * capacity. Sentinels make oversized wipes observable without timing tests. */
static void clean_prefix_only(const uint8_t *data,size_t dirty,size_t cap) {
    for (size_t i=0;i<dirty;++i) NC_ASSERT(data[i]==0);
    for (size_t i=dirty;i<cap;++i) NC_ASSERT(data[i]==0xa5);
}
static nc_linux *span_io; static bool retain_first;
static void span_hook(unsigned n) {
    if (n==2) {
        const nc_test_call *first=NULL;
        for (size_t i=0;i<nc_test_journal_count;++i)
            if (!strcmp(nc_test_journal[i].name,"sendto")) { first=&nc_test_journal[i]; break; }
        NC_ASSERT(first && first->len && first->len<sizeof span_io->tx);
        clean_prefix_only(span_io->ip,24,sizeof span_io->ip);
        if (retain_first) {
            NC_ASSERT(span_io->pending && span_io->pending_len==first->len);
            NC_ASSERT(!memcmp(span_io->tx,first->data,first->len));
            for (size_t i=first->len;i<sizeof span_io->tx;++i) NC_ASSERT(span_io->tx[i]==0xa5);
        } else clean_prefix_only(span_io->tx,first->len,sizeof span_io->tx);
    }
    if (n==3 && retain_first) {
        const nc_test_call *last=NULL;
        for (size_t i=0;i<nc_test_journal_count;++i)
            if (!strcmp(nc_test_journal[i].name,"sendto")) last=&nc_test_journal[i];
        NC_ASSERT(last && !span_io->pending);
        clean_prefix_only(span_io->tx,last->len,sizeof span_io->tx);
    }
}
static void transmit_wipes_packet_span_retains_again_and_clears_retry(void) {
    for (unsigned again=0;again<2;++again) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_engine *e=nc_test_established(c,&s,&f);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&s,&p,&span_io)==NC_OK);
        memset(span_io->ip,0xa5,sizeof span_io->ip); memset(span_io->tx,0xa5,sizeof span_io->tx);
        uint8_t ip[24]; nc_test_ip4(ip,true); nc_test_tun_rx((nc_span){ip,24});
        retain_first=again!=0; if (again) nc_test_syscall_fail("sendto",EAGAIN,1);
        nc_test_poll_script(again ? 2 : 1,span_hook); NC_ASSERT(nc_linux_run(span_io,e)==0);
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(span_io); span_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void received_span_hook(unsigned n) {
    if (n!=2) return;
    NC_ASSERT(nc_test_tun_writes()==1);
    clean_prefix_only(span_io->ip,24,sizeof span_io->ip);
    clean_prefix_only(span_io->rx,0,sizeof span_io->rx);
}
/* Borrowing must leave the former ciphertext copy buffer untouched even on
 * short TUN output or AGAIN; copying and then wiping the rx prefix fails. */
static void receive_wipes_packet_spans_including_short_tun_write(void) {
    for (unsigned write_mode=0;write_mode<3;++write_mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&sb,&p,&span_io)==NC_OK);
        memset(span_io->ip,0xa5,sizeof span_io->ip); memset(span_io->rx,0xa5,sizeof span_io->rx);
        uint8_t ip[24],bytes[1600]; nc_test_ip4(ip,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){ip,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
        nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        if (write_mode==1) nc_test_send_short(true);
        if (write_mode==2) nc_test_syscall_fail("write",EAGAIN,1);
        nc_test_poll_script(1,received_span_hook); NC_ASSERT(nc_linux_run(span_io,b)==(write_mode==1 ? 1 : 0));
        clean_prefix_only(span_io->ip,24,sizeof span_io->ip); clean_prefix_only(span_io->rx,0,sizeof span_io->rx);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(span_io); span_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void rejected_reads_erase_only_bytes_actually_written(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); uint8_t source[80]={1};
    uint8_t bytes[80]; nc_endpoint from=s.endpoint; nc_buf out={bytes,64,0};
    const size_t lengths[]={4,7,80},written[]={4,7,64};
    for (unsigned i=0;i<3;++i) {
        memset(bytes,0xa5,sizeof bytes); nc_endpoint peer=nc_test_source; if (i==1) peer.port=0;
        nc_test_rx((nc_span){source,lengths[i]},peer,i==0 ? MSG_TRUNC : 0);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len && from.port==s.endpoint.port);
        clean_prefix_only(bytes,written[i],sizeof bytes);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    }
    uint8_t big[65507],ip[65507]={0}; memset(big,0xa5,sizeof big); out=(nc_buf){big,sizeof big,0};
    nc_test_tun_rx((nc_span){ip,(size_t)s.mtu+1});
    NC_ASSERT(nc_tun_read(io,&out)==NC_DROP && !out.len); clean_prefix_only(big,(size_t)s.mtu+1,sizeof big);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void rebind_wipes_only_retained_output_span(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    memset(io->tx,0xa5,sizeof io->tx); io->pending=true; io->writable=true; io->pending_len=27;
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && !io->pending && !io->writable && !io->pending_len);
    clean_prefix_only(io->tx,27,sizeof io->tx); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void ordinary_io_drops_are_aggregated_without_per_packet_log(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    uint8_t bytes[65507]={0}; nc_test_rx((nc_span){bytes,4},nc_test_source,MSG_TRUNC);
    nc_test_tun_rx((nc_span){bytes,(size_t)s.mtu+1}); nc_test_poll_script(1,NULL);
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && saved);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,e);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(saved),STDERR_FILENO)>=0); NC_ASSERT(fclose(saved)==0);
    char log[NC_TEST_LOOP_LOG_CAP(1024)]={0}; rewind(capture); size_t n=fread(log,1,sizeof log-1,capture); NC_ASSERT(!ferror(capture) && fclose(capture)==0);
    NC_ASSERT(result==0 && n && strstr(log,"io_drops=2 ") && !strstr(log,"drop field="));
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void full_engine_queue_leaves_tun_input_unread(void) {
    for (unsigned available=0;available<3;available+=2) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
        nc_time now={1000,1700000000,0}; NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,now,&e)==NC_OK);
        uint8_t ip[24]; nc_test_ip4(ip,true);
        for (unsigned i=0;i<64-available;++i) NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},now)==NC_OK);
        for (unsigned i=0;i<5;++i) nc_test_tun_rx((nc_span){ip,24});
        nc_test_poll_script(3,NULL); NC_ASSERT(nc_linux_run(io,e)==0);
        nc_stats st; nc_engine_stats(e,&st);
        NC_ASSERT(nc_test_calls("tun-read")==available && st.queued==64 && !st.queue_drops);
        NC_ASSERT(nc_test_calls("sendto")>0); /* Timers/control still run while data is backpressured. */
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void backpressure_drain_hook(unsigned n) {
    unsigned sends=nc_test_calls("sendto"); NC_ASSERT(sends-previous_sends<=8); previous_sends=sends;
    if (n==2) NC_ASSERT(nc_test_calls("tun-read")==0 && sends==8);
    if (n==3) NC_ASSERT(nc_test_calls("tun-read")==8 && sends==16);
}
static void backpressure_resumes_and_drains_burst_in_packet_order(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sa,&p,&io)==NC_OK);
    /* Queue 64, then present another 96: the first poll must not consume TUN,
     * and each later poll may admit only the slots freed by eight sends. */
    for (unsigned i=0;i<160;++i) {
        uint8_t ip[24]; nc_test_ip4(ip,true); ip[20]=(uint8_t)i;
        if (i<64) NC_ASSERT(nc_engine_enqueue(a,(nc_span){ip,24},now)==NC_OK);
        else nc_test_tun_rx((nc_span){ip,24});
    }
    previous_sends=0; nc_test_poll_script(20,backpressure_drain_hook); NC_ASSERT(nc_linux_run(io,a)==0);
    nc_stats st; nc_engine_stats(a,&st); NC_ASSERT(!st.queue_drops && !st.queued && nc_test_calls("sendto")==160);
    unsigned received=0; uint8_t data[1600]; nc_buf ip={data,sizeof data,0}; nc_rx_result result;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i]; if (strcmp(r->name,"sendto")) continue;
        NC_ASSERT(nc_engine_receive(b,(nc_span){r->data,r->len},nc_test_source,(nc_time){2000,1700000001,0},&ip,&result)==NC_OK);
        NC_ASSERT(result.accept_endpoint && ip.len==24 && ip.data[20]==received); ++received;
    }
    NC_ASSERT(received==160); nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds());
}
static void ipv6_routes_use_ipv6_gateway_and_reverse_cleanup(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
    s.addresses[1]=(nc_cidr){6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3},64}; s.address_count=2;
    s.allowed[1]=s.addresses[1]; s.allowed[1].addr[15]=1; s.allowed[1].prefix=128; s.allowed_count=2;
    p.router_gateway6=(nc_ipaddr){6,{0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
    p.tun_routes[1]=s.allowed[1]; p.route_count=2;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    bool peer=false,tun=false;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (strcmp(r->name,"netlink") || r->arg!=RTM_NEWROUTE || r->route.family!=6) continue;
        NC_ASSERT(r->route.prefix==128);
        peer|=r->route.addr[15]==3 && r->gateway.family==6 && r->gateway.addr[1]==1 && r->oif==3;
        tun|=r->route.addr[15]==1 && !r->gateway.family && r->oif==7;
    }
    NC_ASSERT(peer && tun); size_t before=nc_test_journal_count; nc_linux_close(io);
    unsigned deleted=0;
    for (size_t i=before;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"netlink") && nc_test_journal[i].arg==RTM_DELROUTE) {
        const nc_test_call *r=&nc_test_journal[i];
        const unsigned families[]={6,4,6,4},tails[]={1,1,3,3},interfaces[]={7,7,3,2};
        NC_ASSERT(deleted<4 && r->route.family==families[deleted]);
        NC_ASSERT(r->route.addr[r->route.family==6 ? 15 : 3]==tails[deleted] && r->oif==interfaces[deleted]);
        ++deleted;
    }
    NC_ASSERT(deleted==4 && !nc_test_open_fds());
}
static void egress_settings(nc_settings *s,nc_netplan *p) {
    settings(s,p);
    s->allowed[0]=(nc_cidr){.family=4};
    p->router_egress_source=s->addresses[0];
}
static unsigned egress_events(unsigned *events,size_t capacity,bool routeros,uint32_t lookup_priority) {
    unsigned count=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (strcmp(r->name,"netlink")) continue;
        const struct nlmsghdr *h=(const void *)r->data;
        unsigned event;
        if (r->arg==RTM_NEWRULE || r->arg==RTM_DELRULE) {
            const struct fib_rule_hdr *m=NLMSG_DATA(h);
            const bool lookup=m->action==FR_ACT_TO_TBL;
            NC_ASSERT(!routeros || lookup);
            NC_ASSERT(m->family==AF_INET && m->src_len==32 && !m->dst_len && !m->tos && !m->flags);
            NC_ASSERT(lookup ? m->table==240 : m->action==FR_ACT_UNREACHABLE && !m->table);
            int left=(int)(h->nlmsg_len-NLMSG_LENGTH(sizeof *m));
            unsigned attrs=0;
            for (const struct rtattr *a=(const void *)((const uint8_t *)m+NLMSG_ALIGN(sizeof *m));
                 RTA_OK(a,left);a=RTA_NEXT(a,left)) {
                switch (a->rta_type) {
                case FRA_SRC:
                    NC_ASSERT(RTA_PAYLOAD(a)==4 && !memcmp(RTA_DATA(a),(uint8_t[]){10,10,31,3},4));
                    attrs|=1; break;
                case FRA_IIFNAME:
                    NC_ASSERT(RTA_PAYLOAD(a)==6 && !memcmp(RTA_DATA(a),"veth4",6));
                    attrs|=2; break;
                case FRA_PRIORITY: {
                    uint32_t priority;
                    NC_ASSERT(RTA_PAYLOAD(a)==sizeof priority);
                    memcpy(&priority,RTA_DATA(a),sizeof priority);
                    NC_ASSERT(priority==(lookup ? lookup_priority : 32765u));
                    attrs|=4; break;
                }
                case FRA_PROTOCOL:
                    NC_ASSERT(RTA_PAYLOAD(a)==1 && *(const uint8_t *)RTA_DATA(a)==RTPROT_STATIC);
                    attrs|=8; break;
                default: NC_ASSERT(false);
                }
            }
            NC_ASSERT(!left && attrs==15);
            event=r->arg==RTM_NEWRULE ? (lookup ? 3u : 1u) : (lookup ? 4u : 6u);
        } else if (r->arg==RTM_NEWROUTE || r->arg==RTM_DELROUTE) {
            const struct rtmsg *m=NLMSG_DATA(h);
            if (r->route.prefix) { NC_ASSERT(m->rtm_table==RT_TABLE_MAIN); continue; }
            NC_ASSERT(m->rtm_table==240 && m->rtm_family==AF_INET && m->rtm_protocol==RTPROT_STATIC);
            NC_ASSERT(!r->gateway.family);
            if (m->rtm_type==RTN_UNREACHABLE) {
                NC_ASSERT(routeros && !r->oif && m->rtm_scope==RT_SCOPE_UNIVERSE);
                int left=RTM_PAYLOAD(h);
                const struct rtattr *a=RTM_RTA(m);
                uint32_t metric;
                NC_ASSERT(RTA_OK(a,left) && a->rta_type==RTA_PRIORITY && RTA_PAYLOAD(a)==sizeof metric);
                memcpy(&metric,RTA_DATA(a),sizeof metric);
                (void)RTA_NEXT(a,left);
                NC_ASSERT(metric==32767 && !left);
                event=r->arg==RTM_NEWROUTE ? 1 : 6;
            } else {
                NC_ASSERT(m->rtm_type==RTN_UNICAST && m->rtm_scope==RT_SCOPE_LINK && r->oif==7);
                event=r->arg==RTM_NEWROUTE ? 2 : 5;
            }
        } else continue;
        NC_ASSERT(count<capacity);
        events[count++]=event;
    }
    return count;
}
static void exercise_router_egress_layout(bool routeros,uint32_t local_priority) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; egress_settings(&s,&p);
    if (routeros) nc_test_egress_rule_priorities(local_priority,local_priority+1,local_priority+2);
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    int main_fd=io->nl,egress_fd=io->egress.nl;
    NC_ASSERT(main_fd>=0 && egress_fd>=0 && main_fd!=egress_fd);
    nc_linux_close(io);
    unsigned events[6];
    NC_ASSERT(egress_events(events,6,routeros,routeros ? local_priority : 32764)==6 &&
        !memcmp(events,(unsigned[]){1,2,3,4,5,6},sizeof events));
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (strcmp(r->name,"netlink") || r->arg==RTM_GETLINK) continue;
        if (r->arg==RTM_NEWLINK || r->route.prefix) NC_ASSERT(r->fd==main_fd);
        else NC_ASSERT(r->fd==egress_fd);
    }
    NC_ASSERT(!nc_test_open_fds());
}
static void router_egress_keeps_private_default_and_cleans_owned_objects(void) {
    exercise_router_egress_layout(false,0);
    exercise_router_egress_layout(true,1);
    exercise_router_egress_layout(true,200);
    exercise_router_egress_layout(true,0);
}
static void router_egress_refuses_conflicts_and_strict_tun_reverse_path(void) {
    for (unsigned mode=0;mode<6;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; egress_settings(&s,&p);
        nc_test_egress_preflight(mode==0,mode==1);
        if (mode==2) nc_test_forwarding("all/rp_filter","1\n");
        if (mode==3) nc_test_forwarding("ncawg0/rp_filter","1\n");
        if (mode==4) nc_test_egress_rule_priorities(200,200,202);
        if (mode==5) nc_test_egress_rule_priorities(200,201,199);
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io);
        NC_ASSERT(!egress_events(NULL,0,false,0) && !nc_test_open_fds());
    }
}
static void router_egress_preserves_guard_on_uncertain_lookup_mutation(void) {
    for (unsigned mode=0;mode<6;++mode) {
        bool routeros=mode>=3;
        unsigned fault=mode%3;
        nc_test_linux_reset(); nc_settings s; nc_netplan p; egress_settings(&s,&p);
        if (routeros) nc_test_egress_rule_priorities(200,201,202);
        nc_test_ack_at(fault==0 ? 2 : 1,fault==2 ? 10 : 9);
        nc_linux *io=NULL;
        NC_ASSERT(nc_linux_open(&s,&p,&io)==(fault==2 ? NC_OK : NC_SYS));
        nc_linux_close(io);
        unsigned events[6];
        const unsigned expected[][5]={{1,2,3,5,6},{1,2,3,5,0},{1,2,3,4,5}};
        const size_t count=fault==1 ? 4 : 5;
        NC_ASSERT(egress_events(events,6,routeros,routeros ? 200 : 32764)==count &&
            !memcmp(events,expected[fault],count*sizeof events[0]));
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void gro_ancillary_bounds_reject_whole_aggregate_and_keep_neighbours(void) {
    for (unsigned mode=0;mode<22;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        uint8_t source[65536],bytes[65540]; for (size_t i=0;i<sizeof source;++i) source[i]=(uint8_t)(i+1);
        union { struct cmsghdr align; uint8_t bytes[128]; } control={0};
        int segment=mode==1 ? 10 : mode==2 ? 0 : mode==3 ? -1 : mode==4 ? 11 : mode==5 ? 65508 : 4;
        struct cmsghdr h={.cmsg_level=IPPROTO_UDP,.cmsg_type=UDP_GRO,.cmsg_len=CMSG_LEN(sizeof(int))};
        size_t used=CMSG_SPACE(sizeof(int)),returned=SIZE_MAX,total=mode==21 ? 65508 : 10;
        if (mode==6) --h.cmsg_len;
        if (mode==7) ++h.cmsg_len;
        if (mode==13) h.cmsg_len=(socklen_t)-1;
        if (mode==14) h.cmsg_len=0;
        if (mode==16) h.cmsg_level=IPPROTO_IP;
        if (mode==17) h.cmsg_type=UDP_SEGMENT;
        memcpy(control.bytes,&h,sizeof h); memcpy(control.bytes+CMSG_LEN(0),&segment,sizeof segment);
        if (mode==8 || mode==9 || mode==18) {
            if (mode==18) { struct cmsghdr unrelated=h; unrelated.cmsg_level=SOL_SOCKET; unrelated.cmsg_type=1234; memcpy(control.bytes,&unrelated,sizeof unrelated); }
            memcpy(control.bytes+used,&h,sizeof h); if (mode==9) segment=3;
            memcpy(control.bytes+used+CMSG_LEN(0),&segment,sizeof segment); used*=2;
        }
        if (mode==12) returned=2*CMSG_SPACE(sizeof(int))+1;
        if (mode==15) used=1;
        if (mode==19) used+=sizeof(struct cmsghdr)-1;
        if (mode==20) used=CMSG_LEN(sizeof(int));
        nc_test_rx((nc_span){source,total},s.endpoint,mode==10 ? MSG_CTRUNC : mode==11 ? MSG_TRUNC : 0);
        if (mode!=21) nc_test_rx_control((nc_span){control.bytes,used},returned);
        nc_endpoint neighbour=s.endpoint; ++neighbour.port;
        nc_test_rx((nc_span){source+20,3},neighbour,0);
        bool valid=mode==0 || mode==1 || mode==16 || mode==17 || mode==18 || mode==20;
        nc_endpoint from=neighbour; nc_buf out={bytes,65507,99}; memset(bytes,0xa5,sizeof bytes);
        if (!valid) {
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len && from.port==neighbour.port);
            size_t dirty=total<out.cap ? total : out.cap; zero_bytes(bytes,dirty); NC_ASSERT(bytes[dirty]==0xa5);
        } else {
            unsigned count=mode==1 || mode==16 || mode==17 ? 1 : 3;
            size_t offset=0;
            for (unsigned i=0;i<count;++i) {
                size_t want=count==1 ? 10 : i==2 ? 2 : 4;
                NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==want && from.port==s.endpoint.port && !memcmp(bytes,source+offset,want));
                offset+=want;
            }
        }
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==3 && from.port==neighbour.port && !memcmp(bytes,source+20,3));
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io) && nc_test_calls("recvmmsg")==1);
        bool trunc=mode==10 || mode==11;
        NC_ASSERT(io->udp_gro_truncated==(trunc ? 1u : 0u));
        NC_ASSERT(io->udp_gro_bad_control==(!valid && !trunc && mode!=21 ? 1u : 0u));
        zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void gro_segment_capacity_and_aggregate_bound_preserve_fifo(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t source[65536],bytes[65538]; memset(source,0x53,sizeof source);
    nc_test_rx((nc_span){source,10},s.endpoint,0); gro_control(4);
    nc_buf out={bytes,2,99}; nc_endpoint from=s.endpoint; ++from.port; uint16_t sentinel=from.port;
    memset(bytes,0xa5,sizeof bytes);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len && from.port==sentinel);
    clean_prefix_only(bytes,2,sizeof bytes); NC_ASSERT(io->udp_rx.offset[0]==4);
    out.cap=sizeof bytes;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==2 && io->udp_gro_segments==3);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN);
    nc_test_rx((nc_span){source,sizeof source},s.endpoint,0); gro_control(32768);
    for (unsigned i=0;i<2;++i) {
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,source,32768));
    }
    NC_ASSERT(io->udp_gro_max_aggregate==65536 && io->udp_gro_aggregates==2 && io->udp_gro_segments==5);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN);
    nc_test_rx((nc_span){source,65536},s.endpoint,0);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len); /* not an individual 65536-byte wire */
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN);
    nc_endpoint other=s.endpoint; ++other.port;
    nc_test_rx((nc_span){source+21,3},other,0);
    nc_endpoint third=other; ++third.port;
    nc_test_rx((nc_span){source,12},third,0); gro_control(4);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==3 && from.port==other.port && !memcmp(bytes,source+21,3));
    for (unsigned i=0;i<3;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4 && from.port==third.port);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN);
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void gro_setup_fallback_readback_unknown_and_new_first_failure(void) {
    const int errors[]={0,ENOPROTOOPT,EOPNOTSUPP,EPERM,EACCES,EIO,EINVAL,ENOMEM};
    for (unsigned mode=0;mode<8;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL; char log[NC_TEST_LOOP_LOG_CAP(1024)];
        nc_test_gro_option(errors[mode],0,1,sizeof(int));
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==(mode<5 ? NC_OK : NC_SYS));
        if (mode>=5) NC_ASSERT(!io && !nc_test_open_fds());
        else {
            NC_ASSERT(io->gro.configured==(mode==0) && io->gro.readback_ok==(mode==0) && io->gro.readback==(mode==0));
            if (mode) NC_ASSERT(strstr(log,"field=UDP_GRO configured=0") && diagnostic(log,"errno")== (unsigned)errors[mode]);
            size_t set=SIZE_MAX,bound=0;
            for (size_t i=0;i<nc_test_journal_count;++i) {
                const nc_test_call *r=&nc_test_journal[i];
                if (!strcmp(r->name,"setsockopt") && r->flags==IPPROTO_UDP && r->arg==UDP_GRO) { set=i; NC_ASSERT(r->oif==1); }
                if (!strcmp(r->name,"bind") && r->fd==io->udp) bound=i;
            }
            NC_ASSERT(set<bound);
            uint8_t bytes[12]={1}; nc_test_rx((nc_span){bytes,12},s.endpoint,0); gro_control(4);
            nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0}; NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4);
            int old=io->udp; uint64_t generation=io->generation; nc_udp_gro state=io->gro;
            nc_test_gro_option(EIO,0,1,sizeof(int));
            NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp==old && io->generation==generation && !memcmp(&io->gro,&state,sizeof state));
            NC_ASSERT(io->udp_rx.offset[0]==4 && nc_udp_receive(io,&out,&from)==NC_OK && out.len==4);
            nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
        }
    }
    for (unsigned mode=0;mode<6;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); nc_linux *io=NULL; char log[NC_TEST_LOOP_LOG_CAP(1024)];
        int error=mode==0 ? ENOPROTOOPT : mode==1 ? EIO : 0;
        nc_test_gro_option(0,error,mode==4 ? 2 : mode==5 ? 0 : 1,mode==2 ? 1 : mode==3 ? 8 : sizeof(int));
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_OK && io->gro.configured);
        NC_ASSERT(io->gro.readback_ok==(mode==5) && !io->gro.readback);
        if (mode!=5) NC_ASSERT(strstr(log,"field=UDP_GRO_readback configured=1") && diagnostic(log,"errno")>0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *gro_budget_io; static unsigned gro_previous_sends;
static uint64_t gro_previous_segments;
static void gro_budget_hook(unsigned n) {
    unsigned sends=nc_test_calls("sendto"); NC_ASSERT(sends-gro_previous_sends<=8); gro_previous_sends=sends;
    NC_ASSERT(gro_budget_io->udp_gro_segments-gro_previous_segments<=8); gro_previous_segments=gro_budget_io->udp_gro_segments;
    if (n==2) {
        NC_ASSERT(gro_budget_io->udp_gro_segments==8 && nc_test_tun_writes()==8 && sends==8);
        NC_ASSERT(gro_budget_io->udp_rx.next==0 && gro_budget_io->udp_rx.offset[0]>0);
        nc_test_poll_ready(0,0);
    }
    if (n==3) NC_ASSERT(gro_budget_io->udp_gro_segments==16 && nc_test_tun_writes()==16 && sends==16);
    if (n==4) NC_ASSERT(sends==17);
}
static void gro_logical_rx8_yields_tx8_and_resumes_one_aggregate(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    NC_ASSERT(nc_linux_open(&sb,&p,&gro_budget_io)==NC_OK);
    uint8_t packet[24],aggregate[16000]; size_t total=0,segment=0;
    for (unsigned i=0;i<96;++i) {
        nc_test_ip4(packet,true); packet[20]=(uint8_t)i; nc_engine_tick(a,now);
        nc_buf wire={aggregate+total,sizeof aggregate-total,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
        nc_engine_sent(a,NC_OK,now); if (!i) segment=wire.len; else NC_ASSERT(segment==wire.len); total+=wire.len;
    }
    nc_test_rx((nc_span){aggregate,total},nc_test_source,0); gro_control((int)segment);
    nc_test_ip4(packet,false); for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,24},now)==NC_OK);
    gro_previous_sends=0; gro_previous_segments=0; nc_test_poll_script(13,gro_budget_hook); NC_ASSERT(nc_linux_run(gro_budget_io,b)==0);
    unsigned writes=0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
        const nc_test_call *r=&nc_test_journal[i]; nc_test_ip4(packet,true); packet[20]=(uint8_t)writes;
        NC_ASSERT(writes<96 && r->len==24 && !memcmp(r->data,packet,24)); ++writes;
    }
    NC_ASSERT(writes==96 && gro_budget_io->udp_gro_aggregates==1 && gro_budget_io->udp_rx_batches==1 && !gro_budget_io->engine_rx_rejects);
    zero_bytes(gro_budget_io->udp_rx.data,sizeof gro_budget_io->udp_rx.data); batch_metadata_zero(gro_budget_io,0);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(gro_budget_io); gro_budget_io=NULL; NC_ASSERT(!nc_test_open_fds());
}
static void gro_bad_or_replayed_segment_does_not_cancel_valid_neighbours(void) {
    for (unsigned replay=0;replay<2;++replay) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
        uint8_t packets[3][24],aggregate[4800]; size_t total=0,segment=0;
        for (unsigned i=0;i<3;++i) {
            nc_test_ip4(packets[i],true); packets[i][20]=(uint8_t)(11+i);
            nc_buf wire={aggregate+total,sizeof aggregate-total,0}; nc_kind kind;
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packets[i],24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
            nc_engine_sent(a,NC_OK,now); if (!i) segment=wire.len; else NC_ASSERT(segment==wire.len); total+=wire.len;
        }
        if (replay) memcpy(aggregate+segment,aggregate,segment); else aggregate[2*segment-1]^=1;
        nc_test_rx((nc_span){aggregate,total},nc_test_source,0); gro_control((int)segment);
        nc_test_poll_script(1,NULL); NC_ASSERT(nc_linux_run(io,b)==0);
        unsigned writes=0;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
            const nc_test_call *r=&nc_test_journal[i]; NC_ASSERT(writes<2 && r->len==24 && !memcmp(r->data,packets[writes ? 2 : 0],24)); ++writes;
        }
        NC_ASSERT(writes==2 && io->engine_rx_rejects==1 && io->udp_gro_segments==3 && !io->udp_gro_bad_control);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void gro_partial_aggregate_rebind_preserves_or_cancels_all_retained_output(void) {
    for (unsigned mode=0;mode<4;++mode) {
        bool failed=mode%2, fatal_marker=mode>=2;
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        uint8_t aggregate[12]={1,2,3,4,5,6,7,8,9,10,11,12},bytes[16];
        nc_test_rx((nc_span){aggregate,sizeof aggregate},s.endpoint,0); gro_control(4);
        if (fatal_marker) nc_test_syscall_fail("recvmmsg",EIO,2);
        nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4 && !memcmp(bytes,aggregate,4));
        NC_ASSERT(io->udp_rx.offset[0]==4 && !memcmp(io->udp_rx.data+4,aggregate+4,8));
        /* A short receive leaves a later error to the next explicit service. */
        if (fatal_marker) nc_udp_refill(io);
        NC_ASSERT(io->udp_rx.terminal==(fatal_marker ? NC_SYS : NC_AGAIN) && io->udp_rx.terminal_errno==(fatal_marker ? EIO : EAGAIN));
        io->pending=io->writable=io->cookie_associated=true; io->pending_len=19; io->tun_pending_len=24;
        memset(io->tx,0x71,19); memset(io->tun_pending,0x72,24); io->pending_to=io->cookie_to=s.endpoint;
        int old=io->udp; uint64_t generation=io->generation;
        if (failed) nc_test_syscall_fail("bind",EIO,1);
        NC_ASSERT(nc_udp_rebind(io)==(failed ? NC_SYS : NC_OK));
        if (failed) {
            NC_ASSERT(io->udp==old && io->generation==generation && io->udp_rx.offset[0]==4 && io->pending && io->writable && io->cookie_associated);
            NC_ASSERT(io->udp_rx.terminal==(fatal_marker ? NC_SYS : NC_AGAIN) && io->udp_rx.terminal_errno==(fatal_marker ? EIO : EAGAIN));
            NC_ASSERT(io->pending_len==19 && io->tun_pending_len==24 && io->pending_to.port==s.endpoint.port && io->cookie_to.port==s.endpoint.port);
            for (unsigned i=0;i<19;++i) NC_ASSERT(io->tx[i]==0x71);
            for (unsigned i=0;i<24;++i) NC_ASSERT(io->tun_pending[i]==0x72);
            for (unsigned i=1;i<3;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4 && !memcmp(bytes,aggregate+4*i,4));
            NC_ASSERT(nc_udp_receive(io,&out,&from)==(fatal_marker ? NC_SYS : NC_AGAIN) && errno==(fatal_marker ? EIO : EAGAIN) && !nc_udp_buffered(io));
        } else {
            NC_ASSERT(io->udp!=old && io->generation==generation+1 && !nc_udp_buffered(io) && !io->pending && !io->tun_pending_len);
            NC_ASSERT(!io->udp_rx.terminal_errno);
            zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0); zero_bytes(io->tx,19); zero_bytes(io->tun_pending,24);
        }
        nc_linux_pending_clear(io); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *gro_exit_io; static nc_crypto *gro_exit_crypto; static unsigned gro_exit_mode;
static void gro_exit_hook(unsigned n) {
    if (n!=1) return;
    const nc_test_call *p=&nc_test_journal[nc_test_journal_count-1]; NC_ASSERT(!strcmp(p->name,"poll") && p->arg==0);
    NC_ASSERT(gro_exit_io->udp_rx.next==0 && gro_exit_io->udp_rx.offset[0]>0);
    if (gro_exit_mode==1) nc_test_syscall_fail("poll",EIO,1);
    if (gro_exit_mode==2) nc_test_syscall_fail("clock_gettime",EIO,1);
    if (gro_exit_mode==3) nc_test_poll_fault(POLLERR);
    if (gro_exit_mode==4) nc_test_syscall_fail("write",EIO,1);
    if (gro_exit_mode==5) nc_test_crypto_fault(gro_exit_crypto,NC_CRYPTO,1);
}
static void gro_partial_aggregate_signal_and_fatal_exit_erase_remaining_bytes(void) {
    for (gro_exit_mode=0;gro_exit_mode<7;++gro_exit_mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&sb,&p,&gro_exit_io)==NC_OK); gro_exit_crypto=c;
        uint8_t packet[24],aggregate[4800],bytes[1600]; size_t total=0,segment=0;
        for (unsigned i=0;i<3;++i) {
            nc_test_ip4(packet,true); packet[20]=(uint8_t)i;
            nc_buf wire={aggregate+total,sizeof aggregate-total,0}; nc_kind kind;
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
            nc_engine_sent(a,NC_OK,now); if (!i) segment=wire.len; else NC_ASSERT(segment==wire.len); total+=wire.len;
        }
        nc_test_rx((nc_span){aggregate,total},nc_test_source,0); gro_control((int)segment);
        nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0}; NC_ASSERT(nc_udp_receive(gro_exit_io,&out,&from)==NC_OK);
        NC_ASSERT(gro_exit_io->udp_rx.offset[0]==segment && !memcmp(gro_exit_io->udp_rx.data+segment,aggregate+segment,total-segment));
        nc_test_poll_ready(0,0); nc_test_poll_script(gro_exit_mode ? 1 : 0,gro_exit_hook);
        bool error=gro_exit_mode>=1 && gro_exit_mode<=5;
        NC_ASSERT(nc_linux_run(gro_exit_io,b)==(error ? 1 : 0));
        NC_ASSERT(nc_test_tun_writes()==(gro_exit_mode==6 ? 2u : gro_exit_mode==4 ? 1u : 0u));
        zero_bytes(gro_exit_io->udp_rx.data,sizeof gro_exit_io->udp_rx.data); batch_metadata_zero(gro_exit_io,0);
        NC_ASSERT(!gro_exit_io->udp_rx.next && !gro_exit_io->udp_rx.count);
        nc_test_crypto_fault(c,NC_OK,0); gro_exit_crypto=NULL;
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(gro_exit_io); gro_exit_io=NULL; NC_ASSERT(!nc_test_open_fds());
    }
}
static void gro_diagnostics_are_ordered_numeric_and_saturate(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    io->udp_rx_calls=io->udp_rx_batches=io->udp_rx_messages=UINT64_MAX-1;
    io->udp_rx_prefills=UINT64_MAX-1;
    io->udp_gro_aggregates=io->udp_gro_segments=io->udp_gro_bad_control=io->udp_gro_truncated=UINT64_MAX-1;
    uint8_t packet[12]={1},bytes[16]; nc_test_rx((nc_span){packet,12},s.endpoint,0); gro_control(4);
    nc_test_rx((nc_span){packet,12},s.endpoint,0); nc_test_rx_control((nc_span){packet,1},SIZE_MAX);
    nc_test_rx((nc_span){packet,12},s.endpoint,MSG_TRUNC|MSG_CTRUNC);
    nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    for (unsigned i=0;i<3;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && nc_udp_receive(io,&out,&from)==NC_DROP && nc_udp_receive(io,&out,&from)==NC_AGAIN);
    nc_test_rx((nc_span){packet,12},s.endpoint,0);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && nc_udp_receive(io,&out,&from)==NC_AGAIN);
    nc_test_poll_script(0,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,e,log,sizeof log)==0);
    const char *fields[]={"udp_gro_configured","udp_gro_readback_ok","udp_gro_readback","udp_rx_calls","udp_rx_batches","udp_rx_messages","udp_rx_max_batch","udp_gro_aggregates","udp_gro_segments","udp_gro_max_aggregate","udp_gro_bad_control","udp_gro_truncated"};
    const uint64_t values[]={1,1,1,UINT64_MAX,UINT64_MAX,UINT64_MAX,3,UINT64_MAX,UINT64_MAX,12,UINT64_MAX,UINT64_MAX};
    const char *line=strstr(log,"io_diag udp_gro_configured="),*cursor=line; NC_ASSERT(line); cursor+=8;
    for (unsigned i=0;i<12;++i) {
        NC_ASSERT(!strncmp(cursor,fields[i],strlen(fields[i])) && cursor[strlen(fields[i])]=='=' && diagnostic(line,fields[i])==values[i]);
        cursor+=strlen(fields[i])+1; NC_ASSERT(isdigit((unsigned char)*cursor));
        while (isdigit((unsigned char)*cursor)) ++cursor;
        NC_ASSERT(*cursor==(i==11 ? '\n' : ' ')); ++cursor;
    }
    NC_ASSERT((size_t)(cursor-line)<512 && !strncmp(cursor,"io_diag udp_rx_prefills=",23));
    NC_ASSERT(diagnostic(cursor,"udp_rx_prefills")==UINT64_MAX && diagnostic(cursor,"udp_rx_max_prefill")==3 && diagnostic(cursor,"udp_rx_arena_high_water")==192);
    char fourth[256]; NC_ASSERT(snprintf(fourth,sizeof fourth,"io_diag udp_rx_prefills=%" PRIu64 " udp_rx_max_prefill=3 udp_rx_arena_high_water=192\n",UINT64_MAX)>0);
    NC_ASSERT(!strncmp(cursor,fourth,strlen(fourth)) && strstr(cursor+strlen(fourth),"udp_setup_requested="));
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Mutations caught: shallow prefetch, refill of a live generation, losing
 * endpoints/raw lengths, or treating the 513th object as already owned. */
static void packed_prefill_owns_512_and_leaves_513_in_kernel(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t packet[17],bytes[32];
    for (unsigned i=0;i<513;++i) {
        memset(packet,(int)(i%251+1),sizeof packet); nc_endpoint peer=s.endpoint; peer.port=(uint16_t)(9000+i);
        nc_test_rx((nc_span){packet,sizeof packet},peer,0);
    }
    nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==17 && bytes[0]==1 && from.port==9000);
    NC_ASSERT(io->udp_rx.count==512 && io->udp_rx.next==1 && nc_test_rx_available()==1);
    unsigned calls=nc_test_calls("recvmmsg"); NC_ASSERT(calls<=512 && io->udp_rx_max_batch<=32);
    for (unsigned i=1;i<512;++i) {
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==17 && from.port==9000+i);
        for (size_t j=0;j<17;++j) NC_ASSERT(bytes[j]==i%251+1);
        NC_ASSERT(nc_test_calls("recvmmsg")==calls && nc_test_rx_available()==1);
    }
    NC_ASSERT(nc_udp_buffered(io) && nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && from.port==9512 && bytes[0]==11);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    NC_ASSERT(io->udp_rx_prefills==2 && io->udp_rx_max_prefill==512 && io->udp_rx_arena_high_water==32768);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Mutations caught: memcpy on overlap, full-source wipe after memmove,
 * retaining stale copies, smaller-than-65536 admission windows, or overflow. */
static void packed_compaction_overlap_and_capacity_erase_only_owned_bytes(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t small[13],full[65536],bytes[65538]; memset(small,0x39,sizeof small);
    for (size_t i=0;i<sizeof full;++i) full[i]=(uint8_t)(i%251+1);
    nc_test_rx((nc_span){small,sizeof small},s.endpoint,0);
    nc_test_rx((nc_span){full,sizeof full},s.endpoint,0); gro_control(32768);
    nc_test_rx((nc_span){small,sizeof small},s.endpoint,0);
    /* 0..12, 64..65599, 65600..65612 are retained after packing. The
     * second object overlaps its source by64 bytes; its stale tail must go. */
    uint8_t *arena=io->udp_rx.data; arena[3*65536]=0xa5;
    nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==13 && !memcmp(bytes,small,13));
    NC_ASSERT(!memcmp(arena+64,full,65536) && !memcmp(arena+65600,small,13));
    zero_bytes(arena,64); zero_bytes(arena+65613,3*65536-65613); NC_ASSERT(arena[3*65536]==0xa5);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full,32768));
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full+32768,32768));
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==13 && !memcmp(bytes,small,13));
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    zero_bytes(arena,3*65536); NC_ASSERT(arena[3*65536]==0xa5);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    nc_test_linux_reset(); io=opened(&s);
    for (unsigned i=0;i<32;++i) { nc_test_rx((nc_span){full,sizeof full},s.endpoint,0); gro_control(32768); }
    nc_test_rx((nc_span){small,sizeof small},s.endpoint,0);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full+(i%2)*32768,32768));
    NC_ASSERT(nc_test_calls("recvmmsg")==1 && nc_test_rx_available()==1 && io->udp_rx_max_prefill==32 && io->udp_rx_arena_high_water==2097152);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==13);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Mutations caught: surfacing fatal before accepted prefix, retrying EINTR,
 * discarding raw too-large length, clearing prefix on impossible counts,
 * replaying a terminal marker, or clearing the whole reserve on EAGAIN. */
static void packed_partial_prefix_defers_status_and_preserves_raw_metadata(void) {
    const int errors[]={EAGAIN,EINTR,EIO,ENOSYS};
    for (unsigned mode=0;mode<7;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_test_batch_limit(1);
        uint8_t packet[17],bytes[40]; memset(packet,0x49,sizeof packet);
        nc_test_rx((nc_span){packet,sizeof packet},s.endpoint,0);
        nc_test_rx((nc_span){packet,sizeof packet},s.endpoint,0);
        if (mode<4) nc_test_syscall_fail("recvmmsg",errors[mode],3);
        else if (mode<6) nc_test_batch_result_at(mode==4 ? 0 : 33,3);
        else nc_test_rx_metadata(AF_INET,sizeof(struct sockaddr_in),65537);
        uint8_t *arena=io->udp_rx.data; arena[2097151]=0xa5;
        nc_buf out={bytes,sizeof bytes,99}; nc_endpoint from=s.endpoint;
        /* These artificial single-object returns represent separate services;
         * explicitly admit both prefixes and the following observation. */
        for (unsigned service=0;service<3;++service) nc_udp_refill(io);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==17 && !memcmp(bytes,packet,17));
        NC_ASSERT(nc_test_calls("recvmmsg")==3 && io->udp_rx.count==2 && !nc_test_rx_available());
        NC_ASSERT(nc_udp_receive(io,&out,&from)==(mode==6 ? NC_DROP : NC_OK));
        if (mode!=6) NC_ASSERT(out.len==17 && !memcmp(bytes,packet,17));
        else NC_ASSERT(!out.len && io->udp_rx_messages==2);
        NC_ASSERT(nc_udp_buffered(io)); errno=0;
        NC_ASSERT(nc_udp_receive(io,&out,&from)==(mode<2 || mode==6 ? NC_AGAIN : NC_SYS) && !out.len && !nc_udp_buffered(io));
        NC_ASSERT(errno==(mode<4 ? errors[mode] : mode<6 ? EPROTO : EAGAIN));
        NC_ASSERT(nc_test_calls("recvmmsg")==3 && arena[2097151]==0xa5);
        zero_bytes(arena,128); /* source prefix survives failed staging */
        if (mode<4 || mode==6) zero_bytes(arena,2097151);
        else zero_bytes(arena,128+31*65536); /* only new write windows */
        nc_test_syscall_fail(NULL,0,0);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && nc_test_calls("recvmmsg")==4 && !nc_udp_buffered(io));
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *packed_terminal_io; static unsigned packed_terminal_mode;
static void packed_terminal_hook(unsigned n) {
    const nc_test_call *p=&nc_test_journal[nc_test_journal_count-1]; NC_ASSERT(!strcmp(p->name,"poll"));
    if (n>=2) nc_test_poll_ready(0,0);
    if (n==2) {
        NC_ASSERT(nc_udp_buffered(packed_terminal_io));
        if (packed_terminal_mode==3) {
            NC_ASSERT(p->arg>0 && packed_terminal_io->tun_pending_len==24 && nc_test_tun_writes()==1);
        } else {
            NC_ASSERT(p->arg==0 && packed_terminal_io->udp_rx.next==8 && packed_terminal_io->engine_rx_rejects==8);
        }
    }
    if (n==3) {
        if (packed_terminal_mode==3) { NC_ASSERT(p->arg>0 && nc_test_tun_writes()==1); nc_test_poll_ready(0,POLLOUT); }
        else NC_ASSERT(p->arg==0 && nc_udp_buffered(packed_terminal_io));
    }
    if (packed_terminal_mode!=3 && n>=2 && n<=9) {
        NC_ASSERT(p->arg==0 && nc_udp_buffered(packed_terminal_io));
        NC_ASSERT(packed_terminal_io->engine_rx_rejects==8*(n-1));
    }
    if (packed_terminal_mode!=3 && n==10)
        NC_ASSERT(p->arg>0 && !nc_udp_buffered(packed_terminal_io) && packed_terminal_io->engine_rx_rejects==64);
}
/* Mutations caught: losing marker at RX8 with no fresh POLLIN, spin after
 * AGAIN/EINTR, or cancelling the last authenticated TUN output on fatal recv. */
static void packed_terminal_status_survives_rx8_and_last_tun_again(void) {
    for (packed_terminal_mode=0;packed_terminal_mode<4;++packed_terminal_mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&sb,&p,&packed_terminal_io)==NC_OK);
        uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); packet[20]=91;
        if (packed_terminal_mode==3) {
            nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind; nc_engine_tick(a,now);
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
            nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
            nc_test_syscall_fail("recvmmsg",EIO,2);
            /* Independent fault channels: first TUN write is AGAIN. */
            nc_test_tun_again_once();
        } else {
            uint8_t bad[3]={1,2,3}; for (unsigned i=0;i<64;++i) nc_test_rx((nc_span){bad,3},nc_test_source,0);
            nc_test_syscall_fail("recvmmsg",packed_terminal_mode==0 ? EIO : packed_terminal_mode==1 ? EAGAIN : EINTR,4);
        }
        nc_test_poll_script(packed_terminal_mode==3 ? 3 : 10,packed_terminal_hook);
        NC_ASSERT(nc_linux_run(packed_terminal_io,b)==(packed_terminal_mode==0 || packed_terminal_mode==3 ? 1 : 0));
        NC_ASSERT(packed_terminal_io->drops==(packed_terminal_mode==0 || packed_terminal_mode==3 ? 1u : 0u));
        if (packed_terminal_mode==3) {
            NC_ASSERT(nc_test_tun_writes()==2 && packed_terminal_io->tun_write_again==1 && !packed_terminal_io->engine_rx_rejects);
            for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write"))
                NC_ASSERT(nc_test_journal[i].len==24 && !memcmp(nc_test_journal[i].data,packet,24));
        }
        if (packed_terminal_mode!=3) NC_ASSERT(packed_terminal_io->engine_rx_rejects==64);
        NC_ASSERT(!nc_udp_buffered(packed_terminal_io) && !packed_terminal_io->udp_rx.terminal_errno);
        zero_bytes(packed_terminal_io->udp_rx.data,sizeof packed_terminal_io->udp_rx.data); batch_metadata_zero(packed_terminal_io,0);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(packed_terminal_io); packed_terminal_io=NULL; NC_ASSERT(!nc_test_open_fds());
    }
}
/* A zero-length UDP object is consumed and drops in FIFO order; it cannot
 * evade the512 metadata/call bound merely because it reserves no arena bytes. */
static void packed_zero_length_objects_hit_bounded_record_and_call_limit(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    for (unsigned i=0;i<512;++i) nc_test_rx((nc_span){0},s.endpoint,0);
    uint8_t packet[5]={7,8,9,10,11},bytes[9]; nc_test_rx((nc_span){packet,5},s.endpoint,0);
    nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from=s.endpoint;
    for (unsigned i=0;i<512;++i) {
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len);
        NC_ASSERT(nc_test_calls("recvmmsg")==16 && nc_test_rx_available()==1);
    }
    NC_ASSERT(io->udp_rx_max_prefill==512 && !io->udp_rx_arena_high_water);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io) && nc_test_calls("recvmmsg")==16);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==5 && !memcmp(bytes,packet,5));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static nc_linux *packed_mixed_io; static unsigned packed_mixed_sends;
static uint64_t packed_mixed_previous_work;
static void packed_mixed_hook(unsigned n) {
    unsigned sends=nc_test_calls("sendto"); NC_ASSERT(sends-packed_mixed_sends<=8); packed_mixed_sends=sends;
    uint64_t work=packed_mixed_io->drops+packed_mixed_io->engine_rx_rejects;
    NC_ASSERT(work-packed_mixed_previous_work<=8); packed_mixed_previous_work=work;
    if (n==2) NC_ASSERT(packed_mixed_io->drops==4 && packed_mixed_io->engine_rx_rejects==4 && sends==8);
    if (n==3) NC_ASSERT(packed_mixed_io->drops==8 && packed_mixed_io->engine_rx_rejects==8 && sends==16);
    if (n==4) NC_ASSERT(sends==17);
    if (n>=2) nc_test_poll_ready(0,0);
}
/* Ordered whole-object drops count against RX8 alongside crypto rejects;
 * malformed objects cannot buy more RX work or starve the17 outbound replies. */
static void packed_malformed_objects_share_rx8_and_tx8_budget(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    NC_ASSERT(nc_linux_open(&sb,&p,&packed_mixed_io)==NC_OK);
    uint8_t bad[3]={1,2,3},reply[24]; nc_test_ip4(reply,false);
    for (unsigned i=0;i<96;++i) nc_test_rx((nc_span){bad,3},nc_test_source,i%2 ? MSG_TRUNC : 0);
    for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(b,(nc_span){reply,24},now)==NC_OK);
    packed_mixed_sends=0; packed_mixed_previous_work=0; nc_test_poll_script(13,packed_mixed_hook); NC_ASSERT(nc_linux_run(packed_mixed_io,b)==0);
    NC_ASSERT(nc_test_calls("sendto")==17 && packed_mixed_io->drops==48 && packed_mixed_io->engine_rx_rejects==48);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(packed_mixed_io); packed_mixed_io=NULL; NC_ASSERT(!nc_test_open_fds());
}
/* Catches delayed reverse servicing: real authenticated delivery generates
 * one reverse IP only after a successful kernel-boundary TUN write. No TCP
 * behavior or wall-clock performance is simulated. Script exit is independent
 * of packet counts and the scheduling assertion runs after complete checks. */
static unsigned fairness_delivered;
static void fairness_ip(uint8_t packet[24],unsigned marker) {
    nc_test_ip4(packet,true); packet[9]=253;
    packet[20]=(uint8_t)marker; packet[21]=(uint8_t)(marker>>8);
    uint32_t sum=0; for (unsigned i=0;i<20;i+=2) sum+=((uint32_t)packet[i]<<8)|packet[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    packet[10]=(uint8_t)(~sum>>8); packet[11]=(uint8_t)~sum;
}
static void fairness_tun_delivered(nc_span ip) {
    NC_ASSERT(ip.len==24 && fairness_delivered<96);
    uint8_t expected[24],reverse[24]; fairness_ip(expected,fairness_delivered);
    NC_ASSERT(!memcmp(ip.data,expected,24)); memcpy(reverse,ip.data,24);
    memcpy(reverse+12,ip.data+16,4); memcpy(reverse+16,ip.data+12,4);
    /* Swapping IPv4 addresses preserves the header checksum. */
    nc_test_tun_rx((nc_span){reverse,24}); ++fairness_delivered;
}
static unsigned fairness_previous_sends;
static void fairness_poll(unsigned turn) {
    unsigned sends=nc_test_calls("sendto");
    NC_ASSERT(sends-fairness_previous_sends<=8); fairness_previous_sends=sends;
    /* Prefill owns the entire burst: no later UDP POLLIN is supplied. TUN
     * readiness continues to come from actual generated queue occupancy. */
    if (turn>=2) nc_test_poll_ready(0,POLLIN|POLLOUT);
}
static void rx_delivery_services_generated_reverse_ip_without_large_backlog(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&plan,&io)==NC_OK);
    uint8_t packet[24],bytes[1600];
    for (unsigned i=0;i<96;++i) {
        fairness_ip(packet,i); nc_engine_tick(a,now); nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
    }
    nc_stats before_a,before_b; nc_engine_stats(a,&before_a); nc_engine_stats(b,&before_b);
    fairness_delivered=fairness_previous_sends=0;
    /* There are deliberately no pre-created TUN input packets. */
    nc_test_tun_write_hook(fairness_tun_delivered); nc_test_poll_script(20,fairness_poll);
    int code=nc_linux_run(io,b); nc_test_tun_write_hook(NULL);
    unsigned delivered=0,sends=0,first_send=0,max_outstanding=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"tun-write")) {
            fairness_ip(packet,delivered); NC_ASSERT(delivered<96 && r->len==24 && !memcmp(r->data,packet,24));
            ++delivered; NC_ASSERT(delivered>=sends);
            unsigned outstanding=delivered-sends; if (outstanding>max_outstanding) max_outstanding=outstanding;
        }
        if (!strcmp(r->name,"sendto")) {
            if (!sends) first_send=delivered;
            uint8_t plain[1600],reverse[24]; nc_buf ip={plain,sizeof plain,0}; nc_rx_result result={0};
            fairness_ip(packet,sends); memcpy(reverse,packet,24);
            memcpy(reverse+12,packet+16,4); memcpy(reverse+16,packet+12,4);
            NC_ASSERT(sends<96 && nc_engine_receive(a,(nc_span){r->data,r->len},nc_test_source,now,&ip,&result)==NC_OK);
            NC_ASSERT(result.accept_endpoint && ip.len==24 && !memcmp(ip.data,reverse,24)); ++sends;
        }
    }
    nc_stats after_a,after_b; nc_engine_stats(a,&after_a); nc_engine_stats(b,&after_b);
    /* This record is emitted before the new bound assertion, including RED. */
    fprintf(stderr,"rx_fairness first_send=%u max_outstanding=%u delivered=%u reverse=%u code=%d\n",
            first_send,max_outstanding,delivered,sends,code);
    NC_ASSERT(code==0 && delivered==96 && fairness_delivered==96 && sends==96);
    NC_ASSERT(after_b.rx==before_b.rx+96 && after_a.rx==before_a.rx+96);
    NC_ASSERT(after_b.tx==before_b.tx+96 && !after_a.queued && !after_b.queued);
    NC_ASSERT(after_a.queue_drops==before_a.queue_drops && after_b.queue_drops==before_b.queue_drops);
    NC_ASSERT(!io->drops && !io->engine_rx_rejects && !nc_test_rx_available() && !nc_udp_buffered(io));
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(first_send>0 && first_send<=16 && max_outstanding<=16);
}

/* Moving explicit refill ahead of service_begin must fail: the reported
 * RX8 interval includes the same 70us kernel service and 30us processing as
 * the baseline, while neither amount belongs to the preceding idle gap. */
static void refill_timing_kernel_cost(void) { nc_test_diag_clock(1000070000,0); }
static void refill_timing_processed(nc_span ip) {
    NC_ASSERT(ip.len==24); nc_test_diag_clock(1000100000,0);
}
static void refill_reported_rx8_includes_kernel_service_cost(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&plan,&io)==NC_OK);
    uint8_t ip[24],bytes[1600]; nc_test_ip4(ip,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){ip,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
    nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
    nc_test_diag_clock(1000000000,0); nc_test_receive_hook(refill_timing_kernel_cost);
    nc_test_tun_write_hook(refill_timing_processed); nc_test_poll_script(1,NULL);
    char log[NC_TEST_LOOP_LOG_CAP(16384)]; NC_ASSERT(run_log(io,b,log,sizeof log)==0);
    nc_test_receive_hook(NULL); nc_test_tun_write_hook(NULL);
    NC_ASSERT(nc_test_tun_writes()==1 && nc_test_calls("recvmmsg")==1);
    fprintf(stderr,"refill_timing rx8_ns=%" PRIu64 " refill_ns=%" PRIu64 " idle_gap_ns=%" PRIu64 "\n",
            diagnostic(log,"udp_rx8_total_ns"),diagnostic(log,"udp_refill_total_ns"),diagnostic(log,"udp_gap_idle_total_ns"));
    NC_ASSERT(diagnostic(log,"udp_rx8_count")==1 && diagnostic(log,"udp_rx8_total_ns")==100000);
    NC_ASSERT(diagnostic(log,"udp_refill_count")==1 && diagnostic(log,"udp_refill_total_ns")==70000);
    NC_ASSERT(diagnostic(log,"udp_gap_idle_total_ns")==0);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}

/* A full descriptor ring must admit exactly its released slots, retain
 * endpoints/FIFO across index wrap, and perform no kernel service while full. */
static void refill_full_ring_reuses_only_released_records(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t bytes[8]; nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    for (unsigned i=0;i<544;++i) {
        uint8_t marker=(uint8_t)i; nc_endpoint peer=s.endpoint; peer.port=(uint16_t)(7000+i);
        nc_test_rx((nc_span){&marker,1},peer,0);
    }
    nc_udp_refill(io); NC_ASSERT(nc_test_rx_available()==32);
    unsigned calls=nc_test_calls("recvmmsg"),clocks=nc_test_calls("diag_clock_gettime");
    nc_udp_refill(io); NC_ASSERT(nc_test_calls("recvmmsg")==calls && nc_test_calls("diag_clock_gettime")==clocks);
    for (unsigned i=0;i<544;++i) {
        if (i==16 || i==32) {
            nc_udp_refill(io); NC_ASSERT(nc_test_rx_available()==(i==16 ? 16u : 0u));
        }
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && bytes[0]==(uint8_t)i && from.port==7000+i);
    }
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    NC_ASSERT(io->udp_rx_max_prefill==512 && io->udp_rx_arena_high_water<=2097152);
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Advancing unsigned cursors across UINT_MAX must preserve buffered state,
 * FIFO and cancellation; comparing next<count loses the wrapped prefix. */
static void refill_descriptor_cursors_cross_unsigned_boundary(void) {
    for (unsigned cancel=0;cancel<2;++cancel) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        io->udp_rx.next=io->udp_rx.count=UINT_MAX-7;
        uint8_t bytes[8]; nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        for (unsigned i=0;i<16;++i) {
            uint8_t marker=(uint8_t)(i+1); nc_endpoint peer=s.endpoint; peer.port=(uint16_t)(9000+i);
            nc_test_rx((nc_span){&marker,1},peer,0);
        }
        nc_udp_refill(io); NC_ASSERT(io->udp_rx.count==8 && nc_udp_buffered(io));
        for (unsigned i=0;i<(cancel ? 4u : 16u);++i)
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && bytes[0]==i+1 && from.port==9000+i);
        if (cancel) nc_linux_pending_clear(io);
        else NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN);
        NC_ASSERT(!nc_udp_buffered(io) && !io->udp_rx.next && !io->udp_rx.count);
        zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Free suffixes shorter than 64KiB cannot be used by a receive. Padding must
 * stay charged to the wrapped aggregate until FIFO release, including rebind. */
static void refill_arena_wrap_keeps_live_aggregates_and_gro_tail(void) {
    for (unsigned cancel=0;cancel<5;++cancel) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        uint8_t full[65536],small[13],tail[10],bytes[32768];
        memset(full,0x31,sizeof full); memset(small,0x52,sizeof small);
        for (unsigned i=0;i<sizeof tail;++i) tail[i]=(uint8_t)(i+1);
        for (unsigned i=0;i<31;++i) { nc_test_rx((nc_span){full,sizeof full},s.endpoint,0); gro_control(32768); }
        nc_test_rx((nc_span){small,sizeof small},s.endpoint,0);
        nc_udp_refill(io); NC_ASSERT(io->udp_rx.used==2031680);
        uint8_t *arena=io->udp_rx.data; memset(arena+2031680,0xa5,65472);
        nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        for (unsigned i=0;i<2;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full,32768));
        nc_endpoint peer=s.endpoint; peer.port=19001;
        nc_test_rx((nc_span){full,sizeof full},peer,0); gro_control(32768);
        nc_test_rx((nc_span){tail,sizeof tail},peer,0); gro_control(4);
        if (cancel>=3) nc_test_batch_result(cancel==3 ? 0 : 33);
        nc_udp_refill(io);
        if (cancel>=3) {
            NC_ASSERT(io->udp_rx.terminal==NC_SYS && io->udp_rx.terminal_errno==EPROTO && io->udp_rx.used==1966144);
            NC_ASSERT(nc_test_rx_available()==2); zero_bytes(arena,65536);
            for (unsigned i=1;i<31;++i) NC_ASSERT(!memcmp(arena+i*65536,full,65536));
            NC_ASSERT(!memcmp(arena+2031616,small,13));
            nc_linux_pending_clear(io); zero_bytes(arena,2031680); batch_metadata_zero(io,0);
            for (size_t i=2031680;i<2097152;++i) NC_ASSERT(arena[i]==0xa5);
            nc_linux_close(io); NC_ASSERT(!nc_test_open_fds()); continue;
        }
        NC_ASSERT(io->udp_rx.used==2097152 && nc_test_rx_available()==1 && io->udp_rx.start[32]==0);
        for (unsigned i=0;i<2;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full,32768));
        nc_udp_refill(io); NC_ASSERT(!nc_test_rx_available() && io->udp_rx.start[33]==65536);
        if (cancel) {
            int fd=io->udp; uint64_t generation=io->generation;
            if (cancel==1) nc_test_syscall_fail("bind",EIO,1);
            NC_ASSERT(nc_udp_rebind(io)==(cancel==1 ? NC_SYS : NC_OK));
            if (cancel==2) {
                NC_ASSERT(io->udp!=fd && io->generation==generation+1 && !nc_udp_buffered(io));
                zero_bytes(arena,2097152); batch_metadata_zero(io,0);
                nc_linux_close(io); NC_ASSERT(!nc_test_open_fds()); continue;
            }
            NC_ASSERT(io->udp==fd && io->generation==generation && io->udp_rx.used==2031680);
        }
        for (unsigned i=2;i<31;++i) for (unsigned j=0;j<2;++j)
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full,32768) && from.port==s.endpoint.port);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==13 && !memcmp(bytes,small,13));
        for (unsigned i=0;i<2;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768 && !memcmp(bytes,full,32768) && from.port==19001);
        zero_bytes(arena+2031680,65472);
        for (unsigned i=0;i<3;++i) {
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==(i==2 ? 2u : 4u) && from.port==19001);
            NC_ASSERT(!memcmp(bytes,tail+4*i,out.len));
        }
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
        zero_bytes(arena,2097152); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Explicit refill reopens soft observations, while fatal and TUN blocked
 * states cannot admit bytes or manufacture timing samples. */
static void refill_reopens_soft_status_and_respects_fatal_and_tun_gates(void) {
    const int errors[]={EAGAIN,EINTR,EIO};
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s); nc_test_batch_limit(1);
        uint8_t packet[3]={1,2,3},bytes[8]; nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        for (unsigned i=0;i<2;++i) { packet[0]=(uint8_t)(i+1); nc_test_rx((nc_span){packet,3},s.endpoint,0); }
        nc_test_syscall_fail("recvmmsg",errors[mode],3);
        for (unsigned service=0;service<3;++service) nc_udp_refill(io);
        packet[0]=3; nc_test_rx((nc_span){packet,3},s.endpoint,0);
        unsigned calls=nc_test_calls("recvmmsg"),clocks=nc_test_calls("diag_clock_gettime");
        io->tun_pending_len=24; nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==calls && nc_test_calls("diag_clock_gettime")==clocks && nc_test_rx_available()==1);
        io->tun_pending_len=0; nc_udp_refill(io);
        if (mode==2) NC_ASSERT(nc_test_calls("recvmmsg")==calls && nc_test_calls("diag_clock_gettime")==clocks && nc_test_rx_available()==1);
        else NC_ASSERT(nc_test_calls("recvmmsg")==calls+1 && !nc_test_rx_available());
        for (unsigned i=0;i<(mode==2 ? 2u : 3u);++i)
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==3 && bytes[0]==i+1);
        errno=0; NC_ASSERT(nc_udp_receive(io,&out,&from)==(mode==2 ? NC_SYS : NC_AGAIN));
        NC_ASSERT(errno==(mode==2 ? EIO : EAGAIN) && !nc_udp_buffered(io));
        zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}

/* A partially consumed GRO aggregate stays at its original address during
 * refill. Unknown result counts may erase only free staging windows. */
static void refill_preserves_partial_gro_and_cancels_only_new_staging(void) {
    for (unsigned mode=0;mode<4;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        uint8_t aggregate[10]={1,2,3,4,5,6,7,8,9,10},fresh[3]={11,12,13},bytes[8];
        nc_test_rx((nc_span){aggregate,10},s.endpoint,0); gro_control(4);
        nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4 && !memcmp(bytes,aggregate,4));
        uint8_t *arena=io->udp_rx.data; arena[2097151]=0xa5;
        if (!mode) { nc_endpoint peer=s.endpoint; peer.port=19002; nc_test_rx((nc_span){fresh,3},peer,0); }
        else if (mode<3) nc_test_batch_result(mode==1 ? 0 : 33);
        else nc_test_syscall_fail("recvmmsg",EIO,1);
        nc_udp_refill(io);
        NC_ASSERT(io->udp_rx.start[0]==0 && io->udp_rx.offset[0]==4 && !memcmp(arena+4,aggregate+4,6));
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==4 && !memcmp(bytes,aggregate+4,4) && from.port==s.endpoint.port);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==2 && !memcmp(bytes,aggregate+8,2) && from.port==s.endpoint.port);
        if (!mode) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==3 && !memcmp(bytes,fresh,3) && from.port==19002);
        errno=0; NC_ASSERT(nc_udp_receive(io,&out,&from)==(mode ? NC_SYS : NC_AGAIN));
        NC_ASSERT(errno==(!mode ? EAGAIN : mode<3 ? EPROTO : EIO));
        zero_bytes(arena,2097151); NC_ASSERT(arena[2097151]==0xa5); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Zero-byte objects must not evade the descriptor or syscall limit during a
 * later refill, even though all their arena reservations have length zero. */
static void refill_zero_length_objects_stay_bounded_after_partial_release(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    for (unsigned i=0;i<512;++i) nc_test_rx((nc_span){0},s.endpoint,0);
    uint8_t packet[3]={7,8,9},bytes[8]; nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_udp_refill(io); NC_ASSERT(nc_test_calls("recvmmsg")==16 && nc_test_rx_available()==1);
    nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from={0};
    for (unsigned i=0;i<8;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len);
    nc_udp_refill(io); NC_ASSERT(nc_test_calls("recvmmsg")==17 && !nc_test_rx_available());
    for (unsigned i=8;i<512;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==3 && !memcmp(bytes,packet,3));
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}

/* Keeping refill gated on an empty queue leaves the eight fresh objects
 * in the kernel during the second RX8, although old records still fit. */
static nc_linux *refill_loop_io;
static void refill_loop_hook(unsigned turn) {
    if (turn==2) {
        NC_ASSERT(refill_loop_io->engine_rx_rejects==8);
        uint8_t fresh[3]={7,8,9};
        for (unsigned i=0;i<8;++i) nc_test_rx((nc_span){fresh,3},nc_test_source,0);
        nc_test_poll_ready(0,0);
    }
    if (turn==3) {
        NC_ASSERT(refill_loop_io->engine_rx_rejects==16);
        NC_ASSERT(!nc_test_rx_available());
    }
}
static void refill_loop_admits_new_kernel_data_before_old_fifo_drains(void) {
    nc_test_linux_reset(); nc_settings s; refill_loop_io=opened(&s);
    nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    uint8_t bad[3]={1,2,3};
    for (unsigned i=0;i<64;++i) nc_test_rx((nc_span){bad,3},nc_test_source,0);
    nc_test_poll_script(3,refill_loop_hook);
    NC_ASSERT(nc_linux_run(refill_loop_io,e)==0 && refill_loop_io->engine_rx_rejects==24);
    NC_ASSERT(!nc_udp_buffered(refill_loop_io)); zero_bytes(refill_loop_io->udp_rx.data,sizeof refill_loop_io->udp_rx.data);
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(refill_loop_io); refill_loop_io=NULL;
    NC_ASSERT(!nc_test_open_fds());
}

/* Repeating an erase, wiping a neighbour, or retaining a lease through TUN
 * is observable here without timing or replacing the real crypto wipe. */
static const uint8_t *borrow_watch; static size_t borrow_watch_len;
static unsigned borrow_wipes[1600];
static void borrow_observe_wipe(void *data,size_t len) {
    uintptr_t base=(uintptr_t)data;
    for (size_t i=0;i<borrow_watch_len;++i) {
        uintptr_t byte=(uintptr_t)borrow_watch+i;
        if (byte>=base && byte-base<len) ++borrow_wipes[i];
    }
}
static void borrow_watch_start(const uint8_t *data,size_t len) {
    NC_ASSERT(len<=sizeof borrow_wipes/sizeof borrow_wipes[0]);
    borrow_watch=data; borrow_watch_len=len; memset(borrow_wipes,0,sizeof borrow_wipes);
    nc_test_wipe_hook(borrow_observe_wipe);
}
static void borrow_wiped_once(size_t n) {
    for (size_t i=0;i<borrow_watch_len;++i) NC_ASSERT(borrow_wipes[i]==(i<n ? 1u : 0u));
}
static void borrow_aliases_gro_and_releases_each_byte_once(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    const uint8_t aggregate[10]={1,2,3,4,5,6,7,8,9,10};
    nc_test_rx((nc_span){aggregate,10},s.endpoint,0); gro_control(4); nc_udp_refill(io);
    uint8_t *arena=io->udp_rx.data; arena[64]=0xa5; borrow_watch_start(arena,64);
    nc_span wire={0}; nc_endpoint from={0}; nc_udp_lease lease={0};
    for (unsigned i=0;i<3;++i) {
        size_t offset=i*4,n=i==2 ? 2 : 4;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK);
        NC_ASSERT(wire.data==arena+offset && wire.len==n && !memcmp(wire.data,aggregate+offset,n));
        NC_ASSERT(from.port==s.endpoint.port && io->udp_rx.offset[0]==offset);
        borrow_wiped_once(offset);
        if (!i) {
            nc_udp_lease original=lease; nc_span original_wire=wire;
            unsigned calls=nc_test_calls("recvmmsg"); uint8_t fresh=42; nc_test_rx((nc_span){&fresh,1},s.endpoint,0);
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_INVALID);
            NC_ASSERT(wire.data==original_wire.data && wire.len==original_wire.len && lease.serial==original.serial);
            nc_udp_refill(io); NC_ASSERT(nc_test_calls("recvmmsg")==calls && nc_test_rx_available()==1);
            uint8_t bytes[8]; memset(bytes,0xa5,sizeof bytes); nc_buf out={bytes,sizeof bytes,7};
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_INVALID && !out.len);
            clean_prefix_only(bytes,0,sizeof bytes); NC_ASSERT(!memcmp(arena,aggregate,10));
        }
        NC_ASSERT(nc_udp_release(io,&lease)==NC_OK);
        borrow_wiped_once(i==2 ? 64 : offset+n);
        if (!i) memset(arena,0xa5,4); /* A later release must skip the old prefix. */
    }
    clean_prefix_only(arena,0,4); zero_bytes(arena+4,60); NC_ASSERT(arena[64]==0xa5);
    NC_ASSERT(nc_udp_release(io,&lease)==NC_INVALID); borrow_wiped_once(64);
    nc_test_wipe_hook(NULL); nc_linux_pending_clear(io); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void borrow_copy_refusal_keeps_public_dirty_prefix_and_short_tail(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    const uint8_t aggregate[10]={1,2,3,4,5,6,7,8,9,10};
    nc_test_rx((nc_span){aggregate,10},s.endpoint,0); gro_control(4);
    uint8_t bytes[8]; memset(bytes,0xa5,sizeof bytes); nc_buf out={bytes,3,99};
    nc_endpoint sentinel={.port=1234,.ipv4={1,1,1,1}},from=sentinel;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len && !memcmp(&from,&sentinel,sizeof from));
    clean_prefix_only(bytes,3,sizeof bytes);
    nc_span wire; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.data==io->udp_rx.data+4 && wire.len==4);
    NC_ASSERT(!memcmp(wire.data,aggregate+4,4) && nc_udp_release(io,&lease)==NC_OK);
    memset(bytes,0xa5,sizeof bytes); out.cap=sizeof bytes;
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==2 && !memcmp(bytes,aggregate+8,2));
    NC_ASSERT(from.port==s.endpoint.port && io->udp_gro_aggregates==1 && io->udp_gro_segments==3);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && !nc_udp_buffered(io));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void borrow_tokens_reject_foreign_stale_double_and_changed_fields(void) {
    nc_test_linux_reset(); nc_settings s,t; nc_linux *io=opened(&s),*other=opened(&t);
    const uint8_t packet[3]={7,8,9};
    io->udp_rx.next=io->udp_rx.count=UINT_MAX;
    for (unsigned i=0;i<2;++i) nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_udp_refill(io); nc_span wire; nc_endpoint from; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && lease.record==UINT_MAX);
    borrow_watch_start(wire.data,3);
    NC_ASSERT(nc_udp_release(other,&lease)==NC_INVALID);
    for (unsigned i=0;i<7;++i) {
        nc_udp_lease wrong=lease;
        if (i==0) wrong.owner=other;
        if (i==1) ++wrong.generation;
        if (i==2) ++wrong.serial;
        if (i==3) ++wrong.record;
        if (i==4) ++wrong.offset;
        if (i==5) ++wrong.len;
        if (i==6) wrong.serial=0;
        NC_ASSERT(nc_udp_release(io,&wrong)==NC_INVALID && !memcmp(wire.data,packet,3));
        borrow_wiped_once(0);
    }
    NC_ASSERT(nc_udp_release(io,&lease)==NC_OK); borrow_wiped_once(3);
    nc_udp_lease stale=lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && lease.record==0 && lease.serial!=stale.serial);
    NC_ASSERT(nc_udp_release(io,&stale)==NC_INVALID && !memcmp(wire.data,packet,3));
    NC_ASSERT(nc_udp_release(io,&lease)==NC_OK && nc_udp_release(io,&lease)==NC_INVALID);
    nc_test_wipe_hook(NULL); nc_linux_close(other); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void borrow_cancel_and_rebind_invalidate_only_the_old_lease(void) {
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        const uint8_t aggregate[10]={1,2,3,4,5,6,7,8,9,10};
        io->generation=UINT64_MAX-1;
        nc_test_rx((nc_span){aggregate,10},s.endpoint,0); gro_control(4); nc_udp_refill(io);
        nc_span wire; nc_endpoint from; nc_udp_lease first,old;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&first)==NC_OK && nc_udp_release(io,&first)==NC_OK);
        memset(io->udp_rx.data,0xa5,4); borrow_watch_start(io->udp_rx.data,64);
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&old)==NC_OK);
        if (mode==0) {
            nc_test_syscall_fail("bind",EIO,1);
            NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->generation==UINT64_MAX-1);
            NC_ASSERT(!memcmp(wire.data,aggregate+4,4) && nc_udp_release(io,&old)==NC_OK);
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&old)==NC_OK && wire.len==2);
        }
        if (mode==2) NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->generation==UINT64_MAX);
        else nc_linux_pending_clear(io);
        clean_prefix_only(io->udp_rx.data,0,4); zero_bytes(io->udp_rx.data+4,60);
        for (size_t i=0;i<64;++i) NC_ASSERT(borrow_wipes[i]==(i<4 ? 0u : 1u));
        nc_test_wipe_hook(NULL);
        uint8_t fresh[3]={91,92,93}; nc_test_rx((nc_span){fresh,3},s.endpoint,0);
        nc_udp_lease current; NC_ASSERT(nc_udp_borrow(io,&wire,&from,&current)==NC_OK);
        NC_ASSERT(nc_udp_release(io,&old)==NC_INVALID && nc_udp_release(io,&first)==NC_INVALID);
        NC_ASSERT(!memcmp(wire.data,fresh,3) && nc_udp_release(io,&current)==NC_OK);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void borrow_serial_exhaustion_is_fatal_without_consuming_or_spinning(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t packet[3]={1,2,3};
    for (unsigned i=0;i<2;++i) nc_test_rx((nc_span){packet,3},s.endpoint,0);
    nc_udp_refill(io); io->udp_rx.serial=UINT64_MAX-1;
    nc_span wire; nc_endpoint from; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && lease.serial==UINT64_MAX);
    NC_ASSERT(nc_udp_release(io,&lease)==NC_OK);
    unsigned cursor=io->udp_rx.next; errno=0;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_SYS && errno==EOVERFLOW && io->udp_rx.next==cursor);
    NC_ASSERT(!memcmp(io->udp_rx.data+io->udp_rx.start[cursor%512],packet,3));
    nc_crypto *c=NULL; nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    nc_test_poll_script(4,NULL); NC_ASSERT(nc_linux_run(io,e)==1 && nc_test_calls("poll")==1 && !nc_udp_buffered(io));
    nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void borrow_wrapped_partial_gro_cancellation_skips_released_prefix(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    uint8_t full[65536],small[13],bytes[32768]; memset(full,0x69,sizeof full); memset(small,0x42,sizeof small);
    for (unsigned i=0;i<31;++i) { nc_test_rx((nc_span){full,sizeof full},s.endpoint,0); gro_control(32768); }
    nc_test_rx((nc_span){small,sizeof small},s.endpoint,0); nc_udp_refill(io);
    nc_buf out={bytes,sizeof bytes,0}; nc_endpoint from;
    for (unsigned i=0;i<2;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768);
    const uint8_t tail[10]={1,2,3,4,5,6,7,8,9,10};
    nc_test_rx((nc_span){tail,10},s.endpoint,0); gro_control(4); nc_udp_refill(io);
    NC_ASSERT(io->udp_rx.start[32]==0 && io->udp_rx.reserved[32]==65536);
    for (unsigned i=0;i<60;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==32768);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==13);
    uint8_t *arena=io->udp_rx.data; arena[64]=arena[2097151]=0xa5; borrow_watch_start(arena,64);
    nc_span wire; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.data==arena && wire.len==4);
    NC_ASSERT(nc_udp_release(io,&lease)==NC_OK); borrow_wiped_once(4); memset(arena,0xa5,4);
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.data==arena+4 && !memcmp(wire.data,tail+4,4));
    nc_linux_pending_clear(io); borrow_wiped_once(64); clean_prefix_only(arena,0,4);
    zero_bytes(arena+4,60); NC_ASSERT(arena[64]==0xa5 && !arena[2097151]);
    NC_ASSERT(nc_udp_release(io,&lease)==NC_INVALID && !nc_udp_buffered(io));
    nc_test_wipe_hook(NULL); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void borrow_active_lease_is_cancelled_on_stop_and_loop_faults(void) {
    for (unsigned mode=0;mode<4;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
        uint8_t packet[3]={1,2,3}; nc_test_rx((nc_span){packet,3},s.endpoint,0); nc_udp_refill(io);
        nc_span wire; nc_endpoint from; nc_udp_lease lease;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK); borrow_watch_start(wire.data,64);
        unsigned calls=nc_test_calls("recvmmsg"); nc_crypto *c=NULL; nc_engine *e=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
        nc_test_poll_script(mode ? 1 : 0,NULL);
        if (mode==1) nc_test_syscall_fail("poll",EIO,1);
        if (mode==2) nc_test_syscall_fail("clock_gettime",EIO,1);
        if (mode==3) nc_test_poll_fault(POLLERR);
        NC_ASSERT(nc_linux_run(io,e)==(mode ? 1 : 0)); borrow_wiped_once(64);
        NC_ASSERT(!nc_udp_buffered(io) && !io->udp_rx.lease.owner && nc_test_calls("recvmmsg")==calls);
        NC_ASSERT(nc_udp_release(io,&lease)==NC_INVALID);
        nc_test_wipe_hook(NULL); nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *borrow_loop_io; static size_t borrow_loop_wire; static unsigned borrow_tun_attempts;
static void borrow_before_tun(nc_span ip) {
    ++borrow_tun_attempts; NC_ASSERT(ip.len==24 && !borrow_loop_io->udp_rx.lease.owner);
    zero_bytes(borrow_loop_io->udp_rx.data,borrow_loop_wire); borrow_wiped_once(64);
    clean_prefix_only(borrow_loop_io->rx,0,sizeof borrow_loop_io->rx);
}
static void borrow_loop_releases_before_tun_and_on_engine_rejection(void) {
    for (unsigned mode=0;mode<5;++mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}}};
        NC_ASSERT(nc_linux_open(&sb,&p,&borrow_loop_io)==NC_OK);
        uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
        nc_engine_sent(a,NC_OK,now); NC_ASSERT(wire.len<=64); borrow_loop_wire=wire.len;
        if (mode==3) bytes[wire.len-1]^=1;
        nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0); nc_udp_refill(borrow_loop_io);
        memset(borrow_loop_io->rx,0xa5,sizeof borrow_loop_io->rx);
        borrow_watch_start(borrow_loop_io->udp_rx.data,64); borrow_tun_attempts=0; nc_test_tun_attempt_hook(borrow_before_tun);
        if (mode==1) nc_test_syscall_fail("write",EAGAIN,1);
        if (mode==2) nc_test_send_short(true);
        if (mode==4) nc_test_crypto_fault(c,NC_CRYPTO,1);
        nc_test_poll_script(2,NULL);
        NC_ASSERT(nc_linux_run(borrow_loop_io,b)==(mode==2 || mode==4 ? 1 : 0));
        NC_ASSERT(borrow_tun_attempts==(mode==1 ? 2u : mode<3 ? 1u : 0u));
        NC_ASSERT(borrow_loop_io->engine_rx_rejects==(mode>=3 ? 1u : 0u));
        NC_ASSERT(!borrow_loop_io->udp_rx.lease.owner && !borrow_loop_io->tun_pending_len); borrow_wiped_once(64);
        clean_prefix_only(borrow_loop_io->rx,0,sizeof borrow_loop_io->rx);
        nc_test_wipe_hook(NULL); nc_test_tun_attempt_hook(NULL); nc_test_crypto_fault(c,NC_OK,0);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(borrow_loop_io); borrow_loop_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}

/* Disabling service observations must remove optional calls, while final and
 * retired drop readbacks, protocol clock and packet receive still work. */
static void udp_service_off_has_no_optional_backend_calls(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
    p.disable_udp_service_diagnostics=true; nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK); unsigned samples=meminfo_calls();
    errno=ENOBUFS; nc_udp_diag_wait(io); nc_udp_stamp t=nc_udp_diag_service_begin(io);
    nc_udp_diag_service_end(io,t); t=nc_udp_diag_refill_begin(io); nc_udp_diag_refill_end(io,t);
    nc_udp_diag_elapsed(io,&io->udp_diag.rx8,t); nc_udp_diag_stop(io);
    NC_ASSERT(errno==ENOBUFS && !nc_test_calls("diag_clock_gettime") && meminfo_calls()==samples);
    uint8_t bytes[3]={1,2,3},out[8]; nc_buf b={out,sizeof out,0}; nc_endpoint from;
    nc_test_rx((nc_span){bytes,3},s.endpoint,0); NC_ASSERT(nc_udp_receive(io,&b,&from)==NC_OK && b.len==3);
    NC_ASSERT(!nc_test_calls("diag_clock_gettime") && meminfo_calls()==samples);
    nc_time now; NC_ASSERT(nc_clock_read(&now)==NC_OK && nc_test_calls("clock_gettime")==2);
    uint32_t mem[SK_MEMINFO_VARS]={0}; mem[SK_MEMINFO_DROPS]=7;
    nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && meminfo_calls()==samples+1);
    nc_udp_diagnostics d=nc_linux_udp_diagnostics(io);
    NC_ASSERT(d.drops_ok && d.rx_drops==14 && meminfo_calls()==samples+2 && !nc_test_calls("diag_clock_gettime"));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void audit_packet(uint8_t *p) {
    const uint8_t bytes[33]={0x45,0,0,33,0,0,0x40,0,64,17,0,0,10,10,31,1,10,10,31,3,
        0x14,0x51,0x14,0x52,0,13,0,0,1,2,3,4,5}; memcpy(p,bytes,33);
}
static nc_linux *audit_open(nc_settings *s,bool off) {
    nc_netplan p; settings(s,&p); p.disable_udp_service_diagnostics=off;
    p.udp_flow_audit_source=(nc_endpoint){{10,10,31,1},5201}; nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open(s,&p,&io)==NC_OK); return io;
}
/* Counting IP bytes, counting retries again, or losing cancellation breaks the
 * hand-derived five-byte UDP payload lifecycle and complete-coverage balance. */
static void udp_flow_audit_tracks_payload_retry_failure_and_cancel(void) {
    for (unsigned off=0;off<2;++off) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=audit_open(&s,off); uint8_t p[33]; audit_packet(p);
        nc_span ip={p,33}; nc_udp_flow_audit_accept(io,ip);
        NC_ASSERT(io->udp_flow.accepted.datagrams==1 && io->udp_flow.accepted.payload_bytes==5 && io->udp_flow.active);
        nc_udp_flow_audit_tun(io,ip,NC_AGAIN); nc_udp_flow_audit_tun(io,ip,NC_AGAIN);
        NC_ASSERT(io->udp_flow.active && !io->udp_flow.delivered.datagrams);
        nc_udp_flow_audit_tun(io,ip,NC_OK); nc_udp_flow_audit_tun(io,ip,NC_OK);
        NC_ASSERT(io->udp_flow.delivered.datagrams==1 && io->udp_flow.delivered.payload_bytes==5 && !io->udp_flow.active);
        nc_udp_flow_audit_accept(io,ip); nc_udp_flow_audit_tun(io,ip,NC_SYS);
        nc_udp_flow_audit_accept(io,ip); memcpy(io->tun_pending,p,33); io->tun_pending_len=33;
        NC_ASSERT(nc_udp_rebind(io)==NC_OK);
        NC_ASSERT(io->udp_flow.accepted.datagrams==3 && io->udp_flow.failed.datagrams==1 &&
            io->udp_flow.cancelled.datagrams==1 && io->udp_flow.cancelled.payload_bytes==5 && !io->udp_flow.active && !io->udp_flow.incomplete);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Ambiguous or malformed matching traffic cannot silently claim complete
 * coverage, and unrelated well-formed packets cannot increment this flow. */
static void udp_flow_audit_filters_marks_ambiguity_and_saturates(void) {
    for (unsigned mode=0;mode<10;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=audit_open(&s,false); uint8_t p[33]; audit_packet(p);
        nc_span ip={p,33}; nc_udp_flow_audit_accept(io,ip); nc_udp_flow_audit_tun(io,ip,NC_OK);
        NC_ASSERT(io->udp_flow.pinned && io->udp_flow.accepted.datagrams==1);
        if (mode==0) p[12]=11; /* unrelated source */
        if (mode==1) p[21]=0x50; /* unrelated source port */
        if (mode==2) p[19]=4; /* destination change */
        if (mode==3) p[23]=0x53; /* destination port change */
        if (mode==4) p[6]=0x20; /* first fragment */
        if (mode==5) { p[6]=0; p[7]=1; } /* non-first fragment */
        if (mode==6) p[3]=34; /* incomplete IP */
        if (mode==7) p[25]=14; /* UDP length exceeds IP */
        if (mode==8) ip.len=22; /* incomplete matching UDP header */
        if (mode==9) { io->udp_flow.accepted.datagrams=UINT64_MAX; io->udp_flow.accepted.payload_bytes=UINT64_MAX-1; }
        nc_udp_flow_audit_accept(io,ip);
        if (mode<2) NC_ASSERT(io->udp_flow.accepted.datagrams==1 && !io->udp_flow.incomplete);
        else NC_ASSERT(io->udp_flow.incomplete);
        if (mode==9) NC_ASSERT(io->udp_flow.overflow && io->udp_flow.accepted.datagrams==UINT64_MAX && io->udp_flow.accepted.payload_bytes==UINT64_MAX);
        nc_linux_pending_clear(io); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *audit_loop_io;
static unsigned audit_release_observations;
static void audit_release_wipe(void *data,size_t len) {
    uintptr_t at=(uintptr_t)data,base=(uintptr_t)audit_loop_io->udp_rx.data;
    if (len && at>=base && at-base<sizeof audit_loop_io->udp_rx.data && audit_loop_io->udp_rx.lease.owner) {
        NC_ASSERT(audit_loop_io->udp_flow.accepted.datagrams==1 && audit_loop_io->udp_flow.accepted.payload_bytes==5);
        ++audit_release_observations;
    }
}
static void audit_before_tun(nc_span ip) {
    NC_ASSERT(ip.len==33 && !audit_loop_io->udp_rx.lease.owner && audit_loop_io->udp_flow.accepted.datagrams==1);
}
/* Real authenticated engine output must be counted before releasing the lease,
 * with one delivery after retry, one terminal failure, or explicit cancellation. */
static void udp_flow_audit_integrates_authenticated_delivery(void) {
    for (unsigned mode=0;mode<4;++mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
            .disable_udp_service_diagnostics=mode%2,.udp_flow_audit_source={{10,10,31,3},5201}};
        NC_ASSERT(nc_linux_open(&sb,&p,&audit_loop_io)==NC_OK);
        uint8_t packet[33],bytes[1600]; audit_packet(packet); packet[15]=3; packet[19]=1; nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,33},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
        nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
        audit_release_observations=0; nc_test_wipe_hook(audit_release_wipe);
        nc_test_tun_attempt_hook(audit_before_tun);
        if (mode==1 || mode==3) nc_test_syscall_fail("write",EAGAIN,1);
        if (mode==2) nc_test_send_short(true);
        nc_test_poll_script(mode==3 ? 1 : 2,NULL); char log[NC_TEST_LOOP_LOG_CAP(16384)];
        NC_ASSERT(run_log(audit_loop_io,b,log,sizeof log)==(mode==2 ? 1 : 0));
        NC_ASSERT(diagnostic(log,"udp_flow_accepted_datagrams")==1 && diagnostic(log,"udp_flow_accepted_payload_bytes")==5);
        NC_ASSERT(diagnostic(log,"udp_flow_delivered_datagrams")==(mode<2 ? 1u : 0u));
        NC_ASSERT(diagnostic(log,"udp_flow_failed_datagrams")==(mode==2 ? 1u : 0u));
        NC_ASSERT(diagnostic(log,"udp_flow_cancelled_datagrams")==(mode==3 ? 1u : 0u));
        NC_ASSERT(diagnostic(log,"udp_flow_retained_final_datagrams")==(mode==3 ? 1u : 0u));
        NC_ASSERT(diagnostic(log,"udp_flow_pending_datagrams")==0 && diagnostic(log,"udp_flow_complete")==1 && diagnostic(log,"udp_flow_balance_ok")==1);
        NC_ASSERT(audit_release_observations>0);
        NC_ASSERT(diagnostic(log,"udp_service_diag_enabled")==!(mode%2));
        /* Hand-derived big-endian IPv4 identities: 10.10.31.3:5201 ->
         * 10.10.31.1:5202. Missing or reversed metadata cannot identify the
         * authenticated flow against the receiver's connected socket. */
        NC_ASSERT(diagnostic(log,"udp_flow_pinned")==1 &&
            diagnostic(log,"udp_flow_source_ipv4")==168435459 && diagnostic(log,"udp_flow_source_port")==5201 &&
            diagnostic(log,"udp_flow_destination_ipv4")==168435457 && diagnostic(log,"udp_flow_destination_port")==5202);
        nc_test_wipe_hook(NULL); nc_test_tun_attempt_hook(NULL); nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
        nc_linux_close(audit_loop_io); audit_loop_io=NULL; NC_ASSERT(!nc_test_open_fds());
    }
}
static void udp_service_modes_preserve_fifo_gro_fairness_and_wipes(void) {
    for (unsigned off=0;off<2;++off) {
        parity_service_off=off;
        refill_full_ring_reuses_only_released_records();
        borrow_aliases_gro_and_releases_each_byte_once();
        rx_delivery_services_generated_reverse_ip_without_large_backlog();
        receive_wipes_packet_spans_including_short_tun_write();
        borrow_loop_releases_before_tun_and_on_engine_rejection();
    }
    parity_service_off=false;
}
/* Exercise the public CLI through the actual adapter/loop without depending
 * on an unimplemented netplan member during the first behavioral RED. */
static FILE *budget_cli_evidence;
static int budget_cli_log(const char *mode,char *log,size_t cap) {
    char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1",
        "--udp-service-diag","off","--udp-rx-budget",(char *)mode};
    FILE *capture=tmpfile(),*out=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && out && saved);
    NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
    budget_cli_evidence=saved;
    int result=nc_cli_execute(11,args,out,capture);
    budget_cli_evidence=NULL;
    NC_ASSERT(fflush(stderr)==0 && fflush(capture)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
    rewind(capture); size_t n=fread(log,1,cap-1,capture); log[n]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0 && fclose(out)==0); return result;
}
static void budget_clock_poll(unsigned turn) {
    /* Main and loop startup read two clocks each; each admitted warm turn
     * adds exactly one MONOTONIC read. Final netlink diagnostics have their own
     * fixed reads after STOP and are outside packet servicing. */
    unsigned clocks=nc_test_calls("clock_gettime"),want=3+turn;
    if (clocks!=want && budget_cli_evidence) {
        fprintf(budget_cli_evidence,"rx_budget_clock turn=%u clocks=%u want=%u\n",turn,clocks,want);
        NC_ASSERT(fflush(budget_cli_evidence)==0);
    }
    NC_ASSERT(clocks==want);
}
static void budget_continuous_poll(unsigned turn) {
    budget_clock_poll(turn);
    if (turn>=2) {
        unsigned reads=nc_test_calls("tun-read"),sends=nc_test_calls("sendto");
        if ((!reads || !sends) && budget_cli_evidence) {
            fprintf(budget_cli_evidence,"rx_budget_service turn=%u tun_reads=%u sends=%u\n",turn,reads,sends);
            NC_ASSERT(fflush(budget_cli_evidence)==0);
        }
        NC_ASSERT(reads>=1 && sends>=1);
    }
}
/* Removing the turn cap, charging only accepted crypto packets, or draining
 * until EAGAIN prevents these continuously-readable turns from yielding. */
static void udp_rx_budget_continuous_input_yields_tun_tx_and_stop(void) {
    const char *modes[]={"8","16","32","adaptive"}; const unsigned work[]={16,32,64,64};
    for (unsigned m=0;m<4;++m) for (unsigned malformed=0;malformed<2;++malformed) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        /* CLI fixture owns10.10.31.3 and permits destination10.10.31.1. */
        uint8_t bad[3]={1,2,3},ip[24]; nc_test_ip4(ip,true); nc_test_tun_rx((nc_span){ip,24});
        nc_test_rx_continuous((nc_span){bad,3},nc_test_source,malformed ? MSG_TRUNC : 0);
        nc_test_poll_script(2,budget_continuous_poll); char log[NC_TEST_LOOP_LOG_CAP(16384)];
        NC_ASSERT(budget_cli_log(modes[m],log,sizeof log)==0);
        NC_ASSERT(diagnostic(log,malformed ? "io_drops" : "engine_rx_rejects")==work[m]);
        NC_ASSERT(diagnostic(log,malformed ? "engine_rx_rejects" : "io_drops")==0);
        NC_ASSERT(diagnostic(log,"udp_rx_max_prefill")==512 && diagnostic(log,"udp_rx_arena_high_water")<=2097152);
        NC_ASSERT(!nc_test_calls("diag_clock_gettime"));
        NC_ASSERT(!nc_test_open_fds());
    }
}
/* Boundary8/9 distinguishes adaptive from legacy8. A single GRO record must
 * charge each logical segment, including engine refusals, against the cap. */
static void udp_rx_budget_adaptive_boundaries_and_gro_segments(void) {
    const unsigned counts[]={1,7,8,9,31,32,33};
    const char *modes[]={"8","16","32","adaptive"}; const unsigned caps[]={8,16,32,32};
    for (unsigned gro=0;gro<2;++gro) for (unsigned m=0;m<4;++m) for (unsigned k=0;k<7;++k) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        uint8_t aggregate[99]; memset(aggregate,1,sizeof aggregate);
        if (gro) { nc_test_rx((nc_span){aggregate,counts[k]*3},nc_test_source,0); gro_control(3); }
        else for (unsigned i=0;i<counts[k];++i) nc_test_rx((nc_span){aggregate,3},nc_test_source,0);
        nc_test_poll_script(1,budget_clock_poll); char log[NC_TEST_LOOP_LOG_CAP(16384)]; NC_ASSERT(budget_cli_log(modes[m],log,sizeof log)==0);
        unsigned want=counts[k]<caps[m] ? counts[k] : caps[m];
        NC_ASSERT(diagnostic(log,"engine_rx_rejects")==want && diagnostic(log,"io_drops")==0);
        NC_ASSERT(diagnostic(log,"udp_gro_segments")== (gro ? want : 0));
        NC_ASSERT(!nc_test_calls("diag_clock_gettime") && !nc_test_open_fds());
    }
}
/* Invalid policies must fail before forwarding reads, allocation side effects,
 * sockets or TUN creation. Open snapshots the policy, including zero=legacy8. */
static void udp_rx_budget_netplan_rejects_before_io_and_preserves_zero_legacy(void) {
    const unsigned invalid[]={2,7,9,15,17,31,33,UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rx_budget=invalid[i];
        nc_linux *io=NULL; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count && !nc_test_open_fds());
    }
    const unsigned policies[]={0,1,8,16,32},want[]={8,32,8,16,32};
    for (unsigned i=0;i<5;++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rx_budget=policies[i];
        p.disable_udp_service_diagnostics=true; nc_linux *io=NULL;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK && nc_linux_open(&s,&p,&io)==NC_OK);
        p.udp_rx_budget=32; /* Caller edits cannot change the live owner. */
        nc_crypto *c=NULL; nc_engine *e=NULL; nc_time now={1000,1700000000,0};
        NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,now,&e)==NC_OK);
        uint8_t bad[3]={1,2,3}; nc_test_rx_continuous((nc_span){bad,3},s.endpoint,0);
        nc_test_poll_script(1,NULL); char log[NC_TEST_LOOP_LOG_CAP(16384)]; NC_ASSERT(run_log(io,e,log,sizeof log)==0);
        NC_ASSERT(io->engine_rx_rejects==want[i] && !io->drops && !nc_test_calls("diag_clock_gettime"));
        nc_engine_free(e); nc_crypto_free(c); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *budget_turn_io; static unsigned budget_turn_cap;
static void budget_turn_poll(unsigned turn) {
    /* A timer/STOP checkpoint is required between complete logical turns. */
    NC_ASSERT(nc_test_calls("clock_gettime")==1+turn);
    if (turn<2) return;
    NC_ASSERT(budget_turn_io->drops+budget_turn_io->engine_rx_rejects==(turn-1)*budget_turn_cap);
    NC_ASSERT(nc_test_calls("sendto")==8*(turn-1) && nc_test_calls("tun-read")>=1);
}
/* Successful transport output still gets TX8 and TUN input is read after every
 * RX turn even if the peer sends malformed objects forever. */
static void udp_rx_budget_mixed_turns_preserve_tx8_and_tun_service(void) {
    const unsigned policies[]={0,8,16,32,1},caps[]={8,8,16,32,32};
    for (unsigned m=0;m<5;++m) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
            .disable_udp_service_diagnostics=true,.udp_rx_budget=policies[m]};
        NC_ASSERT(nc_linux_open(&sb,&p,&budget_turn_io)==NC_OK); budget_turn_cap=caps[m];
        uint8_t bad[3]={1,2,3},reply[24]; nc_test_ip4(reply,false);
        for (unsigned i=0;i<512;++i) nc_test_rx((nc_span){bad,3},nc_test_source,i%2 ? MSG_TRUNC : 0);
        nc_test_rx_continuous((nc_span){bad,3},nc_test_source,0);
        for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(b,(nc_span){reply,24},now)==NC_OK);
        nc_test_tun_rx((nc_span){reply,24}); nc_test_poll_script(2,budget_turn_poll); char log[NC_TEST_LOOP_LOG_CAP(16384)];
        NC_ASSERT(run_log(budget_turn_io,b,log,sizeof log)==0);
        NC_ASSERT(budget_turn_io->drops==caps[m] && budget_turn_io->engine_rx_rejects==caps[m]);
        NC_ASSERT(nc_test_calls("sendto")==16 && !nc_test_calls("diag_clock_gettime"));
        unsigned sends=0;
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto")) {
            const nc_test_call *r=&nc_test_journal[i]; uint8_t bytes[1600]; nc_buf ip={bytes,sizeof bytes,0}; nc_rx_result result={0};
            NC_ASSERT(nc_engine_receive(a,(nc_span){r->data,r->len},nc_test_source,now,&ip,&result)==NC_OK);
            NC_ASSERT(ip.len==24 && !memcmp(ip.data,reply,24)); ++sends;
        }
        NC_ASSERT(sends==16); nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
        nc_linux_close(budget_turn_io); budget_turn_io=NULL; NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *budget_pending_io;
static void budget_pending_poll(unsigned turn) {
    if (turn>=2) {
        NC_ASSERT(budget_pending_io->tun_pending_len==24 && nc_test_tun_writes()==1);
        NC_ASSERT(!budget_pending_io->udp_rx.lease.owner && budget_pending_io->udp_gro_segments==1);
        nc_test_poll_ready(0,0); /* Retain plaintext until the scripted STOP. */
    }
}
/* A single large authenticated GRO aggregate is split at the configured
 * budget; pending TUN and crypto/socket failures cannot consume its tail. */
static void udp_rx_budget_authenticated_gro_pending_stop_and_fatal_cleanup(void) {
    const unsigned policies[]={0,8,16,32,1},caps[]={8,8,16,32,32};
    for (unsigned m=0;m<5;++m) for (unsigned mode=0;mode<4;++mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
            .disable_udp_service_diagnostics=true,.udp_rx_budget=policies[m]};
        NC_ASSERT(nc_linux_open(&sb,&p,&budget_pending_io)==NC_OK);
        uint8_t packet[24],aggregate[6400]; size_t total=0,segment=0;
        for (unsigned i=0;i<40;++i) {
            nc_test_ip4(packet,true); packet[20]=(uint8_t)i; nc_engine_tick(a,now);
            nc_buf wire={aggregate+total,sizeof aggregate-total,0}; nc_kind kind;
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK);
            NC_ASSERT(kind==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
            if (!i) segment=wire.len; else NC_ASSERT(segment==wire.len); total+=wire.len;
        }
        nc_test_rx((nc_span){aggregate,total},nc_test_source,0); gro_control((int)segment);
        nc_stats before; nc_engine_stats(b,&before);
        if (mode==1) nc_test_tun_again_once();
        if (mode==2) nc_test_crypto_fault(c,NC_CRYPTO,1);
        if (mode==3) nc_test_syscall_fail("recvmmsg",EIO,2);
        nc_test_poll_script(mode==0 ? 1 : mode==1 ? 2 : 10,mode==1 ? budget_pending_poll : NULL);
        char log[NC_TEST_LOOP_LOG_CAP(16384)]; NC_ASSERT(run_log(budget_pending_io,b,log,sizeof log)==(mode>=2 ? 1 : 0));
        unsigned accepted=mode==0 ? caps[m] : mode==1 ? 1 : mode==2 ? 0 : 40;
        nc_stats after; nc_engine_stats(b,&after); NC_ASSERT(after.rx==before.rx+accepted);
        NC_ASSERT(nc_test_tun_writes()==accepted && budget_pending_io->engine_rx_rejects==(mode==2 ? 1u : 0u));
        NC_ASSERT(budget_pending_io->udp_gro_segments==(mode==2 ? 1u : accepted));
        NC_ASSERT(budget_pending_io->drops==(mode==3 ? 1u : 0u));
        NC_ASSERT(!budget_pending_io->tun_pending_len && !nc_udp_buffered(budget_pending_io) && !budget_pending_io->udp_rx.lease.owner);
        zero_bytes(budget_pending_io->udp_rx.data,sizeof budget_pending_io->udp_rx.data);
        zero_bytes(budget_pending_io->tun_pending,sizeof budget_pending_io->tun_pending);
        NC_ASSERT(!nc_test_calls("diag_clock_gettime")); nc_test_crypto_fault(c,NC_OK,0);
        nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(budget_pending_io); budget_pending_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *split_opened(nc_settings *s) {
    nc_netplan p; settings(s,&p); p.udp_rx_layout=NC_UDP_RX_SPLIT2K;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(s,&p,&io)==NC_OK && io); return io;
}
/* A bad layout must be rejected before setup, and caller edits cannot change
 * the live layout or its independently selected receive budget. */
static void split2k_netplan_validates_before_io_and_snapshots_policy(void) {
    const nc_udp_rx_layout invalid[]={(nc_udp_rx_layout)-1,(nc_udp_rx_layout)2,(nc_udp_rx_layout)UINT_MAX};
    for (unsigned i=0;i<3;++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rx_layout=invalid[i];
        nc_linux *io=NULL; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count);
    }
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        p.udp_rx_layout=split ? NC_UDP_RX_SPLIT2K : NC_UDP_RX_COMPACT; p.udp_rx_budget=16;
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        p.udp_rx_layout=split ? NC_UDP_RX_COMPACT : NC_UDP_RX_SPLIT2K; p.udp_rx_budget=32;
        NC_ASSERT(io->udp_rx_layout==(split ? NC_UDP_RX_SPLIT2K : NC_UDP_RX_COMPACT) && io->udp_rx_budget==16);
        uint8_t packet[33]={7}; nc_test_rx((nc_span){packet,sizeof packet},s.endpoint,0);
        nc_span wire; nc_endpoint from; nc_udp_lease lease;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==33 && !memcmp(wire.data,packet,33));
        NC_ASSERT(io->udp_rx.messages[0].msg_hdr.msg_iovlen==(split ? 2u : 1u));
        NC_ASSERT(nc_udp_release(io,&lease)==NC_OK); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Wrong thresholds, head-only receive, a missing prepend, oversized acceptance
 * or publishing truncated records corrupt these independently chosen bytes. */
static void split2k_boundaries_keep_full_wire_and_gro_and_reject_invalid(void) {
    const size_t lengths[]={0,1,2048,2049,65507,65508,65536,65536,65536,2049,2049,2049};
    for (unsigned c=0;c<12;++c) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s);
        uint8_t source[65536]; for (size_t i=0;i<sizeof source;++i) source[i]=(uint8_t)(i%251+1);
        nc_test_rx((nc_span){source,lengths[c]},s.endpoint,c==9 ? MSG_TRUNC : c==10 ? MSG_CTRUNC : 0);
        if (c==6) gro_control(65507);
        if (c==7) gro_control(2048);
        if (c==8) nc_test_rx_metadata(AF_INET,sizeof(struct sockaddr_in),65537);
        if (c==11) gro_control(-1);
        const uint8_t neighbour[3]={91,92,93}; nc_endpoint peer=s.endpoint; ++peer.port;
        nc_test_rx((nc_span){neighbour,3},peer,0); nc_udp_refill(io);
        bool valid=c==1 || c==2 || c==3 || c==4 || c==6 || c==7;
        nc_endpoint sentinel={.port=123,.ipv4={1,2,3,4}},from=sentinel;
        nc_span wire; nc_udp_lease lease;
        if (valid) {
            size_t offset=0;
            do {
                size_t want=lengths[c]-offset;
                if (c==6 && want>65507) want=65507;
                if (c==7 && want>2048) want=2048;
                NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==want);
                NC_ASSERT(wire.data==io->udp_rx.data+(lengths[c]>2048 ? 1048576 : 0)+offset);
                NC_ASSERT(!memcmp(wire.data,source+offset,want) && from.port==s.endpoint.port);
                if (lengths[c]>2048) zero_bytes(io->udp_rx.data,2048);
                NC_ASSERT(nc_udp_release(io,&lease)==NC_OK); offset+=want;
            } while (offset<lengths[c]);
        } else {
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_DROP && !wire.len && !lease.owner);
            NC_ASSERT(!memcmp(&from,&sentinel,sizeof from));
        }
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==3 && from.port==peer.port);
        NC_ASSERT(wire.data==io->udp_rx.data+2048 && !memcmp(wire.data,neighbour,3));
        NC_ASSERT(nc_udp_release(io,&lease)==NC_OK && !io->udp_rx.used && !io->udp_rx.large_used_mask);
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_AGAIN);
        zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Admission must retain512 small objects, reuse only released heads, and keep
 * unsigned FIFO wrap independent of the fixed physical slot addresses. */
static void split2k_small_capacity_refill_and_cursor_wrap_preserve_fifo(void) {
    const unsigned counts[]={1,8,32,512};
    for (unsigned k=0;k<4;++k) for (unsigned wrap=0;wrap<2;++wrap) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s);
        unsigned begin=wrap ? UINT_MAX-7 : 0; io->udp_rx.next=io->udp_rx.count=begin;
        uint8_t packet[2048];
        for (unsigned i=0;i<=counts[k];++i) {
            memset(packet,(int)(i%251+1),sizeof packet); nc_endpoint peer=s.endpoint; peer.port=(uint16_t)(9000+i);
            nc_test_rx((nc_span){packet,sizeof packet},peer,0);
        }
        nc_udp_refill(io); unsigned retained=counts[k]<512 ? counts[k]+1 : 512;
        NC_ASSERT(io->udp_rx.count-io->udp_rx.next==retained && !io->udp_rx.large_used_mask);
        NC_ASSERT(io->udp_rx.used==(size_t)retained*2048 && nc_test_rx_available()==(counts[k]==512 ? 1u : 0u));
        for (size_t j=0;j<nc_test_journal_count;++j) if (!strcmp(nc_test_journal[j].name,"recvmmsg"))
            NC_ASSERT(nc_test_journal[j].arg>=1 && nc_test_journal[j].arg<=16);
        for (unsigned i=0;i<retained;++i) {
            nc_span wire; nc_endpoint from; nc_udp_lease lease;
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==2048 && from.port==9000+i);
            NC_ASSERT(wire.data==io->udp_rx.data+(size_t)((begin+i)%512)*2048);
            for (size_t j=0;j<2048;++j) NC_ASSERT(wire.data[j]==i%251+1);
            NC_ASSERT(nc_udp_release(io,&lease)==NC_OK);
            if (!i && counts[k]==512) {
                nc_udp_refill(io);
                NC_ASSERT(!nc_test_rx_available() && io->udp_rx.count-io->udp_rx.next==512 && !io->udp_rx.large_used_mask);
            }
        }
        if (counts[k]==512) {
            nc_span wire; nc_endpoint from; nc_udp_lease lease;
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && from.port==9512 && wire.len==2048 && wire.data[0]==11);
            NC_ASSERT(nc_udp_release(io,&lease)==NC_OK);
        }
        NC_ASSERT(!io->udp_rx.used && !io->udp_rx.large_used_mask && io->udp_rx_arena_high_water<=1048576);
        nc_linux_pending_clear(io); zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* An aggregate pins its large allocation through partial segment releases.
 * Saturation stops reading; it never shrinks the next offered receive buffer. */
static void split2k_large_capacity_pauses_and_refills_after_final_release(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s);
    uint8_t source[65536]; memset(source,0x63,sizeof source);
    for (unsigned i=0;i<17;++i) { nc_test_rx((nc_span){source,sizeof source},s.endpoint,0); gro_control(32768); }
    uint8_t small[3]={7,8,9}; nc_test_rx((nc_span){small,3},s.endpoint,0); nc_udp_refill(io);
    NC_ASSERT(io->udp_rx.count==16 && io->udp_rx.large_used_mask==UINT16_MAX && io->udp_rx.used==1048576);
    NC_ASSERT(nc_test_rx_available()==2 && io->udp_rx_max_batch==16 && io->udp_rx_max_prefill==16);
    nc_span wire; nc_endpoint from; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==32768 && nc_udp_release(io,&lease)==NC_OK);
    unsigned calls=nc_test_calls("recvmmsg"); nc_udp_refill(io);
    NC_ASSERT(nc_test_calls("recvmmsg")==calls && nc_test_rx_available()==2);
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==32768 && nc_udp_release(io,&lease)==NC_OK);
    nc_udp_refill(io); NC_ASSERT(nc_test_rx_available()==1 && io->udp_rx.large_used_mask==UINT16_MAX);
    for (unsigned i=1;i<17;++i) for (unsigned segment=0;segment<2;++segment) {
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==32768 && !memcmp(wire.data,source+segment*32768,32768));
        NC_ASSERT(nc_udp_release(io,&lease)==NC_OK);
    }
    NC_ASSERT(!io->udp_rx.large_used_mask && !io->udp_rx.used); nc_udp_refill(io);
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==3 && !memcmp(wire.data,small,3));
    NC_ASSERT(wire.data==io->udp_rx.data+17*2048 && nc_udp_release(io,&lease)==NC_OK);
    nc_linux_pending_clear(io); zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Short batches must release every unused provisional buffer. A negative or
 * impossible return may not consume or erase an earlier queued neighbour. */
static void split2k_partial_batches_and_terminal_rollback_preserve_live_bytes(void) {
    const unsigned limits[]={1,8,16};
    for (unsigned k=0;k<3;++k) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s); nc_test_batch_limit(limits[k]);
        uint8_t packet[2049]; memset(packet,0x59,sizeof packet);
        for (unsigned i=0;i<33;++i) nc_test_rx((nc_span){packet,i%3 ? 17u : 2049u},s.endpoint,0);
        /* Each artificial short result ends one inline service. Explicit
         * subsequent services still exercise every provisional reservation. */
        for (unsigned service=0;service<33 && nc_test_rx_available();++service) nc_udp_refill(io);
        NC_ASSERT(io->udp_rx.count==33 && io->udp_rx.used==11*65536+22*2048);
        NC_ASSERT(!nc_test_rx_available());
        /* Batch reservations precede publication: returned small heads can
         * leave holes between live IDs. Verify ownership, not ID ordering. */
        uint16_t owned=0; unsigned large_count=0;
        for (unsigned i=0;i<33;++i) {
            unsigned id=io->udp_rx.large_id[i]; size_t start=(size_t)i*2048;
            if (i%3==0) {
                NC_ASSERT(id<16 && !(owned&(1u<<id))); owned|=(uint16_t)(1u<<id); ++large_count;
                start=1048576+(size_t)id*65536;
            } else NC_ASSERT(id==UINT8_MAX);
            NC_ASSERT(io->udp_rx.start[i]==start && !memcmp(io->udp_rx.data+start,packet,i%3 ? 17u : 2049u));
        }
        NC_ASSERT(large_count==11 && io->udp_rx.large_used_mask==owned);
        for (unsigned i=0;i<33;++i) {
            unsigned id=io->udp_rx.large_id[i]; nc_span wire; nc_endpoint from; nc_udp_lease lease;
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==(i%3 ? 17u : 2049u));
            NC_ASSERT(!memcmp(wire.data,packet,wire.len) && from.port==s.endpoint.port && nc_udp_release(io,&lease)==NC_OK);
            if (i%3==0) owned&=(uint16_t)~(1u<<id);
            NC_ASSERT(io->udp_rx.large_used_mask==owned);
        }
        NC_ASSERT(!owned && !io->udp_rx.used);
        nc_linux_pending_clear(io); NC_ASSERT(!io->udp_rx.large_used_mask && !io->udp_rx.used);
        zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
    const int errors[]={EAGAIN,EINTR,EIO,0,17};
    for (unsigned k=0;k<5;++k) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s);
        uint8_t large[2049],small[17]; memset(large,0x51,sizeof large); memset(small,0x39,sizeof small);
        nc_test_rx((nc_span){large,sizeof large},s.endpoint,0); nc_test_rx((nc_span){small,sizeof small},s.endpoint,0);
        nc_udp_refill(io); NC_ASSERT(io->udp_rx.large_used_mask==1 && io->udp_rx.used==67584);
        io->udp_rx.data[1048575]=0xa5;
        if (k<3) nc_test_syscall_fail("recvmmsg",errors[k],1);
        else nc_test_batch_result(errors[k]);
        nc_udp_refill(io);
        NC_ASSERT(io->udp_rx.count==2 && io->udp_rx.large_used_mask==1 && io->udp_rx.used==67584);
        NC_ASSERT(!memcmp(io->udp_rx.data+1048576,large,2049) && !memcmp(io->udp_rx.data+2048,small,17));
        NC_ASSERT(io->udp_rx.data[1048575]==0xa5);
        zero_bytes(io->udp_rx.data+4096,15*2048); zero_bytes(io->udp_rx.data+1114112,15*65536);
        NC_ASSERT(io->udp_rx.terminal==(k<2 ? NC_AGAIN : NC_SYS));
        NC_ASSERT(io->udp_rx.terminal_errno==(k<3 ? errors[k] : EPROTO));
        nc_span wire; nc_endpoint from; nc_udp_lease lease;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==2049 && nc_udp_release(io,&lease)==NC_OK);
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==17 && nc_udp_release(io,&lease)==NC_OK);
        errno=0; NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==(k<2 ? NC_AGAIN : NC_SYS));
        NC_ASSERT(errno==(k<3 ? errors[k] : EPROTO) && !io->udp_rx.large_used_mask);
        io->udp_rx.data[1048575]=0; zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Promotion erases its old head, release erases only the borrowed segment,
 * and successful rebind/cancel skips an already erased prefix. */
static void split2k_large_lease_wipe_and_rebind_preserve_generation(void) {
    for (unsigned rebind=0;rebind<2;++rebind) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s);
        uint8_t source[65536]; memset(source,0x61,sizeof source);
        borrow_watch_start(io->udp_rx.data,64); nc_test_rx((nc_span){source,sizeof source},s.endpoint,0); gro_control(32768);
        nc_udp_refill(io); borrow_wiped_once(64); zero_bytes(io->udp_rx.data,2048);
        uint8_t *large=io->udp_rx.data+1048576; borrow_watch_start(large,64);
        nc_span wire; nc_endpoint from; nc_udp_lease first,lease;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&first)==NC_OK && wire.data==large);
        unsigned calls=nc_test_calls("recvmmsg"); nc_udp_refill(io); NC_ASSERT(nc_test_calls("recvmmsg")==calls);
        NC_ASSERT(nc_udp_release(io,&first)==NC_OK); borrow_wiped_once(64); memset(large,0xa5,64);
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.data==large+32768 && wire.len==32768);
        int fd=io->udp; uint64_t generation=io->generation;
        nc_test_syscall_fail("bind",EIO,1);
        NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp==fd && io->generation==generation && io->udp_rx.large_used_mask==1);
        NC_ASSERT(!memcmp(wire.data,source+32768,32768));
        if (rebind) NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->udp!=fd && io->generation==generation+1);
        else nc_linux_pending_clear(io);
        borrow_wiped_once(64); for (size_t i=0;i<64;++i) NC_ASSERT(large[i]==0xa5);
        zero_bytes(large+64,65536-64);
        NC_ASSERT(!io->udp_rx.large_used_mask && !io->udp_rx.used && !io->udp_rx.lease.owner);
        NC_ASSERT(nc_udp_release(io,&lease)==NC_INVALID && nc_udp_release(io,&first)==NC_INVALID);
        nc_test_wipe_hook(NULL); memset(large,0,64);
        uint8_t fresh[2049]; memset(fresh,0x42,sizeof fresh); nc_test_rx((nc_span){fresh,sizeof fresh},s.endpoint,0);
        nc_udp_lease next; NC_ASSERT(nc_udp_borrow(io,&wire,&from,&next)==NC_OK && next.serial>lease.serial && wire.len==2049);
        NC_ASSERT(!memcmp(wire.data,fresh,2049) && nc_udp_release(io,&next)==NC_OK);
        nc_linux_pending_clear(io); zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* The layout must preserve the existing public refusal, malformed ancillary,
 * stale token, signal/fatal cleanup and logical-budget behavior. */
static void split2k_preserves_existing_gro_lease_and_budget_semantics(void) {
    parity_split=true;
    borrow_aliases_gro_and_releases_each_byte_once();
    borrow_copy_refusal_keeps_public_dirty_prefix_and_short_tail();
    borrow_tokens_reject_foreign_stale_double_and_changed_fields();
    borrow_cancel_and_rebind_invalidate_only_the_old_lease();
    borrow_serial_exhaustion_is_fatal_without_consuming_or_spinning();
    borrow_active_lease_is_cancelled_on_stop_and_loop_faults();
    gro_ancillary_bounds_reject_whole_aggregate_and_keep_neighbours();
    gro_segment_capacity_and_aggregate_bound_preserve_fifo();
    gro_bad_or_replayed_segment_does_not_cancel_valid_neighbours();
    udp_rx_budget_mixed_turns_preserve_tx8_and_tun_service();
    udp_rx_budget_authenticated_gro_pending_stop_and_fatal_cleanup();
    parity_split=false;
}
static uintptr_t split_wipe_arena; static size_t split_arena_wipes,split_overflow_wipes;
static void split_observe_small_wipes(void *data,size_t len) {
    uintptr_t at=(uintptr_t)data;
    if (len && at>=split_wipe_arena && at-split_wipe_arena<2097152) {
        split_arena_wipes+=len;
        if (at-split_wipe_arena>=1048576) split_overflow_wipes+=len;
    }
}
/* Small admission and normal EAGAIN own no overflow payload bytes. Repeated
 * clearing of whole staging windows would add work and violate that ownership. */
static void split2k_small_admission_avoids_overflow_wipes_and_bounds_empty_records(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=split_opened(&s);
    split_wipe_arena=(uintptr_t)io->udp_rx.data; split_arena_wipes=split_overflow_wipes=0;
    nc_test_wipe_hook(split_observe_small_wipes);
    uint8_t packet[17]={7}; nc_test_rx((nc_span){packet,sizeof packet},s.endpoint,0);
    nc_udp_refill(io); NC_ASSERT(!split_arena_wipes && !split_overflow_wipes && !io->udp_rx.large_used_mask);
    nc_udp_refill(io); NC_ASSERT(!split_arena_wipes && !split_overflow_wipes && !io->udp_rx.large_used_mask);
    nc_span wire; nc_endpoint from; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.data==io->udp_rx.data && wire.len==17);
    NC_ASSERT(nc_udp_release(io,&lease)==NC_OK && split_arena_wipes==64 && !split_overflow_wipes);
    nc_test_wipe_hook(NULL); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());

    nc_test_linux_reset(); io=split_opened(&s); nc_test_batch_limit(1);
    for (unsigned i=0;i<513;++i) nc_test_rx((nc_span){0},s.endpoint,0);
    for (unsigned i=0;i<512;++i) nc_udp_refill(io);
    NC_ASSERT(io->udp_rx.count==512 && io->udp_rx.used==1048576 && !io->udp_rx.large_used_mask);
    NC_ASSERT(nc_test_calls("recvmmsg")==512 && nc_test_rx_available()==1);
    for (unsigned i=0;i<512;++i) NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_DROP);
    NC_ASSERT(!io->udp_rx.used && !io->udp_rx.large_used_mask && nc_test_calls("recvmmsg")==512);
    nc_linux_pending_clear(io); zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Exercise selection through the real CLI/adapter/loop. Returning success from
 * the parser without applying split2k would retain32 large or request vlen32. */
static void split2k_cli_applies_layout_and_preserves_logical_budget(void) {
    for (unsigned large=0;large<2;++large) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31);
        uint8_t packet[65536]; memset(packet,1,sizeof packet);
        for (unsigned i=0;i<(large ? 18u : 513u);++i) {
            nc_test_rx((nc_span){packet,large && i<17 ? 65536u : 3u},nc_test_source,0);
            if (large && i<17) gro_control(32768);
        }
        nc_test_poll_script(1,NULL);
        char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1",
            "--udp-service-diag","off","--udp-rx-budget","8","--udp-rx-layout","split2k"};
        FILE *capture=tmpfile(),*out=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && out && saved);
        NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
        int result=nc_cli_execute(13,args,out,capture);
        NC_ASSERT(fflush(stderr)==0 && fflush(capture)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
        char log[NC_TEST_LOOP_LOG_CAP(16384)]; rewind(capture); size_t n=fread(log,1,sizeof log-1,capture); log[n]=0;
        NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0 && fclose(out)==0 && result==0);
        NC_ASSERT(diagnostic(log,"udp_rx_max_batch")==16 && diagnostic(log,"udp_rx_max_prefill")== (large ? 16u : 512u));
        NC_ASSERT(diagnostic(log,"udp_rx_arena_high_water")==1048576 && diagnostic(log,"engine_rx_rejects")==8);
        NC_ASSERT(diagnostic(log,"udp_gro_segments")== (large ? 8u : 0u) && !diagnostic(log,"io_drops"));
        NC_ASSERT(nc_test_rx_available()== (large ? 2u : 1u) && !nc_test_open_fds());
        NC_ASSERT(!nc_test_calls("diag_clock_gettime"));
    }
}
/* Generation exhaustion must refuse before replacement socket effects and
 * preserve the current borrowed bytes/token, including a promoted large slot. */
static void udp_rx_generation_exhaustion_preserves_socket_queue_and_lease(void) {
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=split ? split_opened(&s) : opened(&s);
        io->generation=UINT64_MAX;
        uint8_t packet[2049]; memset(packet,0x53,sizeof packet);
        nc_test_rx((nc_span){packet,sizeof packet},s.endpoint,0);
        nc_span wire; nc_endpoint from; nc_udp_lease lease;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==2049);
        int fd=io->udp; uint16_t bound_port=io->bound_port; size_t journal=nc_test_journal_count;
        unsigned next=io->udp_rx.next,count=io->udp_rx.count; size_t used=io->udp_rx.used;
        uint16_t large_mask=io->udp_rx.large_used_mask; errno=0;
        NC_ASSERT(nc_udp_rebind(io)==NC_SYS && errno==EOVERFLOW);
        NC_ASSERT(nc_test_journal_count==journal && io->udp==fd && io->bound_port==bound_port && io->generation==UINT64_MAX);
        NC_ASSERT(io->udp_rx.next==next && io->udp_rx.count==count && io->udp_rx.used==used && io->udp_rx.large_used_mask==large_mask);
        NC_ASSERT(!memcmp(wire.data,packet,sizeof packet) && nc_udp_release(io,&lease)==NC_OK);
        nc_linux_pending_clear(io); zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); batch_metadata_zero(io,0);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static unsigned rx_resource_fd_count(void) {
    DIR *directory=opendir("/proc/self/fd"); NC_ASSERT(directory);
    unsigned count=0; struct dirent *entry;
    while ((entry=readdir(directory))) if (strcmp(entry->d_name,".") && strcmp(entry->d_name,"..")) ++count;
    NC_ASSERT(closedir(directory)==0); return count;
}
static unsigned affinity_task_count(void) {
    DIR *directory=opendir("/proc/self/task");NC_ASSERT(directory);
    unsigned count=0;struct dirent *entry;
    while ((entry=readdir(directory))) if (strcmp(entry->d_name,".") && strcmp(entry->d_name,"..")) ++count;
    NC_ASSERT(!closedir(directory));return count;
}
static void affinity_tasks_returned(unsigned expected) {
    /* join has completed; allow the kernel a short bounded tail to unpublish
     * the exited task's proc entry, never hide a retained live thread. */
    for (unsigned i=0;i<100;++i) {
        if (affinity_task_count()==expected) return;
        struct timespec delay={0,1000000};NC_ASSERT(!nanosleep(&delay,NULL));
    }
    NC_ASSERT(affinity_task_count()==expected);
}
static void cpu_affinity_mask_failure_and_unavailable_roles_precede_all_io(void) {
    for (unsigned which=0;which<4;++which) {
        nc_test_linux_reset();unsigned before=rx_resource_fd_count(),tasks=affinity_task_count();
        nc_settings s;nc_netplan p;settings(&s,&p);
        p.cpu_affinity=true;p.cpu_owner=2;
        if (which==2) { p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.cpu_writer_set=true;p.cpu_writer=3; }
        if (which==3) { p.udp_rx_reader=NC_UDP_RX_THREAD;p.cpu_rx_set=true;p.cpu_rx=4; }
        uint64_t allowed=which==1 ? UINT64_C(1)<<1 : UINT64_C(1)<<2;
        nc_test_affinity_config(allowed,which==0 ? EPERM : 0,UINT_MAX,0,0);
        nc_linux *io=NULL;errno=0;
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io);
        NC_ASSERT(errno==(which==0 ? EPERM : EINVAL));
        nc_test_affinity_call notes[4];NC_ASSERT(nc_test_affinity_snapshot(notes,4)==1);
        NC_ASSERT(!strcmp(notes[0].name,"sched_getaffinity") && notes[0].prior_syscalls==0);
        NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());
        NC_ASSERT(rx_resource_fd_count()==before && affinity_task_count()==tasks);
    }
}
/* mode0 owner only, mode1 actual writer, mode2 actual RX reader. Existing
 * netplan deliberately forbids combining threaded writer and RX reader. */
static size_t affinity_runtime(unsigned mode,bool enabled,unsigned fail_cpu,nc_test_affinity_call notes[8]) {
    nc_test_linux_reset();unsigned before=rx_resource_fd_count(),tasks=affinity_task_count();
    nc_test_affinity_config(UINT64_MAX,0,fail_cpu,fail_cpu==UINT_MAX ? 0 : EACCES,0);
    nc_settings s;nc_netplan p;settings(&s,&p);
    p.cpu_affinity=enabled;p.cpu_owner=enabled ? 2 : 0;
    if (mode==1) { p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.cpu_writer_set=enabled;p.cpu_writer=enabled ? 3 : 0; }
    if (mode==2) { p.udp_rx_reader=NC_UDP_RX_THREAD;p.cpu_rx_set=enabled;p.cpu_rx=enabled ? 4 : 0; }
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io);
    nc_test_affinity_call initial[2];size_t initial_count=nc_test_affinity_snapshot(initial,2);
    NC_ASSERT(initial_count==(enabled ? 1u : 0u));
    if (enabled) NC_ASSERT(!strcmp(initial[0].name,"sched_getaffinity") && !initial[0].prior_syscalls);
    FILE *read_end=NULL,*write_end=NULL,*tun=NULL;
    if (mode==1) {
        int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
        read_end=fdopen(descriptors[0],"r");write_end=fdopen(descriptors[1],"w");NC_ASSERT(read_end && write_end);
        NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun);tun=fdopen(io->tun,"w");NC_ASSERT(tun);
    }
    if (mode==2) {
        /* No packets or synthetic fd are touched by the actual reader. Full
         * arena + no records yields capacity=false and records=false, so its
         * only poll fd is its real control eventfd until STOP/join. */
        NC_ASSERT(io->udp_rx.next==io->udp_rx.count);
        io->udp_rx.used=sizeof io->udp_rx.data;
    }
    nc_crypto *crypto=NULL;nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&shutdown,&old));
    nc_test_poll_ready(0,0);nc_test_poll_script(0,NULL);
    char log[NC_TEST_LOOP_LOG_CAP(32768)];int result=run_log(io,engine,log,sizeof log);
    NC_ASSERT(result==(fail_cpu==UINT_MAX ? 0 : 1));
    if (fail_cpu==2) NC_ASSERT(strstr(log,"field=cpu_affinity_owner"));
    if (fail_cpu==3) NC_ASSERT(strstr(log,"field=TUN_writer_start"));
    if (fail_cpu==4) NC_ASSERT(strstr(log,"field=UDP_reader_start"));
    if (io->tun_writer) NC_ASSERT(nc_tun_writer_joined(io->tun_writer));
    if (io->rx_worker) NC_ASSERT(nc_rx_worker_joined(io->rx_worker));
    if (mode==2) NC_ASSERT(!nc_test_calls("recvmmsg"));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
    nc_engine_free(engine);nc_crypto_free(crypto);nc_linux_close(io);
    if (tun) NC_ASSERT(!fclose(tun) && !fclose(write_end) && !fclose(read_end));
    NC_ASSERT(!nc_test_open_fds() && rx_resource_fd_count()==before);
    affinity_tasks_returned(tasks);
    size_t count=nc_test_affinity_snapshot(notes,8);NC_ASSERT(count<=8);return count;
}
static void cpu_affinity_default_has_no_get_set_or_restore_calls(void) {
    nc_test_affinity_call notes[8];
    for (unsigned mode=0;mode<3;++mode) NC_ASSERT(!affinity_runtime(mode,false,UINT_MAX,notes));
}
static void cpu_affinity_owner_and_actual_workers_pin_in_their_own_threads(void) {
    pthread_t owner=pthread_self();
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_affinity_call notes[8];size_t count=affinity_runtime(mode,true,UINT_MAX,notes);
        NC_ASSERT(count==(mode ? 4u : 3u));
        NC_ASSERT(!strcmp(notes[0].name,"sched_getaffinity") && pthread_equal(notes[0].thread,owner));
        NC_ASSERT(!strcmp(notes[1].name,"sched_setaffinity") && notes[1].cpu==2 && notes[1].prior_syscalls>0);
        NC_ASSERT(pthread_equal(notes[1].thread,owner) && !notes[1].error);
        if (mode) {
            NC_ASSERT(!strcmp(notes[2].name,"sched_setaffinity") && notes[2].cpu==(mode==1 ? 3u : 4u));
            NC_ASSERT(!pthread_equal(notes[2].thread,owner) && !notes[2].error);
            size_t first_poll=notes[1].prior_syscalls;
            while (first_poll<nc_test_journal_count && strcmp(nc_test_journal[first_poll].name,"poll")) ++first_poll;
            /* Exclude setup polls before owner pinning. Worker pin must be
             * acknowledged before the first main-loop poll, not merely join. */
            NC_ASSERT(first_poll<nc_test_journal_count && notes[2].prior_syscalls<=first_poll);
        }
        NC_ASSERT(!strcmp(notes[count-1].name,"sched_restoreaffinity"));
        NC_ASSERT(pthread_equal(notes[count-1].thread,owner) && notes[count-1].mask_bytes==128 && !notes[count-1].error);
    }
}
static void cpu_affinity_owner_writer_reader_errors_join_cleanup_and_allow_fresh_run(void) {
    pthread_t owner=pthread_self();
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_affinity_call notes[8];unsigned cpu=mode==0 ? 2 : mode==1 ? 3 : 4;
        size_t count=affinity_runtime(mode,true,cpu,notes);
        NC_ASSERT(count==(mode ? 4u : 2u));
        size_t failure=mode ? 2 : 1;
        NC_ASSERT(notes[failure].cpu==cpu && notes[failure].error==EACCES);
        NC_ASSERT((pthread_equal(notes[failure].thread,owner)!=0)==(mode==0));
        if (mode) NC_ASSERT(!strcmp(notes[count-1].name,"sched_restoreaffinity") && !notes[count-1].error);
        /* A new invocation succeeds after every injected failure; no prior
         * thread, fd, mask journal or worker startup state survives. */
        NC_ASSERT(affinity_runtime(mode,true,UINT_MAX,notes)==(mode ? 4u : 3u));
    }
}
static void cpu_affinity_reader_cond_failure_retry_keeps_same_worker_cpu_option(void) {
    nc_test_linux_reset();unsigned before=rx_resource_fd_count(),tasks=affinity_task_count();
    nc_settings s;nc_netplan p;settings(&s,&p);
    p.cpu_affinity=true;p.cpu_owner=2;p.cpu_rx_set=true;p.cpu_rx=4;p.udp_rx_reader=NC_UDP_RX_THREAD;
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io && !io->rx_worker);
    io->udp_rx.used=sizeof io->udp_rx.data; /* Actual reader polls only control. */
    sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&shutdown,&old));
    nc_test_rx_worker_fail(NC_TEST_RX_CPU_COND,ENOMEM);errno=0;
    NC_ASSERT(nc_udp_reader_start(io)==NC_SYS && errno==ENOMEM);
    NC_ASSERT(io->rx_worker && nc_rx_worker_joined(io->rx_worker) && nc_test_rx_worker_fault_hits()==1);
    nc_rx_worker *same=io->rx_worker;
    nc_test_affinity_call notes[8];NC_ASSERT(nc_test_affinity_snapshot(notes,8)==1);
    NC_ASSERT(!strcmp(notes[0].name,"sched_getaffinity"));
    nc_test_rx_worker_fail(0,0);
    NC_ASSERT(nc_udp_reader_start(io)==NC_OK && io->rx_worker==same && !nc_rx_worker_joined(same));
    NC_ASSERT(nc_test_affinity_snapshot(notes,8)==2);
    NC_ASSERT(!strcmp(notes[1].name,"sched_setaffinity") && notes[1].cpu==4 && !notes[1].error);
    NC_ASSERT(!pthread_equal(notes[1].thread,pthread_self()) && !nc_test_rx_worker_fault_hits());
    NC_ASSERT(nc_udp_reader_stop(io)==NC_OK && nc_rx_worker_joined(same));
    NC_ASSERT(!nc_test_calls("recvmmsg"));
    io->udp_rx.used=0;
    nc_linux_close(io);
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
    NC_ASSERT(!nc_test_open_fds() && rx_resource_fd_count()==before);
    affinity_tasks_returned(tasks);
    /* Direct worker startup must neither pin nor restore the owner. */
    NC_ASSERT(nc_test_affinity_snapshot(notes,8)==2);
}
/* Reject bad reader enums before any Linux setup; default inline must not
 * allocate worker resources or consume a reader-only failure injection. */
static void udp_rx_reader_netplan_validation_and_inline_resource_independence(void) {
    const nc_udp_rx_reader invalid[]={(nc_udp_rx_reader)-1,(nc_udp_rx_reader)2,(nc_udp_rx_reader)UINT_MAX};
    for (unsigned i=0;i<3;++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rx_reader=invalid[i];
        nc_linux *io=NULL; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count);
    }
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    nc_test_rx_worker_fail(NC_TEST_RX_ALLOC,ENOMEM);
    NC_ASSERT(io->udp_rx_reader==NC_UDP_RX_INLINE && !io->rx_worker && nc_udp_reader_start(io)==NC_OK);
    NC_ASSERT(!nc_test_rx_worker_fault_hits() && !io->rx_worker);
    NC_ASSERT(nc_udp_reader_stop(io)==NC_OK && nc_udp_reader_stop(io)==NC_OK);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
/* Every injected failure occurs before actual pthread_create. Real eventfds,
 * mutexes/attrs and cleanup execute sequentially; no producer touches globals. */
static void udp_rx_reader_resource_failures_are_explicit_and_leak_free(void) {
    sigset_t shutdown,old; sigemptyset(&shutdown); sigaddset(&shutdown,SIGTERM); sigaddset(&shutdown,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&shutdown,&old)==0);
    for (unsigned step=NC_TEST_RX_ALLOC;step<=NC_TEST_RX_CREATE;++step) {
        nc_test_linux_reset(); unsigned fds=rx_resource_fd_count();
        nc_settings s; nc_netplan p; settings(&s,&p); p.udp_rx_reader=NC_UDP_RX_THREAD;
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && !io->rx_worker);
        NC_ASSERT(io->udp_service_diagnostics_requested && io->disable_udp_service_diagnostics);
        p.udp_rx_reader=NC_UDP_RX_INLINE; NC_ASSERT(io->udp_rx_reader==NC_UDP_RX_THREAD);
        int error=step==NC_TEST_RX_ALLOC ? ENOMEM : step==NC_TEST_RX_READY || step==NC_TEST_RX_CONTROL ? EMFILE : EAGAIN;
        nc_test_rx_worker_fail(step,error); errno=0;
        NC_ASSERT(nc_udp_reader_start(io)==(step==NC_TEST_RX_ALLOC ? NC_NOMEM : NC_SYS) && errno==error);
        NC_ASSERT(nc_test_rx_worker_fault_hits()==1 && (!io->rx_worker || nc_rx_worker_joined(io->rx_worker)));
        NC_ASSERT(rx_resource_fd_count()==fds+(step>=NC_TEST_RX_ATTR ? 2u : 0u));
        NC_ASSERT(nc_udp_reader_stop(io)==NC_OK && nc_udp_reader_stop(io)==NC_OK);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds() && rx_resource_fd_count()==fds);
    }
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0);
}
/* Startup failure must travel through the real CLI/loop cleanup path, rather
 * than silently falling back to inline or leaving a fake-created VPN owner. */
static void udp_rx_reader_cli_resource_failure_cleans_startup(void) {
    for (unsigned step=NC_TEST_RX_ALLOC;step<=NC_TEST_RX_CONTROL;++step) {
        nc_test_linux_reset(); nc_test_config_input(nc_test_ini_awg31); unsigned fds=rx_resource_fd_count();
        nc_test_rx_worker_fail(step,step==NC_TEST_RX_ALLOC ? ENOMEM : EMFILE);
        char *args[]={"nc","--config","synthetic","--route","10.10.31.1/32","--router-gateway","172.31.32.1",
            "--udp-rx-reader","thread","--udp-service-diag","off"};
        FILE *capture=tmpfile(),*out=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w"); NC_ASSERT(capture && out && saved);
        NC_ASSERT(fflush(stderr)==0 && dup2(fileno(capture),STDERR_FILENO)>=0);
        int result=nc_cli_execute(11,args,out,capture);
        NC_ASSERT(fflush(stderr)==0 && fflush(capture)==0 && dup2(fileno(saved),STDERR_FILENO)>=0 && fclose(saved)==0);
        char log[NC_TEST_LOOP_LOG_CAP(16384)]; rewind(capture); size_t n=fread(log,1,sizeof log-1,capture); log[n]=0;
        NC_ASSERT(!ferror(capture) && feof(capture) && fclose(capture)==0 && fclose(out)==0);
        NC_ASSERT(result==1 && strstr(log,"field=UDP_reader_start") && strstr(log,"field=loop"));
        NC_ASSERT(nc_test_rx_worker_fault_hits()==1 && !nc_test_open_fds() && rx_resource_fd_count()==fds);
        NC_ASSERT(!nc_test_calls("recvmmsg") && !nc_test_calls("poll"));
    }
}
/* These cases never start a worker on the syscall fixture's synthetic TUN.
 * They exercise actual adapter validation and the owner-retained plaintext
 * boundary before a writer exists, including the startup/cleanup NULL case. */
static void tun_writer_mode_and_incompatibilities_reject_before_linux_io(void) {
    for (unsigned test=0;test<12;++test) {
        nc_test_linux_reset();nc_settings s;nc_netplan p;settings(&s,&p);
        if (test<3) p.tun_writer_mode=test==0 ? (nc_tun_writer_mode)-1 : test==1 ? (nc_tun_writer_mode)6 : (nc_tun_writer_mode)UINT_MAX;
        else {
            p.tun_writer_mode=test<6 ? NC_TUN_WRITER_THREAD : test<9 ? NC_TUN_WRITER_UDP_HYBRID : NC_TUN_WRITER_UDP_ADAPTIVE;
            unsigned incompatible=(test-3)%3;
            if (incompatible!=1) p.udp_rx_reader=NC_UDP_RX_THREAD;
            if (incompatible!=0) p.udp_flow_audit_source=(nc_endpoint){{10,22,33,44},5060};
        }
        nc_linux *io=NULL;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count && !nc_test_open_fds());
    }
}
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
extern nc_status nc_test_linux_deliver_tun(nc_linux *,nc_span);
extern nc_status nc_test_linux_retry_tun(nc_linux *);
static void spill_packet(uint8_t packet[28],unsigned protocol,unsigned marker) {
    memset(packet,0,28);packet[0]=0x45;packet[3]=28;packet[8]=64;packet[9]=(uint8_t)protocol;
    packet[20]=(uint8_t)marker;packet[25]=8;
}
static void spill_pause(void) { (void)syscall(SYS_poll,NULL,0,1); }
static size_t spill_block_pipe(int descriptors[2]) {
    NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
    uint8_t block[4096];memset(block,0xa5,sizeof block);size_t filled=0;ssize_t n;
    while ((n=syscall(SYS_write,descriptors[1],block,sizeof block))>0) filled+=(size_t)n;
    NC_ASSERT(filled && n<0 && errno==EAGAIN);return filled;
}
static void spill_close_fd(int fd) { NC_ASSERT(!syscall(SYS_close,fd)); }
static void tun_two_selection_preserves_non_udp_and_spills_at_depth(void) {
    const unsigned protocols[]={6,1,17,17,17,17};
    const unsigned first_depth[]={64,64,NC_TUN_SPILL_DEPTH-1,NC_TUN_SPILL_DEPTH,NC_TUN_SPILL_DEPTH,64},second_depth[]={0,0,0,0,64,64};
    for (unsigned test=0;test<6;++test) {
        nc_test_linux_reset();nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);
        io->tun_writer_mode=NC_TUN_WRITER_THREAD;io->tun_writers=2;
        NC_ASSERT(!nc_tun_writer_create(28,&io->tun_writer) && !nc_tun_writer_create(28,&io->tun_writer2));
        int pipes[2][2];size_t filled[2];
        for (unsigned i=0;i<2;++i)filled[i]=spill_block_pipe(pipes[i]);
        sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&shutdown,&old));
        NC_ASSERT(!nc_tun_writer_start(io->tun_writer,pipes[0][1]) && !nc_tun_writer_start(io->tun_writer2,pipes[1][1]));
        uint8_t packet[28];spill_packet(packet,17,0);
        for (unsigned i=0;i<first_depth[test];++i)NC_ASSERT(!nc_tun_writer_enqueue(io->tun_writer,packet,sizeof packet));
        for (unsigned i=0;i<second_depth[test];++i)NC_ASSERT(!nc_tun_writer_enqueue(io->tun_writer2,packet,sizeof packet));
        spill_packet(packet,protocols[test],99);nc_status expected=test<2 || test==5 ? NC_AGAIN : NC_OK;
        NC_ASSERT(nc_test_linux_deliver_tun(io,(nc_span){packet,sizeof packet})==expected);
        NC_ASSERT(nc_tun_writer_depth(io->tun_writer)==first_depth[test]+(test==2 || test==4));
        NC_ASSERT(nc_tun_writer_depth(io->tun_writer2)==second_depth[test]+(test==3));
        NC_ASSERT(io->tun_spill_packets==(test==3));
        if (expected==NC_AGAIN)NC_ASSERT(io->tun_pending_len==sizeof packet &&
            io->tun_pending_target==NC_TUN_PENDING_QUEUE && !memcmp(io->tun_pending,packet,sizeof packet));
        unsigned retried=0;
        if (test==5) {
            /* Both failed offers armed waiting. Release only queue2; its ready
             * token is deliberately consumed before retry, reproducing the
             * owner entering another pass after an earlier acknowledgement. */
            NC_ASSERT(!nc_tun_writer_kick(io->tun_writer) && !nc_tun_writer_kick(io->tun_writer2));
            uint8_t block[4096];size_t remaining=filled[1];
            while (remaining) {ssize_t n=syscall(SYS_read,pipes[1][0],block,sizeof block);NC_ASSERT(n>0);remaining-=(size_t)n;}
            for (unsigned i=0;i<2000 && nc_tun_writer_depth(io->tun_writer2)==64;++i)spill_pause();
            NC_ASSERT(nc_tun_writer_depth(io->tun_writer2)<64 && nc_tun_writer_depth(io->tun_writer)==64);
            NC_ASSERT(!nc_tun_writer_acknowledge(io->tun_writer2));
            while (io->tun_pending_len && retried++<2000) {
                NC_ASSERT(nc_test_linux_retry_tun(io)==NC_OK);if(io->tun_pending_len)spill_pause();
            }
            NC_ASSERT(!io->tun_pending_len && io->tun_pending_target==NC_TUN_PENDING_NONE);
            for (size_t i=0;i<sizeof packet;++i)NC_ASSERT(!io->tun_pending[i]);
        }
        NC_ASSERT(!nc_tun_writer_stop(io->tun_writer) && !nc_tun_writer_stop(io->tun_writer2));
        nc_tun_writer_stats a,b;NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&a) && !nc_tun_writer_statistics(io->tun_writer2,&b));
        NC_ASSERT(a.enqueued+b.enqueued==first_depth[test]+second_depth[test]+(expected==NC_OK || test==5));
        NC_ASSERT(!a.failed && !b.failed && a.enqueued==a.delivered+a.cancelled && b.enqueued==b.delivered+b.cancelled);
        NC_ASSERT(!nc_tun_writer_depth(io->tun_writer) && !nc_tun_writer_depth(io->tun_writer2));
        NC_ASSERT(!nc_tun_writer_destroy(io->tun_writer) && !nc_tun_writer_destroy(io->tun_writer2));
        for (unsigned i=0;i<2;++i)for (unsigned j=0;j<2;++j)spill_close_fd(pipes[i][j]);
        free(io);NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL) && !nc_test_open_fds());
    }
}
static nc_linux *spill_loop_io;
static int spill_loop_reader;
static bool spill_loop_error,spill_loop_armed,spill_loop_released;
static void spill_loop_poll(unsigned turn) {
    uint8_t packet[28];spill_packet(packet,17,42);
    if (turn==1) {
        unsigned count=spill_loop_error ? 1 : 64;
        if (spill_loop_error)spill_close_fd(spill_loop_reader);
        for (unsigned i=0;i<count;++i)NC_ASSERT(!nc_tun_writer_enqueue(spill_loop_io->tun_writer2,packet,sizeof packet));
        if (!spill_loop_error) {
            NC_ASSERT(nc_tun_writer_enqueue(spill_loop_io->tun_writer2,packet,sizeof packet)<0 && errno==EAGAIN);
            spill_loop_armed=true;
        }
        int kicked=nc_tun_writer_kick(spill_loop_io->tun_writer2);
        NC_ASSERT(!kicked || (spill_loop_error && nc_tun_writer_error(spill_loop_io->tun_writer2)));
    }
    if (!spill_loop_error && turn==2) {
        uint8_t block[4096];while (syscall(SYS_read,spill_loop_reader,block,sizeof block)>0) {}
        spill_loop_released=true;
    }
    if ((spill_loop_error && turn==1) || (!spill_loop_error && turn==2)) {
        struct pollfd ready={nc_tun_writer_ready_fd(spill_loop_io->tun_writer2),POLLIN,0};
        NC_ASSERT(syscall(SYS_poll,&ready,1,2000)>0 && (ready.revents&POLLIN));
    }
}
static void tun_two_loop_poll_count_second_ready_and_error(void) {
    for (unsigned mode=0;mode<3;++mode) for (unsigned epoll=0;epoll<2;++epoll) {
        nc_test_linux_reset();unsigned before=rx_resource_fd_count();nc_settings s;nc_netplan p;settings(&s,&p);
        p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writers=mode ? 2 : 1;
        p.disable_udp_service_diagnostics=true;p.loop_wait_mode=epoll ? NC_LOOP_WAIT_EPOLL : NC_LOOP_WAIT_POLL;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io->tun_writer);
        NC_ASSERT((io->tun_writer2!=NULL)==(mode!=0));int descriptors[2];
        if (mode==2) NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,descriptors));
        else (void)spill_block_pipe(descriptors);
        int source=mode==2 ? descriptors[0] : descriptors[1];
        NC_ASSERT(dup2(source,io->tun)==io->tun);FILE *tun=fdopen(io->tun,"w");NC_ASSERT(tun);
        nc_crypto *crypto=NULL;nc_engine *engine=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK &&
            nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&shutdown,&old));
        spill_loop_io=io;spill_loop_reader=descriptors[mode==2 ? 1 : 0];spill_loop_error=mode==2;
        spill_loop_armed=spill_loop_released=false;nc_test_poll_ready(0,0);
        if(mode)nc_test_writer_ready_poll(io->tun_writer2);
        nc_test_poll_script(mode ? 3 : 0,mode ? spill_loop_poll : NULL);
        char log[NC_TEST_LOOP_LOG_CAP(16384)];int result=run_log(io,engine,log,sizeof log);
        NC_ASSERT(result==(mode==2) && nc_tun_writer_joined(io->tun_writer) && nc_tun_writer_joined(io->tun_writer2));
        NC_ASSERT(diagnostic(log,"tun_writers")==p.tun_writers);
        if (!epoll)for(size_t i=0;i<nc_test_journal_count;++i)if(!strcmp(nc_test_journal[i].name,"poll"))
            NC_ASSERT(nc_test_journal[i].len==(mode ? 9u : 5u));
        if(mode==1)NC_ASSERT(spill_loop_armed && spill_loop_released && diagnostic(log,"tun_writer2_ready_writes")>=1);
        if(mode==2)NC_ASSERT(strstr(log,"drop field=TUN_writer line=0 code=") && diagnostic(log,"io_drops")==1 && !nc_tun_writer_error(io->tun_writer));
        nc_engine_free(engine);nc_crypto_free(crypto);nc_linux_close(io);NC_ASSERT(!fclose(tun));
        for(unsigned i=0;i<2;++i)if(mode!=2 || i!=1)spill_close_fd(descriptors[i]);
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL) && !nc_test_open_fds() && rx_resource_fd_count()==before);
    }
    spill_loop_io=NULL;
}
#endif
static void tun_writer_resume_rejects_unsupported_netplans_before_io(void) {
    const unsigned resumes[]={0,1,8,16,32,33,UINT_MAX};
    for (unsigned mode=0;mode<=NC_TUN_WRITER_UDP_PACKET8;++mode)
        for (unsigned offload=0;offload<2;++offload)
            for (size_t i=0;i<sizeof resumes/sizeof resumes[0];++i) {
                nc_test_linux_reset();nc_settings s;nc_netplan p;settings(&s,&p);
                p.tun_writer_mode=(nc_tun_writer_mode)mode;p.tun_writer_resume=resumes[i];
                p.tun_offload_tcp=offload!=0;
                bool valid=resumes[i]<=32 && (resumes[i]<=1 ||
                    (mode!=NC_TUN_WRITER_INLINE && mode!=NC_TUN_WRITER_UDP_PACKET8 && !offload));
                valid&=!offload || mode==NC_TUN_WRITER_UDP_THREAD || mode==NC_TUN_WRITER_UDP_ADAPTIVE;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
                valid&=mode==NC_TUN_WRITER_INLINE;
#endif
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
                valid&=resumes[i]<=1;
#endif
                NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
                if (!valid) {
                    nc_linux *io=(void *)1;
                    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io &&
                        !nc_test_journal_count && !nc_test_open_fds());
                }
            }
}
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
static void tun_writer_resume_normalizes_and_reports_joined_counters(void) {
    const unsigned resumes[]={0,1,8,32};
    for (size_t i=0;i<sizeof resumes/sizeof resumes[0];++i) {
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        if (resumes[i]>1) continue; /* Rejections are exercised above. */
#endif
        nc_test_linux_reset();unsigned before=rx_resource_fd_count();
        nc_settings s;nc_netplan p;settings(&s,&p);
        p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writer_resume=resumes[i];
        p.disable_udp_service_diagnostics=true;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io->tun_writer);
        unsigned expected=resumes[i] ? resumes[i] : 1;
        NC_ASSERT(io->tun_writer_resume==expected);
        p.tun_writer_resume=17;NC_ASSERT(io->tun_writer_resume==expected);
        int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
        FILE *read_end=fdopen(descriptors[0],"r"),*write_end=fdopen(descriptors[1],"w");
        NC_ASSERT(read_end && write_end && dup2(descriptors[1],io->tun)==io->tun);
        FILE *tun=fdopen(io->tun,"w");NC_ASSERT(tun);
        nc_crypto *crypto=NULL;nc_engine *engine=NULL;
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK &&
            nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&shutdown,&old));
        nc_test_poll_ready(0,0);nc_test_poll_script(0,NULL);
        char log[NC_TEST_LOOP_LOG_CAP(8192)];
        NC_ASSERT(run_log(io,engine,log,sizeof log)==0 && nc_tun_writer_joined(io->tun_writer));
        nc_tun_writer_stats stats;NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&stats));
        NC_ASSERT(diagnostic(log,"tun_writer_resume")==expected &&
            diagnostic(log,"tun_writer_full")==stats.full &&
            diagnostic(log,"tun_writer_ready_writes")==stats.ready_writes);
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
        nc_engine_free(engine);nc_crypto_free(crypto);nc_linux_close(io);
        NC_ASSERT(!fclose(tun) && !fclose(write_end) && !fclose(read_end));
        NC_ASSERT(!nc_test_open_fds() && rx_resource_fd_count()==before);
    }
}
#endif
static void tun_writer_rebind_keeps_thread_plaintext_and_inline_cancels(void) {
    const nc_tun_writer_mode modes[]={NC_TUN_WRITER_INLINE,
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        NC_TUN_WRITER_THREAD,
#endif
    };
    for (unsigned m=0;m<sizeof modes/sizeof modes[0];++m) for (unsigned failed=0;failed<2;++failed) {
        nc_test_linux_reset();nc_settings s;nc_linux *io=opened(&s);
        NC_ASSERT(!io->tun_writer);
        io->tun_writer_mode=modes[m];
        memset(io->tx,0xa5,sizeof io->tx);memset(io->tx,0x91,19);
        memset(io->tun_pending,0xa5,sizeof io->tun_pending);memset(io->tun_pending,0x92,24);
        io->pending=io->writable=io->cookie_associated=true;
        io->pending_len=19;io->tun_pending_len=24;
        io->pending_to=io->cookie_to=s.endpoint;
        int old=io->udp;uint64_t generation=io->generation;
        unsigned descriptors=(unsigned)nc_test_open_fds();
        if (failed) nc_test_syscall_fail("bind",EIO,1);
        NC_ASSERT(nc_udp_rebind(io)==(failed ? NC_SYS : NC_OK));
        NC_ASSERT(io->tun_writer_mode==modes[m] && !io->tun_writer && !nc_test_tun_writes());
        NC_ASSERT(nc_test_open_fds()==descriptors);
        if (failed) {
            NC_ASSERT(io->udp==old && io->generation==generation && io->pending && io->writable && io->cookie_associated);
            NC_ASSERT(io->pending_len==19 && io->tun_pending_len==24);
            for (unsigned i=0;i<19;++i) NC_ASSERT(io->tx[i]==0x91);
        } else {
            NC_ASSERT(io->udp!=old && io->generation==generation+1 && !io->pending && !io->writable && !io->cookie_associated && !io->pending_len);
            clean_prefix_only(io->tx,19,sizeof io->tx);
        }
        if (failed || modes[m]==NC_TUN_WRITER_THREAD) {
            NC_ASSERT(io->tun_pending_len==24);
            for (unsigned i=0;i<24;++i) NC_ASSERT(io->tun_pending[i]==0x92);
            for (size_t i=24;i<sizeof io->tun_pending;++i) NC_ASSERT(io->tun_pending[i]==0xa5);
        } else {
            NC_ASSERT(!io->tun_pending_len);clean_prefix_only(io->tun_pending,24,sizeof io->tun_pending);
        }
        /* Final owner cleanup cancels the retained plaintext even in thread
         * mode; a NULL worker is joined and owns no descriptor or queue. */
        nc_linux_pending_clear(io);
        NC_ASSERT(!io->pending && !io->writable && !io->cookie_associated && !io->pending_len && !io->tun_pending_len);
        clean_prefix_only(io->tx,19,sizeof io->tx);clean_prefix_only(io->tun_pending,24,sizeof io->tun_pending);
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
static void tun_writer_pending_clear_refuses_live_writer_until_join(void) {
    /* The real worker waits only on its own control eventfd. Its borrowed
     * nonblocking pipe is real, and no packet is ever queued or written. */
    nc_test_linux_reset();unsigned native_fds=rx_resource_fd_count();
    nc_settings s;nc_linux *io=opened(&s);NC_ASSERT(!io->tun_writer);
    int descriptors[2];NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *read_end=fdopen(descriptors[0],"r"),*write_end=fdopen(descriptors[1],"w");NC_ASSERT(read_end && write_end);
    sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&shutdown,&old)==0);
    nc_tun_writer *writer=NULL;NC_ASSERT(nc_tun_writer_create(s.mtu,&writer)==0 && writer);
    NC_ASSERT(nc_tun_writer_start(writer,descriptors[1])==0 && !nc_tun_writer_joined(writer));
    io->tun_writer_mode=NC_TUN_WRITER_THREAD;io->tun_writer=writer;
    memset(io->tx,0xa5,sizeof io->tx);memset(io->tx,0x91,19);
    memset(io->tun_pending,0xa5,sizeof io->tun_pending);memset(io->tun_pending,0x92,24);
    io->pending=io->writable=io->cookie_associated=true;io->pending_len=19;io->tun_pending_len=24;
    io->pending_to=io->cookie_to=s.endpoint;
    size_t calls=nc_test_journal_count;errno=0;nc_linux_pending_clear(io);
    NC_ASSERT(errno==EBUSY && !nc_tun_writer_joined(writer) && io->tun_writer==writer);
    NC_ASSERT(io->pending && io->writable && io->cookie_associated && io->pending_len==19 && io->tun_pending_len==24);
    NC_ASSERT(io->pending_to.port==s.endpoint.port && io->cookie_to.port==s.endpoint.port);
    for (unsigned i=0;i<19;++i) NC_ASSERT(io->tx[i]==0x91);
    for (unsigned i=0;i<24;++i) NC_ASSERT(io->tun_pending[i]==0x92);
    NC_ASSERT(nc_test_journal_count==calls && !nc_test_tun_writes());
    /* UDP replacement cancels its old ciphertext ownership while the live
     * TUN consumer and already authenticated pending plaintext survive. */
    int old_udp=io->udp;uint64_t generation=io->generation;
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->udp!=old_udp && io->generation==generation+1);
    NC_ASSERT(io->tun_writer==writer && !nc_tun_writer_joined(writer) && io->tun_pending_len==24);
    NC_ASSERT(!io->pending && !io->writable && !io->cookie_associated && !io->pending_len);
    clean_prefix_only(io->tx,19,sizeof io->tx);
    for (unsigned i=0;i<24;++i) NC_ASSERT(io->tun_pending[i]==0x92);
    NC_ASSERT(!nc_test_tun_writes());
    NC_ASSERT(nc_tun_writer_stop(writer)==0 && nc_tun_writer_joined(writer));
    nc_linux_pending_clear(io);
    NC_ASSERT(io->tun_writer==writer && !io->pending && !io->writable && !io->cookie_associated && !io->pending_len && !io->tun_pending_len);
    clean_prefix_only(io->tx,19,sizeof io->tx);clean_prefix_only(io->tun_pending,24,sizeof io->tun_pending);
    io->tun_writer=NULL;NC_ASSERT(nc_tun_writer_destroy(writer)==0);
    NC_ASSERT(fcntl(descriptors[0],F_GETFD)>=0 && fcntl(descriptors[1],F_GETFD)>=0);
    NC_ASSERT(fclose(read_end)==0 && fclose(write_end)==0);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && rx_resource_fd_count()==native_fds);
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0);
}
/* Настоящий rebind использует syscall fixture, но worker не запускается на
 * synthetic TUN fd. Оба target уже принадлежат принятому plaintext span;
 * смена UDP generation не должна менять его байты или владельца retry. */
static void udp_thread_rebind_preserves_pending_destination_and_plaintext(void) {
    const nc_tun_pending_target targets[] = {NC_TUN_PENDING_INLINE,NC_TUN_PENDING_QUEUE};
    for (unsigned t = 0; t < sizeof targets/sizeof targets[0]; ++t) {
        for (unsigned failed = 0; failed < 2; ++failed) {
            nc_test_linux_reset(); nc_settings s; nc_linux *io = opened(&s);
            NC_ASSERT(!io->tun_writer);
            io->tun_writer_mode = NC_TUN_WRITER_UDP_THREAD;
            uint8_t plaintext[37];
            for (unsigned i = 0; i < sizeof plaintext; ++i) plaintext[i] = (uint8_t)(3+7*i);
            memset(io->tun_pending,0xa5,sizeof io->tun_pending);
            memcpy(io->tun_pending,plaintext,sizeof plaintext);
            io->tun_pending_len = sizeof plaintext; io->tun_pending_target = targets[t];
            memset(io->tx,0xa5,sizeof io->tx); memset(io->tx,0x91,19);
            io->pending = io->writable = io->cookie_associated = true;
            io->pending_len = 19; io->pending_kind = NC_TRANSPORT;
            io->pending_to = io->cookie_to = s.endpoint;
            ++io->pending_to.port; io->cookie_to.port += 2;
            int old = io->udp, tun = io->tun, nl = io->nl;
            uint64_t generation = io->generation; uint16_t port = io->bound_port;
            size_t descriptors = nc_test_open_fds(), start = nc_test_journal_count;
            if (failed) nc_test_syscall_fail("bind",EIO,1);
            NC_ASSERT(nc_udp_rebind(io) == (failed ? NC_SYS : NC_OK));
            NC_ASSERT(io->tun_writer_mode == NC_TUN_WRITER_UDP_THREAD && !io->tun_writer);
            NC_ASSERT(io->tun == tun && io->nl == nl && nc_test_open_fds() == descriptors);
            NC_ASSERT(io->tun_pending_target == targets[t] && io->tun_pending_len == sizeof plaintext);
            NC_ASSERT(!memcmp(io->tun_pending,plaintext,sizeof plaintext));
            for (size_t i = sizeof plaintext; i < sizeof io->tun_pending; ++i) NC_ASSERT(io->tun_pending[i] == 0xa5);
            int replacement = -1; unsigned sockets = 0, old_closes = 0, replacement_closes = 0;
            size_t bound = SIZE_MAX, old_closed = SIZE_MAX;
            for (size_t i = start; i < nc_test_journal_count; ++i) {
                const nc_test_call *r = &nc_test_journal[i];
                if (!strcmp(r->name,"socket")) { replacement = r->fd; ++sockets; }
            }
            NC_ASSERT(sockets == 1 && replacement >= 10 && replacement != old);
            for (size_t i = start; i < nc_test_journal_count; ++i) {
                const nc_test_call *r = &nc_test_journal[i];
                if (!strcmp(r->name,"bind") && r->fd == replacement) bound = i;
                if (!strcmp(r->name,"close")) {
                    if (r->fd == old) { ++old_closes; old_closed = i; }
                    else if (r->fd == replacement) ++replacement_closes;
                    else NC_ASSERT(false);
                }
            }
            if (failed) {
                NC_ASSERT(io->udp == old && io->generation == generation && io->bound_port == port);
                NC_ASSERT(!old_closes && replacement_closes == 1);
                NC_ASSERT(io->pending && io->writable && io->cookie_associated && io->pending_len == 19 && io->pending_kind == NC_TRANSPORT);
                NC_ASSERT(io->pending_to.port == s.endpoint.port+1 && io->cookie_to.port == s.endpoint.port+2);
                for (unsigned i = 0; i < 19; ++i) NC_ASSERT(io->tx[i] == 0x91);
            } else {
                NC_ASSERT(io->udp == replacement && io->generation == generation+1 && io->bound_port != port);
                NC_ASSERT(old_closes == 1 && !replacement_closes && bound < old_closed);
                NC_ASSERT(!io->pending && !io->writable && !io->cookie_associated && !io->pending_len && !io->pending_kind);
                NC_ASSERT(!io->pending_to.port && !io->cookie_to.port);
                zero_bytes(io->pending_to.ipv4,4); zero_bytes(io->cookie_to.ipv4,4);
                clean_prefix_only(io->tx,19,sizeof io->tx);
            }
            NC_ASSERT(!nc_test_tun_writes());
            /* NULL worker is joined: owner cleanup now erases exactly the
             * retained plaintext and returns its destination to NONE. */
            size_t clear_start = nc_test_journal_count;
            nc_linux_pending_clear(io);
            NC_ASSERT(io->tun_pending_target == NC_TUN_PENDING_NONE && !io->tun_pending_len);
            NC_ASSERT(!io->pending && !io->writable && !io->cookie_associated && !io->pending_len && !io->pending_kind);
            clean_prefix_only(io->tun_pending,sizeof plaintext,sizeof io->tun_pending);
            clean_prefix_only(io->tx,19,sizeof io->tx);
            NC_ASSERT(nc_test_journal_count == clear_start && !nc_test_tun_writes());
            nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
        }
    }
}
/* A loop which never grants authenticated UDP credit stops at8. The worker
 * writes to an ordinary private pipe; only the network/TUN owner boundary is
 * synthetic. Admission is independent of whether STOP cancels the worker tail. */
static void udp_rx_extra_authenticated_udp16_admission(void) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=true,.udp_rx_extra=8,.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK && io->tun_writer);
    p.udp_rx_extra=0; NC_ASSERT(io->udp_rx_extra==8 && io->udp_rx_budget==8);
    int descriptors[2]; NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *reader=fdopen(descriptors[0],"r"),*writer=fdopen(descriptors[1],"w"); NC_ASSERT(reader && writer);
    NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun);
    FILE *tun=fdopen(io->tun,"w"); NC_ASSERT(tun);
    uint8_t packet[24],bytes[1600];
    for (unsigned i=0;i<17;++i) {
        nc_test_ip4(packet,true); packet[20]=(uint8_t)i; nc_engine_tick(a,now);
        nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(a,NC_OK,now); nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
    }
    nc_stats before,after; nc_engine_stats(b,&before);
    /* The syscall fixture tracks the owner's mask, whereas the real worker
     * validates its inherited pthread mask before it starts. */
    sigset_t shutdown,old; sigemptyset(&shutdown); sigaddset(&shutdown,SIGTERM); sigaddset(&shutdown,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&shutdown,&old)==0);
    nc_test_poll_script(1,NULL); char log[NC_TEST_LOOP_LOG_CAP(16384)];
    int code=run_log(io,b,log,sizeof log); nc_engine_stats(b,&after);
    fprintf(stderr,"udp_extra setup code=%d tun=%d pipe_read=%d pipe_write=%d writer_error=%d joined=%u log:\n%s\n",
            code,io->tun,descriptors[0],descriptors[1],nc_tun_writer_error(io->tun_writer),
            (unsigned)nc_tun_writer_joined(io->tun_writer),log);
    nc_tun_writer_stats stats; int statistics=nc_tun_writer_statistics(io->tun_writer,&stats);
    fprintf(stderr,"udp_extra statistics_status=%d\n",statistics);
    if (!statistics) fprintf(stderr,"udp_extra writer enqueued=%" PRIu64 " delivered=%" PRIu64 " cancelled=%" PRIu64 " failed=%" PRIu64 " full=%" PRIu64 "\n",
            stats.enqueued,stats.delivered,stats.cancelled,stats.failed,stats.full);
    NC_ASSERT(code==0 && statistics==0);
    fprintf(stderr,"udp_extra semantic_rx=%" PRIu64 " admitted=%" PRIu64 " expected=16 total_input=17\n",after.rx-before.rx,stats.enqueued);
    NC_ASSERT(stats.delivered+stats.cancelled==stats.enqueued && !stats.failed && !stats.full);
    NC_ASSERT(nc_test_calls("poll")==2 && !nc_test_calls("diag_clock_gettime"));
    NC_ASSERT(!io->udp_rx.lease.owner && !io->tun_pending_len);
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); zero_bytes(io->ip,sizeof io->ip);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io);
    NC_ASSERT(fclose(tun)==0 && fclose(writer)==0 && fclose(reader)==0 && !nc_test_open_fds());
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0);
    NC_ASSERT(after.rx==before.rx+16 && stats.enqueued==16);
}
enum extra_poison { EXTRA_UDP, EXTRA_TCP, EXTRA_OTHER, EXTRA_AUTH, EXTRA_REPLAY, EXTRA_TRUNC, EXTRA_CONTROL, EXTRA_OPTIONS, EXTRA_FRAGMENT, EXTRA_IPV6, EXTRA_KEEPALIVE, EXTRA_HANDSHAKE };
enum extra_gate { EXTRA_CLEAR, EXTRA_TUN_READY, EXTRA_ACK_LATE, EXTRA_QUEUED, EXTRA_GENERATION, EXTRA_REBIND, EXTRA_COOKIE, EXTRA_WRITABLE, EXTRA_FATAL, EXTRA_DUE, EXTRA_EMPTY_REFILL, EXTRA_WORKER_ERROR, EXTRA_SERIAL_ERROR };
typedef struct {
    unsigned count,extra,budget,at;
    unsigned full_at;
    enum extra_poison poison;
    enum extra_gate gate;
    bool gro,service_off,split;
    bool partial,bad_gro,short_gro,two_turns;
} extra_input;
typedef struct {
    uint64_t rx,queued,rejects,drops,segments;
    unsigned inline_writes,receives,sends,clocks;
    nc_status terminal;
    bool retained;
    size_t unread;
    size_t pending;
    nc_tun_pending_target target;
    uint64_t full;
} extra_output;
static nc_linux *extra_io;
static nc_engine *extra_engine;
static extra_input extra_current;
static extra_output extra_seen;
static unsigned extra_ip_wipes;
static unsigned extra_aux_enqueued;
static uint64_t extra_initial_generation;
static FILE *extra_native_tun;
static uint8_t extra_fresh[1600]; static size_t extra_fresh_len;
static uint8_t extra_later[9][1600]; static size_t extra_later_len[9]; static unsigned extra_later_count;
static uint64_t extra_initial_rx;
/* These hooks change already-known owner state after eight completed IP
 * deliveries. They never replace crypto or implement the receive policy. */
static void extra_after_ip(void *bytes,size_t len) {
    if (bytes!=extra_io->ip || !len || ++extra_ip_wipes!=(extra_current.gate==EXTRA_EMPTY_REFILL ? extra_current.count : 8)) return;
    uint8_t reply[24]; nc_test_ip4(reply,false);
    switch (extra_current.gate) {
    case EXTRA_ACK_LATE: nc_test_tun_rx((nc_span){reply,24}); break;
    case EXTRA_QUEUED:
        for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(extra_engine,(nc_span){reply,24},(nc_time){1001,1700000000,0})==NC_OK);
        break;
    case EXTRA_GENERATION: ++extra_io->generation; break;
    case EXTRA_REBIND: NC_ASSERT(nc_udp_rebind(extra_io)==NC_OK); break;
    case EXTRA_COOKIE: extra_io->cookie_associated=true; break;
    case EXTRA_WRITABLE: extra_io->writable=true; break;
    case EXTRA_FATAL: extra_io->udp_rx.terminal=NC_SYS; extra_io->udp_rx.terminal_errno=EIO; break;
    case EXTRA_EMPTY_REFILL:
        /* Explicitly exercise empty real FIFO without a terminal marker.
         * borrow would refill this new kernel input unless retained is checked
         * immediately before every extra. No policy counters are consulted. */
        extra_io->udp_rx.terminal=NC_OK;
        nc_test_rx((nc_span){extra_fresh,extra_fresh_len},nc_test_source,0);
        break;
    case EXTRA_WORKER_ERROR:
        NC_ASSERT(extra_native_tun && fclose(extra_native_tun)==0); extra_native_tun=NULL;
        /* A sentinel guarantees work after close even if the initial worker
         * startup already consumed its earlier published prefix. */
        if (nc_tun_writer_enqueue(extra_io->tun_writer,reply,sizeof reply)==0) extra_aux_enqueued=1;
        else NC_ASSERT(nc_tun_writer_error(extra_io->tun_writer)==EBADF);
        if (nc_tun_writer_kick(extra_io->tun_writer)<0) NC_ASSERT(nc_tun_writer_error(extra_io->tun_writer)==EBADF);
        for (unsigned i=0;i<1000000 && !nc_tun_writer_error(extra_io->tun_writer);++i) sched_yield();
        NC_ASSERT(nc_tun_writer_error(extra_io->tun_writer)==EBADF);
        break;
    case EXTRA_SERIAL_ERROR: extra_io->udp_rx.serial=UINT64_MAX; break;
    default: break;
    }
}
static void extra_poll(unsigned turn) {
    NC_ASSERT(nc_test_calls("clock_gettime")==1+turn);
    if (turn==1 && extra_current.full_at) {
        uint8_t packet[24]={0};
        for (unsigned i=0;i<65-extra_current.full_at;++i)
            NC_ASSERT(nc_tun_writer_enqueue(extra_io->tun_writer,packet,sizeof packet)==0);
    }
    if (extra_current.two_turns && turn==2) {
        nc_stats stats; nc_engine_stats(extra_engine,&stats);
        NC_ASSERT(stats.rx==extra_initial_rx+7 && extra_ip_wipes==7 && extra_later_count==9);
        for (unsigned i=0;i<extra_later_count;++i) nc_test_rx((nc_span){extra_later[i],extra_later_len[i]},nc_test_source,0);
        return;
    }
    if (turn!=(extra_current.two_turns ? 3u : 2u)) return;
    extra_seen.terminal=extra_io->udp_rx.terminal;
    extra_seen.retained=nc_udp_retained(extra_io);
    extra_seen.receives=nc_test_calls("recvmmsg");
    extra_seen.sends=nc_test_calls("sendto");
    extra_seen.clocks=nc_test_calls("clock_gettime");
    extra_seen.unread=nc_test_rx_available();
    extra_seen.pending=extra_io->tun_pending_len; extra_seen.target=extra_io->tun_pending_target;
    if (extra_seen.pending) {
        NC_ASSERT(extra_seen.pending==24 && extra_io->tun_pending[20]==extra_current.full_at-1);
    }
}
/* A real encrypted stream feeds both the existing inline TUN journal and the
 * real writer over a private pipe. Literal expectations live in the callers. */
static extra_output extra_probe(extra_input input) {
    nc_test_linux_reset(); nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK); nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now);
    if (input.gate==EXTRA_DUE) {
        nc_engine_free(b); sb.persistent_keepalive=1; NC_ASSERT(nc_engine_new(c,&sb,now,&b)==NC_OK);
    }
    if (input.poison==EXTRA_IPV6) {
        nc_engine_free(a); nc_engine_free(b);
        sa.addresses[1]=(nc_cidr){6,{0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0,3},128};
        sa.allowed[1]=sa.addresses[1]; sa.allowed[1].addr[15]=1;
        sb.addresses[1]=sa.allowed[1]; sb.allowed[1]=sa.addresses[1];
        sa.address_count=sa.allowed_count=sb.address_count=sb.allowed_count=2;
        NC_ASSERT(nc_engine_new(c,&sa,now,&a)==NC_OK && nc_engine_new(c,&sb,now,&b)==NC_OK);
    }
    if (input.poison==EXTRA_KEEPALIVE) {
        nc_engine_free(a); sa.persistent_keepalive=1; NC_ASSERT(nc_engine_new(c,&sa,now,&a)==NC_OK);
    }
    if (input.poison==EXTRA_HANDSHAKE) {
        uint8_t bytes[1600],plain[1600],packet[24]; nc_buf wire={bytes,sizeof bytes,0},ip={plain,sizeof plain,0}; nc_kind kind; nc_rx_result result;
        nc_test_ip4(packet,true); NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,24},now)==NC_OK);
        nc_engine_tick(a,now); nc_engine_tick(b,now);
        NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_INIT); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){wire.data,wire.len},nc_test_source,now,&ip,&result)==NC_OK && !ip.len);
        NC_ASSERT(nc_engine_next(b,now,&wire,&kind)==NC_OK && kind==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
        NC_ASSERT(nc_engine_receive(a,(nc_span){wire.data,wire.len},nc_test_source,now,&ip,&result)==NC_OK && result.handshake_complete);
    } else nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=input.service_off,.udp_rx_extra=input.extra,.udp_rx_budget=input.budget,
        .udp_rx_layout=input.split ? NC_UDP_RX_SPLIT2K : NC_UDP_RX_COMPACT,.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD};
    if (input.poison==EXTRA_IPV6) p.router_gateway6=(nc_ipaddr){6,{0xfd,2,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK);
    int descriptors[2]; NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *reader=fdopen(descriptors[0],"r"),*writer=fdopen(descriptors[1],"w"); NC_ASSERT(reader && writer);
    NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun); FILE *tun=fdopen(io->tun,"w"); NC_ASSERT(tun); extra_native_tun=tun;
    if (input.full_at) {
        NC_ASSERT(setvbuf(writer,NULL,_IONBF,0)==0);
        uint8_t fill[4096]={0}; unsigned fills=0;
        while (fwrite(fill,1,sizeof fill,writer)==sizeof fill) NC_ASSERT(++fills<1024);
        NC_ASSERT(fills && ferror(writer) && (errno==EAGAIN || errno==EWOULDBLOCK)); clearerr(writer);
    }
    uint8_t packet[48],bytes[1600],aggregate[16384],first[1600],expected[33][48];
    size_t total=0,segment=0,first_len=0,expected_lengths[33],expected_count=0;
    extra_later_count=0;
    for (unsigned i=0;i<input.count+1;++i) {
        nc_test_ip4(packet,true); packet[20]=(uint8_t)i; size_t length=24;
        bool selected=i==input.at || input.at==UINT_MAX;
        if (selected && input.poison==EXTRA_TCP) packet[9]=6;
        if (selected && input.poison==EXTRA_OTHER) packet[9]=253;
        if (selected && input.poison==EXTRA_OPTIONS) { packet[0]=0x46; packet[3]=28; memset(packet+20,0,4); packet[24]=(uint8_t)i; length=28; }
        if (selected && input.poison==EXTRA_FRAGMENT) { packet[6]=0x20; packet[7]=3; }
        if (selected && input.poison==EXTRA_IPV6) {
            memset(packet,0,sizeof packet); packet[0]=0x60; packet[5]=8; packet[6]=17; packet[7]=64;
            memcpy(packet+8,sa.addresses[1].addr,16); memcpy(packet+24,sb.addresses[1].addr,16); packet[40]=(uint8_t)i; length=48;
        }
        if (i<input.count && (packet[0]>>4)==4 && packet[9]==17 &&
            !(selected && ((input.poison>=EXTRA_AUTH && input.poison<=EXTRA_CONTROL) || input.poison==EXTRA_KEEPALIVE))) {
            NC_ASSERT(expected_count<33); memcpy(expected[expected_count],packet,length); expected_lengths[expected_count++]=length;
        }
        if (selected && input.poison==EXTRA_KEEPALIVE) now.mono_ms=2001;
        nc_engine_tick(a,now); nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        if (!(selected && input.poison==EXTRA_KEEPALIVE) && !(input.poison==EXTRA_HANDSHAKE && !i))
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,length},now)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(a,NC_OK,now);
        if (!i) { first_len=wire.len; memcpy(first,bytes,wire.len); }
        if (i==input.count) { memcpy(extra_fresh,bytes,wire.len); extra_fresh_len=wire.len; break; }
        unsigned flags=selected && input.poison==EXTRA_TRUNC ? MSG_TRUNC : 0;
        if (selected && input.poison==EXTRA_AUTH) bytes[wire.len-1]^=1;
        if (selected && input.poison==EXTRA_REPLAY) { memcpy(bytes,first,first_len); wire.len=first_len; }
        if (selected && input.poison==EXTRA_CONTROL) { bytes[0]=1; wire.len=3; }
        if (input.gro) {
            NC_ASSERT(!flags && total+wire.len<=sizeof aggregate);
            if (input.short_gro && i+1==input.count) --wire.len;
            if (!i) segment=wire.len; else NC_ASSERT(wire.len==segment || (i+1==input.count && wire.len<segment));
            memcpy(aggregate+total,bytes,wire.len); total+=wire.len;
        } else if (input.two_turns && i>=7) {
            NC_ASSERT(extra_later_count<9 && !flags); memcpy(extra_later[extra_later_count],bytes,wire.len);
            extra_later_len[extra_later_count++]=wire.len;
        } else nc_test_rx((nc_span){bytes,wire.len},nc_test_source,flags);
    }
    if (input.gro) { nc_test_rx((nc_span){aggregate,total},nc_test_source,0); gro_control(input.bad_gro ? 0 : (int)segment); }
    if (input.gate==EXTRA_TUN_READY) { uint8_t reply[24]; nc_test_ip4(reply,false); nc_test_tun_rx((nc_span){reply,24}); }
    if (input.gate==EXTRA_DUE) nc_test_clock((nc_time){2001,1700000001,0});
    if (input.partial) nc_test_send_short(true);
    nc_stats before,after; nc_engine_stats(b,&before);
    extra_io=io; extra_engine=b; extra_current=input; extra_seen=(extra_output){0}; extra_ip_wipes=extra_aux_enqueued=0;
    extra_initial_generation=io->generation;
    extra_initial_rx=before.rx;
    sigset_t shutdown,old; sigemptyset(&shutdown); sigaddset(&shutdown,SIGTERM); sigaddset(&shutdown,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&shutdown,&old)==0);
    nc_test_wipe_hook(extra_after_ip); nc_test_poll_script(input.two_turns ? 2 : 1,extra_poll);
    char log[NC_TEST_LOOP_LOG_CAP(16384)]; int code=run_log(io,b,log,sizeof log); nc_test_wipe_hook(NULL);
    bool failure=input.partial || input.gate==EXTRA_WORKER_ERROR || input.gate==EXTRA_SERIAL_ERROR;
    if (code!=(failure ? 1 : 0)) fprintf(stderr,"extra_probe count=%u poison=%u at=%u gate=%u log:\n%s",input.count,input.poison,input.at,input.gate,log);
    NC_ASSERT(code==(failure ? 1 : 0)); nc_engine_stats(b,&after);
    nc_tun_writer_stats stats; NC_ASSERT(nc_tun_writer_statistics(io->tun_writer,&stats)==0);
    extra_seen.rx=after.rx-before.rx; extra_seen.queued=stats.enqueued-(input.full_at ? 65-input.full_at : 0)-extra_aux_enqueued;
    extra_seen.full=stats.full;
    extra_seen.inline_writes=nc_test_tun_writes(); extra_seen.rejects=io->engine_rx_rejects; extra_seen.drops=io->drops;
    extra_seen.segments=io->udp_gro_segments;
    NC_ASSERT(stats.enqueued==stats.delivered+stats.cancelled+stats.failed && stats.failed==(input.gate==EXTRA_WORKER_ERROR ? 1u : 0u) && stats.full==(input.full_at ? 1u : 0u));
    NC_ASSERT(nc_test_calls("poll")== (failure ? 1u : input.two_turns ? 3u : 2u) &&
        nc_test_calls("clock_gettime")== (input.two_turns ? 4u : 3u) && !io->udp_rx.lease.owner && !io->tun_pending_len);
    if (input.service_off) NC_ASSERT(!nc_test_calls("diag_clock_gettime"));
    /* Join precedes reading the pipe: bytes are a FIFO prefix of admitted UDP
     * and every retained/cancelled span has already been wiped once. */
    uint8_t delivered[4096]; size_t received=fread(delivered,1,sizeof delivered,reader);
    size_t delivered_bytes=0; NC_ASSERT(stats.delivered<=expected_count);
    if (input.full_at) { NC_ASSERT(!stats.delivered && received==sizeof delivered); zero_bytes(delivered,received); }
    for (uint64_t i=0;i<stats.delivered;++i) {
        size_t length=expected_lengths[i]; NC_ASSERT(length<=received-delivered_bytes);
        NC_ASSERT(!memcmp(delivered+delivered_bytes,expected[i],length)); delivered_bytes+=length;
    }
    if (!input.full_at) NC_ASSERT(received==delivered_bytes);
    unsigned inline_count=0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
        const nc_test_call *call=&nc_test_journal[i]; unsigned marker=input.at==UINT_MAX ? inline_count : input.at;
        size_t length=24;
        if (input.poison==EXTRA_IPV6) {
            memset(packet,0,sizeof packet); packet[0]=0x60; packet[5]=8; packet[6]=17; packet[7]=64;
            memcpy(packet+8,sa.addresses[1].addr,16); memcpy(packet+24,sb.addresses[1].addr,16); packet[40]=(uint8_t)marker; length=48;
        } else { nc_test_ip4(packet,true); packet[9]=input.poison==EXTRA_TCP ? 6 : 253; packet[20]=(uint8_t)marker; }
        NC_ASSERT(call->len==length && !memcmp(call->data,packet,length)); ++inline_count;
    }
    NC_ASSERT(inline_count==extra_seen.inline_writes);
    if (input.gate==EXTRA_REBIND) {
        NC_ASSERT(io->generation==extra_initial_generation+1 && extra_seen.sends==1);
        for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"sendto")) {
            const nc_test_call *call=&nc_test_journal[i];
            NC_ASSERT(call->len==148 && nc_load_le32(call->data)==NC_INIT);
        }
    }
    zero_bytes(io->udp_rx.data,sizeof io->udp_rx.data); zero_bytes(io->ip,sizeof io->ip);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c); nc_linux_close(io);
    NC_ASSERT((!extra_native_tun || fclose(extra_native_tun)==0) && fclose(writer)==0 && fclose(reader)==0 && !nc_test_open_fds()); extra_native_tun=NULL;
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0); extra_io=NULL; extra_engine=NULL;
    return extra_seen;
}
static extra_input extra_default(unsigned count) {
    return (extra_input){.count=count,.extra=8,.at=UINT_MAX,.service_off=true};
}
/* Wrong total cap, carrying credit over callbacks, classifying ciphertext or
 * terminating baseline service on the first TCP all change these journals. */
static void udp_rx_extra_boundaries_tcp_mixed_and_sticky_poison(void) {
    const unsigned counts[]={7,8,9,15,16,17},want[]={7,8,9,15,16,16};
    for (unsigned split=0;split<2;++split) for (unsigned gro=0;gro<2;++gro) for (unsigned k=0;k<6;++k) {
        extra_input in=extra_default(counts[k]); in.gro=gro; in.split=split;
        extra_output out=extra_probe(in);
        NC_ASSERT(out.rx==want[k] && out.queued==want[k] && !out.inline_writes && !out.rejects && !out.drops);
        NC_ASSERT(out.receives==(split && !gro && counts[k]>=16 ? 2u : 1u) && (counts[k]>=8 ? out.terminal==NC_AGAIN : true));
        NC_ASSERT(out.segments==(gro ? want[k] : 0));
    }
    for (unsigned poison=EXTRA_TCP;poison<=EXTRA_CONTROL;++poison) {
        for (unsigned pos=0;pos<8;++pos) {
            extra_input in=extra_default(17); in.at=pos; in.poison=(enum extra_poison)poison;
            if (poison==EXTRA_REPLAY && !pos) continue;
            extra_output out=extra_probe(in);
            bool accepted=poison==EXTRA_TCP || poison==EXTRA_OTHER;
            NC_ASSERT(out.rx==(accepted ? 8u : 7u) && out.queued==7 && out.inline_writes==(accepted ? 1u : 0u));
            NC_ASSERT(out.rejects==(poison==EXTRA_AUTH || poison==EXTRA_REPLAY || poison==EXTRA_CONTROL ? 1u : 0u));
            NC_ASSERT(out.drops==(poison==EXTRA_TRUNC ? 1u : 0u));
        }
    }
    extra_input in=extra_default(17); in.poison=EXTRA_TCP;
    extra_output out=extra_probe(in); NC_ASSERT(out.rx==8 && out.inline_writes==8 && !out.queued);
    for (unsigned pos=8;pos<=9;++pos) {
        in=extra_default(17); in.poison=EXTRA_TCP; in.at=pos;
        out=extra_probe(in); NC_ASSERT(out.rx==pos+1 && out.queued==pos && out.inline_writes==1 && out.retained);
    }
    for (unsigned poison=EXTRA_AUTH;poison<=EXTRA_CONTROL;++poison) {
        const unsigned positions[]={8,9,15};
        for (unsigned k=0;k<3;++k) {
            in=extra_default(17); in.at=positions[k]; in.poison=(enum extra_poison)poison;
            out=extra_probe(in); NC_ASSERT(out.rx==positions[k] && out.queued==positions[k] && !out.inline_writes && out.retained);
            NC_ASSERT(out.rejects==(poison==EXTRA_TRUNC ? 0u : 1u) && out.drops==(poison==EXTRA_TRUNC ? 1u : 0u));
        }
    }
    in=extra_default(17); in.poison=EXTRA_IPV6;
    out=extra_probe(in); NC_ASSERT(out.rx==8 && !out.queued && out.inline_writes==8);
    in.at=8; out=extra_probe(in); NC_ASSERT(out.rx==9 && out.queued==8 && out.inline_writes==1);
    for (unsigned pos=0;pos<=8;++pos) {
        in=extra_default(17); in.poison=EXTRA_KEEPALIVE; in.at=pos;
        out=extra_probe(in); NC_ASSERT(out.rx==(pos==8 ? 9u : 8u) && out.queued==(pos==8 ? 8u : 7u) && !out.inline_writes);
    }
    in=extra_default(17); in.poison=EXTRA_HANDSHAKE;
    out=extra_probe(in); NC_ASSERT(out.rx==8 && out.queued==8 && !out.rejects);
}
static void udp_rx_extra_default_off_legacy_and_diagnostics_parity(void) {
    const unsigned budgets[]={0,8,16,32,1},want[]={8,8,16,17,17};
    for (unsigned i=0;i<5;++i) {
        extra_input in=extra_default(17); in.extra=0; in.budget=budgets[i];
        extra_output out=extra_probe(in); NC_ASSERT(out.rx==want[i] && out.queued==want[i]);
    }
    for (unsigned shape=EXTRA_OPTIONS;shape<=EXTRA_FRAGMENT;++shape) {
        extra_input in=extra_default(17); in.poison=(enum extra_poison)shape;
        extra_output out=extra_probe(in); NC_ASSERT(out.rx==16 && out.queued==16 && !out.inline_writes);
    }
    for (unsigned mode=0;mode<2;++mode) {
        extra_input in=extra_default(17); in.service_off=mode!=0;
        extra_output out=extra_probe(in); NC_ASSERT(out.rx==16 && out.queued==16 && out.clocks==3 && !out.sends);
    }
}
static void udp_rx_extra_known_gates_and_each_borrow_retained_guard(void) {
    for (unsigned gate=EXTRA_TUN_READY;gate<=EXTRA_DUE;++gate) {
        extra_input in=extra_default(17); in.gate=(enum extra_gate)gate;
        extra_output out=extra_probe(in);
        unsigned sends=gate==EXTRA_TUN_READY || gate==EXTRA_DUE || gate==EXTRA_REBIND ? 1u : gate==EXTRA_QUEUED ? 8u : 0u;
        fprintf(stderr,"udp_extra gate=%u rx=%" PRIu64 " admitted=%" PRIu64 " sends=%u expected_sends=%u\n",gate,out.rx,out.queued,out.sends,sends);
        NC_ASSERT(out.rx==(gate==EXTRA_ACK_LATE ? 16u : 8u) && out.queued==out.rx);
        NC_ASSERT(out.sends==sends);
    }
    const unsigned empty_at[]={8,9,15};
    for (unsigned i=0;i<3;++i) {
        extra_input in=extra_default(empty_at[i]); in.gate=EXTRA_EMPTY_REFILL;
        extra_output out=extra_probe(in); NC_ASSERT(out.rx==empty_at[i] && out.queued==empty_at[i] && out.receives==1 && out.terminal==NC_OK && out.unread==1);
    }
}
/* A blocked real pipe makes queue capacity deterministic: the head remains
 * owned on EAGAIN, with no mock worker or timing-dependent draining. */
static void udp_rx_extra_full_boundaries_keep_one_pending_and_partial_is_fatal(void) {
    const unsigned at[]={7,8,9,16};
    for (unsigned i=0;i<4;++i) {
        extra_input in=extra_default(17); in.full_at=at[i];
        extra_output out=extra_probe(in);
        NC_ASSERT(out.rx==at[i] && out.queued==at[i]-1 && out.full==1 && out.pending==24 && out.target==NC_TUN_PENDING_QUEUE);
        in=extra_default(17); in.at=at[i]-1; in.poison=EXTRA_TCP; in.partial=true;
        out=extra_probe(in);
        /* A TCP at16 cannot be reached: its earlier TCP-free prefix exhausts
         * the16-attempt bound only after that final delivery attempt. */
        NC_ASSERT(out.rx==at[i] && out.queued==at[i]-1 && out.inline_writes==1 && out.drops==1);
    }
}
/* Hybrid delivery uses the real encrypted/authenticated engine path. Only the
 * owner's TUN syscall is doubled; the production writer borrows a real pipe.
 * A full pipe keeps a published head owned until STOP, independent of worker
 * scheduling. No wall-clock sleeps or live writer-counter reads are needed. */
static nc_linux *hybrid_io;
static uint8_t hybrid_packet[513];
static size_t hybrid_len;
static bool hybrid_occupied,hybrid_pin_queue,hybrid_expect_pending,hybrid_pending_seen;
static bool hybrid_offload_tcp,hybrid_ipv6;
static unsigned hybrid_tcp_sum(const uint8_t *p,size_t n,unsigned sum) {
    while (n>=2) { sum+=((unsigned)p[0]<<8)|p[1]; p+=2; n-=2; }
    if (n) sum+=(unsigned)p[0]<<8;
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return sum;
}
static void hybrid_tcp_packet(uint8_t *packet,size_t len,unsigned family) {
    size_t header=family==6 ? 40 : 20,tcp_len=len-header;
    memset(packet,0,len);
    if (family==6) {
        packet[0]=0x60; packet[4]=(uint8_t)(tcp_len>>8); packet[5]=(uint8_t)tcp_len; packet[6]=6; packet[7]=64;
        packet[8]=packet[24]=0xfd; packet[23]=3; packet[39]=1;
    } else {
        nc_test_ip4(packet,true); packet[2]=(uint8_t)(len>>8); packet[3]=(uint8_t)len; packet[9]=6;
        unsigned sum=~hybrid_tcp_sum(packet,20,0)&65535;
        packet[10]=(uint8_t)(sum>>8); packet[11]=(uint8_t)sum;
    }
    uint8_t *tcp=packet+header; tcp[0]=0x12; tcp[1]=0x34; tcp[2]=0x56; tcp[3]=0x78;
    tcp[7]=1; tcp[11]=9; tcp[12]=0x50; tcp[13]=0x10; tcp[14]=0x20;
    memset(tcp+20,0x37,tcp_len-20);
    unsigned pseudo=hybrid_tcp_sum(packet+(family==6 ? 8 : 12),family==6 ? 32 : 8,(unsigned)tcp_len+6);
    unsigned sum=~hybrid_tcp_sum(tcp,tcp_len,pseudo)&65535;
    tcp[16]=(uint8_t)(sum>>8); tcp[17]=(uint8_t)sum;
}
static void hybrid_enqueue_sentinel(void) {
    uint8_t sentinel[513];memcpy(sentinel,hybrid_packet,hybrid_len);sentinel[20]=0xee;
    NC_ASSERT(nc_tun_writer_enqueue(hybrid_io->tun_writer,sentinel,hybrid_len)==0);
    NC_ASSERT(nc_tun_writer_kick(hybrid_io->tun_writer)==0);
}
static void hybrid_poll(unsigned turn) {
    if (turn==1 && hybrid_occupied) hybrid_enqueue_sentinel();
    if (turn==2 && hybrid_expect_pending) {
        NC_ASSERT(hybrid_io->tun_pending_len==hybrid_len &&
            hybrid_io->tun_pending_target==NC_TUN_PENDING_INLINE &&
            !memcmp(hybrid_io->tun_pending,hybrid_packet,hybrid_len));
        hybrid_pending_seen=true;
        if (hybrid_pin_queue) {
            uint64_t generation=hybrid_io->generation;
            NC_ASSERT(nc_udp_rebind(hybrid_io)==NC_OK && hybrid_io->generation==generation+1);
            NC_ASSERT(hybrid_io->tun_pending_len==hybrid_len &&
                hybrid_io->tun_pending_target==NC_TUN_PENDING_INLINE &&
                !memcmp(hybrid_io->tun_pending,hybrid_packet,hybrid_len));
            hybrid_enqueue_sentinel();
        }
    }
}
static void hybrid_delivery_probe_mode(unsigned mode,size_t len,unsigned protocol,int error,bool partial,bool occupied,bool pin_queue) {
    NC_ASSERT(len>=24 && len<=sizeof hybrid_packet);hybrid_len=len;
    nc_test_linux_reset();unsigned before_fds=rx_resource_fd_count();
    nc_crypto *crypto=NULL;nc_settings sa,sb;nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);nc_time now={1000,1700000000,0};
    nc_test_pair(crypto,&sa,&sb,&a,&b,now);
    if (hybrid_ipv6) {
        nc_engine_free(a); nc_engine_free(b); a=b=NULL;
        sa.addresses[1]=(nc_cidr){.family=6,.prefix=128,.addr={0xfd}}; sa.addresses[1].addr[15]=3;
        sa.allowed[1]=(nc_cidr){.family=6,.prefix=128,.addr={0xfd}}; sa.allowed[1].addr[15]=1;
        sb.addresses[1]=sa.allowed[1]; sb.allowed[1]=sa.addresses[1];
        sa.address_count=sa.allowed_count=sb.address_count=sb.allowed_count=2;
        NC_ASSERT(nc_engine_new(crypto,&sa,now,&a)==NC_OK && nc_engine_new(crypto,&sb,now,&b)==NC_OK);
    }
    nc_test_exchange(a,b,now);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=true,.udp_rx_extra=8,.tun_writer_mode=(nc_tun_writer_mode)mode,
        .tun_offload_tcp=hybrid_offload_tcp};
    if (hybrid_ipv6) plan.router_gateway6=(nc_ipaddr){.family=6,.addr={0xfd,1}};
    nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open(&sb,&plan,&io)==NC_OK && io && io->tun_writer);
    int descriptors[2];NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *reader=fdopen(descriptors[0],"r"),*writer=fdopen(descriptors[1],"w");NC_ASSERT(reader && writer);
    NC_ASSERT(setvbuf(reader,NULL,_IONBF,0)==0 && setvbuf(writer,NULL,_IONBF,0)==0);
    NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun);FILE *tun=fdopen(io->tun,"w");NC_ASSERT(tun);
    bool blocked=occupied||pin_queue;
    if (blocked) {
        uint8_t fill[4096];memset(fill,0xa5,sizeof fill);unsigned count=0;
        while (fwrite(fill,1,sizeof fill,writer)==sizeof fill) NC_ASSERT(++count<1024);
        NC_ASSERT(count && ferror(writer) && (errno==EAGAIN || errno==EWOULDBLOCK));clearerr(writer);
    }
    memset(hybrid_packet,0,sizeof hybrid_packet);nc_test_ip4(hybrid_packet,true);
    hybrid_packet[2]=(uint8_t)(len>>8);hybrid_packet[3]=(uint8_t)len;
    hybrid_packet[9]=(uint8_t)protocol;hybrid_packet[20]=0x37;
    if (hybrid_offload_tcp && protocol==6) hybrid_tcp_packet(hybrid_packet,len,hybrid_ipv6 ? 6 : 4);
    uint8_t ciphertext[1600];nc_buf wire={ciphertext,sizeof ciphertext,0};nc_kind kind;
    nc_engine_tick(a,now);NC_ASSERT(nc_engine_enqueue(a,(nc_span){hybrid_packet,hybrid_len},now)==NC_OK);
    NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);nc_engine_sent(a,NC_OK,now);
    nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);
    nc_stats before,after;nc_engine_stats(b,&before);
    hybrid_io=io;hybrid_occupied=occupied;hybrid_pin_queue=pin_queue;hybrid_pending_seen=false;
    hybrid_expect_pending=error==EINTR || (protocol!=17 && !hybrid_offload_tcp && (error==EAGAIN || error==EWOULDBLOCK));
    if (error) nc_test_syscall_fail("write",error,1);
    if (partial) nc_test_send_short(true);
    sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&shutdown,&old)==0);nc_test_poll_script(2,hybrid_poll);
    char log[NC_TEST_LOOP_LOG_CAP(16384)];int result=run_log(io,b,log,sizeof log);
    bool failure=partial || (error && error!=EINTR && error!=EAGAIN && error!=EWOULDBLOCK);
    NC_ASSERT(result==(failure ? 1 : 0));nc_engine_stats(b,&after);
    nc_tun_writer_stats stats;NC_ASSERT(nc_tun_writer_statistics(io->tun_writer,&stats)==0);
    bool selected=protocol==17 || hybrid_offload_tcp;
    bool large=selected && (mode==2 || (mode==4 && len>512));
    uint64_t queued=large ? 1u : occupied ? 2u : pin_queue ? 1u : selected && (error==EAGAIN || error==EWOULDBLOCK) ? 1u : 0u;
    unsigned attempts=large || occupied ? 0u : hybrid_expect_pending ? 2u : 1u;
    NC_ASSERT(after.rx-before.rx==1 && !io->engine_rx_rejects && io->drops==(failure ? 1u : 0u));
    NC_ASSERT(stats.enqueued==queued && stats.delivered+stats.cancelled==queued && !stats.failed && !stats.full);
    NC_ASSERT(nc_test_tun_writes()==attempts && hybrid_pending_seen==hybrid_expect_pending);
    if (hybrid_offload_tcp) {
        NC_ASSERT(diagnostic(log,"tun_gso_writes")==0 && diagnostic(log,"tun_gso_segments")==0 &&
            diagnostic(log,"tun_vnet_unexpected")==0);
    }
    NC_ASSERT(!io->tun_pending_len && io->tun_pending_target==NC_TUN_PENDING_NONE);
    size_t header=hybrid_offload_tcp ? sizeof(struct virtio_net_hdr) : 0;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"tun-write")) {
        NC_ASSERT(nc_test_journal[i].len==header+hybrid_len &&
            !memcmp(nc_test_journal[i].data+header,hybrid_packet,hybrid_len));
        for (size_t j=0;j<header;++j) NC_ASSERT(!nc_test_journal[i].data[j]);
    }
    uint8_t received[4096];size_t bytes=fread(received,1,sizeof received,reader);
    if (blocked) {NC_ASSERT(!stats.delivered && bytes==sizeof received);for (size_t i=0;i<bytes;++i) NC_ASSERT(received[i]==0xa5);}
    else {
        NC_ASSERT(bytes==stats.delivered*(header+hybrid_len));
        if (bytes) {
            for (size_t j=0;j<header;++j) NC_ASSERT(!received[j]);
            NC_ASSERT(!memcmp(received+header,hybrid_packet,hybrid_len));
        }
    }
    nc_engine_free(a);nc_engine_free(b);nc_crypto_free(crypto);nc_linux_close(io);hybrid_io=NULL;
    NC_ASSERT(fclose(tun)==0 && fclose(writer)==0 && fclose(reader)==0 && !nc_test_open_fds());
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0 && rx_resource_fd_count()==before_fds);
}
static void hybrid_delivery_probe(unsigned protocol,int error,bool partial,bool occupied,bool pin_queue) {
    hybrid_delivery_probe_mode(3,24,protocol,error,partial,occupied,pin_queue);
}
/* Literal mode4 makes this a semantic RED before adaptive admission exists.
 * Lengths straddle the L3 cutoff, independently of encrypted/padded wire size. */
static void udp_adaptive_l3_boundary_511_512_513(void) {
    hybrid_delivery_probe_mode(4,511,17,0,false,false,false);
    hybrid_delivery_probe_mode(4,512,17,0,false,false,false);
    hybrid_delivery_probe_mode(4,513,17,0,false,false,false);
}
static void udp_adaptive_small_retry_rebind_failures_and_tcp_stays_inline(void) {
    hybrid_delivery_probe_mode(4,512,17,EAGAIN,false,false,false);
    hybrid_delivery_probe_mode(4,512,17,EWOULDBLOCK,false,false,false);
    hybrid_delivery_probe_mode(4,512,17,EINTR,false,false,true);
    hybrid_delivery_probe_mode(4,512,17,0,false,true,false);
    hybrid_delivery_probe_mode(4,512,17,EIO,false,false,false);
    hybrid_delivery_probe_mode(4,512,17,0,true,false,false);
    hybrid_delivery_probe_mode(4,513,6,0,false,false,false);
    hybrid_delivery_probe_mode(4,513,6,EAGAIN,false,false,false);
    hybrid_delivery_probe_mode(4,513,253,0,false,false,false);
}
/* Both packets pass authentication before delivery selection. A full native
 * pipe keeps large513 published while small512 arrives; draining only on the
 * next poll proves the small packet cannot overtake it through owner-write. */
static nc_linux *adaptive_stream_io;
static FILE *adaptive_stream_reader,*adaptive_stream_tun;
static uint8_t adaptive_stream_expected[513+512+2*sizeof(struct virtio_net_hdr)],
    adaptive_stream_received[513+512+2*sizeof(struct virtio_net_hdr)];
static unsigned adaptive_stream_fill_blocks;
static size_t adaptive_stream_bytes,adaptive_stream_total;
static bool adaptive_stream_poison,adaptive_stream_poisoned,adaptive_stream_drained;
static void adaptive_stream_poll(unsigned turn) {
    if (turn==2 && !adaptive_stream_poison) {
        NC_ASSERT(!nc_test_tun_writes() && !adaptive_stream_io->tun_pending_len);
        for (unsigned i=0;i<adaptive_stream_fill_blocks;++i) {
            uint8_t fill[4096];NC_ASSERT(fread(fill,1,sizeof fill,adaptive_stream_reader)==sizeof fill);
            for (size_t j=0;j<sizeof fill;++j) NC_ASSERT(fill[j]==0xa5);
        }
        adaptive_stream_drained=true;
    }
    if (adaptive_stream_drained && adaptive_stream_bytes<adaptive_stream_total) {
        clearerr(adaptive_stream_reader);
        adaptive_stream_bytes+=fread(adaptive_stream_received+adaptive_stream_bytes,1,
            adaptive_stream_total-adaptive_stream_bytes,adaptive_stream_reader);
        if (adaptive_stream_bytes==adaptive_stream_total)
            nc_test_poll_script(turn-1,adaptive_stream_poll);
    }
}
/* Publish an actual worker error between the two authenticated deliveries,
 * before the outer loop can reject the next turn. A sentinel guarantees a
 * post-close syscall even if the first large packet has already completed. */
static void adaptive_stream_wipe(void *bytes,size_t len) {
    if (bytes!=adaptive_stream_io->ip || len!=513 || adaptive_stream_poisoned) return;
    adaptive_stream_poisoned=true;
    NC_ASSERT(adaptive_stream_tun && fclose(adaptive_stream_tun)==0);adaptive_stream_tun=NULL;
    uint8_t sentinel[24]={0};
    if (nc_tun_writer_enqueue(adaptive_stream_io->tun_writer,sentinel,sizeof sentinel)<0)
        NC_ASSERT(nc_tun_writer_error(adaptive_stream_io->tun_writer)==EBADF);
    if (nc_tun_writer_kick(adaptive_stream_io->tun_writer)<0)
        NC_ASSERT(nc_tun_writer_error(adaptive_stream_io->tun_writer)==EBADF);
    for (unsigned i=0;i<1000000 && !nc_tun_writer_error(adaptive_stream_io->tun_writer);++i) sched_yield();
    NC_ASSERT(nc_tun_writer_error(adaptive_stream_io->tun_writer)==EBADF);
}
static void adaptive_stream_probe(bool poison) {
    nc_test_linux_reset();unsigned before_fds=rx_resource_fd_count();
    nc_crypto *crypto=NULL;nc_settings sa,sb;nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);nc_time now={1000,1700000000,0};
    nc_test_pair(crypto,&sa,&sb,&a,&b,now);
    if (hybrid_ipv6) {
        nc_engine_free(a); nc_engine_free(b); a=b=NULL;
        sa.addresses[1]=(nc_cidr){.family=6,.prefix=128,.addr={0xfd}}; sa.addresses[1].addr[15]=3;
        sa.allowed[1]=(nc_cidr){.family=6,.prefix=128,.addr={0xfd}}; sa.allowed[1].addr[15]=1;
        sb.addresses[1]=sa.allowed[1]; sb.allowed[1]=sa.addresses[1];
        sa.address_count=sa.allowed_count=sb.address_count=sb.allowed_count=2;
        NC_ASSERT(nc_engine_new(crypto,&sa,now,&a)==NC_OK && nc_engine_new(crypto,&sb,now,&b)==NC_OK);
    }
    nc_test_exchange(a,b,now);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=true,.tun_writer_mode=(nc_tun_writer_mode)4,.tun_offload_tcp=hybrid_offload_tcp};
    if (hybrid_ipv6) plan.router_gateway6=(nc_ipaddr){.family=6,.addr={0xfd,1}};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&sb,&plan,&io)==NC_OK && io && io->tun_writer);
    int descriptors[2];NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *reader=fdopen(descriptors[0],"r"),*writer=fdopen(descriptors[1],"w");NC_ASSERT(reader && writer);
    NC_ASSERT(setvbuf(reader,NULL,_IONBF,0)==0 && setvbuf(writer,NULL,_IONBF,0)==0);
    NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun);FILE *tun=fdopen(io->tun,"w");NC_ASSERT(tun);
    adaptive_stream_fill_blocks=0;
    if (!poison) {
        uint8_t fill[4096];memset(fill,0xa5,sizeof fill);
        while (fwrite(fill,1,sizeof fill,writer)==sizeof fill) NC_ASSERT(++adaptive_stream_fill_blocks<1024);
        NC_ASSERT(adaptive_stream_fill_blocks && ferror(writer) && (errno==EAGAIN || errno==EWOULDBLOCK));clearerr(writer);
    }
    const size_t lengths[]={513,512};size_t offset=0,header=hybrid_offload_tcp ? sizeof(struct virtio_net_hdr) : 0;
    for (unsigned i=0;i<2;++i) {
        memset(adaptive_stream_expected+offset,0,header);
        uint8_t *packet=adaptive_stream_expected+offset+header;size_t len=lengths[i];
        memset(packet,0,len);nc_test_ip4(packet,true);packet[2]=(uint8_t)(len>>8);packet[3]=(uint8_t)len;
        memset(packet+20,i ? 0x62 : 0x31,len-20);
        if (hybrid_offload_tcp) hybrid_tcp_packet(packet,len,hybrid_ipv6 ? 6 : 4);
        uint8_t ciphertext[1600];nc_buf wire={ciphertext,sizeof ciphertext,0};nc_kind kind;
        nc_engine_tick(a,now);NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,len},now)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);nc_engine_sent(a,NC_OK,now);
        nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);offset+=header+len;
    }
    adaptive_stream_total=offset;adaptive_stream_io=io;adaptive_stream_reader=reader;adaptive_stream_tun=tun;
    adaptive_stream_poison=poison;adaptive_stream_poisoned=adaptive_stream_drained=false;adaptive_stream_bytes=0;
    if (poison) nc_test_wipe_hook(adaptive_stream_wipe);
    sigset_t shutdown,old;sigemptyset(&shutdown);sigaddset(&shutdown,SIGTERM);sigaddset(&shutdown,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&shutdown,&old)==0);
    nc_test_writer_ready_poll(io->tun_writer);nc_test_poll_script(200,adaptive_stream_poll);
    nc_stats before,after;nc_engine_stats(b,&before);
    char log[NC_TEST_LOOP_LOG_CAP(16384)];int result=run_log(io,b,log,sizeof log);
    nc_test_wipe_hook(NULL);nc_engine_stats(b,&after);
    nc_tun_writer_stats stats;NC_ASSERT(nc_tun_writer_statistics(io->tun_writer,&stats)==0);
    NC_ASSERT(result==(poison ? 1 : 0));
    NC_ASSERT(after.rx-before.rx==2);
    NC_ASSERT(!io->engine_rx_rejects && !nc_test_tun_writes());
    NC_ASSERT(!io->tun_pending_len && io->tun_pending_target==NC_TUN_PENDING_NONE && !stats.full);
    NC_ASSERT(stats.enqueued==stats.delivered+stats.failed+stats.cancelled);
    if (poison) {
        /* The rejected small delivery and joined worker's failed head each
         * contribute one drop. A sentinel can remain queued until STOP:
         * this proves error rejection, without an empty-after-error claim. */
        NC_ASSERT(adaptive_stream_poisoned && nc_tun_writer_error(io->tun_writer)==EBADF && io->drops==2);
        NC_ASSERT(stats.enqueued>=1 && stats.enqueued<=2 && stats.failed==1 && stats.delivered<=1);
    } else {
        NC_ASSERT(adaptive_stream_drained && adaptive_stream_bytes==adaptive_stream_total);
        NC_ASSERT(!memcmp(adaptive_stream_received,adaptive_stream_expected,adaptive_stream_total));
        NC_ASSERT(stats.enqueued==2 && stats.delivered==2 && !stats.failed && !stats.cancelled && !io->drops);
    }
    nc_engine_free(a);nc_engine_free(b);nc_crypto_free(crypto);nc_linux_close(io);
    if (adaptive_stream_tun) NC_ASSERT(fclose(adaptive_stream_tun)==0);
    NC_ASSERT(fclose(writer)==0 && fclose(reader)==0 && !nc_test_open_fds());
    adaptive_stream_io=NULL;adaptive_stream_reader=adaptive_stream_tun=NULL;
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0 && rx_resource_fd_count()==before_fds);
}
static void udp_adaptive_large_then_small_preserves_actual_fifo(void) { adaptive_stream_probe(false); }
static void udp_adaptive_published_worker_error_prevents_inline(void) { adaptive_stream_probe(true); }
static void udp_hybrid_empty_udp_inline_and_again_queues_once(void) {
    hybrid_delivery_probe(17,0,false,false,false);
    hybrid_delivery_probe(17,EAGAIN,false,false,false);
    hybrid_delivery_probe(17,EWOULDBLOCK,false,false,false);
}
static void udp_hybrid_eintr_pins_inline_across_nonempty_queue_and_rebind(void) {
    hybrid_delivery_probe(17,EINTR,false,false,true);
}
static void udp_hybrid_nonempty_queue_never_attempts_inline_udp(void) {
    hybrid_delivery_probe(17,0,false,true,false);
}
static void udp_hybrid_hard_short_fail_without_queue_and_tcp_stays_inline(void) {
    hybrid_delivery_probe(17,EIO,false,false,false);
    hybrid_delivery_probe(17,0,true,false,false);
    hybrid_delivery_probe(6,0,false,false,false);
    hybrid_delivery_probe(6,EAGAIN,false,false,false);
    hybrid_delivery_probe(253,0,false,false,false);
}
static void udp_rx_extra_partial_gro_counts_each_segment_and_poison_yields(void) {
    extra_input in=extra_default(9); in.gro=true; in.poison=EXTRA_KEEPALIVE; in.at=8;
    extra_output out=extra_probe(in);
    NC_ASSERT(out.rx==9 && out.queued==8 && out.segments==9 && !out.rejects && !out.drops);
    in=extra_default(9); in.gro=true; in.short_gro=true;
    out=extra_probe(in); NC_ASSERT(out.rx==8 && out.queued==8 && out.segments==9 && out.rejects==1 && !out.drops);
    in=extra_default(17); in.gro=true; in.bad_gro=true;
    out=extra_probe(in); NC_ASSERT(!out.rx && !out.queued && !out.segments && !out.rejects && out.drops==1);
}
static void udp_rx_extra_worker_and_borrow_errors_revoke_before_ninth_authentication(void) {
    extra_input in=extra_default(17); in.gate=EXTRA_WORKER_ERROR;
    extra_output out=extra_probe(in); NC_ASSERT(out.rx==8 && out.queued==8 && out.drops==1);
    in.gate=EXTRA_SERIAL_ERROR;
    out=extra_probe(in); NC_ASSERT(out.rx==8 && out.queued==8 && out.drops==1);
}
static void udp_rx_extra_separate_outer_turns_reset_credit_and_tick_once(void) {
    extra_input in=extra_default(16); in.two_turns=true;
    extra_output out=extra_probe(in);
    NC_ASSERT(out.rx==16 && out.queued==16 && out.clocks==4 && out.receives==2 && !out.sends && !out.retained);
}
#ifdef NC_MATCHED_WINDOW_DIAG
static nc_linux *mw_loop_io;
static FILE *mw_loop_reader;
static unsigned mw_dummy_blocks;
static bool mw_pending_seen,mw_rebind_preserved,mw_pending_cleared,mw_drained;
static nc_mw_tag mw_captured_tag;
static uint8_t mw_delivered[65*36];
static size_t mw_delivered_bytes;
static void mw_packet(uint8_t p[36],unsigned id) {
    memset(p,0,36);p[0]=0x45;p[3]=36;p[8]=64;p[9]=17;p[10]=0x28;p[11]=0xb2;
    memcpy(p+12,(uint8_t[]){10,10,31,3},4);memcpy(p+16,(uint8_t[]){10,10,31,1},4);
    p[20]=0xb0;p[21]=0x99;p[22]=0xd6;p[23]=0xd9;p[25]=16;p[28]=(uint8_t)id;
}
static void mw_full_poll(unsigned call) {
    if (!mw_drained && mw_loop_io->tun_pending_len==36) {
        mw_pending_seen=true;mw_captured_tag=mw_loop_io->mw_pending_tag;
        uint8_t pending[36];memcpy(pending,mw_loop_io->tun_pending,36);
        uint64_t generation=mw_loop_io->generation;
        NC_ASSERT(nc_udp_rebind(mw_loop_io)==NC_OK && mw_loop_io->generation==generation+1);
        mw_rebind_preserved=mw_loop_io->tun_pending_len==36 &&
            !memcmp(pending,mw_loop_io->tun_pending,36) &&
            mw_loop_io->mw_pending_tag.match==mw_captured_tag.match &&
            mw_loop_io->mw_pending_tag.epoch==mw_captured_tag.epoch;
        for (unsigned i=0;i<mw_dummy_blocks;++i) {
            uint8_t bytes[4096];NC_ASSERT(fread(bytes,1,sizeof bytes,mw_loop_reader)==sizeof bytes);
            for (unsigned j=0;j<sizeof bytes;++j)NC_ASSERT(bytes[j]==0xa5);
        }
        mw_drained=true;
    }
    if (mw_drained) {
        clearerr(mw_loop_reader);
        mw_delivered_bytes+=fread(mw_delivered+mw_delivered_bytes,1,sizeof mw_delivered-mw_delivered_bytes,mw_loop_reader);
        NC_ASSERT(mw_delivered_bytes<=sizeof mw_delivered);
        if (mw_delivered_bytes==sizeof mw_delivered && !mw_loop_io->tun_pending_len) {
            mw_pending_cleared=mw_loop_io->mw_pending_tag.match==NC_MW_OTHER && !mw_loop_io->mw_pending_tag.epoch;
            nc_test_poll_script(call-1,mw_full_poll); /* stop only after actual progress */
        }
    }
}
static uint64_t mw_event_total(const nc_mw_role *r,nc_mw_event event) {
    return r->window[event]+r->uncertain[event]+r->pre[event]+r->post[event];
}
static void matched_window_real_loop_full_pending_retry_rebind_and_fifo(void) {
    nc_test_linux_reset();nc_crypto *c=NULL;nc_settings sa,sb;nc_engine *a=NULL,*b=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK);nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now);nc_test_exchange(a,b,now);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=true,.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD,
        .matched_window={.enabled=true,.remote={10,10,31,3},.local={10,10,31,1},.server_port=45209,.token={1}}};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&sb,&p,&io)==NC_OK && io->tun_writer);
    p.matched_window.enabled=false; /* configuration must already be copied */
    int descriptors[2];NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *reader=fdopen(descriptors[0],"r"),*writer=fdopen(descriptors[1],"w");NC_ASSERT(reader && writer);
    NC_ASSERT(!setvbuf(reader,NULL,_IONBF,0) && !setvbuf(writer,NULL,_IONBF,0));
    NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun);FILE *tun=fdopen(io->tun,"w");NC_ASSERT(tun);
    uint8_t dummy[4096];memset(dummy,0xa5,sizeof dummy);mw_dummy_blocks=0;
    while (fwrite(dummy,1,sizeof dummy,writer)==sizeof dummy)NC_ASSERT(++mw_dummy_blocks<1024);
    NC_ASSERT(mw_dummy_blocks && ferror(writer) && errno==EAGAIN);clearerr(writer);
    for (unsigned i=0;i<67;++i) {
        uint8_t packet[36],encrypted[1600];mw_packet(packet,i);nc_engine_tick(a,now);
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
        nc_buf wire={encrypted,sizeof encrypted,0};nc_kind kind;
        NC_ASSERT(nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(a,NC_OK,now);nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);
    }
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    mw_loop_io=io;mw_loop_reader=reader;mw_pending_seen=mw_rebind_preserved=mw_pending_cleared=mw_drained=false;
    mw_captured_tag=(nc_mw_tag){0};mw_delivered_bytes=0;
    nc_test_writer_ready_poll(io->tun_writer);nc_test_poll_script(2000,mw_full_poll);
    char log[131072];int result=run_log(io,b,log,sizeof log);
    nc_mw_role worker;int snapshot=nc_tun_writer_observation(io->tun_writer,&worker);
    nc_tun_writer_stats stats;NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&stats));
    bool owner_begun=io->mw_owner.begun,owner_finished=io->mw_owner.finished;
    unsigned published=atomic_load_explicit(&io->mw_shared.published,memory_order_acquire);
    uint16_t client=io->mw_shared.client_port;
    nc_engine_free(a);nc_engine_free(b);nc_crypto_free(c);nc_linux_close(io);
    NC_ASSERT(!fclose(tun) && !fclose(writer) && !fclose(reader) && !nc_test_open_fds());
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
    NC_ASSERT(result==0 && snapshot==0 && mw_pending_seen && mw_rebind_preserved && mw_delivered_bytes==sizeof mw_delivered);
    for (unsigned i=0;i<65;++i) {uint8_t packet[36];mw_packet(packet,i);NC_ASSERT(!memcmp(mw_delivered+i*36,packet,36));}
    NC_ASSERT(stats.enqueued==65 && stats.delivered==65 && !stats.cancelled && !stats.failed && stats.full>0);
    NC_ASSERT(mw_captured_tag.match==NC_MW_MATCHED && mw_captured_tag.epoch==1 && mw_pending_cleared);
    NC_ASSERT(published==1 && client==55001 && owner_begun && owner_finished && worker.begun && worker.finished);
    NC_ASSERT(mw_event_total(&worker,NC_MW_DELIVERED)==65);
    NC_ASSERT(!(worker.quality&NC_MW_Q_TOKEN) && strstr(log,"matched_window schema=1 scope=native_internal10s"));
}
static void matched_window_real_loop_default_disabled_retains_no_observer(void) {
    nc_test_linux_reset();nc_crypto *c=NULL;nc_settings s;nc_engine *engine=NULL;nc_time now={1000,1700000000,0};
    NC_ASSERT(nc_crypto_new(&c)==NC_OK);nc_test_settings(&s);NC_ASSERT(nc_engine_new(c,&s,now,&engine)==NC_OK);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=true,.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    int descriptors[2];NC_ASSERT(pipe2(descriptors,O_NONBLOCK|O_CLOEXEC)==0);
    FILE *reader=fdopen(descriptors[0],"r"),*writer=fdopen(descriptors[1],"w");NC_ASSERT(reader && writer);
    NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun);FILE *tun=fdopen(io->tun,"w");NC_ASSERT(tun);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));nc_test_poll_script(0,NULL);
    char log[8192];int result=run_log(io,engine,log,sizeof log);nc_mw_role worker;
    int snapshot=nc_tun_writer_observation(io->tun_writer,&worker);
    bool quiet=!io->mw_owner.begun && !io->mw_owner.probe_calls && !io->mw_shared.initialized;
    nc_engine_free(engine);nc_crypto_free(c);nc_linux_close(io);
    NC_ASSERT(!fclose(tun) && !fclose(writer) && !fclose(reader) && !nc_test_open_fds());
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
    NC_ASSERT(!result && !snapshot && quiet && !worker.begun && !worker.probe_calls && !strstr(log,"matched_window"));
}
#endif
/* Every inline service stops at its first short kernel result, independently
 * of the TUN writer policy. Later services preserve FIFO and lease ownership. */
static nc_linux *short_refill_opened(nc_settings *s,unsigned split,nc_tun_writer_mode mode) {
    nc_linux *io=split ? split_opened(s) : opened(s);
    io->tun_writer_mode=mode; return io;
}
static void short_refill_packet(nc_settings *s,unsigned marker,size_t len) {
    uint8_t packet[2049]; NC_ASSERT(len<=sizeof packet);
    memset(packet,(int)marker,len); nc_endpoint peer=s->endpoint; peer.port=(uint16_t)(9000+marker);
    nc_test_rx((nc_span){packet,len},peer,0);
}
static void short_refill_take(nc_linux *io,nc_settings *s,unsigned marker,size_t len) {
    nc_span wire; nc_endpoint from; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==len);
    NC_ASSERT(from.port==9000+marker && !memcmp(from.ipv4,s->endpoint.ipv4,4));
    for (size_t i=0;i<len;++i) NC_ASSERT(wire.data[i]==(uint8_t)marker);
    NC_ASSERT(nc_udp_release(io,&lease)==NC_OK);
}
static void udp_adaptive_refill_stops_after_short_batch(void) {
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,NC_TUN_WRITER_UDP_ADAPTIVE); nc_test_batch_limit(1);
        short_refill_packet(&s,1,3); short_refill_packet(&s,2,3);
        nc_udp_refill(io);
        NC_ASSERT(nc_test_rx_available()==1 && io->udp_rx_messages==1);
        NC_ASSERT(nc_test_calls("recvmmsg")==1 && io->udp_rx_max_prefill==1);
        short_refill_take(io,&s,1,3);
        short_refill_packet(&s,3,3);
        nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && nc_test_rx_available()==1 && io->udp_rx_messages==2);
        short_refill_take(io,&s,2,3);
        nc_udp_refill(io);
        short_refill_take(io,&s,3,3);
        nc_span wire; nc_endpoint from; nc_udp_lease lease; errno=0;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_AGAIN && errno==EAGAIN && !lease.owner);
        NC_ASSERT(nc_test_calls("recvmmsg")==3 && !io->udp_rx.used && !io->udp_rx.large_used_mask);
        short_refill_packet(&s,4,3); nc_udp_refill(io); short_refill_take(io,&s,4,3);
        NC_ASSERT(nc_test_calls("recvmmsg")==4 && !nc_test_rx_available());
        NC_ASSERT(io->udp_rx_batches==4 && io->udp_rx_messages==4 && io->udp_rx_prefills==4 && io->udp_rx_max_prefill==1);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void udp_adaptive_refill_full_batch_repeats_until_short(void) {
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,NC_TUN_WRITER_UDP_ADAPTIVE);
        unsigned full=split ? 16 : 32;
        for (unsigned i=1;i<=full+2;++i) short_refill_packet(&s,i,3);
        nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && !nc_test_rx_available() && io->udp_rx_max_prefill==full+2);
        NC_ASSERT(io->udp_rx_batches==2 && io->udp_rx_messages==full+2 && io->udp_rx_prefills==1);
        for (unsigned i=1;i<=full+2;++i) short_refill_take(io,&s,i,3);
        NC_ASSERT(!io->udp_rx.used && !io->udp_rx.large_used_mask);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* Metadata wrap and only two free split overflow buffers shrink receive
 * windows. Full-batch draining preserves those bounds and every retained byte. */
static void udp_adaptive_refill_drains_across_wrap_and_large_pool_limit(void) {
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,NC_TUN_WRITER_UDP_ADAPTIVE);
        io->udp_rx.next=io->udp_rx.count=UINT_MAX-7;
        for (unsigned i=1;i<=9;++i) short_refill_packet(&s,i,3);
        nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && !nc_test_rx_available() && io->udp_rx.count==1);
        for (unsigned i=1;i<=9;++i) short_refill_take(io,&s,i,3);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
    nc_test_linux_reset(); nc_settings s;
    nc_linux *io=short_refill_opened(&s,1,NC_TUN_WRITER_UDP_ADAPTIVE);
    for (unsigned i=1;i<=15;++i) short_refill_packet(&s,i,2049);
    nc_udp_refill(io); short_refill_take(io,&s,1,2049);
    NC_ASSERT(io->udp_rx.used==14*65536);
    for (unsigned i=16;i<=18;++i) short_refill_packet(&s,i,3);
    unsigned calls=nc_test_calls("recvmmsg"); nc_udp_refill(io);
    NC_ASSERT(nc_test_calls("recvmmsg")==calls+2 && !nc_test_rx_available());
    for (unsigned i=2;i<=18;++i) short_refill_take(io,&s,i,i<16 ? 2049 : 3);
    NC_ASSERT(!io->udp_rx.used && !io->udp_rx.large_used_mask);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void udp_adaptive_refill_errors_preserve_full_batch_and_terminal_status(void) {
    const int errors[]={EAGAIN,EINTR,EIO,EPROTO};
    for (unsigned split=0;split<2;++split) for (unsigned k=0;k<4;++k) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,NC_TUN_WRITER_UDP_ADAPTIVE);
        unsigned full=split ? 16 : 32;
        for (unsigned i=1;i<=full;++i) short_refill_packet(&s,i,3);
        if (k<3) nc_test_syscall_fail("recvmmsg",errors[k],2);
        else nc_test_batch_result_at(0,2); /* A zero syscall result is a broken contract, not EOF. */
        nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && io->udp_rx_messages==full);
        if (k>=2) {
            short_refill_packet(&s,full+1,3); nc_udp_refill(io);
            NC_ASSERT(nc_test_calls("recvmmsg")==2 && nc_test_rx_available()==1);
        }
        for (unsigned i=1;i<=full;++i) short_refill_take(io,&s,i,3);
        nc_span wire; nc_endpoint from; nc_udp_lease lease; errno=0;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==(k<2 ? NC_AGAIN : NC_SYS));
        NC_ASSERT(errno==errors[k] && !wire.len && !lease.owner && nc_test_calls("recvmmsg")==2);
        if (k<2) {
            short_refill_packet(&s,full+1,3); nc_udp_refill(io);
            NC_ASSERT(nc_test_calls("recvmmsg")==3 && !nc_test_rx_available());
            short_refill_take(io,&s,full+1,3);
        }
        NC_ASSERT(!io->udp_rx.used && !io->udp_rx.large_used_mask);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void udp_adaptive_refill_zero_datagram_is_dropped_without_losing_next(void) {
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,NC_TUN_WRITER_UDP_ADAPTIVE); nc_test_batch_limit(1);
        nc_test_rx((nc_span){0},s.endpoint,0); short_refill_packet(&s,1,3); nc_udp_refill(io);
        nc_span wire; nc_endpoint from; nc_udp_lease lease;
        NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_DROP && !wire.len && !lease.owner);
        NC_ASSERT(nc_test_calls("recvmmsg")==1 && nc_test_rx_available()==1);
        nc_udp_refill(io); short_refill_take(io,&s,1,3);
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && !nc_test_rx_available() && io->udp_rx_messages==2);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
/* A short result retains the whole GRO aggregate. Its releases must not read
 * the following kernel datagram; a later explicit service admits that object. */
static void udp_adaptive_refill_short_gro_retains_every_segment_and_next_datagram(void) {
    const uint8_t aggregate[]={1,2,3,4,5,6,7,8,9,10};
    const size_t lengths[]={4,4,2};
    for (unsigned split=0;split<2;++split) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,NC_TUN_WRITER_UDP_ADAPTIVE); nc_test_batch_limit(1);
        nc_test_rx((nc_span){aggregate,sizeof aggregate},s.endpoint,0); gro_control(4);
        short_refill_packet(&s,11,3); nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==1 && nc_test_rx_available()==1 && io->udp_rx_messages==1);
        for (unsigned i=0;i<3;++i) {
            nc_span wire; nc_endpoint from; nc_udp_lease lease;
            NC_ASSERT(nc_udp_borrow(io,&wire,&from,&lease)==NC_OK && wire.len==lengths[i]);
            NC_ASSERT(!memcmp(wire.data,aggregate+4*i,wire.len) && from.port==s.endpoint.port);
            NC_ASSERT(!memcmp(from.ipv4,s.endpoint.ipv4,4) && nc_udp_release(io,&lease)==NC_OK);
            NC_ASSERT(nc_test_calls("recvmmsg")==1 && nc_test_rx_available()==1);
        }
        NC_ASSERT(io->udp_gro_segments==3 && !io->udp_rx.used && !io->udp_rx.large_used_mask);
        nc_udp_refill(io); short_refill_take(io,&s,11,3);
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && !nc_test_rx_available() && io->udp_rx_messages==2);
        NC_ASSERT(!io->udp_rx.used && !io->udp_rx.large_used_mask);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void udp_refill_writer_modes_stop_after_short_batch(void) {
    for (unsigned split=0;split<2;++split) for (unsigned mode=0;mode<5;++mode) {
        nc_test_linux_reset(); nc_settings s;
        nc_linux *io=short_refill_opened(&s,split,(nc_tun_writer_mode)mode); nc_test_batch_limit(1);
        for (unsigned i=1;i<=3;++i) short_refill_packet(&s,i,3);
        nc_udp_refill(io);
        NC_ASSERT(nc_test_calls("recvmmsg")==1 && nc_test_rx_available()==2 && io->udp_rx_max_prefill==1);
        for (unsigned i=1;i<=3;++i) {
            if (i>1) nc_udp_refill(io);
            short_refill_take(io,&s,i,3);
        }
        NC_ASSERT(nc_test_calls("recvmmsg")==3 && !nc_test_rx_available() && io->udp_rx_prefills==3);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *short_poll_io;
static nc_endpoint short_poll_peer;
static bool short_poll_icmp;
static void short_batch_next_poll(unsigned turn) {
    const uint8_t packet[3]={1,2,3};
    if (turn==2) {
        NC_ASSERT(nc_test_calls("recvmmsg")==1 && short_poll_io->engine_rx_rejects==1);
        NC_ASSERT(!nc_test_rx_available() && !nc_udp_buffered(short_poll_io));
        if (short_poll_icmp) {
            /* A connected UDP error remains observable without POLLIN or a
             * queued datagram, after the previous short batch has returned. */
            nc_test_poll_ready(0,0); nc_test_poll_fault(POLLERR);
            nc_test_syscall_fail("recvmmsg",ECONNREFUSED,1);
        } else nc_test_rx((nc_span){packet,sizeof packet},short_poll_peer,0);
    }
    if (short_poll_icmp && turn==3) {
        NC_ASSERT(nc_test_calls("recvmmsg")==2 && short_poll_io->udp_rx_icmp_errors==1);
        NC_ASSERT(short_poll_io->engine_rx_rejects==1 && !nc_test_rx_available());
        nc_test_poll_fault(0); nc_test_poll_ready(POLLIN|POLLOUT,POLLIN|POLLOUT);
        nc_test_rx((nc_span){packet,sizeof packet},short_poll_peer,0);
    }
    if (turn==(short_poll_icmp ? 4u : 3u)) {
        NC_ASSERT(nc_test_calls("recvmmsg")== (short_poll_icmp ? 3u : 2u));
        NC_ASSERT(short_poll_io->engine_rx_rejects==2 && !nc_test_rx_available());
    }
}
static void udp_inline_short_batch_next_level_poll_observes_late_packet_and_pollerr(void) {
    for (unsigned split=0;split<2;++split) for (unsigned connected=0;connected<2;++connected) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        p.udp_rx_layout=split ? NC_UDP_RX_SPLIT2K : NC_UDP_RX_COMPACT;
        p.udp_connect=connected; p.disable_udp_service_diagnostics=true;
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        nc_crypto *crypto=NULL; nc_engine *engine=NULL;
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        const uint8_t packet[3]={1,2,3}; nc_test_rx((nc_span){packet,sizeof packet},s.endpoint,0);
        short_poll_io=io; short_poll_peer=s.endpoint; short_poll_icmp=connected;
        nc_test_poll_script(connected ? 3 : 2,short_batch_next_poll);
        char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,engine,log,sizeof log)==0);
        NC_ASSERT(io->udp_rx_batches==2 && io->udp_rx_messages==2 && io->udp_rx_prefills==2 && io->udp_rx_max_prefill==1);
        NC_ASSERT(diagnostic(log,"udp_icmp_errors")==connected && !strstr(log,"field=poll_fd"));
        NC_ASSERT(!nc_udp_buffered(io) && !io->drops && !io->tun_pending_len);
        nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io); short_poll_io=NULL;
        NC_ASSERT(!nc_test_open_fds());
    }
}
/* Real engines and packet8 batch; only cold path and sendmmsg boundaries are
 * faked. The old writer uses a native pipe, including actual queued bytes. */
#include "../src/linux/packet8.h"
#include <linux/if_packet.h>
enum packet8_io_mode { P8_AUTH,P8_BATCH,P8_BUSY,P8_TCP,P8_QUEUE,P8_PIN,P8_STOP,P8_REBIND };
static struct {
    enum packet8_io_mode mode;nc_packet8_link link;nc_linux *io;
    nc_crypto *crypto;nc_engine *a,*b;nc_time now;FILE *reader,*writer,*tun;
    bool ready,rebound,barrier_seen,pin_seen,tx_seen,timer_seen;
    unsigned arms,closes,sends,count,attempts,fill_blocks,initial_fds;
    unsigned sizes[32],accepted_ids[32],accepted_count;
    uint8_t frames[32][8][46],expected[18][32],first[1600],received[64];
    size_t first_len,received_len,tx_journal;uint64_t initial_rx;nc_tun_writer_stats worker;sigset_t old_mask;
} packet8_io;
static void packet8_io_checksum(uint8_t *p) {
    p[10]=p[11]=0;unsigned sum=0;
    for(unsigned i=0;i<20;i+=2)sum+=((unsigned)p[i]<<8)|p[i+1];
    while(sum>>16)sum=(sum&65535)+(sum>>16);
    p[10]=(uint8_t)(~sum>>8);p[11]=(uint8_t)~sum;
}
static void packet8_io_packet(uint8_t *p,unsigned id,unsigned protocol) {
    memset(p,0,32);p[0]=0x45;p[3]=32;p[5]=(uint8_t)id;p[8]=64;p[9]=(uint8_t)protocol;
    memcpy(p+12,"\x0a\x0a\x1f\x03",4);memcpy(p+16,"\x0a\x0a\x1f\x01",4);
    p[20]=0x12;p[21]=0x34;p[22]=0x56;p[23]=0x78;p[25]=12;
    p[28]=(uint8_t)(0x80+id);p[29]=0xa1;p[30]=0xb2;p[31]=0xc3;packet8_io_checksum(p);
}
static nc_packet8_stats packet8_io_stats(void) {
    nc_packet8_stats s;NC_ASSERT(nc_packet8_statistics(packet8_io.io->packet8,&s)==NC_OK);return s;
}
static nc_status packet8_io_path_open(void *u,const nc_settings *s,const nc_netplan *p,unsigned ti,unsigned ei,const char *name,nc_packet8_path **out) {
    (void)p;NC_ASSERT(u==&packet8_io && ti && ei && name && *name);
    packet8_io.link=(nc_packet8_link){.ifindex=ei,.mtu=s->mtu,
        .source_mac={2,0x11,0x22,0x33,0x44,0x55},.gateway_mac={2,0xaa,0xbb,0xcc,0xdd,0xee},
        .prefixes={{{172,31,32,2},24}},.prefix_count=1,.destination_count=1};
    memcpy(packet8_io.link.destinations[0],s->addresses[0].addr,4);
    /* Existing fake poll gives UDP-kind fd POLLOUT, and no monitor traffic to
     * NETLINK-kind fd. They remain private and are closed by this path only. */
    packet8_io.link.packet_fd=nc_test_socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    packet8_io.link.monitor_fd=nc_test_socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    NC_ASSERT(packet8_io.link.packet_fd>=0 && packet8_io.link.monitor_fd>=0);
    *out=(nc_packet8_path *)u;return NC_OK;
}
static nc_status packet8_io_path_arm(void *u,nc_packet8_path *p) {
    NC_ASSERT(u==&packet8_io && (void *)p==u);nc_stats s;nc_engine_stats(packet8_io.b,&s);
    NC_ASSERT(s.handshakes==1 && s.rx>=packet8_io.initial_rx+1 && !packet8_io.arms && !packet8_io_stats().offered);
    ++packet8_io.arms;packet8_io.ready=true;return NC_OK;
}
static nc_status packet8_io_path_check(void *u,nc_packet8_path *p) { NC_ASSERT(u==&packet8_io && (void *)p==u);return NC_OK; }
static bool packet8_io_path_ready(void *u,const nc_packet8_path *p) { NC_ASSERT(u==&packet8_io && (const void *)p==u);return packet8_io.ready; }
static const nc_packet8_link *packet8_io_path_link(void *u,const nc_packet8_path *p) { NC_ASSERT(u==&packet8_io && (const void *)p==u);return &packet8_io.link; }
static size_t packet8_io_path_memory(void *u,const nc_packet8_path *p) { NC_ASSERT(u==&packet8_io && (const void *)p==u);return sizeof packet8_io.link; }
static void packet8_io_path_close(void *u,nc_packet8_path *p) {
    NC_ASSERT(u==&packet8_io && (void *)p==u && !packet8_io.closes++);
    NC_ASSERT(!nc_test_close(packet8_io.link.packet_fd) && !nc_test_close(packet8_io.link.monitor_fd));
}
static int packet8_io_send(void *u,int fd,struct mmsghdr *messages,unsigned count,int flags) {
    NC_ASSERT(u==&packet8_io && fd==packet8_io.link.packet_fd && (flags&MSG_DONTWAIT) && count && count<=8);
    unsigned call=packet8_io.sends++;NC_ASSERT(call<32 && packet8_io.arms==1);packet8_io.sizes[call]=count;
    nc_stats engine;nc_engine_stats(packet8_io.b,&engine);
    if(packet8_io.mode==P8_BATCH && packet8_io.count>=8 && !call)NC_ASSERT(count==8 && engine.rx==packet8_io.initial_rx+8);
    for(unsigned i=0;i<count;++i) {
        const struct msghdr *m=&messages[i].msg_hdr;const struct sockaddr_ll *to=m->msg_name;
        NC_ASSERT(m->msg_iovlen==1 && m->msg_iov[0].iov_len==46 && to && to->sll_ifindex==(int)packet8_io.link.ifindex);
        memcpy(packet8_io.frames[call][i],m->msg_iov[0].iov_base,46);
        const uint8_t *frame=packet8_io.frames[call][i];unsigned id=frame[19];NC_ASSERT(id<18);
        uint8_t expected[46];memcpy(expected,packet8_io.link.gateway_mac,6);memcpy(expected+6,packet8_io.link.source_mac,6);
        expected[12]=8;expected[13]=0;memcpy(expected+14,packet8_io.expected[id],32);expected[22]=63;packet8_io_checksum(expected+14);
        NC_ASSERT(!memcmp(frame,expected,46) && engine.rx>=packet8_io.initial_rx+id+1);
    }
    bool barrier=packet8_io.mode>=P8_TCP;
    int result=(barrier && !call) ? 1 : (barrier && (call==1 || packet8_io.mode==P8_STOP)) ? -1 : (int)count;
    if(result<0){errno=EAGAIN;return -1;}
    for(unsigned i=0;i<(unsigned)result;++i) {
        messages[i].msg_len=46;unsigned id=packet8_io.frames[call][i][19];
        for(unsigned j=0;j<packet8_io.accepted_count;++j)NC_ASSERT(packet8_io.accepted_ids[j]!=id);
        NC_ASSERT(packet8_io.accepted_count<32);packet8_io.accepted_ids[packet8_io.accepted_count++]=id;
    }
    return result;
}
static void packet8_io_rx(unsigned id,unsigned protocol,bool bad_checksum) {
    uint8_t bytes[1600];nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
    packet8_io_packet(packet8_io.expected[id],id,protocol);if(bad_checksum)packet8_io.expected[id][10]^=1;
    NC_ASSERT(nc_engine_enqueue(packet8_io.a,(nc_span){packet8_io.expected[id],32},packet8_io.now)==NC_OK);
    nc_engine_tick(packet8_io.a,packet8_io.now); /* Fixture peer gets a fresh TX quantum. */
    NC_ASSERT(nc_engine_next(packet8_io.a,packet8_io.now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(packet8_io.a,NC_OK,packet8_io.now);nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
}
static void packet8_io_fill(void) {
    uint8_t fill[4096];memset(fill,0xa5,sizeof fill);
    while(fwrite(fill,1,sizeof fill,packet8_io.writer)==sizeof fill)NC_ASSERT(++packet8_io.fill_blocks<1024);
    NC_ASSERT(packet8_io.fill_blocks && ferror(packet8_io.writer) && (errno==EAGAIN || errno==EWOULDBLOCK));clearerr(packet8_io.writer);
}
static void packet8_io_sentinel(void) {
    uint8_t packet[32];packet8_io_packet(packet,17,17);
    NC_ASSERT(!nc_tun_writer_enqueue(packet8_io.io->tun_writer,packet,32) && !nc_tun_writer_kick(packet8_io.io->tun_writer));
    NC_ASSERT(!nc_tun_writer_idle(packet8_io.io->tun_writer));
}
static void packet8_io_attempt(nc_span ip) {
    ++packet8_io.attempts;NC_ASSERT(ip.len==32 && !memcmp(ip.data,packet8_io.expected[2],32));
    nc_packet8_stats s=packet8_io_stats();NC_ASSERT(s.accepted==2 && !nc_packet8_count(packet8_io.io->packet8));
}
static void packet8_io_preserve_rebind(void) {
    nc_linux *io=packet8_io.io;uint8_t pending[32],slots[8][526];unsigned count=nc_packet8_count(io->packet8);
    NC_ASSERT(io->tun_pending_len==32);memcpy(pending,io->tun_pending,32);
    for(unsigned i=0;i<8;++i){nc_span slot;NC_ASSERT(nc_packet8_test_slot(io->packet8,i,&slot)==NC_OK && slot.len==526);memcpy(slots[i],slot.data,526);}
    uint64_t generation=io->generation;nc_tun_pending_target target=io->tun_pending_target;
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->generation==generation+1 && nc_packet8_count(io->packet8)==count);
    NC_ASSERT(io->tun_pending_len==32 && io->tun_pending_target==target && !memcmp(pending,io->tun_pending,32));
    for(unsigned i=0;i<8;++i){nc_span slot;NC_ASSERT(nc_packet8_test_slot(io->packet8,i,&slot)==NC_OK && !memcmp(slots[i],slot.data,526));}
    packet8_io.rebound=true;
}
static void packet8_io_poll(unsigned turn) {
    nc_linux *io=packet8_io.io;nc_stats engine;nc_engine_stats(packet8_io.b,&engine);
    if(packet8_io.mode==P8_AUTH && turn==2) {
        NC_ASSERT(!packet8_io.arms && !packet8_io_stats().offered && engine.rx==packet8_io.initial_rx && io->engine_rx_rejects==1);
        nc_test_rx((nc_span){packet8_io.first,packet8_io.first_len},nc_test_source,0);
        nc_test_rx((nc_span){packet8_io.first,packet8_io.first_len},nc_test_source,0);
        packet8_io_rx(1,17,false); /* duplicate above must fail real anti-replay */
    }
    if(packet8_io.mode==P8_BUSY && turn==1)packet8_io_sentinel();
    if(packet8_io.mode>=P8_TCP && (turn==2 || turn==3)) {
        NC_ASSERT(io->tun_pending_len==32 && io->tun_pending_target==NC_TUN_PENDING_AFTER_PACKET8);
        NC_ASSERT(!memcmp(io->tun_pending,packet8_io.expected[2],32));
        NC_ASSERT(nc_packet8_count(io->packet8)==1 && nc_packet8_blocked(io->packet8));
        NC_ASSERT(engine.rx==packet8_io.initial_rx+3 && packet8_io_stats().accepted==1 && !packet8_io.attempts);
        NC_ASSERT(packet8_io.sends==turn-1);packet8_io.barrier_seen=true;
        if(packet8_io.mode==P8_REBIND && turn==2)packet8_io_preserve_rebind();
    }
    if(packet8_io.mode==P8_PIN && turn==4) {
        NC_ASSERT(io->tun_pending_target==NC_TUN_PENDING_INLINE && io->tun_pending_len==32 && packet8_io.attempts==1);
        packet8_io.pin_seen=true;packet8_io_preserve_rebind();packet8_io_fill();packet8_io_sentinel();
    }
    if(packet8_io.mode==P8_STOP && turn==2) {
        uint8_t reply[32];packet8_io_packet(reply,16,17);memcpy(reply+12,"\x0a\x0a\x1f\x01",4);memcpy(reply+16,"\x0a\x0a\x1f\x03",4);packet8_io_checksum(reply);
        nc_test_tun_rx((nc_span){reply,32});nc_test_clock((nc_time){1500,1700000000,0});
    }
    if(packet8_io.mode==P8_STOP && (turn==3 || turn==4)) {
        NC_ASSERT(nc_test_calls("tun-read")>=1 && nc_test_calls("sendto")>=1 && nc_test_calls("clock_gettime")>=4);
        /* Consume each actual outbound ciphertext once. TUN transport at1501
         * resets persistent keepalive to2501: it must fire during raw block,
         * before the original3001 deadline. */
        for(size_t j=packet8_io.tx_journal;j<nc_test_journal_count;++j)if(!strcmp(nc_test_journal[j].name,"sendto")) {
            const nc_test_call *call=&nc_test_journal[j];uint8_t plain[1600];nc_buf ip={plain,sizeof plain,0};nc_rx_result r;
            nc_time received={turn==3 ? 1501 : 2502,1700000000,0};
            NC_ASSERT(nc_engine_receive(packet8_io.a,(nc_span){call->data,call->len},nc_test_source,received,&ip,&r)==NC_OK && r.accept_endpoint);
            if(turn==3){uint8_t reply[32];packet8_io_packet(reply,16,17);memcpy(reply+12,"\x0a\x0a\x1f\x01",4);memcpy(reply+16,"\x0a\x0a\x1f\x03",4);packet8_io_checksum(reply);NC_ASSERT(ip.len==32 && !memcmp(ip.data,reply,32));packet8_io.tx_seen=true;}
            else {NC_ASSERT(!ip.len && r.keepalive);packet8_io.timer_seen=true;}
        }
        packet8_io.tx_journal=nc_test_journal_count;
        if(turn==3){NC_ASSERT(packet8_io.tx_seen);nc_test_clock((nc_time){2501,1700000001,0});}
        else NC_ASSERT(packet8_io.timer_seen);
    }
    if((packet8_io.mode==P8_BUSY && turn>=2) || packet8_io.mode==P8_QUEUE) {
        if(packet8_io.mode==P8_BUSY && turn==2)for(unsigned i=0;i<packet8_io.fill_blocks;++i){uint8_t fill[4096];NC_ASSERT(fread(fill,1,sizeof fill,packet8_io.reader)==sizeof fill);for(size_t j=0;j<sizeof fill;++j)NC_ASSERT(fill[j]==0xa5);}
        size_t want=packet8_io.mode==P8_BUSY ? 64 : 32;
        if(packet8_io.received_len<want){clearerr(packet8_io.reader);packet8_io.received_len+=fread(packet8_io.received+packet8_io.received_len,1,want-packet8_io.received_len,packet8_io.reader);}
        if(packet8_io.received_len==want)nc_test_poll_script(turn-1,packet8_io_poll);
    }
}
static void packet8_io_begin(enum packet8_io_mode mode,unsigned count) {
    nc_test_linux_reset();memset(&packet8_io,0,sizeof packet8_io);packet8_io.mode=mode;packet8_io.count=count;
    packet8_io.initial_fds=rx_resource_fd_count();packet8_io.now=(nc_time){1000,1700000000,0};
    nc_settings sa,sb;NC_ASSERT(nc_crypto_new(&packet8_io.crypto)==NC_OK);
    nc_test_pair(packet8_io.crypto,&sa,&sb,&packet8_io.a,&packet8_io.b,packet8_io.now);
    if(mode==P8_STOP){nc_engine_free(packet8_io.b);sb.persistent_keepalive=1;NC_ASSERT(nc_engine_new(packet8_io.crypto,&sb,packet8_io.now,&packet8_io.b)==NC_OK);}
    /* Leave the final authenticated transport for the actual receive loop. */
    uint8_t bytes[1600],plain[1600];nc_buf wire={bytes,sizeof bytes,0},ip={plain,sizeof plain,0};nc_kind kind;nc_rx_result result;
    packet8_io_packet(packet8_io.expected[0],0,17);NC_ASSERT(nc_engine_enqueue(packet8_io.a,(nc_span){packet8_io.expected[0],32},packet8_io.now)==NC_OK);
    nc_engine_tick(packet8_io.a,packet8_io.now);nc_engine_tick(packet8_io.b,packet8_io.now);
    NC_ASSERT(nc_engine_next(packet8_io.a,packet8_io.now,&wire,&kind)==NC_OK && kind==NC_INIT);nc_engine_sent(packet8_io.a,NC_OK,packet8_io.now);
    NC_ASSERT(nc_engine_receive(packet8_io.b,(nc_span){bytes,wire.len},nc_test_source,packet8_io.now,&ip,&result)==NC_OK);
    NC_ASSERT(nc_engine_next(packet8_io.b,packet8_io.now,&wire,&kind)==NC_OK && kind==NC_RESPONSE);nc_engine_sent(packet8_io.b,NC_OK,packet8_io.now);
    NC_ASSERT(nc_engine_receive(packet8_io.a,(nc_span){bytes,wire.len},nc_test_source,packet8_io.now,&ip,&result)==NC_OK && result.handshake_complete);
    NC_ASSERT(nc_engine_next(packet8_io.a,packet8_io.now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);nc_engine_sent(packet8_io.a,NC_OK,packet8_io.now);
    memcpy(packet8_io.first,bytes,wire.len);packet8_io.first_len=wire.len;
    nc_stats before;nc_engine_stats(packet8_io.b,&before);packet8_io.initial_rx=before.rx;
    nc_packet8_test_ops ops={&packet8_io,packet8_io_path_open,packet8_io_path_arm,packet8_io_path_check,packet8_io_path_ready,packet8_io_path_link,packet8_io_path_memory,packet8_io_path_close,packet8_io_send};nc_packet8_test_set_ops(&ops);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,3},32}},.router_gateway4={4,{172,31,32,1}},
        .disable_udp_service_diagnostics=true,.udp_rx_budget=8,.udp_rx_extra=8,.udp_rx_layout=NC_UDP_RX_SPLIT2K,.tun_writer_mode=NC_TUN_WRITER_UDP_PACKET8};
    NC_ASSERT(nc_linux_open(&sb,&plan,&packet8_io.io)==NC_OK && packet8_io.io && packet8_io.io->packet8 && packet8_io.io->tun_writer);
    nc_packet8_test_set_ops(NULL);NC_ASSERT(!nc_packet8_ready(packet8_io.io->packet8));
    int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
    packet8_io.reader=fdopen(descriptors[0],"r");packet8_io.writer=fdopen(descriptors[1],"w");NC_ASSERT(packet8_io.reader && packet8_io.writer);
    NC_ASSERT(!setvbuf(packet8_io.reader,NULL,_IONBF,0) && !setvbuf(packet8_io.writer,NULL,_IONBF,0));
    NC_ASSERT(dup2(descriptors[1],packet8_io.io->tun)==packet8_io.io->tun);packet8_io.tun=fdopen(packet8_io.io->tun,"w");NC_ASSERT(packet8_io.tun);
    if(mode==P8_BUSY)packet8_io_fill();
    if(mode==P8_AUTH)bytes[wire.len-1]^=1;nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
    sigset_t blocked;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&packet8_io.old_mask));nc_test_writer_ready_poll(packet8_io.io->tun_writer);
}
static void packet8_io_run(unsigned turns) {
    nc_test_poll_script(turns,packet8_io_poll);char log[NC_TEST_LOOP_LOG_CAP(16384)];int code=run_log(packet8_io.io,packet8_io.b,log,sizeof log);
    if(code)fprintf(stderr,"packet8 integration mode=%u log:\n%s",packet8_io.mode,log);
    NC_ASSERT(code==0 && packet8_io.arms==1 && !packet8_io.io->drops && !nc_tun_writer_statistics(packet8_io.io->tun_writer,&packet8_io.worker));
    NC_ASSERT(!packet8_io.io->tun_pending_len && packet8_io.io->tun_pending_target==NC_TUN_PENDING_NONE && !nc_packet8_count(packet8_io.io->packet8));
    for(unsigned i=0;i<8;++i){nc_span slot;NC_ASSERT(nc_packet8_test_slot(packet8_io.io->packet8,i,&slot)==NC_OK);zero_bytes(slot.data,slot.len);}
    zero_bytes(packet8_io.io->tun_pending,32);zero_bytes(packet8_io.io->ip,sizeof packet8_io.io->ip);
}
static void packet8_io_end(void) {
    nc_engine_free(packet8_io.a);nc_engine_free(packet8_io.b);nc_crypto_free(packet8_io.crypto);nc_linux_close(packet8_io.io);
    NC_ASSERT(packet8_io.closes==1 && !fclose(packet8_io.tun) && !fclose(packet8_io.writer) && !fclose(packet8_io.reader));
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&packet8_io.old_mask,NULL) && rx_resource_fd_count()==packet8_io.initial_fds);packet8_io.io=NULL;
}
static void packet8_io_authentication_arms_before_raw(void) {
    packet8_io_begin(P8_AUTH,2);packet8_io_run(3);nc_stats s;nc_engine_stats(packet8_io.b,&s);
    NC_ASSERT(s.rx==packet8_io.initial_rx+2 && packet8_io.io->engine_rx_rejects==2 && packet8_io.accepted_count==2 && !nc_test_tun_writes());
    NC_ASSERT(packet8_io_stats().offered==2 && packet8_io_stats().accepted==2);packet8_io_end();
}
static void packet8_io_full_and_callback_tail_flush(void) {
    const unsigned counts[]={3,8,9,16};
    for(unsigned k=0;k<4;++k){packet8_io_begin(P8_BATCH,counts[k]);for(unsigned id=1;id<counts[k];++id)packet8_io_rx(id,17,false);packet8_io_run(3);nc_packet8_stats s=packet8_io_stats();
        NC_ASSERT(s.offered==counts[k] && s.accepted==counts[k] && !s.cancelled && !nc_test_tun_writes() && !packet8_io.worker.enqueued);
        NC_ASSERT(packet8_io.sends==(counts[k]+7)/8 && packet8_io.sizes[packet8_io.sends-1]==(counts[k]%8 ? counts[k]%8 : 8));packet8_io_end();}
}
static void packet8_io_busy_writer_uses_legacy_queue(void) {
    packet8_io_begin(P8_BUSY,1);packet8_io_run(200);uint8_t sentinel[32];packet8_io_packet(sentinel,17,17);
    NC_ASSERT(!packet8_io_stats().offered && !packet8_io.sends && !nc_test_tun_writes() && packet8_io.worker.enqueued==2 && packet8_io.worker.delivered==2);
    NC_ASSERT(packet8_io.received_len==64 && !memcmp(packet8_io.received,sentinel,32) && !memcmp(packet8_io.received+32,packet8_io.expected[0],32));packet8_io_end();
}
static void packet8_io_barrier_begin(enum packet8_io_mode mode,unsigned protocol) {
    packet8_io_begin(mode,3);packet8_io_rx(1,17,false);packet8_io_rx(2,protocol,mode==P8_QUEUE || mode==P8_PIN);nc_test_tun_attempt_hook(packet8_io_attempt);
}
static void packet8_io_partial_tcp_barrier_and_rx_gate(void) {
    packet8_io_barrier_begin(P8_TCP,6);packet8_io_rx(3,17,false);packet8_io_run(5);
    NC_ASSERT(packet8_io.barrier_seen && packet8_io.attempts==1 && nc_test_tun_writes()==1 && !packet8_io.worker.enqueued);
    NC_ASSERT(packet8_io.sends==4 && packet8_io.sizes[0]==2 && packet8_io.sizes[1]==1 && packet8_io.sizes[2]==1 && packet8_io.sizes[3]==1);
    NC_ASSERT(packet8_io.accepted_count==3 && packet8_io.accepted_ids[0]==0 && packet8_io.accepted_ids[1]==1 && packet8_io.accepted_ids[2]==3);packet8_io_end();
}
static void packet8_io_barrier_udp_eagain_switches_queue_once(void) {
    packet8_io_barrier_begin(P8_QUEUE,17);nc_test_syscall_fail("write",EAGAIN,1);packet8_io_run(200);
    NC_ASSERT(packet8_io.barrier_seen && packet8_io.attempts==1 && nc_test_tun_writes()==1 && packet8_io.sends==3);
    NC_ASSERT(packet8_io.worker.enqueued==1 && packet8_io.worker.delivered==1 && packet8_io.received_len==32 && !memcmp(packet8_io.received,packet8_io.expected[2],32));packet8_io_end();
}
static void packet8_io_barrier_eintr_pins_inline_and_rebind(void) {
    packet8_io_barrier_begin(P8_PIN,17);nc_test_syscall_fail("write",EINTR,1);packet8_io_run(5);
    NC_ASSERT(packet8_io.barrier_seen && packet8_io.pin_seen && packet8_io.rebound && packet8_io.attempts==2 && nc_test_tun_writes()==2);
    NC_ASSERT(packet8_io.worker.enqueued==1 && !packet8_io.worker.delivered && packet8_io.sends==3 && packet8_io_stats().accepted==2);packet8_io_end();
}
static void packet8_io_blocked_services_tun_tx_timer_and_stop(void) {
    packet8_io_barrier_begin(P8_STOP,6);packet8_io_run(4);nc_packet8_stats s=packet8_io_stats();
    NC_ASSERT(packet8_io.barrier_seen && packet8_io.tx_seen && packet8_io.timer_seen && s.offered==2 && s.accepted==1 && s.cancelled==1 && !packet8_io.attempts);
    NC_ASSERT(nc_test_calls("read")>=1 && packet8_io.sends==4);packet8_io_end();
}
static void packet8_io_rebind_preserves_raw_and_after_barrier(void) {
    packet8_io_barrier_begin(P8_REBIND,6);packet8_io_run(4);
    NC_ASSERT(packet8_io.barrier_seen && packet8_io.rebound && packet8_io.attempts==1 && packet8_io.sends==3 && packet8_io_stats().accepted==2);packet8_io_end();
}

static nc_linux *cheap_open(nc_settings *s) {
    nc_netplan p; settings(s,&p); p.udp_connect=true; p.udp_syscall_cheap=true;
    p.disable_udp_service_diagnostics=true;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(s,&p,&io)==NC_OK && io && io->udp_syscall_cheap);
    return io;
}
static void cheap_read_datagrams_keep_bytes_endpoint_and_empty_control(void) {
    for (unsigned count=1;count<=3;count+=2) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
        uint8_t bytes[3]={11,22,33},out_bytes[8]; nc_buf out={out_bytes,sizeof out_bytes,0}; nc_endpoint from={0};
        for (unsigned i=0;i<count;++i) nc_test_rx((nc_span){bytes+i,1},s.endpoint,0);
        nc_udp_refill(io);
        NC_ASSERT(io->udp_rx.count-io->udp_rx.next==count && io->udp_rx_batches==1 &&
            io->udp_rx_messages==count && io->udp_rx_max_batch==count && io->udp_rx_prefills==1);
        NC_ASSERT(nc_test_calls("udp-read")==count+1 && !nc_test_calls("recvmmsg") && !nc_test_rx_available());
        for (unsigned i=0;i<count;++i) {
            NC_ASSERT(io->udp_rx.messages[i].msg_len==1 && !io->udp_rx.messages[i].msg_hdr.msg_flags &&
                !io->udp_rx.messages[i].msg_hdr.msg_controllen && !io->udp_rx.offset[i] &&
                io->udp_rx.reserved[i]==64 && io->udp_rx.start[i]==i*64 &&
                io->udp_rx.vectors[i].iov_base==io->udp_rx.data+i*64);
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && out_bytes[0]==bytes[i]);
            NC_ASSERT(from.port==s.endpoint.port && !memcmp(from.ipv4,s.endpoint.ipv4,4));
        }
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && nc_test_calls("udp-read")==count+1);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void cheap_read_full_then_short_batch_stops_at_first_eagain(void) {
    for (unsigned count=32;count<=35;count+=3) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
        uint8_t bytes[35],received[2]; nc_buf out={received,sizeof received,0}; nc_endpoint from;
        for (unsigned i=0;i<count;++i) { bytes[i]=(uint8_t)(i+1); nc_test_rx((nc_span){bytes+i,1},s.endpoint,0); }
        nc_udp_refill(io);
        NC_ASSERT(io->udp_rx_messages==count && io->udp_rx_max_batch==32 && io->udp_rx_batches==(count==32 ? 1u : 2u));
        NC_ASSERT(io->udp_rx_prefills==1 && io->udp_rx_max_prefill==count && nc_test_calls("udp-read")==count+1);
        for (unsigned i=0;i<count;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==bytes[i]);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && nc_test_calls("udp-read")==count+1);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void cheap_read_error_is_deferred_until_successful_records_are_consumed(void) {
    const int errors[]={EAGAIN,EINTR,EIO,ECONNREFUSED,EHOSTUNREACH,ENETUNREACH};
    for (unsigned successes=0;successes<=2;successes+=2) for (unsigned e=0;e<sizeof errors/sizeof errors[0];++e) {
        nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
        uint8_t bytes[3]={1,2,3},received[4]; nc_buf out={received,sizeof received,0}; nc_endpoint from;
        for (unsigned i=0;i<3;++i) nc_test_rx((nc_span){bytes+i,1},s.endpoint,0);
        nc_test_syscall_fail("read",errors[e],successes+1); nc_udp_refill(io);
        NC_ASSERT(io->udp_rx.count-io->udp_rx.next==successes && nc_test_rx_available()==3-successes &&
            nc_test_calls("udp-read")==successes+1 && io->udp_rx_messages==successes);
        bool icmp=errors[e]==ECONNREFUSED || errors[e]==EHOSTUNREACH || errors[e]==ENETUNREACH;
        NC_ASSERT(io->udp_rx_icmp_errors==(unsigned)icmp && !io->udp_icmp_errors);
        if (errors[e]==EIO) { nc_udp_refill(io); NC_ASSERT(nc_test_calls("udp-read")==successes+1); }
        for (unsigned i=0;i<successes;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==bytes[i]);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==(errors[e]==EIO ? NC_SYS : NC_AGAIN) && errno==errors[e] && !out.len);
        NC_ASSERT(nc_test_calls("udp-read")==successes+1);
        nc_test_syscall_fail(NULL,0,0);
        for (unsigned i=successes;i<3;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==bytes[i]);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void cheap_read_zero_datagrams_are_dropped_without_ending_the_batch(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
    uint8_t byte=7,received[4]; nc_buf out={received,sizeof received,0}; nc_endpoint from;
    nc_test_rx((nc_span){NULL,0},s.endpoint,0); nc_test_rx((nc_span){&byte,1},s.endpoint,0);
    nc_test_rx((nc_span){NULL,0},s.endpoint,0); nc_test_rx((nc_span){&byte,1},s.endpoint,0);
    nc_udp_refill(io);
    NC_ASSERT(io->udp_rx_messages==4 && io->udp_rx_max_batch==4 && nc_test_calls("udp-read")==5);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==byte);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_DROP && !out.len);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==byte);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && nc_test_calls("udp-read")==5);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cheap_read_full_record_ring_leaves_the_next_datagram_in_kernel(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
    uint8_t bytes[513],received[4]; nc_buf out={received,sizeof received,0}; nc_endpoint from;
    for (unsigned i=0;i<513;++i) { bytes[i]=(uint8_t)i; nc_test_rx((nc_span){bytes+i,1},s.endpoint,0); }
    nc_udp_refill(io);
    NC_ASSERT(io->udp_rx.count-io->udp_rx.next==512 && io->udp_rx_messages==512 && nc_test_rx_available()==1 &&
        nc_test_calls("udp-read")==512 && io->udp_rx.used==512*64 && io->udp_rx.used<=sizeof io->udp_rx.data);
    nc_udp_refill(io); NC_ASSERT(nc_test_calls("udp-read")==512);
    for (unsigned i=0;i<512;++i) NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && received[0]==bytes[i]);
    /* Free capacity is explicitly refilled before consuming a trailing soft status. */
    nc_udp_refill(io);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && received[0]==bytes[512] && !nc_test_rx_available());
    NC_ASSERT(io->udp_rx.used<=sizeof io->udp_rx.data);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cheap_read_full_byte_arena_reuses_only_released_windows(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
    static uint8_t bytes[NC_LINUX_WIRE_MAX],received[NC_LINUX_WIRE_MAX];
    nc_buf out={received,sizeof received,0}; nc_endpoint from;
    for (unsigned i=0;i<33;++i) { memset(bytes,(int)i+1,sizeof bytes); nc_test_rx((nc_span){bytes,sizeof bytes},s.endpoint,0); }
    nc_udp_refill(io);
    NC_ASSERT(io->udp_rx_messages==32 && io->udp_rx.used==sizeof io->udp_rx.data &&
        nc_test_calls("udp-read")==32 && nc_test_rx_available()==1);
    nc_udp_refill(io); NC_ASSERT(nc_test_calls("udp-read")==32);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==sizeof received && received[0]==1 && received[sizeof received-1]==1);
    nc_udp_refill(io); NC_ASSERT(nc_test_calls("udp-read")==33 && !nc_test_rx_available() && io->udp_rx.used==sizeof io->udp_rx.data);
    for (unsigned i=1;i<33;++i) {
        NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==sizeof received);
        for (size_t j=0;j<out.len;++j) NC_ASSERT(received[j]==i+1);
    }
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cheap_socket_has_no_gro_and_keeps_nonblocking_read_write_after_rebind(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
    uint8_t byte=9,received[4]; nc_buf out={received,sizeof received,0}; nc_endpoint from;
    int old=io->udp;
    nc_test_rx((nc_span){&byte,1},s.endpoint,0); nc_udp_refill(io);
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->udp!=old && io->udp_rx.next==io->udp_rx.count && !io->udp_rx.used);
    NC_ASSERT(!io->gro.configured && !io->gro.readback_ok && !io->gro.readback);
    unsigned sockets=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"socket") && r->arg==AF_INET) {
            ++sockets; NC_ASSERT((r->flags&SOCK_NONBLOCK) && (r->flags&SOCK_CLOEXEC));
        }
        if (!strcmp(r->name,"setsockopt") || !strcmp(r->name,"getsockopt"))
            NC_ASSERT(r->flags!=IPPROTO_UDP || r->arg!=UDP_GRO);
    }
    NC_ASSERT(sockets>=2 && nc_test_calls("connect")==2);
    nc_test_rx((nc_span){&byte,1},s.endpoint,0);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && received[0]==byte && !memcmp(&from,&s.endpoint,sizeof from));
    NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&byte,1})==NC_OK && nc_test_calls("udp-write")==1 && !nc_test_calls("send"));
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].fd==io->udp);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cheap_write_matches_peer_and_preserves_send_error_contract(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=cheap_open(&s);
    uint8_t bytes[3]={1,2,3}; nc_span wire={bytes,sizeof bytes};
    NC_ASSERT(nc_udp_send(io,s.endpoint,wire)==NC_OK && nc_test_calls("udp-write")==1 && !nc_test_calls("send"));
    const nc_test_call *r=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(r->len==wire.len && !memcmp(r->data,bytes,wire.len) && !memcmp(&r->endpoint,&s.endpoint,sizeof s.endpoint));
    nc_endpoint to=s.endpoint; ++to.port; NC_ASSERT(nc_udp_send(io,to,wire)==NC_OK && nc_test_calls("sendto")==1);
    to=s.endpoint; to.ipv4[3]^=1; NC_ASSERT(nc_udp_send(io,to,wire)==NC_OK && nc_test_calls("sendto")==2);
    nc_test_send_short(false); NC_ASSERT(nc_udp_send(io,s.endpoint,wire)==NC_SYS);
    const int errors[]={EAGAIN,EINTR,ECONNREFUSED,EHOSTUNREACH,ENETUNREACH,EIO};
    for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i) {
        nc_test_syscall_fail("write",errors[i],1);
        nc_status expected=errors[i]==EAGAIN || errors[i]==EINTR ? NC_AGAIN : errors[i]==EIO ? NC_SYS : NC_OK;
        NC_ASSERT(nc_udp_send(io,s.endpoint,wire)==expected);
    }
    NC_ASSERT(io->udp_icmp_errors==3 && !io->udp_rx_icmp_errors && !nc_test_calls("send"));
    nc_test_syscall_fail(NULL,0,0); io->udp_icmp_errors=UINT64_MAX;
    nc_test_syscall_fail("write",ECONNREFUSED,1); NC_ASSERT(nc_udp_send(io,s.endpoint,wire)==NC_OK && io->udp_icmp_errors==UINT64_MAX);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void default_connected_udp_keeps_send_recvmmsg_and_gro(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=true;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && !io->udp_syscall_cheap && io->gro.configured);
    uint8_t byte=1,received[2]; nc_buf out={received,sizeof received,0}; nc_endpoint from;
    NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&byte,1})==NC_OK);
    nc_test_rx((nc_span){&byte,1},s.endpoint,0);
    NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==byte);
    NC_ASSERT(nc_test_calls("send")==1 && nc_test_calls("recvmmsg")==1 &&
        !nc_test_calls("udp-read") && !nc_test_calls("udp-write"));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}

/* Connected UDP is opt-in at the kernel boundary; the default socket keeps
 * its existing setup and every datagram carries its explicit destination. */
static void udp_connect_default_keeps_syscall_sequence(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    const char *expected[]={"socket","setsockopt","setsockopt","getsockopt","setsockopt","getsockopt","bind","getsockname"};
    size_t start=SIZE_MAX;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"socket") && nc_test_journal[i].arg==AF_INET) { start=i;break; }
    NC_ASSERT(start!=SIZE_MAX && start+sizeof expected/sizeof expected[0]<=nc_test_journal_count);
    for (unsigned i=0;i<sizeof expected/sizeof expected[0];++i) NC_ASSERT(!strcmp(nc_test_journal[start+i].name,expected[i]));
    NC_ASSERT(!nc_test_calls("connect") && !nc_test_calls("send") && !nc_test_affinity_snapshot(NULL,0));
    uint8_t byte=7; NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&byte,1})==NC_OK);
    NC_ASSERT(!strcmp(nc_test_journal[nc_test_journal_count-1].name,"sendto"));
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && !nc_test_calls("connect"));
    for (size_t i=0;i<nc_test_journal_count;++i) NC_ASSERT(strcmp(nc_test_journal[i].name,"getsockopt") || nc_test_journal[i].arg!=SO_INCOMING_CPU);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void udp_connect_uses_configured_peer_and_reconnects_replacements(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=true;
    nc_endpoint endpoint=s.endpoint; nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    NC_ASSERT(io->udp_connect && nc_test_calls("connect")==1);
    size_t connection=SIZE_MAX;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"connect")) {
        connection=i; NC_ASSERT(!memcmp(&nc_test_journal[i].endpoint,&endpoint,sizeof endpoint));
    }
    NC_ASSERT(connection>0 && !strcmp(nc_test_journal[connection-1].name,"bind") &&
        !strcmp(nc_test_journal[connection+1].name,"getsockname"));
    /* The live socket owns its configuration snapshot. */
    s.endpoint=(nc_endpoint){{192,0,2,77},40001}; p.udp_connect=false;
    uint8_t bytes[3]={1,2,3}; nc_span data={bytes,sizeof bytes};
    NC_ASSERT(nc_udp_send(io,endpoint,data)==NC_OK && nc_test_calls("send")==1);
    const nc_test_call *call=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(call->flags==MSG_DONTWAIT && call->len==data.len && !memcmp(call->data,bytes,data.len));
    nc_endpoint alternate=endpoint; alternate.port++;
    NC_ASSERT(nc_udp_send(io,alternate,data)==NC_OK && nc_test_calls("sendto")==1);
    alternate=endpoint; alternate.ipv4[3]^=1;
    NC_ASSERT(nc_udp_send(io,alternate,data)==NC_OK && nc_test_calls("sendto")==2);
    int old=io->udp; uint64_t generation=io->generation;
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->udp!=old && io->generation==generation+1 && nc_test_calls("connect")==2);
    NC_ASSERT(nc_udp_send(io,endpoint,data)==NC_OK && nc_test_calls("send")==2);
    call=&nc_test_journal[nc_test_journal_count-1]; NC_ASSERT(call->fd==io->udp && !memcmp(&call->endpoint,&endpoint,sizeof endpoint));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void udp_connect_failure_preserves_previous_socket_and_unwinds_initial(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=true;
    nc_linux *io=NULL; nc_test_syscall_fail("connect",EHOSTUNREACH,1);
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds() && !nc_test_calls("open-tun"));
    nc_test_linux_reset(); NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    int old=io->udp; uint64_t generation=io->generation;
    size_t open_count=nc_test_open_fds(); nc_test_syscall_fail("connect",ENETUNREACH,1);
    NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp==old && io->generation==generation && nc_test_open_fds()==open_count);
    uint8_t byte=1; NC_ASSERT(nc_udp_send(io,s.endpoint,(nc_span){&byte,1})==NC_OK);
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].fd==old);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void udp_connect_icmp_errors_are_transient_only_when_enabled(void) {
    const int errors[]={ECONNREFUSED,EHOSTUNREACH,ENETUNREACH};
    for (unsigned connected=0;connected<2;++connected) for (unsigned i=0;i<3;++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=connected;
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        uint8_t byte=1,received[8]; nc_span data={&byte,1}; nc_buf out={received,sizeof received,0}; nc_endpoint from={0};
        nc_test_syscall_fail(connected ? "send" : "sendto",errors[i],1);
        NC_ASSERT(nc_udp_send(io,s.endpoint,data)==(connected ? NC_OK : NC_SYS));
        NC_ASSERT(io->udp_icmp_errors==connected && !io->udp_rx_icmp_errors);
        nc_test_syscall_fail("recvmmsg",errors[i],1);
        NC_ASSERT(nc_udp_receive(io,&out,&from)==(connected ? NC_AGAIN : NC_SYS));
        NC_ASSERT(io->udp_rx_icmp_errors==connected && !out.len);
        if (connected) {
            nc_test_rx(data,s.endpoint,0);
            NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_OK && out.len==1 && received[0]==byte);
            io->udp_icmp_errors=io->udp_rx_icmp_errors=UINT64_MAX;
            nc_test_syscall_fail("send",errors[i],1); NC_ASSERT(nc_udp_send(io,s.endpoint,data)==NC_OK && io->udp_icmp_errors==UINT64_MAX);
            nc_test_syscall_fail("recvmmsg",errors[i],1); NC_ASSERT(nc_udp_receive(io,&out,&from)==NC_AGAIN && io->udp_rx_icmp_errors==UINT64_MAX);
        }
        nc_test_syscall_fail(connected ? "send" : "sendto",EIO,1); NC_ASSERT(nc_udp_send(io,s.endpoint,data)==NC_SYS);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void udp_connect_icmp_receive_and_send_do_not_terminate_loop(void) {
    const int errors[]={ECONNREFUSED,EHOSTUNREACH,ENETUNREACH};
    for (unsigned receive=0;receive<2;++receive) for (unsigned i=0;i<3;++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=true;
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        nc_crypto *crypto=NULL; nc_engine *engine=NULL;
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        uint8_t byte=1; nc_test_rx((nc_span){&byte,1},s.endpoint,0);
        if (!receive) {
            uint8_t packet[24]; nc_test_ip4(packet,true);
            NC_ASSERT(nc_engine_enqueue(engine,(nc_span){packet,sizeof packet},(nc_time){1000,1700000000,0})==NC_OK);
        }
        nc_test_syscall_fail(receive ? "recvmmsg" : "send",errors[i],1);
        if (receive) nc_test_poll_fault(POLLERR);
        nc_test_poll_script(3,NULL); char log[NC_TEST_LOOP_LOG_CAP(8192)];
        NC_ASSERT(run_log(io,engine,log,sizeof log)==0);
        NC_ASSERT(diagnostic(log,"udp_icmp_errors")==1 && !strstr(log,"drop field=poll_fd"));
        NC_ASSERT(!io->pending && !io->udp_rx.count && !io->udp_rx.next);
        NC_ASSERT(nc_test_calls(receive ? "recvmmsg" : "send")>=(receive ? 2u : 1u) && nc_test_calls("connect")==1);
        nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *unreachable_io;
static unsigned unreachable_previous_sends;
static void udp_connect_unreachable_poll(unsigned number) {
    unsigned sends=nc_test_calls("send");
    NC_ASSERT(sends>=unreachable_previous_sends && sends-unreachable_previous_sends<=8);
    unreachable_previous_sends=sends;
    /* Inspect before loop-exit cancellation can hide a retained datagram. */
    NC_ASSERT(!unreachable_io->pending && !unreachable_io->writable && !unreachable_io->pending_len);
    if (number>=4) NC_ASSERT(sends==17);
}
static void udp_connect_persistent_enetunreach_consumes_each_datagram_once(void) {
    nc_test_linux_reset(); nc_crypto *crypto=NULL; NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings s; nc_wg_fixture fixture; nc_engine *engine=nc_test_established(crypto,&s,&fixture);
    nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.udp_connect=true};
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    uint8_t packet[24]; nc_test_ip4(packet,true);
    for (unsigned i=0;i<17;++i) NC_ASSERT(nc_engine_enqueue(engine,(nc_span){packet,sizeof packet},fixture.now)==NC_OK);
    unreachable_io=io; unreachable_previous_sends=0;
    nc_test_syscall_fail("send",ENETUNREACH,0); nc_test_poll_script(4,udp_connect_unreachable_poll);
    char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,engine,log,sizeof log)==0);
    NC_ASSERT(nc_test_calls("send")==17 && nc_test_calls("connect")==1 && !nc_test_calls("sendto"));
    NC_ASSERT(diagnostic(log,"udp_icmp_errors")==17 && !io->pending && !io->writable && !io->pending_len);
    NC_ASSERT(!strstr(log,"field=UDP_TX") && !strstr(log,"field=UDP_rebind"));
    nc_stats stats; nc_engine_stats(engine,&stats); NC_ASSERT(stats.tx==17 && !stats.queued);
    const nc_test_call *previous=NULL;
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"send")) {
        const nc_test_call *call=&nc_test_journal[i]; NC_ASSERT(call->len<=sizeof call->data);
        if (previous) NC_ASSERT(call->len!=previous->len || memcmp(call->data,previous->data,call->len));
        previous=call;
    }
    nc_test_syscall_fail(NULL,0,0); unreachable_io=NULL;
    nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cpu_affinity_auto_open_reads_original_mask_before_io(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
    p.udp_connect=p.cpu_affinity_auto=true; nc_test_affinity_config(15,0,UINT_MAX,0,0);
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    nc_test_affinity_call notes[2]; NC_ASSERT(nc_test_affinity_snapshot(notes,2)==1);
    NC_ASSERT(!strcmp(notes[0].name,"sched_getaffinity") && !notes[0].prior_syscalls && notes[0].mask_bytes==128);
    NC_ASSERT(io->cpu_affinity_auto && !io->cpu_affinity && !io->cpu_auto_disabled && !io->cpu_owner_active);
    NC_ASSERT(io->affinity_incoming_cpu==-1 && io->affinity_owner_cpu==-1 && io->affinity_writer_cpu==-1 && !io->affinity_auto_moves);
    for (unsigned cpu=0;cpu<4;++cpu) NC_ASSERT(nc_cpu_affinity_contains(&io->cpu_original,cpu));
    NC_ASSERT(nc_cpu_mask_has(&io->cpu_original,1023));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds() && nc_test_affinity_snapshot(notes,2)==1);
}
static void cpu_affinity_auto_mask_error_continues_once_without_pinning(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
    p.udp_connect=p.cpu_affinity_auto=true; nc_test_affinity_config(15,EPERM,UINT_MAX,0,0);
    nc_linux *io=NULL; char startup[NC_TEST_LOOP_LOG_CAP(2048)];
    NC_ASSERT(open_log(&s,&p,&io,startup,sizeof startup)==NC_OK && io->cpu_auto_disabled);
    const char *warning=strstr(startup,"warning field=cpu_affinity_auto");
    NC_ASSERT(warning && strstr(warning,"operation=get_mask errno=1 disabled=1") && !strstr(warning+1,"warning field=cpu_affinity_auto"));
    nc_crypto *crypto=NULL; nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    uint8_t byte=1; nc_test_rx((nc_span){&byte,1},s.endpoint,0); nc_test_poll_script(2,NULL);
    char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,engine,log,sizeof log)==0);
    NC_ASSERT(!strstr(log,"affinity_auto_disabled=1") && strstr(log,"affinity_incoming_cpu=-1 affinity_owner_cpu=-1 affinity_writer_cpu=-1"));
    NC_ASSERT(nc_test_affinity_snapshot(NULL,0)==1);
    for (size_t i=0;i<nc_test_journal_count;++i) NC_ASSERT(strcmp(nc_test_journal[i].name,"getsockopt") || nc_test_journal[i].arg!=SO_INCOMING_CPU);
    nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cpu_affinity_auto_rebind_resets_incoming_observations(void) {
    nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=p.cpu_affinity_auto=true;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    io->cpu_auto_checked=io->cpu_auto_collision=true; io->cpu_auto_check_ms=777;
    io->cpu_auto_rx_seen=2; io->udp_rx_messages=17; io->affinity_incoming_cpu=1;
    int old=io->udp; uint64_t generation=io->generation;
    nc_test_syscall_fail("connect",ENETUNREACH,1);
    NC_ASSERT(nc_udp_rebind(io)==NC_SYS && io->udp==old && io->generation==generation &&
        io->cpu_auto_checked && io->cpu_auto_collision && io->cpu_auto_rx_seen==2 && io->affinity_incoming_cpu==1);
    NC_ASSERT(nc_udp_rebind(io)==NC_OK && io->udp!=old && io->generation==generation+1);
    NC_ASSERT(!io->cpu_auto_checked && !io->cpu_auto_collision && io->cpu_auto_rx_seen==17 && io->affinity_incoming_cpu==-1);
    NC_ASSERT(nc_test_calls("connect")==3 && !io->cpu_auto_disabled);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void cpu_affinity_auto_live_writer_starts_and_pin_failure_falls_back(void) {
    for (unsigned failure=0;failure<3;++failure) {
        nc_test_linux_reset(); unsigned before=rx_resource_fd_count(),tasks=affinity_task_count();
        nc_settings s; nc_netplan p; settings(&s,&p); p.udp_connect=p.cpu_affinity_auto=true; p.tun_writer_mode=NC_TUN_WRITER_THREAD;
        nc_test_affinity_config(15,failure==2 ? EPERM : 0,failure==1 ? 2 : UINT_MAX,failure==1 ? EACCES : 0,0);
        nc_linux *io=NULL; char startup[NC_TEST_LOOP_LOG_CAP(2048)]; NC_ASSERT(open_log(&s,&p,&io,startup,sizeof startup)==NC_OK && io->tun_writer);
        int descriptors[2]; NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
        FILE *read_end=fdopen(descriptors[0],"r"),*write_end=fdopen(descriptors[1],"w"); NC_ASSERT(read_end && write_end);
        NC_ASSERT(dup2(descriptors[1],io->tun)==io->tun); FILE *tun=fdopen(io->tun,"w"); NC_ASSERT(tun);
        sigset_t shutdown,old; sigemptyset(&shutdown); sigaddset(&shutdown,SIGTERM); sigaddset(&shutdown,SIGINT);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&shutdown,&old));
        nc_crypto *crypto=NULL; nc_engine *engine=NULL; NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        int incoming=0; nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
        uint8_t byte=1; nc_test_rx((nc_span){&byte,1},s.endpoint,0); nc_test_poll_ready(POLLIN|POLLOUT,0); nc_test_poll_script(2,NULL);
        char log[NC_TEST_LOOP_LOG_CAP(8192)]; NC_ASSERT(run_log(io,engine,log,sizeof log)==0 && nc_tun_writer_joined(io->tun_writer));
        nc_test_affinity_call notes[12]; size_t count=nc_test_affinity_snapshot(notes,12); NC_ASSERT(count<=12);
        NC_ASSERT(!strcmp(notes[0].name,"sched_getaffinity") && !notes[0].prior_syscalls);
        NC_ASSERT(io->cpu_auto_disabled==(failure!=0));
        if (!failure) {
            NC_ASSERT(io->affinity_auto_moves==1 && strstr(log,"affinity_incoming_cpu=0 affinity_owner_cpu=1 affinity_writer_cpu=2"));
            NC_ASSERT(count==4 && !strcmp(notes[1].name,"sched_setaffinity_tid") && notes[1].tid==0 && notes[1].cpu==1);
            NC_ASSERT(!strcmp(notes[2].name,"sched_setaffinity_tid") && notes[2].tid>0 && notes[2].cpu==2);
        } else if (failure==1) {
            const char *warning=strstr(log,"io_diag affinity_auto_disabled=1");
            NC_ASSERT(warning && !strstr(warning+1,"io_diag affinity_auto_disabled=1"));
            NC_ASSERT(!io->cpu_owner_active && io->affinity_owner_cpu==-1 && io->affinity_writer_cpu==-1);
            NC_ASSERT(count>=5 && notes[2].tid>0 && notes[2].cpu==2 && notes[2].error==EACCES);
        } else NC_ASSERT(count==1 && strstr(startup,"operation=get_mask"));
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
        nc_engine_free(engine); nc_crypto_free(crypto); nc_linux_close(io);
        NC_ASSERT(!fclose(tun) && !fclose(write_end) && !fclose(read_end));
        NC_ASSERT(!nc_test_open_fds() && rx_resource_fd_count()==before); affinity_tasks_returned(tasks);
    }
}
static void tun_offload_netplan_rejects_other_writers_before_io(void) {
    for (unsigned mode=0;mode<=5;++mode) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        p.tun_writer_mode=(nc_tun_writer_mode)mode; p.tun_offload_tcp=true;
        bool allowed=mode==NC_TUN_WRITER_UDP_THREAD || mode==NC_TUN_WRITER_UDP_ADAPTIVE;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        allowed=false;
#endif
        NC_ASSERT(nc_netplan_validate(&s,&p)==(allowed ? NC_OK : NC_INVALID));
        if (!allowed) {
            nc_linux *io=(void *)1;
            NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count && !nc_test_open_fds());
        }
    }
}
static void tun_offload_default_preserves_plain_io_and_tun_calls(void) {
    nc_test_linux_reset(); nc_settings s; nc_linux *io=opened(&s);
    NC_ASSERT(!io->tun_offload_tcp);
    unsigned set=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (strcmp(r->name,"ioctl")) continue;
        NC_ASSERT(r->flags!=TUNSETVNETHDRSZ && r->flags!=TUNSETOFFLOAD);
        if (r->flags==TUNSETIFF) { ++set; NC_ASSERT(!(r->arg&IFF_VNET_HDR)); }
    }
    NC_ASSERT(set==1);
    uint8_t ip[24]; nc_test_ip4(ip,true); nc_test_tun_rx((nc_span){ip,sizeof ip});
    uint8_t output[65508]; nc_buf out={output,(size_t)s.mtu+1,0};
    NC_ASSERT(nc_tun_read(io,&out)==NC_OK && out.len==sizeof ip && !memcmp(output,ip,sizeof ip));
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].len==(size_t)s.mtu+1);
    NC_ASSERT(nc_tun_write(io,(nc_span){ip,sizeof ip})==NC_OK);
    const nc_test_call *written=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(!strcmp(written->name,"tun-write") && written->len==sizeof ip && !memcmp(written->data,ip,sizeof ip));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
static nc_linux *tun_offload_opened(uint16_t mtu,nc_tun_writer_mode mode) {
    nc_settings s; nc_netplan p; settings(&s,&p); s.mtu=mtu;
    p.tun_writer_mode=mode; p.tun_offload_tcp=true;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK && io && io->tun_offload_tcp && io->tun_writer);
    return io;
}
static void tun_offload_open_sets_only_vnet_header_size_after_setiff(void) {
    const nc_tun_writer_mode modes[]={NC_TUN_WRITER_UDP_THREAD,NC_TUN_WRITER_UDP_ADAPTIVE};
    for (unsigned m=0;m<sizeof modes/sizeof modes[0];++m) {
        nc_test_linux_reset(); nc_linux *io=tun_offload_opened(1280,modes[m]);
        unsigned sets=0,sizes=0; size_t set_index=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (strcmp(r->name,"ioctl")) continue;
            NC_ASSERT(r->flags!=TUNSETOFFLOAD);
            if (r->flags==TUNSETIFF) {
                ++sets; set_index=i;
                unsigned expected=IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL|IFF_VNET_HDR;
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
                expected|=IFF_NAPI;
#endif
                NC_ASSERT(r->fd==io->tun && (unsigned)r->arg==expected);
            }
            if (r->flags==TUNSETVNETHDRSZ) {
                ++sizes;
                NC_ASSERT(sets==1 && i==set_index+1 && r->fd==io->tun && r->arg==(int)sizeof(struct virtio_net_hdr));
            }
        }
        NC_ASSERT(sets==1 && sizes==1);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void tun_offload_ioctl_failures_are_explicit_and_do_not_fallback(void) {
    for (unsigned which=0;which<2;++which) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD; p.tun_offload_tcp=true;
        unsigned call=which+1;
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        ++call;
#endif
        nc_test_syscall_fail("ioctl",EOPNOTSUPP,call);
        nc_linux *io=(void *)1; char log[NC_TEST_LOOP_LOG_CAP(2048)];
        NC_ASSERT(open_log(&s,&p,&io,log,sizeof log)==NC_SYS && !io && !nc_test_open_fds());
        NC_ASSERT(strstr(log,which ? "field=TUN_VNET_HDR_size " : "field=TUN_VNET_HDR_set "));
        NC_ASSERT(nc_test_calls("ioctl")==call && !nc_test_calls("netlink"));
        unsigned sets=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];
            if (!strcmp(r->name,"ioctl")) {
                NC_ASSERT(r->flags!=TUNSETOFFLOAD);
                sets+=r->flags==TUNSETIFF;
            }
        }
        NC_ASSERT(sets==1);
    }
}
static void tun_offload_read_strips_header_with_exact_capacity_and_guards(void) {
    const uint16_t mtus[]={1280,1472,65507};
    for (unsigned m=0;m<sizeof mtus/sizeof mtus[0];++m) {
        nc_test_linux_reset(); nc_linux *io=tun_offload_opened(mtus[m],NC_TUN_WRITER_UDP_ADAPTIVE);
        uint8_t source[NC_LINUX_TUN_READ_MAX],output[NC_LINUX_TUN_READ_MAX+2];
        size_t header=sizeof(struct virtio_net_hdr),payload=mtus[m],limit=header+payload+1;
        memset(source,0,header);
        for (size_t i=0;i<payload;++i) source[header+i]=(uint8_t)(i%251+1);
        memset(output,0xa5,sizeof output); nc_test_tun_rx((nc_span){source,header+payload});
        nc_buf ip={output+1,limit-1,0}; unsigned reads=nc_test_calls("tun-read");
        NC_ASSERT(nc_tun_read(io,&ip)==NC_INVALID && !ip.len && nc_test_calls("tun-read")==reads);
        ip.cap=limit;
        NC_ASSERT(nc_tun_read(io,&ip)==NC_OK && ip.len==payload && !memcmp(ip.data,source+header,payload));
        NC_ASSERT(nc_test_journal[nc_test_journal_count-1].len==limit && !io->tun_vnet_unexpected);
        for (size_t i=0;i<header;++i) NC_ASSERT(ip.data[payload+i]==0);
        NC_ASSERT(output[0]==0xa5 && ip.data[payload+header]==0xa5 && output[sizeof output-1]==0xa5);
        NC_ASSERT(nc_tun_read(io,&ip)==NC_AGAIN && !ip.len && io->tun_read_again==1);
        nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
    }
}
static void tun_offload_unexpected_read_header_is_dropped_and_counted(void) {
    nc_test_linux_reset(); nc_linux *io=tun_offload_opened(1280,NC_TUN_WRITER_UDP_THREAD);
    uint8_t source[64]={0},output[1300]; size_t header=sizeof(struct virtio_net_hdr);
    const struct { uint8_t flags,type; size_t len; } cases[]={
        {0,VIRTIO_NET_HDR_GSO_TCPV4,34},{0,VIRTIO_NET_HDR_GSO_TCPV6,34},
        {0,VIRTIO_NET_HDR_GSO_UDP,34},{0,0x80,34},{0,0xff,34},
        {VIRTIO_NET_HDR_F_NEEDS_CSUM,VIRTIO_NET_HDR_GSO_NONE,34},
        {VIRTIO_NET_HDR_F_NEEDS_CSUM|VIRTIO_NET_HDR_F_DATA_VALID,VIRTIO_NET_HDR_GSO_NONE,34},
        {0,VIRTIO_NET_HDR_GSO_NONE,sizeof(struct virtio_net_hdr)-1},
        {0,VIRTIO_NET_HDR_GSO_NONE,sizeof(struct virtio_net_hdr)}
    };
    for (unsigned c=0;c<sizeof cases/sizeof cases[0];++c) {
        struct virtio_net_hdr vnet={.flags=cases[c].flags,.gso_type=cases[c].type};
        memcpy(source,&vnet,header); memset(output,0xa5,sizeof output);
        nc_test_tun_rx((nc_span){source,cases[c].len}); nc_buf ip={output,sizeof output,999};
        NC_ASSERT(nc_tun_read(io,&ip)==NC_DROP && !ip.len && io->tun_vnet_unexpected==c+1);
        clean_prefix_only(output,cases[c].len,sizeof output);
    }
    io->tun_vnet_unexpected=UINT64_MAX;
    struct virtio_net_hdr vnet={.flags=VIRTIO_NET_HDR_F_NEEDS_CSUM}; memcpy(source,&vnet,header);
    nc_test_tun_rx((nc_span){source,34}); nc_buf ip={output,sizeof output,0};
    NC_ASSERT(nc_tun_read(io,&ip)==NC_DROP && io->tun_vnet_unexpected==UINT64_MAX);
    /* DATA_VALID alone does not request partial checksum processing. */
    vnet=(struct virtio_net_hdr){.flags=VIRTIO_NET_HDR_F_DATA_VALID}; memcpy(source,&vnet,header);
    nc_test_tun_rx((nc_span){source,34});
    NC_ASSERT(nc_tun_read(io,&ip)==NC_OK && ip.len==34-header && !memcmp(ip.data,source+header,ip.len));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void tun_offload_oversized_read_wipes_raw_header_and_payload(void) {
    nc_test_linux_reset(); nc_linux *io=tun_offload_opened(1280,NC_TUN_WRITER_UDP_THREAD);
    uint8_t source[1400]={0},output[1400]; size_t limit=1281+sizeof(struct virtio_net_hdr);
    memset(source+sizeof(struct virtio_net_hdr),0x5a,sizeof source-sizeof(struct virtio_net_hdr));
    memset(output,0xa5,sizeof output); nc_test_tun_rx((nc_span){source,sizeof source});
    nc_buf ip={output,sizeof output,123};
    NC_ASSERT(nc_tun_read(io,&ip)==NC_DROP && !ip.len && !io->tun_vnet_unexpected);
    clean_prefix_only(output,limit,sizeof output);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void tun_offload_inline_singleton_has_zero_header_and_atomic_status(void) {
    nc_test_linux_reset(); nc_linux *io=tun_offload_opened(1280,NC_TUN_WRITER_UDP_ADAPTIVE);
    uint8_t source[1280]; for (size_t i=0;i<sizeof source;++i) source[i]=(uint8_t)(i%251+1);
    const nc_status expected[]={NC_OK,NC_AGAIN,NC_SYS};
    for (unsigned c=0;c<3;++c) {
        memset(io->tun_vnet_write,0xa5,sizeof io->tun_vnet_write);
        if (c==1) nc_test_syscall_fail("write",EAGAIN,1);
        else nc_test_syscall_fail(NULL,0,0);
        if (c==2) nc_test_send_short(true);
        NC_ASSERT(nc_tun_write(io,(nc_span){source,sizeof source})==expected[c]);
        const nc_test_call *write=&nc_test_journal[nc_test_journal_count-1];
        NC_ASSERT(!strcmp(write->name,"tun-write") && write->len==sizeof(struct virtio_net_hdr)+sizeof source);
        for (size_t i=0;i<sizeof(struct virtio_net_hdr);++i) NC_ASSERT(write->data[i]==0);
        NC_ASSERT(!memcmp(write->data+sizeof(struct virtio_net_hdr),source,sizeof source));
        clean_prefix_only(io->tun_vnet_write,write->len,sizeof io->tun_vnet_write);
        for (size_t i=0;i<sizeof source;++i) NC_ASSERT(source[i]==(uint8_t)(i%251+1));
    }
    NC_ASSERT(io->tun_write_again==1 && !io->tun_gso_writes && !io->tun_gso_segments);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}
static void tun_offload_tcp4_loop_selects_worker_and_adaptive_512_boundary(void) {
    hybrid_offload_tcp=true; hybrid_ipv6=false;
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_THREAD,513,6,0,false,false,false);
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,511,6,0,false,false,false);
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,512,6,0,false,false,false);
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,513,6,0,false,false,false);
    hybrid_offload_tcp=false;
}
static void tun_offload_tcp6_loop_selects_worker_and_adaptive_512_boundary(void) {
    hybrid_offload_tcp=hybrid_ipv6=true;
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_THREAD,513,6,0,false,false,false);
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,511,6,0,false,false,false);
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,512,6,0,false,false,false);
    hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,513,6,0,false,false,false);
    hybrid_offload_tcp=hybrid_ipv6=false;
}
static void tun_offload_adaptive_tcp4_tcp6_busy_writer_keeps_small_fifo(void) {
    hybrid_offload_tcp=true;
    for (unsigned family=0;family<2;++family) {
        hybrid_ipv6=family!=0;
        hybrid_delivery_probe_mode(NC_TUN_WRITER_UDP_ADAPTIVE,512,6,0,false,true,false);
        /* The blocked native writer owns 513 before 512 is authenticated.
         * Draining it proves both zero vnet headers and exact FIFO IP bytes. */
        adaptive_stream_probe(false);
    }
    hybrid_offload_tcp=hybrid_ipv6=false;
}
#endif

/* The worker boundaries are immutable and independent of the owner's syscall
 * journal. A real borrowed fd plus real STOP eventfd exercises join/rebind;
 * no packet can escape to a network from these hooks. */
#undef sendto
#undef poll
#include <stdatomic.h>
typedef struct { atomic_int fd,once_error;atomic_uint attempts;bool accept;
    size_t lengths[64];nc_endpoint destinations[64]; } sender_loop_probe;
static ssize_t sender_loop_again(void *context,int fd,const void *data,size_t len,int flags,
        const struct sockaddr *to,socklen_t size) {
    (void)data;(void)flags;
    sender_loop_probe *p=context;
    unsigned n=atomic_load_explicit(&p->attempts,memory_order_relaxed);
    if (p->accept) {
        NC_ASSERT(n<64 && size==sizeof(struct sockaddr_in));
        const struct sockaddr_in *a=(const void *)to;p->lengths[n]=len;
        p->destinations[n].port=ntohs(a->sin_port);memcpy(p->destinations[n].ipv4,&a->sin_addr,4);
    }
    atomic_store_explicit(&p->fd,fd,memory_order_release);
    atomic_fetch_add_explicit(&p->attempts,1,memory_order_release);
    int error=atomic_exchange_explicit(&p->once_error,0,memory_order_acq_rel);
    if (error) {errno=error;return -1;}
    if (p->accept) return (ssize_t)len;
    errno=EAGAIN;return -1;
}
static int sender_loop_wait(void *context,struct pollfd *fds,nfds_t count,int timeout) {
    (void)context;
    NC_ASSERT(count==1 || count==2);
    if (count==2) fds[1].revents=0;
    return (int)syscall(SYS_poll,fds,1,timeout<20 ? timeout : 20);
}
static void sender_loop_create(nc_linux *io,sender_loop_probe *p) {
    memset(p,0,sizeof *p);atomic_init(&p->fd,-1);atomic_init(&p->once_error,0);atomic_init(&p->attempts,0);
    NC_ASSERT(!nc_udp_sender_create(false,&io->udp_sender));
    io->udp_sender_mode=NC_UDP_SENDER_THREAD;
    nc_udp_sender_test_hooks hooks={.context=p,.sendto=sender_loop_again,.poll=sender_loop_wait};
    NC_ASSERT(!nc_udp_sender_test_configure(io->udp_sender,&hooks));
    NC_ASSERT(!nc_udp_sender_start(io->udp_sender,io->udp,false,(nc_endpoint){0}));
}
static void sender_loop_publish(nc_udp_sender *w,unsigned number) {
    nc_buf wire={0};NC_ASSERT(!nc_udp_sender_acquire(w,&wire));
    wire.data[0]=(uint8_t)number;
    NC_ASSERT(!nc_udp_sender_publish(w,1,nc_test_source,NC_TRANSPORT));
}
static void sender_loop_block_signals(sigset_t *old) {
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGINT);sigaddset(&set,SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&set,old));
}
static void sender_full_ring_does_not_call_next_or_consume_nonce(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings s;nc_linux *io=opened(&s);sender_loop_probe probe;sigset_t old;
    sender_loop_block_signals(&old);sender_loop_create(io,&probe);
    nc_crypto *c=NULL;NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture f;nc_engine *e=nc_test_established(c,&s,&f),*reference=NULL;
    NC_ASSERT(nc_engine_new(c,&s,f.now,&reference)==NC_OK && nc_test_engine_load(reference,&f)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,sizeof ip},f.now)==NC_OK);
    NC_ASSERT(nc_engine_enqueue(reference,(nc_span){ip,sizeof ip},f.now)==NC_OK);
    nc_engine_tick(e,f.now);nc_engine_tick(reference,f.now);
    NC_ASSERT(nc_test_engine_same_state(e,reference));
    for (unsigned i=0;i<NC_UDP_SENDER_CAPACITY;++i) sender_loop_publish(io->udp_sender,i);
    NC_ASSERT(nc_udp_sender_full(io->udp_sender));bool immediate=true;
    NC_ASSERT(nc_test_linux_transmit(io,e,f.now,&immediate)==NC_OK && !immediate);
    /* Full equality includes WG send_counter, queue bytes, scheduler budget
     * and pending output, so a hidden next call cannot pass this assertion. */
    NC_ASSERT(nc_test_engine_same_state(e,reference));
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));nc_udp_sender_stats stats;
    NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats));
    NC_ASSERT(stats.queue_full==1 && stats.cancelled==64 && !stats.packets);
    NC_ASSERT(nc_udp_sender_test_erased(io->udp_sender));
    NC_ASSERT(!nc_udp_sender_start(io->udp_sender,io->udp,false,(nc_endpoint){0}));
    NC_ASSERT(nc_test_linux_transmit(io,e,f.now,&immediate)==NC_OK);
    nc_stats engine;nc_engine_stats(e,&engine);NC_ASSERT(engine.tx==1 && engine.queued==0);
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));
    NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats) && !stats.packets && stats.cancelled==65);
    nc_engine_free(e);nc_engine_free(reference);nc_crypto_free(c);nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void sender_rebind_joins_and_wipes_before_fd_recycling(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings s;nc_linux *io=opened(&s);sender_loop_probe probe;sigset_t old;
    sender_loop_block_signals(&old);sender_loop_create(io,&probe);
    for (unsigned i=0;i<NC_UDP_SENDER_CAPACITY;++i) sender_loop_publish(io->udp_sender,i);
    NC_ASSERT(!nc_udp_sender_kick(io->udp_sender));
    for (unsigned generation=1;generation<=3;++generation) {
        int previous=io->udp;NC_ASSERT(nc_udp_rebind(io)==NC_OK);
        NC_ASSERT(io->generation==generation && io->udp!=previous &&
            !nc_udp_sender_joined(io->udp_sender) && !nc_udp_sender_full(io->udp_sender));
        NC_ASSERT(fcntl(previous,F_GETFL)==-1 && errno==EBADF);
        /* Recycle precisely the retired numeric descriptor as foreign state.
         * The current worker must report only the explicit replacement fd. */
        int foreign=fcntl(io->udp,F_DUPFD_CLOEXEC,previous);NC_ASSERT(foreign==previous);
        unsigned attempts=atomic_load_explicit(&probe.attempts,memory_order_acquire);
        sender_loop_publish(io->udp_sender,generation);NC_ASSERT(!nc_udp_sender_kick(io->udp_sender));
        struct timespec pause={.tv_nsec=1000000};
        for (unsigned n=0;n<1000 && atomic_load_explicit(&probe.attempts,memory_order_acquire)==attempts;++n)
            NC_ASSERT(!nanosleep(&pause,NULL));
        NC_ASSERT(atomic_load_explicit(&probe.attempts,memory_order_acquire)>attempts &&
            atomic_load_explicit(&probe.fd,memory_order_acquire)==io->udp);
        NC_ASSERT(!syscall(SYS_close,foreign));
    }
    int last=io->udp;nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds() && fcntl(last,F_GETFL)==-1 && errno==EBADF);
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
}

static void sender_worker_error_reaches_owner_and_rebinds(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings s;nc_linux *io=opened(&s);sender_loop_probe probe;sigset_t old;
    sender_loop_block_signals(&old);sender_loop_create(io,&probe);
    nc_crypto *c=NULL;nc_engine *e=NULL;NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={1000,1700000000,0};NC_ASSERT(nc_engine_new(c,&s,now,&e)==NC_OK);io->engine=e;
    atomic_store(&probe.once_error,EBADF);sender_loop_publish(io->udp_sender,1);
    NC_ASSERT(!nc_udp_sender_kick(io->udp_sender));
    struct pollfd ready={nc_udp_sender_ready_fd(io->udp_sender),POLLIN,0};
    NC_ASSERT(syscall(SYS_poll,&ready,1,1000)>0 && nc_udp_sender_error(io->udp_sender)==EBADF);
    int retired=io->udp;bool immediate=true;
    NC_ASSERT(nc_test_linux_transmit(io,e,now,&immediate)==NC_OK && !immediate);
    NC_ASSERT(io->generation==1 && io->drops==1 && io->udp!=retired &&
        !nc_udp_sender_joined(io->udp_sender) && !nc_udp_sender_error(io->udp_sender));
    NC_ASSERT(fcntl(retired,F_GETFL)==-1 && errno==EBADF);
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));nc_udp_sender_stats stats;
    NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats) && stats.errors==1 && stats.cancelled==1 && !stats.packets);
    io->engine=NULL;nc_engine_free(e);nc_crypto_free(c);nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void sender_engine_junk_handshake_and_cookie_keep_fifo_destination(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings s;nc_linux *io=opened(&s);sender_loop_probe probe;sigset_t old;
    sender_loop_block_signals(&old);sender_loop_create(io,&probe);probe.accept=true;
    s.jc=2;s.jmin=s.jmax=4;nc_crypto *c=NULL;nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK);nc_time now={1000,1700000000,0};
    NC_ASSERT(nc_engine_new(c,&s,now,&e)==NC_OK);uint8_t ip[24];nc_test_ip4(ip,true);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,sizeof ip},now)==NC_OK);nc_engine_tick(e,now);
    bool immediate=false;NC_ASSERT(nc_test_linux_transmit(io,e,now,&immediate)==NC_OK);
    struct timespec pause={.tv_nsec=1000000};
    for (unsigned n=0;n<1000 && atomic_load_explicit(&probe.attempts,memory_order_acquire)<3;++n)
        NC_ASSERT(!nanosleep(&pause,NULL));
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));
    NC_ASSERT(atomic_load(&probe.attempts)==3 && probe.lengths[0]==4 && probe.lengths[1]==4 && probe.lengths[2]==148);
    for (unsigned n=0;n<3;++n) NC_ASSERT(!memcmp(&probe.destinations[n],&s.endpoint,sizeof s.endpoint));
    nc_engine_free(e);nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());

    nc_test_linux_reset();nc_test_sender_sockets(true);io=opened(&s);sender_loop_create(io,&probe);probe.accept=true;
    nc_settings sa,sb;nc_engine *a=NULL,*b=NULL;nc_test_pair(c,&sa,&sb,&a,&b,now);
    uint8_t bytes[1600],plain[1600],bad[3]={0};nc_buf wire={bytes,sizeof bytes,0},out={plain,sizeof plain,0};nc_kind kind=0;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){ip,sizeof ip},now)==NC_OK && nc_engine_next(a,now,&wire,&kind)==NC_OK && kind==NC_INIT);
    nc_engine_sent(a,NC_OK,now);nc_rx_result result;
    nc_endpoint challenger={{198,51,100,8},2222},later={{203,0,113,99},3333};
    for (unsigned n=0;n<32;++n) NC_ASSERT(nc_engine_receive(b,(nc_span){bad,sizeof bad},later,now,&out,&result)!=NC_OK);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},challenger,now,&out,&result)==NC_AGAIN);
    io->cookie_associated=true;io->cookie_to=challenger;
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},later,now,&out,&result)!=NC_OK);
    NC_ASSERT(nc_test_linux_transmit(io,b,now,&immediate)==NC_OK && !io->cookie_associated);
    for (unsigned n=0;n<1000 && !atomic_load_explicit(&probe.attempts,memory_order_acquire);++n)
        NC_ASSERT(!nanosleep(&pause,NULL));
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));
    NC_ASSERT(atomic_load(&probe.attempts)==1 && probe.lengths[0]==64 &&
        !memcmp(&probe.destinations[0],&challenger,sizeof challenger));
    nc_stats stats;nc_engine_stats(b,&stats);NC_ASSERT(!memcmp(&stats.endpoint,&sb.endpoint,sizeof sb.endpoint));
    nc_engine_free(a);nc_engine_free(b);nc_crypto_free(c);nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
/* Exercise the owner's unchanged packet fixtures through the optional wait
 * backend. Existing cases retain their default plans and assertions. */
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
static void loop_wait_epoll_preserves_authenticated_receive_and_send(void) {
    parity_epoll=true;
    authenticated_transport_writes_exact_ip_and_atomic_endpoint();
    parity_epoll=false;
    NC_ASSERT(nc_test_calls("epoll_create1")==1 && nc_test_calls("epoll_wait")>0 &&
        nc_test_calls("epoll_ctl")>=3);
}
static void loop_wait_poll_default_and_epoll_sigterm_close_resources(void) {
    for (unsigned epoll=0;epoll<2;++epoll) {
        nc_test_linux_reset();nc_settings s;nc_netplan p;settings(&s,&p);
        p.loop_wait_mode=epoll ? NC_LOOP_WAIT_EPOLL : NC_LOOP_WAIT_POLL;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        size_t before=nc_test_open_fds();nc_crypto *c=NULL;nc_engine *e=NULL;
        NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
        nc_test_poll_script(0,NULL);char log[NC_TEST_LOOP_LOG_CAP(16384)];
        NC_ASSERT(run_log(io,e,log,sizeof log)==0 && io->signal==-1 && nc_test_open_fds()==before);
        NC_ASSERT(diagnostic(log,"loop_wait_epoll")==epoll && diagnostic(log,"loop_epoll_errors")==0);
        NC_ASSERT((nc_test_calls("epoll_create1")!=0)==(epoll!=0) &&
            (nc_test_calls("epoll_wait")!=0)==(epoll!=0) &&
            (nc_test_calls("epoll_ctl")!=0)==(epoll!=0));
        NC_ASSERT((diagnostic(log,"loop_epoll_ctl")!=0)==(epoll!=0));
        nc_engine_free(e);nc_crypto_free(c);nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
static void loop_wait_epoll_startup_and_wait_errors_close_resources(void) {
    const char *failures[]={"epoll_create1","clock_gettime","epoll_ctl","epoll_wait"};
    for (unsigned i=0;i<sizeof failures/sizeof failures[0];++i) {
        nc_test_linux_reset();nc_settings s;nc_netplan p;settings(&s,&p);p.loop_wait_mode=NC_LOOP_WAIT_EPOLL;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);size_t before=nc_test_open_fds();
        nc_crypto *c=NULL;nc_engine *e=NULL;NC_ASSERT(nc_crypto_new(&c)==NC_OK &&
            nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
        nc_test_syscall_fail(failures[i],EIO,1);nc_test_poll_script(0,NULL);
        char log[NC_TEST_LOOP_LOG_CAP(16384)];NC_ASSERT(run_log(io,e,log,sizeof log)==1);
        NC_ASSERT(io->signal==-1 && nc_test_open_fds()==before && nc_test_calls("epoll_create1")==1);
        NC_ASSERT(diagnostic(log,"loop_epoll_errors")==(!strcmp(failures[i],"clock_gettime") ? 0u : 1u));
        nc_test_syscall_fail(NULL,0,0);nc_engine_free(e);nc_crypto_free(c);nc_linux_close(io);
        NC_ASSERT(!nc_test_open_fds());
    }
}
static nc_linux *loop_rebind_io;
static int loop_rebind_fd;
static void loop_wait_recycle_hook(unsigned turn) {
    if (turn!=2) return;
    loop_rebind_fd=loop_rebind_io->udp;uint64_t generation=loop_rebind_io->generation;
    /* Rebind opens its replacement first. Two atomic replacements between
     * waits recycle the original number without violating that ownership. */
    NC_ASSERT(nc_udp_rebind(loop_rebind_io)==NC_OK && loop_rebind_io->udp!=loop_rebind_fd);
    NC_ASSERT(nc_udp_rebind(loop_rebind_io)==NC_OK && loop_rebind_io->udp==loop_rebind_fd &&
        loop_rebind_io->generation==generation+2);
    uint8_t bad[64]={4};nc_test_rx((nc_span){bad,sizeof bad},nc_test_source,0);
}
static void loop_wait_rebind_same_numeric_fd_preserves_receive_events(void) {
    nc_test_linux_reset();nc_settings s;nc_netplan p;settings(&s,&p);p.loop_wait_mode=NC_LOOP_WAIT_EPOLL;
    NC_ASSERT(nc_linux_open(&s,&p,&loop_rebind_io)==NC_OK);
    nc_crypto *c=NULL;nc_engine *e=NULL;NC_ASSERT(nc_crypto_new(&c)==NC_OK &&
        nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    loop_rebind_fd=-1;nc_test_poll_script(4,loop_wait_recycle_hook);
    NC_ASSERT(nc_linux_run(loop_rebind_io,e)==0 && loop_rebind_fd>=0 && loop_rebind_io->generation==2);
    NC_ASSERT(loop_rebind_io->udp==loop_rebind_fd && loop_rebind_io->udp_rx_messages==1 &&
        loop_rebind_io->engine_rx_rejects==1 && !nc_test_rx_available());
    nc_engine_free(e);nc_crypto_free(c);nc_linux_close(loop_rebind_io);loop_rebind_io=NULL;
    NC_ASSERT(!nc_test_open_fds());
}
static nc_linux *loop_sender_io;
static sender_loop_probe *loop_sender_probe;
static void loop_wait_sender_recover_hook(unsigned turn) {
    if (turn>3) return;
    NC_ASSERT(loop_sender_io->generation==turn-1);
    if (turn<3) atomic_store(&loop_sender_probe->once_error,EBADF);
    sender_loop_publish(loop_sender_io->udp_sender,turn);
    NC_ASSERT(!nc_udp_sender_kick(loop_sender_io->udp_sender));
    if (turn<3) {
        struct pollfd ready={nc_udp_sender_ready_fd(loop_sender_io->udp_sender),POLLIN,0};
        NC_ASSERT(syscall(SYS_poll,&ready,1,1000)>0 &&
            nc_udp_sender_error(loop_sender_io->udp_sender)==EBADF);
    } else {
        struct timespec pause={.tv_nsec=1000000};
        for (unsigned n=0;n<1000 && atomic_load_explicit(&loop_sender_probe->attempts,memory_order_acquire)<3;++n)
            NC_ASSERT(!nanosleep(&pause,NULL));
        NC_ASSERT(atomic_load_explicit(&loop_sender_probe->attempts,memory_order_acquire)==3 &&
            atomic_load_explicit(&loop_sender_probe->fd,memory_order_acquire)==loop_sender_io->udp);
        uint8_t bad[64]={4};nc_test_rx((nc_span){bad,sizeof bad},nc_test_source,0);
    }
}
static void loop_wait_sender_recover_keeps_ready_and_udp_events(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);nc_settings s;nc_netplan p;settings(&s,&p);
    p.loop_wait_mode=NC_LOOP_WAIT_EPOLL;NC_ASSERT(nc_linux_open(&s,&p,&loop_sender_io)==NC_OK);
    sender_loop_probe probe={0};atomic_init(&probe.fd,-1);atomic_init(&probe.once_error,0);
    atomic_init(&probe.attempts,0);probe.accept=true;loop_sender_probe=&probe;
    NC_ASSERT(!nc_udp_sender_create(false,&loop_sender_io->udp_sender));loop_sender_io->udp_sender_mode=NC_UDP_SENDER_THREAD;
    nc_udp_sender_test_hooks hooks={.context=&probe,.sendto=sender_loop_again,.poll=sender_loop_wait};
    NC_ASSERT(!nc_udp_sender_test_configure(loop_sender_io->udp_sender,&hooks));
    sigset_t old;sender_loop_block_signals(&old);nc_crypto *c=NULL;nc_engine *e=NULL;
    NC_ASSERT(nc_crypto_new(&c)==NC_OK && nc_engine_new(c,&s,(nc_time){1000,1700000000,0},&e)==NC_OK);
    nc_test_poll_script(4,loop_wait_sender_recover_hook);
    NC_ASSERT(nc_linux_run(loop_sender_io,e)==0 && loop_sender_io->generation==2 && loop_sender_io->drops==2);
    /* Rebind also starts an engine handshake. Its final queued INIT may be
     * sent or cancelled at STOP; the first three manual sends stay exact. */
    nc_udp_sender_stats stats;NC_ASSERT(!nc_udp_sender_statistics(loop_sender_io->udp_sender,&stats) &&
        stats.errors==2 && stats.packets>=1 && stats.cancelled>=2);
    NC_ASSERT(atomic_load_explicit(&probe.attempts,memory_order_acquire)==stats.packets+2);
    for (unsigned i=0;i<3;++i) NC_ASSERT(probe.lengths[i]==1 &&
        !memcmp(&probe.destinations[i],&nc_test_source,sizeof nc_test_source));
    NC_ASSERT(loop_sender_io->udp_rx_messages==1 && loop_sender_io->engine_rx_rejects==1);
    nc_engine_free(e);nc_crypto_free(c);nc_linux_close(loop_sender_io);loop_sender_io=NULL;loop_sender_probe=NULL;
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
#endif
/* Observe the real stdout fd at the next poll, before the test can flush it.
 * Fixed protocol times exercise both boundaries without waiting 120 seconds. */
static FILE *status_capture;
static bool status_enabled;
static void status_poll(unsigned turn) {
    if (turn==3) NC_ASSERT(ftell(status_capture)>0 || !status_enabled);
    if (turn==4) {
        NC_ASSERT(nc_test_journal_count);
        NC_ASSERT(nc_test_journal[nc_test_journal_count-1].arg==(status_enabled ? 1 : 1000));
    }
    if (turn<=4) {
        const uint64_t target[]={60000,61000,120999,121000};
        int timeout=nc_test_journal[nc_test_journal_count-1].arg;
        uint64_t advance=timeout>0 ? (unsigned)timeout : 1;
        nc_test_clock((nc_time){target[turn-1]-advance,1700000000,0});
    }
}
static void status_interval_reports_real_engine_values_and_flushes(void) {
    unsigned disabled_clocks=0;
    for (unsigned mode=0;mode<5;++mode) {
        nc_test_linux_reset(); nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        if (mode>=3) {
            nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
        } else a=nc_test_empty(c,&sa,now);
        a->stats.handshakes=7; a->stats.rekeys=3; a->stats.tx=11; a->stats.rx=9;
        a->stats.tx_bytes=2048; a->stats.rx_bytes=1024; a->stats.drops=5;
        a->stats.handshake_seen=mode>=3; a->stats.handshake_ms=1000;
        a->active=a->gate=mode==2 || mode==4;
        a->start_due=a->retry_due=a->work_due=a->response_due=a->new_due=NC_NEVER;
        a->keepalive_due=a->persistent_due=NC_NEVER; a->want_keepalive=false;
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
            .router_gateway4={4,{172,31,32,1}},.status_interval=mode ? 60 : 0};
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open(&sa,&p,&io)==NC_OK);
        NC_ASSERT(io->status_interval==p.status_interval);
        status_capture=tmpfile(); FILE *saved=fdopen(dup(STDOUT_FILENO),"w");
        NC_ASSERT(status_capture && saved && fflush(stdout)==0);
        NC_ASSERT(dup2(fileno(status_capture),STDOUT_FILENO)>=0);
        status_enabled=mode!=0; nc_test_poll_script(4,status_poll);
        char diagnostic_log[NC_TEST_LOOP_LOG_CAP(16384)];
        NC_ASSERT(run_log(io,a,diagnostic_log,sizeof diagnostic_log)==0);
        NC_ASSERT(fflush(stdout)==0 && dup2(fileno(saved),STDOUT_FILENO)>=0 && fclose(saved)==0);
        char log[1024]; rewind(status_capture); size_t n=fread(log,1,sizeof log-1,status_capture); log[n]=0;
        NC_ASSERT(!ferror(status_capture) && feof(status_capture) && fclose(status_capture)==0); status_capture=NULL;
        unsigned clocks=clock_calls(CLOCK_MONOTONIC);
        if (!mode) { disabled_clocks=clocks; NC_ASSERT(!n); }
        else {
            NC_ASSERT(clocks==disabled_clocks);
            const char *state=mode==2 ? "handshaking" : mode>=3 ? "established" : "idle";
            char expected[1024];
            int length=snprintf(expected,sizeof expected,
                "status uptime_s=60 state=%s handshake_age_s=%s handshakes=7 rekeys=3 rx_bytes=1024 tx_bytes=2048 rx_packets=9 tx_packets=11 drops=5\n"
                "status uptime_s=120 state=%s handshake_age_s=%s handshakes=7 rekeys=3 rx_bytes=1024 tx_bytes=2048 rx_packets=9 tx_packets=11 drops=5\n",
                state,mode>=3 ? "60" : "-1",state,mode>=3 ? "120" : "-1");
            NC_ASSERT(length>0 && (size_t)length<sizeof expected && !strcmp(log,expected));
            NC_ASSERT(!strstr(log,"127.") && !strstr(log,"51820") && !strstr(log,"key=") && !strstr(log,"endpoint"));
        }
        NC_ASSERT(strstr(diagnostic_log," tx=11 rx=9 drops=5 handshakes=7 rekeys=3 queued=0\n"));
        nc_linux_close(io); nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void status_interval_netplan_rejects_outside_range_before_io(void) {
    const unsigned values[]={1,59,86401,UINT32_MAX};
    for (size_t i=0;i<sizeof values/sizeof values[0];++i) {
        nc_test_linux_reset(); nc_settings s; nc_netplan p; settings(&s,&p);
        p.status_interval=values[i]; nc_linux *io=NULL;
        NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_INVALID && !io && !nc_test_journal_count);
    }
}
const nc_test_case nc_io_tests[]={
    {"io","status_interval_reports_real_engine_values_and_flushes",status_interval_reports_real_engine_values_and_flushes},
    {"io","status_interval_netplan_rejects_outside_range_before_io",status_interval_netplan_rejects_outside_range_before_io},
    {"io","cheap_read_datagrams_keep_bytes_endpoint_and_empty_control",cheap_read_datagrams_keep_bytes_endpoint_and_empty_control},
    {"io","cheap_read_full_then_short_batch_stops_at_first_eagain",cheap_read_full_then_short_batch_stops_at_first_eagain},
    {"io","cheap_read_error_is_deferred_until_successful_records_are_consumed",cheap_read_error_is_deferred_until_successful_records_are_consumed},
    {"io","cheap_read_zero_datagrams_are_dropped_without_ending_the_batch",cheap_read_zero_datagrams_are_dropped_without_ending_the_batch},
    {"io","cheap_read_full_record_ring_leaves_the_next_datagram_in_kernel",cheap_read_full_record_ring_leaves_the_next_datagram_in_kernel},
    {"io","cheap_read_full_byte_arena_reuses_only_released_windows",cheap_read_full_byte_arena_reuses_only_released_windows},
    {"io","cheap_socket_has_no_gro_and_keeps_nonblocking_read_write_after_rebind",cheap_socket_has_no_gro_and_keeps_nonblocking_read_write_after_rebind},
    {"io","cheap_write_matches_peer_and_preserves_send_error_contract",cheap_write_matches_peer_and_preserves_send_error_contract},
    {"io","default_connected_udp_keeps_send_recvmmsg_and_gro",default_connected_udp_keeps_send_recvmmsg_and_gro},
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"io","loop_wait_epoll_preserves_authenticated_receive_and_send",loop_wait_epoll_preserves_authenticated_receive_and_send},
    {"io","loop_wait_poll_default_and_epoll_sigterm_close_resources",loop_wait_poll_default_and_epoll_sigterm_close_resources},
    {"io","loop_wait_epoll_startup_and_wait_errors_close_resources",loop_wait_epoll_startup_and_wait_errors_close_resources},
    {"io","loop_wait_rebind_same_numeric_fd_preserves_receive_events",loop_wait_rebind_same_numeric_fd_preserves_receive_events},
    {"io","loop_wait_sender_recover_keeps_ready_and_udp_events",loop_wait_sender_recover_keeps_ready_and_udp_events},
#endif
    {"io","clock_tick_cadence_carry_and_wall_step",clock_tick_cadence_carry_and_wall_step},
    {"io","clock_tick_failures_are_transactional",clock_tick_failures_are_transactional},
    {"io","clock_tick_rejects_ranges_and_monotonic_rollback",clock_tick_rejects_ranges_and_monotonic_rollback},
    {"io","clock_tick_preserves_tai64n_precision_and_initiations",clock_tick_preserves_tai64n_precision_and_initiations},
    {"io","rps_default_never_accesses_sysfs_and_reports_zero",rps_default_never_accesses_sysfs_and_reports_zero},
    {"io","rps_masks_are_verified_once_before_routes_and_reported_as_hex",rps_masks_are_verified_once_before_routes_and_reported_as_hex},
    {"io","rps_open_write_read_and_close_failures_are_strict_and_release_resources",rps_open_write_read_and_close_failures_are_strict_and_release_resources},
    {"io","rps_readback_parses_numeric_leading_zeros_and_comma_groups",rps_readback_parses_numeric_leading_zeros_and_comma_groups},
    {"io","rps_bad_or_mismatched_readback_aborts_before_routes",rps_bad_or_mismatched_readback_aborts_before_routes},
    {"io","udp_rps_requires_exactly_one_valid_external_interface",udp_rps_requires_exactly_one_valid_external_interface},
    {"io","udp_rps_directory_errors_are_strict_and_release_directory",udp_rps_directory_errors_are_strict_and_release_directory},
    {"io","sender_worker_error_reaches_owner_and_rebinds",sender_worker_error_reaches_owner_and_rebinds},
    {"io","sender_engine_junk_handshake_and_cookie_keep_fifo_destination",sender_engine_junk_handshake_and_cookie_keep_fifo_destination},
    {"io","sender_full_ring_does_not_call_next_or_consume_nonce",sender_full_ring_does_not_call_next_or_consume_nonce},
    {"io","sender_rebind_joins_and_wipes_before_fd_recycling",sender_rebind_joins_and_wipes_before_fd_recycling},
    {"io","tun_txqueuelen_default_keeps_existing_ioctl_sequence",tun_txqueuelen_default_keeps_existing_ioctl_sequence},
    {"io","tun_txqueuelen_range_rejected_before_io",tun_txqueuelen_range_rejected_before_io},
    {"io","tun_txqueuelen_set_and_readback_use_existing_udp_fd_before_routes",tun_txqueuelen_set_and_readback_use_existing_udp_fd_before_routes},
    {"io","tun_txqueuelen_ioctl_failures_and_mismatches_abort_before_routes",tun_txqueuelen_ioctl_failures_and_mismatches_abort_before_routes},
    {"io","tun_offload_netplan_rejects_other_writers_before_io",tun_offload_netplan_rejects_other_writers_before_io},
    {"io","tun_offload_default_preserves_plain_io_and_tun_calls",tun_offload_default_preserves_plain_io_and_tun_calls},
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"io","tun_offload_open_sets_only_vnet_header_size_after_setiff",tun_offload_open_sets_only_vnet_header_size_after_setiff},
    {"io","tun_offload_ioctl_failures_are_explicit_and_do_not_fallback",tun_offload_ioctl_failures_are_explicit_and_do_not_fallback},
    {"io","tun_offload_read_strips_header_with_exact_capacity_and_guards",tun_offload_read_strips_header_with_exact_capacity_and_guards},
    {"io","tun_offload_unexpected_read_header_is_dropped_and_counted",tun_offload_unexpected_read_header_is_dropped_and_counted},
    {"io","tun_offload_oversized_read_wipes_raw_header_and_payload",tun_offload_oversized_read_wipes_raw_header_and_payload},
    {"io","tun_offload_inline_singleton_has_zero_header_and_atomic_status",tun_offload_inline_singleton_has_zero_header_and_atomic_status},
    {"io","tun_offload_tcp4_loop_selects_worker_and_adaptive_512_boundary",tun_offload_tcp4_loop_selects_worker_and_adaptive_512_boundary},
    {"io","tun_offload_tcp6_loop_selects_worker_and_adaptive_512_boundary",tun_offload_tcp6_loop_selects_worker_and_adaptive_512_boundary},
    {"io","tun_offload_adaptive_tcp4_tcp6_busy_writer_keeps_small_fifo",tun_offload_adaptive_tcp4_tcp6_busy_writer_keeps_small_fifo},
#endif
    {"io","cpu_affinity_auto_open_reads_original_mask_before_io",cpu_affinity_auto_open_reads_original_mask_before_io},
    {"io","cpu_affinity_auto_mask_error_continues_once_without_pinning",cpu_affinity_auto_mask_error_continues_once_without_pinning},
    {"io","cpu_affinity_auto_rebind_resets_incoming_observations",cpu_affinity_auto_rebind_resets_incoming_observations},
    {"io","cpu_affinity_auto_live_writer_starts_and_pin_failure_falls_back",cpu_affinity_auto_live_writer_starts_and_pin_failure_falls_back},
    {"io","udp_connect_default_keeps_syscall_sequence",udp_connect_default_keeps_syscall_sequence},
    {"io","udp_connect_uses_configured_peer_and_reconnects_replacements",udp_connect_uses_configured_peer_and_reconnects_replacements},
    {"io","udp_connect_failure_preserves_previous_socket_and_unwinds_initial",udp_connect_failure_preserves_previous_socket_and_unwinds_initial},
    {"io","udp_connect_icmp_errors_are_transient_only_when_enabled",udp_connect_icmp_errors_are_transient_only_when_enabled},
    {"io","udp_connect_icmp_receive_and_send_do_not_terminate_loop",udp_connect_icmp_receive_and_send_do_not_terminate_loop},
    {"io","udp_connect_persistent_enetunreach_consumes_each_datagram_once",udp_connect_persistent_enetunreach_consumes_each_datagram_once},
    {"io","cpu_affinity_reader_cond_failure_retry_keeps_same_worker_cpu_option",cpu_affinity_reader_cond_failure_retry_keeps_same_worker_cpu_option},
    {"io","cpu_affinity_mask_failure_and_unavailable_roles_precede_all_io",cpu_affinity_mask_failure_and_unavailable_roles_precede_all_io},
    {"io","cpu_affinity_default_has_no_get_set_or_restore_calls",cpu_affinity_default_has_no_get_set_or_restore_calls},
    {"io","cpu_affinity_owner_and_actual_workers_pin_in_their_own_threads",cpu_affinity_owner_and_actual_workers_pin_in_their_own_threads},
    {"io","cpu_affinity_owner_writer_reader_errors_join_cleanup_and_allow_fresh_run",cpu_affinity_owner_writer_reader_errors_join_cleanup_and_allow_fresh_run},
    {"io","router_egress_keeps_private_default_and_cleans_owned_objects",router_egress_keeps_private_default_and_cleans_owned_objects},
    {"io","router_egress_refuses_conflicts_and_strict_tun_reverse_path",router_egress_refuses_conflicts_and_strict_tun_reverse_path},
    {"io","router_egress_preserves_guard_on_uncertain_lookup_mutation",router_egress_preserves_guard_on_uncertain_lookup_mutation},
    {"io","packet8_io_authentication_arms_before_raw",packet8_io_authentication_arms_before_raw},
    {"io","packet8_io_full_and_callback_tail_flush",packet8_io_full_and_callback_tail_flush},
    {"io","packet8_io_busy_writer_uses_legacy_queue",packet8_io_busy_writer_uses_legacy_queue},
    {"io","packet8_io_partial_tcp_barrier_and_rx_gate",packet8_io_partial_tcp_barrier_and_rx_gate},
    {"io","packet8_io_barrier_udp_eagain_switches_queue_once",packet8_io_barrier_udp_eagain_switches_queue_once},
    {"io","packet8_io_barrier_eintr_pins_inline_and_rebind",packet8_io_barrier_eintr_pins_inline_and_rebind},
    {"io","packet8_io_blocked_services_tun_tx_timer_and_stop",packet8_io_blocked_services_tun_tx_timer_and_stop},
    {"io","packet8_io_rebind_preserves_raw_and_after_barrier",packet8_io_rebind_preserves_raw_and_after_barrier},
    {"io","udp_adaptive_refill_stops_after_short_batch",udp_adaptive_refill_stops_after_short_batch},
    {"io","udp_adaptive_refill_full_batch_repeats_until_short",udp_adaptive_refill_full_batch_repeats_until_short},
    {"io","udp_adaptive_refill_drains_across_wrap_and_large_pool_limit",udp_adaptive_refill_drains_across_wrap_and_large_pool_limit},
    {"io","udp_adaptive_refill_errors_preserve_full_batch_and_terminal_status",udp_adaptive_refill_errors_preserve_full_batch_and_terminal_status},
    {"io","udp_adaptive_refill_zero_datagram_is_dropped_without_losing_next",udp_adaptive_refill_zero_datagram_is_dropped_without_losing_next},
    {"io","udp_adaptive_refill_short_gro_retains_every_segment_and_next_datagram",udp_adaptive_refill_short_gro_retains_every_segment_and_next_datagram},
    {"io","udp_refill_writer_modes_stop_after_short_batch",udp_refill_writer_modes_stop_after_short_batch},
    {"io","udp_inline_short_batch_next_level_poll_observes_late_packet_and_pollerr",udp_inline_short_batch_next_level_poll_observes_late_packet_and_pollerr},
    {"io","udp_adaptive_l3_boundary_511_512_513",udp_adaptive_l3_boundary_511_512_513},
    {"io","udp_adaptive_small_retry_rebind_failures_and_tcp_stays_inline",udp_adaptive_small_retry_rebind_failures_and_tcp_stays_inline},
    {"io","udp_adaptive_large_then_small_preserves_actual_fifo",udp_adaptive_large_then_small_preserves_actual_fifo},
    {"io","udp_adaptive_published_worker_error_prevents_inline",udp_adaptive_published_worker_error_prevents_inline},
    {"io","udp_hybrid_empty_udp_inline_and_again_queues_once",udp_hybrid_empty_udp_inline_and_again_queues_once},
    {"io","udp_hybrid_eintr_pins_inline_across_nonempty_queue_and_rebind",udp_hybrid_eintr_pins_inline_across_nonempty_queue_and_rebind},
    {"io","udp_hybrid_nonempty_queue_never_attempts_inline_udp",udp_hybrid_nonempty_queue_never_attempts_inline_udp},
    {"io","udp_hybrid_hard_short_fail_without_queue_and_tcp_stays_inline",udp_hybrid_hard_short_fail_without_queue_and_tcp_stays_inline},
#ifdef NC_MATCHED_WINDOW_DIAG
    {"io","matched_window_real_loop_full_pending_retry_rebind_and_fifo",matched_window_real_loop_full_pending_retry_rebind_and_fifo},
    {"io","matched_window_real_loop_default_disabled_retains_no_observer",matched_window_real_loop_default_disabled_retains_no_observer},
#endif
    {"io","udp_rx_extra_separate_outer_turns_reset_credit_and_tick_once",udp_rx_extra_separate_outer_turns_reset_credit_and_tick_once},
    {"io","udp_rx_extra_worker_and_borrow_errors_revoke_before_ninth_authentication",udp_rx_extra_worker_and_borrow_errors_revoke_before_ninth_authentication},
    {"io","udp_rx_extra_partial_gro_counts_each_segment_and_poison_yields",udp_rx_extra_partial_gro_counts_each_segment_and_poison_yields},
    {"io","udp_rx_extra_full_boundaries_keep_one_pending_and_partial_is_fatal",udp_rx_extra_full_boundaries_keep_one_pending_and_partial_is_fatal},
    {"io","udp_rx_extra_boundaries_tcp_mixed_and_sticky_poison",udp_rx_extra_boundaries_tcp_mixed_and_sticky_poison},
    {"io","udp_rx_extra_default_off_legacy_and_diagnostics_parity",udp_rx_extra_default_off_legacy_and_diagnostics_parity},
    {"io","udp_rx_extra_known_gates_and_each_borrow_retained_guard",udp_rx_extra_known_gates_and_each_borrow_retained_guard},
    {"io","udp_rx_extra_authenticated_udp16_admission",udp_rx_extra_authenticated_udp16_admission},
    {"io","udp_thread_rebind_preserves_pending_destination_and_plaintext",udp_thread_rebind_preserves_pending_destination_and_plaintext},
    {"io","tun_writer_pending_clear_refuses_live_writer_until_join",tun_writer_pending_clear_refuses_live_writer_until_join},
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"io","tun_two_selection_preserves_non_udp_and_spills_at_depth",tun_two_selection_preserves_non_udp_and_spills_at_depth},
    {"io","tun_two_loop_poll_count_second_ready_and_error",tun_two_loop_poll_count_second_ready_and_error},
#endif
    {"io","tun_writer_resume_rejects_unsupported_netplans_before_io",tun_writer_resume_rejects_unsupported_netplans_before_io},
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"io","tun_writer_resume_normalizes_and_reports_joined_counters",tun_writer_resume_normalizes_and_reports_joined_counters},
#endif
    {"io","tun_writer_mode_and_incompatibilities_reject_before_linux_io",tun_writer_mode_and_incompatibilities_reject_before_linux_io},
    {"io","tun_writer_rebind_keeps_thread_plaintext_and_inline_cancels",tun_writer_rebind_keeps_thread_plaintext_and_inline_cancels},
    {"io","udp_rx_reader_netplan_validation_and_inline_resource_independence",udp_rx_reader_netplan_validation_and_inline_resource_independence},
    {"io","udp_rx_reader_resource_failures_are_explicit_and_leak_free",udp_rx_reader_resource_failures_are_explicit_and_leak_free},
    {"io","udp_rx_reader_cli_resource_failure_cleans_startup",udp_rx_reader_cli_resource_failure_cleans_startup},
    {"io","udp_rx_generation_exhaustion_preserves_socket_queue_and_lease",udp_rx_generation_exhaustion_preserves_socket_queue_and_lease},
    {"io","split2k_small_admission_avoids_overflow_wipes_and_bounds_empty_records",split2k_small_admission_avoids_overflow_wipes_and_bounds_empty_records},
    {"io","split2k_cli_applies_layout_and_preserves_logical_budget",split2k_cli_applies_layout_and_preserves_logical_budget},
    {"io","split2k_netplan_validates_before_io_and_snapshots_policy",split2k_netplan_validates_before_io_and_snapshots_policy},
    {"io","split2k_boundaries_keep_full_wire_and_gro_and_reject_invalid",split2k_boundaries_keep_full_wire_and_gro_and_reject_invalid},
    {"io","split2k_small_capacity_refill_and_cursor_wrap_preserve_fifo",split2k_small_capacity_refill_and_cursor_wrap_preserve_fifo},
    {"io","split2k_large_capacity_pauses_and_refills_after_final_release",split2k_large_capacity_pauses_and_refills_after_final_release},
    {"io","split2k_partial_batches_and_terminal_rollback_preserve_live_bytes",split2k_partial_batches_and_terminal_rollback_preserve_live_bytes},
    {"io","split2k_large_lease_wipe_and_rebind_preserve_generation",split2k_large_lease_wipe_and_rebind_preserve_generation},
    {"io","split2k_preserves_existing_gro_lease_and_budget_semantics",split2k_preserves_existing_gro_lease_and_budget_semantics},
    {"io","receive_fixture_scatter_preserves_capacity_and_guards",receive_fixture_scatter_preserves_capacity_and_guards},
    {"io","udp_rx_budget_netplan_rejects_before_io_and_preserves_zero_legacy",udp_rx_budget_netplan_rejects_before_io_and_preserves_zero_legacy},
    {"io","udp_rx_budget_mixed_turns_preserve_tx8_and_tun_service",udp_rx_budget_mixed_turns_preserve_tx8_and_tun_service},
    {"io","udp_rx_budget_authenticated_gro_pending_stop_and_fatal_cleanup",udp_rx_budget_authenticated_gro_pending_stop_and_fatal_cleanup},
    {"io","udp_rx_budget_continuous_input_yields_tun_tx_and_stop",udp_rx_budget_continuous_input_yields_tun_tx_and_stop},
    {"io","udp_rx_budget_adaptive_boundaries_and_gro_segments",udp_rx_budget_adaptive_boundaries_and_gro_segments},
    {"io","udp_service_modes_preserve_fifo_gro_fairness_and_wipes",udp_service_modes_preserve_fifo_gro_fairness_and_wipes},
    {"io","udp_service_off_has_no_optional_backend_calls",udp_service_off_has_no_optional_backend_calls},
    {"io","udp_flow_audit_tracks_payload_retry_failure_and_cancel",udp_flow_audit_tracks_payload_retry_failure_and_cancel},
    {"io","udp_flow_audit_filters_marks_ambiguity_and_saturates",udp_flow_audit_filters_marks_ambiguity_and_saturates},
    {"io","udp_flow_audit_integrates_authenticated_delivery",udp_flow_audit_integrates_authenticated_delivery},
    {"io","borrow_wrapped_partial_gro_cancellation_skips_released_prefix",borrow_wrapped_partial_gro_cancellation_skips_released_prefix},
    {"io","borrow_active_lease_is_cancelled_on_stop_and_loop_faults",borrow_active_lease_is_cancelled_on_stop_and_loop_faults},
    {"io","borrow_aliases_gro_and_releases_each_byte_once",borrow_aliases_gro_and_releases_each_byte_once},
    {"io","borrow_copy_refusal_keeps_public_dirty_prefix_and_short_tail",borrow_copy_refusal_keeps_public_dirty_prefix_and_short_tail},
    {"io","borrow_tokens_reject_foreign_stale_double_and_changed_fields",borrow_tokens_reject_foreign_stale_double_and_changed_fields},
    {"io","borrow_cancel_and_rebind_invalidate_only_the_old_lease",borrow_cancel_and_rebind_invalidate_only_the_old_lease},
    {"io","borrow_serial_exhaustion_is_fatal_without_consuming_or_spinning",borrow_serial_exhaustion_is_fatal_without_consuming_or_spinning},
    {"io","borrow_loop_releases_before_tun_and_on_engine_rejection",borrow_loop_releases_before_tun_and_on_engine_rejection},
    {"io","refill_reported_rx8_includes_kernel_service_cost",refill_reported_rx8_includes_kernel_service_cost},
    {"io","refill_preserves_partial_gro_and_cancels_only_new_staging",refill_preserves_partial_gro_and_cancels_only_new_staging},
    {"io","refill_zero_length_objects_stay_bounded_after_partial_release",refill_zero_length_objects_stay_bounded_after_partial_release},
    {"io","refill_full_ring_reuses_only_released_records",refill_full_ring_reuses_only_released_records},
    {"io","refill_descriptor_cursors_cross_unsigned_boundary",refill_descriptor_cursors_cross_unsigned_boundary},
    {"io","refill_arena_wrap_keeps_live_aggregates_and_gro_tail",refill_arena_wrap_keeps_live_aggregates_and_gro_tail},
    {"io","refill_reopens_soft_status_and_respects_fatal_and_tun_gates",refill_reopens_soft_status_and_respects_fatal_and_tun_gates},
    {"io","refill_loop_admits_new_kernel_data_before_old_fifo_drains",refill_loop_admits_new_kernel_data_before_old_fifo_drains},
    {"io","rx_kernel_service_gap_separates_classes_and_cancels_owner",rx_kernel_service_gap_separates_classes_and_cancels_owner},
    {"io","rx_kernel_service_gap_spans_buffered_rx8_processing",rx_kernel_service_gap_spans_buffered_rx8_processing},
    {"io","rx_timing_histogram_has_bounded_disjoint_bins",rx_timing_histogram_has_bounded_disjoint_bins},
    {"io","rx_service_times_gaps_and_observation_intervals",rx_service_times_gaps_and_observation_intervals},
    {"io","rx_optional_diagnostics_fail_without_changing_protocol_clock",rx_optional_diagnostics_fail_without_changing_protocol_clock},
    {"io","rx_diagnostic_counters_saturate_and_rebind_resets_intervals",rx_diagnostic_counters_saturate_and_rebind_resets_intervals},
    {"io","rx_delivery_services_generated_reverse_ip_without_large_backlog",rx_delivery_services_generated_reverse_ip_without_large_backlog},
    {"io","own_tun_txqlen1024_applied_and_read_before_routes",own_tun_txqlen1024_applied_and_read_before_routes},
    {"io","tun_txqlen_mismatch_or_ioctl_failure_aborts_before_routes",tun_txqlen_mismatch_or_ioctl_failure_aborts_before_routes},
    {"io","tun_txqlen_link_ack_failure_skips_readback_and_routes",tun_txqlen_link_ack_failure_skips_readback_and_routes},
    {"io","own_tun_snapshot_is_final_correlated_numeric_and_64bit",own_tun_snapshot_is_final_correlated_numeric_and_64bit},
    {"io","own_tun_zero_stats_and_optional_attributes_are_independent",own_tun_zero_stats_and_optional_attributes_are_independent},
    {"io","own_tun_untrusted_or_incomplete_reply_is_unknown_not_zero",own_tun_untrusted_or_incomplete_reply_is_unknown_not_zero},
    {"io","own_tun_ancillary_truncation_is_unknown",own_tun_ancillary_truncation_is_unknown},
    {"io","own_tun_multicast_source_is_unknown",own_tun_multicast_source_is_unknown},
    {"io","own_tun_snapshot_timeout_is_bounded_and_preserves_cleanup",own_tun_snapshot_timeout_is_bounded_and_preserves_cleanup},
    {"io","own_tun_snapshot_failure_keeps_primary_cleanup_error",own_tun_snapshot_failure_keeps_primary_cleanup_error},
    {"io","own_tun_snapshot_preserves_runtime_rows_and_exit_result",own_tun_snapshot_preserves_runtime_rows_and_exit_result},
    {"io","packed_zero_length_objects_hit_bounded_record_and_call_limit",packed_zero_length_objects_hit_bounded_record_and_call_limit},
    {"io","packed_malformed_objects_share_rx8_and_tx8_budget",packed_malformed_objects_share_rx8_and_tx8_budget},
    {"io","packed_512_authenticated_messages_are_owned_before_crypto",packed_512_authenticated_messages_are_owned_before_crypto},
    {"io","packed_terminal_status_survives_rx8_and_last_tun_again",packed_terminal_status_survives_rx8_and_last_tun_again},
    {"io","packed_prefill_owns_512_and_leaves_513_in_kernel",packed_prefill_owns_512_and_leaves_513_in_kernel},
    {"io","packed_compaction_overlap_and_capacity_erase_only_owned_bytes",packed_compaction_overlap_and_capacity_erase_only_owned_bytes},
    {"io","packed_partial_prefix_defers_status_and_preserves_raw_metadata",packed_partial_prefix_defers_status_and_preserves_raw_metadata},
    {"io","gro_diagnostics_are_ordered_numeric_and_saturate",gro_diagnostics_are_ordered_numeric_and_saturate},
    {"io","gro_partial_aggregate_signal_and_fatal_exit_erase_remaining_bytes",gro_partial_aggregate_signal_and_fatal_exit_erase_remaining_bytes},
    {"io","gro_partial_aggregate_rebind_preserves_or_cancels_all_retained_output",gro_partial_aggregate_rebind_preserves_or_cancels_all_retained_output},
    {"io","gro_bad_or_replayed_segment_does_not_cancel_valid_neighbours",gro_bad_or_replayed_segment_does_not_cancel_valid_neighbours},
    {"io","gro_logical_rx8_yields_tx8_and_resumes_one_aggregate",gro_logical_rx8_yields_tx8_and_resumes_one_aggregate},
    {"io","gro_setup_fallback_readback_unknown_and_new_first_failure",gro_setup_fallback_readback_unknown_and_new_first_failure},
    {"io","gro_segment_capacity_and_aggregate_bound_preserve_fifo",gro_segment_capacity_and_aggregate_bound_preserve_fifo},
    {"io","gro_ancillary_bounds_reject_whole_aggregate_and_keep_neighbours",gro_ancillary_bounds_reject_whole_aggregate_and_keep_neighbours},
    {"io","gro_transport_burst_retries_tun_and_drains_without_udp_readiness",gro_transport_burst_retries_tun_and_drains_without_udp_readiness},
    {"io","batch_preserves_rx8_and_tx8_fairness",batch_preserves_rx8_and_tx8_fairness},
    {"io","batch_accepts_full_wire_bound_with_fixed_storage",batch_accepts_full_wire_bound_with_fixed_storage},
    {"io","batch_loop_services_buffered_data_and_cancels_on_exit",batch_loop_services_buffered_data_and_cancels_on_exit},
    {"io","batch_rebind_is_atomic_with_retained_rx_tun_and_tx",batch_rebind_is_atomic_with_retained_rx_tun_and_tx},
    {"io","batch_preserves_each_endpoint_bytes_and_partial_refill",batch_preserves_each_endpoint_bytes_and_partial_refill},
    {"io","batch_rejects_individual_malformed_messages_without_publication",batch_rejects_individual_malformed_messages_without_publication},
    {"io","batch_error_contract_is_bounded_and_cancels_unknown_count",batch_error_contract_is_bounded_and_cancels_unknown_count},
    {"io","prefetched_burst_survives_tun_again_without_udp_readiness",prefetched_burst_survives_tun_again_without_udp_readiness},
    {"io","rx_setup_records_actual_normal_force_and_current_generation",rx_setup_records_actual_normal_force_and_current_generation},
    {"io","receive_buffer_normal_and_force_are_bounded_per_socket",receive_buffer_normal_and_force_are_bounded_per_socket},
    {"io","receive_buffer_unavailable_force_warns_and_remains_usable",receive_buffer_unavailable_force_warns_and_remains_usable},
    {"io","receive_buffer_setup_errors_and_malformed_readback_unwind",receive_buffer_setup_errors_and_malformed_readback_unwind},
    {"io","receive_buffer_rebind_failure_preserves_old_owner",receive_buffer_rebind_failure_preserves_old_owner},
    {"io","ready_queue_continues_without_poll_delay_after_tun_exhausted",ready_queue_continues_without_poll_delay_after_tun_exhausted},
    {"io","queued_blocked_failed_keyless_prelude_work_does_not_spin",queued_blocked_failed_keyless_prelude_work_does_not_spin},
    {"io","tun_pending_signal_error_rebind_cleanup",tun_pending_signal_error_rebind_cleanup},
    {"io","tun_again_retries_exact_bytes_before_next_udp",tun_again_retries_exact_bytes_before_next_udp},
    {"io","runtime_boundary_counters_separate_losses_and_tx_yields",runtime_boundary_counters_separate_losses_and_tx_yields},
    {"io","socket_accounting_reports_numeric_values_and_retired_drops",socket_accounting_reports_numeric_values_and_retired_drops},
    {"io","socket_accounting_unavailable_is_explicit_and_nonfatal",socket_accounting_unavailable_is_explicit_and_nonfatal},
    {"io","backpressure_resumes_and_drains_burst_in_packet_order",backpressure_resumes_and_drains_burst_in_packet_order},
    {"io","ordinary_io_drops_are_aggregated_without_per_packet_log",ordinary_io_drops_are_aggregated_without_per_packet_log},
    {"io","rejected_reads_erase_only_bytes_actually_written",rejected_reads_erase_only_bytes_actually_written},
    {"io","transmit_wipes_packet_span_retains_again_and_clears_retry",transmit_wipes_packet_span_retains_again_and_clears_retry},
    {"io","receive_wipes_packet_spans_including_short_tun_write",receive_wipes_packet_spans_including_short_tun_write},
    {"io","full_engine_queue_leaves_tun_input_unread",full_engine_queue_leaves_tun_input_unread},
    {"io","rebind_wipes_only_retained_output_span",rebind_wipes_only_retained_output_span},
    {"io","missing_tun_and_startup_faults_unwind",missing_tun_and_startup_faults_unwind},
    {"io","preexisting_tun_collision_never_mutates_foreign_device",preexisting_tun_collision_never_mutates_foreign_device},
    {"io","df_fixed_port_nonpersistent_and_host_return",df_fixed_port_nonpersistent_and_host_return},
    {"io","forwarding_is_required_not_written",forwarding_is_required_not_written},
    {"io","structured_ack_and_only_successful_routes_rollback",structured_ack_and_only_successful_routes_rollback},
    {"io","datagram_and_tun_partial_eagain_truncation_clock",datagram_and_tun_partial_eagain_truncation_clock},
    {"io","rebind_new_first_failure_preserves_and_fixed_collision",rebind_new_first_failure_preserves_and_fixed_collision},
    {"io","unauthenticated_receive_never_writes_tun",unauthenticated_receive_never_writes_tun},
    {"io","authenticated_transport_writes_exact_ip_and_atomic_endpoint",authenticated_transport_writes_exact_ip_and_atomic_endpoint},
    {"io","loop_retains_eagain_span_bounds_real_sends_and_yields",loop_retains_eagain_span_bounds_real_sends_and_yields},
    {"io","rebind_cancels_pending_before_old_fd_reused",rebind_cancels_pending_before_old_fd_reused},
    {"io","cookie_destination_not_endpoint_and_not_later_recvfrom",cookie_destination_not_endpoint_and_not_later_recvfrom},
    {"io","ipv6_routes_use_ipv6_gateway_and_reverse_cleanup",ipv6_routes_use_ipv6_gateway_and_reverse_cleanup},
};
const size_t nc_io_test_count=sizeof nc_io_tests/sizeof nc_io_tests[0];
