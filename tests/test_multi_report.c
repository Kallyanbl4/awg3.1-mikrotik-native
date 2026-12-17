#include "support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/multi_report.h"
#undef poll
#undef send
#undef close

static size_t field_count(const char *log,const char *name) {
    size_t count=0,len=strlen(name);
    for (const char *p=log;(p=strstr(p,name));++p)
        if ((p==log || p[-1]==' ' || p[-1]=='\n') && p[len]=='=') ++count;
    return count;
}

static void rows_fit(const char *log) {
    while (*log) {
        const char *end=strchr(log,'\n');
        NC_ASSERT(end && (size_t)(end-log)+1<960);
        log=end+1;
    }
}

static void tunnel_value(const char *log,size_t id,const char *name,uint64_t value) {
    char prefix[48],expected[96];
    int prefix_len=snprintf(prefix,sizeof prefix,"tunnel id=%zu ",id);
    int expected_len=snprintf(expected,sizeof expected," %s=%" PRIu64,name,value);
    NC_ASSERT(prefix_len>0 && (size_t)prefix_len<sizeof prefix &&
        expected_len>0 && (size_t)expected_len<sizeof expected);
    size_t found=0;
    for (const char *row=log;(row=strstr(row,prefix));++row) {
        const char *end=strchr(row,'\n'),*field=strstr(row,expected);NC_ASSERT(end);
        if (field && field<end && (field[expected_len]==' ' || field[expected_len]=='\n')) ++found;
    }
    NC_ASSERT(found==1);
}

static void aggregate_sums_and_unavailable_flags(void) {
    nc_multi_report_entry entries[2]={
        {.stats={.tx=2,.rx=3,.drops=5,.handshakes=7,.rekeys=11,.queue_drops=13,
            .tx_bytes=17,.rx_bytes=19,.queued=23},
            .udp={.rx_drops=29,.drops_ok=true},.unhandshaked_drops=31,
            .engine_rx_rejects=37,.tx_budget_yields=41,.tx_backlog_polls=43,
            .generation_start=2,.generation_end=3,.rebind_attempts=5,.rebind_successes=7},
        {.stats={.tx=47,.rx=53,.drops=59,.handshakes=61,.rekeys=67,.queue_drops=71,
            .tx_bytes=73,.rx_bytes=79,.queued=83},
            .udp={.rx_drops=89,.drops_ok=false},.unhandshaked_drops=97,
            .engine_rx_rejects=101,.tx_budget_yields=103,.tx_backlog_polls=107,
            .generation_start=11,.generation_end=13,.rebind_attempts=17,.rebind_successes=19}
    };
    nc_multi_report_entry total=nc_multi_report_sum(entries,2);
    NC_ASSERT(total.stats.tx==49 && total.stats.rx==56 && total.stats.drops==64 &&
        total.stats.handshakes==68 && total.stats.rekeys==78 && total.stats.queue_drops==84 &&
        total.stats.tx_bytes==90 && total.stats.rx_bytes==98 && total.stats.queued==106 &&
        total.udp.rx_drops==118 && !total.udp.drops_ok && total.unhandshaked_drops==128 &&
        total.engine_rx_rejects==138 && total.tx_budget_yields==144 && total.tx_backlog_polls==150);
    char *log=NULL;size_t len=0;FILE *stream=open_memstream(&log,&len);NC_ASSERT(stream);
    nc_multi_final_report(stream,entries,2,109);
    NC_ASSERT(!fclose(stream));rows_fit(log);
    NC_ASSERT(strstr(log," handshakes=68 rekeys=78 queued=106\n"));
    NC_ASSERT(strstr(log,"udp_rx_drops_ok=0 udp_rx_drops=118"));
    NC_ASSERT(strstr(log,"tunnel id=0 tn_state=0 tn_handshakes=7 tn_rekeys=11 tn_udp_rx_drops=29 tn_udp_rx_drops_ok=1 tn_queue_drops=13 tn_unhandshaked_drops=31\n"));
    NC_ASSERT(strstr(log,"tunnel id=1 tn_state=0 tn_handshakes=61 tn_rekeys=67 tn_udp_rx_drops=89 tn_udp_rx_drops_ok=0 tn_queue_drops=71 tn_unhandshaked_drops=97\n"));
    NC_ASSERT(strstr(log,"multi_unknown_sources=109\n"));
    tunnel_value(log,0,"tn_generation_start",2);tunnel_value(log,0,"tn_generation_end",3);
    tunnel_value(log,0,"tn_rebind_attempts",5);tunnel_value(log,0,"tn_rebind_successes",7);
    tunnel_value(log,1,"tn_generation_start",11);tunnel_value(log,1,"tn_generation_end",13);
    tunnel_value(log,1,"tn_rebind_attempts",17);tunnel_value(log,1,"tn_rebind_successes",19);
    free(log);
    entries[1].udp.drops_ok=true;
    NC_ASSERT(nc_multi_report_sum(entries,2).udp.drops_ok);
    entries[0].udp.drops_ok=false;
    NC_ASSERT(!nc_multi_report_sum(entries,2).udp.drops_ok);
}

static void saturated_rows_and_status_do_not_duplicate_final_fields(void) {
    nc_multi_report_entry entries[4];
    for (size_t i=0;i<4;++i)
        entries[i]=(nc_multi_report_entry){
            .stats={.state=NC_REKEYING,.tx=UINT64_MAX,.rx=UINT64_MAX,.drops=UINT64_MAX,
                .retries=UINT64_MAX,.handshakes=UINT64_MAX,.rekeys=UINT64_MAX,.queue_drops=UINT64_MAX,
                .tx_bytes=UINT64_MAX,.rx_bytes=UINT64_MAX,.queued=SIZE_MAX,.keypairs=SIZE_MAX},
            .udp={.rx_drops=UINT64_MAX,.drops_ok=true},.unhandshaked_drops=UINT64_MAX,
            .engine_rx_rejects=UINT64_MAX,.tx_budget_yields=UINT64_MAX,.tx_backlog_polls=UINT64_MAX,
            .generation_start=UINT64_MAX,.generation_end=UINT64_MAX,
            .rebind_attempts=UINT64_MAX,.rebind_successes=UINT64_MAX};
    nc_multi_report_entry total=nc_multi_report_sum(entries,4);
    NC_ASSERT(total.stats.handshakes==UINT64_MAX && total.stats.rekeys==UINT64_MAX &&
        total.stats.queued==SIZE_MAX && total.udp.rx_drops==UINT64_MAX && total.udp.drops_ok);
    char *log=NULL;size_t len=0;FILE *stream=open_memstream(&log,&len);NC_ASSERT(stream);
    nc_multi_status(stream,entries,4,UINT64_MAX,0);
    nc_multi_status(stream,entries,4,UINT64_MAX,0);
    nc_multi_final_report(stream,entries,4,UINT64_MAX);
    NC_ASSERT(!fclose(stream));rows_fit(log);
    const char *final[]={"handshakes","rekeys","udp_rx_drops","udp_rx_drops_ok"};
    for (size_t i=0;i<sizeof final/sizeof final[0];++i) NC_ASSERT(field_count(log,final[i])==1);
    const char *tun[]={"tun_tx_dropped","tun_rx_dropped","tun_stats_ok"};
    for (size_t i=0;i<sizeof tun/sizeof tun[0];++i) NC_ASSERT(field_count(log,tun[i])==0);
    NC_ASSERT(strstr(log," handshakes=18446744073709551615 rekeys=18446744073709551615 "));
    NC_ASSERT(strstr(log,"tunnel id=3 tn_state=3 tn_handshakes=18446744073709551615"));
    const char *local[]={"tn_generation_start","tn_generation_end","tn_rebind_attempts","tn_rebind_successes"};
    for (size_t n=0;n<sizeof local/sizeof local[0];++n) {
        NC_ASSERT(field_count(log,local[n])==4);
        for (size_t id=0;id<4;++id) tunnel_value(log,id,local[n],UINT64_MAX);
    }
    free(log);
}

static void combined_final_and_shared_tun_have_seven_s1_fields_once(void) {
    nc_test_linux_reset();nc_settings a,b;nc_test_settings(&a);b=a;
    b.sk[1]=1;b.addresses[0].addr[3]=4;
    const nc_settings *settings[]={&a,&b};
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}}};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&plan,&io)==NC_OK && io);
    const uint64_t values[]={1,2,3,4,5,6,7,8};
    nc_test_link_reply(NC_TEST_LINK_OK,values,1024);
    nc_multi_report_entry entries[2]={
        {.stats={.handshakes=2,.rekeys=3},.udp={.rx_drops=5,.drops_ok=true}},
        {.stats={.handshakes=7,.rekeys=11},.udp={.rx_drops=13,.drops_ok=true}}
    };
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture && saved);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    nc_multi_status(stderr,entries,2,2000,0);
    nc_multi_final_report(stderr,entries,2,17);
    nc_linux_close(io);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(saved),STDERR_FILENO)>=0 && !fclose(saved));
    NC_ASSERT(!fseek(capture,0,SEEK_END));long size=ftell(capture);NC_ASSERT(size>0);
    char *log=malloc((size_t)size+1);NC_ASSERT(log);rewind(capture);
    NC_ASSERT(fread(log,1,(size_t)size,capture)==(size_t)size && !ferror(capture) && !fclose(capture));
    log[size]=0;rows_fit(log);
    const char *fields[]={"handshakes","rekeys","udp_rx_drops","udp_rx_drops_ok",
        "tun_tx_dropped","tun_rx_dropped","tun_stats_ok"};
    for (size_t i=0;i<sizeof fields/sizeof fields[0];++i) NC_ASSERT(field_count(log,fields[i])==1);
    NC_ASSERT(strstr(log,"handshakes=9 rekeys=14") && strstr(log,"udp_rx_drops_ok=1 udp_rx_drops=18"));
    NC_ASSERT(strstr(log,"tun_rx_dropped=7 tun_tx_dropped=8") && strstr(log,"tun_stats_ok=1"));
    free(log);NC_ASSERT(!nc_test_open_fds());
}

static void shared_thread_cpu_rows(const char *log,unsigned writers,bool sender,bool failed,
        uint64_t received,uint64_t sent) {
    const char *names[]={"owner","writer","writer2","sender","rx"};
    const char *cursor=strstr(log,"thread_cpu role=");NC_ASSERT(cursor);
    for (unsigned role=0;role<5;++role) {
        bool enabled=role==0 || (role==1 && writers>=1) || (role==2 && writers==2) || (role==3 && sender);
        uint64_t packets=role==0 ? received : role==3 ? sent : 0;
        char expected[320];
        int length=snprintf(expected,sizeof expected,
            "thread_cpu role=%s user_us=%u sys_us=%u vcsw=%u ivcsw=%u packets=%" PRIu64
            " errors=%u nice=%d sched=other\n",names[role],
            enabled && !failed ? 2345678u : 0u,enabled && !failed ? 1987654u : 0u,
            enabled && !failed ? 123u : 0u,enabled && !failed ? 45u : 0u,
            packets,(unsigned)(enabled && failed),enabled ? 7 : 0);
        NC_ASSERT(length>0 && (size_t)length<sizeof expected &&
            !strncmp(cursor,expected,(size_t)length));
        cursor+=length;
    }
    NC_ASSERT(!strstr(cursor,"thread_cpu role=") && nc_test_getrusage_calls()==1+writers+(unsigned)sender);
}

static void runtime_final_uses_group_report_once(void) {
    const struct rusage usage={.ru_utime={2,345678},.ru_stime={1,987654},.ru_nvcsw=123,.ru_nivcsw=45};
    for (unsigned mode=0;mode<7;++mode) {
    bool sender=mode!=0,packet_reorder=mode==2,failed=mode==5;
    unsigned writers=mode>=3 ? (mode==3 ? 1 : 2) : 0;
    nc_test_linux_reset();nc_test_sender_sockets(sender);nc_test_priority_config(7,0,0);
    nc_settings a,b;nc_test_settings(&a);b=a;
    b.sk[1]=1;b.addresses[0].addr[3]=4;
    const nc_settings *settings[]={&a,&b};
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}}};
    plan.udp_sender_mode=sender ? NC_UDP_SENDER_THREAD : NC_UDP_SENDER_INLINE;
    if (packet_reorder) plan.rx_reorder=NC_RX_REORDER_SERVICE;
    if (writers) {plan.tun_writer_mode=NC_TUN_WRITER_THREAD;plan.tun_writers=writers;}
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    nc_linux *io=NULL;nc_crypto *crypto[2]={0};nc_engine *engines[2]={0};
    for (size_t i=0;i<2;++i) {
        NC_ASSERT(nc_crypto_new(&crypto[i])==NC_OK);
        NC_ASSERT(nc_engine_new(crypto[i],settings[i],(nc_time){1000,1700000000,0},&engines[i])==NC_OK);
    }
    NC_ASSERT(nc_linux_open_group(settings,2,&plan,&io)==NC_OK);
    NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    if (!mode) NC_ASSERT(nc_udp_rebind(io,&io->tunnel)==NC_OK);
    io->tunnel.udp_rx_messages=17;nc_linux_tunnel_at(io,1)->udp_rx_messages=19;
    if (mode==6) {
        io->tunnel.udp_rx_messages=UINT64_MAX-1;
        io->tunnel.engine_rx_rejects=UINT64_MAX-1;nc_linux_tunnel_at(io,1)->engine_rx_rejects=19;
        io->tunnel.udp_icmp_errors=UINT64_MAX-1;nc_linux_tunnel_at(io,1)->udp_rx_icmp_errors=19;
    }
    int original_tun=io->tun,tun_pair[2]={-1,-1};
    if (writers) {
        NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,tun_pair));
        io->tun=tun_pair[0];
    }
    if (packet_reorder) {
        /* Exercise the real final formatter with the shared packet counters
         * and separate reorder totals at their maximum. Certificate and
         * delivery behavior are covered by the packet/reorder suites. */
        io->tun_writer_path=NC_TUN_WRITER_PATH_PACKET;
        io->tun_packet_stage="pending";io->tun_packet_nohook=true;
        io->tun_packet_frames=io->tun_packet_batches=io->tun_packet_partial=UINT64_MAX;
        io->tun_packet_writev_frames=io->tun_packet_owner_frames=io->tun_packet_owner_fallback=UINT64_MAX;
        io->tun_packet_dropped=io->tun_packet_fallback=UINT64_MAX;
        for (size_t id=0;id<2;++id) {
            nc_rx_reorder *r=nc_linux_tunnel_at(io,id)->rx_reorder;NC_ASSERT(r);
            r->stats.held=r->stats.late=r->stats.non_tcp=r->stats.keepalive=r->stats.max_depth=UINT64_MAX;
            for (size_t n=0;n<NC_RO_REASONS;++n) r->stats.released[n]=UINT64_MAX;
            for (size_t n=0;n<6;++n) r->stats.hold_us[n]=UINT64_MAX;
        }
    }
    nc_test_getrusage_config(&usage,failed ? EACCES : 0);
    nc_test_poll_script(1,NULL);
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture && saved);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engines[0]);
    nc_udp_sender_stats sender_stats={0};
    if (sender) NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&sender_stats));
    if (writers) {
        io->tun=original_tun;NC_ASSERT(!close(tun_pair[0]) && !close(tun_pair[1]));
    }
    nc_linux_close(io);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(saved),STDERR_FILENO)>=0 && !fclose(saved));
    NC_ASSERT(result==0 && !fseek(capture,0,SEEK_END));
    long size=ftell(capture);NC_ASSERT(size>0);char *log=malloc((size_t)size+1);NC_ASSERT(log);
    rewind(capture);
    NC_ASSERT(fread(log,1,(size_t)size,capture)==(size_t)size && !ferror(capture) && !fclose(capture));
    log[size]=0;rows_fit(log);
    const char *fields[]={"handshakes","rekeys","udp_rx_drops","udp_rx_drops_ok",
        "tun_tx_dropped","tun_rx_dropped","tun_stats_ok"};
    for (size_t i=0;i<sizeof fields/sizeof fields[0];++i) NC_ASSERT(field_count(log,fields[i])==1);
    NC_ASSERT(strstr(log,"tunnels=2 ") && strstr(log,"tunnel id=0 tn_state=") &&
        strstr(log,"tunnel id=1 tn_state=") && strstr(log,"multi_unknown_sources=0\n"));
    const char *shared[]={"io_drops","tun_read_again","tun_write_again",
        "engine_rx_rejects","tx_budget_yields","tx_backlog_polls","affinity_auto_moves",
        "tun_writer_resume","tun_writer_full","tun_writer_ready_writes","tun_writers",
        "tun_writer2_packets","tun_writer2_full","tun_writer2_ready_writes","tun_spill_packets",
        "tun_writer_head_reloads","tun_writer_depth_reloads","tun_writer_probe_full","tun_writer2_probe_full",
        "affinity_writer2_cpu","affinity_incoming_cpu","affinity_owner_cpu","affinity_writer_cpu","affinity_sender_cpu",
        "udp_sender_enabled","udp_sender_packets","udp_sender_queue_full","udp_sender_wakeups",
        "udp_sender_poll_waits","udp_sender_errors","udp_gso_enabled","udp_gso_batches","udp_gso_segments",
        "udp_gso_fallbacks","udp_gso_fallback_errno","udp_gso_fallback_segment","udp_gso_fallback_count",
        "loop_wait_epoll","loop_epoll_ctl","loop_epoll_errors","clock_counter","clock_counter_hz","clock_counter_fallbacks"};
    for (size_t i=0;i<sizeof shared/sizeof shared[0];++i) NC_ASSERT(field_count(log,shared[i])==1);
    shared_thread_cpu_rows(log,writers,sender,failed,mode==6 ? UINT64_MAX : 36,sender_stats.packets);
    if (mode==6) {
        NC_ASSERT(strstr(log," engine_rx_rejects=18446744073709551615 "));
        NC_ASSERT(field_count(log,"udp_icmp_errors")==1 &&
            strstr(log," udp_icmp_errors=18446744073709551615 "));
    }
    const char *generation[]={"tn_generation_start","tn_generation_end","tn_rebind_attempts","tn_rebind_successes"};
    for (size_t n=0;n<sizeof generation/sizeof generation[0];++n) {
        NC_ASSERT(field_count(log,generation[n])==2);
        for (size_t id=0;id<2;++id)
            tunnel_value(log,id,generation[n],n && !id && !mode ? 1 : 0);
    }
    if (sender) {
        NC_ASSERT(field_count(log,"udp_sender_cancelled")==1);
        const char *local[]={"tn_udp_sender_packets","tn_udp_sender_inline_packets","tn_udp_sender_errors",
            "tn_udp_sender_icmp_errors","tn_udp_sender_cancelled"};
        for (size_t i=0;i<sizeof local/sizeof local[0];++i) NC_ASSERT(field_count(log,local[i])==2);
        NC_ASSERT(strstr(log,"udp_sender_enabled=1"));
    }
    if (packet_reorder) {
        const char *shared[]={"tun_packet_path_ready","tun_packet_frames","tun_packet_batches",
            "tun_packet_writev_frames","tun_packet_owner_frames","tun_packet_owner_fallback",
            "tun_packet_dropped","tun_packet_fallback","tun_packet_nohook"};
        for (size_t i=0;i<sizeof shared/sizeof shared[0];++i) NC_ASSERT(field_count(log,shared[i])==1);
        const char *local[]={"tn_ro_held","tn_ro_gap","tn_ro_service","tn_ro_deadline",
            "tn_ro_distance","tn_ro_depth","tn_ro_epoch","tn_ro_late","tn_ro_non_tcp",
            "tn_ro_keepalive","tn_ro_max_depth","tn_ro_hold_us"};
        for (size_t i=0;i<sizeof local/sizeof local[0];++i) NC_ASSERT(field_count(log,local[i])==2);
        NC_ASSERT(strstr(log,"tunnel id=0 tn_ro_held=18446744073709551615") &&
            strstr(log,"tunnel id=1 tn_ro_held=18446744073709551615"));
    }
    free(log);
    for (size_t i=0;i<2;++i) { nc_engine_free(engines[i]);nc_crypto_free(crypto[i]); }
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
    }
}

static ssize_t report_sender_failure(void *context,int fd,const void *data,size_t len,int flags) {
    (void)data;NC_ASSERT(len==1 && (flags&MSG_DONTWAIT) && (flags&MSG_NOSIGNAL));
    const int *fds=context;NC_ASSERT(fd==fds[0] || fd==fds[1]);
    errno=fd==fds[0] ? ECONNREFUSED : EBADF;return -1;
}
static void sender_report_attributes_network_loss_and_error_to_their_tunnels(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);nc_settings a,b;nc_test_settings(&a);b=a;
    b.sk[1]=1;b.addresses[0].addr[3]=4;const nc_settings *settings[]={&a,&b};
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.udp_connect=true,.udp_sender_mode=NC_UDP_SENDER_THREAD};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&plan,&io)==NC_OK);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    int fds[]={io->tunnel.udp,nc_linux_tunnel_at(io,1)->udp};
    nc_udp_sender_test_hooks hooks={.context=fds,.send=report_sender_failure};
    NC_ASSERT(!nc_udp_sender_test_configure(io->udp_sender,&hooks));
    nc_udp_sender_socket sockets[2];
    for (unsigned id=0;id<2;++id) sockets[id]=(nc_udp_sender_socket){
        .fd=fds[id],.connected=true,.endpoint=settings[id]->endpoint};
    NC_ASSERT(!nc_udp_sender_start_group(io->udp_sender,sockets,2));
    for (unsigned id=0;id<2;++id) {
        nc_buf wire={0};NC_ASSERT(!nc_udp_sender_acquire(io->udp_sender,&wire));wire.data[0]=0;
        NC_ASSERT(!nc_udp_sender_publish_tunnel(io->udp_sender,1,settings[id]->endpoint,NC_INIT,id,0));
    }
    NC_ASSERT(!nc_udp_sender_kick(io->udp_sender));
    struct pollfd ready={nc_udp_sender_ready_fd(io->udp_sender),POLLIN,0};
    NC_ASSERT(poll(&ready,1,3000)>0 && nc_udp_sender_error(io->udp_sender)==EBADF);
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));
    io->tunnel.udp_icmp_errors=UINT64_MAX;nc_linux_tunnel_at(io,1)->udp_rx_icmp_errors=7;
    char *log=NULL;size_t len=0;FILE *stream=open_memstream(&log,&len);NC_ASSERT(stream);
    NC_ASSERT(!nc_multi_sender_report(stream,io) && !fclose(stream));rows_fit(log);
    NC_ASSERT(strstr(log,"tunnel id=0 tn_udp_sender_packets=0 tn_udp_sender_inline_packets=0 tn_udp_sender_errors=0 tn_udp_sender_icmp_errors=1 tn_udp_sender_cancelled=0 tn_udp_icmp_errors=18446744073709551615\n"));
    NC_ASSERT(strstr(log,"tunnel id=1 tn_udp_sender_packets=0 tn_udp_sender_inline_packets=0 tn_udp_sender_errors=1 tn_udp_sender_icmp_errors=0 tn_udp_sender_cancelled=1 tn_udp_icmp_errors=7\n"));
    NC_ASSERT(!field_count(log,"udp_sender_errors") && !field_count(log,"udp_sender_cancelled") &&
        !field_count(log,"udp_sender_enabled") && !field_count(log,"udp_gso_enabled") &&
        field_count(log,"tn_udp_sender_errors")==2);
    const char *s1[]={"handshakes","rekeys","udp_rx_drops","udp_rx_drops_ok",
        "tun_tx_dropped","tun_rx_dropped","tun_stats_ok"};
    for (size_t i=0;i<sizeof s1/sizeof s1[0];++i) NC_ASSERT(!field_count(log,s1[i]));
    free(log);nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}

const nc_test_case nc_multi_report_tests[]={
    {"multi_report","aggregate_sums_and_unavailable_flags",aggregate_sums_and_unavailable_flags},
    {"multi_report","saturated_rows_and_status_do_not_duplicate_final_fields",saturated_rows_and_status_do_not_duplicate_final_fields},
    {"multi_report","combined_final_and_shared_tun_have_seven_s1_fields_once",combined_final_and_shared_tun_have_seven_s1_fields_once},
    {"multi_report","runtime_final_uses_group_report_once",runtime_final_uses_group_report_once},
    {"multi_report","sender_tunnel_loss_and_error_attribution",sender_report_attributes_network_loss_and_error_to_their_tunnels}
};
const size_t nc_multi_report_test_count=sizeof nc_multi_report_tests/sizeof nc_multi_report_tests[0];
