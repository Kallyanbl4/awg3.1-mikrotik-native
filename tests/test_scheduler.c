#include "engine_support.h"
#include "fixtures.h"
#include "../src/engine_internal.h"
#include "../src/wg/core.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include <pthread.h>
/* Sender callback fields are independent of the owner-only syscall doubles. */
#undef sendto

static nc_cpu_mask auto_mask(uint64_t bits) {
    nc_cpu_mask mask={0};
    for (unsigned cpu=0;cpu<64;++cpu) if (bits&(UINT64_C(1)<<cpu))
        mask.words[cpu/(sizeof(unsigned long)*CHAR_BIT)]|=1UL<<(cpu%(sizeof(unsigned long)*CHAR_BIT));
    return mask;
}
static void auto_affinity_selection_all_four_receive_cpus(void) {
    nc_cpu_mask mask=auto_mask(15);
    for (int cpu=0;cpu<4;++cpu) for (unsigned writer=0;writer<2;++writer) {
        nc_cpu_choice choice=nc_cpu_affinity_choose(cpu,&mask,writer!=0,false);
        NC_ASSERT(choice.owner==(cpu+1)%4);
        NC_ASSERT(choice.writer==(writer ? (cpu+2)%4 : -1));
    }
}
static void auto_affinity_selection_invalid_single_and_sparse_masks(void) {
    const struct { uint64_t mask;int incoming,owner,writer; } rows[]={
        {15,-1,-1,-1},{15,4,-1,-1},{15,1024,-1,-1},{0,0,-1,-1},
        {1,0,0,0},{8,3,3,3},{10,0,-1,-1},{10,1,3,3},{10,3,1,1},
        {11,0,1,3},{11,1,3,0},{11,3,0,1}
    };
    for (size_t i=0;i<sizeof rows/sizeof *rows;++i) for (unsigned writer=0;writer<2;++writer) {
        nc_cpu_mask mask=auto_mask(rows[i].mask);
        nc_cpu_choice choice=nc_cpu_affinity_choose(rows[i].incoming,&mask,writer!=0,false);
        NC_ASSERT(choice.owner==rows[i].owner && choice.writer==(writer ? rows[i].writer : -1));
    }
    nc_cpu_mask wide=auto_mask(1);
    wide.words[127/(sizeof(unsigned long)*CHAR_BIT)]|=1UL<<(127%(sizeof(unsigned long)*CHAR_BIT));
    nc_cpu_choice choice=nc_cpu_affinity_choose(0,&wide,true,false);
    NC_ASSERT(choice.owner==127 && choice.writer==127);
    choice=nc_cpu_affinity_choose(127,&wide,true,false);
    NC_ASSERT(choice.owner==0 && choice.writer==0);
}
static void auto_affinity_sender_uses_free_cpu_then_shares_writer(void) {
    for (unsigned count=1;count<=4;++count) {
        nc_cpu_mask mask=auto_mask((UINT64_C(1)<<count)-1);
        for (unsigned incoming=0;incoming<count;++incoming) for (unsigned writer=0;writer<2;++writer) {
            nc_cpu_choice old=nc_cpu_affinity_choose((int)incoming,&mask,writer!=0,false);
            nc_cpu_choice choice=nc_cpu_affinity_choose((int)incoming,&mask,writer!=0,true);
            NC_ASSERT(choice.owner==old.owner && choice.writer==old.writer && old.sender==-1);
            int expected=count<=2 ? choice.owner : (int)((incoming+(writer && count==4 ? 3u : 2u))%count);
            NC_ASSERT(choice.sender==expected);
            if (count>1) NC_ASSERT(choice.sender!=(int)incoming);
            if (writer && count==3) NC_ASSERT(choice.sender==choice.writer && choice.sender!=choice.owner);
        }
    }
    nc_cpu_mask sparse=auto_mask((UINT64_C(1)<<2)|(UINT64_C(1)<<9)|(UINT64_C(1)<<33)|(UINT64_C(1)<<63));
    nc_cpu_choice choice=nc_cpu_affinity_choose(9,&sparse,true,true);
    NC_ASSERT(choice.owner==33 && choice.writer==63 && choice.sender==2);
    choice=nc_cpu_affinity_choose(8,&sparse,true,true);
    NC_ASSERT(choice.owner==-1 && choice.writer==-1 && choice.sender==-1);
    choice=nc_cpu_affinity_choose(9,NULL,true,true);
    NC_ASSERT(choice.owner==-1 && choice.writer==-1 && choice.sender==-1);
}
static nc_linux *auto_fixture(void) {
    nc_test_linux_reset();nc_test_affinity_config(15,0,UINT_MAX,0,0);
    nc_linux *io=calloc(1,sizeof *io);NC_ASSERT(io);
    io->udp=nc_test_socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);NC_ASSERT(io->udp>=0);
    io->cpu_affinity_auto=true;io->udp_connect=true;NC_ASSERT(!nc_cpu_affinity_get(&io->cpu_original));
    io->affinity_incoming_cpu=io->affinity_owner_cpu=io->affinity_writer_cpu=io->affinity_sender_cpu=-1;
    return io;
}
static void auto_fixture_free(nc_linux *io) {
    if (io->cpu_owner_active) {
        nc_test_affinity_config(15,0,UINT_MAX,0,0);
        NC_ASSERT(nc_linux_affinity_restore(io)==0);
    }
    NC_ASSERT(nc_test_close(io->udp)==0);free(io);NC_ASSERT(!nc_test_open_fds());
}
static void auto_observe(nc_linux *io,int incoming,uint64_t ms) {
    nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
    ++io->udp_rx_messages;nc_linux_affinity_auto_check(io,ms);
}
static void auto_affinity_cadence_and_two_collision_checks(void) {
    nc_linux *io=auto_fixture();
    nc_linux_affinity_auto_check(io,1000);NC_ASSERT(!nc_test_calls("getsockopt"));
    auto_observe(io,0,1000);
    NC_ASSERT(io->affinity_owner_cpu==1 && io->affinity_writer_cpu==-1 && io->affinity_auto_moves==1);
    auto_observe(io,1,5999);NC_ASSERT(nc_test_calls("getsockopt")==1 && io->affinity_auto_moves==1);
    nc_linux_affinity_auto_check(io,6000);
    NC_ASSERT(nc_test_calls("getsockopt")==2 && io->cpu_auto_collision && io->affinity_auto_moves==1);
    nc_linux_affinity_auto_check(io,11000);NC_ASSERT(nc_test_calls("getsockopt")==2);
    auto_observe(io,1,11000);
    NC_ASSERT(nc_test_calls("getsockopt")==3 && io->affinity_owner_cpu==2 && io->affinity_auto_moves==2);
    auto_observe(io,2,16000);NC_ASSERT(io->cpu_auto_collision && io->affinity_auto_moves==2);
    auto_observe(io,0,21000);NC_ASSERT(!io->cpu_auto_collision && io->affinity_auto_moves==2);
    auto_observe(io,2,26000);NC_ASSERT(io->cpu_auto_collision && io->affinity_auto_moves==2);
    auto_fixture_free(io);
}
static void auto_affinity_invalid_incoming_restores_and_can_resume(void) {
    nc_linux *io=auto_fixture();
    auto_observe(io,-1,1000);NC_ASSERT(!io->cpu_owner_active && !io->affinity_auto_moves);
    auto_observe(io,0,6000);NC_ASSERT(io->cpu_owner_active && io->affinity_owner_cpu==1);
    auto_observe(io,9,11000);
    NC_ASSERT(!io->cpu_owner_active && io->affinity_owner_cpu==-1 && io->affinity_incoming_cpu==9);
    auto_observe(io,2,16000);NC_ASSERT(io->affinity_owner_cpu==3 && io->affinity_auto_moves==2);
    auto_fixture_free(io);
}
static void auto_affinity_getsockopt_and_owner_set_failures_disable(void) {
    for (unsigned which=0;which<3;++which) {
        nc_linux *io=auto_fixture();
        if (which==0) nc_test_socket_option(SO_INCOMING_CPU,NULL,0,ENOPROTOOPT);
        if (which==1) {
            int cpu=0;nc_test_socket_option(SO_INCOMING_CPU,&cpu,1,0);
        }
        if (which==2) {
            int cpu=0;nc_test_socket_option(SO_INCOMING_CPU,&cpu,sizeof cpu,0);
            nc_test_affinity_config(15,0,1,EACCES,0);
        }
        io->udp_rx_messages=1;nc_linux_affinity_auto_check(io,1000);
        NC_ASSERT(io->cpu_auto_disabled && !io->cpu_owner_active && io->affinity_owner_cpu==-1);
        unsigned queries=nc_test_calls("getsockopt");
        auto_observe(io,0,6000);NC_ASSERT(nc_test_calls("getsockopt")==queries);
        auto_fixture_free(io);
    }
}
static void auto_affinity_restore_failure_disables_and_retries_at_exit(void) {
    nc_linux *io=auto_fixture();auto_observe(io,0,1000);
    nc_test_affinity_config(15,0,UINT_MAX,0,EPERM);
    auto_observe(io,-1,6000);
    NC_ASSERT(io->cpu_auto_disabled && io->cpu_owner_active && io->affinity_owner_cpu==-1);
    auto_fixture_free(io);
}
static void auto_affinity_writer_relocation_uses_published_tid(void) {
    for (unsigned fail_writer=0;fail_writer<2;++fail_writer) {
        nc_linux *io=auto_fixture();int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
        sigset_t mask,old;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&mask,&old));
        NC_ASSERT(!nc_tun_writer_create(1420,&io->tun_writer));
        NC_ASSERT(!nc_tun_writer_enable_auto_cpu(io->tun_writer));
        NC_ASSERT(!nc_tun_writer_start(io->tun_writer,descriptors[1]));
        if (fail_writer) nc_test_affinity_config(15,0,2,EACCES,0);
        auto_observe(io,0,1000);
        if (fail_writer) NC_ASSERT(io->cpu_auto_disabled && !io->cpu_owner_active && !io->affinity_auto_moves);
        else {
            NC_ASSERT(io->affinity_owner_cpu==1 && io->affinity_writer_cpu==2);
            auto_observe(io,2,6000);NC_ASSERT(io->affinity_auto_moves==1 && io->cpu_auto_collision);
            auto_observe(io,2,11000);
            NC_ASSERT(io->affinity_owner_cpu==3 && io->affinity_writer_cpu==1023 && io->affinity_auto_moves==2);
            auto_observe(io,-1,16000);
            NC_ASSERT(io->affinity_writer_cpu==-1 && io->affinity_owner_cpu==-1 && !io->cpu_owner_active);
        }
        nc_test_affinity_call notes[32];size_t count=nc_test_affinity_snapshot(notes,32);bool writer_seen=false;
        for (size_t i=0;i<count;++i) if (!strcmp(notes[i].name,"sched_setaffinity_tid") && notes[i].tid>0) {
            writer_seen=true;NC_ASSERT(pthread_equal(notes[i].thread,pthread_self()));
        }
        NC_ASSERT(writer_seen && !nc_tun_writer_stop(io->tun_writer));
        NC_ASSERT(!nc_tun_writer_destroy(io->tun_writer));io->tun_writer=NULL;
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
        NC_ASSERT(!syscall(SYS_close,descriptors[0]) && !syscall(SYS_close,descriptors[1]));
        auto_fixture_free(io);
    }
}
static void auto_affinity_writer_tid_stays_alive_after_error_until_stop(void) {
    nc_linux *io=auto_fixture();int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
    sigset_t mask,old;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&mask,&old));
    NC_ASSERT(!nc_tun_writer_create(1420,&io->tun_writer));
    NC_ASSERT(!nc_tun_writer_enable_auto_cpu(io->tun_writer));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer,descriptors[1]));
    auto_observe(io,0,1000);
    nc_test_affinity_call notes[8];size_t count=nc_test_affinity_snapshot(notes,8);long tid=0;
    for (size_t i=0;i<count;++i) if (!strcmp(notes[i].name,"sched_setaffinity_tid") && notes[i].tid>0) tid=notes[i].tid;
    NC_ASSERT(tid>0 && !syscall(SYS_close,descriptors[1]));
    const uint8_t byte=1;NC_ASSERT(!nc_tun_writer_enqueue(io->tun_writer,&byte,1));
    NC_ASSERT(!nc_tun_writer_kick(io->tun_writer));
    struct pollfd ready={nc_tun_writer_ready_fd(io->tun_writer),POLLIN,0};
    NC_ASSERT(syscall(SYS_poll,&ready,1,1000)>0 && (ready.revents&POLLIN));
    NC_ASSERT(nc_tun_writer_error(io->tun_writer)==EBADF);
    /* Let the worker finish its error path. It must remain a live task,
     * even while the owner is delayed before its later STOP/join. */
    NC_ASSERT(!syscall(SYS_poll,NULL,0,25));
    NC_ASSERT(!syscall(SYS_tgkill,getpid(),tid,0));
    NC_ASSERT(!nc_tun_writer_repin(io->tun_writer,3,&io->cpu_original));
    NC_ASSERT(!nc_tun_writer_stop(io->tun_writer));
    nc_tun_writer_stats stats;NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&stats));
    NC_ASSERT(stats.failed==1 && !stats.delivered);
    NC_ASSERT(!nc_tun_writer_destroy(io->tun_writer));io->tun_writer=NULL;
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
    NC_ASSERT(!syscall(SYS_close,descriptors[0]));auto_fixture_free(io);
}
static void auto_affinity_sender_relocation_uses_distinct_live_tid(void) {
    for (unsigned with_writer=0;with_writer<2;++with_writer) for (unsigned fail_sender=0;fail_sender<2;++fail_sender) {
        nc_linux *io=auto_fixture();
        int sockets[2];NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,sockets));
        int udp=sockets[0];int descriptors[2]={-1,-1};
        sigset_t mask,old;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&mask,&old));
        if (with_writer) {
            NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
            NC_ASSERT(!nc_tun_writer_create(1420,&io->tun_writer));
            NC_ASSERT(!nc_tun_writer_enable_auto_cpu(io->tun_writer));
            NC_ASSERT(!nc_tun_writer_start(io->tun_writer,descriptors[1]));
        }
        NC_ASSERT(!nc_udp_sender_create(false,&io->udp_sender));
        NC_ASSERT(!nc_udp_sender_enable_auto_cpu(io->udp_sender));
        NC_ASSERT(!nc_udp_sender_start(io->udp_sender,udp,false,(nc_endpoint){{127,0,0,1},9}));
        unsigned sender_cpu=with_writer ? 3u : 2u;
        if (fail_sender) nc_test_affinity_config(15,0,sender_cpu,EACCES,0);
        auto_observe(io,0,1000);
        if (fail_sender) {
            NC_ASSERT(io->cpu_auto_disabled && !io->cpu_owner_active && !io->affinity_auto_moves);
            NC_ASSERT(io->affinity_owner_cpu==-1 && io->affinity_writer_cpu==-1 && io->affinity_sender_cpu==-1);
        } else {
            NC_ASSERT(io->affinity_owner_cpu==1 && io->affinity_writer_cpu==(with_writer ? 2 : -1));
            NC_ASSERT(io->affinity_sender_cpu==(int)sender_cpu && io->affinity_auto_moves==1);
            auto_observe(io,(int)sender_cpu,6000);
            NC_ASSERT(io->cpu_auto_collision && io->affinity_auto_moves==1);
            auto_observe(io,(int)sender_cpu,11000);
            nc_cpu_choice expected=nc_cpu_affinity_choose((int)sender_cpu,&io->cpu_original,with_writer!=0,true);
            NC_ASSERT(io->affinity_owner_cpu==expected.owner && io->affinity_writer_cpu==expected.writer);
            NC_ASSERT(io->affinity_sender_cpu==expected.sender && io->affinity_auto_moves==2);
            auto_observe(io,-1,16000);
            NC_ASSERT(!io->cpu_owner_active && io->affinity_sender_cpu==-1 && io->affinity_writer_cpu==-1);
        }
        nc_test_affinity_call notes[64];size_t count=nc_test_affinity_snapshot(notes,64);long tids[2]={0};unsigned distinct=0;
        for (size_t i=0;i<count;++i) if (!strcmp(notes[i].name,"sched_setaffinity_tid") && notes[i].tid>0) {
            NC_ASSERT(pthread_equal(notes[i].thread,pthread_self()));
            if (!distinct || (notes[i].tid!=tids[0] && distinct<2)) tids[distinct++]=notes[i].tid;
        }
        NC_ASSERT(distinct==(with_writer ? 2u : 1u));
        NC_ASSERT(!nc_udp_sender_stop(io->udp_sender) && !nc_udp_sender_destroy(io->udp_sender));io->udp_sender=NULL;
        if (with_writer) {
            NC_ASSERT(!nc_tun_writer_stop(io->tun_writer) && !nc_tun_writer_destroy(io->tun_writer));io->tun_writer=NULL;
            NC_ASSERT(!syscall(SYS_close,descriptors[0]) && !syscall(SYS_close,descriptors[1]));
        }
        NC_ASSERT(!syscall(SYS_close,udp) && !syscall(SYS_close,sockets[1]) && !pthread_sigmask(SIG_SETMASK,&old,NULL));
        auto_fixture_free(io);
    }
}
static ssize_t sender_affinity_send_error(void *context,int fd,const void *bytes,size_t len,int flags,
        const struct sockaddr *to,socklen_t address_len) {
    (void)context;(void)fd;(void)bytes;(void)len;(void)flags;(void)to;(void)address_len;
    errno=EBADF;return -1;
}
static void auto_affinity_sender_tid_stays_alive_after_error_until_stop(void) {
    nc_linux *io=auto_fixture();
    int sockets[2];NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,sockets));
    int udp=sockets[0];
    sigset_t mask,old;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&mask,&old));
    NC_ASSERT(!nc_udp_sender_create(false,&io->udp_sender));
    nc_udp_sender_test_hooks hooks={.sendto=sender_affinity_send_error};
    NC_ASSERT(!nc_udp_sender_test_configure(io->udp_sender,&hooks));
    NC_ASSERT(!nc_udp_sender_enable_auto_cpu(io->udp_sender));
    NC_ASSERT(!nc_udp_sender_start(io->udp_sender,udp,false,(nc_endpoint){{127,0,0,1},9}));
    auto_observe(io,0,1000);
    nc_test_affinity_call notes[8];size_t count=nc_test_affinity_snapshot(notes,8);long tid=0;
    for (size_t i=0;i<count;++i) if (!strcmp(notes[i].name,"sched_setaffinity_tid") && notes[i].tid>0) tid=notes[i].tid;
    NC_ASSERT(tid>0);nc_buf wire={0};NC_ASSERT(!nc_udp_sender_acquire(io->udp_sender,&wire));
    wire.data[0]=1;NC_ASSERT(!nc_udp_sender_publish(io->udp_sender,1,(nc_endpoint){{127,0,0,1},9},NC_TRANSPORT));
    NC_ASSERT(!nc_udp_sender_kick(io->udp_sender));
    struct pollfd ready={nc_udp_sender_ready_fd(io->udp_sender),POLLIN,0};
    NC_ASSERT(syscall(SYS_poll,&ready,1,1000)>0 && (ready.revents&POLLIN));
    NC_ASSERT(nc_udp_sender_error(io->udp_sender)==EBADF);
    NC_ASSERT(!syscall(SYS_poll,NULL,0,25) && !syscall(SYS_tgkill,getpid(),tid,0));
    NC_ASSERT(!nc_udp_sender_repin(io->udp_sender,3,&io->cpu_original));
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));
    nc_udp_sender_stats stats;NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats));
    NC_ASSERT(stats.errors==1 && !stats.packets && stats.cancelled==1);
    NC_ASSERT(!nc_udp_sender_destroy(io->udp_sender));io->udp_sender=NULL;
    NC_ASSERT(!syscall(SYS_close,udp) && !syscall(SYS_close,sockets[1]) && !pthread_sigmask(SIG_SETMASK,&old,NULL));auto_fixture_free(io);
}
static unsigned auto_loop_failure;
static void auto_loop_poll(unsigned index) {
    if (index>3) return;
    nc_test_clock((nc_time){1000+(uint64_t)(index-1)*5000,1700000000,0});
    const uint8_t bad_wire[4]={0};nc_test_rx((nc_span){bad_wire,sizeof bad_wire},nc_test_source,0);
    int cpu=index==1 ? 0 : 1;
    nc_test_socket_option(SO_INCOMING_CPU,&cpu,sizeof cpu,auto_loop_failure==1 ? ENOPROTOOPT : 0);
}
static void auto_affinity_loop_samples_receive_batches_and_keeps_running_on_errors(void) {
    for (unsigned failure=0;failure<3;++failure) {
        nc_test_linux_reset();auto_loop_failure=failure;
        nc_test_affinity_config(15,0,failure==2 ? 1 : UINT_MAX,failure==2 ? EPERM : 0,0);
        nc_settings s;nc_test_settings(&s);s.listen_port=0;
        nc_netplan p={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
            .router_gateway4={4,{172,31,32,1}},.cpu_affinity_auto=true,.udp_connect=true};
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        nc_crypto *crypto=NULL;nc_engine *engine=NULL;
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&s,(nc_time){1000,1700000000,0},&engine)==NC_OK);
        nc_test_poll_script(3,auto_loop_poll);
        NC_ASSERT(nc_linux_run(io,engine)==0);
        NC_ASSERT(io->udp_rx_messages==3 && !io->cpu_owner_active);
        NC_ASSERT(io->affinity_auto_moves==(failure ? 0u : 2u));
        NC_ASSERT(io->cpu_auto_disabled==(failure!=0));
        unsigned queries=0;
        for (size_t i=0;i<nc_test_journal_count;++i)
            if (!strcmp(nc_test_journal[i].name,"getsockopt") && nc_test_journal[i].arg==SO_INCOMING_CPU) ++queries;
        NC_ASSERT(queries==(failure ? 1u : 3u));
        nc_engine_free(engine);nc_crypto_free(crypto);nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
static void outbound_first_packet_starts_bounded_attempt(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_empty(c,&s,(nc_time){0,1,0}); uint8_t ip[24]; nc_test_ip4(ip,true);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,24},(nc_time){0,1,0})==NC_OK);
    nc_stats st; nc_engine_stats(e,&st);
    NC_ASSERT(st.state==NC_HANDSHAKING && st.queued==1);
    NC_ASSERT(nc_engine_deadline(e)!=UINT64_MAX);
    nc_engine_free(e); nc_crypto_free(c);
}
/* The Go callback checks > max BEFORE increment: default initial+19 retries,
 * then give-up, no implicit retry loop on an already staged queue. */
static void default19_retries_then_flush_and_delayed_partial_wipe(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={0,1700000000,0}; nc_engine *e=nc_test_empty(c,&s,now);
    uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,24},now)==NC_OK);
    for (unsigned i=0;i<20;++i) {
        nc_engine_tick(e,now);
        if (i) NC_ASSERT(e->attempts==nc_fixture_timers_callsite_retries_expected_attempts[i-1]);
        NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_INIT);
        nc_engine_sent(e,NC_OK,now);
        NC_ASSERT(e->retry_due>=now.mono_ms+5000 && e->retry_due<=now.mono_ms+5333);
        now.mono_ms=e->retry_due; ++now.unix_sec;
    }
    nc_engine_tick(e,now); nc_stats st; nc_engine_stats(e,&st);
    NC_ASSERT(st.retries==19 && st.handshakes==nc_fixture_timers_callsite_retries_expected_transmissions && !st.queued && st.state==NC_IDLE);
    NC_ASSERT(e->zero_due==now.mono_ms+nc_fixture_timers_callsite_retries_expected_zero_ms && e->wg->hs.state==NC_INIT);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_EMPTY);
    now.mono_ms=e->zero_due; nc_engine_tick(e,now);
    NC_ASSERT(!e->wg->hs.state && nc_engine_deadline(e)==UINT64_MAX);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_INIT);
    nc_engine_free(e); nc_crypto_free(c);
}
static void sampled_calls_and_monotonic64(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={UINT64_C(4294968000),1700000000,0}; nc_engine *e=nc_test_empty(c,&s,now);
    e->s.timers[NC_REKEY_TIMEOUT]=(nc_range){3,7}; e->s.timers[NC_KEEPALIVE_TIMEOUT]=(nc_range){8,12};
    e->s.timers[NC_REJECT_AFTER]=(nc_range){150,190};
    const uint8_t tape[]={0,0,0,0, 4,0,0,0}; uint64_t first,second;
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape})==NC_OK);
    NC_ASSERT(nc_sched_pick(e,NC_REKEY_TIMEOUT,&first)==NC_OK && first==3000);
    NC_ASSERT(nc_sched_pick(e,NC_REKEY_TIMEOUT,&second)==NC_OK && second==7000);
    nc_test_crypto_random(c,(nc_span){0}); NC_ASSERT(nc_sched_expiry(e)==190000);
    uint8_t p[24],bytes[1600]; nc_test_ip4(p,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK); now.unix_sec=1; nc_engine_sent(e,NC_OK,now);
    NC_ASSERT(e->retry_due>=now.mono_ms+3000 && e->retry_due<=now.mono_ms+7333);
    uint64_t deadline=e->retry_due; nc_engine_tick(e,(nc_time){now.mono_ms-1,UINT64_MAX,0});
    NC_ASSERT(e->retry_due==deadline);
    NC_ASSERT(nc_sched_add(UINT64_MAX-2,10)==UINT64_MAX-1);
    nc_engine_free(e); nc_crypto_free(c);
}
static void zero_inclusive_is_delayed_and_work_is_bounded(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={0,1700000000,0}; nc_engine *e=nc_test_empty(c,&s,now);
    e->s.timers[NC_REKEY_TIMEOUT]=(nc_range){0,1}; e->s.timers[NC_MAX_ATTEMPTS]=(nc_range){1,1};
    e->s.jc=UINT32_MAX; e->s.jmin=e->s.jmax=0;
    uint8_t p[24],bytes[1600]; nc_test_ip4(p,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==0 && !out.len);
    NC_ASSERT(e->work_due>now.mono_ms);
    for (unsigned i=0;i<3;++i) {
        now.mono_ms=e->work_due; nc_engine_tick(e,now);
        if (i<2) { NC_ASSERT(e->active && e->work_due>now.mono_ms); }
    }
    nc_stats st; nc_engine_stats(e,&st); NC_ASSERT(!st.queued && !e->active && st.retries==2);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_AGAIN && e->prelude.pending);
    nc_engine_sent(e,NC_SYS,now);
    ++now.mono_ms; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_EMPTY);
    nc_engine_free(e); nc_crypto_free(c);
}
static void failed_work_budget_and_exact_expiry_deadline(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); uint8_t p[24],byte;
    nc_test_ip4(p,true); nc_buf out={&byte,1,0}; nc_kind k;
    NC_ASSERT(nc_engine_deadline(e)==f.now.mono_ms+180000);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},f.now)==NC_OK);
    for (unsigned i=0;i<8;++i) NC_ASSERT(nc_engine_next(e,f.now,&out,&k)==NC_LIMIT && !out.len);
    NC_ASSERT(nc_engine_next(e,f.now,&out,&k)==NC_AGAIN);
    NC_ASSERT(nc_engine_deadline(e)==f.now.mono_ms+1);
    nc_time now=f.now; now.mono_ms+=180000; nc_engine_tick(e,now);
    NC_ASSERT(!nc_wg_keypairs(e->wg) && e->active && e->stats.state==NC_HANDSHAKING);
    NC_ASSERT(e->work_due>now.mono_ms);
    nc_engine_free(e); nc_crypto_free(c);
}
static void pinned_callsite_sample_trace_and_receiving_strict_boundary(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f);
    e->s.timers[NC_REKEY_TIMEOUT]=(nc_range){3,7}; e->s.timers[NC_KEEPALIVE_TIMEOUT]=(nc_range){8,12}; e->s.timers[NC_REJECT_AFTER]=(nc_range){150,190};
    uint8_t tape[80];
    for (unsigned i=0;i<4;++i) {
        nc_store_le32(tape+20*i,i%2 ? 4 : 0); nc_store_le32(tape+20*i+4,i%2 ? 333 : 0);
        nc_store_le32(tape+20*i+8,i%2 ? 4 : 0); nc_store_le32(tape+20*i+12,i%2 ? 333 : 0);
        nc_store_le32(tape+20*i+16,i%2 ? 40 : 0);
    }
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape})==NC_OK);
    for (unsigned i=0;i<4;++i) {
        nc_send_timing plan; uint64_t reject;
        NC_ASSERT(nc_sched_prepare_send(e,NC_TRANSPORT,true,&plan)==NC_OK && plan.new_handshake==nc_fixture_timers_callsite_ranges_expected_new_ms[i]);
        NC_ASSERT(nc_sched_prepare_send(e,NC_INIT,false,&plan)==NC_OK && plan.retry==nc_fixture_timers_callsite_ranges_expected_retry_ms[i]);
        NC_ASSERT(nc_sched_pick(e,NC_REJECT_AFTER,&reject)==NC_OK && reject-11000==nc_fixture_timers_callsite_ranges_expected_receive_ms[i]);
    }
    nc_test_crypto_random(c,(nc_span){0}); nc_engine_free(e);
    nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
    nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    uint8_t p[24],bytes[1600],ipbytes[1600]; nc_test_ip4(p,false);
    nc_buf wire={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0}; nc_rx_result r;
    now.mono_ms+=165000;
    NC_ASSERT(nc_wg_seal(b->wg,4,(nc_span){p,24},now,180000,&wire)==NC_OK);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,wire.len},nc_test_source,now,&ip,&r)==NC_OK && !a->active && !a->sent_minute);
    ++now.mono_ms;
    NC_ASSERT(nc_wg_seal(b->wg,4,(nc_span){p,24},now,180000,&wire)==NC_OK);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,wire.len},nc_test_source,now,&ip,&r)==NC_OK && a->active && a->sent_minute);
    NC_ASSERT(a->keepalive_due==now.mono_ms-1+10000 && a->another_keepalive && a->new_due==NC_NEVER);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void sending_refresh_strict_boundary_and_old_key_gate(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); e->s.timers[NC_REKEY_AFTER]=(nc_range){1,1};
    uint8_t p[24],bytes[1600]; nc_test_ip4(p,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    nc_time now=f.now; now.mono_ms+=1000;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(e,NC_OK,now);
    NC_ASSERT(!e->active); ++now.mono_ms; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(e,NC_OK,now);
    NC_ASSERT(e->stats.state==NC_REKEYING && nc_wg_keypairs(e->wg)==1);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_INIT); nc_engine_sent(e,NC_OK,now);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(e,NC_OK,now);
    nc_engine_free(e); nc_crypto_free(c);
}
static void persistent25_and_zero_disabled_only_persistent(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); e->s.persistent_keepalive=25;
    uint8_t p[24],bytes[1600]; nc_test_ip4(p,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){p,24},f.now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,f.now,&out,&k)==NC_OK); nc_engine_sent(e,NC_OK,f.now);
    NC_ASSERT(e->persistent_due==26000 && e->new_due>=16000 && e->new_due<=16333);
    e->new_due=NC_NEVER; nc_time now=f.now; now.mono_ms=26000; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(e,NC_OK,now);
    e->s.persistent_keepalive=0; now.mono_ms=51000; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_EMPTY && e->persistent_due==NC_NEVER);
    nc_engine_free(e); nc_crypto_free(c);
}
const nc_test_case nc_scheduler_tests[]={
    {"scheduler","auto_affinity_sender_relocation_uses_distinct_live_tid",auto_affinity_sender_relocation_uses_distinct_live_tid},
    {"scheduler","auto_affinity_sender_tid_stays_alive_after_error_until_stop",auto_affinity_sender_tid_stays_alive_after_error_until_stop},
    {"scheduler","auto_affinity_sender_uses_free_cpu_then_shares_writer",auto_affinity_sender_uses_free_cpu_then_shares_writer},
    {"scheduler","auto_affinity_selection_all_four_receive_cpus",auto_affinity_selection_all_four_receive_cpus},
    {"scheduler","auto_affinity_selection_invalid_single_and_sparse_masks",auto_affinity_selection_invalid_single_and_sparse_masks},
    {"scheduler","auto_affinity_cadence_and_two_collision_checks",auto_affinity_cadence_and_two_collision_checks},
    {"scheduler","auto_affinity_invalid_incoming_restores_and_can_resume",auto_affinity_invalid_incoming_restores_and_can_resume},
    {"scheduler","auto_affinity_getsockopt_and_owner_set_failures_disable",auto_affinity_getsockopt_and_owner_set_failures_disable},
    {"scheduler","auto_affinity_restore_failure_disables_and_retries_at_exit",auto_affinity_restore_failure_disables_and_retries_at_exit},
    {"scheduler","auto_affinity_writer_relocation_uses_published_tid",auto_affinity_writer_relocation_uses_published_tid},
    {"scheduler","auto_affinity_writer_tid_stays_alive_after_error_until_stop",auto_affinity_writer_tid_stays_alive_after_error_until_stop},
    {"scheduler","auto_affinity_loop_samples_receive_batches_and_keeps_running_on_errors",auto_affinity_loop_samples_receive_batches_and_keeps_running_on_errors},
    {"scheduler","outbound_first_packet_starts_bounded_attempt",outbound_first_packet_starts_bounded_attempt},
    {"scheduler","default19_retries_then_flush_and_delayed_partial_wipe",default19_retries_then_flush_and_delayed_partial_wipe},
    {"scheduler","sampled_calls_and_monotonic64",sampled_calls_and_monotonic64},
    {"scheduler","zero_inclusive_is_delayed_and_work_is_bounded",zero_inclusive_is_delayed_and_work_is_bounded},
    {"scheduler","sending_refresh_strict_boundary_and_old_key_gate",sending_refresh_strict_boundary_and_old_key_gate},
    {"scheduler","persistent25_and_zero_disabled_only_persistent",persistent25_and_zero_disabled_only_persistent},
    {"scheduler","failed_work_budget_and_exact_expiry_deadline",failed_work_budget_and_exact_expiry_deadline},
    {"scheduler","pinned_callsite_sample_trace_and_receiving_strict_boundary",pinned_callsite_sample_trace_and_receiving_strict_boundary},
};
const size_t nc_scheduler_test_count=sizeof nc_scheduler_tests/sizeof *nc_scheduler_tests;
