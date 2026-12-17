#include "engine_support.h"
#include "fixtures.h"
#include "../src/engine_internal.h"
#include "../src/wg/core.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include <pthread.h>
/* Sender callbacks and real worker descriptors bypass owner-only doubles. */
#undef sendto
#undef poll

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
    io->tunnel.udp=nc_test_socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);NC_ASSERT(io->tunnel.udp>=0);
    io->cpu_affinity_auto=true;io->tunnel.udp_connect=true;NC_ASSERT(!nc_cpu_affinity_get(&io->cpu_original));
    io->affinity_incoming_cpu=io->affinity_owner_cpu=io->affinity_writer_cpu=io->affinity_sender_cpu=-1;
    return io;
}
static void auto_fixture_free(nc_linux *io) {
    if (io->cpu_owner_active) {
        nc_test_affinity_config(15,0,UINT_MAX,0,0);
        NC_ASSERT(nc_linux_affinity_restore(io)==0);
    }
    NC_ASSERT(nc_test_close(io->tunnel.udp)==0);free(io);NC_ASSERT(!nc_test_open_fds());
}
static void auto_observe(nc_linux *io,int incoming,uint64_t ms) {
    nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
    ++io->tunnel.udp_rx_messages;nc_linux_affinity_auto_check(io,&io->tunnel,ms);
}
static void auto_affinity_cadence_and_two_collision_checks(void) {
    nc_linux *io=auto_fixture();
    nc_linux_affinity_auto_check(io,&io->tunnel,1000);NC_ASSERT(!nc_test_calls("getsockopt"));
    auto_observe(io,0,1000);
    NC_ASSERT(io->affinity_owner_cpu==1 && io->affinity_writer_cpu==-1 && io->affinity_auto_moves==1);
    auto_observe(io,1,5999);NC_ASSERT(nc_test_calls("getsockopt")==1 && io->affinity_auto_moves==1);
    nc_linux_affinity_auto_check(io,&io->tunnel,6000);
    NC_ASSERT(nc_test_calls("getsockopt")==2 && io->cpu_auto_collision && io->affinity_auto_moves==1);
    nc_linux_affinity_auto_check(io,&io->tunnel,11000);NC_ASSERT(nc_test_calls("getsockopt")==2);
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
        io->tunnel.udp_rx_messages=1;nc_linux_affinity_auto_check(io,&io->tunnel,1000);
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
    NC_ASSERT(poll(&ready,1,1000)>0 && (ready.revents&POLLIN));
    NC_ASSERT(nc_tun_writer_error(io->tun_writer)==EBADF);
    /* Let the worker finish its error path. It must remain a live task,
     * even while the owner is delayed before its later STOP/join. */
    NC_ASSERT(!poll(NULL,0,25));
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
    NC_ASSERT(poll(&ready,1,1000)>0 && (ready.revents&POLLIN));
    NC_ASSERT(nc_udp_sender_error(io->udp_sender)==EBADF);
    NC_ASSERT(!poll(NULL,0,25) && !syscall(SYS_tgkill,getpid(),tid,0));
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
        NC_ASSERT(io->tunnel.udp_rx_messages==3 && !io->cpu_owner_active);
        NC_ASSERT(io->affinity_auto_moves==(failure ? 0u : 2u));
        NC_ASSERT(io->cpu_auto_disabled==(failure!=0));
        unsigned queries=0;
        for (size_t i=0;i<nc_test_journal_count;++i)
            if (!strcmp(nc_test_journal[i].name,"getsockopt") && nc_test_journal[i].arg==SO_INCOMING_CPU) ++queries;
        NC_ASSERT(queries==(failure ? 1u : 3u));
        nc_engine_free(engine);nc_crypto_free(crypto);nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
typedef struct {
    nc_linux *io;
    int pipes[2][2],sockets[2];
    sigset_t old;
} owner_workers;
static owner_workers owner_workers_start(nc_cpu_mask original,bool excluded) {
    owner_workers fixture={0};fixture.io=auto_fixture();nc_linux *io=fixture.io;
    nc_test_affinity_mask_config(&original,sizeof original);
    NC_ASSERT(!nc_cpu_affinity_get(&io->cpu_original));
    io->cpu_affinity_owner_only=true;io->cpu_affinity_others_excl=excluded;io->affinity_writer2_cpu=-1;
    sigset_t blocked;sigemptyset(&blocked);sigaddset(&blocked,SIGINT);sigaddset(&blocked,SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&fixture.old));
    nc_tun_writer **writers[]={&io->tun_writer,&io->tun_writer2};
    for (unsigned i=0;i<2;++i) {
        NC_ASSERT(!pipe2(fixture.pipes[i],O_NONBLOCK|O_CLOEXEC));
        NC_ASSERT(!nc_tun_writer_create(1420,writers[i]));
        NC_ASSERT(!nc_tun_writer_enable_auto_cpu(*writers[i]));
        NC_ASSERT(!nc_tun_writer_start(*writers[i],fixture.pipes[i][1]));
    }
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fixture.sockets));
    NC_ASSERT(!nc_udp_sender_create(false,&io->udp_sender));
    NC_ASSERT(!nc_udp_sender_enable_auto_cpu(io->udp_sender));
    NC_ASSERT(!nc_udp_sender_start(io->udp_sender,fixture.sockets[0],false,(nc_endpoint){{127,0,0,1},9}));
    return fixture;
}
static void owner_workers_free(owner_workers *fixture) {
    nc_linux *io=fixture->io;NC_ASSERT(!nc_linux_affinity_restore(io));
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender) && !nc_udp_sender_destroy(io->udp_sender));io->udp_sender=NULL;
    nc_tun_writer **writers[]={&io->tun_writer,&io->tun_writer2};
    for (unsigned i=0;i<2;++i) {
        NC_ASSERT(!nc_tun_writer_stop(*writers[i]) && !nc_tun_writer_destroy(*writers[i]));*writers[i]=NULL;
        NC_ASSERT(!syscall(SYS_close,fixture->pipes[i][0]) && !syscall(SYS_close,fixture->pipes[i][1]));
    }
    NC_ASSERT(!syscall(SYS_close,fixture->sockets[0]) && !syscall(SYS_close,fixture->sockets[1]));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&fixture->old,NULL));auto_fixture_free(io);
}
/* Every worker mask is set by the owner through a distinct live kernel TID.
 * Return the set size so the same check proves owner-only makes no calls. */
static unsigned owner_worker_mask_notes(size_t start,const nc_cpu_mask *expected,long tids[3]) {
    nc_test_affinity_call notes[64];size_t count=nc_test_affinity_snapshot(notes,64);NC_ASSERT(count<=64);
    unsigned masks=0;
    for (size_t i=start;i<count;++i) if (!strcmp(notes[i].name,"sched_maskaffinity_tid")) {
        NC_ASSERT(!notes[i].error && notes[i].tid>0 && notes[i].mask_bytes==sizeof *expected);
        NC_ASSERT(!memcmp(notes[i].mask,expected,sizeof *expected) && pthread_equal(notes[i].thread,pthread_self()));
        NC_ASSERT(masks<3);tids[masks++]=notes[i].tid;
    }
    if (masks) NC_ASSERT(masks==3 && tids[0]!=tids[1] && tids[0]!=tids[2] && tids[1]!=tids[2]);
    return masks;
}
static void owner_affinity_masks_include_sparse_wide_and_single_cpu(void) {
    for (unsigned excluded=0;excluded<2;++excluded) for (unsigned row=0;row<5;++row) {
        nc_cpu_mask original={0},expected={0};int incoming,owner,other_cpu=-1;
        if (row==0) {original=auto_mask(15);expected=auto_mask(13);incoming=0;owner=1;}
        else if (row==1) {
            original=auto_mask((UINT64_C(1)<<2)|(UINT64_C(1)<<9)|(UINT64_C(1)<<63));
            original.words[127/(sizeof(unsigned long)*CHAR_BIT)]|=1UL<<(127%(sizeof(unsigned long)*CHAR_BIT));
            expected=original;expected.words[63/(sizeof(unsigned long)*CHAR_BIT)]&=~(1UL<<(63%(sizeof(unsigned long)*CHAR_BIT)));
            incoming=9;owner=63;
        } else if (row==2) {original=expected=auto_mask(8);incoming=owner=other_cpu=3;}
        else {
            original=auto_mask(1);unsigned high=row==3 ? 127u : 1023u;
            original.words[high/(sizeof(unsigned long)*CHAR_BIT)]|=1UL<<(high%(sizeof(unsigned long)*CHAR_BIT));
            expected=auto_mask(1);incoming=0;owner=(int)high;other_cpu=0;
        }
        owner_workers fixture=owner_workers_start(original,excluded!=0);nc_linux *io=fixture.io;
        size_t start=nc_test_affinity_snapshot(NULL,0);auto_observe(io,incoming,1000);
        NC_ASSERT(!io->cpu_auto_disabled && io->affinity_owner_cpu==owner && io->affinity_auto_moves==1);
        int expected_cpu=excluded ? other_cpu : -1;
        NC_ASSERT(io->affinity_writer_cpu==expected_cpu && io->affinity_writer2_cpu==expected_cpu && io->affinity_sender_cpu==expected_cpu);
        long tids[3]={0};NC_ASSERT(owner_worker_mask_notes(start,&expected,tids)==(excluded ? 3u : 0u));
        nc_test_affinity_call notes[64];size_t count=nc_test_affinity_snapshot(notes,64);
        NC_ASSERT(count-start==(excluded ? 4u : 1u));
        NC_ASSERT(!strcmp(notes[start].name,"sched_setaffinity_tid") && notes[start].tid==0 && notes[start].cpu==(unsigned)owner);
        size_t before_restore=count;NC_ASSERT(!nc_linux_affinity_restore(io) && !io->cpu_owner_active);
        count=nc_test_affinity_snapshot(notes,64);unsigned workers=0,owners=0;
        for (size_t i=before_restore;i<count;++i) {
            NC_ASSERT(!notes[i].error && notes[i].mask_bytes==sizeof original && !memcmp(notes[i].mask,&original,sizeof original));
            if (!strcmp(notes[i].name,"sched_restoreaffinity_tid")) {
                bool known=false;for (unsigned j=0;j<3;++j) if (notes[i].tid==tids[j]) known=true;
                NC_ASSERT(known);++workers;
            } else { NC_ASSERT(!strcmp(notes[i].name,"sched_restoreaffinity"));++owners; }
        }
        NC_ASSERT(workers==(excluded ? 3u : 0u) && owners==1);owner_workers_free(&fixture);
    }
}
static void owner_affinity_only_owner_collision_relocates_after_two_checks(void) {
    for (unsigned excluded=0;excluded<2;++excluded) {
        owner_workers fixture=owner_workers_start(auto_mask(15),excluded!=0);nc_linux *io=fixture.io;
        auto_observe(io,0,1000);NC_ASSERT(io->affinity_owner_cpu==1 && io->affinity_auto_moves==1);
        auto_observe(io,2,6000);NC_ASSERT(!io->cpu_auto_collision && io->affinity_auto_moves==1);
        unsigned queries=nc_test_calls("getsockopt");auto_observe(io,1,10999);
        NC_ASSERT(nc_test_calls("getsockopt")==queries && !io->cpu_auto_collision && io->affinity_auto_moves==1);
        nc_linux_affinity_auto_check(io,&io->tunnel,11000);
        NC_ASSERT(nc_test_calls("getsockopt")==queries+1 && io->cpu_auto_collision && io->affinity_auto_moves==1);
        nc_linux_affinity_auto_check(io,&io->tunnel,16000);NC_ASSERT(nc_test_calls("getsockopt")==queries+1);
        size_t start=nc_test_affinity_snapshot(NULL,0);auto_observe(io,1,16000);
        NC_ASSERT(!io->cpu_auto_collision && io->affinity_owner_cpu==2 && io->affinity_auto_moves==2);
        nc_cpu_mask expected=auto_mask(11);long tids[3]={0};
        NC_ASSERT(owner_worker_mask_notes(start,&expected,tids)==(excluded ? 3u : 0u));
        auto_observe(io,-1,21000);NC_ASSERT(!io->cpu_owner_active && io->affinity_owner_cpu==-1);
        NC_ASSERT(io->affinity_writer_cpu==-1 && io->affinity_writer2_cpu==-1 && io->affinity_sender_cpu==-1);
        owner_workers_free(&fixture);
    }
}
static void owner_affinity_mask_failure_restores_all_changed_roles_once(void) {
    for (unsigned fail_call=1;fail_call<=3;++fail_call) for (unsigned relocation=0;relocation<2;++relocation) {
        owner_workers fixture=owner_workers_start(auto_mask(15),true);nc_linux *io=fixture.io;
        if (relocation) {
            auto_observe(io,0,1000);auto_observe(io,1,6000);
            NC_ASSERT(io->affinity_auto_moves==1 && io->cpu_auto_collision);
        }
        nc_test_affinity_mask_fail(fail_call,EACCES);size_t start=nc_test_affinity_snapshot(NULL,0);
        FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
        NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
        auto_observe(io,relocation ? 1 : 0,relocation ? 11000 : 1000);
        unsigned queries=nc_test_calls("getsockopt");auto_observe(io,2,16000);
        NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !syscall(SYS_close,saved));
        char log[512];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
        NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
        const char *warning=strstr(log,"io_diag affinity_auto_disabled=1 errno=13\n");
        NC_ASSERT(warning && !strstr(warning+1,"io_diag affinity_auto_disabled=1") && nc_test_calls("getsockopt")==queries);
        NC_ASSERT(io->cpu_auto_disabled && !io->cpu_owner_active && io->affinity_owner_cpu==-1);
        NC_ASSERT(io->affinity_writer_cpu==-1 && io->affinity_writer2_cpu==-1 && io->affinity_sender_cpu==-1);
        NC_ASSERT(io->affinity_auto_moves==relocation);
        nc_test_affinity_call notes[64];size_t count=nc_test_affinity_snapshot(notes,64);unsigned failed=0,restores=0;
        nc_cpu_mask original=auto_mask(15);
        for (size_t i=start;i<count;++i) {
            if (!strcmp(notes[i].name,"sched_maskaffinity_tid") && notes[i].error==EACCES) ++failed;
            if (!strcmp(notes[i].name,"sched_restoreaffinity_tid")) {
                NC_ASSERT(!notes[i].error && !memcmp(notes[i].mask,&original,sizeof original));++restores;
            }
        }
        NC_ASSERT(failed==1 && restores>=(relocation ? 3u : fail_call-1));owner_workers_free(&fixture);
    }
}
static void owner_affinity_owner_failure_never_changes_worker_masks(void) {
    owner_workers fixture=owner_workers_start(auto_mask(15),false);nc_linux *io=fixture.io;
    nc_test_affinity_config(15,0,1,EPERM,0);size_t start=nc_test_affinity_snapshot(NULL,0);
    auto_observe(io,0,1000);NC_ASSERT(io->cpu_auto_disabled && !io->cpu_owner_active && !io->affinity_auto_moves);
    nc_test_affinity_call notes[64];size_t count=nc_test_affinity_snapshot(notes,64);
    NC_ASSERT(count==start+1 && notes[start].tid==0 && notes[start].error==EPERM);
    owner_workers_free(&fixture);
}
static void owner_affinity_restore_failure_retains_masks_for_exit_retry(void) {
    nc_cpu_mask original=auto_mask(15),excluded=auto_mask(13);
    owner_workers fixture=owner_workers_start(original,true);nc_linux *io=fixture.io;
    size_t start=nc_test_affinity_snapshot(NULL,0);auto_observe(io,0,1000);
    long tids[3]={0};NC_ASSERT(owner_worker_mask_notes(start,&excluded,tids)==3);
    nc_test_affinity_config(15,0,UINT_MAX,0,EPERM);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    auto_observe(io,-1,6000);auto_observe(io,0,11000);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !syscall(SYS_close,saved));
    char log[512];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    const char *warning=strstr(log,"io_diag affinity_auto_disabled=1 errno=1\n");
    NC_ASSERT(warning && !strstr(warning+1,"io_diag affinity_auto_disabled=1"));
    NC_ASSERT(io->cpu_auto_disabled && io->cpu_owner_active && io->cpu_writer_mask_active &&
        io->cpu_writer2_mask_active && io->cpu_sender_mask_active);
    nc_test_affinity_config(15,0,UINT_MAX,0,0);start=nc_test_affinity_snapshot(NULL,0);
    NC_ASSERT(!nc_linux_affinity_restore(io) && !io->cpu_owner_active && !io->cpu_writer_mask_active &&
        !io->cpu_writer2_mask_active && !io->cpu_sender_mask_active);
    nc_test_affinity_call notes[64];size_t count=nc_test_affinity_snapshot(notes,64);
    NC_ASSERT(count==start+4);unsigned workers=0,owners=0;
    for (size_t i=start;i<count;++i) {
        NC_ASSERT(!notes[i].error && notes[i].mask_bytes==sizeof original && !memcmp(notes[i].mask,&original,sizeof original));
        if (!strcmp(notes[i].name,"sched_restoreaffinity_tid")) {
            bool known=false;for (unsigned j=0;j<3;++j) if (notes[i].tid==tids[j]) known=true;
            NC_ASSERT(known);++workers;
        } else { NC_ASSERT(!strcmp(notes[i].name,"sched_restoreaffinity"));++owners; }
    }
    NC_ASSERT(workers==3 && owners==1);owner_workers_free(&fixture);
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
/* The staged queue may already be full, so there need not be another TUN
 * admission to start an exchange. Recover solely from advertised timers. */
static void failed_initial_work_retries_fifo_without_input(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned mode=0;mode<3;++mode) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now);
        uint8_t packet[24],bytes[1600],plain[24]; nc_test_ip4(packet,true);
        nc_buf out={bytes,sizeof bytes,0},ip={plain,sizeof plain,0}; nc_kind k; nc_rx_result r;
        if (mode==1) { a->s.jc=2; a->s.jmin=a->s.jmax=4; }
        for (unsigned i=0;i<NC_QUEUE_CAP;++i) {
            packet[20]=(uint8_t)i;
            NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
        }
        if (mode==1) {
            NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && !k && out.len==4);
            nc_engine_sent(a,NC_OK,now);
        }
        if (mode==2) {
            NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT);
            nc_engine_sent(a,NC_SYS,now);
        } else {
            NC_ASSERT(nc_test_crypto_random(c,(nc_span){0})==NC_OK);
            nc_test_crypto_rng_failure(c,1,true);
            NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_CRYPTO && !out.len);
        }
        NC_ASSERT(!a->pending && !a->stats.handshakes && !nc_wg_keypairs(a->wg));
        const uint64_t limit=now.mono_ms+5333;
        for (unsigned step=0;;++step) {
            uint64_t due=nc_engine_deadline(a);
            NC_ASSERT(step<2 && due>now.mono_ms && due<=limit);
            now.mono_ms=due; nc_engine_tick(a,now);
            nc_status status=nc_engine_next(a,now,&out,&k);
            if (status==NC_OK) break;
            NC_ASSERT(status==NC_AGAIN && !out.len);
        }
        /* A failed partial prelude must start from its first element. */
        if (mode==1) for (unsigned i=0;i<2;++i) {
            NC_ASSERT(!k && out.len==4); nc_engine_sent(a,NC_OK,now);
            NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK);
        }
        NC_ASSERT(k==NC_INIT && a->count==NC_QUEUE_CAP && a->stats.retries==1);
        nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
        NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_OK && k==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
        NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
        for (unsigned i=0;i<NC_QUEUE_CAP;++i) {
            nc_engine_tick(a,now); packet[20]=(uint8_t)i;
            NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
            NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
            NC_ASSERT(r.transport && r.counter==i && ip.len==sizeof packet && !memcmp(plain,packet,sizeof packet));
        }
        NC_ASSERT(!a->count && !a->stats.queue_drops && a->stats.handshakes==1);
        nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c);
}
static void failed_initial_work_exhausts_original_budget(void) {
    nc_crypto *c=NULL; nc_settings s; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={1000,1700000000,0}; nc_engine *e=nc_test_empty(c,&s,now);
    e->s.timers[NC_MAX_ATTEMPTS]=(nc_range){1,1};
    uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    for (unsigned i=0;i<3;++i) {
        NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
        nc_test_crypto_fault(c,NC_CRYPTO,1);
        NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_CRYPTO && !out.len);
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        uint64_t start=now.mono_ms;
        for (unsigned step=0;;++step) {
            uint64_t due=nc_engine_deadline(e);
            NC_ASSERT(step<2 && due>now.mono_ms && due<=start+5333);
            now.mono_ms=due; nc_engine_tick(e,now);
            if (!e->count || nc_engine_deadline(e)==due) break;
        }
        NC_ASSERT(now.mono_ms>=start+1000 && !e->stats.tx && !e->stats.handshakes);
    }
    NC_ASSERT(e->stats.retries==2 && !e->count && !e->active && e->stats.state==NC_IDLE);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_EMPTY);
    nc_engine_free(e); nc_crypto_free(c);
}
static void failed_rekey_uses_old_pair_then_retries(void) {
    nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={1000,1700000000,0}; nc_test_pair(c,&sa,&sb,&a,&b,now); nc_test_exchange(a,b,now);
    now.mono_ms+=6000; now.unix_sec+=6; nc_engine_tick(a,now); nc_engine_rebind(a);
    uint8_t packet[24],bytes[1600],plain[24]; nc_test_ip4(packet,true); packet[20]=0x91;
    nc_buf out={bytes,sizeof bytes,0},ip={plain,sizeof plain,0}; nc_kind k; nc_rx_result r;
    NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_CRYPTO && !out.len);
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    ++now.mono_ms; nc_engine_tick(a,now);
    NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(r.transport && r.counter==1 && ip.len==sizeof packet && !memcmp(plain,packet,sizeof packet));
    uint64_t due=nc_engine_deadline(a);
    NC_ASSERT(due>now.mono_ms && due<=now.mono_ms+5333);
    now.mono_ms=due; now.unix_sec+=6; nc_test_exchange(a,b,now);
    NC_ASSERT(a->stats.retries==1 && a->stats.rekeys==1 && b->stats.rekeys==1);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
}
static void expired_full_queue_retries_failed_attempts_draw(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); nc_time now=f.now;
    e->s.timers[NC_MAX_ATTEMPTS]=(nc_range){2,4};
    uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
    for (unsigned i=0;i<NC_QUEUE_CAP;++i) NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
    now.mono_ms+=180000;
    nc_test_crypto_fault(c,NC_CRYPTO,1); nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_CRYPTO && !out.len && !nc_wg_keypairs(e->wg));
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    uint64_t due=nc_engine_deadline(e);
    NC_ASSERT(due>now.mono_ms && due<=now.mono_ms+5333);
    nc_engine_tick(e,now); NC_ASSERT(nc_engine_deadline(e)==due);
    now.mono_ms=due; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_INIT && e->count==NC_QUEUE_CAP);
    NC_ASSERT(e->max_attempts>=2 && e->max_attempts<=4);
    nc_engine_free(e); nc_crypto_free(c);
}
/* Unlike a demand-driven enqueue, rebind has to renew even an idle session.
 * A failed draw must neither stall the old key nor become an endless timer. */
static void failed_rebind_draw_retries_until_original_wipe(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned fail=0;fail<2;++fail) {
        nc_settings s; nc_wg_fixture f; nc_engine *e=nc_test_established(c,&s,&f); nc_time now=f.now;
        e->s.timers[NC_MAX_ATTEMPTS]=(nc_range){2,4};
        uint64_t wipe=e->zero_due;
        uint8_t packet[24],bytes[1600]; nc_test_ip4(packet,true); nc_buf out={bytes,sizeof bytes,0}; nc_kind k;
        nc_test_crypto_fault(c,NC_CRYPTO,1); nc_engine_rebind(e);
        for (unsigned step=0;;++step) {
            NC_ASSERT(step<540 && nc_engine_next(e,now,&out,&k)==NC_CRYPTO && !out.len);
            nc_test_crypto_fault(c,NC_CRYPTO,0);
            if (!step && !fail) {
                NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
                NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_TRANSPORT);
                nc_engine_sent(e,NC_OK,now);
            }
            uint64_t due=nc_engine_deadline(e);
            NC_ASSERT(!e->active && e->zero_due==wipe && due==now.mono_ms+1000);
            if (fail) nc_test_crypto_fault(c,NC_CRYPTO,1);
            now.mono_ms=due; nc_engine_tick(e,now);
            if (!fail || due==wipe) break;
        }
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        if (fail) {
            NC_ASSERT(!nc_wg_keypairs(e->wg) && nc_engine_deadline(e)==NC_NEVER);
            NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_EMPTY);
        } else {
            NC_ASSERT(nc_engine_next(e,now,&out,&k)==NC_OK && k==NC_INIT);
            NC_ASSERT(e->max_attempts>=2 && e->max_attempts<=4 && !e->stats.retries);
        }
        nc_engine_free(e);
    }
    nc_crypto_free(c);
}
/* A failed send or a response which expires during EAGAIN must not strand
 * the responder's queue. A successfully staged response still needs proof. */
static void queued_responder_recovers_after_response_failure(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned mode=0;mode<4;++mode) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now);
        uint8_t packet[24],bytes[1600],plain[24]; nc_test_ip4(packet,false);
        nc_buf out={bytes,sizeof bytes,0},ip={plain,sizeof plain,0}; nc_kind k; nc_rx_result r;
        NC_ASSERT(nc_engine_connect(a,now)==NC_OK && nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT);
        nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
        NC_ASSERT(nc_engine_enqueue(b,(nc_span){packet,sizeof packet},now)==NC_OK);
        if (!mode) {
            nc_test_crypto_fault(c,NC_NOMEM,1);
            NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_NOMEM && !out.len);
            nc_test_crypto_fault(c,NC_NOMEM,0);
        } else {
            NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_OK && k==NC_RESPONSE);
            if (mode==2) {
                nc_engine_sent(b,NC_AGAIN,now);
                now.mono_ms=nc_engine_deadline(b); nc_engine_tick(b,now);
                NC_ASSERT(b->pending && !nc_wg_keypairs(b->wg));
                nc_engine_sent(b,NC_OK,now);
                NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_INVALID && !out.len);
                NC_ASSERT(!b->session_epoch && b->zero_due==NC_NEVER);
            } else nc_engine_sent(b,mode==1 ? NC_SYS : NC_OK,now);
        }
        if (mode==3) {
            ++now.mono_ms; nc_engine_tick(b,now);
            NC_ASSERT(!b->active && nc_wg_keypairs(b->wg)==1 && nc_engine_next(b,now,&out,&k)==NC_AGAIN);
            now.mono_ms=nc_engine_deadline(b);
        } else {
            uint64_t due=nc_engine_deadline(b);
            NC_ASSERT(due>=now.mono_ms && due<=now.mono_ms+1000);
            now.mono_ms=due;
        }
        nc_engine_tick(b,now);
        NC_ASSERT(!nc_wg_keypairs(b->wg) && b->count==1 && nc_engine_next(b,now,&out,&k)==NC_OK && k==NC_INIT);
        nc_engine_sent(b,NC_OK,now);
        nc_engine_tick(a,now);
        NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
        NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_RESPONSE); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
        NC_ASSERT(nc_engine_next(b,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(b,NC_OK,now);
        NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
        NC_ASSERT(ip.len==sizeof packet && !memcmp(ip.data,packet,sizeof packet));
        nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c);
}
static void transport_fault_does_not_invalidate_inflight_rekey(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned pool=0;pool<2;++pool) {
        nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; nc_time now={1000,1700000000,0};
        nc_test_pair(c,&sa,&sb,&a,&b,now);
        if (pool) NC_ASSERT(nc_engine_set_tx_workers(a,1)==NC_OK);
        /* The offload path uses no owner AEAD. Force an RNG boundary in
         * both paths even when the header and the padding are constant. */
        a->s.s[3]=b->s.s[3]=12;
        nc_test_exchange(a,b,now);
        now.mono_ms+=6000; now.unix_sec+=6; nc_engine_tick(a,now); nc_engine_tick(b,now);
        nc_engine_rebind(a);
        uint8_t packet[24],bytes[1600],reply[1600],plain[24]; nc_test_ip4(packet,true);
        nc_buf out={bytes,sizeof bytes,0},response={reply,sizeof reply,0},ip={plain,sizeof plain,0}; nc_kind k; nc_rx_result r;
        NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_INIT); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK);
        NC_ASSERT(nc_engine_next(b,now,&response,&k)==NC_OK && k==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
        NC_ASSERT(nc_engine_enqueue(a,(nc_span){packet,sizeof packet},now)==NC_OK);
        nc_test_crypto_fault(c,NC_CRYPTO,1);
        if (pool) {
            nc_tx_prepared prep;
            NC_ASSERT(nc_engine_tx_prepare(a,now,bytes,sizeof bytes,&prep)==NC_CRYPTO && !prep.key_ref);
        } else NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_CRYPTO && !out.len);
        nc_test_crypto_fault(c,NC_CRYPTO,0);
        NC_ASSERT(a->count==1 && a->active && nc_engine_deadline(a)>now.mono_ms);
        NC_ASSERT(nc_engine_receive(a,(nc_span){reply,response.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
        NC_ASSERT(a->stats.rekeys==1 && !a->stats.retries && !a->active);
        now.mono_ms=nc_engine_deadline(a); nc_engine_tick(a,now);
        NC_ASSERT(nc_engine_next(a,now,&out,&k)==NC_OK && k==NC_TRANSPORT); nc_engine_sent(a,NC_OK,now);
        NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,out.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
        NC_ASSERT(!r.counter && ip.len==sizeof packet && !memcmp(plain,packet,sizeof packet));
        nc_engine_free(a); nc_engine_free(b);
    }
    nc_crypto_free(c);
}
static void retained_transport_expiry_resumes_without_input(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    for (unsigned ok=0;ok<2;++ok) {
        nc_settings s; nc_wg_fixture f; nc_engine *e=nc_test_established(c,&s,&f);
        nc_time now=f.now; uint8_t ip[24],bytes[1600]; nc_test_ip4(ip,true);
        nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
        for (unsigned i=0;i<NC_QUEUE_CAP;++i) {
            ip[20]=(uint8_t)i;
            NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,sizeof ip},now)==NC_OK);
        }
        NC_ASSERT(nc_engine_next(e,now,&wire,&k)==NC_OK && k==NC_TRANSPORT);
        nc_engine_sent(e,NC_AGAIN,now);
        now.mono_ms=nc_engine_deadline(e); nc_engine_tick(e,now);
        NC_ASSERT(!nc_wg_keypairs(e->wg) && e->pending && !e->active);
        nc_engine_sent(e,ok ? NC_OK : NC_SYS,now);
        uint64_t due=nc_engine_deadline(e);
        NC_ASSERT(due==now.mono_ms+(ok ? 0u : 1u));
        now.mono_ms=due; nc_engine_tick(e,now);
        NC_ASSERT(nc_engine_next(e,now,&wire,&k)==NC_OK && k==NC_INIT);
        NC_ASSERT(e->count==NC_QUEUE_CAP-1 && nc_queue_head(e).data[20]==1 && !e->stats.retries);
        nc_engine_free(e);
    }
    nc_crypto_free(c);
}
/* Neither a deferred draw nor a sent INIT makes an exhausted pair usable.
 * Even probing it through the entire owner budget must not arm a 1 ms poll. */
static void exhausted_counter_waits_for_exchange_deadline(void) {
    nc_crypto *c=NULL; nc_settings s; nc_wg_fixture f; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f); nc_time now=f.now;
    e->s.timers[NC_MAX_ATTEMPTS]=(nc_range){2,4};
    nc_test_engine_counter(e,NC_WG_LIMIT);
    uint8_t ip[24],bytes[1600]; nc_test_ip4(ip,true); nc_buf wire={bytes,sizeof bytes,0}; nc_kind k;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,sizeof ip},now)==NC_OK);
    nc_test_crypto_fault(c,NC_CRYPTO,1); nc_engine_rebind(e);
    NC_ASSERT(nc_engine_next(e,now,&wire,&k)==NC_CRYPTO && !wire.len);
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    NC_ASSERT(nc_engine_deadline(e)==now.mono_ms+1000);
    now.mono_ms+=1000; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&wire,&k)==NC_OK && k==NC_INIT); nc_engine_sent(e,NC_OK,now);
    for (unsigned i=0;i<8;++i) {
        nc_status status=nc_engine_next(e,now,&wire,&k);
        NC_ASSERT((status==NC_LIMIT || status==NC_AGAIN) && !wire.len);
    }
    NC_ASSERT(e->count==1 && nc_engine_deadline(e)==e->retry_due && e->retry_due>=now.mono_ms+5000);
    now.mono_ms=e->retry_due; ++now.unix_sec; nc_engine_tick(e,now);
    NC_ASSERT(nc_engine_next(e,now,&wire,&k)==NC_OK && k==NC_INIT && e->stats.retries==1);
    nc_engine_free(e); nc_crypto_free(c);
}
/* A cookie challenge owned by a third source has no claim on a sent
 * initiation. Failure of its reply must not discard the response transcript. */
static void cookie_build_fault_preserves_sent_initiation(void) {
    nc_crypto *c=NULL; nc_settings sa,sb; nc_engine *a=NULL,*b=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_time now={1000,1700000000,0}; nc_test_pair(c,&sa,&sb,&a,&b,now);
    uint8_t bytes[1600],reply[1600],plain[24],bad[3]={0};
    nc_buf wire={bytes,sizeof bytes,0},response={reply,sizeof reply,0},ip={plain,sizeof plain,0}; nc_kind k; nc_rx_result r;
    NC_ASSERT(nc_engine_connect(a,now)==NC_OK && nc_engine_next(a,now,&wire,&k)==NC_OK && k==NC_INIT);
    nc_engine_sent(a,NC_OK,now);
    NC_ASSERT(nc_engine_receive(b,(nc_span){bytes,wire.len},nc_test_source,now,&ip,&r)==NC_OK);
    NC_ASSERT(nc_engine_next(b,now,&response,&k)==NC_OK && k==NC_RESPONSE); nc_engine_sent(b,NC_OK,now);
    /* The other side starts its own exchange while the reply is in flight. */
    nc_engine_rebind(b);
    NC_ASSERT(nc_engine_next(b,now,&wire,&k)==NC_OK && k==NC_INIT); nc_engine_sent(b,NC_OK,now);
    nc_endpoint other={{203,0,113,99},2222};
    for (unsigned i=0;i<32;++i) NC_ASSERT(nc_engine_receive(a,(nc_span){bad,3},other,now,&ip,&r)==NC_DROP);
    NC_ASSERT(nc_engine_receive(a,(nc_span){bytes,wire.len},other,now,&ip,&r)==NC_AGAIN);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_engine_next(a,now,&wire,&k)==NC_CRYPTO && !wire.len);
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    NC_ASSERT(!a->want_cookie && !a->wg->has_challenge && a->cookie_due==NC_NEVER);
    now.mono_ms+=1000; ++now.unix_sec; nc_engine_tick(a,now);
    NC_ASSERT(nc_engine_receive(a,(nc_span){reply,response.len},nc_test_source,now,&ip,&r)==NC_OK && r.handshake_complete);
    NC_ASSERT(!a->active && !a->stats.retries);
    nc_engine_free(a); nc_engine_free(b); nc_crypto_free(c);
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
static void flushed_transport_completion_keeps_new_queue_head(void) {
    nc_crypto *c=NULL;nc_settings s;nc_wg_fixture f;NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f);nc_time now=f.now;
    uint8_t packet[24],bytes[1600];nc_test_ip4(packet,true);
    nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
    NC_ASSERT(nc_engine_next(e,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(e,NC_AGAIN,now);
    now.mono_ms=e->zero_due;nc_engine_tick(e,now);
    NC_ASSERT(!nc_queue_head(e).len);

    packet[20]=0xc6;
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){packet,sizeof packet},now)==NC_OK);
    nc_engine_sent(e,NC_OK,now);
    nc_span head=nc_queue_head(e);nc_stats stats;nc_engine_stats(e,&stats);
    NC_ASSERT(stats.tx==1 && stats.queued==1 && head.len==sizeof packet && !memcmp(head.data,packet,head.len));
    nc_engine_free(e);nc_crypto_free(c);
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
static void outstanding_tx_keeps_data_runnable_but_waits_at_rekey_gate(void) {
    nc_crypto *c=NULL;nc_settings s;nc_wg_fixture f;NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_engine *e=nc_test_established(c,&s,&f);
    nc_time now=f.now;uint8_t ip[24];nc_test_ip4(ip,true);
    e->keepalive_due=now.mono_ms;
    nc_engine_tick(e,now);
    NC_ASSERT(e->want_keepalive && nc_engine_deadline(e)==now.mono_ms);
    NC_ASSERT(nc_engine_tx_backlog_deadline(e,false)==now.mono_ms+180000);
    NC_ASSERT(nc_engine_enqueue(e,(nc_span){ip,sizeof ip},now)==NC_OK);
    NC_ASSERT(nc_engine_tx_backlog_deadline(e,false)==now.mono_ms);
    NC_ASSERT(nc_engine_tx_backlog_deadline(e,true)==now.mono_ms+180000);
    e->new_due=now.mono_ms+17;
    NC_ASSERT(nc_engine_tx_backlog_deadline(e,true)==e->new_due);
    now.mono_ms=e->new_due;nc_engine_tick(e,now);
    NC_ASSERT(e->gate && e->active && e->count==1 && nc_wg_ready(e->wg));
    NC_ASSERT(nc_engine_deadline(e)==e->start_due && e->start_due<e->work_due);
    NC_ASSERT(nc_engine_tx_backlog_deadline(e,false)==e->work_due);
    NC_ASSERT(nc_engine_tx_backlog_deadline(e,true)==e->work_due);
    nc_engine_free(e);nc_crypto_free(c);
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
    {"scheduler","owner_affinity_masks_include_sparse_wide_and_single_cpu",owner_affinity_masks_include_sparse_wide_and_single_cpu},
    {"scheduler","owner_affinity_only_owner_collision_relocates_after_two_checks",owner_affinity_only_owner_collision_relocates_after_two_checks},
    {"scheduler","owner_affinity_mask_failure_restores_all_changed_roles_once",owner_affinity_mask_failure_restores_all_changed_roles_once},
    {"scheduler","owner_affinity_owner_failure_never_changes_worker_masks",owner_affinity_owner_failure_never_changes_worker_masks},
    {"scheduler","owner_affinity_restore_failure_retains_masks_for_exit_retry",owner_affinity_restore_failure_retains_masks_for_exit_retry},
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
    {"scheduler","failed_initial_work_retries_fifo_without_input",failed_initial_work_retries_fifo_without_input},
    {"scheduler","failed_initial_work_exhausts_original_budget",failed_initial_work_exhausts_original_budget},
    {"scheduler","failed_rekey_uses_old_pair_then_retries",failed_rekey_uses_old_pair_then_retries},
    {"scheduler","expired_full_queue_retries_failed_attempts_draw",expired_full_queue_retries_failed_attempts_draw},
    {"scheduler","failed_rebind_draw_retries_until_original_wipe",failed_rebind_draw_retries_until_original_wipe},
    {"scheduler","queued_responder_recovers_after_response_failure",queued_responder_recovers_after_response_failure},
    {"scheduler","transport_fault_does_not_invalidate_inflight_rekey",transport_fault_does_not_invalidate_inflight_rekey},
    {"scheduler","retained_transport_expiry_resumes_without_input",retained_transport_expiry_resumes_without_input},
    {"scheduler","exhausted_counter_waits_for_exchange_deadline",exhausted_counter_waits_for_exchange_deadline},
    {"scheduler","cookie_build_fault_preserves_sent_initiation",cookie_build_fault_preserves_sent_initiation},
    {"scheduler","default19_retries_then_flush_and_delayed_partial_wipe",default19_retries_then_flush_and_delayed_partial_wipe},
    {"scheduler","flushed_transport_keeps_new_queue_head",flushed_transport_completion_keeps_new_queue_head},
    {"scheduler","sampled_calls_and_monotonic64",sampled_calls_and_monotonic64},
    {"scheduler","zero_inclusive_is_delayed_and_work_is_bounded",zero_inclusive_is_delayed_and_work_is_bounded},
    {"scheduler","sending_refresh_strict_boundary_and_old_key_gate",sending_refresh_strict_boundary_and_old_key_gate},
    {"scheduler","persistent25_and_zero_disabled_only_persistent",persistent25_and_zero_disabled_only_persistent},
    {"scheduler","failed_work_budget_and_exact_expiry_deadline",failed_work_budget_and_exact_expiry_deadline},
    {"scheduler","outstanding_tx_keeps_data_runnable_but_waits_at_rekey_gate",outstanding_tx_keeps_data_runnable_but_waits_at_rekey_gate},
    {"scheduler","pinned_callsite_sample_trace_and_receiving_strict_boundary",pinned_callsite_sample_trace_and_receiving_strict_boundary},
};
const size_t nc_scheduler_test_count=sizeof nc_scheduler_tests/sizeof *nc_scheduler_tests;
