#include "support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include <pthread.h>
#include <dirent.h>
#undef close

static nc_cpu_mask writer2_mask(uint64_t bits) {
    nc_cpu_mask mask={0};
    for (unsigned cpu=0;cpu<64;++cpu) if (bits&(UINT64_C(1)<<cpu))
        mask.words[cpu/(sizeof(unsigned long)*CHAR_BIT)]|=1UL<<(cpu%(sizeof(unsigned long)*CHAR_BIT));
    return mask;
}
static void tun_writer2_affinity_policy_preserves_first_writer_and_shares_sender(void) {
    nc_cpu_mask mask=writer2_mask(15);
    for (unsigned sender=0;sender<2;++sender) {
        nc_cpu_choice choice=nc_cpu_affinity_choose(0,&mask,true,sender!=0);
        NC_ASSERT(choice.owner==1 && choice.writer==2);
        NC_ASSERT(nc_cpu_affinity_writer2(0,&mask,choice,sender!=0)==3);
        if (sender) NC_ASSERT(choice.sender==3);
    }
    mask=writer2_mask(7);
    nc_cpu_choice choice=nc_cpu_affinity_choose(0,&mask,true,false);
    NC_ASSERT(choice.owner==1 && choice.writer==2 && nc_cpu_affinity_writer2(0,&mask,choice,false)==2);
    mask=writer2_mask((UINT64_C(1)<<1)|(UINT64_C(1)<<4)|(UINT64_C(1)<<7)|(UINT64_C(1)<<63));
    choice=nc_cpu_affinity_choose(63,&mask,true,false);
    NC_ASSERT(choice.owner==1 && choice.writer==4 && nc_cpu_affinity_writer2(63,&mask,choice,false)==7);
    choice=nc_cpu_affinity_choose(-1,&mask,true,false);
    NC_ASSERT(nc_cpu_affinity_writer2(-1,&mask,choice,false)==-1);
}

#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
static void writer2_plan(nc_settings *s,nc_netplan *p) {
    nc_test_settings(s);s->listen_port=0;
    *p=(nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writers=2};
}
static unsigned writer2_native_fds(void) {
    DIR *directory=opendir("/proc/self/fd");NC_ASSERT(directory);
    unsigned count=0;struct dirent *entry;
    while ((entry=readdir(directory))) if (strcmp(entry->d_name,".") && strcmp(entry->d_name,"..")) ++count;
    NC_ASSERT(!closedir(directory));return count;
}
static void writer2_block_signals(sigset_t *old) {
    sigset_t blocked;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,old));
}
static void writer2_sockets(int descriptors[2]) {
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,descriptors));
}
static void writer2_close_sockets(int descriptors[2]) {
    NC_ASSERT(!close(descriptors[0]) && !close(descriptors[1]));
}
static void tun_writer2_reserve_default_resume_and_rollback_release_both(void) {
    for (unsigned count=0;count<=2;++count) {
        nc_test_linux_reset();unsigned before=writer2_native_fds();
        nc_settings s;nc_netplan p;writer2_plan(&s,&p);p.tun_writers=count;
#if !defined(NC_TUN_NAPI) || (NC_TUN_NAPI) == 0
        p.tun_writer_resume=8;
#else
        p.tun_writer_resume=1;
#endif
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        NC_ASSERT(io->tun_writers==(count ? count : 1) && io->tun_writer &&
            (io->tun_writer2!=NULL)==(count==2));
        NC_ASSERT(io->tun_writer_resume==p.tun_writer_resume && nc_tun_writer_joined(io->tun_writer) &&
            nc_tun_writer_joined(io->tun_writer2));
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && writer2_native_fds()==before);
    }
    nc_test_linux_reset();unsigned before=writer2_native_fds();
    nc_settings s;nc_netplan p;writer2_plan(&s,&p);nc_linux *io=NULL;
    /* Both queues exist before the first UDP socket, so setup rollback must
     * destroy both real eventfd pairs even though neither worker was started. */
    nc_test_syscall_fail("socket",EMFILE,1);
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
    NC_ASSERT(writer2_native_fds()==before);
}
static void tun_writer2_pending_clear_waits_for_second_join(void) {
    nc_test_linux_reset();unsigned before=writer2_native_fds();
    nc_settings s;nc_netplan p;writer2_plan(&s,&p);nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
    sigset_t old;writer2_block_signals(&old);int descriptors[2];writer2_sockets(descriptors);
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer2,descriptors[0]));
    NC_ASSERT(nc_tun_writer_joined(io->tun_writer) && !nc_tun_writer_joined(io->tun_writer2));
    io->tunnel.pending=true;io->tunnel.pending_len=7;memset(io->tunnel.tx,0x91,7);
    io->tunnel.tun_pending_len=24;io->tunnel.tun_pending_target=NC_TUN_PENDING_QUEUE;memset(io->tunnel.tun_pending,0x92,24);
    errno=0;nc_linux_pending_clear(io);
    NC_ASSERT(errno==EBUSY && io->tunnel.pending && io->tunnel.pending_len==7 && io->tunnel.tun_pending_len==24 &&
        io->tunnel.tun_pending_target==NC_TUN_PENDING_QUEUE && io->tunnel.tx[0]==0x91 && io->tunnel.tun_pending[0]==0x92);
    NC_ASSERT(!nc_tun_writer_stop(io->tun_writer2));nc_linux_pending_clear(io);
    NC_ASSERT(!io->tunnel.pending && !io->tunnel.pending_len && !io->tunnel.tun_pending_len && io->tunnel.tun_pending_target==NC_TUN_PENDING_NONE);
    for (unsigned i=0;i<7;++i) NC_ASSERT(io->tunnel.tx[i]==0x91);
    for (unsigned i=0;i<24;++i) NC_ASSERT(!io->tunnel.tun_pending[i]);
    nc_linux_close(io);writer2_close_sockets(descriptors);
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
    NC_ASSERT(!nc_test_open_fds() && writer2_native_fds()==before);
}
static void tun_writer2_manual_unavailable_cpu_precedes_network_io(void) {
    nc_test_linux_reset();nc_settings s;nc_netplan p;writer2_plan(&s,&p);
    p.cpu_affinity=true;p.cpu_owner=0;p.cpu_writer_set=p.cpu_writer2_set=true;p.cpu_writer=1;p.cpu_writer2=2;
    nc_test_affinity_config(3,0,UINT_MAX,0,0);nc_linux *io=NULL;errno=0;
    NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_SYS && !io && errno==EINVAL);
    NC_ASSERT(!nc_test_journal_count && !nc_test_open_fds());
    nc_test_affinity_call notes[2];NC_ASSERT(nc_test_affinity_snapshot(notes,2)==1);
    NC_ASSERT(!strcmp(notes[0].name,"sched_getaffinity") && !notes[0].prior_syscalls);
}
static void tun_writer2_manual_workers_pin_separately_and_second_failure_cleans_first(void) {
    for (unsigned failure=0;failure<2;++failure) {
        nc_test_linux_reset();unsigned before=writer2_native_fds();
        nc_settings s;nc_netplan p;writer2_plan(&s,&p);
        p.cpu_affinity=true;p.cpu_owner=1;p.cpu_writer_set=p.cpu_writer2_set=true;p.cpu_writer=2;p.cpu_writer2=3;
        nc_test_affinity_config(15,0,failure ? 3 : UINT_MAX,failure ? EACCES : 0,0);
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        int descriptors[2];writer2_sockets(descriptors);sigset_t old;writer2_block_signals(&old);
        NC_ASSERT(!nc_tun_writer_start(io->tun_writer,descriptors[0]));
        int result=nc_tun_writer_start(io->tun_writer2,descriptors[0]);
        NC_ASSERT(result==(failure ? -1 : 0));
        NC_ASSERT(!nc_tun_writer_joined(io->tun_writer) && nc_tun_writer_joined(io->tun_writer2)==(failure!=0));
        nc_test_affinity_call notes[4];NC_ASSERT(nc_test_affinity_snapshot(notes,4)==3);
        NC_ASSERT(!strcmp(notes[1].name,"sched_setaffinity") && notes[1].cpu==2 && !notes[1].error);
        NC_ASSERT(!strcmp(notes[2].name,"sched_setaffinity") && notes[2].cpu==3 && notes[2].error==(failure ? EACCES : 0));
        NC_ASSERT(!pthread_equal(notes[1].thread,pthread_self()) && !pthread_equal(notes[2].thread,pthread_self()));
        if (!failure) NC_ASSERT(!pthread_equal(notes[1].thread,notes[2].thread));
        nc_linux_close(io);writer2_close_sockets(descriptors);
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
        NC_ASSERT(!nc_test_open_fds() && writer2_native_fds()==before);
    }
}
static void tun_writer2_auto_live_workers_move_with_incoming_cpu_and_rollback(void) {
    for (unsigned sender=0;sender<2;++sender) for (unsigned failure=0;failure<2;++failure) {
        nc_test_linux_reset();unsigned before=writer2_native_fds();
        nc_settings s;nc_netplan p;writer2_plan(&s,&p);p.udp_connect=p.cpu_affinity_auto=true;
        if (sender) p.udp_sender_mode=NC_UDP_SENDER_THREAD;
        nc_test_affinity_config(15,0,UINT_MAX,0,0);
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&s,&p,&io)==NC_OK);
        int descriptors[2];writer2_sockets(descriptors);sigset_t old;writer2_block_signals(&old);
        NC_ASSERT(!nc_tun_writer_start(io->tun_writer,descriptors[0]) &&
            !nc_tun_writer_start(io->tun_writer2,descriptors[0]));
        if (sender) NC_ASSERT(!nc_udp_sender_start(io->udp_sender,descriptors[0],true,s.endpoint));
        int incoming=0;nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
        io->tunnel.udp_rx_messages=1;nc_linux_affinity_auto_check(io,&io->tunnel,1000);
        NC_ASSERT(!io->cpu_auto_disabled && io->affinity_auto_moves==1 &&
            io->affinity_owner_cpu==1 && io->affinity_writer_cpu==2 && io->affinity_writer2_cpu==3 &&
            io->affinity_sender_cpu==(sender ? 3 : -1));
        nc_test_affinity_call notes[32];size_t first=nc_test_affinity_snapshot(notes,32);
        NC_ASSERT(first==4+sender);
        long writer_tid=notes[2].tid,writer2_tid=notes[first-1].tid;
        NC_ASSERT(writer_tid>0 && writer2_tid>0 && writer_tid!=writer2_tid);
        if (failure) nc_test_affinity_config(15,0,0,EACCES,0);
        incoming=2;nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
        ++io->tunnel.udp_rx_messages;nc_linux_affinity_auto_check(io,&io->tunnel,6000);
        NC_ASSERT(io->cpu_auto_collision && io->affinity_auto_moves==1 &&
            nc_test_affinity_snapshot(NULL,0)==first);
        ++io->tunnel.udp_rx_messages;nc_linux_affinity_auto_check(io,&io->tunnel,11000);
        size_t after=nc_test_affinity_snapshot(notes,32);NC_ASSERT(after<=32);
        if (!failure) {
            /* The syscall fixture also permits CPU1023 to verify that auto
             * preserves the full inherited mask beyond the CLI's 0..63. */
            NC_ASSERT(!io->cpu_auto_disabled && io->affinity_auto_moves==2 &&
                io->affinity_owner_cpu==3 && io->affinity_writer_cpu==1023 && io->affinity_writer2_cpu==0 &&
                io->affinity_sender_cpu==(sender ? 0 : -1));
            NC_ASSERT(after==2*first-1 && notes[first+1].tid==writer_tid &&
                notes[after-1].tid==writer2_tid && notes[after-1].cpu==0);
        } else {
            NC_ASSERT(io->cpu_auto_disabled && io->affinity_auto_moves==1 && !io->cpu_owner_active &&
                io->affinity_writer_cpu==-1 && io->affinity_writer2_cpu==-1 && io->affinity_sender_cpu==-1);
            bool restored_first=false,restored_second=false;
            for (size_t i=first;i<after;++i) if (!strcmp(notes[i].name,"sched_restoreaffinity_tid")) {
                restored_first|=notes[i].tid==writer_tid;restored_second|=notes[i].tid==writer2_tid;
                NC_ASSERT(!notes[i].error && notes[i].mask_bytes==sizeof(nc_cpu_mask));
            }
            NC_ASSERT(restored_first && restored_second);
        }
        nc_linux_close(io);writer2_close_sockets(descriptors);
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&old,NULL));
        NC_ASSERT(!nc_test_open_fds() && writer2_native_fds()==before);
    }
}
#endif

const nc_test_case nc_tun_writer2_io_tests[]={
    {"io","tun_writer2_affinity_policy_preserves_first_writer_and_shares_sender",tun_writer2_affinity_policy_preserves_first_writer_and_shares_sender},
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"io","tun_writer2_reserve_default_resume_and_rollback_release_both",tun_writer2_reserve_default_resume_and_rollback_release_both},
    {"io","tun_writer2_pending_clear_waits_for_second_join",tun_writer2_pending_clear_waits_for_second_join},
    {"io","tun_writer2_manual_unavailable_cpu_precedes_network_io",tun_writer2_manual_unavailable_cpu_precedes_network_io},
    {"io","tun_writer2_manual_workers_pin_separately_and_second_failure_cleans_first",tun_writer2_manual_workers_pin_separately_and_second_failure_cleans_first},
    {"io","tun_writer2_auto_live_workers_move_with_incoming_cpu_and_rollback",tun_writer2_auto_live_workers_move_with_incoming_cpu_and_rollback},
#endif
};
const size_t nc_tun_writer2_io_test_count=sizeof nc_tun_writer2_io_tests/sizeof nc_tun_writer2_io_tests[0];
