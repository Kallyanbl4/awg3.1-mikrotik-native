/* Runtime configuration of the real writer, with and without coalescing. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef NC_TUN_WRITER_COALESCING
#define NC_TUN_WRITER_COALESCING 0
#endif
#define CHECK(c,n) do {if (!(c)) {fprintf(stderr,"FAIL resume_config_%s errno=%d\n",n,errno);return 1;}} while (0)
int main(void) {
    alarm(8);sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
    CHECK(!pthread_sigmask(SIG_BLOCK,&mask,NULL),"signal_mask");
    nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(256,&w),"create");
    errno=0;CHECK(nc_tun_writer_set_resume(NULL,1)==-1 && errno==EINVAL,"null");
    const unsigned invalid[]={0,33,UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        errno=0;CHECK(nc_tun_writer_set_resume(w,invalid[i])==-1 && errno==EINVAL,"invalid_range");
    }
    for (unsigned resume=1;resume<=32;++resume) {
#if NC_TUN_WRITER_COALESCING == 1
        if (resume>1) {
            errno=0;CHECK(nc_tun_writer_set_resume(w,resume)==-1 && errno==EINVAL,"coalescing_conflict");
            continue;
        }
#endif
        CHECK(!nc_tun_writer_set_resume(w,resume),"valid_range");
    }
    CHECK(!nc_tun_writer_set_resume(w,1),"set_one");
    int fds[2];CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"socketpair");
    CHECK(!nc_tun_writer_start(w,fds[0]),"start");
    errno=0;CHECK(nc_tun_writer_set_resume(w,1)==-1 && errno==EBUSY,"running_busy");
    nc_tun_writer_stats stats;errno=0;
    CHECK(nc_tun_writer_statistics(w,&stats)==-1 && errno==EBUSY,"stats_running_busy");
    CHECK(!nc_tun_writer_stop(w) && !nc_tun_writer_statistics(w,&stats),"join_stats");
    CHECK(!stats.ready_writes && !stats.full,"idle_no_wake");
    CHECK(!nc_tun_writer_set_resume(w,1),"joined_setter");
    CHECK(!nc_tun_writer_destroy(w) && !close(fds[0]) && !close(fds[1]),"cleanup");
    alarm(0);
#if NC_TUN_WRITER_COALESCING == 1
    puts("PASS resume_config coalescing1 reject2_to32 live_busy joined_setter");
#else
    puts("PASS resume_config valid1_to32 invalid0_33_max null live_busy joined_setter");
#endif
    return 0;
}
