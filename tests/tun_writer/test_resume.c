/* Production-backed pressure-resume interleavings. Own socketpair only.
 * The aliases gate real writes/atomics; no queue copy or production hooks. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static ssize_t rs_write(int,const void *,size_t);
static int rs_poll(struct pollfd *,nfds_t,int);
static int rs_join(pthread_t,void **);
static bool rs_exchange(volatile atomic_bool *,bool,memory_order);
static void rs_cas_count(const volatile void *);
#undef atomic_exchange_explicit
#define atomic_exchange_explicit rs_exchange
#undef atomic_compare_exchange_strong_explicit
#define atomic_compare_exchange_strong_explicit(object,expected,desired,success,failure) \
    (rs_cas_count(object),__atomic_compare_exchange_n( \
        _Generic((object),atomic_bool *:(bool *)(object),atomic_int *:(int *)(object)), \
        expected,desired,false,success,failure))
#define write rs_write
#define poll rs_poll
#define pthread_join rs_join
#ifndef NC_WRITER_SOURCE
#define NC_WRITER_SOURCE "../../src/linux/tun_writer.c"
#endif
#include NC_WRITER_SOURCE
#undef atomic_exchange_explicit
#undef atomic_compare_exchange_strong_explicit
#undef write
#undef poll
#undef pthread_join

enum { ORDINARY, LATE_ONE_EAGAIN, LATE_THRESHOLD, ONE_FREE_EAGAIN, ZERO_FREE_EAGAIN,
       FILL_DURING_FALLBACK, FATAL_SECOND };
static nc_tun_writer *selected;
static pthread_t producer;
static unsigned case_resume;
static atomic_uint waiting_exchanges,waiting_cas;
static atomic_uint attempts,allowed;
static atomic_int mode;
static atomic_bool pause_arm,arm_entered,arm_ok,poll_entered,poll_release;
static atomic_bool fallback_entered,fallback_release;

static int failed_test(const char *name) {
    fprintf(stderr,"FAIL resume_%s errno=%d\n",name,errno);return 1;
}
#define CHECK(c,n) do {if (!(c)) return failed_test(n);} while (0)
static uint64_t millis(void) {
    struct timespec t;if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}
static bool wait_bool(const atomic_bool *flag) {
    uint64_t end=millis()+1500;
    while (!atomic_load(flag)) {if (millis()>=end) return false;(void)poll(NULL,0,1);}
    return true;
}
static bool wait_attempt(unsigned count) {
    uint64_t end=millis()+1500;
    while (atomic_load(&attempts)<count) {if (millis()>=end) return false;(void)poll(NULL,0,1);}
    return true;
}
static void gate_deadline(const char *name) {
    fprintf(stderr,"FAIL resume_%s_deadline\n",name);_exit(2);
}
/* Pause the worker before publishing its first EAGAIN to the producer.
 * No HEAD has moved, but the producer can still fill and arm the ring. */
static void fallback_gate(void) {
    if (atomic_load(&mode)!=FILL_DURING_FALLBACK || pthread_equal(pthread_self(),producer) ||
        atomic_load(&attempts)!=1) return;
    atomic_store(&fallback_entered,true);
    if (!wait_bool(&fallback_release)) gate_deadline("fallback");
}
static void rs_cas_count(const volatile void *object) {
    if (selected && object==&selected->waiting) {
        atomic_fetch_add(&waiting_cas,1);
        fallback_gate();
    }
}
static bool rs_exchange(volatile atomic_bool *object,bool value,memory_order order) {
    if (selected && object==&selected->waiting) {
        atomic_fetch_add(&waiting_exchanges,1);
        fallback_gate();
    }
    if (selected && object==&selected->waiting && value &&
        pthread_equal(pthread_self(),producer) && atomic_load(&pause_arm)) {
        /* enqueue has already observed FULL. The same producer now lets the
         * worker publish HEAD before the actual arm RMW/head recheck. */
        atomic_store(&pause_arm,false);atomic_store(&arm_entered,true);
        unsigned release=atomic_load(&mode)==LATE_THRESHOLD ? case_resume : 1u;
        atomic_store(&allowed,release);
        bool ok=nc_tun_writer_kick(selected)==0;
        if (atomic_load(&mode)==LATE_THRESHOLD) ok=ok && wait_attempt(case_resume+1);
        else ok=ok && wait_bool(&poll_entered);
        atomic_store(&arm_ok,ok);
    }
    return __atomic_exchange_n((volatile bool *)object,value,(int)order);
}
static int rs_poll(struct pollfd *fds,nfds_t count,int timeout) {
    if (selected && count==2 && fds[0].fd==selected->control &&
        !pthread_equal(pthread_self(),producer)) {
        /* Production EAGAIN handling/fallback has completed before this gate. */
        atomic_store(&poll_entered,true);uint64_t end=millis()+1500;
        while (!atomic_load(&poll_release) && !atomic_load(&selected->stop)) {
            if (millis()>=end) gate_deadline("writable_gate");
            (void)poll(NULL,0,1);
        }
    }
    return poll(fds,count,timeout);
}
static ssize_t rs_write(int fd,const void *bytes,size_t length) {
    if (selected && fd==selected->tun) {
        unsigned attempt=atomic_fetch_add(&attempts,1)+1;
        int current=atomic_load(&mode);
        bool first_again=current==ZERO_FREE_EAGAIN || current==FILL_DURING_FALLBACK;
        if (((current==LATE_ONE_EAGAIN || current==ONE_FREE_EAGAIN) && attempt==2) ||
            (first_again && attempt==1)) {errno=EAGAIN;return -1;}
        unsigned credit=attempt-(first_again ? 1u : 0u);
        uint64_t end=millis()+1500;
        while (atomic_load(&allowed)<credit && !atomic_load(&selected->stop)) {
            if (millis()>=end) gate_deadline("write_gate");
            (void)poll(NULL,0,1);
        }
        if (atomic_load(&selected->stop)) {errno=EINTR;return -1;}
        if (current==FATAL_SECOND && attempt==2) {errno=EIO;return -1;}
    }
    return write(fd,bytes,length);
}
static int rs_join(pthread_t thread,void **out) {
    if (selected && atomic_load(&selected->stop)) atomic_store(&poll_release,true);
    return pthread_join(thread,out);
}
static void packet(uint8_t bytes[24],unsigned sequence) {
    memset(bytes,0x6d,24);memcpy(bytes,&sequence,sizeof sequence);
}
static int enqueue(nc_tun_writer *w,unsigned sequence) {
    uint8_t bytes[24];packet(bytes,sequence);
    int result=nc_tun_writer_enqueue(w,bytes,sizeof bytes);
    memset(bytes,0xa5,sizeof bytes);return result;
}
static bool ready(nc_tun_writer *w) {
    struct pollfd p={nc_tun_writer_ready_fd(w),POLLIN,0};
    return poll(&p,1,0)==1 && (p.revents&POLLIN);
}
static int start_case(unsigned resume,int which,bool wrap,int fds[2],nc_tun_writer **out) {
    case_resume=resume;
    atomic_store(&attempts,0);atomic_store(&allowed,0);atomic_store(&mode,which);
    atomic_store(&pause_arm,false);atomic_store(&arm_entered,false);atomic_store(&arm_ok,false);
    atomic_store(&poll_entered,false);atomic_store(&poll_release,false);
    atomic_store(&fallback_entered,false);atomic_store(&fallback_release,false);
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"socketpair");
    CHECK(!nc_tun_writer_create(256,out),"create");selected=*out;
    CHECK(!nc_tun_writer_set_resume(*out,resume),"set_resume");
    /* Seed an EMPTY joined queue near unsigned wrap; all payload publication,
     * ownership and releases below are the actual production operations. */
    if (wrap) {atomic_store(&selected->head,UINT32_MAX-3);atomic_store(&selected->tail,UINT32_MAX-3);}
    CHECK(!nc_tun_writer_start(*out,fds[0]),"start");
    unsigned count=which==FILL_DURING_FALLBACK ? 1u : 64u;
    for (unsigned i=0;i<count;++i) CHECK(!enqueue(*out,i),"initial_fill");
    return 0;
}
static int receive_range(int fd,unsigned first,unsigned count) {
    for (unsigned i=first;i<first+count;++i) {
        struct pollfd p={fd,POLLIN,0};CHECK(poll(&p,1,1000)>0,"fifo_ready");
        uint8_t bytes[25],want[24];packet(want,i);
        CHECK(recv(fd,bytes,sizeof bytes,0)==24 && !memcmp(bytes,want,24),"fifo_integrity");
    }
    uint8_t extra;errno=0;CHECK(recv(fd,&extra,1,0)==-1 && errno==EAGAIN,"no_duplicate");return 0;
}
static int receive_prefix(int fd,unsigned count) { return receive_range(fd,0,count); }
static int finish_case(nc_tun_writer *w,const int fds[2],unsigned delivered,unsigned failed,unsigned enqueued) {
    CHECK(!nc_tun_writer_stop(w) && nc_tun_writer_joined(w),"stop_join");
    CHECK(!atomic_load(&w->waiting) && !atomic_load(&w->write_blocked),"stop_clears_waiter");
    nc_tun_writer_stats stats;CHECK(!nc_tun_writer_statistics(w,&stats),"joined_statistics");
    if (stats.enqueued!=enqueued || stats.delivered!=delivered || stats.failed!=failed ||
        stats.cancelled!=enqueued-delivered-failed) {
        fprintf(stderr,"resume=%u mode=%d got enqueued=%llu delivered=%llu failed=%llu cancelled=%llu expected=%u/%u/%u/%u\n",
            case_resume,atomic_load(&mode),(unsigned long long)stats.enqueued,(unsigned long long)stats.delivered,
            (unsigned long long)stats.failed,(unsigned long long)stats.cancelled,enqueued,delivered,failed,enqueued-delivered-failed);
        return failed_test("balance");
    }
    CHECK(fcntl(fds[0],F_GETFD)>=0,"borrowed_fd_survives");
    CHECK(!nc_tun_writer_destroy(w),"destroy");selected=NULL;
    CHECK(!close(fds[0]) && !close(fds[1]),"close_sockets");return 0;
}
/* Each armed episode notifies exactly once at N free slots; unarmed
 * releases add no notification. Two episodes prove the waiter can rearm. */
static int threshold_and_hysteresis(unsigned resume,bool wrap) {
    int fds[2];nc_tun_writer *w=NULL;if (start_case(resume,ORDINARY,wrap,fds,&w)) return 1;
    CHECK(!nc_tun_writer_kick(w),"kick");
    for (unsigned cycle=0;cycle<2;++cycle) {
        errno=0;CHECK(enqueue(w,64+cycle*resume)==-1 && errno==EAGAIN,"initial_full");
        for (unsigned n=1;n<resume;++n) {
            atomic_store(&allowed,cycle*resume+n);CHECK(wait_attempt(cycle*resume+n+1),"release_barrier");
            CHECK(!ready(w),"no_notification_below_threshold");
            errno=0;CHECK(enqueue(w,64+cycle*resume)==-1 && errno==EAGAIN,"hysteresis_below_threshold");
        }
        atomic_store(&allowed,(cycle+1)*resume);
        CHECK(wait_attempt((cycle+1)*resume+1),"threshold_release_barrier");
        uint64_t tokens=0;
        CHECK(ready(w) && read(nc_tun_writer_ready_fd(w),&tokens,sizeof tokens)==sizeof tokens &&
              tokens==1,"threshold_single_notification");
        CHECK(!nc_tun_writer_acknowledge(w),"acknowledge");
        unsigned refill=cycle ? 1u : resume;
        for (unsigned n=0;n<refill;++n) CHECK(!enqueue(w,64+cycle*resume+n),"resume_at_threshold");
    }
    atomic_store(&allowed,2*resume+1);CHECK(wait_attempt(2*resume+2),"unarmed_release_barrier");
    CHECK(!ready(w),"unarmed_release_no_extra_notification");
    if (receive_prefix(fds[1],2*resume+1)) return 1;
    CHECK(!nc_tun_writer_stop(w),"threshold_join");
    nc_tun_writer_stats stats;CHECK(!nc_tun_writer_statistics(w,&stats),"threshold_stats");
    CHECK(stats.ready_writes==2 && stats.full==2*resume,"one_wake_per_pressure_episode");
    return finish_case(w,fds,2*resume+1,0,65+resume);
}
/* Break caught: lost HEAD publication before a late producer arm, and the
 * one-free EAGAIN deadlock if a persistent worker-blocked override is absent. */
static int late_arm(unsigned resume,int which) {
    int fds[2];nc_tun_writer *w=NULL;if (start_case(resume,which,false,fds,&w)) return 1;
    atomic_store(&pause_arm,true);int result=enqueue(w,64);
    bool schedule=atomic_load(&arm_entered) && atomic_load(&arm_ok);
    unsigned delivered=which==LATE_THRESHOLD ? resume : 1u;
    bool no_extra=atomic_load(&attempts)==(which==LATE_THRESHOLD ? resume+1 : 2u);
    if (receive_prefix(fds[1],delivered) || finish_case(w,fds,delivered,0,result==0 ? 65u : 64u)) return 1;
    CHECK(schedule,"late_arm_schedule");CHECK(no_extra,"late_arm_extra_head_release");
    CHECK(result==0,which==LATE_THRESHOLD ? "late_arm_head_publication" : "late_arm_one_free_blocked_must_resume");return 0;
}
/* Break caught: force-any-free clears an armed waiter when there is NO free
 * slot; a subsequent successful release then cannot send the capacity wake. */
static int zero_free_fallback(unsigned resume,int which) {
    int fds[2];nc_tun_writer *w=NULL;if (start_case(resume,which,false,fds,&w)) return 1;
    if (which==FILL_DURING_FALLBACK) {
        CHECK(!nc_tun_writer_kick(w) && wait_bool(&fallback_entered),"pause_partial_fallback");
        for (unsigned i=1;i<64;++i) CHECK(!enqueue(w,i),"fill_during_fallback");
    }
    errno=0;CHECK(enqueue(w,64)==-1 && errno==EAGAIN,"zero_initial_full");
    atomic_store(&fallback_release,true);
    CHECK(!nc_tun_writer_kick(w) && wait_bool(&poll_entered),"zero_fallback_before_poll");
    bool no_zero= !ready(w) && atomic_load(&w->waiting);
    atomic_store(&allowed,resume-1);atomic_store(&poll_release,true);
    CHECK(wait_attempt(resume+1),"zero_before_threshold_barrier");bool below= !ready(w);
    atomic_store(&allowed,resume);CHECK(wait_attempt(resume+2),"zero_threshold_release_barrier");bool notified=ready(w);
    if (receive_prefix(fds[1],resume) || finish_case(w,fds,resume,0,64)) return 1;
    CHECK(no_zero,"zero_free_spurious_capacity");CHECK(below,"zero_below_threshold_capacity");
    CHECK(notified,"zero_free_fallback_lost_waiter");return 0;
}
static int stop_or_error_before_threshold(unsigned resume,bool error) {
    int fds[2];nc_tun_writer *w=NULL;if (start_case(resume,error ? FATAL_SECOND : ORDINARY,false,fds,&w)) return 1;
    errno=0;CHECK(enqueue(w,64)==-1 && errno==EAGAIN,"early_initial_full");
    CHECK(!nc_tun_writer_kick(w),"early_kick");atomic_store(&allowed,1);
    CHECK(wait_attempt(2),"early_first_release");
    bool fatal_ready=true;
    if (error) {
        atomic_store(&allowed,2);uint64_t end=millis()+1000;
        while (!nc_tun_writer_error(w) && millis()<end) (void)poll(NULL,0,1);
        fatal_ready=ready(w) && nc_tun_writer_error(w)==EIO;
    }
    if (receive_prefix(fds[1],1) || finish_case(w,fds,1,error ? 1u : 0u,64)) return 1;
    CHECK(fatal_ready,"fatal_wake_before_watermark");return 0;
}
static int one_free_fallback(unsigned resume) {
    int fds[2];nc_tun_writer *w=NULL;if (start_case(resume,ONE_FREE_EAGAIN,false,fds,&w)) return 1;
    errno=0;CHECK(enqueue(w,64)==-1 && errno==EAGAIN,"one_initial_full");
    atomic_store(&allowed,1);CHECK(!nc_tun_writer_kick(w) && wait_bool(&poll_entered),"one_fallback_before_poll");
    uint64_t tokens=0;
    CHECK(ready(w) && read(nc_tun_writer_ready_fd(w),&tokens,sizeof tokens)==sizeof tokens &&
          tokens==1,"one_free_fallback_single_wake");
    CHECK(!enqueue(w,64),"one_free_blocked_bypasses_threshold");
    if (receive_prefix(fds[1],1)) return 1;
    return finish_case(w,fds,1,0,65);
}
/* Four complete rings on the real thread: every accepted packet is received
 * in order, with no cancellation, without socket buffer tuning privileges. */
static int fifo_no_loss(unsigned resume) {
    int fds[2];nc_tun_writer *w=NULL;if (start_case(resume,ORDINARY,false,fds,&w)) return 1;
    atomic_store(&allowed,UINT32_MAX);CHECK(!nc_tun_writer_kick(w),"fifo_kick_first");
    if (receive_range(fds[1],0,64)) return 1;
    for (unsigned round=1;round<4;++round) {
        for (unsigned sequence=round*64;sequence<(round+1)*64;++sequence) {
            uint64_t end=millis()+1000;
            while (enqueue(w,sequence)<0) {
                CHECK(errno==EAGAIN && millis()<end,"fifo_backpressure_retry");
                CHECK(!nc_tun_writer_kick(w),"fifo_backpressure_kick");
                struct pollfd p={nc_tun_writer_ready_fd(w),POLLIN,0};
                CHECK(poll(&p,1,1000)>0 && !nc_tun_writer_acknowledge(w),"fifo_capacity_wake");
            }
        }
        CHECK(!nc_tun_writer_kick(w),"fifo_kick");
        if (receive_range(fds[1],round*64,64)) return 1;
    }
    uint64_t end=millis()+1000;
    while (!nc_tun_writer_idle(w) && millis()<end) (void)poll(NULL,0,1);
    CHECK(nc_tun_writer_idle(w),"fifo_all_released");
    return finish_case(w,fds,256,0,256);
}
/* Observe the actual release_head RMWs on a joined reserve. Both unarmed and
 * armed resume1 releases keep exactly the baseline single waiting exchange. */
static int default_release_rmws(void) {
    nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(256,&w),"rmw_create");selected=w;
    CHECK(w->resume==1,"default_resume_one");
    atomic_store(&w->tail,2);atomic_store(&waiting_exchanges,0);atomic_store(&waiting_cas,0);
    release_head(w,0);
    CHECK(atomic_load(&waiting_exchanges)==1 && !atomic_load(&waiting_cas),"default_unarmed_one_exchange_no_cas");
    atomic_store(&w->waiting,true);release_head(w,1);
    CHECK(atomic_load(&waiting_exchanges)==2 && !atomic_load(&waiting_cas),"default_armed_one_exchange_no_cas");
    CHECK(ready(w) && w->stats.ready_writes==1,"default_first_free_slot_wake");
    CHECK(!nc_tun_writer_destroy(w),"rmw_destroy");selected=NULL;return 0;
}
int main(void) {
    alarm(25);producer=pthread_self();sigset_t mask;sigemptyset(&mask);
    sigaddset(&mask,SIGTERM);sigaddset(&mask,SIGINT);
    CHECK(!pthread_sigmask(SIG_BLOCK,&mask,NULL),"signal_mask");
    if (default_release_rmws()) return 1;
    const unsigned values[]={1,8,32};
    for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        unsigned resume=values[i];
        if (fifo_no_loss(resume) || threshold_and_hysteresis(resume,false) || threshold_and_hysteresis(resume,true) ||
            late_arm(resume,LATE_THRESHOLD) || late_arm(resume,LATE_ONE_EAGAIN) ||
            zero_free_fallback(resume,ZERO_FREE_EAGAIN) ||
            (resume>1 && zero_free_fallback(resume,FILL_DURING_FALLBACK)) || one_free_fallback(resume) ||
            stop_or_error_before_threshold(resume,false) || stop_or_error_before_threshold(resume,true)) return 1;
    }
    alarm(0);puts("PASS resume runtime1_8_32 threshold hysteresis single_wake2 fifo no_loss256 wrap late_arm late_blocked zero_free concurrent_fill one_free stop fatal default_one_rmw");return 0;
}
