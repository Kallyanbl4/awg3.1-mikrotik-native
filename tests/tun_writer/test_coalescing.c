/* Test-local interleaving controls around the actual production source.
 * No production hook, fake queue, scheduler sleep assumption or private copy. */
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
static ssize_t cw_write(int,const void *,size_t);
static int cw_poll(struct pollfd *,nfds_t,int);
static int cw_join(pthread_t,void **);
static bool cw_exchange(volatile atomic_bool *,bool,memory_order);
#undef atomic_exchange_explicit
#define atomic_exchange_explicit cw_exchange
#define write cw_write
#define poll cw_poll
#define pthread_join cw_join
#include "../../src/linux/tun_writer.c"
#undef atomic_exchange_explicit
#undef write
#undef poll
#undef pthread_join

enum {NONE=0,BEFORE_ARM,AFTER_ARM,BEFORE_POLL};
static nc_tun_writer *selected;
static pthread_t main_thread;
static atomic_int phase;
static atomic_bool gate_claimed,gate_entered,gate_release,hold_write,write_entered,write_release,fail_control;
static atomic_uint control_writes,ready_writes,idle_polls,writable_polls,idle_timeouts,tun_attempts;
static unsigned first_write_polls,first_write_timeouts;
static int failed_test(const char *name) {fprintf(stderr,"FAIL coalescing_%s errno=%d\n",name,errno);return 1;}
#define CHECK(c,n) do{if(!(c))return failed_test(n);}while(0)
static uint64_t millis(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return 0;
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}
static void gate_wait(void) {
    bool expected=false;
    if(!atomic_compare_exchange_strong(&gate_claimed,&expected,true))return;
    atomic_store(&gate_entered,true);uint64_t end=millis()+1000;
    while(!atomic_load(&gate_release)) {
        if(millis()>=end){fputs("FAIL coalescing_gate_deadline\n",stderr);_exit(2);}
        (void)poll(NULL,0,1);
    }
}
static bool cw_exchange(volatile atomic_bool *object,bool value,memory_order order) {
    /* Production only exchanges bool waiting and the new idle arm; all other
     * atomics retain their real implementation. The builtin preserves order. */
    bool idle=selected && object!=&selected->waiting;
    bool worker=!pthread_equal(pthread_self(),main_thread);
    if(idle && worker && value && atomic_load(&phase)==BEFORE_ARM)gate_wait();
    bool old=__atomic_exchange_n((volatile bool *)object,value,(int)order);
    if(idle && worker && value && atomic_load(&phase)==AFTER_ARM)gate_wait();
    return old;
}
static int cw_poll(struct pollfd *fds,nfds_t count,int timeout) {
    bool own=selected && count && fds[0].fd==selected->control && !pthread_equal(pthread_self(),main_thread);
    if(own && count==1) {
        atomic_fetch_add(&idle_polls,1);
        if(atomic_load(&phase)==BEFORE_POLL)gate_wait();
    }
    if(own && count==2)atomic_fetch_add(&writable_polls,1);
    int result=poll(fds,count,timeout);
    if(own && count==1 && !result)atomic_fetch_add(&idle_timeouts,1);
    return result;
}
static ssize_t cw_write(int fd,const void *bytes,size_t len) {
    if(selected && fd==selected->control) {
        atomic_fetch_add(&control_writes,1);
        if(atomic_load(&fail_control)){errno=EIO;return -1;}
    }
    if(selected && fd==selected->ready)atomic_fetch_add(&ready_writes,1);
    if(selected && fd==selected->tun) {
        if(!atomic_fetch_add(&tun_attempts,1)) {
            first_write_polls=atomic_load(&idle_polls);
            first_write_timeouts=atomic_load(&idle_timeouts);
        }
        if(atomic_load(&hold_write)) {
            atomic_store(&write_entered,true);uint64_t end=millis()+1000;
            while(!atomic_load(&write_release)) {
                if(millis()>=end){fputs("FAIL coalescing_write_gate_deadline\n",stderr);_exit(2);}
                (void)poll(NULL,0,1);
            }
        }
    }
    return write(fd,bytes,len);
}
static int cw_join(pthread_t thread,void **result) {
    /* STOP already published before the real join. Release only test-local
     * gates, so join can prove it owns/wakes every phase without deadlock. */
    if(selected && atomic_load(&selected->stop)) {
        atomic_store(&gate_release,true);atomic_store(&write_release,true);
    }
    return pthread_join(thread,result);
}
static bool wait_flag(const atomic_bool *flag) {
    uint64_t end=millis()+1000;
    while(!atomic_load(flag)){if(millis()>=end)return false;(void)poll(NULL,0,1);}
    return true;
}
static bool wait_count(const atomic_uint *value) {
    uint64_t end=millis()+1000;
    while(!atomic_load(value)){if(millis()>=end)return false;(void)poll(NULL,0,1);}
    return true;
}
static void reset(int mode,bool blocked) {
    atomic_store(&phase,mode);atomic_store(&gate_claimed,false);atomic_store(&gate_entered,false);atomic_store(&gate_release,false);
    atomic_store(&hold_write,blocked);atomic_store(&write_entered,false);atomic_store(&write_release,false);atomic_store(&fail_control,false);
    atomic_store(&control_writes,0);atomic_store(&ready_writes,0);atomic_store(&idle_polls,0);atomic_store(&writable_polls,0);
    atomic_store(&idle_timeouts,0);atomic_store(&tun_attempts,0);first_write_polls=first_write_timeouts=0;
}
static int start_case(int mode,bool blocked,int fds[2],nc_tun_writer **out) {
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"socketpair");
    reset(mode,blocked);CHECK(!nc_tun_writer_create(256,out),"create");selected=*out;
    CHECK(!nc_tun_writer_start(*out,fds[0]),"start");return 0;
}
static void packet(unsigned char bytes[24],unsigned sequence) {
    memset(bytes,0x5a,24);memcpy(bytes,&sequence,sizeof sequence);
}
static int enqueue(nc_tun_writer *w,unsigned sequence) {
    unsigned char bytes[24];packet(bytes,sequence);return nc_tun_writer_enqueue(w,bytes,sizeof bytes);
}
static int receive_exact(int fd,unsigned sequence) {
    struct pollfd p={fd,POLLIN,0};CHECK(poll(&p,1,1000)>0,"delivery_ready");
    unsigned char bytes[24],want[24];packet(want,sequence);
    CHECK(recv(fd,bytes,sizeof bytes,0)==24 && !memcmp(bytes,want,24),"delivery_integrity_fifo");return 0;
}
static int finish_case(nc_tun_writer *w,const int fds[2]) {
    CHECK(!nc_tun_writer_stop(w) && nc_tun_writer_joined(w),"stop_join");
    CHECK(fcntl(fds[0],F_GETFD)>=0,"borrowed_fd_survives");
    CHECK(!nc_tun_writer_destroy(w),"destroy");selected=NULL;close(fds[0]);close(fds[1]);return 0;
}
static int active_suppression(void) {
    int fds[2];nc_tun_writer *w=NULL;if(start_case(NONE,true,fds,&w))return 1;
    CHECK(wait_count(&idle_polls),"initial_idle");
    CHECK(!enqueue(w,1) && !nc_tun_writer_kick(w),"first_kick");
    CHECK(wait_flag(&write_entered),"active_write_gate");
    unsigned before=atomic_load(&control_writes);
    CHECK(!enqueue(w,2) && !nc_tun_writer_kick(w),"active_second_enqueue");
    bool suppressed=atomic_load(&control_writes)==before;
    atomic_store(&write_release,true);
    if(receive_exact(fds[1],1)||receive_exact(fds[1],2)||finish_case(w,fds))return 1;
    CHECK(suppressed,"active_kick_not_suppressed");return 0;
}
static int publish_at_phase(int mode) {
    int fds[2];nc_tun_writer *w=NULL;if(start_case(mode,false,fds,&w))return 1;
    CHECK(wait_flag(&gate_entered),"interleaving_gate");
    CHECK(!enqueue(w,7) && !nc_tun_writer_kick(w),"interleaving_publish");
    unsigned kicks=atomic_load(&control_writes);atomic_store(&gate_release,true);
    if(receive_exact(fds[1],7))return 1;
    CHECK(!nc_tun_writer_stop(w),"interleaving_join");
    CHECK(first_write_timeouts==0,"lost_wake_recovered_only_by_timeout");
    CHECK((mode==BEFORE_ARM ? kicks==0 : kicks==1),"arm_wake_decision");
    if(mode==BEFORE_ARM)CHECK(first_write_polls==0,"arm_recheck_must_see_published_tail");
    return finish_case(w,fds);
}
static int full_capacity_handoff(void) {
    int fds[2];nc_tun_writer *w=NULL;if(start_case(NONE,true,fds,&w))return 1;
    CHECK(wait_count(&idle_polls),"full_initial_idle");
    CHECK(!enqueue(w,0) && !nc_tun_writer_kick(w) && wait_flag(&write_entered),"full_active_gate");
    for(unsigned i=1;i<64;++i)CHECK(!enqueue(w,i),"full_reserve64");
    errno=0;CHECK(enqueue(w,64)==-1 && errno==EAGAIN,"full_unaccepted65");
    unsigned kicks=atomic_load(&control_writes);CHECK(!nc_tun_writer_kick(w),"full_batch_kick");
    CHECK(atomic_load(&control_writes)==kicks,"full_active_kick_suppressed");
    atomic_store(&write_release,true);
    for(unsigned i=0;i<64;++i)if(receive_exact(fds[1],i))return 1;
    struct pollfd p={nc_tun_writer_ready_fd(w),POLLIN,0};CHECK(poll(&p,1,1000)>0 && !nc_tun_writer_acknowledge(w),"capacity_ready_unconditional");
    CHECK(atomic_load(&ready_writes)>=1,"capacity_wake_written");
    CHECK(!enqueue(w,64) && !nc_tun_writer_kick(w),"full_retry_only_unaccepted");
    if(receive_exact(fds[1],64))return 1;
    return finish_case(w,fds);
}
static int stop_at_phase(int mode) {
    int fds[2];nc_tun_writer *w=NULL;if(start_case(mode,false,fds,&w))return 1;
    CHECK(wait_flag(&gate_entered),"stop_phase_gate");unsigned before=atomic_load(&control_writes);
    CHECK(!nc_tun_writer_stop(w),"stop_phase_join");
    CHECK(atomic_load(&control_writes)==before+1,"stop_control_wake_unconditional");return finish_case(w,fds);
}
static int fatal_wake(void) {
    int fds[2];nc_tun_writer *w=NULL;if(start_case(BEFORE_POLL,false,fds,&w))return 1;
    CHECK(wait_flag(&gate_entered),"fatal_idle_gate");atomic_store(&fail_control,true);
    CHECK(!enqueue(w,9),"fatal_enqueue");errno=0;
    CHECK(nc_tun_writer_kick(w)==-1 && errno==EIO && nc_tun_writer_error(w)==EIO,"fatal_sticky_error");
    struct pollfd p={nc_tun_writer_ready_fd(w),POLLIN,0};CHECK(poll(&p,1,1000)>0,"fatal_ready_wake_unconditional");
    atomic_store(&fail_control,false);
    CHECK(!nc_tun_writer_stop(w),"fatal_join");nc_tun_writer_stats stats;
    CHECK(!nc_tun_writer_statistics(w,&stats) && stats.cancelled==1 && !stats.delivered,"fatal_cancel_queue");
    return finish_case(w,fds);
}
int main(void) {
    alarm(20);main_thread=pthread_self();sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGTERM);sigaddset(&mask,SIGINT);
    CHECK(!pthread_sigmask(SIG_BLOCK,&mask,NULL),"signal_mask");
    if(active_suppression())return 1;
    for(int mode=BEFORE_ARM;mode<=BEFORE_POLL;++mode)if(publish_at_phase(mode))return 1;
    if(full_capacity_handoff())return 1;
    for(int mode=BEFORE_ARM;mode<=BEFORE_POLL;++mode)if(stop_at_phase(mode))return 1;
    if(fatal_wake())return 1;
    alarm(0);puts("PASS coalescing active arm_recheck_poll full_ready stop3 fatal_wake");return 0;
}
