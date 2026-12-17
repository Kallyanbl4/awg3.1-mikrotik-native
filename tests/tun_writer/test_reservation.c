/* The production ring and real worker, with only TUN writes gated. Own local
 * socketpair; the unpublished slot is inspected exclusively by its owner. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static ssize_t reserved_write(int,const void *,size_t);
#define write reserved_write
#include "../../src/linux/tun_writer.c"
#undef write

enum { MTU=128, PACKET=24 };
static nc_tun_writer *selected;
static atomic_uint attempts,allowed,control_writes;
static uint64_t millis(void) {
    struct timespec t;if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}
static ssize_t reserved_write(int fd,const void *bytes,size_t len) {
    if (selected && fd==selected->control) atomic_fetch_add(&control_writes,1);
    if (selected && fd==selected->tun) {
        unsigned attempt=atomic_fetch_add(&attempts,1)+1;
        uint64_t end=millis()+1500;
        while (atomic_load(&allowed)<attempt && !atomic_load(&selected->stop)) {
            if (millis()>=end) {fputs("FAIL reservation_write_gate_deadline\n",stderr);_exit(2);}
            (void)poll(NULL,0,1);
        }
        if (atomic_load(&selected->stop)) {errno=EINTR;return -1;}
    }
    return write(fd,bytes,len);
}
static int fail(const char *name) {
    fprintf(stderr,"FAIL reservation_%s errno=%d\n",name,errno);return 1;
}
#define CHECK(c,n) do {if (!(c)) return fail(n);} while (0)
static bool wait_attempt(unsigned count) {
    uint64_t end=millis()+1500;
    while (atomic_load(&attempts)<count) {
        if (millis()>=end) return false;
        (void)poll(NULL,0,1);
    }
    return true;
}
static bool ready(nc_tun_writer *w) {
    struct pollfd p={nc_tun_writer_ready_fd(w),POLLIN,0};
    return poll(&p,1,0)==1 && (p.revents&POLLIN);
}
static void packet(uint8_t *bytes,unsigned sequence) {
    memset(bytes,0x73,PACKET);memcpy(bytes,&sequence,sizeof sequence);
}
static bool zero(const void *bytes,size_t len) {
    const uint8_t *p=bytes;
    for (size_t i=0;i<len;++i) if (p[i]) return false;
    return true;
}
static int reserve_packet(nc_tun_writer *w,unsigned sequence) {
    nc_buf slot={0};CHECK(!nc_tun_writer_reserve(w,&slot),"reserve_packet");
    CHECK(slot.data && slot.cap==MTU && !slot.len,"slot_contract");
    packet(slot.data,sequence);CHECK(!nc_tun_writer_commit(w,PACKET),"commit_packet");return 0;
}
static int receive_range(int fd,unsigned count) {
    for (unsigned i=0;i<count;++i) {
        struct pollfd p={fd,POLLIN,0};CHECK(poll(&p,1,1000)>0,"fifo_ready");
        uint8_t got[PACKET+1],want[PACKET];packet(want,i);
        CHECK(read(fd,got,sizeof got)==PACKET && !memcmp(got,want,PACKET),"fifo_bytes");
    }
    uint8_t extra;errno=0;CHECK(read(fd,&extra,1)==-1 && errno==EAGAIN,"no_extra_packet");return 0;
}
static int exercise(unsigned resume,bool wrap) {
    atomic_store(&attempts,0);atomic_store(&allowed,0);atomic_store(&control_writes,0);
    int fds[2];CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"socketpair");
    nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(MTU,&w),"create");selected=w;
    if (wrap) {atomic_store(&w->head,UINT32_MAX-3);atomic_store(&w->tail,UINT32_MAX-3);}
    CHECK(!nc_tun_writer_set_resume(w,resume) && !nc_tun_writer_start(w,fds[0]),"start");
    nc_buf slot={0};CHECK(!nc_tun_writer_reserve(w,&slot),"first_reserve");
    CHECK(slot.cap==MTU && !slot.len && !nc_tun_writer_depth(w) && nc_tun_writer_idle(w),"unpublished_depth_idle");
    memset(slot.data,0x6a,PACKET);uint8_t *private_slot=slot.data;
    CHECK(!nc_tun_writer_kick(w) && !atomic_load(&control_writes) && !atomic_load(&attempts),"reserve_has_no_kick");
    nc_buf untouched={(uint8_t *)1,2,3};errno=0;
    CHECK(nc_tun_writer_reserve(w,&untouched)==-1 && errno==EBUSY && untouched.data==(uint8_t *)1 && untouched.cap==2 && untouched.len==3,"one_reservation");
    errno=0;CHECK(nc_tun_writer_enqueue(w,slot.data,PACKET)==-1 && errno==EBUSY,"enqueue_while_reserved");
    errno=0;CHECK(nc_tun_writer_commit(w,0)==-1 && errno==EINVAL && w->reserved,"invalid_commit_keeps_reserve");
    CHECK(!nc_tun_writer_release(w,PACKET) && zero(private_slot,MTU) && !w->reserved,"release_wipes_and_unreserves");
    CHECK(!w->stats.enqueued && !w->stats.full && !w->stats.high_water && !w->need_kick,"release_no_counters");
    for (unsigned i=0;i<64;++i) if (reserve_packet(w,i)) return 1;
    CHECK(nc_tun_writer_depth(w)==64 && w->stats.enqueued==64 && w->stats.high_water==64,"commit_counters_depth");
    errno=0;CHECK(nc_tun_writer_reserve(w,&slot)==-1 && errno==EAGAIN && !w->stats.full,"full_probe_not_packet_refusal");
    CHECK(!nc_tun_writer_kick(w) && atomic_load(&control_writes)==1 && wait_attempt(1),"commit_needs_one_kick");
    for (unsigned n=1;n<=resume;++n) {
        atomic_store(&allowed,n);CHECK(wait_attempt(n+1),"head_release_barrier");
        if (n<resume) {
            CHECK(!ready(w),"no_early_resume_wake");errno=0;
            CHECK(nc_tun_writer_reserve(w,&slot)==-1 && errno==EAGAIN,"reservation_resume_hysteresis");
        }
    }
    uint64_t tokens=0;CHECK(ready(w) && read(w->ready,&tokens,sizeof tokens)==sizeof tokens && tokens==1,"one_resume_wake");
    CHECK(!nc_tun_writer_acknowledge(w),"resume_ack");
    CHECK(!nc_tun_writer_reserve(w,&slot) && !nc_tun_writer_release(w,0),"resume_reserve_release_empty");
    if (reserve_packet(w,64)) return 1;
    CHECK(!nc_tun_writer_kick(w) && atomic_load(&control_writes)==2,"second_commit_kick");
    atomic_store(&allowed,65);
    for (unsigned i=0;i<65;++i) {
        struct pollfd p={fds[1],POLLIN,0};CHECK(poll(&p,1,1000)>0,"drain_ready");
        uint8_t got[PACKET+1],want[PACKET];packet(want,i);
        CHECK(read(fds[1],got,sizeof got)==PACKET && !memcmp(got,want,PACKET),"drain_fifo_bytes");
    }
    uint64_t end=millis()+1500;
    while (!nc_tun_writer_idle(w)) {CHECK(millis()<end,"drain_idle");(void)poll(NULL,0,1);}
    if (receive_range(fds[1],0)) return 1;
    CHECK(!nc_tun_writer_reserve(w,&slot),"reserve_before_error");memset(slot.data,0xac,PACKET);private_slot=slot.data;
    atomic_store(&w->error,EIO);
    CHECK(!nc_tun_writer_release(w,PACKET) && zero(private_slot,MTU),"release_despite_worker_error");
    atomic_store(&w->error,0);
    CHECK(!nc_tun_writer_reserve(w,&slot),"reserve_before_stop");memset(slot.data,0xbc,MTU);
    CHECK(!nc_tun_writer_stop(w) && !w->reserved && zero(w->payload,64*MTU),"stop_wipes_unpublished_and_published");
    nc_tun_writer_stats stats;CHECK(!nc_tun_writer_statistics(w,&stats),"joined_stats");
    CHECK(stats.enqueued==65 && stats.delivered==65 && !stats.failed && !stats.cancelled && !stats.full && stats.high_water==64,"balanced_stats");
    CHECK(!nc_tun_writer_destroy(w),"destroy");selected=NULL;
    CHECK(!close(fds[0]) && !close(fds[1]),"close");return 0;
}
static int try_then_wait(unsigned resume,bool wrap) {
    atomic_store(&attempts,0);atomic_store(&allowed,0);atomic_store(&control_writes,0);
    int fds[2];CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"try_socketpair");
    nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(MTU,&w),"try_create");selected=w;
    if (wrap) {atomic_store(&w->head,UINT32_MAX-3);atomic_store(&w->tail,UINT32_MAX-3);}
    CHECK(!nc_tun_writer_set_resume(w,resume) && !nc_tun_writer_start(w,fds[0]),"try_start");
    for (unsigned i=0;i<64;++i) if (reserve_packet(w,i)) return 1;
    CHECK(!nc_tun_writer_kick(w) && wait_attempt(1),"try_real_worker_retains_head");
    uint8_t bytes[PACKET];packet(bytes,64);nc_buf slot={0};
    CHECK(nc_tun_writer_try_enqueue(w,bytes,sizeof bytes)==-1 && errno==EAGAIN,"try_real_enqueue_full");
    CHECK(nc_tun_writer_try_reserve(w,&slot)==-1 && errno==EAGAIN,"try_real_reserve_full");
    CHECK(!atomic_load(&w->waiting) && !w->capacity_waiting && !ready(w) && w->probe_full==2,
        "try_real_no_capacity_wake_owed");
    /* The owner now chooses to wait. Its ordinary enqueue of the SAME queue
     * must arm before it may defer the packet and poll ready. */
    CHECK(nc_tun_writer_enqueue(w,bytes,sizeof bytes)==-1 && errno==EAGAIN &&
        atomic_load(&w->waiting) && w->capacity_waiting,"try_then_enqueue_arms_wait");
    for (unsigned n=1;n<=resume;++n) {
        atomic_store(&allowed,n);CHECK(wait_attempt(n+1),"try_wait_release_barrier");
        if (n<resume) CHECK(!ready(w) && atomic_load(&w->waiting),"try_wait_preserves_resume_threshold");
    }
    uint64_t tokens=0;CHECK(ready(w) && read(w->ready,&tokens,sizeof tokens)==sizeof tokens && tokens==1,
        "try_then_wait_gets_one_wake");
    CHECK(!nc_tun_writer_acknowledge(w) && !nc_tun_writer_try_reserve(w,&slot) &&
        !w->capacity_waiting && !atomic_load(&w->waiting) && !nc_tun_writer_release(w,0),
        "try_after_wake_finishes_old_arm");
    atomic_store(&allowed,64);
    if (receive_range(fds[1],64)) return 1;
    uint64_t end=millis()+1500;
    while (!nc_tun_writer_idle(w)) {CHECK(millis()<end,"try_drain_idle");(void)poll(NULL,0,1);}
    CHECK(!nc_tun_writer_stop(w),"try_stop");nc_tun_writer_stats stats;
    CHECK(!nc_tun_writer_statistics(w,&stats) && stats.enqueued==64 && stats.delivered==64 &&
        !stats.failed && !stats.cancelled && stats.full==2 && stats.probe_full==2 && stats.ready_writes==1,
        "try_joined_statistics");
    CHECK(!nc_tun_writer_destroy(w),"try_destroy");selected=NULL;
    CHECK(!close(fds[0]) && !close(fds[1]),"try_close");return 0;
}
int main(void) {
    alarm(15);sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
    CHECK(!pthread_sigmask(SIG_BLOCK,&mask,NULL),"block_signals");
    const unsigned resumes[]={1,8,32};
    for (unsigned i=0;i<3;++i) if (exercise(resumes[i],false) || exercise(resumes[i],true) ||
        try_then_wait(resumes[i],false) || try_then_wait(resumes[i],true)) return 1;
    alarm(0);puts("PASS tun_writer_reservation unpublished wipe commit full try_no_arm then_enqueue_wake resume1/8/32 kick wrap stop");return 0;
}
