/* Two real workers borrow the same nonblocking fd. Private state is inspected
 * only after join, except the atomic waiter/depth checks under full pressure.
 * A write alias injects EIO for the second worker's tagged packet only. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static ssize_t dual_write(int,const void *,size_t);
#define write dual_write
#include "../../src/linux/tun_writer.c"
#undef write

enum { MTU=128, ROUNDS=4, PER_WRITER=64 };
static atomic_int selected_fd,fail_second;
static atomic_bool gated;
static atomic_uint allowed[2],attempts[2];
static nc_tun_writer *gate_writers[2];
static unsigned resume;

static ssize_t dual_write(int fd,const void *bytes,size_t len) {
    if (fd==atomic_load(&selected_fd) && len==MTU &&
        ((const uint8_t *)bytes)[0]>=1 && ((const uint8_t *)bytes)[0]<=2 && atomic_load(&gated)) {
        unsigned w=((const uint8_t *)bytes)[0]-1;
        unsigned attempt=atomic_fetch_add(&attempts[w],1)+1;uint64_t waits=0;
        while (atomic_load(&gated) && atomic_load(&allowed[w])<attempt &&
            !atomic_load(&gate_writers[w]->stop)) {
            if (++waits>1500) {errno=ETIMEDOUT;return -1;}
            (void)poll(NULL,0,1);
        }
        if (atomic_load(&gate_writers[w]->stop)) {errno=EINTR;return -1;}
    }
    if (fd==atomic_load(&selected_fd) && len==MTU &&
        ((const uint8_t *)bytes)[0]==2 && atomic_load(&fail_second)) {
        errno=EIO;return -1;
    }
    return write(fd,bytes,len);
}
static int fail(const char *name) {
    fprintf(stderr,"FAIL tun_writer_dual_%s errno=%d\n",name,errno);return 1;
}
#define CHECK(c,n) do { if (!(c)) return fail(n); } while (0)
static uint64_t millis(void) {
    struct timespec t;if (clock_gettime(CLOCK_MONOTONIC,&t)<0) return 0;
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}
static void watchdog(int signal_number) {
    (void)signal_number;
    static const char message[]="FAIL tun_writer_dual_deadline\n";
    ssize_t ignored=write(STDERR_FILENO,message,sizeof message-1);(void)ignored;
    _exit(2);
}
static void packet(uint8_t bytes[MTU],unsigned writer,unsigned sequence) {
    for (size_t i=0;i<MTU;++i) bytes[i]=(uint8_t)(writer*23+sequence*17+i*11);
    bytes[0]=(uint8_t)writer;memcpy(bytes+1,&sequence,sizeof sequence);
}
static int enqueue(nc_tun_writer *w,unsigned writer,unsigned sequence) {
    uint8_t bytes[MTU];packet(bytes,writer,sequence);
    int result=nc_tun_writer_enqueue(w,bytes,sizeof bytes);
    memset(bytes,0xa5,sizeof bytes);return result;
}
static int pair(int fds[2]) {
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"socketpair");
    return 0;
}
static int create_pair(nc_tun_writer *writers[2],int fd) {
    for (unsigned i=0;i<2;++i) {
        CHECK(!nc_tun_writer_create(MTU,&writers[i]),"create");
        gate_writers[i]=writers[i];
        CHECK(!nc_tun_writer_depth(writers[i]),"initial_depth");
        CHECK(!nc_tun_writer_set_resume(writers[i],resume),"resume");
        CHECK(!nc_tun_writer_start(writers[i],fd),"start");
    }
    return 0;
}
static int fill_socket(int fd,unsigned *count) {
    uint8_t dummy[MTU];memset(dummy,0xd3,sizeof dummy);*count=0;
    for (unsigned i=0;i<4096;++i) {
        ssize_t n=write(fd,dummy,sizeof dummy);
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return *count ? 0 : fail("empty_pressure");
        CHECK(n==(ssize_t)sizeof dummy,"fill_socket");++*count;
    }
    return fail("unbounded_socket");
}
static int reserve(nc_tun_writer *writers[2],unsigned first) {
    for (unsigned w=0;w<2;++w) {
        for (unsigned i=0;i<PER_WRITER;++i) CHECK(!enqueue(writers[w],w+1,first+i),"reserve64");
        CHECK(nc_tun_writer_depth(writers[w])==PER_WRITER,"full_depth");
        CHECK(!nc_tun_writer_kick(writers[w]),"kick");
        errno=0;
        CHECK(enqueue(writers[w],w+1,first+PER_WRITER)==-1 && errno==EAGAIN,"backpressure");
        CHECK(atomic_load(&writers[w]->waiting),"both_waiters_armed");
    }
    return 0;
}
static int wait_fd(int fd,short events) {
    uint64_t end=millis()+1500;
    for (;;) {
        uint64_t now=millis();CHECK(now<end,"ready_deadline");
        struct pollfd p={fd,events,0};int n=poll(&p,1,(int)(end-now));
        if (n<0 && errno==EINTR) continue;
        CHECK(n>0 && (p.revents&events),"ready");return 0;
    }
}
static int drain_dummy(int fd,unsigned count) {
    uint8_t got[MTU+1],dummy[MTU];memset(dummy,0xd3,sizeof dummy);
    for (unsigned i=0;i<count;++i) {
        CHECK(!wait_fd(fd,POLLIN),"dummy_ready");
        CHECK(read(fd,got,sizeof got)==MTU && !memcmp(got,dummy,MTU),"dummy_integrity");
    }
    return 0;
}
static bool empty(int fd) {
    uint8_t byte;ssize_t n=read(fd,&byte,1);
    return n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
static int receive_counts(int fd,unsigned first0,unsigned first1,unsigned count0,unsigned count1) {
    bool seen[2][PER_WRITER+1]={0};unsigned first[2]={first0,first1};
    unsigned next[2]={first0,first1},counts[2]={count0,count1};
    CHECK(count0<=PER_WRITER+1 && count1<=PER_WRITER+1,"bounded_receive_counts");
    for (unsigned i=0;i<count0+count1;++i) {
        uint8_t got[MTU+1],want[MTU];unsigned sequence;
        CHECK(!wait_fd(fd,POLLIN),"packet_ready");
        CHECK(read(fd,got,sizeof got)==MTU && got[0]>=1 && got[0]<=2,"packet_length_tag");
        unsigned w=got[0]-1;memcpy(&sequence,got+1,sizeof sequence);
        CHECK(sequence>=first[w] && sequence<first[w]+counts[w] &&
            !seen[w][sequence-first[w]] && sequence==next[w],"exactly_once_per_writer_fifo");
        seen[w][sequence-first[w]]=true;++next[w];packet(want,w+1,sequence);
        CHECK(!memcmp(got,want,MTU),"copied_packet_bytes");
    }
    CHECK(next[0]==first0+count0 && next[1]==first1+count1 && empty(fd),"all_packets_no_duplicates");
    return 0;
}
static int wait_idle(nc_tun_writer *writers[2]) {
    uint64_t end=millis()+1500;
    while (!nc_tun_writer_idle(writers[0]) || !nc_tun_writer_idle(writers[1])) {
        CHECK(millis()<end,"idle_deadline");(void)poll(NULL,0,1);
    }
    return 0;
}
static int stopped_clean(nc_tun_writer *w,nc_tun_writer_stats *stats) {
    CHECK(!nc_tun_writer_stop(w) && nc_tun_writer_joined(w),"stop_join");
    CHECK(!nc_tun_writer_depth(w) && !atomic_load(&w->waiting),"stopped_depth_waiting");
    for (size_t i=0;i<PER_WRITER;++i) CHECK(!w->length[i],"cleared_lengths");
    for (size_t i=0;i<PER_WRITER*MTU;++i) CHECK(!w->payload[i],"wiped_plaintext_slots");
    CHECK(!nc_tun_writer_statistics(w,stats),"statistics");
    CHECK(stats->enqueued==stats->delivered+stats->failed+stats->cancelled,"statistics_balance");
    return 0;
}
static int delivery(void) {
    int fds[2];nc_tun_writer *writers[2]={NULL,NULL};
    CHECK(!pair(fds),"delivery_pair");atomic_store(&selected_fd,fds[0]);
    CHECK(!create_pair(writers,fds[0]),"delivery_workers");
    for (unsigned round=0;round<ROUNDS;++round) {
        unsigned dummies;CHECK(!fill_socket(fds[0],&dummies),"delivery_pressure");
        CHECK(!reserve(writers,round*PER_WRITER),"delivery_reserve");
        CHECK(!drain_dummy(fds[1],dummies),"delivery_dummies");
        CHECK(!receive_counts(fds[1],round*PER_WRITER,round*PER_WRITER,PER_WRITER,PER_WRITER),"delivery_all");
        CHECK(!wait_idle(writers),"delivery_idle");
        for (unsigned w=0;w<2;++w)
            CHECK(!wait_fd(nc_tun_writer_ready_fd(writers[w]),POLLIN) &&
                !nc_tun_writer_acknowledge(writers[w]),"each_writer_ready");
    }
    for (unsigned w=0;w<2;++w) {
        nc_tun_writer_stats stats;CHECK(!stopped_clean(writers[w],&stats),"delivery_cleanup");
        CHECK(stats.delivered==ROUNDS*PER_WRITER && !stats.failed && !stats.cancelled &&
            stats.ready_writes>=ROUNDS && stats.full>=ROUNDS,"delivery_counts");
        CHECK(!nc_tun_writer_destroy(writers[w]),"delivery_destroy");
    }
    CHECK(fcntl(fds[0],F_GETFL)>=0,"borrowed_fd_survives");close(fds[0]);close(fds[1]);return 0;
}
static int stop_pressure(void) {
    int fds[2];unsigned dummies;nc_tun_writer *writers[2]={NULL,NULL};
    CHECK(!pair(fds) && !fill_socket(fds[0],&dummies),"stop_pressure_pair");
    atomic_store(&selected_fd,fds[0]);CHECK(!create_pair(writers,fds[0]),"stop_workers");
    CHECK(!reserve(writers,1000),"stop_reserve");
    uint64_t before=millis();
    for (unsigned w=0;w<2;++w) {
        nc_tun_writer_stats stats;CHECK(!stopped_clean(writers[w],&stats),"stop_cleanup");
        CHECK(stats.cancelled==PER_WRITER && !stats.delivered && !stats.failed,"stop_cancels_both");
        CHECK(!nc_tun_writer_destroy(writers[w]),"stop_destroy");
    }
    CHECK(millis()-before<1500,"stop_bounded");
    CHECK(!drain_dummy(fds[1],dummies) && empty(fds[1]),"cancelled_not_delivered");
    close(fds[0]);close(fds[1]);return 0;
}
static int one_queue_ready(void) {
    int fds[2];nc_tun_writer *writers[2]={NULL,NULL};
    CHECK(!pair(fds),"one_ready_pair");atomic_store(&selected_fd,fds[0]);
    for (unsigned w=0;w<2;++w) {atomic_store(&allowed[w],0);atomic_store(&attempts[w],0);}
    atomic_store(&gated,true);CHECK(!create_pair(writers,fds[0]),"one_ready_workers");
    CHECK(!reserve(writers,3000),"one_ready_full_waiters");
    CHECK(atomic_load(&writers[0]->waiting) && atomic_load(&writers[1]->waiting),"both_waiting_before_release");
    /* Publish exactly one admission threshold from queue2. Queue1 remains
     * blocked in its real write and must not signal capacity readiness. */
    atomic_store(&allowed[1],resume);
    /* Consume that prefix so the check does not depend on socket buffer
     * limits or privileged SO_SNDBUF changes. The next write stays gated. */
    CHECK(!receive_counts(fds[1],3000,3000,0,resume),"second_queue_prefix");
    CHECK(!wait_fd(nc_tun_writer_ready_fd(writers[1]),POLLIN),"second_queue_wakeup");
    struct pollfd first={nc_tun_writer_ready_fd(writers[0]),POLLIN,0};
    CHECK(poll(&first,1,0)==0 && nc_tun_writer_depth(writers[0])==PER_WRITER &&
        nc_tun_writer_depth(writers[1])==PER_WRITER-resume,"only_second_queue_freed");
    CHECK(!nc_tun_writer_acknowledge(writers[1]),"second_queue_ack");
    CHECK(!enqueue(writers[1],2,3000+PER_WRITER) && !nc_tun_writer_kick(writers[1]),"retry_accepted_once");
    atomic_store(&gated,false);
    CHECK(!receive_counts(fds[1],3000,3000+resume,PER_WRITER,PER_WRITER+1-resume),"one_ready_exact_delivery");
    CHECK(!wait_idle(writers),"one_ready_idle");
    for (unsigned w=0;w<2;++w) {
        nc_tun_writer_stats stats;CHECK(!stopped_clean(writers[w],&stats),"one_ready_cleanup");
        CHECK(stats.delivered==PER_WRITER+w && !stats.failed && !stats.cancelled,"one_ready_counts");
        CHECK(!nc_tun_writer_destroy(writers[w]),"one_ready_destroy");
    }
    close(fds[0]);close(fds[1]);return 0;
}
static int error_second(void) {
    int fds[2];nc_tun_writer *writers[2]={NULL,NULL};
    CHECK(!pair(fds),"error_pair");atomic_store(&selected_fd,fds[0]);atomic_store(&fail_second,1);
    CHECK(!create_pair(writers,fds[0]),"error_workers");
    CHECK(!enqueue(writers[1],2,2000) && !nc_tun_writer_kick(writers[1]),"error_enqueue_second");
    CHECK(!wait_fd(nc_tun_writer_ready_fd(writers[1]),POLLIN),"error_ready_second");
    errno=0;CHECK(nc_tun_writer_acknowledge(writers[1])==-1 && errno==EIO &&
        nc_tun_writer_error(writers[1])==EIO && !nc_tun_writer_error(writers[0]),"second_error_independent");
    CHECK(!enqueue(writers[0],1,2001) && !nc_tun_writer_kick(writers[0]),"first_still_healthy");
    CHECK(!wait_fd(fds[1],POLLIN),"healthy_ready");
    uint8_t got[MTU+1],want[MTU];packet(want,1,2001);
    CHECK(read(fds[1],got,sizeof got)==MTU && !memcmp(got,want,MTU),"first_delivered");
    for (unsigned w=0;w<2;++w) {
        nc_tun_writer_stats stats;CHECK(!stopped_clean(writers[w],&stats),"error_cleanup");
        CHECK(stats.enqueued==1 && stats.failed==(w==1) && stats.delivered==(w==0) &&
            !stats.cancelled,"error_counts");
        CHECK(!nc_tun_writer_destroy(writers[w]),"error_destroy");
    }
    CHECK(empty(fds[1]),"error_no_duplicate");close(fds[0]);close(fds[1]);atomic_store(&fail_second,0);return 0;
}
static int depth_wrap(void) {
    nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(MTU,&w),"depth_create");
    /* Empty, joined fixture: verify the production snapshot's unsigned
     * distance across wrap without publishing any payload to a worker. */
    uint32_t head=UINT32_MAX-7;
    atomic_store(&w->head,head);atomic_store(&w->tail,head+NC_TUN_SPILL_DEPTH);
    w->head_cache=head;
    errno=EDOM;CHECK(nc_tun_writer_depth(w)==NC_TUN_SPILL_DEPTH && errno==EDOM,"depth_wrap_errno");
    atomic_store(&w->head,head+1);
    CHECK(nc_tun_writer_depth(w)==NC_TUN_SPILL_DEPTH-1,"depth_after_head_release");
    atomic_store(&w->head,head+NC_TUN_SPILL_DEPTH);
    CHECK(!nc_tun_writer_depth(w) && !nc_tun_writer_destroy(w),"depth_destroy");return 0;
}
int main(int argc,char **argv) {
    if (argc!=2) return fail("resume_argument");
    char *end;unsigned long value=strtoul(argv[1],&end,10);
    if (!*argv[1] || *end || value<1 || value>32) return fail("resume_argument");
    resume=(unsigned)value;
    struct sigaction action={.sa_handler=watchdog};sigemptyset(&action.sa_mask);
    CHECK(!sigaction(SIGALRM,&action,NULL),"watchdog");alarm(10);
    sigset_t set,original;sigemptyset(&set);sigaddset(&set,SIGINT);sigaddset(&set,SIGTERM);
    CHECK(!pthread_sigmask(SIG_BLOCK,&set,&original),"block_signals");
    int rc=depth_wrap();
    if (!rc) rc=delivery();
    if (!rc) rc=stop_pressure();
    if (!rc) rc=one_queue_ready();
    if (!rc) rc=error_second();
    CHECK(!pthread_sigmask(SIG_SETMASK,&original,NULL),"restore_signals");alarm(0);
    if (!rc) printf("PASS tun_writer_dual shared_fd delivered512 cancel128 one_queue_ready retry129 error_second cleanup resume=%u\n",resume);
    return rc;
}
