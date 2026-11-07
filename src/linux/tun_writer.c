#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef NC_TUN_WRITER_COALESCING
#define NC_TUN_WRITER_COALESCING 0
#endif
#if (NC_TUN_WRITER_COALESCING) != 0 && (NC_TUN_WRITER_COALESCING) != 1
#error "NC_TUN_WRITER_COALESCING must evaluate to 0 or 1"
#endif
#include "tun_writer.h"
#include "affinity.h"
#include <errno.h>
#include <endian.h>
#include <fcntl.h>
#include <linux/virtio_net.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/uio.h>
#include <unistd.h>
#ifdef NC_TESTING
extern int nc_test_pthread_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
#define pthread_create nc_test_pthread_create
#endif

enum { CAPACITY=64, STACK_BYTES=128*1024, GUARD_BYTES=4096, MAX_MTU=65507 };
#define GSO_BUFFER_BYTES (NC_TUN_GSO_MAX_BYTES+sizeof(struct virtio_net_hdr))
struct nc_tun_writer {
    pthread_t thread;
    uint8_t *payload;
    uint8_t *gso; /* NULL preserves the original byte format and write path. */
    size_t mtu,length[CAPACITY];
    int ready,control,tun;
    /* Unsigned subtraction remains valid across wrap: live distance <=64.
     * Producer alone publishes tail; consumer alone publishes head. */
    _Atomic uint32_t head,tail;
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_bool stop,waiting,idle_armed;
#else
    atomic_bool stop,waiting;
#endif
    atomic_bool write_blocked;
    atomic_int error;
    unsigned resume; /* immutable between start and successful join */
    bool running,need_kick; /* main-only lifecycle/producer state */
    nc_tun_writer_stats stats; /* disjoint producer/worker fields until join */
    /* Lazy, opt-in startup handshake; never touches the SPSC packet path. */
    pthread_mutex_t startup_mutex;
    pthread_cond_t startup_cond;
    unsigned cpu;
    bool cpu_configured,startup_mutex_ready,startup_cond_ready,startup_done;
    bool cpu_auto;
    long cpu_tid; /* published by startup mutex/cond, immutable until join */
    int startup_error;
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_shared *mw_shared;
    nc_mw_role mw_role;
    nc_mw_tag mw_tags[CAPACITY];
    /* Main-only cancellation totals, read/folded only after successful join. */
    uint64_t mw_cancelled,mw_cancelled_other,mw_cancelled_unknown;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile producer_profile,worker_profile;
    nc_pipeline_queue_stamp queue_stamps[CAPACITY];
#endif
};
static int failed(int error) { errno=error; return -1; }
static void increment(uint64_t *value) { if (*value!=UINT64_MAX) ++*value; }
static void wipe(void *bytes,size_t len) { explicit_bzero(bytes,len); }
static uint16_t be16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0]<<8|p[1]); }
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}
static void put_be16(uint8_t *p,uint16_t value) { p[0]=(uint8_t)(value>>8);p[1]=(uint8_t)value; }
#ifdef NC_TESTING
/* Thread-local observation avoids adding shared state to the worker path. */
static _Thread_local size_t checksum_calls;
size_t nc_tun_tcp_test_checksum_calls(void) { return checksum_calls; }
#endif
static uint32_t checksum_sum(const uint8_t *p,size_t len,uint32_t sum) {
#ifdef NC_TESTING
    ++checksum_calls;
#endif
    while (len>=2) { sum+=be16(p);p+=2;len-=2; }
    if (len) sum+=(uint32_t)p[0]<<8;
    return sum;
}
static uint16_t checksum_fold(uint32_t sum) {
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (uint16_t)sum;
}
typedef struct {
    const uint8_t *ip,*tcp;
    size_t len,ip_len,tcp_len,data_len;
    uint32_t seq;
    unsigned version;
} tcp_segment;
static uint32_t tcp_pseudo_sum(const tcp_segment *s,size_t tcp_bytes) {
    if (s->version==4) return checksum_sum(s->ip+12,8,6+(uint32_t)tcp_bytes);
    return checksum_sum(s->ip+8,32,6+(uint32_t)(tcp_bytes>>16)+(uint32_t)(tcp_bytes&65535));
}
static bool tcp_segment_parse(const uint8_t *ip,size_t len,tcp_segment *s) {
    if (!ip || !len || len>NC_TUN_GSO_MAX_BYTES) return false;
    unsigned version=ip[0]>>4;size_t ip_len;
    if (version==4) {
        ip_len=20;
        if (len<ip_len || ip[0]!=0x45 || be16(ip+2)!=len || ip[9]!=6 ||
            (be16(ip+6)&0x3fff)) return false;
    } else if (version==6) {
        ip_len=40;
        if (len<ip_len || be16(ip+4)!=len-ip_len || ip[6]!=6) return false;
    } else return false;
    if (len-ip_len<20) return false;
    const uint8_t *tcp=ip+ip_len;size_t tcp_len=(size_t)(tcp[12]>>4)*4;
    if (tcp_len<20 || tcp_len>=len-ip_len || (tcp[12]&15) ||
        (tcp[13]!=0x10 && tcp[13]!=0x18)) return false;
    *s=(tcp_segment){ip,tcp,len,ip_len,tcp_len,len-ip_len-tcp_len,be32(tcp+4),version};
    return true;
}
static bool tcp_segment_checksums(const tcp_segment *s) {
    if (s->version==4 && checksum_fold(checksum_sum(s->ip,s->ip_len,0))!=65535) return false;
    return checksum_fold(checksum_sum(s->tcp,s->len-s->ip_len,
        tcp_pseudo_sum(s,s->len-s->ip_len)))==65535;
}
static bool tcp_same_flow(const tcp_segment *a,const tcp_segment *b) {
    if (a->version!=b->version || a->tcp_len!=b->tcp_len ||
        memcmp(a->tcp,b->tcp,4) || memcmp(a->tcp+8,b->tcp+8,4) ||
        memcmp(a->tcp+14,b->tcp+14,2) || memcmp(a->tcp+20,b->tcp+20,a->tcp_len-20)) return false;
    if (a->version==4) return a->ip[1]==b->ip[1] && a->ip[8]==b->ip[8] &&
        (be16(a->ip+6)&0x4000)==(be16(b->ip+6)&0x4000) && !memcmp(a->ip+12,b->ip+12,8);
    /* Traffic class straddles the first two octets; flow labels are opaque. */
    return (a->ip[0]&15)==(b->ip[0]&15) && (a->ip[1]&0xf0)==(b->ip[1]&0xf0) &&
        a->ip[7]==b->ip[7] && !memcmp(a->ip+8,b->ip+8,32);
}
/* A singleton leaves output untouched: the worker writes its owned slot with
 * a separate zero virtio header. Only an eligible, checksum-valid neighbour
 * justifies reading checksums and copying the first packet into GSO storage. */
static size_t tcp_batch_build(uint8_t *output,size_t capacity,const uint8_t *const packets[],
        const size_t lengths[],size_t count,size_t *output_len) {
    if (output_len) *output_len=0;
    const size_t vnet=sizeof(struct virtio_net_hdr);
    if (!output || !packets || !lengths || !count || !output_len || !packets[0] ||
        !lengths[0] || lengths[0]>NC_TUN_GSO_MAX_BYTES || capacity<vnet || lengths[0]>capacity-vnet) return 0;
    size_t total=lengths[0],segments=1;tcp_segment first,last;
    if (count==1 || !tcp_segment_parse(packets[0],lengths[0],&first)) { *output_len=vnet+total;return 1; }
    last=first;size_t payload=first.data_len;
    while (segments<count && segments<NC_TUN_GSO_MAX_SEGMENTS && last.tcp[13]==0x10 &&
            last.data_len==first.data_len) {
        tcp_segment next;
        if (!tcp_segment_parse(packets[segments],lengths[segments],&next) ||
            !tcp_same_flow(&first,&next) || next.seq!=first.seq+(uint32_t)payload ||
            next.data_len>first.data_len || next.data_len>NC_TUN_GSO_MAX_BYTES-total ||
            next.data_len>capacity-vnet-total) break;
        if ((segments==1 && !tcp_segment_checksums(&first)) || !tcp_segment_checksums(&next)) break;
        if (segments==1) memcpy(output+vnet,packets[0],lengths[0]);
        memcpy(output+vnet+total,next.tcp+next.tcp_len,next.data_len);
        total+=next.data_len;payload+=next.data_len;last=next;++segments;
    }
    if (segments>1) {
        uint8_t *ip=output+vnet,*tcp=ip+first.ip_len;
        tcp[13]=last.tcp[13];
        if (first.version==4) {
            put_be16(ip+2,(uint16_t)total);put_be16(ip+10,0);
            put_be16(ip+10,(uint16_t)~checksum_fold(checksum_sum(ip,first.ip_len,0)));
        } else put_be16(ip+4,(uint16_t)(total-first.ip_len));
        put_be16(tcp+16,checksum_fold(tcp_pseudo_sum(&first,total-first.ip_len)));
        struct virtio_net_hdr header={.flags=VIRTIO_NET_HDR_F_NEEDS_CSUM,
            .gso_type=first.version==4 ? VIRTIO_NET_HDR_GSO_TCPV4 : VIRTIO_NET_HDR_GSO_TCPV6,
            .hdr_len=htole16((uint16_t)(first.ip_len+first.tcp_len)),
            .gso_size=htole16((uint16_t)first.data_len),.csum_start=htole16((uint16_t)first.ip_len),
            .csum_offset=htole16(16)};
        memcpy(output,&header,sizeof header);
    }
    *output_len=vnet+total;return segments;
}
size_t nc_tun_tcp_batch(uint8_t *output,size_t capacity,const uint8_t *const packets[],
        const size_t lengths[],size_t count,size_t *output_len) {
    size_t segments=tcp_batch_build(output,capacity,packets,lengths,count,output_len);
    if (segments==1) {
        const size_t vnet=sizeof(struct virtio_net_hdr);
        memset(output,0,vnet);memcpy(output+vnet,packets[0],lengths[0]);
    }
    return segments;
}
static int token_write(int fd) {
    uint64_t one=1; ssize_t n;
    do { n=write(fd,&one,sizeof one); } while (n<0 && errno==EINTR);
    if (n==(ssize_t)sizeof one || (n<0 && errno==EAGAIN)) return 0;
    return n<0 ? -1 : failed(EIO);
}
static int token_drain(int fd) {
    uint64_t value; ssize_t n;
    do { n=read(fd,&value,sizeof value); } while (n<0 && errno==EINTR);
    if (n==(ssize_t)sizeof value || (n<0 && errno==EAGAIN)) return 0;
    return n<0 ? -1 : failed(EIO);
}
static void first_error(nc_tun_writer *w,int error) {
    int expected=0;
    (void)atomic_compare_exchange_strong_explicit(&w->error,&expected,
        error ? error : EIO,memory_order_acq_rel,memory_order_acquire);
    /* A broken notification cannot erase the first error; caller's bounded
     * poll/error snapshot remains authoritative. Avoid recursive error wake. */
    (void)token_write(w->ready);
}
static void worker_first_error(nc_tun_writer *w,int error) {
    increment(&w->stats.ready_writes);
    first_error(w,error);
}
#ifdef NC_MATCHED_WINDOW_DIAG
static void worker_error(nc_tun_writer *w,int error,nc_mw_tag tag) {
    if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_READY_WRITES,tag,1);
    worker_first_error(w,error);
}
#else
#define worker_error(w,error,tag) worker_first_error(w,error)
#endif
static void writer_finished(nc_tun_writer *w) {
    /* Keep an auto worker's kernel TID alive until its owner calls STOP.
     * pthread_join ownership alone does not prevent a dead TID being reused
     * between the owner's error snapshot and sched_setaffinity(TID). */
    if (w->cpu_auto) while (!atomic_load_explicit(&w->stop,memory_order_acquire)) {
        struct pollfd control={w->control,POLLIN,0};
        int n=poll(&control,1,250);
        if (n>0 && (control.revents&POLLIN)) (void)token_drain(w->control);
        if ((n<0 && errno!=EINTR) || (control.revents&(POLLERR|POLLHUP|POLLNVAL)))
            (void)poll(NULL,0,250); /* Broken control must not spin. */
    }
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_finish(&w->worker_profile);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared)nc_mw_finish(&w->mw_role);
#endif
    (void)w;
}
static bool stopping(const nc_tun_writer *w) {
    return atomic_load_explicit(&w->stop,memory_order_acquire) ||
        atomic_load_explicit(&w->error,memory_order_acquire);
}
/* Idle waits omit TUN entirely. Retained-head retry alone polls POLLOUT.
 * The finite timeout also recovers STOP if its notification write failed. */
static int wait_work(nc_tun_writer *w,bool writable) {
    struct pollfd fds[2]={{w->control,POLLIN,0},{w->tun,POLLOUT,0}};
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_tag mw_tag={0};nc_mw_token mw_token={0};
    if (w->mw_shared) {
        if (writable)mw_tag=w->mw_tags[atomic_load_explicit(&w->head,memory_order_relaxed)%CAPACITY];
        nc_mw_count(&w->mw_role,writable ? NC_MW_POLL_WRITABLE : NC_MW_POLL_IDLE,mw_tag,1);
        mw_token=nc_mw_enter(&w->mw_role,NC_MW_WAIT,mw_tag);
    }
#define MW_WAIT_RETURN(value) do { \
    if (w->mw_shared) { \
        nc_mw_outcome outcome=n<0 ? (saved==EINTR ? NC_MW_RESULT_EINTR : NC_MW_RESULT_ERROR) : \
            (nc_tun_writer_error(w) ? NC_MW_RESULT_ERROR : NC_MW_RESULT_OK); \
        nc_mw_leave(&w->mw_role,mw_token,outcome);nc_mw_step(w->mw_shared,&w->mw_role); \
    } \
    return (value); \
} while (0)
#else
#define MW_WAIT_RETURN(value) return (value)
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token token=nc_pipeline_enter(&w->worker_profile,
        writable ? NC_PIPELINE_WAIT_WRITABLE : NC_PIPELINE_WAIT_IDLE);
#endif
    int n=poll(fds,writable ? 2 : 1,250);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(&w->worker_profile,token);
#endif
    int saved=errno;
    if (stopping(w)) MW_WAIT_RETURN(0);
    if (n<0) {
        if (saved!=EINTR) worker_error(w,saved,mw_tag);
        MW_WAIT_RETURN(0);
    }
    if (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)) worker_error(w,EIO,mw_tag);
    if (fds[0].revents&POLLIN) {
#ifdef NC_MATCHED_WINDOW_DIAG
        if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_CONTROL_DRAINS,mw_tag,1);
#endif
        if (token_drain(w->control)<0) worker_error(w,errno,mw_tag);
    }
    if (writable && (fds[1].revents&(POLLERR|POLLHUP|POLLNVAL)))
        worker_error(w,(fds[1].revents&POLLNVAL) ? EBADF : EIO,mw_tag);
    MW_WAIT_RETURN(n>0 && writable && (fds[1].revents&POLLOUT) && !stopping(w));
#undef MW_WAIT_RETURN
}
static void wake_capacity(nc_tun_writer *w) {
    if (atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel)) {
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_count(&w->worker_profile,NC_PIPELINE_READY_WRITES,1);
#endif
        increment(&w->stats.ready_writes);
        if (token_write(w->ready)<0) worker_first_error(w,errno);
    }
}
static void force_anyfree(nc_tun_writer *w) {
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
    /* Keep an armed waiter if no slot exists. The next successful release
     * must still be able to notify it. An identity RMW when unarmed also
     * publishes write_blocked to a producer which arms after this fallback. */
    if ((uint32_t)(tail-head)<CAPACITY) wake_capacity(w);
}
static void release_head(nc_tun_writer *w,uint32_t head) {
    size_t slot=head%CAPACITY;
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_tag mw_tag={0};nc_mw_token mw_token={0};
    if (w->mw_shared) {
        mw_tag=w->mw_tags[slot];mw_token=nc_mw_enter(&w->mw_role,NC_MW_RELEASE,mw_tag);
    }
#endif
    wipe(w->payload+slot*w->mtu,w->length[slot]);
    w->length[slot]=0;
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared)w->mw_tags[slot]=(nc_mw_tag){0};
#endif
    atomic_store_explicit(&w->head,head+1,memory_order_release);
    if (w->resume>1) {
        /* Even an unarmed release needs a release RMW: a later producer arm
         * must acquire this HEAD. A plain load(false) can leave its recheck
         * stale after the worker has emptied the queue and gone idle. */
        bool expected=false;
        if (atomic_compare_exchange_strong_explicit(&w->waiting,&expected,false,
                memory_order_acq_rel,memory_order_acquire)) {
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared)nc_mw_leave(&w->mw_role,mw_token,NC_MW_RESULT_OK);
#endif
            return;
        }
        uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
        if ((uint32_t)(tail-(head+1))<=CAPACITY-w->resume)
            wake_capacity(w);
    } else {
        /* The default retains exactly the original one waiting RMW per
         * release, with no threshold CAS or write_blocked access. Producer's
         * arm acquires our HEAD through waiting, or we observe it and wake. */
        if (atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel)) {
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_READY_WRITES,mw_tag,1);
#endif
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_count(&w->worker_profile,NC_PIPELINE_READY_WRITES,1);
#endif
            increment(&w->stats.ready_writes);
            if (token_write(w->ready)<0) worker_error(w,errno,mw_tag);
        }
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared)nc_mw_leave(&w->mw_role,mw_token,NC_MW_RESULT_OK);
#endif
}
static void *writer(void *argument) {
    nc_tun_writer *w=argument;
    if (w->cpu_configured || w->cpu_auto) {
        int result=0;
        if (w->cpu_auto) {
            w->cpu_tid=syscall(SYS_gettid);
            if (w->cpu_tid<=0) result=-1;
        } else result=nc_cpu_affinity_set(w->cpu);
        int error=result==0 ? 0 : (errno ? errno : EIO);
        (void)pthread_mutex_lock(&w->startup_mutex);
        w->startup_error=error; w->startup_done=true;
        if (error) atomic_store_explicit(&w->error,error,memory_order_release);
        (void)pthread_cond_signal(&w->startup_cond);
        (void)pthread_mutex_unlock(&w->startup_mutex);
        if (error) return NULL;
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared)(void)nc_mw_role_begin(&w->mw_role,w->mw_shared,NC_MW_WORKER);
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_begin(&w->worker_profile);
#endif
    const struct virtio_net_hdr single_header={0};
    while (!stopping(w)) {
        uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
        uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
#if (NC_TUN_WRITER_COALESCING) == 1
        if (head==tail) {
            /* If kick precedes this arm, its release RMW publishes tail to
             * our acquire recheck. If kick follows the arm, it sends a token.
             * Keep the clear an RMW too: a consumed wake cannot break that
             * publication chain before the next empty/rearm transition. */
            (void)atomic_exchange_explicit(&w->idle_armed,true,memory_order_acq_rel);
            tail=atomic_load_explicit(&w->tail,memory_order_acquire);
            if (head==tail) (void)wait_work(w,false);
            (void)atomic_exchange_explicit(&w->idle_armed,false,memory_order_acq_rel);
            continue;
        }
#else
        if (head==tail) { (void)wait_work(w,false); continue; }
#endif
        size_t slot=head%CAPACITY,len=w->length[slot];
        const uint8_t *bytes=w->payload+slot*w->mtu;
        size_t batch=1;
        struct iovec single[2];
        if (w->gso) {
            single[0]=(struct iovec){(void *)&single_header,sizeof single_header};
            single[1]=(struct iovec){(void *)bytes,len};
            const uint8_t *packets[NC_TUN_GSO_MAX_SEGMENTS];
            size_t lengths[NC_TUN_GSO_MAX_SEGMENTS],available=(uint32_t)(tail-head);
            if (available>NC_TUN_GSO_MAX_SEGMENTS) available=NC_TUN_GSO_MAX_SEGMENTS;
            for (size_t i=0;i<available;++i) {
                size_t next=(head+(uint32_t)i)%CAPACITY;
                packets[i]=w->payload+next*w->mtu;lengths[i]=w->length[next];
            }
            batch=tcp_batch_build(w->gso,GSO_BUFFER_BYTES,packets,lengths,available,&len);
            if (!batch) { worker_first_error(w,EPROTO);writer_finished(w);return NULL; }
            if (batch>1) bytes=w->gso;
        }
#ifdef NC_PIPELINE_PROFILE
        bool first_attempt=true;
#endif
        /* Keep the whole selected prefix owned and bytes immutable until a
         * whole write or definitive failure. This also pins the singleton's
         * two iovecs and zero header: a later tail cannot extend its group.
         * EAGAIN never rebuilds GSO; short writes never retry a suffix. */
        for (;;) {
            if (stopping(w)) {writer_finished(w);return NULL;}
#ifdef NC_PIPELINE_PROFILE
            if (first_attempt) {
                for (size_t i=0;i<batch;++i)
                    nc_pipeline_queue_first_write(&w->worker_profile,&w->queue_stamps[(head+(uint32_t)i)%CAPACITY]);
                first_attempt=false;
            }
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
            nc_mw_tag mw_tag={0};nc_mw_token mw_token={0};
            if (w->mw_shared) {
                mw_tag=w->mw_tags[slot];nc_mw_step(w->mw_shared,&w->mw_role);
                mw_token=nc_mw_enter(&w->mw_role,NC_MW_WRITE,mw_tag);
            }
#endif
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_token token=nc_pipeline_enter(&w->worker_profile,NC_PIPELINE_WORKER_WRITE);
#endif
            ssize_t n=w->gso && batch==1 ? writev(w->tun,single,2) : write(w->tun,bytes,len);
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_leave(&w->worker_profile,token);
#endif
            int saved=errno;
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared) {
                nc_mw_outcome outcome;nc_mw_event event;
                if (n==(ssize_t)len) {outcome=NC_MW_RESULT_OK;event=NC_MW_WRITE_OK;}
                else if (n<0 && saved==EINTR) {outcome=NC_MW_RESULT_EINTR;event=NC_MW_WRITE_EINTR;}
                else if (n<0 && (saved==EAGAIN || saved==EWOULDBLOCK)) {outcome=NC_MW_RESULT_AGAIN;event=NC_MW_WRITE_AGAIN;}
                else if (n>=0) {outcome=NC_MW_RESULT_SHORT;event=NC_MW_WRITE_SHORT;}
                else {outcome=NC_MW_RESULT_ERROR;event=NC_MW_WRITE_ERROR;}
                nc_mw_leave(&w->mw_role,mw_token,outcome);nc_mw_count(&w->mw_role,event,mw_tag,1);
            }
#endif
            if (n==(ssize_t)len) {
#ifdef NC_PIPELINE_PROFILE
                nc_pipeline_count(&w->worker_profile,NC_PIPELINE_TUN_WRITTEN_PACKETS,batch);
#endif
                if (batch>1) {
                    increment(&w->stats.tun_gso_writes);
                    for (size_t i=0;i<batch;++i) increment(&w->stats.tun_gso_segments);
                }
                for (size_t i=0;i<batch;++i) {
#ifdef NC_MATCHED_WINDOW_DIAG
                    if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_DELIVERED,w->mw_tags[(head+(uint32_t)i)%CAPACITY],1);
#endif
                    increment(&w->stats.delivered);release_head(w,head+(uint32_t)i);
                }
                if (batch>1) wipe(w->gso,len);
                break;
            }
            if (n<0 && (saved==EINTR || saved==EAGAIN || saved==EWOULDBLOCK)) {
                increment(&w->stats.write_again);
                if (saved==EINTR) continue; /* STOP is checked before retry. */
                if (w->resume>1) {
                    /* Persist through the whole wait, including a producer
                     * arm after fallback. Otherwise one free slot plus
                     * retained-head EAGAIN can strand it below the threshold. */
                    atomic_store_explicit(&w->write_blocked,true,memory_order_release);
                    force_anyfree(w);
                }
                while (!stopping(w) && !wait_work(w,true)) { }
                if (w->resume>1)
                    atomic_store_explicit(&w->write_blocked,false,memory_order_release);
                continue;
            }
            for (size_t i=0;i<batch;++i) {
                increment(&w->stats.failed);
#ifdef NC_MATCHED_WINDOW_DIAG
                if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_FAILED,w->mw_tags[(head+(uint32_t)i)%CAPACITY],1);
#endif
            }
            worker_error(w,n<0 ? saved : EIO,mw_tag);
            for (size_t i=0;i<batch;++i) release_head(w,head+(uint32_t)i);
            if (batch>1) wipe(w->gso,len);
            writer_finished(w);
            return NULL;
        }
    }
    writer_finished(w);
    return NULL;
}
int nc_tun_writer_create(size_t mtu,nc_tun_writer **out) {
    if (!out) return failed(EINVAL);
    *out=NULL;
    if (!mtu || mtu>MAX_MTU || mtu>SIZE_MAX/CAPACITY) return failed(EINVAL);
    nc_tun_writer *w=calloc(1,sizeof *w);
    if (!w) return -1;
    w->ready=w->control=w->tun=-1; w->mtu=mtu; w->resume=1;
    atomic_init(&w->head,0); atomic_init(&w->tail,0);
    atomic_init(&w->stop,false); atomic_init(&w->waiting,false);
    atomic_init(&w->write_blocked,false);
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_init(&w->idle_armed,false);
#endif
    atomic_init(&w->error,0);
    w->payload=calloc(CAPACITY,mtu);
    if (!w->payload) goto fail;
    w->ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    if (w->ready<0) goto fail;
    w->control=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    if (w->control<0) goto fail;
    *out=w; return 0;
fail: {
    int saved=errno;
    if (w->ready>=0) (void)close(w->ready);
    if (w->payload) { wipe(w->payload,CAPACITY*mtu); free(w->payload); }
    free(w); return failed(saved);
} }
int nc_tun_writer_set_resume(nc_tun_writer *w,unsigned resume) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (resume<1 || resume>32) return failed(EINVAL);
#if (NC_TUN_WRITER_COALESCING) == 1
    if (resume>1) return failed(EINVAL);
#endif
    w->resume=resume; return 0;
}
int nc_tun_writer_set_tcp_offload(nc_tun_writer *w) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (w->gso) return 0;
    w->gso=calloc(1,GSO_BUFFER_BYTES);
    return w->gso ? 0 : -1;
}
static int cpu_startup_prepare(nc_tun_writer *w) {
    if (!w->startup_mutex_ready) {
        int error=pthread_mutex_init(&w->startup_mutex,NULL);
        if (error) return failed(error);
        w->startup_mutex_ready=true;
    }
    if (!w->startup_cond_ready) {
        int error=pthread_cond_init(&w->startup_cond,NULL);
        if (error) return failed(error);
        w->startup_cond_ready=true;
    }
    return 0;
}
int nc_tun_writer_set_cpu(nc_tun_writer *w,unsigned cpu) {
    if (!w || cpu>63 || w->cpu_auto) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->cpu=cpu;w->cpu_configured=true;return 0;
}
int nc_tun_writer_enable_auto_cpu(nc_tun_writer *w) {
    if (!w || w->cpu_configured) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->cpu_auto=true;return 0;
}
int nc_tun_writer_repin(nc_tun_writer *w,int cpu,const nc_cpu_mask *original) {
    if (!w || !w->cpu_auto || !w->running || w->cpu_tid<=0 || cpu < -1) return failed(EINVAL);
    return cpu<0 ? nc_cpu_affinity_restore_tid(w->cpu_tid,original) :
        nc_cpu_affinity_set_tid(w->cpu_tid,(unsigned)cpu);
}
int nc_tun_writer_start(nc_tun_writer *w,int fd) {
    if (!w || fd<0) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared && w->mw_role.begun) return failed(EBUSY);
#endif
    int flags=fcntl(fd,F_GETFL);
    if (flags<0) return -1;
    if (!(flags&O_NONBLOCK)) return failed(EINVAL);
    sigset_t mask;
    int error=pthread_sigmask(SIG_BLOCK,NULL,&mask);
    if (error) return failed(error);
    if (sigismember(&mask,SIGTERM)!=1 || sigismember(&mask,SIGINT)!=1) return failed(EPERM);
    if (token_drain(w->ready)<0 || token_drain(w->control)<0) return -1;
    atomic_store_explicit(&w->error,0,memory_order_relaxed);
    atomic_store_explicit(&w->stop,false,memory_order_relaxed);
    atomic_store_explicit(&w->waiting,false,memory_order_relaxed);
    atomic_store_explicit(&w->write_blocked,false,memory_order_relaxed);
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_store_explicit(&w->idle_armed,false,memory_order_relaxed);
#endif
    w->need_kick=false; w->tun=fd;
    if (w->cpu_configured || w->cpu_auto) { w->startup_done=false; w->startup_error=0;w->cpu_tid=0; }
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_begin(&w->producer_profile);
    memset(&w->worker_profile,0,sizeof w->worker_profile);
#endif
    pthread_attr_t attr;
    error=pthread_attr_init(&attr);
    if (error) return failed(error);
    error=pthread_attr_setstacksize(&attr,STACK_BYTES);
    if (!error) error=pthread_attr_setguardsize(&attr,GUARD_BYTES);
    size_t stack=0,guard=0;
    if (!error) error=pthread_attr_getstacksize(&attr,&stack);
    if (!error) error=pthread_attr_getguardsize(&attr,&guard);
    if (!error && (stack!=STACK_BYTES || guard!=GUARD_BYTES)) error=EINVAL;
    if (!error) {
        error=pthread_create(&w->thread,&attr,writer,w);
        if (!error) w->running=true; /* retain join ownership on destroy error */
    }
    int destroyed=pthread_attr_destroy(&attr);
    if (error) return failed(error);
    if (destroyed) { first_error(w,destroyed); return failed(destroyed); }
    if (w->cpu_configured || w->cpu_auto) {
        int waited=pthread_mutex_lock(&w->startup_mutex);
        if (!waited) {
            while (!w->startup_done && !waited) waited=pthread_cond_wait(&w->startup_cond,&w->startup_mutex);
            int startup_error=waited ? waited : w->startup_error;
            int unlocked=pthread_mutex_unlock(&w->startup_mutex);
            waited=startup_error ? startup_error : unlocked;
        }
        if (waited) {
            /* Reuse ordinary STOP/join/wipe, outside the startup mutex. */
            if (nc_tun_writer_stop(w)<0) return -1;
            return failed(waited);
        }
    }
    return 0;
}
#ifdef NC_MATCHED_WINDOW_DIAG
static int enqueue_tagged(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag) {
#else
int nc_tun_writer_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len) {
#endif
    if (!w || !bytes || !len || len>w->mtu) return failed(EINVAL);
    if (!w->running || atomic_load_explicit(&w->stop,memory_order_acquire)) return failed(EBUSY);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);
    if (error) return failed(error);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=atomic_load_explicit(&w->head,memory_order_acquire);
    if (w->resume>1) {
        if ((uint32_t)(tail-head)==CAPACITY || atomic_load_explicit(&w->waiting,memory_order_acquire)) {
            (void)atomic_exchange_explicit(&w->waiting,true,memory_order_acq_rel);
            head=atomic_load_explicit(&w->head,memory_order_acquire);
            /* The fallback RMW publishes write_blocked before a late arm. If
             * we arm first, fallback observes our waiter and sends the wake. */
            unsigned resume=atomic_load_explicit(&w->write_blocked,memory_order_acquire) ? 1u :
                w->resume;
            if ((uint32_t)(tail-head)>CAPACITY-resume) {
                increment(&w->stats.full); return failed(EAGAIN);
            }
            (void)atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel);
        }
    } else {
        if ((uint32_t)(tail-head)==CAPACITY) {
            (void)atomic_exchange_explicit(&w->waiting,true,memory_order_acq_rel);
            head=atomic_load_explicit(&w->head,memory_order_acquire);
            if ((uint32_t)(tail-head)==CAPACITY) {
                increment(&w->stats.full); return failed(EAGAIN);
            }
            atomic_store_explicit(&w->waiting,false,memory_order_release);
        }
    }
    size_t slot=tail%CAPACITY;
    memcpy(w->payload+slot*w->mtu,bytes,len); w->length[slot]=len;
#ifdef NC_MATCHED_WINDOW_DIAG
    /* Producer tag copy precedes the existing tail release; consumer clears
     * it before its head release. No extra live64 publication is introduced. */
    if (w->mw_shared)w->mw_tags[slot]=tag;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_ENQUEUED_BYTES,len);
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_ENQUEUED_PACKETS,1);
    nc_pipeline_queue_publish(&w->producer_profile,&w->queue_stamps[slot]);
#endif
    atomic_store_explicit(&w->tail,tail+1,memory_order_release);
    w->need_kick=true; increment(&w->stats.enqueued);
    uint64_t depth=(uint32_t)(tail+1-head);
    if (depth>w->stats.high_water) w->stats.high_water=depth;
    return 0;
}
#ifdef NC_MATCHED_WINDOW_DIAG
int nc_tun_writer_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len) {
    return enqueue_tagged(w,bytes,len,(nc_mw_tag){0});
}
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
static int kick_observed(nc_tun_writer *w,nc_mw_role *owner) {
#else
int nc_tun_writer_kick(nc_tun_writer *w) {
#endif
    if (!w) return failed(EINVAL);
    if (!w->running) return failed(EBUSY);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);
    if (error) return failed(error);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_KICK_CALLS,1);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_count(owner,NC_MW_KICK_CALLS,(nc_mw_tag){0},1);
#endif
    if (!w->need_kick) return 0;
#if (NC_TUN_WRITER_COALESCING) == 1
    if (!atomic_exchange_explicit(&w->idle_armed,false,memory_order_acq_rel)) {
        w->need_kick=false; return 0;
    }
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_KICK_WRITES,1);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_count(owner,NC_MW_KICK_WRITES,(nc_mw_tag){0},1);
#endif
    if (token_write(w->control)<0) { error=errno; first_error(w,error); return failed(error); }
    w->need_kick=false; return 0;
}
#ifdef NC_MATCHED_WINDOW_DIAG
int nc_tun_writer_kick(nc_tun_writer *w) { return kick_observed(w,NULL); }
int nc_tun_writer_kick_observed(nc_tun_writer *w,nc_mw_role *owner) { return kick_observed(w,owner); }
#endif
int nc_tun_writer_ready_fd(const nc_tun_writer *w) { return w ? w->ready : -1; }
unsigned nc_tun_writer_depth(const nc_tun_writer *w) {
    if (!w) return 0;
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=atomic_load_explicit(&w->head,memory_order_acquire);
    return (uint32_t)(tail-head);
}
bool nc_tun_writer_idle(const nc_tun_writer *w) {
    if (!w || !w->running) return false;
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=atomic_load_explicit(&w->head,memory_order_acquire);
    /* A failed whole attempt also releases head, after publishing error.
     * Read error after head acquire so that failure cannot appear healthy. */
    return head==tail && !atomic_load_explicit(&w->error,memory_order_relaxed);
}
int nc_tun_writer_error(const nc_tun_writer *w) {
    return w ? atomic_load_explicit(&w->error,memory_order_acquire) : 0;
}
#ifdef NC_MATCHED_WINDOW_DIAG
static int acknowledge_observed(nc_tun_writer *w,nc_mw_role *owner) {
#else
int nc_tun_writer_acknowledge(nc_tun_writer *w) {
#endif
    if (!w) return failed(EINVAL);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_ACK_CALLS,1);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_count(owner,NC_MW_ACK_CALLS,(nc_mw_tag){0},1);
#endif
    if (token_drain(w->ready)<0) first_error(w,errno);
    int error=nc_tun_writer_error(w);
    return error ? failed(error) : 0;
}
#ifdef NC_MATCHED_WINDOW_DIAG
int nc_tun_writer_acknowledge(nc_tun_writer *w) { return acknowledge_observed(w,NULL); }
int nc_tun_writer_acknowledge_observed(nc_tun_writer *w,nc_mw_role *owner) { return acknowledge_observed(w,owner); }
#endif
int nc_tun_writer_stop(nc_tun_writer *w) {
    if (!w || !w->running) return 0;
    atomic_store_explicit(&w->stop,true,memory_order_release);
    if (token_write(w->control)<0) first_error(w,errno);
    int error=pthread_join(w->thread,NULL);
    if (error) return failed(error); /* keep all resources and owner intact */
    w->running=false; w->need_kick=false; w->tun=-1;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_finish(&w->producer_profile);
    memset(w->queue_stamps,0,sizeof w->queue_stamps);
#endif
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    while (head!=tail) {
#ifdef NC_MATCHED_WINDOW_DIAG
        if (w->mw_shared) {
            nc_mw_tag tag=w->mw_tags[head%CAPACITY];
            if (tag.match==NC_MW_MATCHED && tag.epoch==1)increment(&w->mw_cancelled);
            else if (tag.match==NC_MW_UNCERTAIN)increment(&w->mw_cancelled_unknown);
            else increment(&w->mw_cancelled_other);
            w->mw_tags[head%CAPACITY]=(nc_mw_tag){0};
        }
#endif
        increment(&w->stats.cancelled); w->length[head%CAPACITY]=0; ++head;
    }
    wipe(w->payload,CAPACITY*w->mtu);
    if (w->gso) wipe(w->gso,GSO_BUFFER_BYTES);
    atomic_store_explicit(&w->head,tail,memory_order_relaxed);
    atomic_store_explicit(&w->waiting,false,memory_order_relaxed);
    atomic_store_explicit(&w->write_blocked,false,memory_order_relaxed);
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_store_explicit(&w->idle_armed,false,memory_order_relaxed);
#endif
    return 0; /* worker failure is deliberately separate from successful join */
}
bool nc_tun_writer_joined(const nc_tun_writer *w) { return !w || !w->running; }
int nc_tun_writer_statistics(const nc_tun_writer *w,nc_tun_writer_stats *out) {
    if (!w || !out) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    *out=w->stats; return 0;
}
#ifdef NC_MATCHED_WINDOW_DIAG
int nc_tun_writer_observe(nc_tun_writer *w,nc_mw_shared *shared) {
    if (!w || !shared || !shared->initialized || !shared->config.enabled) return failed(EINVAL);
    if (w->running || w->mw_role.begun || w->mw_shared) return failed(EBUSY);
    w->mw_shared=shared;return 0;
}
int nc_tun_writer_enqueue_observed(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag) {
    return enqueue_tagged(w,bytes,len,tag);
}
static void closed_add(nc_mw_role *r,uint64_t *to,uint64_t amount) {
    if (amount>UINT64_MAX-*to) {
        *to=UINT64_MAX;r->quality|=NC_MW_Q_SATURATED;
        for (unsigned i=0;i<NC_MW_SITE_COUNT;++i) {
            r->metrics[i].usable=false;
            for (unsigned j=0;j<NC_MW_OUTCOME_COUNT;++j)r->metrics[i].outcome_usable[j]=false;
        }
    } else *to+=amount;
}
int nc_tun_writer_observation(const nc_tun_writer *w,nc_mw_role *out) {
    if (!w || !out) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    *out=w->mw_role;
    /* Cancellation occurs in main after join. No clock is added and no
     * event-time/window position is invented; these totals stay uncertain. */
    closed_add(out,&out->uncertain[NC_MW_CANCELLED],w->mw_cancelled);
    closed_add(out,&out->uncertain[NC_MW_CANCELLED],w->mw_cancelled_unknown);
    closed_add(out,&out->uncertain_other[NC_MW_CANCELLED],w->mw_cancelled_other);
    return 0;
}
#endif
#ifdef NC_PIPELINE_PROFILE
int nc_tun_writer_profile_snapshot(const nc_tun_writer *w,nc_pipeline_profile *out) {
    if (!w || !out) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    *out=w->worker_profile;
    /* Ownership transfers only through join. Add producer-only counters and
     * probe quality here, never while either thread can still write. */
    for (unsigned i=0;i<NC_PIPELINE_COUNTER_COUNT;++i)
        nc_pipeline_count(out,(nc_pipeline_counter)i,w->producer_profile.counters[i]);
    out->saturated=out->saturated || w->producer_profile.saturated;
    uint64_t bad=w->producer_profile.probe_failures;
    if (bad>UINT64_MAX-out->probe_failures) {out->probe_failures=UINT64_MAX;out->saturated=true;}
    else out->probe_failures+=bad;
    bad=w->producer_profile.invalid;
    if (bad>UINT64_MAX-out->invalid) {out->invalid=UINT64_MAX;out->saturated=true;}
    else out->invalid+=bad;
    return 0;
}
#endif
int nc_tun_writer_destroy(nc_tun_writer *w) {
    if (!w) return 0;
    if (w->running) return failed(EBUSY);
    if (w->startup_cond_ready) {
        int error=pthread_cond_destroy(&w->startup_cond);
        if (error) return failed(error);
        w->startup_cond_ready=false;
    }
    if (w->startup_mutex_ready) {
        int error=pthread_mutex_destroy(&w->startup_mutex);
        if (error) return failed(error);
        w->startup_mutex_ready=false;
    }
    int error=0;
    if (close(w->ready)<0) error=errno;
    if (close(w->control)<0 && !error) error=errno;
    wipe(w->payload,CAPACITY*w->mtu); free(w->payload);
    if (w->gso) { wipe(w->gso,GSO_BUFFER_BYTES);free(w->gso); }
    wipe(w,sizeof *w); free(w);
    return error ? failed(error) : 0;
}
