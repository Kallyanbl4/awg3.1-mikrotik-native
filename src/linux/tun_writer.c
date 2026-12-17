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
#include "nc/base.h"
#include <errno.h>
#include <endian.h>
#include <fcntl.h>
#include <linux/virtio_net.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#ifdef NC_TESTING
extern int nc_test_pthread_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
#define pthread_create nc_test_pthread_create
#endif

enum { CAPACITY=64, MAX_CAPACITY=256, PLAIN_MMSG_BATCH=64, STACK_BYTES=128*1024, GUARD_BYTES=4096, MAX_MTU=65507 };
/* RouterOS seccomp charges more for sendmmsg's high syscall number; one or
 * two frames cost less as individual writev calls on the bound AF_PACKET fd. */
#define NC_TUN_PACKET_MMSG_MIN 3u
#define GSO_BUFFER_BYTES (NC_TUN_GSO_MAX_BYTES+sizeof(struct virtio_net_hdr))
struct nc_tun_writer {
    pthread_t thread;
    uint8_t *payload;
    uint8_t **slot_bufs; /* Non-NULL in zero-copy swap mode: capacity buffers of SWAP_HEADROOM+swap_cap bytes. */
    size_t swap_cap;
    uint16_t slot_off[MAX_CAPACITY];
    uint32_t capacity; /* 0 means default CAPACITY=64 (preserves zero-init test fixtures). */
    bool kick_coalesce;
    bool secondary_packet;
    uint8_t *gso; /* NULL preserves the original byte format and write path. */
    bool tun_vnet_hdr; /* Prepend zero virtio_net_hdr on plain TUN writes (--tun-rx-gso). */
    nc_tun_packet_path *packet_path;
    nc_tun_tx_ring *tx_ring; /* Exclusive per-writer PACKET_TX_RING, borrowed until join. */
    /* Pre-zeroed worker-only 1-iovec sendmmsg arrays for swap_mode (avoids per-batch stack memset). */
    struct iovec plain_iov[PLAIN_MMSG_BATCH];
    struct mmsghdr plain_msgs[PLAIN_MMSG_BATCH];
    /* Worker-only accepted slots beyond an unreleased hole. Never resent;
     * producer cannot reuse them until the contiguous head reaches them.
     * Slots 0..63 stay in packet_accepted for existing whitebox tests. */
    uint64_t packet_accepted;
    uint64_t packet_accepted_hi[3];
    size_t mtu,length[MAX_CAPACITY];
    int ready,control,tun;
    /* Unsigned subtraction remains valid across wrap: live distance <=capacity.
     * Producer alone publishes tail; consumer alone publishes head. */
    /* Separate worker-written head/waiting from the control fields read on
     * every cache-only admission; otherwise stop/error/tail would still fetch
     * the worker-invalidated head line. Padding also excludes length/stats. */
    uint8_t head_padding_before[64];
    _Atomic uint32_t head;
    uint32_t idle_sleep; /* Accessed with __atomic_* so test_resume atomic_bool hooks ignore it. */
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_bool waiting,idle_armed;
#else
    atomic_bool waiting;
#endif
    atomic_bool write_blocked;
    uint8_t head_padding_after[64];
    _Atomic uint32_t tail;
    atomic_bool stop;
    atomic_int error;
    unsigned resume; /* immutable between start and successful join */
    bool running,need_kick,reserved; /* main-only lifecycle/producer state */
    uint8_t control_padding_after[64];
    nc_tun_writer_stats stats; /* disjoint producer/worker fields until join */
    /* Allocated/initialized only on opt-in before start. Sleeping mutex
     * acquisition lets even SCHED_IDLE publish while owner snapshots. */
    pthread_mutex_t tcp_diag_mutex;
    bool tcp_diag_mutex_ready;
    nc_tcp_writer_diag tcp_diag_published;
    /* Lazy, opt-in startup handshake; never touches the SPSC packet path. */
    pthread_mutex_t startup_mutex;
    pthread_cond_t startup_cond;
    unsigned cpu;
    bool cpu_configured,startup_mutex_ready,startup_cond_ready,startup_done;
    bool cpu_auto;
    bool nice_configured,nice_second,sched_idle,sched_second;int nice;
    long cpu_tid; /* published by startup mutex/cond, immutable until join */
    int startup_error;
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_shared *mw_shared;
    nc_mw_role mw_role;
    nc_mw_tag mw_tags[MAX_CAPACITY];
    /* Main-only cancellation totals, read/folded only after successful join. */
    uint64_t mw_cancelled,mw_cancelled_other,mw_cancelled_unknown;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile producer_profile,worker_profile;
    nc_pipeline_queue_stamp queue_stamps[MAX_CAPACITY];
#endif
    /* calloc need not be 64-byte aligned. Full-line padding on BOTH sides
     * keeps this owner-only region off every worker field's cache line at
     * any allocation address, without changing the allocator contract. */
    uint8_t producer_padding_before[64];
    uint32_t head_cache;
    bool capacity_waiting;
    uint64_t head_reloads,depth_reloads,probe_full;
    uint8_t producer_padding_after[64];
};
static inline uint32_t writer_cap(const nc_tun_writer *w) {
    return w->capacity ? w->capacity : (uint32_t)CAPACITY;
}
static inline size_t writer_slot(const nc_tun_writer *w,uint32_t seq) {
    return (size_t)(seq&(writer_cap(w)-1u));
}
static inline uint8_t *slot_ptr(const nc_tun_writer *w,size_t slot) {
    return w->slot_bufs ? (w->slot_bufs[slot]+w->slot_off[slot]) : (w->payload+slot*w->mtu);
}
static inline int packet_fd_for(const nc_tun_writer *w) {
    const nc_tun_packet_path *p=w->packet_path;
    return (w->secondary_packet && p->secondary_packet_fd>=0) ? p->secondary_packet_fd : p->packet_fd;
}
static inline bool accepted_any(const nc_tun_writer *w) {
    return (w->packet_accepted|w->packet_accepted_hi[0]|w->packet_accepted_hi[1]|w->packet_accepted_hi[2])!=0;
}
static inline bool accepted_get(const nc_tun_writer *w,size_t slot) {
    return slot<64u ? ((w->packet_accepted&(UINT64_C(1)<<slot))!=0) :
        ((w->packet_accepted_hi[(slot>>6)-1u]&(UINT64_C(1)<<(slot&63u)))!=0);
}
static inline void accepted_set(nc_tun_writer *w,size_t slot) {
    if (slot<64u) w->packet_accepted|=UINT64_C(1)<<slot;
    else w->packet_accepted_hi[(slot>>6)-1u]|=UINT64_C(1)<<(slot&63u);
}
static inline void accepted_clear(nc_tun_writer *w,size_t slot) {
    if (slot<64u) w->packet_accepted&=~(UINT64_C(1)<<slot);
    else w->packet_accepted_hi[(slot>>6)-1u]&=~(UINT64_C(1)<<(slot&63u));
}
static inline void accepted_clear_all(nc_tun_writer *w) {
    w->packet_accepted=0;
    w->packet_accepted_hi[0]=w->packet_accepted_hi[1]=w->packet_accepted_hi[2]=0;
}
static int failed(int error) { errno=error; return -1; }
static void increment(uint64_t *value) { if (*value!=UINT64_MAX) ++*value; }
static void tcp_diag_publish(nc_tun_writer *w) {
    (void)pthread_mutex_lock(&w->tcp_diag_mutex);
    w->tcp_diag_published=w->stats.tun_packet_gso.tcp_diag;
    (void)pthread_mutex_unlock(&w->tcp_diag_mutex);
}
void nc_tun_writer_tcp_diag_snapshot(const nc_tun_writer *w,nc_tcp_writer_diag *out) {
    if (!out) return;
    if (!w || !w->tcp_diag_mutex_ready) {memset(out,0,sizeof *out);return;}
    pthread_mutex_t *mutex=(pthread_mutex_t *)&w->tcp_diag_mutex;
    (void)pthread_mutex_lock(mutex);*out=w->tcp_diag_published;(void)pthread_mutex_unlock(mutex);
}
static unsigned tcp_diag_batch_bucket(size_t count) {
    return count==1 ? 0u : count==2 ? 1u : count<=4 ? 2u : count<=8 ? 3u : count<=16 ? 4u : 5u;
}
static void tcp_diag_frame(nc_tcp_writer_diag *d,size_t segments) {
    unsigned bucket=segments<=4 ? (unsigned)segments-1u : segments<=7 ? 4u : 5u;
    increment(&d->hist[bucket]);
    if (segments>1) {
        increment(&d->frames);
        for (size_t i=0;i<segments;++i) increment(&d->segments);
    }
}
static uint32_t producer_head(nc_tun_writer *w) {
    increment(&w->head_reloads);
    w->head_cache=atomic_load_explicit(&w->head,memory_order_acquire);
    return w->head_cache;
}
/* Same guarantee as explicit_bzero without its byte loop in Zig libc: the
 * opaque asm keeps the zero stores. Release links the word-wise memset. */
static void wipe(void *bytes,size_t len) {
    if (!len) return;
    memset(bytes,0,len);
    __asm__ __volatile__("" : : "r"(bytes) : "memory");
}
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
    /* memcpy permits unaligned packet payloads without aliasing violations.
     * Native word loads replace the old per-byte big-endian summation. */
    while (len>=4) {
        uint32_t word;memcpy(&word,p,sizeof word);word=be32toh(word);
        sum+=(word>>16)+(word&65535u);p+=4;len-=4;
    }
    if (len>=2) {uint16_t word;memcpy(&word,p,sizeof word);sum+=be16toh(word);p+=2;len-=2;}
    if (len) sum+=(uint32_t)p[0]<<8;
    return sum;
}
#ifdef NC_TESTING
uint32_t nc_tun_tcp_test_checksum_sum(const uint8_t *p,size_t len,uint32_t sum) {
    return checksum_sum(p,len,sum);
}
#endif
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
/* Called only after a failed compatibility decision, never on accepted pairs.
 * Priority is tuple, options, ACK/window, then IP fields; PSH is an earlier
 * boundary checked by the caller against the previous segment. */
static void tcp_diag_refuse_flow(nc_tun_packet_gso_stats *stats,
        const tcp_segment *first,const tcp_segment *next) {
    unsigned reason=NC_TCP_FLOW_IPF;
    if (!next) reason=NC_TCP_FLOW_PARSE;
    else if (first->version!=next->version || memcmp(first->tcp,next->tcp,4) ||
            memcmp(first->ip+12,next->ip+12,8)) reason=NC_TCP_FLOW_TUPLE;
    else if (first->tcp_len!=next->tcp_len ||
            memcmp(first->tcp+20,next->tcp+20,first->tcp_len-20)) reason=NC_TCP_FLOW_OPTS;
    else if (memcmp(first->tcp+8,next->tcp+8,4) || memcmp(first->tcp+14,next->tcp+14,2))
        reason=NC_TCP_FLOW_ACKWIN;
    increment(&stats->tcp_diag.flow[reason]);
}
static void tcp_diag_refuse_seq(nc_tun_packet_gso_stats *stats,uint32_t seq,uint32_t expected) {
    unsigned direction=(uint32_t)(seq-expected)<UINT32_C(0x80000000) ? 0u : 1u;
    increment(&stats->tcp_diag.seq[direction]);
}
size_t nc_tun_packet_tcp_batch_psh(nc_tun_packet_gso *batch,
        const uint8_t gateway_mac[6],const uint8_t source_mac[6],
        const uint8_t *const packets[],const size_t lengths[],size_t count,
        unsigned limit,bool gso_psh,nc_tun_packet_gso_stats *stats) {
    if (!batch || !gateway_mac || !source_mac || !packets || !lengths || !count ||
        (limit!=4 && limit!=8 && limit!=16)) return 0;
#define REFUSE(reason) do { if (stats) increment(&stats->refuse_##reason); } while (0)
#define DIAG (stats && stats->diag_tcp)
    tcp_segment first,last;
    if (!packets[0] || lengths[0]<20 || (packets[0][0]>>4)!=4 || packets[0][9]!=6) return 1;
    if (!tcp_segment_parse(packets[0],lengths[0],&first)) {
        REFUSE(flow);if (DIAG) increment(&stats->tcp_diag.flow[NC_TCP_FLOW_PARSE]);return 1;
    }
    if (first.ip[8]<=1) {REFUSE(flow);if (DIAG) increment(&stats->tcp_diag.flow[NC_TCP_FLOW_IPF]);return 1;}
    last=first;size_t total=first.len,payload=first.data_len;unsigned segments=1,psh_inner=0;
    uint8_t flags=first.tcp[13];
    /* Check the whole candidate before exposing any borrowed payload vector.
     * A short segment ends this series; PSH does so unless explicitly enabled. */
    while (segments<count) {
        if (segments==limit) {REFUSE(size);if (DIAG) increment(&stats->tcp_diag.refuse_size);break;}
        if (!gso_psh && last.tcp[13]!=0x10) {REFUSE(flow);if (DIAG) increment(&stats->tcp_diag.flow[NC_TCP_FLOW_PSH]);break;}
        if (last.data_len!=first.data_len) {REFUSE(size);if (DIAG) increment(&stats->tcp_diag.refuse_size);break;}
        tcp_segment next;
        if (!tcp_segment_parse(packets[segments],lengths[segments],&next) || next.version!=4) {
            REFUSE(flow);if (DIAG) tcp_diag_refuse_flow(stats,&first,NULL);break;
        }
        if (!tcp_same_flow(&first,&next)) {
            REFUSE(flow);if (DIAG) tcp_diag_refuse_flow(stats,&first,&next);break;
        }
        if (next.seq!=first.seq+(uint32_t)payload) {
            REFUSE(seq);if (DIAG) tcp_diag_refuse_seq(stats,next.seq,first.seq+(uint32_t)payload);break;
        }
        if (next.data_len>first.data_len || next.data_len>NC_TUN_GSO_MAX_BYTES-total) {
            REFUSE(size);if (DIAG) increment(&stats->tcp_diag.refuse_size);break;
        }
        if ((segments==1 && !tcp_segment_checksums(&first)) || !tcp_segment_checksums(&next)) {
            REFUSE(csum);if (DIAG) increment(&stats->tcp_diag.refuse_csum);break;
        }
        if (DIAG && (last.tcp[13]&0x08)) ++psh_inner;
        flags|=next.tcp[13];
        total+=next.data_len;payload+=next.data_len;last=next;++segments;
    }
    if (DIAG && segments==count) increment(&stats->tcp_diag.end_batch);
    if (segments==1) return 1;
    memset(batch,0,sizeof *batch);
    memcpy(batch->ethernet,gateway_mac,6);memcpy(batch->ethernet+6,source_mac,6);
    batch->ethernet[12]=8;
    uint8_t *ip=batch->header,*tcp=ip+first.ip_len;
    memcpy(ip,first.ip,first.ip_len+first.tcp_len);
    --ip[8];put_be16(ip+2,(uint16_t)total);put_be16(ip+10,0);
    put_be16(ip+10,(uint16_t)~checksum_fold(checksum_sum(ip,first.ip_len,0)));
    tcp[13]=gso_psh ? flags : last.tcp[13];
    put_be16(tcp+16,checksum_fold(tcp_pseudo_sum(&first,total-first.ip_len)));
    batch->vnet=(struct virtio_net_hdr){.flags=VIRTIO_NET_HDR_F_NEEDS_CSUM,
        .gso_type=VIRTIO_NET_HDR_GSO_TCPV4,.gso_size=htole16((uint16_t)first.data_len),
        .hdr_len=htole16((uint16_t)(14+first.ip_len+first.tcp_len)),
        .csum_start=htole16((uint16_t)(14+first.ip_len)),.csum_offset=htole16(16)};
    batch->vectors[0]=(struct iovec){&batch->vnet,sizeof batch->vnet};
    batch->vectors[1]=(struct iovec){batch->ethernet,sizeof batch->ethernet};
    batch->vectors[2]=(struct iovec){batch->header,first.ip_len+first.tcp_len};
    for (unsigned i=0;i<segments;++i)
        batch->vectors[3+i]=(struct iovec){(uint8_t *)packets[i]+first.ip_len+first.tcp_len,
            lengths[i]-first.ip_len-first.tcp_len};
    batch->bytes=sizeof batch->vnet+14+total;batch->segments=segments;batch->psh_inner=psh_inner;
    return segments;
#undef REFUSE
#undef DIAG
}
size_t nc_tun_packet_tcp_batch(nc_tun_packet_gso *batch,
        const uint8_t gateway_mac[6],const uint8_t source_mac[6],
        const uint8_t *const packets[],const size_t lengths[],size_t count,
        unsigned limit,nc_tun_packet_gso_stats *stats) {
    return nc_tun_packet_tcp_batch_psh(batch,gateway_mac,source_mac,
        packets,lengths,count,limit,false,stats);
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
    nc_thread_cpu_capture(&w->stats.cpu);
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
        if (writable)mw_tag=w->mw_tags[writer_slot(w,atomic_load_explicit(&w->head,memory_order_relaxed))];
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
static bool capacity_armed(nc_tun_writer *w) {
    /* An identity RMW publishes HEAD or write_blocked to a later arm. If
     * already armed, acquire the producer's preceding TAIL before deciding
     * how many slots are free. Only the producer can set waiting. */
    bool expected=false;
    return !atomic_compare_exchange_strong_explicit(&w->waiting,&expected,false,
        memory_order_acq_rel,memory_order_acquire);
}
static void force_anyfree(nc_tun_writer *w) {
    /* The producer can fill the ring while the first write fails. A TAIL
     * sampled before its arm must not clear the new waiter at zero free. */
    if (!capacity_armed(w)) return;
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
    if ((uint32_t)(tail-head)<writer_cap(w)) wake_capacity(w);
}
static void release_head(nc_tun_writer *w,uint32_t head) {
    size_t slot=writer_slot(w,head);
    accepted_clear(w,slot);
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_tag mw_tag={0};nc_mw_token mw_token={0};
    if (w->mw_shared) {
        mw_tag=w->mw_tags[slot];mw_token=nc_mw_enter(&w->mw_role,NC_MW_RELEASE,mw_tag);
    }
#endif
    wipe(slot_ptr(w,slot),w->length[slot]);
    w->length[slot]=0;
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared)w->mw_tags[slot]=(nc_mw_tag){0};
#endif
    atomic_store_explicit(&w->head,head+1,memory_order_release);
    if (w->resume>1) {
        if (!capacity_armed(w)) {
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared)nc_mw_leave(&w->mw_role,mw_token,NC_MW_RESULT_OK);
#endif
            return;
        }
        uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
        if ((uint32_t)(tail-(head+1))<=writer_cap(w)-w->resume)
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
static void release_heads(nc_tun_writer *w,uint32_t head,unsigned count) {
    if (!count) return;
#ifdef NC_MATCHED_WINDOW_DIAG
    for (unsigned i=0;i<count;++i) release_head(w,head+i);
    return;
#else
    for (unsigned i=0;i<count;++i) {
        size_t slot=writer_slot(w,head+i);
        accepted_clear(w,slot);
        wipe(slot_ptr(w,slot),w->length[slot]);
        w->length[slot]=0;
    }
    uint32_t next_head=head+count;
    atomic_store_explicit(&w->head,next_head,memory_order_release);
    if (w->resume>1) {
        if (!capacity_armed(w)) return;
        uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
        if ((uint32_t)(tail-next_head)<=writer_cap(w)-w->resume)
            wake_capacity(w);
    } else if (atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel)) {
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_count(&w->worker_profile,NC_PIPELINE_READY_WRITES,1);
#endif
        increment(&w->stats.ready_writes);
        if (token_write(w->ready)<0) worker_first_error(w,errno);
    }
#endif
}
static bool packet_source_prefix(const uint8_t source[4],const nc_tun_packet_prefix *prefix) {
    unsigned bits=prefix->prefix;
    for (unsigned i=0;i<4;++i) {
        unsigned n=bits>=8 ? 8 : bits;
        uint8_t mask=(uint8_t)(n ? 255u<<(8-n) : 0);
        if ((source[i]&mask)!=(prefix->address[i]&mask)) return false;
        bits-=n;
    }
    return true;
}
bool nc_tun_packet_eligible(const nc_tun_packet_path *p,const uint8_t *ip,size_t len) {
    if (!p || !ip || len<28 || len>p->mtu || ip[0]!=0x45 || ip[1] ||
        (ip[9]!=17 && ip[9]!=6) || (ip[9]==6 && len<40) ||
        be16(ip+2)!=len || (be16(ip+6)&0xbfff) || ip[8]<=1 ||
        checksum_fold(checksum_sum(ip,20,0))!=65535 ||
        p->prefix_count>NC_TUN_PACKET_PREFIX_MAX || !p->destination_count ||
        p->destination_count>NC_TUN_PACKET_DESTINATION_MAX) return false;
    const uint8_t *source=ip+12,*destination=ip+16;
    if (!source[0] || source[0]==127 || source[0]>=224) return false;
    for (unsigned i=0;i<p->prefix_count;++i)
        if (p->prefixes[i].prefix>32 || packet_source_prefix(source,&p->prefixes[i])) return false;
    bool match=false;
    for (unsigned i=0;i<p->destination_count;++i) {
        if (!memcmp(source,p->destinations[i],4)) return false;
        if (!memcmp(destination,p->destinations[i],4)) match=true;
    }
    return match;
}
/* Restore every unaccepted slot before falling back. Header changes never
 * escape into TUN, including an owner disable while the packet fd was blocked. */
void nc_tun_packet_ttl(uint8_t *ip,bool decrement) {
    if (decrement) {
        --ip[8];
        uint32_t sum=be16(ip+10)+0x0100u;
        sum=(sum&0xffffu)+(sum>>16);
        if (sum==0xffffu) sum=0;
        put_be16(ip+10,(uint16_t)sum);
    } else {
        ++ip[8];
        ip[10]=ip[11]=0;
        put_be16(ip+10,(uint16_t)~checksum_fold(checksum_sum(ip,20,0)));
    }
}
static void packet_wait_fd(nc_tun_writer *w,int fd,bool *tx_ring_ready) {
    nc_tun_packet_path *p=w->packet_path;
    if (w->resume>1) {
        atomic_store_explicit(&w->write_blocked,true,memory_order_release);
        force_anyfree(w);
    }
    while (!stopping(w) && nc_tun_packet_path_ready(p) && (!tx_ring_ready || *tx_ring_ready)) {
        struct pollfd fds[2]={{w->control,POLLIN,0},{fd,POLLOUT,0}};
        int n=poll(fds,2,250),saved=errno;
        if (n<0) {
            if (saved==EINTR) continue;
            if (tx_ring_ready) *tx_ring_ready=false; else nc_tun_packet_path_disable(p);
            break;
        }
        if (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)) {
            worker_first_error(w,EIO);break;
        }
        if ((fds[0].revents&POLLIN) && token_drain(w->control)<0) {
            worker_first_error(w,errno);break;
        }
        if (fds[1].revents&(POLLERR|POLLHUP|POLLNVAL)) {
            if (tx_ring_ready) *tx_ring_ready=false; else nc_tun_packet_path_disable(p);
            break;
        }
        if (n>0 && (fds[1].revents&POLLOUT)) break;
    }
    if (w->resume>1) atomic_store_explicit(&w->write_blocked,false,memory_order_release);
}
static void packet_wait(nc_tun_writer *w) {
    packet_wait_fd(w,packet_fd_for(w),NULL);
}
static ssize_t packet_tx_ring_kick(const nc_tun_tx_ring *r) {
    if (!r->nohook) return send(r->fd,NULL,0,MSG_DONTWAIT);
    struct sockaddr_ll dst={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_IP),
        .sll_ifindex=(int)r->ifindex};
    return sendto(r->fd,NULL,0,MSG_DONTWAIT,(const struct sockaddr *)&dst,sizeof dst);
}
static bool packet_tx_ring_prefix(nc_tun_writer *w,uint32_t head,uint32_t tail,
        bool drop_gate,bool verified,bool stop_on_tcp) {
    nc_tun_packet_path *p=w->packet_path;
    nc_tun_tx_ring *r=w->tx_ring;
    if (!nc_tun_packet_path_ready(p) || !r || !r->ready || r->fd<0 || !r->base) return false;
    unsigned count=(uint32_t)(tail-head);
    unsigned limit=verified ? NC_TUN_PACKET_BATCH : 32u;
    if (count>limit) count=limit;
    unsigned eligible=count;
    if (!verified) {
        eligible=0;
        while (eligible<count) {
            size_t slot=writer_slot(w,head+eligible);
            const uint8_t *ip=slot_ptr(w,slot);size_t len=w->length[slot];
            if (stop_on_tcp && len>=20 && ip[9]==6) break;
            if (!nc_tun_packet_eligible(p,ip,len)) break;
            ++eligible;
        }
        if (!eligible) {
            if (!stop_on_tcp) increment(&w->stats.tun_packet_fallback);
            return false;
        }
    } else if (!eligible) return false;
    uint8_t ethernet[14];memcpy(ethernet,p->gateway_mac,6);memcpy(ethernet+6,p->source_mac,6);
    ethernet[12]=8;ethernet[13]=0;
    unsigned done=0;
    while (done<eligible && !stopping(w) && nc_tun_packet_path_ready(p) && r->ready) {
        unsigned queued=0;
        while (done+queued<eligible) {
            struct tpacket2_hdr *h=(struct tpacket2_hdr *)(r->base+(size_t)r->cursor*r->frame_size);
            uint32_t st=__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);
            if (st!=TP_STATUS_AVAILABLE) {
                if (st==TP_STATUS_WRONG_FORMAT) {r->ready=false;break;}
                if (queued) break;
                ssize_t drain=packet_tx_ring_kick(r);int saved=errno;
                if (drain<0 && saved!=EINTR && saved!=EAGAIN && saved!=EWOULDBLOCK) {r->ready=false;break;}
                st=__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);
                if (st!=TP_STATUS_AVAILABLE) {
                    increment(&w->stats.write_again);
                    packet_wait_fd(w,r->fd,&r->ready);
                    continue;
                }
            }
            size_t slot=writer_slot(w,head+done+queued);
            const uint8_t *ip=slot_ptr(w,slot);size_t len=w->length[slot];
            if (r->data_off+sizeof ethernet+len>r->frame_size) {r->ready=false;break;}
            uint8_t *dst=(uint8_t *)h+r->data_off;
            memcpy(dst,ethernet,sizeof ethernet);
            memcpy(dst+sizeof ethernet,ip,len);
            nc_tun_packet_ttl(dst+sizeof ethernet,true);
            h->tp_len=(uint32_t)(sizeof ethernet+len);
            __atomic_store_n(&h->tp_status,TP_STATUS_SEND_REQUEST,__ATOMIC_RELEASE);
            if (++r->cursor==r->frame_nr) r->cursor=0;
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_queue_first_write(&w->worker_profile,&w->queue_stamps[slot]);
#endif
            ++queued;
        }
        if (!queued) break;
        increment(&w->stats.tun_packet_batches);
        bool dropped=false;
        for (;;) {
            ssize_t sent=packet_tx_ring_kick(r);int saved=errno;
            if (sent>=0) break;
            if (saved==EINTR) continue;
            if (saved==EAGAIN || saved==EWOULDBLOCK) {
                increment(&w->stats.write_again);
                if (stopping(w) || !nc_tun_packet_path_ready(p) || !r->ready) break;
                packet_wait_fd(w,r->fd,&r->ready);
                continue;
            }
            if (saved==ENOBUFS || saved==ENOMEM) {dropped=true;break;}
            r->ready=false;break;
        }
        for (unsigned i=0;i<queued;++i) {
            size_t slot=writer_slot(w,head+done+i);
            if (dropped) {increment(&w->stats.tun_packet_dropped);increment(&w->stats.failed);}
            else {
                increment(&w->stats.tun_packet_frames);increment(&w->stats.delivered);
                if (drop_gate) {
                    tcp_segment segment;
                    if (tcp_segment_parse(slot_ptr(w,slot),w->length[slot],&segment) && segment.version==4)
                        increment(&w->stats.tun_packet_gso.drop_skips);
                }
                if (p->diag_tcp) {
                    nc_tcp_writer_diag *d=&w->stats.tun_packet_gso.tcp_diag;tcp_segment segment;
                    increment(&d->packet_frames);
                    if (tcp_segment_parse(slot_ptr(w,slot),w->length[slot],&segment) && segment.version==4)
                        tcp_diag_frame(d,1);
                }
#ifdef NC_PIPELINE_PROFILE
                nc_pipeline_count(&w->worker_profile,NC_PIPELINE_TUN_WRITTEN_PACKETS,1);
#endif
            }
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared)nc_mw_count(&w->mw_role,dropped ? NC_MW_FAILED : NC_MW_DELIVERED,w->mw_tags[slot],1);
#endif
        }
        release_heads(w,head+done,queued);
        done+=queued;
    }
    return done>0;
}
/* Returns true after handling a nonempty eligible prefix. Only its admitted
 * prefix is released. On permanent failure the restored suffix remains at the
 * head for the ordinary TUN loop; it cannot overtake an earlier packet. */
static bool packet_plain_prefix(nc_tun_writer *w,uint32_t head,uint32_t tail,bool drop_gate,bool verified,bool non_tcp_only) {
    nc_tun_packet_path *p=w->packet_path;
    if (!nc_tun_packet_path_ready(p)) return false;
    if (w->tx_ring && w->tx_ring->ready && packet_tx_ring_prefix(w,head,tail,drop_gate,verified,non_tcp_only))
        return true;
    unsigned count=(uint32_t)(tail-head);
    unsigned plain_limit=writer_cap(w)>CAPACITY ? (unsigned)PLAIN_MMSG_BATCH : 32u;
    unsigned limit=verified ? NC_TUN_PACKET_BATCH : plain_limit;
    if (count>limit) count=limit;
    unsigned eligible=count;
    if (!verified) {
        eligible=0;
        while (eligible<count) {
            size_t slot=writer_slot(w,head+eligible);
            const uint8_t *ip=slot_ptr(w,slot);
            if (!nc_tun_packet_eligible(p,ip,w->length[slot])) break;
            if (non_tcp_only && ip[9]==6) break;
            ++eligible;
        }
        if (!eligible) {
            if (!non_tcp_only) increment(&w->stats.tun_packet_fallback);
            return false;
        }
    } else if (!eligible) return false;
    uint8_t ethernet[14];memcpy(ethernet,p->gateway_mac,6);memcpy(ethernet+6,p->source_mac,6);
    ethernet[12]=8;ethernet[13]=0;
    const int pfd=packet_fd_for(w);
    const bool use_writev=eligible<NC_TUN_PACKET_MMSG_MIN;
    const bool one_iov=w->slot_bufs!=NULL;
    struct iovec vectors[PLAIN_MMSG_BATCH][2];
    struct mmsghdr messages[PLAIN_MMSG_BATCH];
    struct mmsghdr *mmsgs=one_iov ? w->plain_msgs : messages;
    if (!use_writev && !one_iov) memset(messages,0,eligible*sizeof messages[0]);
    uint16_t original_checksums[PLAIN_MMSG_BATCH];
    for (unsigned i=0;i<eligible;++i) {
        size_t slot=writer_slot(w,head+i);uint8_t *ip=slot_ptr(w,slot);
        original_checksums[i]=be16(ip+10);
        nc_tun_packet_ttl(ip,true);
        if (one_iov) {
            memcpy(ip-sizeof ethernet,ethernet,sizeof ethernet);
            w->plain_iov[i].iov_base=ip-sizeof ethernet;
            w->plain_iov[i].iov_len=w->length[slot]+sizeof ethernet;
            w->plain_msgs[i].msg_len=0;
        } else {
            vectors[i][0]=(struct iovec){ethernet,sizeof ethernet};
            vectors[i][1]=(struct iovec){ip,w->length[slot]};
            if (!use_writev) {
                messages[i].msg_hdr.msg_iov=vectors[i];messages[i].msg_hdr.msg_iovlen=2;
            }
        }
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_queue_first_write(&w->worker_profile,&w->queue_stamps[slot]);
#endif
    }
    unsigned done=0;
    while (done<eligible && !stopping(w) && nc_tun_packet_path_ready(p)) {
        unsigned remaining=eligible-done;
        int sent,saved;
        if (use_writev) {
            ssize_t n=one_iov ?
                write(pfd,w->plain_iov[done].iov_base,w->plain_iov[done].iov_len) :
                writev(pfd,vectors[done],2);
            saved=errno;
            size_t want=one_iov ? w->plain_iov[done].iov_len : (sizeof ethernet+vectors[done][1].iov_len);
            if (n>=0 && (size_t)n!=want) {
                nc_tun_packet_path_disable(p);break;
            }
            sent=n<0 ? -1 : 1;
        } else {
            increment(&w->stats.tun_packet_batches);
            sent=sendmmsg(pfd,mmsgs+done,remaining,MSG_DONTWAIT);saved=errno;
        }
        if (sent<0 && saved==EINTR) continue;
        if (sent<0 && (saved==EAGAIN || saved==EWOULDBLOCK)) {
            increment(&w->stats.write_again);packet_wait(w);continue;
        }
        bool dropped=sent<0 && (saved==ENOBUFS || saved==ENOMEM);
        if (dropped) sent=1; /* Only the first unaccepted frame is discarded. */
        if (sent<=0 || (unsigned)sent>remaining) {nc_tun_packet_path_disable(p);break;}
        if (!use_writev && !dropped && (unsigned)sent<remaining) increment(&w->stats.tun_packet_partial);
        bool bad_length=false;
        for (unsigned i=0;i<(unsigned)sent;++i) {
            unsigned idx=done+i;
            size_t slot=writer_slot(w,head+idx);
            if (dropped) {increment(&w->stats.tun_packet_dropped);increment(&w->stats.failed);}
            else {
                if (!use_writev && mmsgs[idx].msg_len!=w->length[slot]+sizeof ethernet) bad_length=true;
                if (use_writev) increment(&w->stats.tun_packet_writev_frames);
                increment(&w->stats.tun_packet_frames);increment(&w->stats.delivered);
                if (drop_gate && (use_writev || mmsgs[idx].msg_len==w->length[slot]+sizeof ethernet)) {
                    tcp_segment segment;
                    if (tcp_segment_parse(slot_ptr(w,slot),w->length[slot],&segment) && segment.version==4)
                        increment(&w->stats.tun_packet_gso.drop_skips);
                }
                if (p->diag_tcp) {
                    nc_tcp_writer_diag *d=&w->stats.tun_packet_gso.tcp_diag;tcp_segment segment;
                    /* Mirror the legacy accepted-frame total even on an
                     * anomalous kernel length; the TCP histogram describes
                     * only complete frames actually reported as written. */
                    increment(&d->packet_frames);
                    if ((use_writev || mmsgs[idx].msg_len==w->length[slot]+sizeof ethernet) &&
                            tcp_segment_parse(slot_ptr(w,slot),w->length[slot],&segment) && segment.version==4)
                        tcp_diag_frame(d,1);
                }
#ifdef NC_PIPELINE_PROFILE
                nc_pipeline_count(&w->worker_profile,NC_PIPELINE_TUN_WRITTEN_PACKETS,1);
#endif
            }
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared)nc_mw_count(&w->mw_role,dropped ? NC_MW_FAILED : NC_MW_DELIVERED,w->mw_tags[slot],1);
#endif
        }
        release_heads(w,head+done,(unsigned)sent);
        done+=(unsigned)sent;
        if (bad_length) {nc_tun_packet_path_disable(p);break;}
    }
    for (unsigned i=done;i<eligible;++i) {
        uint8_t *ip=slot_ptr(w,writer_slot(w,head+i));
        ++ip[8];put_be16(ip+10,original_checksums[i]);
    }
    return true;
}
static void packet_gso_disable(nc_tun_writer *w,int error) {
    nc_tun_packet_path *p=w->packet_path;
    increment(&w->stats.tun_packet_gso.send_errors);
    w->stats.tun_packet_gso.last_errno=error ? error : EIO;
    /* fetch_or, not exchange: the resume harness redirects exchange to its atomic_bool probe. */
    if (!atomic_fetch_or_explicit(&p->gso_disabled,1u,memory_order_acq_rel))
        fprintf(stderr,"io_diag tun_gso_disabled=1 tun_gso_stage=send tun_gso_last_errno=%d\n",
            w->stats.tun_packet_gso.last_errno);
}
/* Same retained-head/control/STOP protocol as packet_wait, polling the GSO
 * socket. Only GSO is disabled on socket failure; ordinary packet TX survives. */
static void packet_gso_wait(nc_tun_writer *w) {
    nc_tun_packet_path *p=w->packet_path;
    if (w->resume>1) {
        atomic_store_explicit(&w->write_blocked,true,memory_order_release);
        force_anyfree(w);
    }
    while (!stopping(w) && nc_tun_packet_path_ready(p) &&
            !atomic_load_explicit(&p->gso_disabled,memory_order_acquire)) {
        struct pollfd fds[2]={{w->control,POLLIN,0},{p->gso_fd,POLLOUT,0}};
        int n=poll(fds,2,250),saved=errno;
        if (n<0) {
            if (saved==EINTR) continue;
            packet_gso_disable(w,saved);break;
        }
        if (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)) {worker_first_error(w,EIO);break;}
        if ((fds[0].revents&POLLIN) && token_drain(w->control)<0) {worker_first_error(w,errno);break;}
        if (fds[1].revents&(POLLERR|POLLHUP|POLLNVAL)) {
            packet_gso_disable(w,(fds[1].revents&POLLNVAL) ? EBADF : EIO);break;
        }
        if (n>0 && (fds[1].revents&POLLOUT)) break;
    }
    if (w->resume>1) atomic_store_explicit(&w->write_blocked,false,memory_order_release);
}
static bool packet_gso_enabled(const nc_tun_packet_path *p) {
    return p->gso_tcp && p->gso_fd>=0 &&
        !atomic_load_explicit(&p->gso_disabled,memory_order_acquire);
}
/* A protocol-zero packet socket needs skb->protocol before VNET parsing.
 * RAW Ethernet output without VNET obtains it from the Ethernet header. */
static ssize_t packet_gso_write(nc_tun_packet_path *p,nc_tun_packet_gso *batch,size_t segments) {
    if (!p->nohook) return writev(p->gso_fd,batch->vectors,(int)(3+segments));
    struct sockaddr_ll destination={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_IP),
        .sll_ifindex=(int)p->ifindex};
    struct msghdr message={.msg_name=&destination,.msg_namelen=sizeof destination,
        .msg_iov=batch->vectors,.msg_iovlen=3+segments};
    return sendmsg(p->gso_fd,&message,MSG_DONTWAIT);
}
static bool packet_gso_load_allowed(nc_tun_writer *w,bool *drop_closed) {
    nc_tun_packet_path *p=w->packet_path;
    /* Preserve the busy counter's existing decision count even when both
     * gates are closed. Drop skips count accepted plain frames separately. */
    *drop_closed=p->gso_drop_ms && !atomic_load_explicit(&p->gso_drop_allowed,memory_order_relaxed);
    if (!p->gso_busy || atomic_load_explicit(&p->gso_busy_allowed,memory_order_relaxed)) return !*drop_closed;
    increment(&w->stats.tun_packet_gso.busy_skips);
    if (p->diag_tcp) increment(&w->stats.tun_packet_gso.tcp_diag.busy_skips);
    return false;
}
static void packet_release_accepted(nc_tun_writer *w) {
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    unsigned count=0;
    uint32_t cap=writer_cap(w);
    while (count<cap && accepted_get(w,writer_slot(w,head+count))) ++count;
    if (count) release_heads(w,head,count);
}
/* The original sender sees only an unaccepted contiguous prefix. It may
 * disable the ordinary path; later TUN fallback still skips accepted holes. */
static void packet_multiflow_fallback(nc_tun_writer *w,uint32_t start,uint32_t end,bool drop_gate) {
    packet_release_accepted(w);
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    const uint32_t span=(uint32_t)(end-start);
    while ((uint32_t)(head-start)<span && !stopping(w) && nc_tun_packet_path_ready(w->packet_path)) {
        uint32_t tail=head+1;
        while (tail!=end && !accepted_get(w,writer_slot(w,tail))) ++tail;
        (void)packet_plain_prefix(w,head,tail,drop_gate,true,false);
        if (atomic_load_explicit(&w->head,memory_order_relaxed)==head) break;
        packet_release_accepted(w);
        head=atomic_load_explicit(&w->head,memory_order_relaxed);
    }
}
static bool packet_tcp_tuple(const uint8_t *a,const uint8_t *b) {
    return a[9]==6 && b[9]==6 && !memcmp(a+12,b+12,8) && !memcmp(a+20,b+20,4);
}
/* Build linked series in one bounded window. Only N current TCP tuples are
 * tracked; LRU eviction closes a series. Tuple identity is deliberately weaker
 * than tcp_same_flow: a changed ACK/options/flags must close its earlier series
 * rather than let a later segment jump over a packet of the same tuple. */
static void packet_multiflow(nc_tun_writer *w,uint32_t head,unsigned eligible,
        const uint8_t *const packets[],const size_t lengths[]) {
    nc_tun_packet_path *p=w->packet_path;
    unsigned active[8],next[NC_TUN_PACKET_BATCH],origin[NC_TUN_PACKET_BATCH];
    const unsigned none=NC_TUN_PACKET_BATCH;unsigned flows=p->gso_flows;
    if (flows>8) flows=8;
    for (unsigned i=0;i<flows;++i) active[i]=none;
    for (unsigned i=0;i<eligible;++i) {next[i]=none;origin[i]=i;}
    unsigned unparsed=0;
    for (unsigned i=0;i<eligible;++i) {
        if (packets[i][9]!=6) continue;
        unsigned match=flows,empty=flows,oldest=0;
        for (unsigned slot=0;slot<flows;++slot) {
            if (active[slot]==none) {if (empty==flows) empty=slot;continue;}
            if (active[oldest]==none || active[slot]<active[oldest]) oldest=slot;
            if (packet_tcp_tuple(packets[active[slot]],packets[i])) match=slot;
        }
        tcp_segment current;
        if (!tcp_segment_parse(packets[i],lengths[i],&current)) {
            if (match<flows) active[match]=none;
            unparsed|=1u<<i;
            continue;
        }
        if (match<flows) {
            unsigned previous=active[match];tcp_segment first,last;
            (void)tcp_segment_parse(packets[origin[previous]],lengths[origin[previous]],&first);
            (void)tcp_segment_parse(packets[previous],lengths[previous],&last);
            if (!tcp_same_flow(&first,&current) || (!p->gso_psh && last.tcp[13]!=0x10)) {
                increment(&w->stats.tun_packet_gso.refuse_flow);
                if (p->diag_tcp) {
                    if (!p->gso_psh && last.tcp[13]!=0x10) increment(&w->stats.tun_packet_gso.tcp_diag.flow[NC_TCP_FLOW_PSH]);
                    else tcp_diag_refuse_flow(&w->stats.tun_packet_gso,&first,&current);
                }
            } else if (current.seq!=last.seq+(uint32_t)last.data_len) {
                increment(&w->stats.tun_packet_gso.refuse_seq);
                if (p->diag_tcp) tcp_diag_refuse_seq(&w->stats.tun_packet_gso,current.seq,last.seq+(uint32_t)last.data_len);
            } else if (last.data_len!=first.data_len || current.data_len>first.data_len) {
                increment(&w->stats.tun_packet_gso.refuse_size);
                if (p->diag_tcp) increment(&w->stats.tun_packet_gso.tcp_diag.refuse_size);
            } else {next[previous]=i;origin[i]=origin[previous];}
        } else {
            match=empty<flows ? empty : oldest;
            if (empty==flows) {
                increment(&w->stats.tun_packet_gso.refuse_window);
                if (p->diag_tcp) increment(&w->stats.tun_packet_gso.tcp_diag.refuse_window);
            }
        }
        active[match]=i;
    }
    unsigned done=0,i=0;
    while (i<eligible && !stopping(w) && nc_tun_packet_path_ready(p)) {
        if (done&(1u<<i)) {++i;continue;}
        nc_tun_packet_gso batch;
        unsigned indices[NC_TUN_PACKET_BATCH],k=i;
        size_t segments=1;
        /* Gather consecutive unaccepted singletons (UDP, TCP ACKs, evicted
         * or uncoalesced TCP) into one writev/sendmmsg call, stopping at any
         * already-accepted GSO hole or the next GSO aggregate. */
        while (k<eligible && !(done&(1u<<k))) {
            if (next[k]==none) {
                if (unparsed&(1u<<k)) {
                    increment(&w->stats.tun_packet_gso.refuse_flow);
                    if (p->diag_tcp) increment(&w->stats.tun_packet_gso.tcp_diag.flow[NC_TCP_FLOW_PARSE]);
                } else if (packets[k][9]==6 && p->diag_tcp) {
                    increment(&w->stats.tun_packet_gso.tcp_diag.end_batch);
                }
                ++k;continue;
            }
            const uint8_t *series[NC_TUN_PACKET_BATCH];size_t sizes[NC_TUN_PACKET_BATCH];
            unsigned count=0;
            for (unsigned member=k;member!=none;member=next[member]) {
                indices[count]=member;series[count]=packets[member];sizes[count++]=lengths[member];
            }
            segments=nc_tun_packet_tcp_batch_psh(&batch,p->gateway_mac,p->source_mac,
                series,sizes,count,p->gso_tcp,p->gso_psh,&w->stats.tun_packet_gso);
            if (segments>=2) break;
            ++k;
        }
        if (k>i) {
            (void)packet_plain_prefix(w,head+i,head+k,false,true,false);
            if (atomic_load_explicit(&w->head,memory_order_relaxed)!=head+k) break;
            for (unsigned j=i;j<k;++j) done|=1u<<j;
            packet_release_accepted(w);
            i=k;
        }
        if (i==eligible || (done&(1u<<i)) || segments<2 || stopping(w) || !nc_tun_packet_path_ready(p)) continue;
#ifdef NC_PIPELINE_PROFILE
        for (size_t j=0;j<segments;++j)
            nc_pipeline_queue_first_write(&w->worker_profile,&w->queue_stamps[writer_slot(w,head+indices[j])]);
#endif
        bool accepted=false,drop_closed=false;
        while (!stopping(w) && nc_tun_packet_path_ready(p) && packet_gso_enabled(p)) {
            if (!packet_gso_load_allowed(w,&drop_closed)) break;
            ssize_t sent=packet_gso_write(p,&batch,segments);int saved=errno;
            if (sent==(ssize_t)batch.bytes) {accepted=true;break;}
            if (sent<0 && saved==EINTR) continue;
            if (sent<0 && (saved==EAGAIN || saved==EWOULDBLOCK)) {
                increment(&w->stats.write_again);packet_gso_wait(w);continue;
            }
            packet_gso_disable(w,sent<0 ? saved : EIO);break;
        }
        if (!accepted) {packet_multiflow_fallback(w,head,head+eligible,drop_closed);break;}
        if (p->diag_tcp) {
            tcp_diag_frame(&w->stats.tun_packet_gso.tcp_diag,segments);
            for (unsigned j=0;j<batch.psh_inner;++j)
                increment(&w->stats.tun_packet_gso.tcp_diag.gso_psh_inner);
        }
        increment(&w->stats.tun_packet_gso.frames);
        if (segments>w->stats.tun_packet_gso.max_segments) w->stats.tun_packet_gso.max_segments=segments;
        for (size_t j=0;j<segments;++j) {
            unsigned index=indices[j];size_t slot=writer_slot(w,head+index);(void)slot;
            done|=1u<<index;accepted_set(w,slot);
            increment(&w->stats.tun_packet_gso.segments);increment(&w->stats.tun_gso_segments);
            increment(&w->stats.tun_packet_frames);increment(&w->stats.delivered);
            if (p->diag_tcp) increment(&w->stats.tun_packet_gso.tcp_diag.packet_frames);
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_count(&w->worker_profile,NC_PIPELINE_TUN_WRITTEN_PACKETS,1);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared) nc_mw_count(&w->mw_role,NC_MW_DELIVERED,w->mw_tags[slot],1);
#endif
        }
        packet_release_accepted(w);
        ++i;
    }
}
static inline __attribute__((always_inline)) bool packet_prefix_impl(nc_tun_writer *w,uint32_t head,uint32_t tail) {
    nc_tun_packet_path *p=w->packet_path;
    /* Preserve the original syscall selection and byte path without opt-in,
     * including after any setup/runtime GSO failure. */
    if (!nc_tun_packet_path_ready(p) || !packet_gso_enabled(p))
        return packet_plain_prefix(w,head,tail,false,false,false);
    bool drop_closed=false;
    if (!packet_gso_load_allowed(w,&drop_closed)) return packet_plain_prefix(w,head,tail,drop_closed,false,false);
    /* Fast path for non-TCP (UDP) streams: send up to 32 consecutive eligible
     * non-TCP frames in one sendmmsg or TX_RING batch without capping at
     * NC_TUN_PACKET_BATCH=16 or scanning for TCP GSO. */
    {
        size_t first_slot=writer_slot(w,head);
        if (w->length[first_slot]>=20 && slot_ptr(w,first_slot)[9]!=6 &&
            packet_plain_prefix(w,head,tail,false,false,true))
            return true;
    }
    unsigned count=(uint32_t)(tail-head),eligible=0;
    if (count>NC_TUN_PACKET_BATCH) count=NC_TUN_PACKET_BATCH;
    const uint8_t *packets[NC_TUN_PACKET_BATCH];size_t lengths[NC_TUN_PACKET_BATCH];
    bool any_tcp=false;
    while (eligible<count) {
        size_t slot=writer_slot(w,head+eligible);
        packets[eligible]=slot_ptr(w,slot);lengths[eligible]=w->length[slot];
        if (!nc_tun_packet_eligible(p,packets[eligible],lengths[eligible])) break;
        if (packets[eligible][9]==6) any_tcp=true;
        ++eligible;
    }
    if (!eligible) return packet_plain_prefix(w,head,tail,false,false,false);
    if (!any_tcp) return packet_plain_prefix(w,head,head+eligible,false,true,false);
    if (p->gso_flows>1) {packet_multiflow(w,head,eligible,packets,lengths);return true;}
    unsigned offset=0;
    while (offset<eligible && !stopping(w) && nc_tun_packet_path_ready(p)) {
        nc_tun_packet_gso batch;
        unsigned next=offset;
        size_t segments=1;
        /* Gather consecutive singleton groups for the unchanged writev /
         * sendmmsg path. Retain the next aggregate on our stack while that
         * entire preceding group is accepted, preserving the wire order. */
        while (next<eligible) {
            if (packets[next][9]!=6) {++next;continue;}
            segments=nc_tun_packet_tcp_batch_psh(&batch,p->gateway_mac,p->source_mac,
                packets+next,lengths+next,eligible-next,p->gso_tcp,p->gso_psh,&w->stats.tun_packet_gso);
            if (segments>=2) break;
            ++next;
        }
        if (next>offset) {
            (void)packet_plain_prefix(w,head+offset,head+next,false,true,false);
            if (atomic_load_explicit(&w->head,memory_order_relaxed)!=head+next) break;
            offset=next;
        }
        if (offset==eligible || stopping(w) || !nc_tun_packet_path_ready(p)) break;
#ifdef NC_PIPELINE_PROFILE
        for (unsigned i=0;i<segments;++i)
            nc_pipeline_queue_first_write(&w->worker_profile,&w->queue_stamps[writer_slot(w,head+offset+i)]);
#endif
        bool accepted=false;
        while (!stopping(w) && nc_tun_packet_path_ready(p) && packet_gso_enabled(p)) {
            if (!packet_gso_load_allowed(w,&drop_closed)) break;
            ssize_t sent=packet_gso_write(p,&batch,segments);int saved=errno;
            if (sent==(ssize_t)batch.bytes) {accepted=true;break;}
            if (sent<0 && saved==EINTR) continue;
            if (sent<0 && (saved==EAGAIN || saved==EWOULDBLOCK)) {
                increment(&w->stats.write_again);packet_gso_wait(w);continue;
            }
            packet_gso_disable(w,sent<0 ? saved : EIO);break;
        }
        if (!accepted) {
            /* All source slots still contain their exact original bytes.
             * Retry the same suffix with the original fd, in original order. */
            if (!stopping(w) && nc_tun_packet_path_ready(p))
                (void)packet_plain_prefix(w,head+offset,head+eligible,drop_closed,true,false);
            break;
        }
        increment(&w->stats.tun_packet_gso.frames);
        if (p->diag_tcp) {
            tcp_diag_frame(&w->stats.tun_packet_gso.tcp_diag,segments);
            for (unsigned j=0;j<batch.psh_inner;++j)
                increment(&w->stats.tun_packet_gso.tcp_diag.gso_psh_inner);
        }
        if (segments>w->stats.tun_packet_gso.max_segments) w->stats.tun_packet_gso.max_segments=segments;
        for (unsigned i=0;i<segments;++i) {
            size_t slot=writer_slot(w,head+offset);
            (void)slot;
            increment(&w->stats.tun_packet_gso.segments);
            increment(&w->stats.tun_gso_segments);
            increment(&w->stats.tun_packet_frames);increment(&w->stats.delivered);
            if (p->diag_tcp) increment(&w->stats.tun_packet_gso.tcp_diag.packet_frames);
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_count(&w->worker_profile,NC_PIPELINE_TUN_WRITTEN_PACKETS,1);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
            if (w->mw_shared) nc_mw_count(&w->mw_role,NC_MW_DELIVERED,w->mw_tags[slot],1);
#endif
            release_head(w,head+offset);++offset;
        }
    }
    return true;
}
static bool packet_prefix(nc_tun_writer *w,uint32_t head,uint32_t tail) {
    nc_tun_packet_path *p=w->packet_path;
    if (!p->diag_tcp) return packet_prefix_impl(w,head,tail);
    /* Count one original writer prefix, including plain/busy fallback. Nested
     * singleton flushes do not manufacture additional batch observations. */
    if (nc_tun_packet_path_ready(p)) {
        unsigned count=(uint32_t)(tail-head),tcp_count=0;
        if (count>NC_TUN_PACKET_BATCH) count=NC_TUN_PACKET_BATCH;
        for (unsigned i=0;i<count;++i) {
            size_t slot=writer_slot(w,head+i);const uint8_t *ip=slot_ptr(w,slot);tcp_segment segment;
            if (!nc_tun_packet_eligible(p,ip,w->length[slot])) break;
            if (tcp_segment_parse(ip,w->length[slot],&segment) && segment.version==4) ++tcp_count;
        }
        if (tcp_count) increment(&w->stats.tun_packet_gso.tcp_diag.batch[tcp_diag_batch_bucket(tcp_count)]);
    }
    bool result=packet_prefix_impl(w,head,tail);
    tcp_diag_publish(w);return result;
}
static void *writer(void *argument) {
    nc_tun_writer *w=argument;
    if (w->cpu_configured || w->cpu_auto || w->nice_configured || w->sched_idle) {
        int result=0;
        if (w->cpu_auto) {
            w->cpu_tid=syscall(SYS_gettid);
            if (w->cpu_tid<=0) result=-1;
        } else if (w->cpu_configured) result=nc_cpu_affinity_set(w->cpu);
        if (!result && w->nice_configured && nc_thread_nice_set(w->nice)<0) {
            int error=errno;result=-1;
            fprintf(stderr,"error field=thread_nice_%s line=0 code=%d errno=%d\n",
                w->nice_second ? "writer2" : "writer",(int)NC_SYS,error);
            errno=error;
        }
        if (!result && w->sched_idle && nc_thread_sched_set_idle()<0) {
            int error=errno;result=-1;
            fprintf(stderr,"error field=thread_sched_%s line=0 code=%d errno=%d\n",
                w->sched_second ? "writer2" : "writer",(int)NC_SYS,error);
            errno=error;
        }
        int error=result==0 ? 0 : (errno ? errno : EIO);
        (void)pthread_mutex_lock(&w->startup_mutex);
        w->startup_error=error; w->startup_done=true;
        if (error) atomic_store_explicit(&w->error,error,memory_order_release);
        (void)pthread_cond_signal(&w->startup_cond);
        (void)pthread_mutex_unlock(&w->startup_mutex);
        if (error) { nc_thread_cpu_capture(&w->stats.cpu);return NULL; }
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
        if (accepted_any(w)) {
            if (accepted_get(w,writer_slot(w,head))) {release_head(w,head);continue;}
            /* A path failure may leave accepted future segments. Bound every
             * fallback write before the first one, including plain TUN. */
            for (uint32_t end=head+1;end!=tail;++end)
                if (accepted_get(w,writer_slot(w,end))) {tail=end;break;}
        }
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
        if (head==tail) {
            if (w->kick_coalesce) {
                __atomic_store_n(&w->idle_sleep,1u,__ATOMIC_RELEASE);
                atomic_thread_fence(memory_order_seq_cst);
                tail=atomic_load_explicit(&w->tail,memory_order_acquire);
                if (head==tail && !stopping(w)) (void)wait_work(w,false);
                __atomic_store_n(&w->idle_sleep,0u,__ATOMIC_RELAXED);
            } else {
                (void)wait_work(w,false);
            }
            continue;
        }
#endif
        if (w->packet_path && packet_prefix(w,head,tail)) continue;
        size_t slot=writer_slot(w,head),len=w->length[slot];
        const uint8_t *bytes=slot_ptr(w,slot);
        size_t batch=1;
        struct iovec single[2];
        if (w->gso || w->tun_vnet_hdr) {
            single[0]=(struct iovec){(void *)&single_header,sizeof single_header};
            single[1]=(struct iovec){(void *)bytes,len};
        }
        if (w->gso) {
            const uint8_t *packets[NC_TUN_GSO_MAX_SEGMENTS];
            size_t lengths[NC_TUN_GSO_MAX_SEGMENTS],available=(uint32_t)(tail-head);
            if (available>NC_TUN_GSO_MAX_SEGMENTS) available=NC_TUN_GSO_MAX_SEGMENTS;
            for (size_t i=0;i<available;++i) {
                size_t next=writer_slot(w,head+(uint32_t)i);
                packets[i]=slot_ptr(w,next);lengths[i]=w->length[next];
            }
            batch=tcp_batch_build(w->gso,GSO_BUFFER_BYTES,packets,lengths,available,&len);
            if (!batch) { worker_first_error(w,EPROTO);writer_finished(w);return NULL; }
            if (batch>1) bytes=w->gso;
        } else if (w->tun_vnet_hdr) {
            len+=sizeof single_header;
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
                    nc_pipeline_queue_first_write(&w->worker_profile,&w->queue_stamps[writer_slot(w,head+(uint32_t)i)]);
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
            ssize_t n=(w->gso || w->tun_vnet_hdr) && batch==1 ? writev(w->tun,single,2) : write(w->tun,bytes,len);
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
                    if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_DELIVERED,w->mw_tags[writer_slot(w,head+(uint32_t)i)],1);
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
                if (w->mw_shared)nc_mw_count(&w->mw_role,NC_MW_FAILED,w->mw_tags[writer_slot(w,head+(uint32_t)i)],1);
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
    w->ready=w->control=w->tun=-1; w->mtu=mtu; w->resume=1; w->capacity=CAPACITY;
    atomic_init(&w->head,0); atomic_init(&w->tail,0);
    __atomic_store_n(&w->idle_sleep,0u,__ATOMIC_RELAXED);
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
    if (w->packet_path) return failed(EINVAL);
    if (w->gso) return 0;
    w->gso=calloc(1,GSO_BUFFER_BYTES);
    return w->gso ? 0 : -1;
}
int nc_tun_writer_set_vnet_hdr(nc_tun_writer *w) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    w->tun_vnet_hdr=true; return 0;
}
int nc_tun_writer_set_packet_path(nc_tun_writer *w,nc_tun_packet_path *path) {
    if (!w || !path || w->gso) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (path->diag_tcp && !w->tcp_diag_mutex_ready) {
        int error=pthread_mutex_init(&w->tcp_diag_mutex,NULL);
        if (error) return failed(error);
        w->tcp_diag_mutex_ready=true;
    }
    w->packet_path=path;w->stats.tun_packet_gso.diag_tcp=path->diag_tcp;return 0;
}
int nc_tun_writer_set_tx_ring(nc_tun_writer *w,nc_tun_tx_ring *ring) {
    if (!w || !ring || w->gso) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    w->tx_ring=ring;return 0;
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
int nc_tun_writer_set_nice(nc_tun_writer *w,int value,bool second) {
    if (!w || value < -20 || value>19) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->nice=value;w->nice_second=second;w->nice_configured=true;return 0;
}
int nc_tun_writer_set_sched_idle(nc_tun_writer *w,bool second) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->sched_idle=true;w->sched_second=second;return 0;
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
int nc_tun_writer_set_mask(nc_tun_writer *w,const nc_cpu_mask *mask) {
    if (!w || !w->cpu_auto || !w->running || w->cpu_tid<=0) return failed(EINVAL);
    return nc_cpu_affinity_mask_tid(w->cpu_tid,mask);
}
int nc_tun_writer_set_capacity(nc_tun_writer *w,unsigned capacity) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if ((capacity!=64u && capacity!=128u && capacity!=256u) || w->slot_bufs || w->mtu>SIZE_MAX/capacity)
        return failed(EINVAL);
    if (capacity==writer_cap(w)) { w->capacity=capacity; return 0; }
    uint8_t *next=calloc(capacity,w->mtu);
    if (!next) return -1;
    if (w->payload) { wipe(w->payload,writer_cap(w)*w->mtu); free(w->payload); }
    w->payload=next; w->capacity=capacity;
    return 0;
}
int nc_tun_writer_set_secondary_packet(nc_tun_writer *w,bool enabled) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    w->secondary_packet=enabled; return 0;
}
int nc_tun_writer_set_kick_coalesce(nc_tun_writer *w,bool enabled) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    w->kick_coalesce=enabled; return 0;
}
int nc_tun_writer_set_swap_cap(nc_tun_writer *w,size_t slot_cap) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (slot_cap<w->mtu || slot_cap>65536u || w->slot_bufs) return failed(EINVAL);
    uint32_t cap=writer_cap(w);
    uint8_t **bufs=calloc(cap,sizeof *bufs);
    if (!bufs) return -1;
    size_t alloc_size=NC_TUN_WRITER_SWAP_HEADROOM+slot_cap;
    for (uint32_t i=0;i<cap;++i) {
        bufs[i]=calloc(1,alloc_size);
        if (!bufs[i]) {
            for (uint32_t j=0;j<i;++j) free(bufs[j]);
            free(bufs);
            return -1;
        }
        w->slot_off[i]=NC_TUN_WRITER_SWAP_HEADROOM;
    }
    for (unsigned i=0;i<PLAIN_MMSG_BATCH;++i) {
        memset(&w->plain_msgs[i],0,sizeof w->plain_msgs[i]);
        w->plain_msgs[i].msg_hdr.msg_iov=&w->plain_iov[i];
        w->plain_msgs[i].msg_hdr.msg_iovlen=1;
    }
    if (w->payload) { wipe(w->payload,cap*w->mtu); free(w->payload); w->payload=NULL; }
    w->slot_bufs=bufs; w->swap_cap=slot_cap; w->capacity=cap;
    return 0;
}
size_t nc_tun_writer_swap_cap(const nc_tun_writer *w) { return w ? w->swap_cap : 0; }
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
    __atomic_store_n(&w->idle_sleep,0u,__ATOMIC_RELAXED);
    /* Joined ownership includes every worker release (also after restart). */
    w->head_cache=atomic_load_explicit(&w->head,memory_order_relaxed);
    w->capacity_waiting=false;
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_store_explicit(&w->idle_armed,false,memory_order_relaxed);
#endif
    w->need_kick=false; w->tun=fd;
    if (w->cpu_configured || w->cpu_auto || w->nice_configured || w->sched_idle) { w->startup_done=false; w->startup_error=0;w->cpu_tid=0; }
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
    if (w->cpu_configured || w->cpu_auto || w->nice_configured || w->sched_idle) {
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
/* Reservation probes follow admission hysteresis but do not count packet
 * refusals: the caller has not yet authenticated an IP packet to enqueue. */
static int producer_space(nc_tun_writer *w,bool count_full,uint32_t *tail_out) {
    if (!w->running || w->reserved || atomic_load_explicit(&w->stop,memory_order_acquire)) return failed(EBUSY);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);
    if (error) return failed(error);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=w->head_cache;
    /* In logical sequence order head_cache <= head <= tail: only the worker
     * advances head, and every refresh acquires its completed write/wipe.
     * Unsigned distances stay <=64 even across uint32_t wrap. A stale cache
     * can only UNDERestimate free space, never grant an occupied slot.
     * Leave enough cached space for resume without touching shared waiting.
     * An outstanding arm must still pass through its old disarm protocol:
     * depth/idle may have refreshed the cache since the last EAGAIN. */
    uint32_t cap=writer_cap(w);
    if (!w->capacity_waiting && (uint32_t)(tail-head)<=cap-w->resume) {
        *tail_out=tail;return 0;
    }
    head=producer_head(w);
    if (w->resume>1) {
        if ((uint32_t)(tail-head)==cap || atomic_load_explicit(&w->waiting,memory_order_acquire)) {
            w->capacity_waiting=true;
            /* Keep even a repeated arm as an RMW. An acquire load(true) can
             * still observe our old arm after a worker wake was acknowledged;
             * skipping exchange could then recheck stale head/write_blocked
             * and sleep without a waiter or an unread ready token. The RMW
             * acquires the worker's latest waiting publication (including its
             * identity CAS), preserving the release_head/force_anyfree races. */
            (void)atomic_exchange_explicit(&w->waiting,true,memory_order_acq_rel);
            head=producer_head(w);
            /* The fallback RMW publishes write_blocked before a late arm. If
             * we arm first, fallback observes our waiter and sends the wake. */
            unsigned resume=atomic_load_explicit(&w->write_blocked,memory_order_acquire) ? 1u :
                w->resume;
            if ((uint32_t)(tail-head)>cap-resume) {
                if (count_full) increment(&w->stats.full);
                return failed(EAGAIN);
            }
            (void)atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel);
        }
    } else {
        if ((uint32_t)(tail-head)==cap) {
            w->capacity_waiting=true;
            (void)atomic_exchange_explicit(&w->waiting,true,memory_order_acq_rel);
            head=producer_head(w);
            if ((uint32_t)(tail-head)==cap) {
                if (count_full) increment(&w->stats.full);
                return failed(EAGAIN);
            }
            atomic_store_explicit(&w->waiting,false,memory_order_release);
        }
    }
    w->capacity_waiting=false;
    *tail_out=tail;return 0;
}
static int producer_try_space(nc_tun_writer *w,bool count_full,uint32_t *tail_out) {
    /* Finish an older arm even if depth/idle has since refreshed head_cache.
     * Its resume/disarm synchronization remains the ordinary protocol. */
    if (w->capacity_waiting) return producer_space(w,count_full,tail_out);
    if (!w->running || w->reserved || atomic_load_explicit(&w->stop,memory_order_acquire)) return failed(EBUSY);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);
    if (error) return failed(error);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=w->head_cache;
    uint32_t cap=writer_cap(w);
    if ((uint32_t)(tail-head)==cap) head=producer_head(w);
    if ((uint32_t)(tail-head)==cap) {
        increment(&w->probe_full);
        if (count_full) increment(&w->stats.full);
        return failed(EAGAIN);
    }
    *tail_out=tail;return 0;
}
static void publish_slot(nc_tun_writer *w,uint32_t tail,size_t len) {
    uint32_t depth=(uint32_t)(tail+1-w->head_cache);
    /* Cached depth is an upper bound. Preserve high_water's acquired-head
     * snapshot semantics instead of reporting a fictitious peak: only a
     * possible increase needs a fresh head. Once the maximum is capacity this
     * adds no reads, including on reserve/commit's packet path. */
    if (depth>w->stats.high_water) {
        depth=(uint32_t)(tail+1-producer_head(w));
        if (depth>w->stats.high_water) w->stats.high_water=depth;
    }
    size_t slot=writer_slot(w,tail);
    w->length[slot]=len;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_ENQUEUED_BYTES,len);
    nc_pipeline_count(&w->producer_profile,NC_PIPELINE_ENQUEUED_PACKETS,1);
    nc_pipeline_queue_publish(&w->producer_profile,&w->queue_stamps[slot]);
#endif
    atomic_store_explicit(&w->tail,tail+1,memory_order_release);
    w->need_kick=true; increment(&w->stats.enqueued);
}
int nc_tun_writer_reserve(nc_tun_writer *w,nc_buf *slot) {
    if (!w || !slot) return failed(EINVAL);
    uint32_t tail;
    if (producer_space(w,false,&tail)<0) return -1;
    size_t idx=writer_slot(w,tail);
    if (w->slot_bufs) w->slot_off[idx]=NC_TUN_WRITER_SWAP_HEADROOM;
    *slot=(nc_buf){slot_ptr(w,idx),w->mtu,0};
    w->reserved=true;return 0;
}
int nc_tun_writer_try_reserve(nc_tun_writer *w,nc_buf *slot) {
    if (!w || !slot) return failed(EINVAL);
    uint32_t tail;
    if (producer_try_space(w,false,&tail)<0) return -1;
    size_t idx=writer_slot(w,tail);
    if (w->slot_bufs) w->slot_off[idx]=NC_TUN_WRITER_SWAP_HEADROOM;
    *slot=(nc_buf){slot_ptr(w,idx),w->mtu,0};
    w->reserved=true;return 0;
}
int nc_tun_writer_commit(nc_tun_writer *w,size_t len) {
    if (!w || !w->running || !w->reserved || !len || len>w->mtu) return failed(EINVAL);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
#ifdef NC_MATCHED_WINDOW_DIAG
    if (w->mw_shared)w->mw_tags[writer_slot(w,tail)]=(nc_mw_tag){0};
#endif
    w->reserved=false;publish_slot(w,tail,len);return 0;
}
int nc_tun_writer_release(nc_tun_writer *w,size_t len) {
    if (!w || !w->reserved || len>w->mtu) return failed(EINVAL);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    wipe(slot_ptr(w,writer_slot(w,tail)),len);
    w->reserved=false;return 0;
}
static int enqueue_packet(nc_tun_writer *w,const uint8_t *bytes,size_t len,bool try_only
#ifdef NC_MATCHED_WINDOW_DIAG
        ,nc_mw_tag tag
#endif
        ) {
    if (!w || !bytes || !len || len>w->mtu) return failed(EINVAL);
    uint32_t tail;
    if ((try_only ? producer_try_space(w,true,&tail) : producer_space(w,true,&tail))<0) return -1;
    size_t slot=writer_slot(w,tail);
    if (w->slot_bufs) w->slot_off[slot]=NC_TUN_WRITER_SWAP_HEADROOM;
    memcpy(slot_ptr(w,slot),bytes,len);
#ifdef NC_MATCHED_WINDOW_DIAG
    /* Producer tag copy precedes the existing tail release; consumer clears
     * it before its head release. No extra live64 publication is introduced. */
    if (w->mw_shared)w->mw_tags[slot]=tag;
#endif
    publish_slot(w,tail,len);return 0;
}
static int enqueue_swap_packet(nc_tun_writer *w,uint8_t **buf_inout,uint16_t offset,size_t len,bool try_only) {
    if (!w || !w->slot_bufs || !buf_inout || !*buf_inout || !len || len>w->mtu ||
        offset<14u || (size_t)offset+len>NC_TUN_WRITER_SWAP_HEADROOM+w->swap_cap)
        return failed(EINVAL);
    uint32_t tail;
    if ((try_only ? producer_try_space(w,true,&tail) : producer_space(w,true,&tail))<0) return -1;
    size_t slot=writer_slot(w,tail);
    uint8_t *old=w->slot_bufs[slot];
    w->slot_bufs[slot]=*buf_inout;
    w->slot_off[slot]=offset;
    *buf_inout=old;
    publish_slot(w,tail,len);return 0;
}
int nc_tun_writer_enqueue_swap_at(nc_tun_writer *w,uint8_t **buf_inout,uint16_t offset,size_t len) {
    return enqueue_swap_packet(w,buf_inout,offset,len,false);
}
int nc_tun_writer_try_enqueue_swap_at(nc_tun_writer *w,uint8_t **buf_inout,uint16_t offset,size_t len) {
    return enqueue_swap_packet(w,buf_inout,offset,len,true);
}
int nc_tun_writer_enqueue_swap(nc_tun_writer *w,uint8_t **buf_inout,size_t len) {
    return enqueue_swap_packet(w,buf_inout,NC_TUN_WRITER_SWAP_HEADROOM,len,false);
}
int nc_tun_writer_try_enqueue_swap(nc_tun_writer *w,uint8_t **buf_inout,size_t len) {
    return enqueue_swap_packet(w,buf_inout,NC_TUN_WRITER_SWAP_HEADROOM,len,true);
}
int nc_tun_writer_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len) {
    return enqueue_packet(w,bytes,len,false
#ifdef NC_MATCHED_WINDOW_DIAG
        ,(nc_mw_tag){0}
#endif
        );
}
int nc_tun_writer_try_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len) {
    return enqueue_packet(w,bytes,len,true
#ifdef NC_MATCHED_WINDOW_DIAG
        ,(nc_mw_tag){0}
#endif
        );
}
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
#else
    if (w->kick_coalesce) {
        atomic_thread_fence(memory_order_seq_cst);
        if (!__atomic_load_n(&w->idle_sleep,__ATOMIC_RELAXED) ||
            !__atomic_exchange_n(&w->idle_sleep,0u,__ATOMIC_ACQ_REL)) {
            w->need_kick=false; return 0;
        }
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
unsigned nc_tun_writer_depth(nc_tun_writer *w) {
    if (!w) return 0;
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    increment(&w->depth_reloads);
    uint32_t head=producer_head(w);
    return (uint32_t)(tail-head);
}
bool nc_tun_writer_depth_at_least(nc_tun_writer *w,unsigned threshold) {
    if (!w) return threshold==0;
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    /* Cached depth overestimates the current depth, so a below-threshold
     * result is already exact. Never spill on an unrefreshed overestimate. */
    if ((uint32_t)(tail-w->head_cache)<threshold) return false;
    increment(&w->depth_reloads);
    return (uint32_t)(tail-producer_head(w))>=threshold;
}
bool nc_tun_writer_idle(nc_tun_writer *w) {
    if (!w || !w->running) return false;
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    /* head_cache <= head <= tail in logical sequence order, including wrap:
     * equality at the endpoints proves no queued OR in-flight write remains.
     * The cached acquire already observed its write/wipe/error publication;
     * only this owner can enqueue, so that proof holds until its next publish.
     * Otherwise one acquire refresh is required. Reservations are unpublished. */
    uint32_t head=w->head_cache;
    if (head!=tail) head=producer_head(w);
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
    if (!w) return 0;
    /* This slot is unpublished and owner-exclusive, even before worker join.
     * Its written prefix is unknown here, so wipe the full MTU on teardown. */
    if (w->reserved) (void)nc_tun_writer_release(w,w->mtu);
    if (!w->running) return 0;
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
        size_t slot=writer_slot(w,head);
        bool accepted=accepted_get(w,slot);
#ifdef NC_MATCHED_WINDOW_DIAG
        if (w->mw_shared && !accepted) {
            nc_mw_tag tag=w->mw_tags[slot];
            if (tag.match==NC_MW_MATCHED && tag.epoch==1)increment(&w->mw_cancelled);
            else if (tag.match==NC_MW_UNCERTAIN)increment(&w->mw_cancelled_unknown);
            else increment(&w->mw_cancelled_other);
            w->mw_tags[slot]=(nc_mw_tag){0};
        }
#endif
        if (!accepted) increment(&w->stats.cancelled);
        w->length[slot]=0; ++head;
    }
    accepted_clear_all(w);
    if (w->slot_bufs) {
        for (uint32_t i=0;i<writer_cap(w);++i)
            if (w->slot_bufs[i]) wipe(w->slot_bufs[i],w->swap_cap);
    } else if (w->payload) {
        wipe(w->payload,writer_cap(w)*w->mtu);
    }
    if (w->gso) wipe(w->gso,GSO_BUFFER_BYTES);
    atomic_store_explicit(&w->head,tail,memory_order_relaxed);
    w->head_cache=tail;w->capacity_waiting=false;
    atomic_store_explicit(&w->waiting,false,memory_order_relaxed);
    atomic_store_explicit(&w->write_blocked,false,memory_order_relaxed);
    __atomic_store_n(&w->idle_sleep,0u,__ATOMIC_RELAXED);
#if (NC_TUN_WRITER_COALESCING) == 1
    atomic_store_explicit(&w->idle_armed,false,memory_order_relaxed);
#endif
    return 0; /* worker failure is deliberately separate from successful join */
}
bool nc_tun_writer_joined(const nc_tun_writer *w) { return !w || !w->running; }
int nc_tun_writer_statistics(const nc_tun_writer *w,nc_tun_writer_stats *out) {
    if (!w || !out) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    *out=w->stats;out->head_reloads=w->head_reloads;out->depth_reloads=w->depth_reloads;
    out->probe_full=w->probe_full;return 0;
}
#ifdef NC_TESTING
bool nc_tun_writer_test_waiting(const nc_tun_writer *w) {
    return w && atomic_load_explicit(&w->waiting,memory_order_acquire);
}
bool nc_tun_writer_test_capacity_waiting(const nc_tun_writer *w) {
    return w && w->capacity_waiting;
}
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
int nc_tun_writer_observe(nc_tun_writer *w,nc_mw_shared *shared) {
    if (!w || !shared || !shared->initialized || !shared->config.enabled) return failed(EINVAL);
    if (w->running || w->mw_role.begun || w->mw_shared) return failed(EBUSY);
    w->mw_shared=shared;return 0;
}
int nc_tun_writer_enqueue_observed(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag) {
    return enqueue_packet(w,bytes,len,false,tag);
}
int nc_tun_writer_try_enqueue_observed(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag) {
    return enqueue_packet(w,bytes,len,true,tag);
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
    if (w->tcp_diag_mutex_ready) {
        int error=pthread_mutex_destroy(&w->tcp_diag_mutex);
        if (error) return failed(error);
        w->tcp_diag_mutex_ready=false;
    }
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
    if (w->slot_bufs) {
        size_t alloc_size=NC_TUN_WRITER_SWAP_HEADROOM+w->swap_cap;
        for (uint32_t i=0;i<writer_cap(w);++i) {
            if (w->slot_bufs[i]) { wipe(w->slot_bufs[i],alloc_size); free(w->slot_bufs[i]); }
        }
        free(w->slot_bufs);
    } else if (w->payload) {
        wipe(w->payload,writer_cap(w)*w->mtu); free(w->payload);
    }
    if (w->gso) { wipe(w->gso,GSO_BUFFER_BYTES);free(w->gso); }
    wipe(w,sizeof *w); free(w);
    return error ? failed(error) : 0;
}
