#ifndef NC_TUN_WRITER_H
#define NC_TUN_WRITER_H
#ifdef NC_PIPELINE_PROFILE
#include "pipeline_profile.h"
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "affinity.h"
#include "nc/base.h"
#include <stdatomic.h>
_Static_assert(ATOMIC_BOOL_LOCK_FREE==2,"packet GSO gate flags must be lock-free");
#include <linux/virtio_net.h>
#include <sys/uio.h>

#define NC_TUN_PACKET_BATCH 16u
#define NC_TUN_PACKET_PREFIX_MAX 16u
#define NC_TUN_PACKET_DESTINATION_MAX 8u
#define NC_TUN_WRITER_SWAP_HEADROOM 16u
typedef struct { uint8_t address[4]; uint8_t prefix; } nc_tun_packet_prefix;
/* Owner publishes immutable metadata with arm's release; workers first acquire
 * ready. The borrowed socket and this object outlive both successful joins.
 * Disable is permanent and shared by owner and every writer. */
typedef struct {
    atomic_uint state,disabled; /* pending=0, ready=1, disabled=2 */
    int packet_fd,secondary_packet_fd,gso_fd;
    unsigned gso_tcp,gso_flows,gso_busy,gso_drop_ms;
    bool nohook,diag_tcp,gso_psh;
    atomic_bool gso_busy_allowed;
    /* Owner publishes the opt-in UDP-drop cooldown; every writer only loads. */
    atomic_bool gso_drop_allowed;
    atomic_uint gso_disabled;
    unsigned ifindex;
    uint16_t mtu;
    uint8_t source_mac[6],gateway_mac[6];
    nc_tun_packet_prefix prefixes[NC_TUN_PACKET_PREFIX_MAX];
    unsigned prefix_count;
    uint8_t destinations[NC_TUN_PACKET_DESTINATION_MAX][4];
    unsigned destination_count;
} nc_tun_packet_path;
static inline void nc_tun_packet_path_init(nc_tun_packet_path *p) {
    atomic_init(&p->state,0);atomic_init(&p->disabled,0);p->packet_fd=-1;p->secondary_packet_fd=-1;
    atomic_init(&p->gso_disabled,0);p->gso_fd=-1;p->gso_tcp=0;
    p->gso_flows=1;p->gso_busy=0;p->gso_psh=false;p->nohook=false;p->diag_tcp=false;atomic_init(&p->gso_busy_allowed,false);
    p->gso_drop_ms=0;atomic_init(&p->gso_drop_allowed,true);
}
static inline bool nc_tun_packet_path_ready(const nc_tun_packet_path *p) {
    return p && atomic_load_explicit(&p->state,memory_order_acquire)==1;
}
static inline bool nc_tun_packet_path_arm(nc_tun_packet_path *p) {
    unsigned expected=0;
    return atomic_compare_exchange_strong_explicit(&p->state,&expected,1,
        memory_order_release,memory_order_relaxed);
}
static inline void nc_tun_packet_path_disable(nc_tun_packet_path *p) {
    if (!p) return;
    unsigned old=atomic_exchange_explicit(&p->state,2,memory_order_acq_rel);
    if (old==1) atomic_fetch_add_explicit(&p->disabled,1,memory_order_relaxed);
}
/* Shared worker/owner policy; callers acquire ready before reading metadata.
 * TTL update requires a validated, exclusively owned IPv4 header. Exact
 * rollback must save/restore the original checksum (including negative zero). */
bool nc_tun_packet_eligible(const nc_tun_packet_path *p,const uint8_t *ip,size_t len);
void nc_tun_packet_ttl(uint8_t *ip,bool decrement);

#ifdef NC_MATCHED_WINDOW_DIAG
#include "matched_window.h"
#endif

typedef struct {
    int fd;
    uint8_t *base;
    size_t map_len;
    unsigned frame_size,frame_nr,cursor,data_off,pending,ifindex;
    bool ready,nohook;
} nc_tun_tx_ring;
static inline void nc_tun_tx_ring_init(nc_tun_tx_ring *r) {
    *r=(nc_tun_tx_ring){.fd=-1};
}
typedef struct nc_tun_writer nc_tun_writer;
enum { NC_TCP_FLOW_TUPLE,NC_TCP_FLOW_OPTS,NC_TCP_FLOW_ACKWIN,NC_TCP_FLOW_PSH,
    NC_TCP_FLOW_IPF,NC_TCP_FLOW_PARSE,NC_TCP_FLOW_REASONS };
/* Only the writer mutates this local image. Live readers use the separately
 * published image through nc_tun_writer_tcp_diag_snapshot. */
typedef struct {
    uint64_t frames,segments,hist[6],end_batch,flow[NC_TCP_FLOW_REASONS],seq[2];
    uint64_t gso_psh_inner;
    uint64_t refuse_csum,refuse_size,refuse_window,busy_skips,packet_frames,batch[6];
} nc_tcp_writer_diag;
typedef struct {
    uint64_t frames,segments,max_segments;
    uint64_t refuse_csum,refuse_seq,refuse_flow,refuse_size,send_errors;
    uint64_t refuse_window,busy_skips;
    uint64_t drop_skips; /* Complete TCP data frames sent plain due to the drop gate. */
    int last_errno;
    bool diag_tcp;
    nc_tcp_writer_diag tcp_diag;
} nc_tun_packet_gso_stats;
/* Header storage is owned by the caller; payload vectors borrow unchanged
 * packet slots until the complete frame has been accepted by the socket. */
typedef struct {
    struct virtio_net_hdr vnet;
    uint8_t ethernet[14],header[80];
    struct iovec vectors[3+NC_TUN_PACKET_BATCH];
    size_t bytes;
    unsigned segments,psh_inner;
} nc_tun_packet_gso;
/* IPv4 only. Returns 1 for a singleton without changing batch, >=2 for an
 * aggregate (3+segments vectors), or 0 for invalid arguments. Counters are
 * optional and count the first boundary preventing each attempted series. */
size_t nc_tun_packet_tcp_batch(nc_tun_packet_gso *batch,
    const uint8_t gateway_mac[6],const uint8_t source_mac[6],
    const uint8_t *const packets[],const size_t lengths[],size_t count,
    unsigned limit,nc_tun_packet_gso_stats *stats);
/* Opt-in packet-path variant. PSH may occur inside an aggregate and is ORed
 * into its TCP flags. psh_inner is populated only when stats->diag_tcp is set;
 * the sender counts it only after the socket accepts the complete frame. */
size_t nc_tun_packet_tcp_batch_psh(nc_tun_packet_gso *batch,
    const uint8_t gateway_mac[6],const uint8_t source_mac[6],
    const uint8_t *const packets[],const size_t lengths[],size_t count,
    unsigned limit,bool gso_psh,nc_tun_packet_gso_stats *stats);
typedef struct {
    /* full counts enqueue backpressure refusals, including resume hysteresis;
     * it is neither unique pressure episodes nor packet drops/physical fills. */
    uint64_t enqueued,delivered,failed,cancelled,write_again,full,high_water;
    uint64_t tun_gso_writes,tun_gso_segments;
    uint64_t tun_packet_frames,tun_packet_batches,tun_packet_partial;
    uint64_t tun_packet_writev_frames;
    uint64_t tun_packet_dropped,tun_packet_fallback;
    nc_tun_packet_gso_stats tun_packet_gso;
    /* Worker-only ready eventfd writes, including sticky-error notifications;
     * ownership transfers through join, with no live atomic counter. */
    uint64_t ready_writes;
    /* Producer-only head acquire loads; depth_reloads is their depth-query
     * subset. Like the other counters these are exposed only after join. */
    uint64_t head_reloads,depth_reloads;
    /* Producer-only full try probes which did not arm a capacity waiter. */
    uint64_t probe_full;
    nc_thread_cpu cpu;
} nc_tun_writer_stats;

#define NC_TUN_GSO_MAX_BYTES 65535u
#define NC_TUN_GSO_MAX_SEGMENTS 32u
#define NC_TUN_SPILL_DEPTH 32u
/* Bounded, allocation-free adjacent TCP batching. Output includes the Linux
 * virtio_net_hdr, zero for a singleton (whose IP bytes stay unchanged).
 * Return the consumed prefix, or zero for invalid arguments/output capacity.
 * IP/TCP validation failures are ordinary singleton passthroughs. */
size_t nc_tun_tcp_batch(uint8_t *output,size_t capacity,
    const uint8_t *const packets[],const size_t lengths[],size_t count,size_t *output_len);
#ifdef NC_TESTING
/* Calling thread only; production builds have no checksum counter. */
size_t nc_tun_tcp_test_checksum_calls(void);
uint32_t nc_tun_tcp_test_checksum_sum(const uint8_t *p,size_t len,uint32_t sum);
#endif

/* All API calls belong to one main thread. The worker exclusively consumes.
 * create reserves 64 MTU slots. start borrows a nonblocking fd and requires
 * SIGINT/SIGTERM blocked; it borrows and never closes that fd. Affinity is
 * inherited unless explicitly configured by set_cpu before start.
 * enqueue copies on success; backpressure returns -1/EAGAIN without accepting
 * bytes. resume=1 (default) resumes at the first free slot; larger thresholds
 * wait for that many slots after FULL, or any free slot while TUN write is
 * blocked. Capacity stays64; resume>1 cannot combine with coalescing.
 * kick once after each producer batch, including its early-exit paths.
 * On full, poll ready_fd then acknowledge and retry only unaccepted bytes.
 * acknowledge drains readiness and returns -1 with the sticky worker errno.
 * stop cancels unissued packets and joins; a worker error is read separately.
 * Failed join retains every resource. Counters may be read only after join. */
int nc_tun_writer_create(size_t mtu,nc_tun_writer **out);
/* Main-only while joined: 1..32 slots, default 1. A running worker gives
 * EBUSY; invalid values or coalescing with resume>1 give EINVAL. */
int nc_tun_writer_set_resume(nc_tun_writer *w,unsigned resume);
/* Opt-in while joined. Reserves one 65535-byte aggregate plus virtio header;
 * no TUN syscall is made here and no allocation occurs in the worker. */
int nc_tun_writer_set_tcp_offload(nc_tun_writer *w);
/* Prepend a zero virtio_net_hdr on plain TUN writes when IFF_VNET_HDR is set
 * for RX GSO. Compatible with packet_path and tx_ring fallbacks. */
int nc_tun_writer_set_vnet_hdr(nc_tun_writer *w);
/* Main-only while joined; borrows a shared one-way packet path until join.
 * Metadata is published by arm after an authenticated handshake. Mutually
 * exclusive with TCP offload; an unready/disabled path preserves TUN writes. */
int nc_tun_writer_set_packet_path(nc_tun_writer *w,nc_tun_packet_path *path);
/* Main-only while joined: opt into packet_path->secondary_packet_fd when open. */
int nc_tun_writer_set_secondary_packet(nc_tun_writer *w,bool enabled);
/* Main-only while joined; borrows an exclusive per-writer PACKET_TX_RING until join. */
int nc_tun_writer_set_tx_ring(nc_tun_writer *w,nc_tun_tx_ring *ring);
/* Main-only optional CPU0..63 configuration while joined. Caller validates
 * availability before network changes. start waits for application inside the
 * new worker before succeeding. Failure joins unless a join error retains
 * ownership. No affinity call or startup handoff occurs without this setter. */
int nc_tun_writer_set_cpu(nc_tun_writer *w,unsigned cpu);
/* Opt-in cold startup handoff; second distinguishes the overflow writer.
 * Accepts the full Linux nice range for the owner's saved initial value. */
int nc_tun_writer_set_nice(nc_tun_writer *w,int value,bool second);
/* Persist SCHED_IDLE across starts; applied by this worker after CPU setup. */
int nc_tun_writer_set_sched_idle(nc_tun_writer *w,bool second);
/* Auto mode publishes a live kernel TID during the cold startup handshake.
 * repin belongs to the owner and never takes the worker's startup mutex.
 * cpu=-1 restores the full initial mask. No syscall occurs without opt-in. */
int nc_tun_writer_enable_auto_cpu(nc_tun_writer *w);
int nc_tun_writer_repin(nc_tun_writer *w,int cpu,const nc_cpu_mask *original);
int nc_tun_writer_set_mask(nc_tun_writer *w,const nc_cpu_mask *mask);
/* Main-only optional capacity (64, 128, or 256) while joined before start. */
int nc_tun_writer_set_capacity(nc_tun_writer *w,unsigned capacity);
/* Main-only opt-in kick coalescing while joined: suppress redundant eventfd
 * writes to w->control while the writer thread is awake; works with resume>=1. */
int nc_tun_writer_set_kick_coalesce(nc_tun_writer *w,bool enabled);
/* Main-only opt-in per-slot buffer mode for zero-copy pointer swap with
 * rx_decrypt. Must be configured after set_capacity and before start. */
int nc_tun_writer_set_swap_cap(nc_tun_writer *w,size_t slot_cap);
size_t nc_tun_writer_swap_cap(const nc_tun_writer *w);
int nc_tun_writer_start(nc_tun_writer *w,int borrowed_tun_fd);
int nc_tun_writer_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len);
int nc_tun_writer_try_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len);
/* Zero-copy pointer-swap enqueue (requires set_swap_cap): swaps *buf_inout
 * with the writer's wiped slot buffer instead of copying payload bytes.
 * Buffers must be allocated with NC_TUN_WRITER_SWAP_HEADROOM + swap_cap bytes;
 * *_at lets payloads start at offset >= 14 (e.g. wire header + headroom). */
int nc_tun_writer_enqueue_swap(nc_tun_writer *w,uint8_t **buf_inout,size_t len);
int nc_tun_writer_try_enqueue_swap(nc_tun_writer *w,uint8_t **buf_inout,size_t len);
int nc_tun_writer_enqueue_swap_at(nc_tun_writer *w,uint8_t **buf_inout,uint16_t offset,size_t len);
int nc_tun_writer_try_enqueue_swap_at(nc_tun_writer *w,uint8_t **buf_inout,uint16_t offset,size_t len);
/* Owner only, no syscalls. Reserve returns one unpublished MTU-capacity slot
 * with len=0; it neither advances tail nor changes packet/full counters or
 * need_kick. FULL/resume hysteresis gives -1/EAGAIN and arms the same ready
 * notification as enqueue. Failure leaves *slot untouched. One reservation
 * may be held at a time; another reserve or enqueue then gives EBUSY.
 * Only commit/release/stop may end it; the owner must not retain its pointer.
 * commit accepts 1..MTU bytes, publishes with the same depth/statistics/kick
 * semantics as enqueue, and cannot fail on a concurrent worker error. Invalid
 * arguments leave the reservation held. The worker cannot see reserved bytes
 * until commit and wipes them after writing, failing or cancelling the slot.
 * release accepts 0..MTU, explicitly wipes the written prefix and unreserves;
 * callers must supply all bytes written, including on a rejected receive.
 * release works despite sticky error/STOP. stop wipes any outstanding reserve
 * before joining (also if join fails). Reservations do not count as depth or
 * make idle false. Kick after commit as for enqueue. */
int nc_tun_writer_reserve(nc_tun_writer *w,nc_buf *slot);
/* Nonwaiting admission as try_enqueue; otherwise the reserve contract above,
 * including untouched *slot on failure and no packet/full refusal count. */
int nc_tun_writer_try_reserve(nc_tun_writer *w,nc_buf *slot);
int nc_tun_writer_commit(nc_tun_writer *w,size_t len);
int nc_tun_writer_release(nc_tun_writer *w,size_t len);
int nc_tun_writer_kick(nc_tun_writer *w);
int nc_tun_writer_ready_fd(const nc_tun_writer *w);
int nc_tun_writer_acknowledge(nc_tun_writer *w);
#ifdef NC_MATCHED_WINDOW_DIAG
/* Owner-thread counters; caller owns role, no worker64 access or retention. */
int nc_tun_writer_kick_observed(nc_tun_writer *w,nc_mw_role *owner);
int nc_tun_writer_acknowledge_observed(nc_tun_writer *w,nc_mw_role *owner);
#endif
/* Owner-thread hint: running, healthy, and no queued or in-flight write.
 * A true result permits an inline write before this producer next enqueues.
 * It neither reads live counters nor changes notifications or errno. */
bool nc_tun_writer_idle(nc_tun_writer *w);
/* Producer-only queue depth, including a retained/in-flight head. A snapshot
 * uses tail relaxed/head acquire and never changes notifications or errno.
 * idle/depth queries may refresh the producer's private head cache. */
unsigned nc_tun_writer_depth(nc_tun_writer *w);
/* Exact threshold decision for overflow selection. A cached depth below the
 * threshold needs no shared head read; otherwise refresh before deciding. */
bool nc_tun_writer_depth_at_least(nc_tun_writer *w,unsigned threshold);
int nc_tun_writer_error(const nc_tun_writer *w);
int nc_tun_writer_stop(nc_tun_writer *w);
bool nc_tun_writer_joined(const nc_tun_writer *w);
int nc_tun_writer_destroy(nc_tun_writer *w);
int nc_tun_writer_statistics(const nc_tun_writer *w,nc_tun_writer_stats *out);
/* Opt-in mutex publication; safe before/during/after worker life.
 * A null writer supplies zeros. No mutable plain worker fields are read. */
void nc_tun_writer_tcp_diag_snapshot(const nc_tun_writer *w,nc_tcp_writer_diag *out);
#ifdef NC_TESTING
/* Owner-only inspection; no worker counters or writes to the waiter state. */
bool nc_tun_writer_test_waiting(const nc_tun_writer *w);
bool nc_tun_writer_test_capacity_waiting(const nc_tun_writer *w);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
/* One-shot attach before start. Caller keeps the initialized shared context
 * alive until successful join/destroy; failed join transfers no ownership. */
int nc_tun_writer_observe(nc_tun_writer *w,nc_mw_shared *shared);
int nc_tun_writer_enqueue_observed(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag);
int nc_tun_writer_try_enqueue_observed(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag);
/* Getter refuses every live read and transfers role64 only through join.
 * Main's post-join cancellations are merged as untimed uncertain events,
 * without changing the worker's closed CPU samples or inventing window time. */
int nc_tun_writer_observation(const nc_tun_writer *w,nc_mw_role *out);
#endif
#ifdef NC_PIPELINE_PROFILE
/* Diagnostic snapshot is unavailable until successful join. */
int nc_tun_writer_profile_snapshot(const nc_tun_writer *w,nc_pipeline_profile *out);
#endif
#endif
