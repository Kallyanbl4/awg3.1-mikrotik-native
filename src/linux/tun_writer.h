#ifndef NC_TUN_WRITER_H
#define NC_TUN_WRITER_H
#ifdef NC_PIPELINE_PROFILE
#include "pipeline_profile.h"
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "affinity.h"
#ifdef NC_MATCHED_WINDOW_DIAG
#include "matched_window.h"
#endif

typedef struct nc_tun_writer nc_tun_writer;
typedef struct {
    /* full counts enqueue backpressure refusals, including resume hysteresis;
     * it is neither unique pressure episodes nor packet drops/physical fills. */
    uint64_t enqueued,delivered,failed,cancelled,write_again,full,high_water;
    uint64_t tun_gso_writes,tun_gso_segments;
    /* Worker-only ready eventfd writes, including sticky-error notifications;
     * ownership transfers through join, with no live atomic counter. */
    uint64_t ready_writes;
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
/* Main-only optional CPU0..63 configuration while joined. Caller validates
 * availability before network changes. start waits for application inside the
 * new worker before succeeding. Failure joins unless a join error retains
 * ownership. No affinity call or startup handoff occurs without this setter. */
int nc_tun_writer_set_cpu(nc_tun_writer *w,unsigned cpu);
/* Auto mode publishes a live kernel TID during the cold startup handshake.
 * repin belongs to the owner and never takes the worker's startup mutex.
 * cpu=-1 restores the full initial mask. No syscall occurs without opt-in. */
int nc_tun_writer_enable_auto_cpu(nc_tun_writer *w);
int nc_tun_writer_repin(nc_tun_writer *w,int cpu,const nc_cpu_mask *original);
int nc_tun_writer_start(nc_tun_writer *w,int borrowed_tun_fd);
int nc_tun_writer_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len);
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
bool nc_tun_writer_idle(const nc_tun_writer *w);
/* Producer-only queue depth, including a retained/in-flight head. A snapshot
 * uses tail relaxed/head acquire and never changes notifications or errno. */
unsigned nc_tun_writer_depth(const nc_tun_writer *w);
int nc_tun_writer_error(const nc_tun_writer *w);
int nc_tun_writer_stop(nc_tun_writer *w);
bool nc_tun_writer_joined(const nc_tun_writer *w);
int nc_tun_writer_destroy(nc_tun_writer *w);
int nc_tun_writer_statistics(const nc_tun_writer *w,nc_tun_writer_stats *out);
#ifdef NC_MATCHED_WINDOW_DIAG
/* One-shot attach before start. Caller keeps the initialized shared context
 * alive until successful join/destroy; failed join transfers no ownership. */
int nc_tun_writer_observe(nc_tun_writer *w,nc_mw_shared *shared);
int nc_tun_writer_enqueue_observed(nc_tun_writer *w,const uint8_t *bytes,size_t len,nc_mw_tag tag);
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
