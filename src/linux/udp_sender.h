#ifndef NC_UDP_SENDER_H
#define NC_UDP_SENDER_H
#include "nc/engine.h"
#include "affinity.h"
#ifdef NC_PIPELINE_PROFILE
#include "pipeline_profile.h"
#endif

#define NC_UDP_SENDER_CAPACITY 64u
#define NC_UDP_SENDER_WIRE_MAX 65507u
/* One below the kernel's 64: on 5.6 the length check also counts headers, so a
 * full 64-segment batch of small packets, such as TCP ACKs, is rejected. */
#define NC_UDP_SENDER_GSO_MAX_SEGMENTS 63u

typedef struct nc_udp_sender nc_udp_sender;
typedef struct {
    uint64_t packets,queue_full,wakeups,poll_waits,errors;
    uint64_t gso_batches,gso_segments,gso_fallbacks,icmp_errors,cancelled;
    uint64_t gso_fallback_segment,gso_fallback_count;
    int gso_fallback_errno;
    bool gso_enabled;
} nc_udp_sender_stats;

/* One owner produces, one worker consumes. A 64-slot heap reserve admits a
 * full Linux UDP_SEGMENT batch and bounds ciphertext storage at 4 MiB; no
 * packet-size buffer is put on the ARM worker's stack. All API calls belong
 * to the owner. start borrows, never closes, a nonblocking UDP descriptor;
 * SIGINT/SIGTERM must already be blocked. The descriptor and peer snapshot
 * stay immutable until successful stop/join. Never close/rebind it first.
 *
 * acquire reserves one slot before engine_next, returning -1/EAGAIN on FULL
 * without changing output/engine state. The caller fills this slot directly.
 * publish follows engine_sent(OK), transfers its bytes plus destination/kind,
 * and cannot fail because of a concurrent worker error. cancel releases an
 * un-published reservation. Kick after each producer batch, including early
 * returns. Only a sleeping worker receives a kick syscall. FULL arms a
 * ready_fd notification; poll/acknowledge then retry. Fatal errors are sticky
 * and also notify ready_fd. Stats/profile are readable only after join.
 *
 * stop joins before wiping all slots, including unsent ciphertext; a failed
 * join retains every resource and descriptor borrow. GSO fallback persists
 * across subsequent starts/rebinds for the lifetime of this object. */
int nc_udp_sender_create(bool gso,nc_udp_sender **out);
/* Owner configuration before start or after join; cheap requires connected UDP.
 * Single peer datagrams use write, while GSO batches still use sendmsg. */
int nc_udp_sender_set_cheap(nc_udp_sender *w,bool cheap);
int nc_udp_sender_set_cpu(nc_udp_sender *w,unsigned cpu);
int nc_udp_sender_enable_auto_cpu(nc_udp_sender *w);
int nc_udp_sender_repin(nc_udp_sender *w,int cpu,const nc_cpu_mask *original);
int nc_udp_sender_start(nc_udp_sender *w,int borrowed_udp_fd,bool connected,nc_endpoint endpoint);
int nc_udp_sender_acquire(nc_udp_sender *w,nc_buf *wire);
int nc_udp_sender_publish(nc_udp_sender *w,size_t len,nc_endpoint to,nc_kind kind);
int nc_udp_sender_cancel(nc_udp_sender *w);
/* Drop a reservation the engine left unwritten (EMPTY or AGAIN), without a wipe. */
int nc_udp_sender_unreserve(nc_udp_sender *w);
int nc_udp_sender_kick(nc_udp_sender *w);
int nc_udp_sender_ready_fd(const nc_udp_sender *w);
int nc_udp_sender_acknowledge(nc_udp_sender *w);
int nc_udp_sender_error(const nc_udp_sender *w);
bool nc_udp_sender_full(const nc_udp_sender *w);
int nc_udp_sender_stop(nc_udp_sender *w);
bool nc_udp_sender_joined(const nc_udp_sender *w);
int nc_udp_sender_statistics(const nc_udp_sender *w,nc_udp_sender_stats *out);
int nc_udp_sender_destroy(nc_udp_sender *w);
#ifdef NC_PIPELINE_PROFILE
int nc_udp_sender_profile_snapshot(const nc_udp_sender *w,nc_pipeline_profile *out);
#endif
#ifdef NC_TESTING
#include <poll.h>
#include <sys/socket.h>
/* Per-object deterministic boundaries, immutable from start to join. Unlike
 * the legacy adapter doubles these are safe to call from a real worker. */
typedef struct {
    void *context;
    ssize_t (*send)(void *,int,const void *,size_t,int);
    ssize_t (*sendto)(void *,int,const void *,size_t,int,const struct sockaddr *,socklen_t);
    ssize_t (*sendmsg)(void *,int,const struct msghdr *,int);
    int (*poll)(void *,struct pollfd *,nfds_t,int);
    ssize_t (*write)(void *,int,const void *,size_t);
} nc_udp_sender_test_hooks;
int nc_udp_sender_test_configure(nc_udp_sender *w,const nc_udp_sender_test_hooks *hooks);
bool nc_udp_sender_test_erased(const nc_udp_sender *w);
#endif
#endif
