#ifndef NC_UDP_SENDER_H
#define NC_UDP_SENDER_H
#include "nc/engine.h"
#include "affinity.h"
#ifdef NC_PIPELINE_PROFILE
#include "pipeline_profile.h"
#endif

#define NC_UDP_SENDER_CAPACITY 64u
#define NC_UDP_SENDER_MAX_SOCKETS 4u
#define NC_UDP_SENDER_WIRE_MAX 65507u
/* One below the kernel's 64: on 5.6 the length check also counts headers, so a
 * full 64-segment batch of small packets, such as TCP ACKs, is rejected. */
#define NC_UDP_SENDER_GSO_MAX_SEGMENTS 63u

typedef struct nc_udp_sender nc_udp_sender;
typedef struct {
    int fd;
    bool connected,cheap;
    nc_endpoint endpoint;
    uint64_t generation;
} nc_udp_sender_socket;
typedef struct {
    uint64_t packets,inline_packets,errors,icmp_errors,cancelled;
} nc_udp_sender_tunnel_stats;
typedef struct {
    uint64_t packets,queue_full,wakeups,poll_waits,errors;
    uint64_t inline_packets,inline_deferred;
    uint64_t gso_batches,gso_segments,gso_fallbacks,icmp_errors,cancelled;
    uint64_t gso_fallback_segment,gso_fallback_count;
    int gso_fallback_errno;
    bool gso_enabled;
    nc_thread_cpu cpu;
} nc_udp_sender_stats;

/* One owner produces, one worker consumes. A 64-slot heap reserve admits a
 * full Linux UDP_SEGMENT batch and bounds ciphertext storage at 4 MiB; no
 * packet-size buffer is put on the ARM worker's stack. All API calls belong
 * to the owner. start borrows, never closes, a nonblocking UDP descriptor;
 * SIGINT/SIGTERM must already be blocked. The descriptor and peer snapshot
 * stay immutable until successful stop/join. Never close/rebind it first.
 *
 * acquire reserves one slot before engine_next, returning -1/EAGAIN on FULL
 * without changing output/engine state. The caller fills this slot directly
 * with engine_next wire output only: transport ciphertext, serialized
 * handshake/cookie, public CPS or junk; never plaintext or secret keys.
 * publish follows engine_sent(OK), transfers its bytes plus destination/kind,
 * and cannot fail because of a concurrent worker error. cancel releases an
 * un-published reservation. Kick after each producer batch, including early
 * returns. Only a sleeping worker receives a kick syscall. FULL arms a
 * ready_fd notification; poll/acknowledge then retry. Fatal errors are sticky
 * and also notify ready_fd. Stats/profile are readable only after join.
 *
 * Wire payload is not scrubbed on release, cancel or stop. stop joins before
 * releasing all slots, including unsent ciphertext; a failed
 * join retains every resource and descriptor borrow. GSO fallback persists
 * across subsequent starts/rebinds for the lifetime of this object. */
int nc_udp_sender_create(bool gso,nc_udp_sender **out);
/* Owner configuration before start or after join; cheap requires connected UDP.
 * Single peer datagrams use write, while GSO batches still use sendmsg. */
int nc_udp_sender_set_cheap(nc_udp_sender *w,bool cheap);
int nc_udp_sender_set_cpu(nc_udp_sender *w,unsigned cpu);
/* Opt-in cold startup handoff; does not touch the packet path. Accepts the
 * full Linux nice range to restore the owner's saved initial value on rebind. */
int nc_udp_sender_set_nice(nc_udp_sender *w,int value);
/* Applied by the sender itself on every start, including rebind. */
int nc_udp_sender_set_sched_idle(nc_udp_sender *w);
int nc_udp_sender_enable_auto_cpu(nc_udp_sender *w);
int nc_udp_sender_repin(nc_udp_sender *w,int cpu,const nc_cpu_mask *original);
int nc_udp_sender_set_mask(nc_udp_sender *w,const nc_cpu_mask *mask);
int nc_udp_sender_start(nc_udp_sender *w,int borrowed_udp_fd,bool connected,nc_endpoint endpoint);
/* Group snapshots are immutable while the worker runs. Slots carry the tunnel
 * ordinal and generation; one shared FIFO retains its head on EAGAIN. */
int nc_udp_sender_start_group(nc_udp_sender *w,const nc_udp_sender_socket *sockets,size_t count);
int nc_udp_sender_publish_tunnel(nc_udp_sender *w,size_t len,nc_endpoint to,nc_kind kind,
    unsigned tunnel,uint64_t generation);
int nc_udp_sender_send_reserved_tunnel(nc_udp_sender *w,size_t len,unsigned tunnel,uint64_t generation);
/* pause joins without discarding published slots. After a successful join,
 * replace_socket cancels only this tunnel's old slots, in stable FIFO order;
 * fd=-1 withdraws a live socket without publishing a new generation. The
 * owner may close the old descriptor once pause has joined. Replacement
 * clears only that socket's sticky error; resume preserves all other slots
 * and requires no remaining error. stop cancels the whole queue. */
int nc_udp_sender_pause(nc_udp_sender *w);
int nc_udp_sender_replace_socket(nc_udp_sender *w,unsigned tunnel,const nc_udp_sender_socket *socket);
int nc_udp_sender_resume(nc_udp_sender *w);
size_t nc_udp_sender_error_tunnel(const nc_udp_sender *w);
int nc_udp_sender_tunnel_statistics(const nc_udp_sender *w,unsigned tunnel,nc_udp_sender_tunnel_stats *out);
int nc_udp_sender_acquire(nc_udp_sender *w,nc_buf *wire);
int nc_udp_sender_publish(nc_udp_sender *w,size_t len,nc_endpoint to,nc_kind kind);
/* Owner only, no syscalls: acquire-load head and compare with owner tail.
 * True means no published slot is queued or still inside a send syscall.
 * Reservations are not published and do not make the sender busy. */
bool nc_udp_sender_idle(const nc_udp_sender *w);
/* Owner only, after engine_sent(OK), with cheap connected UDP and an acquired
 * slot addressed to the immutable connected peer. The owner must have observed
 * idle and published nothing since; this function does not re-read head.
 * Return 0 on success or counted network loss: release the
 * reservation, without publication or cursor changes. EINTR retries the same bytes.
 * Return 1 on EAGAIN/EWOULDBLOCK/ENOBUFS: retain the identical reservation for
 * caller publish + kick, never engine_next again. Return -1 on fatal/short
 * write: retain reservation, latch error and notify ready_fd; cancel and recover.
 * inline_packets counts successful owner writes; packets remains worker-only.
 * inline_deferred counts reservations handed back for publication. */
int nc_udp_sender_send_reserved(nc_udp_sender *w,size_t len);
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
/* Joined owner, no reservation/publication and reset slot metadata. */
bool nc_udp_sender_test_released(const nc_udp_sender *w);
#endif
#endif
