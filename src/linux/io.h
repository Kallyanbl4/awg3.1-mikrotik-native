#ifndef NC_LINUX_IO_H
#define NC_LINUX_IO_H
#include "nc/engine.h"
#ifdef NC_MATCHED_WINDOW_DIAG
#include "matched_window.h"
#endif
#ifdef NC_UDP_NS_DIAG
#include "../diagnostics/udp_namespace_diag.h"
#endif
#ifdef NC_STARTUP_TRACE
#include "../startup_trace.h"
#endif
#include <stdio.h>

typedef enum { NC_UDP_RX_COMPACT=0, NC_UDP_RX_SPLIT2K=1 } nc_udp_rx_layout;
typedef enum { NC_UDP_RX_INLINE=0, NC_UDP_RX_THREAD=1 } nc_udp_rx_reader;
typedef enum { NC_UDP_SENDER_INLINE=0, NC_UDP_SENDER_THREAD=1 } nc_udp_sender_mode;
typedef enum { NC_LOOP_WAIT_POLL=0, NC_LOOP_WAIT_EPOLL=1 } nc_loop_wait_mode;
typedef enum {
    NC_TUN_WRITER_INLINE=0, NC_TUN_WRITER_THREAD=1, NC_TUN_WRITER_UDP_THREAD=2,
    NC_TUN_WRITER_UDP_HYBRID=3, NC_TUN_WRITER_UDP_ADAPTIVE=4, NC_TUN_WRITER_UDP_PACKET8=5
} nc_tun_writer_mode;
typedef enum {
    NC_TUN_PENDING_NONE=0, NC_TUN_PENDING_INLINE=1, NC_TUN_PENDING_QUEUE=2,
    NC_TUN_PENDING_AFTER_PACKET8=3
} nc_tun_pending_target;
#define NC_TUN_WRITER_AVAILABLE 1
typedef struct {
    nc_cidr tun_routes[64]; size_t route_count;
    nc_ipaddr router_gateway4, router_gateway6;
    nc_cidr router_egress_source; /* Opt-in IPv4 forwarded egress, exactly Address/32. */
    bool disable_udp_service_diagnostics;
    /* 0 preserves legacy8; 1 adaptive; otherwise fixed8/16/32. */
    unsigned udp_rx_budget;
    unsigned udp_rx_extra; /* 0 legacy; 8 bounded authenticated UDP extras. */
    nc_udp_rx_layout udp_rx_layout; /* Zero preserves the compact layout. */
    nc_udp_rx_reader udp_rx_reader; /* Zero keeps one synchronous reader. */
    nc_tun_writer_mode tun_writer_mode; /* Zero writes synchronously. */
    unsigned tun_writers; /* Zero preserves one writer; 2 enables UDP spill. */
    unsigned tun_writer_resume; /* Zero preserves default1; otherwise 1..32. */
    nc_udp_sender_mode udp_sender_mode; /* Zero sends synchronously. */
    nc_loop_wait_mode loop_wait_mode; /* Zero preserves poll in the owner loop. */
    unsigned status_interval; /* Seconds: zero disables, otherwise 60..86400. */
    bool udp_gso; /* Experimental UDP_SEGMENT, sender thread only. */
    bool tun_offload_tcp; /* Write-only TCP GSO; reads still require plain IP. */
    unsigned tun_txqueuelen; /* Zero preserves the existing TUN setup; otherwise 64..16384. */
    uint32_t tun_rps_mask,udp_rps_mask; /* Zero leaves sysfs untouched. */
    bool udp_connect; /* Opt-in kernel peer filtering and connected sends. */
    bool udp_syscall_cheap; /* Connected inline RX read/write, without UDP_GRO. */
    bool clock_counter; /* Opt-in ARMv7 CNTVCT protocol clock. */
    bool cpu_affinity_auto; /* Exclusive with the manual selector. */
    bool cpu_affinity; /* False preserves the scheduler's inherited policy. */
    unsigned cpu_owner;
    bool cpu_writer_set,cpu_writer2_set,cpu_rx_set,cpu_sender_set;
    unsigned cpu_writer,cpu_writer2,cpu_rx,cpu_sender;
    nc_endpoint udp_flow_audit_source; /* port zero disables audit. */
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_config matched_window;
#endif
} nc_netplan;
typedef struct nc_linux nc_linux;
typedef struct nc_packet8 nc_packet8;
typedef struct nc_udp_sender nc_udp_sender;
nc_status nc_netplan_validate(const nc_settings *s, const nc_netplan *p);
/* Caller initializes crypto/engine before open; settings and plan are copied.
 * One loop owner. Rebind invalidates its engine/pending output before fd swap. */
nc_status nc_linux_open(const nc_settings *s, const nc_netplan *p, nc_linux **out);
void nc_linux_close(nc_linux *io);
/* Single connected UDP socket for a handshake probe, without TUN/network setup.
 * Shares the runtime DF/buffer/bind policy; GRO stays disabled for singleton RX.
 * On failure *out=-1 and reason is a fixed nonsensitive symbolic string. */
nc_status nc_udp_check_open(const nc_settings *s, int *out, const char **reason);
nc_status nc_udp_send(nc_linux *io, nc_endpoint to, nc_span data);
nc_status nc_udp_receive(nc_linux *io, nc_buf *data, nc_endpoint *from);
/* Capacity is MTU+1, plus sizeof(struct virtio_net_hdr) with TCP offload.
 * A successful read always returns the original IP at data[0]. */
nc_status nc_tun_read(nc_linux *io, nc_buf *ip);
nc_status nc_tun_write(nc_linux *io, nc_span ip);
nc_status nc_udp_rebind(nc_linux *io);
nc_status nc_clock_read(nc_time *now);
/* Zero-initialize per loop owner. Keep the full monotonic nanosecond anchor:
 * mono_ms alone would lose timestamp precision between REALTIME samples. */
typedef struct {
    bool valid;
    uint64_t mono_sec, unix_sec;
    uint32_t mono_nsec, unix_nsec;
    /* Counter state belongs only to the loop owner. Zero preserves syscalls. */
    bool counter_requested, counter_enabled, counter_started;
    uint64_t counter_hz, counter_fallbacks;
    uint64_t counter_anchor, counter_previous, counter_scale, counter_last_mono_ms;
} nc_clock_cache;
/* Default samples REALTIME initially and at most once per monotonic second.
 * Counter calibration uses true clock pairs; calibrated pairs refresh each
 * counter second. Failures preserve output; a detected counter fault disables
 * it permanently even if the following syscall fails. Wall steps occur at pairs. */
nc_status nc_clock_tick(nc_clock_cache *cache, nc_time *now);
/* Probe in the main thread before starting workers; restore SIGILL disposition. */
nc_status nc_clock_counter_enable(nc_clock_cache *cache);
#ifdef NC_TESTING
void nc_test_clock_counter_reader(uint64_t (*reader)(void));
#endif
int nc_linux_run(nc_linux *io, nc_engine *e);
/* Synchronous authenticated handshake probe. No TUN, routes or workers.
 * Settings remain caller-owned; owned crypto/engine/socket state is freed.
 * Exactly one nonsensitive result line is written to out. Return 0 or 3. */
int nc_check_connect(const nc_settings *settings, unsigned timeout_sec, FILE *out);
int nc_cli_execute(int argc, char **argv, FILE *out, FILE *err);

#ifdef NC_LINUX_INTERNAL
#include "rx_worker.h"
#include "tun_writer.h"
#include "udp_sender.h"
#include "affinity.h"
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
#include "syscall_attribution_contract.h"
#include "syscall_binding_contract.h"
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
#include "writer_contract.h"
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/udp.h>
#include <linux/virtio_net.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define NC_LINUX_WIRE_MAX 65507
_Static_assert(NC_UDP_SENDER_WIRE_MAX==NC_LINUX_WIRE_MAX,"sender slots fit every engine wire packet");
#define NC_LINUX_TUN_READ_MAX (NC_LINUX_WIRE_MAX+1+sizeof(struct virtio_net_hdr))
#define NC_LINUX_RX_BATCH 32
#define NC_LINUX_RX_RECORDS 512
#define NC_LINUX_AGGREGATE_MAX 65536
#define NC_LINUX_RX_SMALL 2048
#define NC_LINUX_RX_LARGE 16
#define NC_LINUX_RX_LARGE_BASE (NC_LINUX_RX_RECORDS*NC_LINUX_RX_SMALL)
/* Bounded packet cushion of our new exclusive TUN; not a kernel memory cap. */
#define NC_LINUX_TUN_TXQLEN 1024
typedef union { struct cmsghdr alignment; uint8_t bytes[2*CMSG_SPACE(sizeof(int))]; } nc_udp_control;
/* Private synchronous ciphertext lease. Tokens are bound to a live owner;
 * never call release with a freed owner. Serial exhaustion is fatal. */
typedef struct {
    nc_linux *owner;
    uint64_t generation, serial;
    unsigned record;
    size_t offset, len;
} nc_udp_lease;
typedef struct { bool configured, readback_ok, readback; } nc_udp_gro;
typedef struct { nc_cidr dst; nc_ipaddr gateway; unsigned oif; } nc_owned_route;
typedef struct {
    bool rcvbuf_ok, sndbuf_ok, mem_ok, drops_ok;
    uint32_t rcvbuf, sndbuf, rmem, wmem, fwd_alloc, wmem_queued, optmem, backlog;
    uint64_t rx_drops;
} nc_udp_diagnostics;
/* Setup belongs to the currently published socket, not its final snapshot. */
typedef struct {
    uint32_t requested, target, normal_actual, final_actual;
    bool force_attempted; int force_errno;
} nc_udp_setup;
#define NC_UDP_TIMING_BINS 6
/* Disjoint bins: <=1us, (1us,10us], (10us,100us], (100us,1ms],
 * (1ms,10ms], >10ms. All counters saturate; a count of zero is no sample. */
typedef struct { uint64_t count, total_ns, max_ns, bins[NC_UDP_TIMING_BINS]; } nc_udp_timing;
typedef struct { uint64_t ns; bool ok; } nc_udp_stamp;
enum nc_udp_gap { NC_UDP_ACTIVE, NC_UDP_IDLE, NC_UDP_TUN_BLOCKED };
typedef struct {
    nc_udp_timing gaps[3], refill, rx8;
    /* Full prefill-end -> next prefill-begin, plus uninterrupted observed
     * class spans within that gap. Buffered RX8 does not restart either. */
    nc_udp_timing kernel_gap, kernel_gaps[3];
    uint64_t kernel_gap_ns, kernel_class_ns, kernel_gap_incomplete;
    bool kernel_gap_valid; enum nc_udp_gap kernel_class;
    uint64_t clock_errors, mem_samples, mem_errors, drop_intervals, drop_delta, drop_interval_ns;
    uint64_t last_clock_ns, last_mem_ns, last_drop_ns, gap_ns;
    uint32_t last_drop, rmem_max, backlog_max;
    bool clock_valid, mem_attempted, drop_baseline, gap_valid;
    enum nc_udp_gap gap;
} nc_udp_service_diagnostics;
typedef struct {
    bool stats_ok, txqlen_ok;
    uint64_t rx_packets, tx_packets, rx_bytes, tx_bytes, rx_errors, tx_errors, rx_dropped, tx_dropped;
    uint32_t txqlen;
} nc_tun_diagnostics;
/* All lifetime counters saturate, including retired socket aggregation. */
static inline void nc_counter_add(uint64_t *n,uint64_t add) {
    *n=add>UINT64_MAX-*n ? UINT64_MAX : *n+add;
}
typedef struct { uint64_t datagrams, payload_bytes; } nc_udp_flow_count;
typedef struct {
    nc_endpoint source; uint8_t destination[4]; uint16_t destination_port;
    bool pinned, incomplete, overflow, active; uint64_t active_bytes;
    nc_udp_flow_count accepted, delivered, failed, cancelled, retained_final;
} nc_udp_flow_audit;
struct nc_linux {
#ifdef NC_UDP_NS_DIAG
    nc_udpns_snapshot udpns_before,udpns_after;
    bool udpns_started,udpns_finished; /* two cold owner-only snapshots */
#endif
#ifdef NC_STARTUP_TRACE
    nc_startup_trace *startup_trace; /* main loop only; ICMP bypasses writer */
#endif
    int udp, tun, nl, signal;
    unsigned tun_index, gateway4_index, gateway6_index;
    struct {
        int nl;
        uint32_t lookup_priority;
        uint8_t source[4];
        char ingress[IFNAMSIZ];
        bool table_guard, guard_owned, default_owned, lookup_owned, lookup_uncertain;
    } egress;
    uint32_t seq;
    uint64_t generation, drops, udp_retired_drops;
    bool udp_retired_unavailable;
    uint64_t tun_read_again, tun_write_again, engine_rx_rejects, tx_budget_yields, tx_backlog_polls;
    uint64_t tun_gso_writes,tun_gso_segments,tun_vnet_unexpected;
    bool udp_connect;
    bool udp_syscall_cheap, clock_counter;
    nc_endpoint udp_endpoint;
    uint64_t udp_icmp_errors,udp_rx_icmp_errors;
#ifdef NC_CPU_ATTRIBUTION_DIAG
    /* Sole inline-loop owner; cleared immediately before observer start. */
    nc_cpu_io_notes cpu_notes;
#endif
    nc_udp_gro gro;
    nc_udp_setup udp_setup;
    nc_udp_service_diagnostics udp_diag;
    /* Normalized at open: adaptive1 or fixed8/16/32, never zero. */
    unsigned udp_rx_budget;
    unsigned udp_rx_extra;
    nc_udp_rx_layout udp_rx_layout;
    nc_udp_rx_reader udp_rx_reader;
    nc_rx_worker *rx_worker;
    nc_tun_writer_mode tun_writer_mode;
    unsigned tun_writers; /* Normalized to 1 or 2 before worker creation. */
    unsigned tun_writer_resume; /* Normalized at open, before worker start. */
    nc_udp_sender_mode udp_sender_mode;
    nc_loop_wait_mode loop_wait_mode;
    unsigned status_interval;
    bool udp_gso;
    nc_udp_sender *udp_sender;
    bool tun_offload_tcp;
    unsigned tun_txqueuelen; /* Verified configured limit, not queue occupancy. */
    uint32_t tun_rps_mask,udp_rps_mask; /* Verified numeric sysfs readback. */
    nc_tun_writer *tun_writer,*tun_writer2;
    bool cpu_affinity,cpu_owner_active,cpu_writer_set,cpu_writer2_set,cpu_rx_set,cpu_sender_set;
    unsigned cpu_owner,cpu_writer,cpu_writer2,cpu_rx,cpu_sender;
    nc_cpu_mask cpu_original;
    bool cpu_affinity_auto,cpu_auto_disabled,cpu_auto_checked,cpu_auto_collision;
    uint64_t cpu_auto_rx_seen,cpu_auto_check_ms,affinity_auto_moves;
    int affinity_incoming_cpu,affinity_owner_cpu,affinity_writer_cpu,affinity_writer2_cpu,affinity_sender_cpu;
    nc_packet8 *packet8; /* Sole-loop owner; no extra thread. */
#ifdef NC_MATCHED_WINDOW_DIAG
    /* Shared lifetime includes failed joins; roles publish64 only after join. */
    nc_mw_shared mw_shared;
    nc_mw_role mw_owner;
    nc_mw_tag mw_pending_tag;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile pipeline_profile;
#endif
    bool tun_writer_stats_merged,tun_writer2_stats_merged;
    uint64_t tun_writer_full,tun_writer_ready_writes; /* Post-join snapshots. */
    uint64_t tun_writer2_packets,tun_writer2_full,tun_writer2_ready_writes;
    uint64_t tun_spill_packets; /* Owner-only successful depth-triggered spills. */
    bool udp_service_diagnostics_requested;
    bool disable_udp_service_diagnostics;
    nc_udp_flow_audit udp_flow;
    uint64_t udp_rx_calls, udp_rx_batches, udp_rx_messages, udp_rx_max_batch;
    uint64_t udp_rx_prefills, udp_rx_max_prefill, udp_rx_arena_high_water;
    uint64_t udp_gro_aggregates, udp_gro_segments, udp_gro_max_aggregate, udp_gro_bad_control, udp_gro_truncated;
    char tun_name[IFNAMSIZ];
    uint16_t listen_port, bound_port, mtu;
    nc_owned_route routes[72]; size_t owned_count;
    nc_engine *engine;
    bool pending, writable, cookie_associated;
    size_t pending_len, tun_pending_len; nc_kind pending_kind;
    nc_tun_pending_target tun_pending_target;
    nc_endpoint pending_to, cookie_to;
    uint8_t tun_pending[NC_LINUX_WIRE_MAX];
    uint8_t tx[NC_LINUX_WIRE_MAX], rx[NC_LINUX_WIRE_MAX], ip[NC_LINUX_TUN_READ_MAX];
    /* Owner-only inline writer reserve. No packet allocation or stack jumbo. */
    uint8_t tun_vnet_write[sizeof(struct virtio_net_hdr)+NC_LINUX_WIRE_MAX];
    /* Fixed ciphertext reserve, owned by this socket generation. The caller
     * of nc_udp_receive still owns the output buffer. No packet allocations. */
    struct {
        uint8_t data[NC_LINUX_RX_BATCH*NC_LINUX_AGGREGATE_MAX];
        nc_udp_control control[NC_LINUX_RX_RECORDS];
        struct sockaddr_in from[NC_LINUX_RX_RECORDS];
        union {
            struct iovec vectors[NC_LINUX_RX_RECORDS];
            struct iovec split_vectors[NC_LINUX_RX_RECORDS][2];
        };
        struct mmsghdr messages[NC_LINUX_RX_RECORDS];
        size_t offset[NC_LINUX_RX_RECORDS];
        unsigned segment[NC_LINUX_RX_RECORDS];
        size_t start[NC_LINUX_RX_RECORDS], reserved[NC_LINUX_RX_RECORDS];
        uint8_t large_id[NC_LINUX_RX_RECORDS]; /* UINT8_MAX: no large buffer. */
        uint16_t large_used_mask; /* Live records plus current syscall staging. */
        /* used includes wrap padding, charged to the first wrapped record.
         * next/count are unsigned FIFO cursors; slot = cursor %512. */
        /* split2k used counts occupied fixed blocks; head/tail stay zero.
         * The split layout owns512 small heads and16 large buffers in the
         * same2MiB arena. A full large reserve pauses admission, never truncates. */
        size_t used, head, tail;
        unsigned next, count;
        /* Serial never resets on cancellation, rebind, or FIFO cursor wrap. */
        uint64_t serial;
        nc_udp_lease lease;
        nc_status terminal; int terminal_errno;
    } udp_rx;
};
#ifdef NC_CPU_ATTRIBUTION_DIAG
/* Only a negative syscall's saved errno is admissible here. No errno changes,
 * syscall retries or aggregate io_error() counting. */
static inline void nc_cpu_returned_eintr(nc_linux *io,unsigned site,int error) {
    if (error!=EINTR || io->udp_rx_reader!=NC_UDP_RX_INLINE) return;
    uint64_t *count=&io->cpu_notes.returned_eintr[site];
    if (*count==UINT64_MAX) io->cpu_notes.saturated=true;
    else ++*count;
}
#endif
bool nc_udp_buffered(nc_linux *io);
bool nc_udp_retained(nc_linux *io);
void nc_udp_rx_initialize(nc_linux *io);
nc_status nc_udp_reader_start(nc_linux *io);
nc_status nc_udp_reader_stop(nc_linux *io);
int nc_udp_reader_error(nc_linux *io);
/* Explicit receive service may reopen a soft trailing observation. It never
 * admits while TUN output is retained or a fatal observation is deferred. */
void nc_udp_refill(nc_linux *io);
/* A lease pins the current logical datagram until release. A second borrow,
 * public receive, or refill cannot consume or move it. Release immediately
 * after synchronous engine receive, before TUN delivery or rebind. */
nc_status nc_udp_borrow(nc_linux *io,nc_span *data,nc_endpoint *from,nc_udp_lease *lease);
nc_status nc_udp_release(nc_linux *io,const nc_udp_lease *lease);
nc_status nc_nl_gateway(nc_linux *io, nc_ipaddr gateway, unsigned *index);
nc_status nc_nl_link(nc_linux *io);
nc_status nc_nl_route(nc_linux *io, const nc_owned_route *route, bool add);
nc_status nc_nl_egress_open(nc_linux *io, const nc_cidr *source);
void nc_nl_egress_close(nc_linux *io);
/* Optional final read only: no netlink exchange may follow on this socket. */
nc_tun_diagnostics nc_nl_tun_diagnostics(nc_linux *io);
nc_udp_diagnostics nc_linux_udp_diagnostics(nc_linux *io);
/* Optional monotonic diagnostics: errno preserving, independent of protocol time.
 * One stamp/end pair surrounds a refill; no per-packet timing is needed. */
nc_udp_stamp nc_udp_diag_stamp(nc_linux *io);
void nc_udp_diag_elapsed(nc_linux *io,nc_udp_timing *timing,nc_udp_stamp start);
/* Actual refill boundaries exclude execution of both neighbouring refills. */
nc_udp_stamp nc_udp_diag_refill_begin(nc_linux *io);
void nc_udp_diag_refill_end(nc_linux *io,nc_udp_stamp start);
nc_udp_stamp nc_udp_diag_service_begin(nc_linux *io);
void nc_udp_diag_service_end(nc_linux *io,nc_udp_stamp start);
void nc_udp_diag_wait(nc_linux *io);
void nc_udp_diag_stop(nc_linux *io);
void nc_udp_diag_log(const nc_linux *io);
void nc_linux_pending_clear(nc_linux *io);
/* Only the loop owner calls this after all workers have joined. */
int nc_linux_affinity_restore(nc_linux *io);
void nc_linux_affinity_auto_check(nc_linux *io,uint64_t now_ms);
/* Authenticated plaintext lifecycle; observation never changes delivery. */
void nc_udp_flow_audit_accept(nc_linux *io,nc_span ip);
void nc_udp_flow_audit_tun(nc_linux *io,nc_span ip,nc_status status);
#ifdef NC_TESTING
/* Exercise the actual owner admission path without running network setup. */
nc_status nc_test_linux_transmit(nc_linux *io,nc_engine *e,nc_time now,bool *immediate);
#include "linux_syscalls.h"
#define nc_wipe nc_test_linux_wipe
#define socket nc_test_socket
#define setsockopt nc_test_setsockopt
#define getsockopt nc_test_getsockopt
#define bind nc_test_bind
#define connect nc_test_connect
#define getsockname nc_test_getsockname
#define open nc_test_open
#define close nc_test_close
#define ioctl nc_test_ioctl
#define sendto nc_test_sendto
#define send nc_test_send
#define recvmsg nc_test_recvmsg
#define recvmmsg nc_test_recvmmsg
#define read nc_test_read
#define write nc_test_write
#define clock_gettime nc_test_clock_gettime
#define poll nc_test_poll
#define sigprocmask nc_test_sigprocmask
#define signalfd nc_test_signalfd
#endif
#endif
#endif
