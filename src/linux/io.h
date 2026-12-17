#ifndef NC_LINUX_IO_H
#define NC_LINUX_IO_H
#include "nc/engine.h"
#include "rx_reorder.h"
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

#define NC_TCP_DIAG_FLOWS 8u
#define NC_TCP_DIAG_BUCKETS 6u
typedef struct {
    uint8_t tuple[12]; /* IPv4 source/destination and TCP source/destination. */
    uint32_t expected;
    uint8_t age;
    bool used;
} nc_tcp_diag_flow;
/* Sole owner. Observe only with --diag-tcp; tuple values are never logged. */
typedef struct {
    uint64_t in_order,gap,old,overlap,new_flow;
    uint64_t service_hist[NC_TCP_DIAG_BUCKETS];
    nc_tcp_diag_flow flows[NC_TCP_DIAG_FLOWS];
} nc_tcp_rx_diag;
/* Unfragmented IPv4 TCP with data only; serial arithmetic uses a half-space
 * bound. Pure ACKs and malformed packets do not change the table or counters. */
bool nc_tcp_diag_receive(nc_tcp_rx_diag *diag,const uint8_t *ip,size_t length);
/* Positive counts only: 1, 2, 3-4, 5-8, 9-16, 17+. */
void nc_tcp_diag_histogram(uint64_t histogram[NC_TCP_DIAG_BUCKETS],size_t count);

#define NC_WG_DIAG_RING 64u
#define NC_WG_DIAG_DELAY_BUCKETS 7u
typedef struct {
    uint64_t counter,arrival_us,service;
    bool time_valid;
} nc_wg_diag_arrival;
/* Sole owner, enabled only by --diag-tcp. Totals survive epoch changes;
 * max_seen and the bounded arrival history belong to one receive key epoch. */
typedef struct {
    uint64_t in_order,ahead,late;
    uint64_t dist[NC_TCP_DIAG_BUCKETS],delay[NC_WG_DIAG_DELAY_BUCKETS];
    uint64_t same,late_tcp,late_tcp_old,keepalive,epochs;
    uint64_t epoch,max_seen,service,now_us,evicted_max;
    bool started,time_valid,evicted;
    unsigned next,count;
    nc_wg_diag_arrival ring[NC_WG_DIAG_RING];
} nc_wg_rx_diag;
/* Exactly one timestamp per receive service, shared by all its arrivals.
 * A failed clock read remains explicitly unknown. */
void nc_wg_diag_service(nc_wg_rx_diag *diag,uint64_t now_us,bool time_valid);
/* Accepted transport only, including keepalives. Runs the TCP audit once and
 * returns whether the IP contains a TCP data segment (for the service hist). */
bool nc_wg_diag_receive(nc_wg_rx_diag *diag,const nc_rx_result *result,
    const uint8_t *ip,size_t length,nc_tcp_rx_diag *tcp);

typedef enum { NC_UDP_RX_COMPACT=0, NC_UDP_RX_SPLIT2K=1 } nc_udp_rx_layout;
typedef enum { NC_UDP_RX_INLINE=0, NC_UDP_RX_THREAD=1 } nc_udp_rx_reader;
typedef enum { NC_UDP_SENDER_INLINE=0, NC_UDP_SENDER_THREAD=1 } nc_udp_sender_mode;
typedef enum { NC_LOOP_WAIT_POLL=0, NC_LOOP_WAIT_EPOLL=1 } nc_loop_wait_mode;
typedef enum {
    NC_TUN_WRITER_INLINE=0, NC_TUN_WRITER_THREAD=1, NC_TUN_WRITER_UDP_THREAD=2,
    NC_TUN_WRITER_UDP_HYBRID=3, NC_TUN_WRITER_UDP_ADAPTIVE=4, NC_TUN_WRITER_UDP_PACKET8=5
} nc_tun_writer_mode;
typedef enum { NC_TUN_WRITER_PATH_TUN=0, NC_TUN_WRITER_PATH_PACKET=1 } nc_tun_writer_path;
typedef enum { NC_TUN_OVERFLOW_WAIT=0, NC_TUN_OVERFLOW_INLINE=1 } nc_tun_writer_overflow;
typedef enum { NC_TUN_IDLE_INLINE_ANY=0, NC_TUN_IDLE_INLINE_UDP=1 } nc_tun_idle_inline_proto;
typedef enum {
    NC_TUN_PENDING_NONE=0, NC_TUN_PENDING_INLINE=1, NC_TUN_PENDING_QUEUE=2,
    NC_TUN_PENDING_AFTER_PACKET8=3
} nc_tun_pending_target;
#define NC_TUN_WRITER_AVAILABLE 1
typedef struct {
    nc_cidr tun_routes[64]; size_t route_count;
    nc_ipaddr router_gateway4, router_gateway6;
    nc_cidr router_egress_source; /* Opt-in IPv4 forwarded egress, exactly Address/32. */
    /* Repeated CLI sources for a group; the legacy field retains the first.
     * A group must enumerate every IPv4 Address exactly once before I/O. */
    nc_cidr router_egress_sources[32];
    size_t router_egress_source_count;
    bool disable_udp_service_diagnostics;
    /* 0 preserves legacy8; 1 adaptive; otherwise fixed8/16/32. */
    unsigned udp_rx_budget;
    unsigned udp_rx_extra; /* 0 legacy; 8 bounded authenticated UDP extras. */
    nc_udp_rx_layout udp_rx_layout; /* Zero preserves the compact layout. */
    nc_udp_rx_reader udp_rx_reader; /* Zero keeps one synchronous reader. */
    nc_tun_writer_mode tun_writer_mode; /* Zero writes synchronously. */
    nc_tun_writer_path tun_writer_path; /* Zero preserves TUN worker writes. */
    unsigned tun_writer_gso_flows; /* Zero preserves one adjacent flow; otherwise 1..8. */
    unsigned tun_writer_gso_busy; /* Zero disables; otherwise counter busy threshold 1..99. */
    unsigned tun_writer_gso_drop_ms; /* Zero disables; otherwise UDP drop cooldown 50..5000 ms. */
    bool tun_writer_gso_psh; /* Opt-in packet TCP GSO across PSH boundaries. */
    bool tun_packet_nohook; /* TX-only AF_PACKET sockets, protocol zero. */
    bool tun_writer_tx_ring; /* Per-writer PACKET_TX_RING (TPACKET_V2) for plain frames. */
    unsigned tun_writer_gso_tcp; /* Zero disables packet TCP GSO; otherwise 4/8/16. */
    unsigned tun_writers; /* Zero preserves one writer; 2 enables UDP spill. */
    unsigned tun_writer_resume; /* Zero preserves default1; otherwise 1..32. */
    unsigned tun_writer_capacity; /* Zero preserves default64; otherwise 64/128/256. */
    bool tun_writer_kick_coalesce; /* Opt-in writer eventfd kick coalescing; works with resume>=1. */
    bool rx_decrypt_zero_copy; /* Opt-in pointer-swap handoff from rx_decrypt to tun_writer. */
    unsigned tun_writer_idle_inline; /* Zero disables; otherwise maximum owner-written IP bytes, 1..1500. */
    nc_tun_idle_inline_proto tun_writer_idle_inline_proto; /* Zero preserves all IP protocols. */
    unsigned tun_writer_idle_busy; /* Zero disables; otherwise owner busy threshold, 1..99 percent. */
    unsigned tun_writer_idle_busy_tcp; /* Zero disables; same gate for TCP only. */
    nc_tun_writer_overflow tun_writer_overflow; /* Zero waits for queue space. */
    unsigned tun_spill_depth; /* Zero preserves default32; otherwise 1..63, two writers only. */
    nc_udp_sender_mode udp_sender_mode; /* Zero sends synchronously. */
    unsigned udp_sender_inline; /* Zero preserves worker-only sends; otherwise 1..8. */
    nc_loop_wait_mode loop_wait_mode; /* Zero preserves poll in the owner loop. */
    unsigned status_interval; /* Seconds: zero disables, otherwise 60..86400. */
    bool diag_tcp; /* Opt-in packet/order counters; no packet values are logged. */
    unsigned diag_interval_ms; /* Zero disables ticks; otherwise 1000..60000. */
    nc_rx_reorder_mode rx_reorder; /* Zero preserves immediate authenticated RX delivery. */
    unsigned rx_reorder_ms; /* Zero defaults to 1; explicit 1..5 requires HOLD. */
    unsigned rx_reorder_depth; /* Zero defaults to 32; otherwise 8..64. */
    unsigned rx_reorder_distance; /* Zero defaults to 8; otherwise 2..32. */
    unsigned rx_decrypt_workers; /* Zero disables; otherwise 1 or 2 workers per tunnel. */
    unsigned rx_decrypt_spin; /* Bounded pause iterations before sleep (0..4096, default 0). */
    unsigned rx_decrypt_min_bytes; /* Ciphertext bytes below which idle-ring RX decrypts inline (0..2048, default 0). */
    unsigned tx_encrypt_workers; /* Zero disables; 1..3 per tunnel, direct send only for groups. */
    unsigned tx_encrypt_spin; /* Bounded pause iterations before sleep (0..4096, default 0). */
    unsigned tx_encrypt_min_bytes; /* IP bytes below which idle-ring TX encrypts inline (0..2048, default 0). */
    bool udp_gso; /* Experimental UDP_SEGMENT (sender thread or direct tx_encrypt workers). */
    bool tun_offload_tcp; /* Write-only TCP GSO; reads still require plain IP. */
    bool tun_rx_gso; /* Opt-in TUN IFF_VNET_HDR + TUN_F_CSUM|TUN_F_TSO4 uplink segmentation. */
    unsigned tun_txqueuelen; /* Zero preserves the existing TUN setup; otherwise 64..16384. */
    uint32_t tun_rps_mask,udp_rps_mask; /* Zero leaves sysfs untouched. */
    bool udp_connect; /* Opt-in kernel peer filtering and connected sends. */
    bool udp_syscall_cheap; /* Connected RX read/write, without UDP_GRO. */
    bool udp_syscall_mmsg; /* Connected compact recvmmsg without UDP_GRO/name/control. */
    unsigned udp_rx_ring_frames; /* Zero preserves UDP reads; otherwise 256..4096, power of two. */
    bool clock_counter; /* Opt-in ARMv7/arm64 CNTVCT protocol clock. */
    bool cpu_affinity_auto; /* Exclusive with the manual selector. */
    bool cpu_affinity_pack; /* Auto: helpers share the first writer, or owner. */
    bool cpu_affinity_owner_only,cpu_affinity_others_excl; /* Auto selector variants. */
    bool cpu_affinity; /* False preserves the scheduler's inherited policy. */
    unsigned cpu_owner;
    bool cpu_writer_set,cpu_writer2_set,cpu_rx_set,cpu_sender_set,cpu_decrypt_set,cpu_decrypt2_set,cpu_encrypt_set,cpu_encrypt2_set,cpu_encrypt3_set;
    unsigned cpu_writer,cpu_writer2,cpu_rx,cpu_sender,cpu_decrypt,cpu_decrypt2,cpu_encrypt,cpu_encrypt2,cpu_encrypt3;
    bool nice_owner_set,nice_writer_set,nice_writer2_set,nice_sender_set;
    int nice_owner,nice_writer,nice_writer2,nice_sender; /* Optional -10..19 per thread. */
    bool sched_writer_idle,sched_writer2_idle,sched_sender_idle,sched_rx_idle;
    bool diag_idle_burner; /* Stand-only idle CPU experiment, opt-in. */
    unsigned diag_idle_burner_cpu;
    nc_endpoint udp_flow_audit_source; /* port zero disables audit. */
#define NC_FALLBACK_MAX 8u
    unsigned port_rotate_interval_s; /* Zero disables; otherwise 30..86400 seconds. */
    unsigned port_rotate_mb; /* Zero disables; otherwise 1..1048576 MiB. */
    bool port_rotate_soft; /* Defer scheduled port rotation until idle/rekey (30s cap). */
    const nc_settings *fallback_profiles[NC_FALLBACK_MAX]; /* [0]=primary when fallback_count>=2. */
    size_t fallback_count; /* Zero disables; otherwise 2..NC_FALLBACK_MAX (single-tunnel only). */
    unsigned fallback_after_s; /* Zero disables (default 30 when fallback_count>=2); 5..600s. */
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_config matched_window;
#endif
} nc_netplan;
typedef struct nc_linux nc_linux;
typedef struct nc_linux_tunnel nc_linux_tunnel;
typedef struct nc_packet8 nc_packet8;
typedef struct nc_packet8_path nc_packet8_path;
typedef struct nc_udp_sender nc_udp_sender;
typedef struct nc_idle_burner nc_idle_burner;
nc_status nc_netplan_validate(const nc_settings *s, const nc_netplan *p);
/* Caller initializes crypto/engine before open; settings and plan are copied.
 * One loop owner. Rebind invalidates its engine/pending output before fd swap. */
nc_status nc_linux_open(const nc_settings *s, const nc_netplan *p, nc_linux **out);
/* Group members and their engines remain caller-owned through close. The
 * first member uses the exact embedded single-tunnel storage. */
#define NC_LINUX_MAX_TUNNELS 4u
nc_status nc_netplan_validate_group(const nc_settings *const *settings,size_t count,const nc_netplan *p);
nc_status nc_linux_open_group(const nc_settings *const *settings,size_t count,const nc_netplan *p,nc_linux **out);
nc_status nc_linux_set_engines(nc_linux *io,nc_engine *const *engines,size_t count);
/* Final cleanup errors are reported even after a successful loop exit.
 * Never retry close: only a failed join retains the owner for process exit. */
nc_status nc_linux_close(nc_linux *io);
/* Single connected UDP socket for a handshake probe, without TUN/network setup.
 * Shares the runtime DF/buffer/bind policy; GRO stays disabled for singleton RX.
 * On failure *out=-1 and reason is a fixed nonsensitive symbolic string. */
nc_status nc_udp_check_open(const nc_settings *s, int *out, const char **reason);
nc_status nc_udp_send(nc_linux *io,nc_linux_tunnel *t, nc_endpoint to, nc_span data);
nc_status nc_udp_receive(nc_linux *io,nc_linux_tunnel *t, nc_buf *data, nc_endpoint *from);
/* Capacity is MTU+1, plus sizeof(struct virtio_net_hdr) with TCP offload.
 * A successful read always returns the original IP at data[0]. */
nc_status nc_tun_read(nc_linux *io, nc_buf *ip);
bool nc_tun_rx_pending(const nc_linux *io);
nc_status nc_tun_write(nc_linux *io, nc_span ip);
/* Inline delivery of exclusive, mutable owner storage (receive/pending).
 * Packet mode may decrement TTL in place; every unsuccessful packet send
 * restores the exact original header before retry, FIFO admission or TUN.
 * The caller retains ownership and must wipe after final delivery/drop. */
nc_status nc_tun_owner_write(nc_linux *io, nc_span ip);
void nc_tun_owner_flush(nc_linux *io);
/* A fixed-port bind failure returns NC_AGAIN and leaves the socket absent.
 * An ephemeral socket setup failure retains the old descriptor and sets
 * udp_rebind_retryable so silence recovery can back off and retry it. */
nc_status nc_udp_rebind(nc_linux *io,nc_linux_tunnel *t);
nc_status nc_udp_rebind_profile(nc_linux *io,nc_linux_tunnel *t,const nc_settings *profile,nc_endpoint endpoint);
nc_status nc_udp_restart_handshake(nc_linux *io,nc_linux_tunnel *t);
/* Resolve IPv4 hostname via getaddrinfo(AF_INET, SOCK_DGRAM). Output unchanged on error. */
nc_status nc_dns_resolve_ipv4(const char *host,uint8_t ipv4_out[4]);
#ifdef NC_TESTING
typedef nc_status (*nc_test_dns_fn)(const char *host,uint8_t ipv4_out[4]);
void nc_test_set_dns_resolver(nc_test_dns_fn fn);
#endif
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
/* Diagnostic service timestamp; reads the selected source without mutating
 * protocol clock state. False leaves the arrival time explicitly unknown. */
bool nc_clock_diag_us(const nc_clock_cache *cache,uint64_t *microseconds);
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
#include "rx_decrypt.h"
#include "tx_encrypt.h"
#include "tun_writer.h"
#ifdef NC_TESTING
void nc_test_tcp_diag_row(FILE *stream,const nc_linux *io,const nc_tcp_writer_diag *writer,
    bool tick,nc_time now,uint64_t udp_rx_drops,bool drops_ok);
#endif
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
#include <netdb.h>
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
    nc_linux_tunnel *owner;
    uint64_t generation, serial;
    unsigned record;
    size_t offset, len;
    bool ring; /* Pins an mmap frame, never arena storage. */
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
/* Embedded socket/tunnel state. engine is borrowed from the run caller.
 * Never copy or move a live tunnel: arena iovecs, leases and retry pointers
 * refer to its final address. Shared TUN resources remain owned by nc_linux. */
struct nc_linux_tunnel {
    /* Keep the frequently accessed tunnel state before all packet reserves. */
    nc_engine *engine;
    bool pending, writable, cookie_associated;
    size_t pending_len, tun_pending_len; nc_kind pending_kind;
    nc_tun_pending_target tun_pending_target;
    nc_endpoint pending_to, cookie_to;
    int udp;
    uint64_t generation, udp_retired_drops;
    /* Cold lifecycle telemetry: baseline at first bind, counters at rebind. */
    uint64_t generation_start, rebind_attempts, rebind_successes;
    bool udp_retired_unavailable;
    bool udp_syscall_mmsg;
    uint32_t udp_rx_mmsg_stride;
    uint64_t engine_rx_rejects, tx_budget_yields, tx_backlog_polls;
    bool udp_connect;
    bool udp_syscall_cheap;
    nc_endpoint udp_endpoint;
    struct {
        unsigned requested,frames,next;
        int fd,monitor,error;
        void *memory; size_t map_len;
        bool ready,configured,udp_filter,reported,fatal;
        const char *stage;
        uint8_t local[4];
        uint64_t polls,drops,losing,rejects;
    } udp_rx_ring; /* Owner-only; no packet allocations, ciphertext is not erased. */
    uint64_t udp_icmp_errors,udp_rx_icmp_errors;
    nc_udp_gro gro;
    nc_udp_setup udp_setup;
    bool diag_tcp;
    unsigned diag_interval_ms;
    nc_rx_reorder_mode rx_reorder_mode; /* OFF keeps the receive specialization unchanged. */
    nc_rx_reorder *rx_reorder; /* Allocated only when enabled; sole loop owner. */
    bool tun_pending_reorder;
    nc_rx_result tun_pending_rx;
    const uint8_t *rx_reorder_retry_data; /* Stable held slot, or remapped tun_pending. */
    nc_tun_pending_target rx_reorder_retry_target; /* Preserve destination across AGAIN. */
    uint64_t rx_reorder_now_us; /* One timestamp per service, never per packet. */
    /* Normalized at open: adaptive1 or fixed8/16/32, never zero. */
    unsigned udp_rx_budget;
    unsigned udp_rx_extra;
    nc_udp_rx_layout udp_rx_layout;
    nc_udp_rx_reader udp_rx_reader;
    nc_rx_worker *rx_worker;
    nc_rx_decrypt *rx_decrypt; /* Private to this tunnel when enabled. */
    nc_tx_encrypt *tx_encrypt;
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_mw_tag mw_pending_tag;
#endif
    bool udp_service_diagnostics_requested;
    bool disable_udp_service_diagnostics;
    nc_udp_flow_audit udp_flow;
    uint64_t udp_rx_calls, udp_rx_batches, udp_rx_messages, udp_rx_max_batch;
    uint64_t udp_rx_prefills, udp_rx_max_prefill, udp_rx_arena_high_water;
    uint64_t udp_rx_reader_batches,udp_rx_reader_reserved,udp_rx_reader_published,udp_rx_reader_lock_waits;
    uint64_t udp_gro_aggregates, udp_gro_segments, udp_gro_max_aggregate, udp_gro_bad_control, udp_gro_truncated;
    uint16_t listen_port, bound_port;
    uint32_t udp_recovery_bucket; /* ARM timer sampling gate before the cold histories. */
    struct {
        nc_linux *io;
        nc_linux_tunnel *t;
    } rx_context; /* Stable worker callback context; initialized before start. */
    /* Keep cold diagnostic histories behind the packet-loop scalar state. */
    nc_udp_service_diagnostics udp_diag;
    nc_tcp_rx_diag tcp_rx_diag; /* Sole owner, before inline/queue delivery. */
    nc_wg_rx_diag wg_rx_diag; /* Sole owner; no work without --diag-tcp. */
    /* RX cursors precede both record metadata and the fixed ciphertext
     * reserve. The caller of nc_udp_receive owns the output buffer. */
    struct {
        uint16_t large_used_mask; /* Live records plus current syscall staging. */
        /* used includes wrap padding, charged to the first wrapped record.
         * next/count are unsigned FIFO cursors; slot = cursor %512. */
        /* split2k used counts occupied fixed blocks; head/tail stay zero.
         * The split layout owns512 small heads and16 large buffers in the
         * same2MiB arena. A full large reserve pauses admission, never truncates. */
        size_t used, head, tail;
        unsigned next, count;
        /* One unpublished producer reservation. windows is mutex-protected;
         * receive owns its remaining fields and disjoint staging slots until
         * publication. Compact used charges full windows plus wrap padding,
         * so FIFO release cannot reset the arena while read is in flight. */
        struct {
            unsigned first,windows,received,calls;
            size_t base,padding,bytes;
            int error;
            bool drained,eagain,malformed;
            uint64_t generation;
        } reader_reserve;
        /* Serial never resets on cancellation, rebind, or FIFO cursor wrap. */
        uint64_t serial;
        nc_udp_lease lease;
        nc_status terminal; int terminal_errno;
        bool drained; /* Last receive observed EAGAIN or a short recvmmsg. */
        bool eagain; /* Only a negative receive with EAGAIN/EWOULDBLOCK proves this. */
        /* Bounded record metadata and packet storage follow all cursors. */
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
        uint8_t **mmsg_bufs; /* Non-NULL when mmsg+rx_decrypt_zero_copy swaps recvmmsg buffers directly. */
        size_t mmsg_buf_alloc;
        uint8_t data[NC_LINUX_RX_BATCH*NC_LINUX_AGGREGATE_MAX];
    } udp_rx;
    uint64_t udp_rx_zero_copy_swaps;
    uint8_t tun_pending[NC_LINUX_WIRE_MAX];
    uint8_t tx[NC_LINUX_WIRE_MAX], rx[NC_LINUX_WIRE_MAX];
    uint64_t udp_retry_due; /* Used while this socket is absent. */
    bool udp_restart_sender; /* A fixed-port bind failed after joining the single sender. */
    bool udp_restart_tx_direct; /* A fixed-port bind failed after joining direct tx_encrypt workers. */
    bool udp_rebind_retryable;
    uint32_t rx_retired; /* Owner discards this FIFO prefix after a group socket change. */
    struct {
        uint64_t last_poll_ms;
        uint32_t last_drops;
        bool poll_attempted;
    } tun_gso_drop; /* Owner-only, reset when a new UDP socket is published. */
    struct {
        uint64_t due_ms,rx,attempts;
        unsigned interval_s;
    } udp_recovery; /* Sole owner. A nonzero due_ms latches unanswered work. */
    bool tx_encrypt_sender_full; /* Owner-only backpressure latch for tx_encrypt -> udp_sender. */
    uint8_t tx_direct_used; /* Owner-only direct TUN -> tx_encrypt submissions charged to this turn's TX budget. */
    bool rx_last_non_udp; /* Owner-only protocol hint for Tier 2 UDP-only inline decrypt. */
    bool tun_writer_secondary; /* Group-mode shard: odd tunnels default to tun_writer2 for strict per-tunnel FIFO. */
    /* Cold anti-blocking state kept at the tail to preserve hot N=1 ARM offsets. */
    nc_range endpoint_ports;
    char endpoint_host[256];
    struct {
        unsigned interval_s;
        unsigned mb;
        bool soft;
        bool pending;
        uint8_t pending_reason; /* 1=interval, 2=volume */
        bool initialized;
        uint64_t next_due_ms;
        uint64_t soft_deadline_ms;
        uint64_t base_bytes;
        uint64_t last_tx, last_rx, last_rekeys;
        uint64_t rotations;
        uint64_t dns_rebinds, dns_failures;
    } port_rotate;
    struct {
        const nc_settings *profiles[NC_FALLBACK_MAX];
        size_t count;
        size_t index;
        unsigned after_s;
        uint64_t rx_baseline;
        uint64_t due_ms;
        uint64_t switches;
        bool armed;
    } fallback;
};
typedef struct {
    uint64_t window_ms;
    unsigned packets,low_windows,decrypt_low_windows,decrypt_high_windows;
    bool high,decrypt_high,initialized;
} nc_rx_idle_rate;
struct nc_linux {
    /* Shared owner state and the embedded tunnel stay adjacent; packet
     * reserves must not separate fields touched by the single-tunnel loop. */
#ifdef NC_UDP_NS_DIAG
    nc_udpns_snapshot udpns_before,udpns_after;
    bool udpns_started,udpns_finished; /* two cold owner-only snapshots */
#endif
#ifdef NC_STARTUP_TRACE
    nc_startup_trace *startup_trace; /* main loop only; ICMP bypasses writer */
#endif
    int tun, nl, signal;
    unsigned tun_index, gateway4_index, gateway6_index;
    struct {
        int nl;
        uint32_t lookup_priority;
        uint8_t source[4];
        char ingress[IFNAMSIZ];
        bool table_guard, guard_owned, default_owned, lookup_owned, lookup_uncertain;
    } egress;
    uint32_t seq;
    uint64_t drops;
    uint64_t tun_read_again, tun_write_again;
    uint64_t tun_gso_writes,tun_gso_segments,tun_vnet_unexpected;
    bool clock_counter;
#ifdef NC_CPU_ATTRIBUTION_DIAG
    /* Sole inline-loop owner; cleared immediately before observer start. */
    nc_cpu_io_notes cpu_notes;
#endif
    nc_tun_writer_mode tun_writer_mode;
    nc_tun_writer_path tun_writer_path;
    unsigned tun_writer_gso_flows; /* Zero preserves one adjacent flow; otherwise 1..8. */
    unsigned tun_writer_gso_busy; /* Zero disables; otherwise counter busy threshold 1..99. */
    unsigned tun_writer_gso_drop_ms;
    /* Shared cooldown, owned by the loop. Writers read the atomic decision. */
    struct {
        uint64_t now_ms,until_ms,accounted_ms,closes,closed_ms;
        bool closed;
    } tun_gso_drop;
    bool tun_writer_gso_psh; /* Opt-in packet TCP GSO across PSH boundaries. */
    bool tun_packet_nohook; /* TX-only AF_PACKET sockets, protocol zero. */
    bool tun_writer_tx_ring; /* Per-writer PACKET_TX_RING (TPACKET_V2) for plain frames. */
    bool tun_tx_ring_owner_batching; /* Active only inside RX service; flushed before queue/poll. */
    nc_tun_tx_ring tun_tx_ring[2],tun_tx_ring_owner;
    unsigned tun_writer_gso_tcp;
    nc_tun_packet_gso_stats tun_packet_gso;
    nc_packet8_path *tun_packet_path; /* Owner-only setup/monitor, closed after writer joins. */
    nc_tun_packet_path tun_packet; /* Immutable link published after authenticated arm. */
    const char *tun_packet_stage;
    bool tun_packet_failure_reported;
    uint64_t tun_packet_frames,tun_packet_batches,tun_packet_partial;
    uint64_t tun_packet_writev_frames,tun_packet_owner_frames,tun_packet_owner_fallback;
    uint64_t tun_packet_dropped,tun_packet_fallback;
    unsigned tun_writers; /* Normalized to 1 or 2 before worker creation. */
    unsigned rx_decrypt_workers; /* Zero disables; 1 or 2 enables parallel RX decrypt. */
    unsigned rx_decrypt_spin; /* Worker pre-sleep spin iterations (0..4096). */
    unsigned rx_decrypt_min_bytes; /* Small-packet inline decrypt threshold (0..2048). */
    unsigned tx_encrypt_workers; /* Zero disables; 1 or 2 enables parallel TX encrypt. */
    unsigned tx_encrypt_spin; /* Worker pre-sleep spin iterations (0..4096). */
    unsigned tx_encrypt_min_bytes; /* Small-packet inline encrypt threshold (0..2048). */
    unsigned tun_writer_resume; /* Normalized at open, before worker start. */
    unsigned tun_writer_idle_inline;
    nc_tun_idle_inline_proto tun_writer_idle_inline_proto;
    unsigned tun_writer_idle_busy;
    unsigned tun_writer_idle_busy_tcp;
    nc_tun_writer_overflow tun_writer_overflow;
    unsigned tun_spill_depth; /* Normalized to default32 before worker creation. */
    bool tun_queue_options_set; /* New diagnostic fields are opt-in with either queue flag. */
    nc_udp_sender_mode udp_sender_mode;
    unsigned udp_sender_inline;
    nc_loop_wait_mode loop_wait_mode;
    unsigned status_interval;
    bool udp_gso;
    nc_udp_sender *udp_sender;
    bool tun_offload_tcp;
    unsigned tun_txqueuelen; /* Verified configured limit, not queue occupancy. */
    uint32_t tun_rps_mask,udp_rps_mask; /* Verified numeric sysfs readback. */
    nc_tun_writer *tun_writer,*tun_writer2;
    bool cpu_affinity,cpu_owner_active,cpu_writer_set,cpu_writer2_set,cpu_rx_set,cpu_sender_set,cpu_decrypt_set,cpu_decrypt2_set,cpu_encrypt_set,cpu_encrypt2_set;
    unsigned cpu_owner,cpu_writer,cpu_writer2,cpu_rx,cpu_sender,cpu_decrypt,cpu_decrypt2,cpu_encrypt,cpu_encrypt2;
    bool nice_owner_set;
    int8_t nice_original; /* Initial Linux -20..19, before owner nice changes. */
    int nice_owner;
    bool sched_rx_idle; /* Reapplied in every lazy reader start/rebind. */
    bool diag_idle_burner;
    unsigned diag_idle_burner_cpu;
    nc_idle_burner *idle_burner; /* Independent of UDP fd generations. */
    nc_thread_cpu burner_cpu; /* Published only after successful join. */
    uint64_t burner_iterations;
    nc_cpu_mask cpu_original;
    bool cpu_affinity_auto,cpu_auto_disabled,cpu_auto_checked,cpu_auto_collision;
    bool cpu_affinity_pack;
    bool cpu_affinity_owner_only,cpu_affinity_others_excl;
    bool cpu_writer_mask_active,cpu_writer2_mask_active,cpu_sender_mask_active,cpu_decrypt_mask_active,cpu_encrypt_mask_active;
    uint64_t cpu_auto_rx_seen,cpu_auto_check_ms,affinity_auto_moves;
    int affinity_incoming_cpu,affinity_owner_cpu,affinity_writer_cpu,affinity_writer2_cpu,affinity_sender_cpu,affinity_decrypt_cpu,affinity_decrypt2_cpu,affinity_encrypt_cpu,affinity_encrypt2_cpu;
    nc_packet8 *packet8; /* Sole-loop owner; no extra thread. */
#ifdef NC_MATCHED_WINDOW_DIAG
    /* Shared lifetime includes failed joins; roles publish64 only after join. */
    nc_mw_shared mw_shared;
    nc_mw_role mw_owner;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile pipeline_profile;
#endif
    bool tun_writer_stats_merged,tun_writer2_stats_merged;
    bool engine_tx_failed; /* Owner TX recovered or waiting for a retry; exit is still nonzero. */
    uint64_t tun_writer_full,tun_writer_ready_writes; /* Post-join snapshots. */
    uint64_t tun_writer_probe_full,tun_writer2_probe_full; /* Post-join unarmed refusals. */
    uint64_t tun_writer_head_reloads,tun_writer_depth_reloads; /* Joined sum of both writers. */
    uint64_t tun_writer2_packets,tun_writer2_full,tun_writer2_ready_writes;
    uint64_t tun_spill_packets; /* Owner-only successful depth-triggered spills. */
    uint64_t tun_overflow_inline_packets,tun_overflow_inline_again,tun_overflow_inline_errors;
    uint64_t tun_idle_inline_packets,tun_idle_inline_deferred,tun_idle_inline_errors,tun_idle_inline_backlog;
    uint64_t tun_idle_inline_batch_max;
    uint64_t tun_idle_inline_busy_refusals;
    uint64_t tun_idle_inline_tcp,tun_idle_inline_tcp_busy_refusals;
    unsigned tun_idle_busy_pct_last;
    struct {
        bool started,estimated,waiting,failed;
        unsigned pct_q8;
        uint64_t previous,total,busy;
    } tun_idle_busy; /* Owner-only counter ticks; no wall/protocol time rounding. */
    unsigned tun_idle_inline_batch,tun_idle_inline_left; /* Owner-only service/retry observation. */
    char tun_name[IFNAMSIZ];
    uint16_t mtu;
    size_t owned_count;
    /* Group metadata contains no packet reserve. */
    size_t tunnel_count;
    nc_linux_tunnel *extra_tunnels;
    const nc_settings *tunnel_settings[NC_LINUX_MAX_TUNNELS];
    uint64_t tunnel_unhandshaked_drops[NC_LINUX_MAX_TUNNELS];
    /* Bit id: tunnel id holds one packet (see multi_pending_len below). The
     * spare keeps the pre-group size here, so the N=1 hot offsets that follow
     * (the embedded tunnel) stay within ARM's immediate ranges unchanged. */
    size_t multi_held_mask;
    unsigned multi_admission_spare;
    uint8_t *multi_pending_ip;
    uint64_t multi_unknown_sources;
    unsigned multi_cursor;
    nc_linux_tunnel tunnel;
    /* The owner does every inline decrypt, regardless of the UDP socket.
     * Keep its shared 200 ms budget at the former N=1 offset. */
    nc_rx_idle_rate rx_decrypt_idle_rate;
    /* Cold route storage and large owner packet reserves follow the tunnel. */
    nc_owned_route routes[72];
    uint8_t ip[NC_LINUX_TUN_READ_MAX];
    /* Owner-only inline writer reserve. No packet allocation or stack jumbo. */
    uint8_t tun_vnet_write[sizeof(struct virtio_net_hdr)+NC_LINUX_WIRE_MAX];
    /* Cold group admission state. One held packet per tunnel (slot id at
     * id*NC_LINUX_TUN_READ_MAX): a full live tunnel holds only its own input.
     * Briefly preserve kernel backpressure for an uncontended burst. A
     * stalled hold must not hide the first packet of a different tunnel. */
    size_t multi_pending_len[NC_LINUX_MAX_TUNNELS];
    uint64_t multi_tun_seen[NC_LINUX_MAX_TUNNELS]; /* mono_ms+1 of the last TUN input; 0 never. */
    uint64_t multi_admission_drops[NC_LINUX_MAX_TUNNELS];
    uint64_t multi_hold_started_ms; /* Valid while multi_held_mask != 0. */
    /* Cold TUN RX GSO state kept at the tail to preserve hot N=1 ARM offsets. */
    bool tun_rx_gso;
    uint8_t *tun_rx_gso_buf;
    size_t tun_rx_gso_len,tun_rx_gso_off;
    uint16_t tun_rx_gso_ihl,tun_rx_gso_thl,tun_rx_gso_mss,tun_rx_gso_seg_idx;
    uint64_t tun_rx_gso_frames,tun_rx_gso_segments,tun_rx_gso_max_segments,tun_rx_csum_partial;
    bool cpu_encrypt3_set;
    unsigned cpu_encrypt3;
    int affinity_encrypt3_cpu;
    unsigned tun_writer_capacity;
    bool tun_writer_kick_coalesce,rx_decrypt_zero_copy;
    uint64_t rx_decrypt_zero_copy_swaps;
};
static inline nc_linux_tunnel *nc_linux_tunnel_at(nc_linux *io,size_t id) {
    return id==0 ? &io->tunnel : &io->extra_tunnels[id-1];
}
/* Owner-only, before releasing any engine, crypto provider or borrowed fd. */
bool nc_linux_workers_joined(nc_linux *io);
#ifdef NC_CPU_ATTRIBUTION_DIAG
/* Only a negative syscall's saved errno is admissible here. No errno changes,
 * syscall retries or aggregate io_error() counting. */
static inline void nc_cpu_returned_eintr(nc_linux *io,const nc_linux_tunnel *t,unsigned site,int error) {
    if (error!=EINTR || t->udp_rx_reader!=NC_UDP_RX_INLINE) return;
    uint64_t *count=&io->cpu_notes.returned_eintr[site];
    if (*count==UINT64_MAX) io->cpu_notes.saturated=true;
    else ++*count;
}
#endif
int nc_udp_rx_ring_poll_fd(nc_linux_tunnel *t);
int nc_udp_rx_ring_monitor_fd(nc_linux_tunnel *t);
void nc_udp_rx_ring_check(nc_linux *io,nc_linux_tunnel *t,short events);
void nc_udp_rx_ring_polled(nc_linux_tunnel *t);
void nc_udp_rx_ring_fail(nc_linux_tunnel *t,const char *stage,int error);
void nc_udp_rx_ring_report(nc_linux_tunnel *t);
bool nc_udp_buffered(nc_linux_tunnel *t);
bool nc_udp_retained(nc_linux_tunnel *t);
/* Owner-only observation: no datagram after the active lease
 * (including remaining GRO segments), and the receive source is drained.
 * With no lease, all retained datagrams count as backlog. Unknown is false.
 * Thread RX snapshots its arena under the mutex and polls UDP without waiting;
 * inline RX keeps its existing observation without an additional syscall. */
bool nc_udp_rx_idle(nc_linux_tunnel *t);
/* Owner-only, no syscalls/clocks: snapshot remaining logical datagrams below
 * budget after explicit EAGAIN (or the first kernel-owned ring frame).
 * No active lease is allowed. Thread RX snapshots under its arena mutex;
 * pending reservations, malformed metadata and unknown source state fail. */
bool nc_udp_rx_short_batch(nc_linux *io,nc_linux_tunnel *t,unsigned budget,unsigned *count);
/* Reuse the successful nc_clock_tick counter sample after wait/fast pass.
 * Before a real wait, sample CNTVCT once more; neither helper adds syscalls.
 * Missing calibration and counter faults keep the optional gate closed. */
void nc_tun_idle_busy_tick(nc_linux *io,const nc_clock_cache *cache);
void nc_tun_idle_busy_poll(nc_linux *io,nc_clock_cache *cache);
/* Reuse the loop's monotonic time, without reading a clock. Only read()/packet
 * ring paths poll SO_MEMINFO, at most once per 10 ms, and only with opt-in. */
void nc_tun_gso_drop_tick(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms);
void nc_tun_gso_drop_observe(nc_linux *io,nc_linux_tunnel *t,uint32_t drops);
uint64_t nc_tun_gso_drop_deadline(const nc_linux *io,const nc_linux_tunnel *t);
static inline bool nc_tun_idle_busy_enabled(const nc_linux *io) {
    return io->tun_writer_idle_busy || io->tun_writer_idle_busy_tcp || io->tun_writer_gso_busy;
}
static inline bool nc_tun_idle_busy_allowed(const nc_linux *io) {
    return !io->tun_writer_idle_busy || (io->tun_idle_busy.estimated && !io->tun_idle_busy.failed &&
        io->tun_idle_busy.pct_q8<io->tun_writer_idle_busy*256u);
}
static inline bool nc_tun_idle_busy_tcp_allowed(const nc_linux *io) {
    return !io->tun_writer_idle_busy_tcp || (io->tun_idle_busy.estimated && !io->tun_idle_busy.failed &&
        io->tun_idle_busy.pct_q8<io->tun_writer_idle_busy_tcp*256u);
}
void nc_udp_rx_initialize(nc_linux_tunnel *t);
nc_status nc_udp_reader_start(nc_linux *io,nc_linux_tunnel *t);
nc_status nc_udp_reader_stop(nc_linux_tunnel *t);
/* Opt-in diagnostic thread; cold startup acknowledges affinity and SCHED_IDLE.
 * Stop joins before publishing counters; a failed join retains ownership. */
int nc_diag_idle_burner_start(nc_linux *io);
int nc_diag_idle_burner_stop(nc_linux *io);
int nc_udp_reader_error(nc_linux_tunnel *t);
/* Explicit receive service may reopen a soft trailing observation. It never
 * admits while TUN output is retained or a fatal observation is deferred. */
void nc_udp_refill(nc_linux *io,nc_linux_tunnel *t);
/* Group owner services one receive batch, then consumes it without hidden
 * refills. The ordinary single-tunnel entry points retain their old policy. */
void nc_udp_refill_group(nc_linux *io,nc_linux_tunnel *t);
/* A lease pins the current logical datagram until release. A second borrow,
 * public receive, or refill cannot consume or move it. Release immediately
 * after synchronous engine receive, before TUN delivery or rebind. */
nc_status nc_udp_borrow(nc_linux *io,nc_linux_tunnel *t,nc_span *data,nc_endpoint *from,nc_udp_lease *lease);
nc_status nc_udp_borrow_prefilled(nc_linux *io,nc_linux_tunnel *t,nc_span *data,nc_endpoint *from,nc_udp_lease *lease);
/* Owner-only zero-copy swap handle for active mmsg lease (NULL if not swap-enabled). */
uint8_t **nc_udp_lease_buf_ptr(nc_linux_tunnel *t,const nc_udp_lease *lease);
nc_status nc_udp_release(nc_linux_tunnel *t,const nc_udp_lease *lease);
nc_status nc_nl_gateway(nc_linux *io, nc_ipaddr gateway, unsigned *index);
nc_status nc_nl_link(nc_linux *io);
nc_status nc_nl_route(nc_linux *io, const nc_owned_route *route, bool add);
nc_status nc_nl_egress_open(nc_linux *io, const nc_cidr *source);
void nc_nl_egress_close(nc_linux *io);
/* Optional final read only: no netlink exchange may follow on this socket. */
nc_tun_diagnostics nc_nl_tun_diagnostics(nc_linux *io);
nc_udp_diagnostics nc_linux_udp_diagnostics(nc_linux_tunnel *t);
/* Optional monotonic diagnostics: errno preserving, independent of protocol time.
 * One stamp/end pair surrounds a refill; no per-packet timing is needed. */
nc_udp_stamp nc_udp_diag_stamp(nc_linux_tunnel *t);
void nc_udp_diag_elapsed(nc_linux_tunnel *t,nc_udp_timing *timing,nc_udp_stamp start);
/* Actual refill boundaries exclude execution of both neighbouring refills. */
nc_udp_stamp nc_udp_diag_refill_begin(nc_linux_tunnel *t);
void nc_udp_diag_refill_end(nc_linux_tunnel *t,nc_udp_stamp start);
nc_udp_stamp nc_udp_diag_service_begin(nc_linux_tunnel *t);
void nc_udp_diag_service_end(nc_linux_tunnel *t,nc_udp_stamp start);
void nc_udp_diag_wait(nc_linux_tunnel *t);
void nc_udp_diag_stop(nc_linux_tunnel *t);
void nc_udp_diag_log(const nc_linux_tunnel *t);
void nc_linux_tun_packet_arm(nc_linux *io);
void nc_linux_tun_packet_check(nc_linux *io,short events);
int nc_linux_tun_packet_monitor(const nc_linux *io);
void nc_linux_pending_clear(nc_linux *io);
/* Owner modes also restore changed live worker masks before STOP/join.
 * Only the loop owner calls this; failed changes remain active for a retry. */
int nc_linux_affinity_restore(nc_linux *io);
void nc_linux_affinity_auto_check(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms);
void nc_linux_affinity_auto_disable(nc_linux *io,int error);
/* Authenticated plaintext lifecycle; observation never changes delivery. */
void nc_udp_flow_audit_accept(nc_linux_tunnel *t,nc_span ip);
void nc_udp_flow_audit_tun(nc_linux_tunnel *t,nc_span ip,nc_status status);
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
