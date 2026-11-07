#ifndef NC_SYSCALL_ATTRIBUTION_CONTRACT_H
#define NC_SYSCALL_ATTRIBUTION_CONTRACT_H
#include "nc/base.h"
#include <stdint.h>

#if defined(NC_SYSCALL_ATTRIBUTION_DIAG) && defined(NC_CPU_ATTRIBUTION_DIAG)
#error "syscall and PC attribution diagnostics are mutually exclusive"
#endif

#define NC_SYSCALL_DIAG_SCHEMA 1u
#define NC_SYSCALL_DIAG_STRIDE 257u
#define NC_SYSCALL_DIAG_BINS 6u
#define NC_SYSCALL_DIAG_STORE_LIMIT 16384u
#define NC_SYSCALL_DIAG_JSON_LIMIT 65536u

/* Five real source sites, six channels. POLL is split by actual timeout. */
typedef enum {
    NC_SYSCALL_UDP_RECV=0, NC_SYSCALL_TUN_WRITE, NC_SYSCALL_TUN_READ,
    NC_SYSCALL_POLL_ZERO, NC_SYSCALL_POLL_WAIT, NC_SYSCALL_UDP_SEND,
    NC_SYSCALL_SITE_COUNT
} nc_syscall_site;
typedef struct { uint64_t serial; uint32_t site, flags; } nc_syscall_token;

/* Inclusive raw brackets. Bins use <=1000,10000,100000,1000000,10000000 ns,
 * then >10000000 ns. No adjusted totals, percentiles or per-call records. */
typedef struct {
    uint64_t attempts, valid, failed, zero_cpu, zero_wall;
    uint64_t cpu_sum_ns, cpu_max_ns, wall_sum_ns, wall_max_ns;
    uint64_t user_sum_ns, user_max_ns, system_sum_ns, system_max_ns;
    uint64_t cpu_bins[NC_SYSCALL_DIAG_BINS], wall_bins[NC_SYSCALL_DIAG_BINS];
} nc_syscall_bracket;
typedef struct {
    uint64_t pair_attempts, pair_valid, pair_failed, real_first, noop_first;
    nc_syscall_bracket real, noop;
} nc_syscall_sample_bucket;
typedef struct {
    uint64_t calls, positive, zero, negative;
    uint64_t negative_eintr, negative_eagain, negative_other;
    nc_syscall_sample_bucket cold, steady;
} nc_syscall_channel;
typedef struct {
    uint32_t schema, stride;
    bool begun, finished, lifetime_wall_valid, thread_usage_valid, saturated;
    uint64_t begin_mono_ns, end_mono_ns;
    uint64_t thread_user_ns, thread_system_ns;
    uint64_t invalid_site, nested_entry, invalid_token, probe_failures;
    uint64_t invalid_delta, counter_saturations;
    nc_syscall_channel channels[NC_SYSCALL_SITE_COUNT];
} nc_syscall_report;
_Static_assert(sizeof(nc_syscall_report)<=NC_SYSCALL_DIAG_STORE_LIMIT,
               "bounded syscall diagnostic snapshot required");

/* One inline main owner; no allocation/locks/files/logging/RNG in this API.
 * Cold: first real call per channel. Steady: every257th subsequent real call,
 * bounded downcounter1..257; unsampled enter/leave perform no probe calls.
 * Each selected pair alternates real/noop order by its channel sample ordinal.
 * Negative return alone selects errno buckets; EWOULDBLOCK alias never doubles.
 * Counters saturate. Invalid/nested/stale/probe failures affect diagnostic
 * availability only. begin/finish preserve errno, including failure paths.
 * Caller saves errno before enter, restores immediately before the sole real
 * syscall, then saves exact return+errno before any other call, invokes leave,
 * restores saved errno, and only then takes original provider/status branches.
 * int64_t preserves Linux ssize_t/int; successful saved errno is never zeroed.
 * Serializer binds source/build/run separately; this report has no pointers,
 * payload, config, PC, affinity or signal state. */
nc_status nc_syscall_diag_begin(void);
nc_syscall_token nc_syscall_diag_enter(nc_syscall_site site);
void nc_syscall_diag_leave(nc_syscall_token token,int64_t real_return,int saved_errno);
nc_status nc_syscall_diag_finish(nc_syscall_report *report);
#endif
