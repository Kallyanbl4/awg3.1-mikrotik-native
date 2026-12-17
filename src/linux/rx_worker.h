#ifndef NC_RX_WORKER_H
#define NC_RX_WORKER_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "affinity.h"

typedef struct nc_rx_worker nc_rx_worker;
/* Predicates, reserve and publish execute with the worker mutex held. They
 * must not lock it, block, inspect engine/TUN state, or allocate packet storage.
 * reserve claims one bounded batch of free arena windows invisible to the
 * consumer; false means that no receive/publication should follow.
 * receive executes WITHOUT the mutex. It may only access its private reserve,
 * including the reserved windows and their unpublished metadata. It performs
 * bounded nonblocking syscalls and saves their results, never shared counters.
 * publish always follows receive under the mutex, releasing every reservation.
 * cancel=true discards the reserved batch before stop/join can finish.
 * publish: >0 admitted records, 0 soft no-data, -1 fatal with errno set.
 * has_records excludes soft trailing AGAIN; has_capacity ignores active lease.
 * The admission predicate must be identical to reserve's allocation rule. */
typedef struct {
    bool (*has_records)(void *owner);
    bool (*has_capacity)(void *owner);
    bool (*reserve)(void *owner);
    void (*receive)(void *owner);
    int (*publish)(void *owner,bool cancel);
    /* Optional lifetime counter, mutated only after acquiring the mutex. */
    uint64_t *lock_waits;
} nc_rx_worker_ops;

/* Return 0 or -1 with errno, including pthread error codes. Main owns lifecycle.
 * Create before run, start after blocking SIGTERM/SIGINT in main. Never restore
 * that mask, swap/close udp, cancel/clear arena, or free owner before join. */
int nc_rx_worker_create(void *owner,nc_rx_worker_ops ops,nc_rx_worker **out);
/* Optional main-owner configuration before start or after successful join.
 * CPU is 0..63; caller validates availability before network changes. Without
 * this call the worker inherits affinity. Without either setter startup
 * follows the old path.
 * When configured, start waits for in-worker application before succeeding;
 * failure joins the new worker, unless a join error retains live ownership. */
int nc_rx_worker_set_cpu(nc_rx_worker *w,unsigned cpu);
/* Internal fallback only, no CLI role: restore the owner's initial nice on
 * every start/rebind. Accepts the full Linux range, -20..19. */
int nc_rx_worker_set_nice(nc_rx_worker *w,int value);
/* Applied by the reader itself on every start, including rebind. */
int nc_rx_worker_set_sched_idle(nc_rx_worker *w);
int nc_rx_worker_start(nc_rx_worker *w,int udp,uint64_t generation);
int nc_rx_worker_stop(nc_rx_worker *w);
#ifdef NC_TESTING
/* Deterministic syscall fixtures may finish an open receive after stop starts. */
bool nc_rx_worker_stopping(const nc_rx_worker *w);
#endif
bool nc_rx_worker_joined(const nc_rx_worker *w);
/* Lifetime CPU totals, readable only after join; no live shared counter. */
int nc_rx_worker_cpu(const nc_rx_worker *w,nc_thread_cpu *out);
int nc_rx_worker_destroy(nc_rx_worker *w);
int nc_rx_worker_ready_fd(const nc_rx_worker *w);
size_t nc_rx_worker_control_size(void);
size_t nc_rx_worker_stack_size(const nc_rx_worker *w);
size_t nc_rx_worker_guard_size(const nc_rx_worker *w);

/* Shared RX metadata/counters live under this mutex, including direct snapshot
 * readers. A borrowed span can be read outside it because its lease pins the
 * whole retained record. No mutex across receive syscalls, crypto, TUN/TX,
 * poll, stop or join. Contended acquisitions saturate ops.lock_waits. */
void nc_rx_worker_lock(nc_rx_worker *w);
void nc_rx_worker_unlock(nc_rx_worker *w);
bool nc_rx_worker_capacity_locked(nc_rx_worker *w);
int nc_rx_worker_error_locked(const nc_rx_worker *w);
/* Call after acquire/drop/release, with capacity sampled BEFORE mutation.
 * Synchronizes level ready token, wakes only no-capacity -> capacity. */
void nc_rx_worker_changed_locked(nc_rx_worker *w,bool had_capacity);
/* Sticky first fatal, e.g. serial exhaustion in consumer; same ready policy. */
void nc_rx_worker_fail_locked(nc_rx_worker *w,int error);
#endif
