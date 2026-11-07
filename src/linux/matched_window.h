#ifndef NC_MATCHED_WINDOW_H
#define NC_MATCHED_WINDOW_H

#include "nc/base.h"
#include <stdatomic.h>
#include <stdio.h>

#if defined(NC_MATCHED_WINDOW_DIAG) && NC_MATCHED_WINDOW_DIAG != 1
#error "NC_MATCHED_WINDOW_DIAG must be literal 1 or undefined"
#endif
#if defined(NC_MATCHED_WINDOW_DIAG) && (defined(NC_PIPELINE_PROFILE) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG))
#error "matched window and existing pipeline/CPU/syscall observers are exclusive"
#endif

enum {
    NC_MW_ROLE_PROBE_CAP=4096, NC_MW_CHECKPOINT_CAP=3200,
    NC_MW_CHECKPOINT_STRIDE=257, NC_MW_LEAF_STRIDE=1021,
    NC_MW_BINS=10, NC_MW_SLOTS=8, NC_MW_LEAF_CAP=80, NC_MW_EMPTY_CAP=16
};
#define NC_MW_DELAY_NS UINT64_C(5000000000)
#define NC_MW_LENGTH_NS UINT64_C(10000000000)
#define NC_MW_MAX_LATENESS_NS UINT64_C(100000000)
#define NC_MW_MAX_BRACKET_NS UINT64_C(5000000)

typedef enum {NC_MW_OWNER,NC_MW_WORKER} nc_mw_role_id;
typedef enum {NC_MW_ENGINE,NC_MW_ENQUEUE,NC_MW_NOTIFY,NC_MW_WRITE,NC_MW_RELEASE,NC_MW_WAIT,NC_MW_SITE_COUNT} nc_mw_site;
typedef enum {NC_MW_RESULT_OK,NC_MW_RESULT_AGAIN,NC_MW_RESULT_EINTR,NC_MW_RESULT_SHORT,NC_MW_RESULT_ERROR,NC_MW_OUTCOME_COUNT} nc_mw_outcome;
typedef enum {
    NC_MW_ACCEPTED,NC_MW_ENQUEUED,NC_MW_FULL,NC_MW_DELIVERED,NC_MW_FAILED,
    NC_MW_CANCELLED,NC_MW_KICK_CALLS,NC_MW_KICK_WRITES,NC_MW_READY_WRITES,
    NC_MW_ACK_CALLS,NC_MW_CONTROL_DRAINS,NC_MW_POLL_IDLE,NC_MW_POLL_WRITABLE,
    NC_MW_WRITE_OK,NC_MW_WRITE_EINTR,NC_MW_WRITE_AGAIN,NC_MW_WRITE_SHORT,NC_MW_WRITE_ERROR,
    NC_MW_EVENT_COUNT
} nc_mw_event;
typedef enum {NC_MW_OTHER,NC_MW_MATCHED,NC_MW_UNCERTAIN} nc_mw_match;
typedef enum {NC_MW_PRE,NC_MW_ACTIVE,NC_MW_CLOSED} nc_mw_phase;
enum {
    NC_MW_Q_FLOW=1u<<0,NC_MW_Q_CLOCK=1u<<1,NC_MW_Q_PROBE=1u<<2,
    NC_MW_Q_BUDGET=1u<<3,NC_MW_Q_LATE=1u<<4,NC_MW_Q_BRACKET=1u<<5,
    NC_MW_Q_TOKEN=1u<<6,NC_MW_Q_INCOMPLETE=1u<<7,
    NC_MW_Q_SATURATED=1u<<8,NC_MW_Q_COVERAGE=1u<<9
};
typedef struct {
    bool enabled;uint8_t remote[4],local[4],token[16];uint16_t server_port;
} nc_mw_config;
typedef struct {uint32_t epoch;nc_mw_match match;} nc_mw_tag;
typedef struct {
    nc_mw_config config;
    _Atomic uint32_t published; /* one-shot release/acquire; immutable64 below */
    uint64_t anchor_ns,start_ns,end_ns;
    uint16_t client_port;
    bool initialized;
} nc_mw_shared;
typedef struct {
    uint64_t wall_before,wall_after,cpu_ns,user_ns,system_ns;
    bool valid;
} nc_mw_edge;
typedef struct {
    uint64_t wall_before,wall_after,cpu_ns;
    nc_mw_tag tag;
    nc_mw_site site;nc_mw_outcome outcome;uint8_t bin;
    bool valid;
} nc_mw_sample;
typedef struct {
    uint64_t calls,outcomes[NC_MW_OUTCOME_COUNT],samples,cpu_ns,wall_ns;
    uint64_t sample_outcomes[NC_MW_OUTCOME_COUNT],cpu_outcomes[NC_MW_OUTCOME_COUNT];
    uint64_t failed,zero_cpu,not_reached,cross_edge;
    uint16_t bin_mask;
    bool usable,outcome_usable[NC_MW_OUTCOME_COUNT];
} nc_mw_metric;
typedef struct nc_mw_role {
    const nc_mw_shared *shared;
    nc_mw_role_id id;nc_mw_phase phase;
    bool begun,finished;
    uint32_t quality,serial,active_serial;
    uint64_t units,probe_calls,checkpoints,leaf_samples,empty_samples;
    uint64_t last_wall,nominal_resolution;
    uint64_t last_probe_wall,last_cpu,eligible_until,missed_slots,uncertain_activity;
    uint64_t next_eligible_unit;
    int last_slot;
    uint8_t armed_bin,armed_slot;
    nc_mw_site armed_site;
    bool synced,probe_stopped,done,armed,clock_seen,cpu_seen;
    uint64_t window[NC_MW_EVENT_COUNT],other[NC_MW_EVENT_COUNT];
    uint64_t uncertain[NC_MW_EVENT_COUNT],batch[NC_MW_EVENT_COUNT];
    uint64_t batch_other[NC_MW_EVENT_COUNT],uncertain_other[NC_MW_EVENT_COUNT];
    uint64_t pre[NC_MW_EVENT_COUNT],post[NC_MW_EVENT_COUNT];
    uint64_t bins[NC_MW_BINS+2];
    nc_mw_edge edges[2];
    nc_mw_metric metrics[NC_MW_SITE_COUNT];
    nc_mw_sample samples[NC_MW_LEAF_CAP],empty[NC_MW_EMPTY_CAP];
    uint16_t seen_slots[NC_MW_BINS];
    uint16_t empty_bins;
} nc_mw_role;
typedef struct {
    nc_mw_role *owner;uint32_t serial;nc_mw_site site;
    nc_mw_tag tag;uint64_t wall_before,cpu_before;
    uint8_t bin,slot;bool selected,before_ok;
} nc_mw_token;

_Static_assert(sizeof(uint32_t)==4,"32-bit publication word");
_Static_assert(sizeof(nc_mw_shared)+2*sizeof(nc_mw_role)+64*sizeof(nc_mw_tag)<=32768,
               "bounded matched-window observer storage");

/* All storage is zero-initialized before first use. shared is initialized once
 * by owner, roles begin in their own threads. Each role64 is exclusively owned
 * until successful join. No API may reset/reuse a published window. Probe
 * failures affect diagnostic quality, never packet decisions. Preserve errno. */
#ifdef NC_MATCHED_WINDOW_DIAG
bool nc_mw_init(nc_mw_shared *,const nc_mw_config *);
bool nc_mw_role_begin(nc_mw_role *,const nc_mw_shared *,nc_mw_role_id);
nc_mw_tag nc_mw_accept(nc_mw_shared *,nc_mw_role *,nc_span);
void nc_mw_step(nc_mw_shared *,nc_mw_role *);
nc_mw_token nc_mw_enter(nc_mw_role *,nc_mw_site,nc_mw_tag);
void nc_mw_leave(nc_mw_role *,nc_mw_token,nc_mw_outcome);
void nc_mw_count(nc_mw_role *,nc_mw_event,nc_mw_tag,uint64_t);
void nc_mw_finish(nc_mw_role *);
void nc_mw_report(FILE *,const nc_mw_shared *,const nc_mw_role *,const nc_mw_role *);
#else
/* Compile-OFF hooks do not inspect any pointed-to storage. */
static inline bool nc_mw_init(nc_mw_shared *s,const nc_mw_config *c) {(void)s;(void)c;return false;}
static inline bool nc_mw_role_begin(nc_mw_role *r,const nc_mw_shared *s,nc_mw_role_id id) {(void)r;(void)s;(void)id;return false;}
static inline nc_mw_tag nc_mw_accept(nc_mw_shared *s,nc_mw_role *r,nc_span p) {(void)s;(void)r;(void)p;return (nc_mw_tag){0};}
static inline void nc_mw_step(nc_mw_shared *s,nc_mw_role *r) {(void)s;(void)r;}
static inline nc_mw_token nc_mw_enter(nc_mw_role *r,nc_mw_site site,nc_mw_tag tag) {(void)r;(void)site;(void)tag;return (nc_mw_token){0};}
static inline void nc_mw_leave(nc_mw_role *r,nc_mw_token t,nc_mw_outcome o) {(void)r;(void)t;(void)o;}
static inline void nc_mw_count(nc_mw_role *r,nc_mw_event e,nc_mw_tag t,uint64_t n) {(void)r;(void)e;(void)t;(void)n;}
static inline void nc_mw_finish(nc_mw_role *r) {(void)r;}
static inline void nc_mw_report(FILE *f,const nc_mw_shared *s,const nc_mw_role *a,const nc_mw_role *b) {(void)f;(void)s;(void)a;(void)b;}
#endif
#endif
