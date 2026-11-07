#ifndef NC_PIPELINE_PROFILE_H
#define NC_PIPELINE_PROFILE_H
#ifndef NC_PIPELINE_PROFILE_COLD_ONLY
#define NC_PIPELINE_PROFILE_COLD_ONLY 0
#endif
#if NC_PIPELINE_PROFILE_COLD_ONLY != 0 && NC_PIPELINE_PROFILE_COLD_ONLY != 1
#error "NC_PIPELINE_PROFILE_COLD_ONLY must be 0 or 1"
#endif
#if NC_PIPELINE_PROFILE_COLD_ONLY && !defined(NC_PIPELINE_PROFILE)
#error "cold-only profiling requires NC_PIPELINE_PROFILE"
#endif
#if defined(NC_PIPELINE_PROFILE) && (defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG))
#error "pipeline, PC and syscall diagnostics are mutually exclusive"
#endif
#ifdef NC_PIPELINE_PROFILE
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define NC_PIPELINE_STRIDE 257u
/* Real source boundaries, never overlapping in one context. ENGINE remains
 * reserved for old reports; current hooks split out the measured leaf work. */
typedef enum {
    NC_PIPELINE_POLL,NC_PIPELINE_RECEIVE,NC_PIPELINE_ENGINE,
    NC_PIPELINE_TUN_READ,NC_PIPELINE_TUN_WRITE,NC_PIPELINE_SEND,
    NC_PIPELINE_ENQUEUE,NC_PIPELINE_WORKER_WRITE,
    NC_PIPELINE_WAIT_IDLE,NC_PIPELINE_WAIT_WRITABLE,
    NC_PIPELINE_TRANSPORT_ENCRYPT,NC_PIPELINE_TRANSPORT_DECRYPT,
    NC_PIPELINE_ENGINE_DECODE,NC_PIPELINE_ENGINE_ENCODE,NC_PIPELINE_IP_VALIDATE,
    NC_PIPELINE_SENDER_SEND,NC_PIPELINE_STAGE_COUNT
} nc_pipeline_site;
typedef enum {
    NC_PIPELINE_ENQUEUED_BYTES,NC_PIPELINE_KICK_CALLS,NC_PIPELINE_KICK_WRITES,
    NC_PIPELINE_READY_WRITES,NC_PIPELINE_ACK_CALLS,
    NC_PIPELINE_UDP_RX_PACKETS,NC_PIPELINE_TUN_READ_PACKETS,
    NC_PIPELINE_UDP_SENT_PACKETS,NC_PIPELINE_TUN_WRITTEN_PACKETS,
    NC_PIPELINE_ENQUEUED_PACKETS,NC_PIPELINE_COUNTER_COUNT
} nc_pipeline_counter;
typedef struct {uint64_t wall,user,system;bool wall_ok,cpu_ok;} nc_pipeline_stamp;
typedef struct {
    uint64_t calls,samples,failed,zero_cpu;
    uint64_t wall_ns,max_wall_ns,user_ns,system_ns,cpu_ns,max_cpu_ns;
} nc_pipeline_metric;
typedef struct {
    nc_pipeline_stamp begin,end;
    nc_pipeline_metric stages[NC_PIPELINE_STAGE_COUNT],first[NC_PIPELINE_STAGE_COUNT],queue,queue_first;
    uint64_t counters[NC_PIPELINE_COUNTER_COUNT];
    uint64_t serial,active_serial,probe_failures,invalid;
    uint16_t until[NC_PIPELINE_STAGE_COUNT],queue_until;
    bool seen[NC_PIPELINE_STAGE_COUNT],queue_seen,begun,finished,saturated;
} nc_pipeline_profile;
typedef struct {const void *owner;uint64_t serial;nc_pipeline_site site;bool selected,first;nc_pipeline_stamp before;} nc_pipeline_token;
/* Fixed slot metadata: producer writes before tail release, consumer reads
 * after tail acquire and clears before head release. Never read live by main. */
typedef struct {uint64_t wall;bool selected,valid,first;} nc_pipeline_queue_stamp;
_Static_assert(3*sizeof(nc_pipeline_profile)+64*sizeof(nc_pipeline_queue_stamp)<=16384,
               "bounded owner/worker pipeline store");
/* A context belongs exclusively to one thread until joined. No allocation,
 * locks, signals, affinity, files or logs in measurement calls. Every API
 * preserves errno; failed probes only mark diagnostic quality. Raw brackets
 * include observer costs; RUSAGE_THREAD can yield valid zero CPU deltas. */
void nc_pipeline_begin(nc_pipeline_profile *p);
void nc_pipeline_finish(nc_pipeline_profile *p);
#if NC_PIPELINE_PROFILE_COLD_ONLY
/* Packet-path hooks do not inspect pointed-to storage or call any probes. */
static inline nc_pipeline_profile *nc_pipeline_bind(nc_pipeline_profile *p) {
    (void)p;return NULL;
}
static inline nc_pipeline_profile *nc_pipeline_current(void) { return NULL; }
static inline nc_pipeline_token nc_pipeline_enter(nc_pipeline_profile *p,nc_pipeline_site site) {
    (void)p;(void)site;return (nc_pipeline_token){0};
}
static inline void nc_pipeline_leave(nc_pipeline_profile *p,nc_pipeline_token token) {
    (void)p;(void)token;
}
static inline void nc_pipeline_count(nc_pipeline_profile *p,nc_pipeline_counter counter,uint64_t amount) {
    (void)p;(void)counter;(void)amount;
}
static inline void nc_pipeline_queue_publish(nc_pipeline_profile *p,nc_pipeline_queue_stamp *stamp) {
    (void)p;(void)stamp;
}
static inline void nc_pipeline_queue_first_write(nc_pipeline_profile *p,nc_pipeline_queue_stamp *stamp) {
    (void)p;(void)stamp;
}
#else
/* Bind only for the duration of an owner engine call. TLS avoids a global
 * collector and leaves independent engine/test threads unobserved. Restore
 * the returned pointer on every call boundary; this API preserves errno. */
nc_pipeline_profile *nc_pipeline_bind(nc_pipeline_profile *p);
nc_pipeline_profile *nc_pipeline_current(void);
nc_pipeline_token nc_pipeline_enter(nc_pipeline_profile *p,nc_pipeline_site site);
void nc_pipeline_leave(nc_pipeline_profile *p,nc_pipeline_token token);
void nc_pipeline_count(nc_pipeline_profile *p,nc_pipeline_counter counter,uint64_t amount);
void nc_pipeline_queue_publish(nc_pipeline_profile *producer,nc_pipeline_queue_stamp *stamp);
void nc_pipeline_queue_first_write(nc_pipeline_profile *worker,nc_pipeline_queue_stamp *stamp);
#endif
/* Cold, owner-only after all relevant joins. No payload/keys/addresses. */
void nc_pipeline_report(FILE *stream,const char *role,const nc_pipeline_profile *p);
#endif
#endif
