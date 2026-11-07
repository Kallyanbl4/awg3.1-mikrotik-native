#ifndef NC_STARTUP_TRACE_H
#define NC_STARTUP_TRACE_H
#ifdef NC_STARTUP_TRACE
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
#error "startup trace cannot use the legacy singleton CPU/syscall collectors"
#endif
#include "nc/base.h"
#include <stdio.h>
/* One CLI/engine/loop owner. Worker threads never read or write this context.
 * No allocation, overwrite, addresses, keys or payload. Not a benchmark. */
typedef enum {
    NC_STARTUP_ROUTES_READY=1,NC_STARTUP_LOOP_READY,NC_STARTUP_TUN_READ,
    NC_STARTUP_ENQUEUE,NC_STARTUP_TRANSPORT_TX,NC_STARTUP_AUTH_IP,
    NC_STARTUP_TUN_WRITE,NC_STARTUP_INIT_TX,NC_STARTUP_RESPONSE_TX,
    NC_STARTUP_SESSION,NC_STARTUP_QUEUE_FLUSH
} nc_startup_stage;
typedef struct {uint32_t len;uint16_t id,seq;uint8_t type;} nc_startup_identity;
typedef struct {
    uint64_t mono_ns;
    uint32_t len;
    int32_t status;
    uint32_t queued;
    uint16_t id,seq;
    uint8_t type,stage;
    uint16_t reserved;
    uint32_t detail;
} nc_startup_trace_row;
_Static_assert(sizeof(nc_startup_trace_row)==32,"startup row is exactly32 bytes");
typedef struct {
    nc_startup_trace_row rows[128];
    uint64_t begin_ns,last_ns;
    uint32_t count,probe_errors;
    bool begun,finished,expired,overflow;
} nc_startup_trace;
_Static_assert(sizeof(nc_startup_trace)<=4224,"bounded startup trace context");
/* Structural IPv4 echo classifier: complete, unfragmented packet, IHL/options
 * respected. It never retains packet bytes and does not authenticate input. */
bool nc_startup_classify(nc_span ip,nc_startup_identity *out);
/* Every API preserves errno, including failed probes and cold stdio output. */
void nc_startup_trace_begin(nc_startup_trace *trace);
void nc_startup_trace_event(nc_startup_trace *trace,nc_startup_stage stage,int status,size_t queued);
void nc_startup_trace_packet(nc_startup_trace *trace,nc_startup_stage stage,nc_span ip,int status,size_t queued);
/* Caller supplies actual STOP/join result. False never closes/reports live data. */
bool nc_startup_trace_finish(nc_startup_trace *trace,bool stopped_and_joined);
bool nc_startup_trace_report(FILE *stream,const nc_startup_trace *trace);
struct nc_engine;
struct nc_linux;
void nc_startup_trace_attach_linux(struct nc_linux *io,nc_startup_trace *trace);
void nc_startup_trace_attach(struct nc_engine *engine,nc_startup_trace *trace);
#endif
#endif
