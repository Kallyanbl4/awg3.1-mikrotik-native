/* Diagnostic-only API contract; no implementation/runtime authority. */
#ifndef NC_CPU_ATTRIBUTION_CONTRACT_H
#define NC_CPU_ATTRIBUTION_CONTRACT_H
#include "nc/base.h"
#include <sys/types.h>
enum { NC_CPU_PC_CAP=16384, NC_CPU_CHECKPOINT_CAP=160,
       NC_CPU_PROC_CAP=65536, NC_CPU_REPORT_CAP=1048576, NC_CPU_HZ=100 };
typedef struct { uint32_t pc, cpsr; } nc_cpu_pc;
typedef struct { bool available; int error; uint64_t user_us,system_us,nvcsw,nivcsw; } nc_cpu_usage;
typedef struct { bool available,truncated; int error; uint32_t bytes; unsigned char raw[NC_CPU_PROC_CAP]; } nc_cpu_proc;
typedef struct {
    uint64_t before_ns,after_ns,generation;
    int fd; nc_endpoint local,peer; bool peer_available;
    bool incoming_cpu_available,executing_cpu_available,cookie_available;
    int incoming_cpu,incoming_cpu_error,executing_cpu,executing_cpu_error,cookie_error;
    uint64_t cookie;
    nc_cpu_usage process,thread;
    uint32_t sample_index;
} nc_cpu_checkpoint;
typedef struct {
    uint32_t schema,hertz,capacity,sample_count,checkpoint_count,signals_received;
    bool overflow,checkpoint_overflow,pc_supported;
    bool handler_restored,timer_restored,mask_restored,pending_at_entry,pending_at_exit;
    pid_t pid,tid; uint64_t begin_ns,end_ns;
    nc_cpu_usage process[2],thread[2];
    /* interrupts before/after, softirqs before/after; never inferred zeros. */
    nc_cpu_proc proc[4];
    nc_cpu_pc samples[NC_CPU_PC_CAP];
    nc_cpu_checkpoint checkpoints[NC_CPU_CHECKPOINT_CAP];
} nc_cpu_diag_report;
/* Sole process-local instance. Foreign handler/timer/pending => NC_AGAIN,
 * before mutation. start/finish own only SIGPROF/ITIMER_PROF. */
nc_status nc_cpu_diag_start(void);
/* Normal-context only; live own IPv4 UDP descriptor, source-observed generation
 * and authenticated/current peer or NULL (unavailable). No send/connect/bind. */
nc_status nc_cpu_diag_checkpoint(int fd,uint64_t generation,const nc_endpoint *peer);
/* NC_OK means collector stopped and kernel state restored, not quality/PASS.
 * Samples/row overflows and optional proc errors remain explicit in report. */
nc_status nc_cpu_diag_finish(nc_cpu_diag_report *report);
#ifdef NC_CPU_DIAG_TEST
/* Test-only access to the SAME bounded store used by ARM signal handler.
 * Caller blocks SIGPROF. Returns inserted slot, or -1 outside active/full.
 * Never exported in live diagnostic ELF. No reset/fake kernel observations. */
int nc_cpu_diag_test_record(uint32_t pc,uint32_t cpsr);
#endif
#endif
