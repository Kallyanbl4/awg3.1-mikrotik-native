/* Explicit-site, normal-context diagnostic observer; no packet ownership. */
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
#include "syscall_attribution_contract.h"
#include <errno.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

enum { TOKEN_VALID=1u,TOKEN_SAMPLE=2u,TOKEN_COLD=4u,TOKEN_REAL_FIRST=8u };
typedef struct { uint64_t user,system,wall; bool usage_ok,wall_ok; } snapshot;
typedef struct {
    nc_syscall_token token; snapshot before;
    bool noop_valid;
} pending_call;
static nc_syscall_report report_state={.schema=NC_SYSCALL_DIAG_SCHEMA,.stride=NC_SYSCALL_DIAG_STRIDE};
static snapshot lifetime_begin;
static pending_call pending;
static bool collecting,in_call,api_busy,seen[NC_SYSCALL_SITE_COUNT],next_noop[NC_SYSCALL_SITE_COUNT];
static uint16_t until[NC_SYSCALL_SITE_COUNT];
/* Persistent identity prevents a token from a previous begin matching a new one. */
static uint64_t serial;
_Static_assert(sizeof(report_state)+sizeof(lifetime_begin)+sizeof(pending)+sizeof(seen)+sizeof(next_noop)+sizeof(until)+sizeof(serial)+3*sizeof(bool)<=NC_SYSCALL_DIAG_STORE_LIMIT,"bounded total observer state");

static void add_counter(uint64_t *value,uint64_t amount) {
    if (amount>UINT64_MAX-*value) {
        *value=UINT64_MAX;report_state.saturated=true;
        if (report_state.counter_saturations<UINT64_MAX) ++report_state.counter_saturations;
    } else *value+=amount;
}
static bool timeval_ns(const struct timeval *time,uint64_t *out) {
    if (time->tv_sec<0 || time->tv_usec<0 || time->tv_usec>=1000000) return false;
    uint64_t fraction=(uint64_t)time->tv_usec*1000;
    if ((uint64_t)time->tv_sec>(UINT64_MAX-fraction)/1000000000) return false;
    *out=(uint64_t)time->tv_sec*1000000000+fraction;return true;
}
static bool usage(snapshot *out) {
    struct rusage value;
    if (getrusage(RUSAGE_THREAD,&value)!=0) { add_counter(&report_state.probe_failures,1);return false; }
    if (!timeval_ns(&value.ru_utime,&out->user)||!timeval_ns(&value.ru_stime,&out->system)) {
        add_counter(&report_state.invalid_delta,1);return false;
    }
    return true;
}
static bool clock_value(snapshot *out) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC,&value)!=0) { add_counter(&report_state.probe_failures,1);return false; }
    if (value.tv_sec<0 || value.tv_nsec<0 || value.tv_nsec>=1000000000L ||
        (uint64_t)value.tv_sec>(UINT64_MAX-(uint64_t)value.tv_nsec)/1000000000) {
        add_counter(&report_state.invalid_delta,1);return false;
    }
    out->wall=(uint64_t)value.tv_sec*1000000000+(uint64_t)value.tv_nsec;return true;
}
static snapshot before_probe(void) {
    snapshot out={0};out.usage_ok=usage(&out);out.wall_ok=clock_value(&out);return out;
}
static snapshot after_probe(void) {
    snapshot out={0};out.wall_ok=clock_value(&out);out.usage_ok=usage(&out);return out;
}
static unsigned bin(uint64_t value) {
    static const uint64_t limits[NC_SYSCALL_DIAG_BINS-1]={1000,10000,100000,1000000,10000000};
    unsigned index=0;while(index<NC_SYSCALL_DIAG_BINS-1 && value>limits[index]) ++index;return index;
}
static void maximum(uint64_t *value,uint64_t sample) { if (sample>*value) *value=sample; }
static bool record_bracket(nc_syscall_bracket *out,snapshot begin,snapshot end) {
    add_counter(&out->attempts,1);
    if (!begin.usage_ok||!begin.wall_ok||!end.usage_ok||!end.wall_ok) { add_counter(&out->failed,1);return false; }
    if (end.user<begin.user||end.system<begin.system||end.wall<begin.wall) {
        add_counter(&report_state.invalid_delta,1);add_counter(&out->failed,1);return false;
    }
    uint64_t user=end.user-begin.user,system=end.system-begin.system,wall=end.wall-begin.wall;
    if (system>UINT64_MAX-user) { add_counter(&report_state.invalid_delta,1);add_counter(&out->failed,1);return false; }
    uint64_t cpu=user+system;add_counter(&out->valid,1);
    if (!cpu) add_counter(&out->zero_cpu,1);
    if (!wall) add_counter(&out->zero_wall,1);
    add_counter(&out->user_sum_ns,user);maximum(&out->user_max_ns,user);
    add_counter(&out->system_sum_ns,system);maximum(&out->system_max_ns,system);
    add_counter(&out->cpu_sum_ns,cpu);maximum(&out->cpu_max_ns,cpu);
    add_counter(&out->wall_sum_ns,wall);maximum(&out->wall_max_ns,wall);
    add_counter(&out->cpu_bins[bin(cpu)],1);add_counter(&out->wall_bins[bin(wall)],1);return true;
}
static bool noop(nc_syscall_bracket *out) {
    snapshot begin=before_probe();
    __asm__ __volatile__("" ::: "memory");
    snapshot end=after_probe();return record_bracket(out,begin,end);
}
static nc_syscall_sample_bucket *bucket(nc_syscall_token token) {
    nc_syscall_channel *channel=&report_state.channels[token.site];
    return token.flags&TOKEN_COLD ? &channel->cold : &channel->steady;
}
nc_status nc_syscall_diag_begin(void) {
    int saved=errno;
    if (collecting||api_busy) { add_counter(&report_state.nested_entry,1);errno=saved;return NC_AGAIN; }
    api_busy=true;memset(&report_state,0,sizeof report_state);memset(&pending,0,sizeof pending);
    memset(seen,0,sizeof seen);memset(next_noop,0,sizeof next_noop);
    for (unsigned i=0;i<NC_SYSCALL_SITE_COUNT;++i) until[i]=NC_SYSCALL_DIAG_STRIDE;
    report_state.schema=NC_SYSCALL_DIAG_SCHEMA;report_state.stride=NC_SYSCALL_DIAG_STRIDE;
    report_state.begun=true;collecting=true;in_call=false;lifetime_begin=before_probe();
    if (lifetime_begin.wall_ok) report_state.begin_mono_ns=lifetime_begin.wall;
    api_busy=false;errno=saved;return lifetime_begin.usage_ok&&lifetime_begin.wall_ok ? NC_OK : NC_SYS;
}
nc_syscall_token nc_syscall_diag_enter(nc_syscall_site site) {
    int saved=errno;nc_syscall_token token={0};
    if (!collecting) { errno=saved;return token; }
    if ((unsigned)site>=NC_SYSCALL_SITE_COUNT) { add_counter(&report_state.invalid_site,1);errno=saved;return token; }
    if (in_call||api_busy) { add_counter(&report_state.nested_entry,1);errno=saved;return token; }
    if (serial==UINT64_MAX) { report_state.saturated=true;add_counter(&report_state.counter_saturations,1);add_counter(&report_state.invalid_token,1);errno=saved;return token; }
    token=(nc_syscall_token){++serial,(uint32_t)site,TOKEN_VALID};
    nc_syscall_channel *channel=&report_state.channels[site];add_counter(&channel->calls,1);
    bool cold=!seen[site],sample=cold;
    if (cold) seen[site]=true;
    else if (--until[site]==0) { sample=true;until[site]=NC_SYSCALL_DIAG_STRIDE; }
    pending=(pending_call){0};in_call=true;
    if (sample) {
        api_busy=true;
        token.flags|=TOKEN_SAMPLE;if (cold) token.flags|=TOKEN_COLD;
        if (!next_noop[site]) token.flags|=TOKEN_REAL_FIRST;
        next_noop[site]=!next_noop[site];pending.token=token;
        nc_syscall_sample_bucket *out=bucket(token);add_counter(&out->pair_attempts,1);
        if (token.flags&TOKEN_REAL_FIRST) add_counter(&out->real_first,1);
        else { add_counter(&out->noop_first,1);pending.noop_valid=noop(&out->noop); }
        pending.before=before_probe();
    }
    pending.token=token;api_busy=false;errno=saved;return token;
}
void nc_syscall_diag_leave(nc_syscall_token token,int64_t real_return,int saved_errno) {
    if (collecting&&api_busy) { add_counter(&report_state.nested_entry,1);errno=saved_errno;return; }
    if (!collecting||api_busy||!in_call||token.serial!=pending.token.serial||token.site!=pending.token.site||token.flags!=pending.token.flags||!(token.flags&TOKEN_VALID)) {
        if (collecting) add_counter(&report_state.invalid_token,1);
        errno=saved_errno;return;
    }
    nc_syscall_channel *channel=&report_state.channels[token.site];
    if (real_return>0) add_counter(&channel->positive,1);
    else if (!real_return) add_counter(&channel->zero,1);
    else {
        add_counter(&channel->negative,1);
        if (saved_errno==EINTR) add_counter(&channel->negative_eintr,1);
        else if (saved_errno==EAGAIN||saved_errno==EWOULDBLOCK) add_counter(&channel->negative_eagain,1);
        else add_counter(&channel->negative_other,1);
    }
    if (token.flags&TOKEN_SAMPLE) {
        api_busy=true;
        nc_syscall_sample_bucket *out=bucket(token);snapshot end=after_probe();
        bool real_valid=record_bracket(&out->real,pending.before,end);
        bool noop_valid=token.flags&TOKEN_REAL_FIRST ? noop(&out->noop) : pending.noop_valid;
        add_counter(real_valid&&noop_valid ? &out->pair_valid : &out->pair_failed,1);
        api_busy=false;
    }
    in_call=false;pending=(pending_call){0};errno=saved_errno;
}
nc_status nc_syscall_diag_finish(nc_syscall_report *report) {
    int saved=errno;
    if (!report) { if(collecting)add_counter(&report_state.invalid_token,1);errno=saved;return NC_INVALID; }
    if (api_busy) { add_counter(&report_state.nested_entry,1);memcpy(report,&report_state,sizeof *report);errno=saved;return NC_AGAIN; }
    if (!collecting) { memcpy(report,&report_state,sizeof *report);errno=saved;return NC_AGAIN; }
    api_busy=true;collecting=false;
    if (in_call) {
        add_counter(&report_state.invalid_token,1);
        if (pending.token.flags&TOKEN_SAMPLE) {
            nc_syscall_sample_bucket *out=bucket(pending.token);add_counter(&out->pair_failed,1);
            add_counter(&out->real.attempts,1);add_counter(&out->real.failed,1);
        }
    }
    in_call=false;pending=(pending_call){0};snapshot end=after_probe();
    if (end.wall_ok) report_state.end_mono_ns=end.wall;
    report_state.lifetime_wall_valid=lifetime_begin.wall_ok&&end.wall_ok;
    if (report_state.lifetime_wall_valid && end.wall<lifetime_begin.wall) {
        report_state.lifetime_wall_valid=false;add_counter(&report_state.invalid_delta,1);
    }
    report_state.thread_usage_valid=lifetime_begin.usage_ok&&end.usage_ok;
    if (report_state.thread_usage_valid && (end.user<lifetime_begin.user||end.system<lifetime_begin.system)) {
        report_state.thread_usage_valid=false;add_counter(&report_state.invalid_delta,1);
    }
    if (report_state.thread_usage_valid) { report_state.thread_user_ns=end.user-lifetime_begin.user;report_state.thread_system_ns=end.system-lifetime_begin.system; }
    report_state.finished=true;api_busy=false;memcpy(report,&report_state,sizeof *report);
    bool valid=report->lifetime_wall_valid&&report->thread_usage_valid&&!report->saturated&&!report->invalid_site&&!report->nested_entry&&!report->invalid_token&&!report->probe_failures&&!report->invalid_delta;
    errno=saved;return valid ? NC_OK : NC_SYS;
}
#endif
