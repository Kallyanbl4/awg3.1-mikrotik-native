/* Diagnostic-only process-local collector. No writer or product integration. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "cpu_attribution_contract.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#if !defined(__linux__) || (!defined(__arm__) && !defined(__x86_64__))
#error "collector supports pinned Linux ARM32 or x86_64 only"
#endif
_Static_assert(sizeof(sig_atomic_t)==sizeof(uint32_t),"32-bit signal words");
_Static_assert(SIG_ATOMIC_MAX==INT32_MAX && SIG_ATOMIC_MIN==INT32_MIN,"signed32 signal words");
_Static_assert((uint32_t)(-1-(sig_atomic_t)(UINT32_MAX-UINT32_C(0x80000004)))==UINT32_C(0x80000004),"PC high-bit roundtrip");
_Static_assert(sizeof(nc_cpu_diag_report)<=NC_CPU_REPORT_CAP,"bounded report");
#if defined(__arm__)
_Static_assert(sizeof(((ucontext_t *)0)->uc_mcontext.arm_pc)==4,"ARM PC width");
_Static_assert(sizeof(((ucontext_t *)0)->uc_mcontext.arm_cpsr)==4,"ARM CPSR width");
#endif

typedef struct { volatile sig_atomic_t pc,cpsr; } signal_pc;
static signal_pc slots[NC_CPU_PC_CAP];
static volatile sig_atomic_t active,next_slot,signals_seen,store_overflow;
static nc_cpu_diag_report collected;
static struct sigaction saved_action;
static struct itimerval saved_timer;
static sigset_t saved_mask,prof_set;
static bool mask_owned,action_owned,timer_owned,timer_quiet,timer_started;
static bool session_complete,session_failed;
static enum { IDLE, RUNNING, RECOVERY } state;
static pid_t owner_pid,owner_tid;

/* No out-of-range unsigned-to-signed conversion; decoding is defined modulo2^32. */
#if defined(__arm__) || defined(NC_CPU_DIAG_TEST)
static sig_atomic_t signal_word(uint32_t value) {
    return value<=INT32_MAX ? (sig_atomic_t)value : -1-(sig_atomic_t)(UINT32_MAX-value);
}
static int record_pc(uint32_t pc,uint32_t cpsr) {
    sig_atomic_t index=next_slot;
    if (!active) return -1;
    if (index>=NC_CPU_PC_CAP) { store_overflow=1;return -1; }
    slots[index].pc=signal_word(pc);
    slots[index].cpsr=signal_word(cpsr);
    next_slot=index+1;
    return (int)index;
}
#endif
static void profile_signal(int number,siginfo_t *info,void *context) {
    int preserved_errno=errno;
    (void)number;(void)info;
    if (active) {
        if (signals_seen<SIG_ATOMIC_MAX) ++signals_seen;
#if defined(__arm__)
        if (context) {
            const ucontext_t *uc=context;
            (void)record_pc((uint32_t)uc->uc_mcontext.arm_pc,(uint32_t)uc->uc_mcontext.arm_cpsr);
        }
#else
        (void)context; /* Never truncate RIP or manufacture ARM samples. */
#endif
    }
    errno=preserved_errno;
}
#ifdef NC_CPU_DIAG_TEST
int nc_cpu_diag_test_record(uint32_t pc,uint32_t cpsr) { return record_pc(pc,cpsr); }
#endif

static bool mask_equal(const sigset_t *a,const sigset_t *b) {
    for (int n=1;n<NSIG;++n) if (sigismember(a,n)!=sigismember(b,n)) return false;
    return true;
}
static bool action_equal(const struct sigaction *a,const struct sigaction *b) {
    /* Pinned musl may normalize fresh flags0 to implementation-owned RESTORER.
     * Public handler/mask/other flags are restored; sa_restorer is UNAVAILABLE. */
    unsigned flags=(unsigned)(a->sa_flags^b->sa_flags);
#ifdef SA_RESTORER
    flags&=~(unsigned)SA_RESTORER;
#endif
    if (flags || !mask_equal(&a->sa_mask,&b->sa_mask)) return false;
    return (a->sa_flags&SA_SIGINFO) ? a->sa_sigaction==b->sa_sigaction : a->sa_handler==b->sa_handler;
}
static bool timer_off(const struct itimerval *v) {
    return !v->it_value.tv_sec&&!v->it_value.tv_usec&&!v->it_interval.tv_sec&&!v->it_interval.tv_usec;
}
static bool own_thread(void) {
    return getpid()==owner_pid && (pid_t)syscall(SYS_gettid)==owner_tid;
}
static bool monotonic(uint64_t *out) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return false;
    if (t.tv_sec<0 || t.tv_nsec<0 || t.tv_nsec>=1000000000L ||
        (uint64_t)t.tv_sec>(UINT64_MAX-(uint64_t)t.tv_nsec)/UINT64_C(1000000000)) {
        errno=EOVERFLOW;return false;
    }
    *out=(uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;return true;
}
static nc_status single_thread(void) {
    DIR *dir=opendir("/proc/self/task");
    if (!dir) return NC_SYS;
    unsigned count=0,visited=0;bool ended=false;nc_status result=NC_OK;
    for (;visited<64;++visited) {
        errno=0;struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) result=NC_SYS;else ended=true;break; }
        const char *name=entry->d_name;
        if (!strcmp(name,".")||!strcmp(name,"..")) continue;
        uint64_t tid=0;
        if (!*name) { result=NC_SYS;break; }
        for (;*name;++name) {
            if (*name<'0'||*name>'9'||tid>(INT_MAX-(unsigned)(*name-'0'))/10u) { result=NC_SYS;break; }
            tid=tid*10u+(unsigned)(*name-'0');
        }
        if (result!=NC_OK) break;
        if (++count>1 || tid!=(uint64_t)owner_tid) { result=NC_AGAIN;break; }
    }
    if (result==NC_OK && (!ended||count!=1)) result=NC_AGAIN;
    if (closedir(dir)) result=NC_SYS;
    return result;
}
static bool timeval_us(struct timeval t,uint64_t *out) {
    if (t.tv_sec<0||t.tv_usec<0||t.tv_usec>=1000000 ||
        (uint64_t)t.tv_sec>(UINT64_MAX-(uint64_t)t.tv_usec)/UINT64_C(1000000)) return false;
    *out=(uint64_t)t.tv_sec*UINT64_C(1000000)+(uint64_t)t.tv_usec;return true;
}
static void usage(int who,nc_cpu_usage *out) {
    struct rusage value;memset(out,0,sizeof *out);
    if (getrusage(who,&value)) { out->error=errno?errno:EIO;return; }
    if (!timeval_us(value.ru_utime,&out->user_us)||!timeval_us(value.ru_stime,&out->system_us)||
        value.ru_nvcsw<0||value.ru_nivcsw<0) {
        memset(out,0,sizeof *out);out->error=EOVERFLOW;return;
    }
    out->nvcsw=(uint64_t)value.ru_nvcsw;out->nivcsw=(uint64_t)value.ru_nivcsw;out->available=true;
}
static void proc_snapshot(unsigned which,nc_cpu_proc *out) {
    static const char *const paths[2]={"/proc/interrupts","/proc/softirqs"};
    memset(out,0,sizeof *out);
    int fd=open(paths[which],O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) { out->error=errno?errno:EIO;return; }
    size_t used=0;unsigned calls=0;int error=0;bool done=false,truncated=false;
    while (used<NC_CPU_PROC_CAP && calls++<128) {
        ssize_t got=read(fd,out->raw+used,NC_CPU_PROC_CAP-used);
        if (got>0) used+=(size_t)got;
        else if (!got) { done=true;break; }
        else if (errno!=EINTR) { error=errno?errno:EIO;break; }
    }
    if (!error && used==NC_CPU_PROC_CAP) {
        unsigned char extra;ssize_t got=read(fd,&extra,1);
        if (got>0) truncated=true;
        else if (got<0) error=errno?errno:EIO;
        else done=true;
    }
    if (!error&&!done&&!truncated) error=EOVERFLOW;
    if (close(fd)&&!error) error=errno?errno:EIO;
    if (error) { memset(out,0,sizeof *out);out->error=error;return; }
    out->available=true;out->bytes=(uint32_t)used;out->truncated=truncated;
}
static bool no_pending(void) {
    sigset_t pending;
    return sigpending(&pending)==0 && sigismember(&pending,SIGPROF)==0;
}
/* Disable first; then block, stop store writes and consume at most one coalesced
 * signal from our timer. No pending is consumed unless this timer was installed. */
static nc_status quiet(void) {
    static const struct itimerval off={{0,0},{0,0}};
    if (timer_owned&&!timer_quiet) {
        if (setitimer(ITIMER_PROF,&off,NULL)) return NC_SYS;
        timer_quiet=true;
    }
    if (sigprocmask(SIG_BLOCK,&prof_set,NULL)) return NC_SYS;
    mask_owned=true;
    active=0;
    if (timer_started) {
        sigset_t pending;
        if (sigpending(&pending)) return NC_SYS;
        if (sigismember(&pending,SIGPROF)==1) {
            struct timespec zero={0,0};
            if (sigtimedwait(&prof_set,NULL,&zero)!=SIGPROF) return NC_SYS;
        }
        if (!no_pending()) return NC_SYS;
    }
    return NC_OK;
}
/* Only flags recording a successful acquisition permit restoration writes. */
static nc_status restore(void) {
    struct sigaction action={0};sigset_t mask;struct itimerval timer;
    if (timer_owned) {
        if (setitimer(ITIMER_PROF,&saved_timer,NULL)) return NC_SYS;
        timer_owned=false;
    }
    if (action_owned) {
        if (sigaction(SIGPROF,&saved_action,NULL)) return NC_SYS;
        action_owned=false;
    }
    if (mask_owned) {
        if (sigprocmask(SIG_SETMASK,&saved_mask,NULL)) return NC_SYS;
        mask_owned=false;
    }
    collected.handler_restored=sigaction(SIGPROF,NULL,&action)==0&&action_equal(&saved_action,&action);
    collected.timer_restored=getitimer(ITIMER_PROF,&timer)==0&&timer_off(&timer);
    collected.mask_restored=sigprocmask(SIG_SETMASK,NULL,&mask)==0&&mask_equal(&saved_mask,&mask);
    return collected.handler_restored&&collected.timer_restored&&collected.mask_restored ? NC_OK : NC_SYS;
}
static nc_status rollback(nc_status reason) {
    session_failed=true;
    if (quiet()!=NC_OK || restore()!=NC_OK) { state=RECOVERY;return NC_SYS; }
    state=IDLE;return reason;
}

nc_status nc_cpu_diag_start(void) {
    if (state!=IDLE) return NC_AGAIN;
    struct sigaction action={0};struct itimerval timer;sigset_t mask,pending;
    owner_pid=getpid();owner_tid=(pid_t)syscall(SYS_gettid);
    if (owner_tid<=0 || sigaction(SIGPROF,NULL,&action)||getitimer(ITIMER_PROF,&timer)||
        sigprocmask(SIG_SETMASK,NULL,&mask)||sigpending(&pending)) return NC_SYS;
    if (action.sa_handler!=SIG_DFL||!timer_off(&timer)||sigismember(&pending,SIGPROF)!=0) return NC_AGAIN;
    nc_status status=single_thread();if (status!=NC_OK) return status;
    saved_action=action;saved_timer=timer;saved_mask=mask;
    sigemptyset(&prof_set);sigaddset(&prof_set,SIGPROF);
    if (sigprocmask(SIG_BLOCK,&prof_set,&saved_mask)) return NC_SYS;
    mask_owned=true;action_owned=false;timer_owned=false;timer_quiet=false;timer_started=false;
    session_complete=false;session_failed=false;state=RECOVERY;
    /* A signal queued between the read-only preflight and block is foreign. */
    if (!no_pending()) return rollback(NC_AGAIN);
    memset(&collected,0,sizeof collected);
    collected.schema=1;collected.hertz=NC_CPU_HZ;collected.capacity=NC_CPU_PC_CAP;
    collected.pid=owner_pid;collected.tid=owner_tid;
#if defined(__arm__)
    collected.pc_supported=true;
#endif
    next_slot=0;signals_seen=0;store_overflow=0;active=0;
    if (!monotonic(&collected.begin_ns)) return rollback(NC_SYS);
    usage(RUSAGE_SELF,&collected.process[0]);usage(RUSAGE_THREAD,&collected.thread[0]);
    proc_snapshot(0,&collected.proc[0]);proc_snapshot(1,&collected.proc[2]);
    struct sigaction own={0};own.sa_sigaction=profile_signal;own.sa_flags=SA_SIGINFO|SA_RESTART;
    sigemptyset(&own.sa_mask);sigaddset(&own.sa_mask,SIGPROF);
    if (sigaction(SIGPROF,&own,NULL)) return rollback(NC_SYS);
    action_owned=true;active=1;
    struct itimerval periodic={{0,1000000/NC_CPU_HZ},{0,1000000/NC_CPU_HZ}};
    if (setitimer(ITIMER_PROF,&periodic,NULL)) return rollback(NC_SYS);
    timer_owned=true;timer_started=true;
    sigset_t running=saved_mask;sigdelset(&running,SIGPROF);
    if (sigprocmask(SIG_SETMASK,&running,NULL)) return rollback(NC_SYS);
    session_complete=true;state=RUNNING;return NC_OK;
}

nc_status nc_cpu_diag_checkpoint(int fd,uint64_t generation,const nc_endpoint *peer) {
    if (state!=RUNNING||!own_thread()||fd<0||(peer&&!peer->port)) return NC_INVALID;
    if (collected.checkpoint_count>=NC_CPU_CHECKPOINT_CAP) { collected.checkpoint_overflow=true;return NC_LIMIT; }
    nc_cpu_checkpoint row={0};row.fd=fd;row.generation=generation;
    if (!monotonic(&row.before_ns)) { session_failed=true;return NC_SYS; }
    int type=0; socklen_t bytes=sizeof type;
    if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&bytes)||bytes!=sizeof type||type!=SOCK_DGRAM) return NC_INVALID;
#ifdef SO_PROTOCOL
    int protocol=0;bytes=sizeof protocol;
    if (getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&bytes)||bytes!=sizeof protocol||protocol!=IPPROTO_UDP) return NC_INVALID;
#endif
    struct sockaddr_in address={0};bytes=sizeof address;
    if (getsockname(fd,(struct sockaddr *)&address,&bytes)||bytes!=sizeof address||
        address.sin_family!=AF_INET||!address.sin_port) return NC_INVALID;
    memcpy(row.local.ipv4,&address.sin_addr,4);row.local.port=ntohs(address.sin_port);
    if (peer) { row.peer=*peer;row.peer_available=true; }
    sigset_t prior;
    if (sigprocmask(SIG_BLOCK,&prof_set,&prior)) return NC_SYS;
    row.sample_index=(uint32_t)next_slot;
    usage(RUSAGE_SELF,&row.process);usage(RUSAGE_THREAD,&row.thread);
    bytes=sizeof row.incoming_cpu;
#ifdef SO_INCOMING_CPU
    int incoming_result=getsockopt(fd,SOL_SOCKET,SO_INCOMING_CPU,&row.incoming_cpu,&bytes);
    if (!incoming_result&&bytes==sizeof row.incoming_cpu) row.incoming_cpu_available=true;
    else row.incoming_cpu_error=!incoming_result ? EIO : (errno?errno:EIO);
#else
    row.incoming_cpu_error=ENOTSUP;
#endif
    row.executing_cpu=sched_getcpu();
    if (row.executing_cpu>=0) row.executing_cpu_available=true;
    else row.executing_cpu_error=errno?errno:EIO;
#ifdef SO_COOKIE
    bytes=sizeof row.cookie;
    int cookie_result=getsockopt(fd,SOL_SOCKET,SO_COOKIE,&row.cookie,&bytes);
    if (!cookie_result&&bytes==sizeof row.cookie) row.cookie_available=true;
    else row.cookie_error=!cookie_result ? EIO : (errno?errno:EIO);
#else
    row.cookie_error=ENOTSUP;
#endif
    bool clock_ok=monotonic(&row.after_ns);
    if (sigprocmask(SIG_SETMASK,&prior,NULL)) { session_failed=true;return NC_SYS; }
    if (!clock_ok||row.after_ns<row.before_ns) { session_failed=true;return NC_SYS; }
    collected.checkpoints[collected.checkpoint_count++]=row;return NC_OK;
}

nc_status nc_cpu_diag_finish(nc_cpu_diag_report *report) {
    if (!report||state==IDLE||!own_thread()) return NC_INVALID;
    state=RECOVERY;
    if (quiet()!=NC_OK) { session_failed=true;return NC_SYS; }
    if (session_complete) {
        collected.sample_count=(uint32_t)next_slot;collected.signals_received=(uint32_t)signals_seen;
        collected.overflow=store_overflow!=0;
        for (uint32_t i=0;i<collected.sample_count;++i) {
            collected.samples[i].pc=(uint32_t)slots[i].pc;
            collected.samples[i].cpsr=(uint32_t)slots[i].cpsr;
        }
        proc_snapshot(0,&collected.proc[1]);proc_snapshot(1,&collected.proc[3]);
        usage(RUSAGE_SELF,&collected.process[1]);usage(RUSAGE_THREAD,&collected.thread[1]);
        if (!monotonic(&collected.end_ns)||collected.end_ns<collected.begin_ns) session_failed=true;
        collected.pending_at_exit=!no_pending();
        if (collected.pending_at_exit) session_failed=true;
    }
    if (restore()!=NC_OK) { session_failed=true;return NC_SYS; }
    state=IDLE;
    if (!session_complete||session_failed) return NC_SYS;
    memcpy(report,&collected,sizeof *report);return NC_OK;
}
