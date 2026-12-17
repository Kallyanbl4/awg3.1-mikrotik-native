#ifndef NC_LINUX_AFFINITY_H
#define NC_LINUX_AFFINITY_H
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <stdint.h>
#include <unistd.h>
#include <sched.h>

/* Keep the complete initial Linux mask, including CPUs outside the CLI's
 * 0..63 range, so returning from the loop does not narrow the caller's mask.
 * A kernel needing more than 1024 bits fails explicitly with EINVAL. */
typedef struct { unsigned long words[128 / sizeof(unsigned long)]; } nc_cpu_mask;
#define NC_CPU_MASK_BITS 1024u
typedef struct { int owner,writer,sender; } nc_cpu_choice;

static inline bool nc_cpu_mask_has(const nc_cpu_mask *mask,unsigned cpu) {
    return cpu<NC_CPU_MASK_BITS && !!(mask->words[cpu/(sizeof(unsigned long)*CHAR_BIT)] &
        (1UL<<(cpu%(sizeof(unsigned long)*CHAR_BIT))));
}
static inline int nc_cpu_mask_single(const nc_cpu_mask *mask) {
    int single=-1;
    for (unsigned cpu=0;cpu<NC_CPU_MASK_BITS;++cpu) if (nc_cpu_mask_has(mask,cpu)) {
        if (single>=0) return -1;
        single=(int)cpu;
    }
    return single;
}
/* Preserve every inherited bit, with a nonempty fallback on a single CPU. */
static inline nc_cpu_mask nc_cpu_affinity_others(const nc_cpu_mask *original,unsigned owner) {
    nc_cpu_mask mask=*original;
    if (owner<NC_CPU_MASK_BITS)
        mask.words[owner/(sizeof(unsigned long)*CHAR_BIT)]&=~(1UL<<(owner%(sizeof(unsigned long)*CHAR_BIT)));
    for (size_t i=0;i<sizeof mask.words/sizeof mask.words[0];++i) if (mask.words[i]) return mask;
    return *original;
}
/* Pure policy: preserve the initial allowed set, skip the receive CPU whenever
 * possible, and share the owner only when no second non-receive CPU exists. */
static inline nc_cpu_choice nc_cpu_affinity_choose(int incoming,const nc_cpu_mask *mask,bool writer,bool sender) {
    nc_cpu_choice choice={-1,-1,-1};
    if (!mask || incoming<0 || !nc_cpu_mask_has(mask,(unsigned)incoming)) return choice;
    for (unsigned offset=1;offset<=NC_CPU_MASK_BITS;++offset) {
        unsigned cpu=((unsigned)incoming+offset)%NC_CPU_MASK_BITS;
        if (nc_cpu_mask_has(mask,cpu)) { choice.owner=(int)cpu;break; }
    }
    if (choice.owner<0) return choice;
    if (writer) {
        choice.writer=choice.owner;
        for (unsigned offset=1;offset<NC_CPU_MASK_BITS;++offset) {
            unsigned cpu=((unsigned)choice.owner+offset)%NC_CPU_MASK_BITS;
            if ((int)cpu!=incoming && nc_cpu_mask_has(mask,cpu)) { choice.writer=(int)cpu;break; }
        }
    }
    if (sender) {
        /* Preserve the old owner/writer policy exactly. A sender shares the
         * writer when non-receive CPUs run out, keeping send off the owner
         * whenever the writer already has a separate CPU. */
        int previous=writer ? choice.writer : choice.owner;
        choice.sender=previous;
        for (unsigned offset=1;offset<NC_CPU_MASK_BITS;++offset) {
            unsigned cpu=((unsigned)previous+offset)%NC_CPU_MASK_BITS;
            if ((int)cpu!=incoming && (int)cpu!=choice.owner &&
                (int)cpu!=choice.writer && nc_cpu_mask_has(mask,cpu)) {
                choice.sender=(int)cpu;break;
            }
        }
    }
    return choice;
}

/* An overflow TUN writer shares the sender's CPU, or uses the same free-CPU
 * policy when no sender exists. Existing owner/writer placement is unchanged. */
static inline int nc_cpu_affinity_writer2(int incoming,const nc_cpu_mask *mask,nc_cpu_choice choice,bool sender) {
    if (sender) return choice.sender;
    if (!mask || choice.writer<0 || incoming<0) return -1;
    for (unsigned offset=1;offset<NC_CPU_MASK_BITS;++offset) {
        unsigned cpu=((unsigned)choice.writer+offset)%NC_CPU_MASK_BITS;
        if ((int)cpu!=incoming && (int)cpu!=choice.owner && (int)cpu!=choice.writer &&
            nc_cpu_mask_has(mask,cpu)) return (int)cpu;
    }
    return choice.writer;
}

#ifdef NC_TESTING
#include "linux_syscalls.h"
#endif

/* Worker-owned lifetime totals; publish only through successful pthread_join.
 * Capture once immediately before exit, never from a packet-processing path.
 * Repeated worker starts contribute independent RUSAGE_THREAD totals. */
typedef struct { uint64_t user_us,sys_us,vcsw,ivcsw,errors; int nice,sched; } nc_thread_cpu;
/* Linux pid=0 selects the calling kernel thread (gettid), never the whole
 * process. Zig 0.16 musl has scheduler-policy libc stubs, so use the kernel
 * boundary directly, as for affinity below. Only the selected worker calls
 * this, once per start; the owner retains SCHED_OTHER for child inheritance. */
static inline int nc_thread_sched_set_idle(void) {
    const struct sched_param param={.sched_priority=0};
#ifdef NC_TESTING
    return nc_test_sched_setscheduler(0,SCHED_IDLE,&param);
#else
    return (int)syscall(SYS_sched_setscheduler,0L,SCHED_IDLE,&param);
#endif
}
static inline int nc_thread_sched_get(int *value) {
    if (!value) { errno=EINVAL;return -1; }
#ifdef NC_TESTING
    int policy=nc_test_sched_getscheduler(0);
#else
    int policy=(int)syscall(SYS_sched_getscheduler,0L);
#endif
    if (policy<0) return -1;
    *value=policy;return 0;
}
/* Linux nice is per kernel thread. Read the initial owner value only when its
 * nice is configured; -1 is a successful value unless errno reports failure. */
static inline int nc_thread_nice_get(int *value) {
    if (!value) { errno=EINVAL;return -1; }
    long tid=syscall(SYS_gettid);
    if (tid<=0) return -1;
    errno=0;
#ifdef NC_TESTING
    int current=nc_test_getpriority(PRIO_PROCESS,(id_t)tid);
#else
    int current=getpriority(PRIO_PROCESS,(id_t)tid);
#endif
    if (current==-1 && errno) return -1;
    *value=current;return 0;
}
/* CLI/plan values are -10..19. Allow the full Linux range here so a restarted
 * worker can also restore an inherited initial nice below -10. The kernel
 * decides whether the caller may raise its priority; never clamp the request. */
static inline int nc_thread_nice_set(int value) {
    if (value < -20 || value>19) { errno=EINVAL;return -1; }
    long tid=syscall(SYS_gettid);
    if (tid<=0) return -1;
#ifdef NC_TESTING
    return nc_test_setpriority(PRIO_PROCESS,(id_t)tid,value);
#else
    return setpriority(PRIO_PROCESS,(id_t)tid,value);
#endif
}
static inline uint64_t nc_thread_cpu_sum(uint64_t a,uint64_t b) {
    return b>UINT64_MAX-a ? UINT64_MAX : a+b;
}
static inline uint64_t nc_thread_cpu_us(struct timeval t) {
    if (t.tv_sec<0 || t.tv_usec<0) return 0;
    if ((uint64_t)t.tv_sec>UINT64_MAX/1000000u) return UINT64_MAX;
    return nc_thread_cpu_sum((uint64_t)t.tv_sec*1000000u,(uint64_t)t.tv_usec);
}
static inline void nc_thread_cpu_capture(nc_thread_cpu *out) {
    int saved=errno;struct rusage r;
#ifdef NC_TESTING
    int result=nc_test_getrusage(RUSAGE_THREAD,&r);
#else
    int result=getrusage(RUSAGE_THREAD,&r);
#endif
    if (result) out->errors=nc_thread_cpu_sum(out->errors,1);
    else {
        out->user_us=nc_thread_cpu_sum(out->user_us,nc_thread_cpu_us(r.ru_utime));
        out->sys_us=nc_thread_cpu_sum(out->sys_us,nc_thread_cpu_us(r.ru_stime));
        out->vcsw=nc_thread_cpu_sum(out->vcsw,r.ru_nvcsw>0 ? (uint64_t)r.ru_nvcsw : 0);
        out->ivcsw=nc_thread_cpu_sum(out->ivcsw,r.ru_nivcsw>0 ? (uint64_t)r.ru_nivcsw : 0);
    }
    long tid=syscall(SYS_gettid);
    errno=0;
#ifdef NC_TESTING
    int nice=tid>0 ? nc_test_getpriority(PRIO_PROCESS,(id_t)tid) : -1;
#else
    int nice=tid>0 ? getpriority(PRIO_PROCESS,(id_t)tid) : -1;
#endif
    if (tid<=0 || (nice==-1 && errno)) out->errors=nc_thread_cpu_sum(out->errors,1);
    else out->nice=nice;
    int policy;
    if (nc_thread_sched_get(&policy)<0) out->errors=nc_thread_cpu_sum(out->errors,1);
    else out->sched=policy;
    errno=saved;
}

static inline int nc_cpu_affinity_get(nc_cpu_mask *mask) {
    memset(mask,0,sizeof *mask);
#ifdef NC_TESTING
    return nc_test_affinity_get(mask,sizeof *mask);
#else
    /* Affinity wrappers were checked on Zig 0.16 musl and are implemented,
     * unlike its scheduler-policy stubs. Keep this kernel boundary explicit:
     * the raw get syscall returns bytes, unlike libc's zero-on-success. */
    long result=syscall(SYS_sched_getaffinity,0L,sizeof *mask,mask);
    if (result<0) return -1;
    if ((unsigned long)result>sizeof *mask) { errno=EOVERFLOW; return -1; }
    return 0;
#endif
}
static inline int nc_cpu_affinity_contains(const nc_cpu_mask *mask,unsigned cpu) {
    if (cpu>63) return 0;
    return !!(mask->words[cpu/(sizeof(unsigned long)*CHAR_BIT)] &
              (1UL<<(cpu%(sizeof(unsigned long)*CHAR_BIT))));
}
static inline int nc_cpu_affinity_set(unsigned cpu) {
    if (cpu>63) { errno=EINVAL; return -1; }
#ifdef NC_TESTING
    return nc_test_affinity_set(cpu);
#else
    nc_cpu_mask mask={0};
    mask.words[cpu/(sizeof(unsigned long)*CHAR_BIT)]=1UL<<(cpu%(sizeof(unsigned long)*CHAR_BIT));
    return (int)syscall(SYS_sched_setaffinity,0L,sizeof mask,&mask);
#endif
}
static inline int nc_cpu_affinity_restore(const nc_cpu_mask *mask) {
#ifdef NC_TESTING
    return nc_test_affinity_restore(mask,sizeof *mask);
#else
    return (int)syscall(SYS_sched_setaffinity,0L,sizeof *mask,mask);
#endif
}
/* A live worker publishes its kernel TID at startup. These calls never acquire
 * a worker mutex; the owner holds the worker's lifetime until its later join. */
static inline int nc_cpu_affinity_set_tid(long tid,unsigned cpu) {
    if (tid<0 || cpu>=NC_CPU_MASK_BITS) { errno=EINVAL;return -1; }
#ifdef NC_TESTING
    return nc_test_affinity_set_tid(tid,cpu);
#else
    nc_cpu_mask mask={0};
    mask.words[cpu/(sizeof(unsigned long)*CHAR_BIT)]=1UL<<(cpu%(sizeof(unsigned long)*CHAR_BIT));
    return (int)syscall(SYS_sched_setaffinity,tid,sizeof mask,&mask);
#endif
}
static inline int nc_cpu_affinity_restore_tid(long tid,const nc_cpu_mask *mask) {
    if (tid<0 || !mask) { errno=EINVAL;return -1; }
#ifdef NC_TESTING
    return nc_test_affinity_restore_tid(tid,mask,sizeof *mask);
#else
    return (int)syscall(SYS_sched_setaffinity,tid,sizeof *mask,mask);
#endif
}
/* Set an arbitrary complete mask on a live worker, without narrowing it to
 * the explicit CLI's 0..63 CPU range. */
static inline int nc_cpu_affinity_mask_tid(long tid,const nc_cpu_mask *mask) {
    if (tid<0 || !mask) { errno=EINVAL;return -1; }
#ifdef NC_TESTING
    return nc_test_affinity_mask_tid(tid,mask,sizeof *mask);
#else
    return (int)syscall(SYS_sched_setaffinity,tid,sizeof *mask,mask);
#endif
}
#endif
