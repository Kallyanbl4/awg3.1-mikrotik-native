#ifndef NC_LINUX_AFFINITY_H
#define NC_LINUX_AFFINITY_H
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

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
#endif
