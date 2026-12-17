#ifndef NC_LINUX_LOOP_WAIT_H
#define NC_LINUX_LOOP_WAIT_H
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>

/* The owner loop has at most thirteen independent descriptors. Storage and
 * registration state stay with that owner; no allocation in the wait path. */
#define NC_LOOP_WAIT_MAX 13
struct nc_loop_wait {
    int epfd;
    struct { int fd; short events; bool registered; } slots[NC_LOOP_WAIT_MAX];
    uint64_t generation, ctl_count, errors;
    bool generation_set;
    /* Optional owner boundary hook, after registration and just before wait.
     * init clears both fields; hook calls preserve the incoming errno. */
    void (*before_wait)(void *context);
    void *wait_context;
};
/* init always leaves epfd==-1 on failure. close preserves errno. */
int nc_loop_wait_init(struct nc_loop_wait *w);
void nc_loop_wait_close(struct nc_loop_wait *w);
/* Level-triggered poll contract; duplicate nonnegative fds are EINVAL.
 * errors counts failed operations, excluding EINTR and recovered ctl errors. */
int nc_loop_wait(struct nc_loop_wait *w,struct pollfd *fds,nfds_t count,
                 int timeout_ms,uint64_t generation);
#endif
