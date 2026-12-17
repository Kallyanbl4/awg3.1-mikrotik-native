#include "loop_wait.h"
#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>
#ifdef NC_TESTING
#include "linux_syscalls.h"
#define epoll_create1 nc_test_epoll_create1
#define epoll_ctl nc_test_epoll_ctl
#define epoll_wait nc_test_epoll_wait
#define close nc_test_close
#endif

static void increment(uint64_t *n) { if (*n!=UINT64_MAX) ++*n; }
static int failed(struct nc_loop_wait *w,int error) {
    increment(&w->errors);errno=error;return -1;
}
static uint32_t epoll_events(short events) {
    uint32_t result=0;
    if (events&POLLIN) result|=EPOLLIN;
    if (events&POLLOUT) result|=EPOLLOUT;
    if (events&POLLPRI) result|=EPOLLPRI;
    if (events&POLLRDNORM) result|=EPOLLRDNORM;
    if (events&POLLRDBAND) result|=EPOLLRDBAND;
    if (events&POLLWRNORM) result|=EPOLLWRNORM;
    if (events&POLLWRBAND) result|=EPOLLWRBAND;
#ifdef POLLRDHUP
    if (events&POLLRDHUP) result|=EPOLLRDHUP;
#endif
    return result;
}
static short poll_events(uint32_t events) {
    short result=0;
    if (events&EPOLLIN) result|=POLLIN;
    if (events&EPOLLOUT) result|=POLLOUT;
    if (events&EPOLLPRI) result|=POLLPRI;
    if (events&EPOLLRDNORM) result|=POLLRDNORM;
    if (events&EPOLLRDBAND) result|=POLLRDBAND;
    if (events&EPOLLWRNORM) result|=POLLWRNORM;
    if (events&EPOLLWRBAND) result|=POLLWRBAND;
    if (events&EPOLLERR) result|=POLLERR;
    if (events&EPOLLHUP) result|=POLLHUP;
#ifdef POLLRDHUP
    if (events&EPOLLRDHUP) result|=POLLRDHUP;
#endif
    return result;
}
static int control(struct nc_loop_wait *w,int operation,int fd,struct epoll_event *event) {
    increment(&w->ctl_count);return epoll_ctl(w->epfd,operation,fd,event);
}
int nc_loop_wait_init(struct nc_loop_wait *w) {
    if (!w) {errno=EINVAL;return -1;}
    memset(w,0,sizeof *w);w->epfd=-1;
    int fd=epoll_create1(EPOLL_CLOEXEC);
    if (fd<0) return failed(w,errno);
    w->epfd=fd;return 0;
}
void nc_loop_wait_close(struct nc_loop_wait *w) {
    if (!w) return;
    int saved=errno;
    if (w->epfd>=0) { (void)close(w->epfd);w->epfd=-1; }
    errno=saved;
}
int nc_loop_wait(struct nc_loop_wait *w,struct pollfd *fds,nfds_t count,
                 int timeout_ms,uint64_t generation) {
    if (fds) for (nfds_t i=0;i<count;++i) fds[i].revents=0;
    if (!w) {errno=EINVAL;return -1;}
    if (w->epfd<0 || count>NC_LOOP_WAIT_MAX || (count && !fds)) return failed(w,EINVAL);
    for (nfds_t i=0;i<count;++i) if (fds[i].fd>=0)
        for (nfds_t j=0;j<i;++j) if (fds[j].fd==fds[i].fd) return failed(w,EINVAL);

    bool changed=w->generation_set && w->generation!=generation;
    /* Remove all obsolete indices before adding any, including fd swaps.
     * close(2) may already have removed an old file description from epoll. */
    for (nfds_t i=0;i<NC_LOOP_WAIT_MAX;++i) if (w->slots[i].registered &&
            (i>=count || w->slots[i].fd!=fds[i].fd)) {
        if (control(w,EPOLL_CTL_DEL,w->slots[i].fd,NULL)<0 && errno!=ENOENT && errno!=EBADF)
            return failed(w,errno);
        w->slots[i].registered=false;
    }
    for (nfds_t i=0;i<count;++i) {
        if (fds[i].fd<0) continue;
        struct epoll_event event={.events=epoll_events(fds[i].events),.data.u32=(uint32_t)i};
        if (changed || !w->slots[i].registered) {
            /* A generation change can retain the other live descriptors. A
             * recycled UDP fd may instead refer to a new file description. */
            if (control(w,EPOLL_CTL_ADD,fds[i].fd,&event)<0 &&
                (errno!=EEXIST || control(w,EPOLL_CTL_MOD,fds[i].fd,&event)<0))
                return failed(w,errno);
        } else if (w->slots[i].events!=fds[i].events &&
                   control(w,EPOLL_CTL_MOD,fds[i].fd,&event)<0) return failed(w,errno);
        w->slots[i].fd=fds[i].fd;w->slots[i].events=fds[i].events;w->slots[i].registered=true;
    }
    /* Commit the generation only once every slot has been refreshed. Keeping
     * the previous registration records also makes a failed refresh retryable
     * with a smaller set: old live descriptors still receive their DEL. */
    w->generation=generation;w->generation_set=true;
    struct epoll_event events[NC_LOOP_WAIT_MAX];
    /* Preserve the legacy maxevents argument unless RX ring adds slots. */
    if (w->before_wait) {
        int saved=errno;w->before_wait(w->wait_context);errno=saved;
    }
    int ready=epoll_wait(w->epfd,events,count>11 ? NC_LOOP_WAIT_MAX : count>9 ? 11 : 9,timeout_ms);
    if (ready<0) return errno==EINTR ? -1 : failed(w,errno);
    int result=0;
    for (int i=0;i<ready;++i) {
        uint32_t index=events[i].data.u32;
        if (index>=count || fds[index].fd<0) return failed(w,EIO);
        short prior=fds[index].revents;
        fds[index].revents|=poll_events(events[i].events);
        if (!prior && fds[index].revents) ++result;
    }
    return result;
}
