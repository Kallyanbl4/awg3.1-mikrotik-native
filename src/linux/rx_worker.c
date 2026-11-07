#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "rx_worker.h"
#include "affinity.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <unistd.h>
#ifdef NC_TESTING
#include "linux_syscalls.h"
#define worker_fault nc_test_rx_worker_fault
#define pthread_create nc_test_pthread_create
#else
static int worker_fault(unsigned step) { (void)step; return 0; }
enum { NC_TEST_RX_ALLOC=1, NC_TEST_RX_MUTEX, NC_TEST_RX_READY, NC_TEST_RX_CONTROL,
    NC_TEST_RX_ATTR, NC_TEST_RX_STACK_SET, NC_TEST_RX_GUARD_SET,
    NC_TEST_RX_STACK_GET, NC_TEST_RX_GUARD_GET, NC_TEST_RX_CREATE, NC_TEST_RX_CPU_COND };
#endif

struct nc_rx_worker {
    pthread_mutex_t mutex;
    pthread_t thread;
    void *owner;
    nc_rx_worker_ops ops;
    int ready,control,udp;
    uint64_t generation;
    atomic_bool stop;
    /* main-only lifecycle; error/armed/exited are mutex-protected. */
    bool running,armed,exited;
    int error;
    size_t stack_size,guard_size;
    /* Main configures only while joined; conditional startup handoff shares
     * the existing mutex. No condition object exists on the default path. */
    unsigned cpu;
    bool cpu_configured,startup_cond_ready,startup_done;
    int startup_error;
    pthread_cond_t startup_cond;
};
static int failed(int error) { errno=error; return -1; }
static int token_write(int fd) {
    uint64_t one=1; ssize_t n;
    do { n=write(fd,&one,sizeof one); } while (n<0 && errno==EINTR);
    if (n==(ssize_t)sizeof one || (n<0 && errno==EAGAIN)) return 0;
    if (n>=0) errno=EIO;
    return -1;
}
static int token_drain(int fd) {
    uint64_t value; ssize_t n;
    do { n=read(fd,&value,sizeof value); } while (n<0 && errno==EINTR);
    if (n==(ssize_t)sizeof value || (n<0 && errno==EAGAIN)) return 0;
    if (n>=0) errno=EIO;
    return -1;
}
static void first_error(nc_rx_worker *w,int error) {
    if (!w->error) w->error=error ? error : EIO;
}
static void ready_sync(nc_rx_worker *w) {
    bool ready=w->ops.has_records(w->owner) || w->error;
    if (ready && !w->armed) {
        if (token_write(w->ready)<0) first_error(w,errno);
        else w->armed=true;
    } else if (!ready && w->armed) {
        if (token_drain(w->ready)<0) {
            first_error(w,errno);
            /* Keep token ownership on failure; bounded main poll snapshots
             * still report the sticky error if fd notification is broken. */
        } else w->armed=false;
    }
}
void nc_rx_worker_lock(nc_rx_worker *w) { (void)pthread_mutex_lock(&w->mutex); }
void nc_rx_worker_unlock(nc_rx_worker *w) { (void)pthread_mutex_unlock(&w->mutex); }
bool nc_rx_worker_capacity_locked(nc_rx_worker *w) { return w->ops.has_capacity(w->owner); }
int nc_rx_worker_error_locked(const nc_rx_worker *w) { return w->error; }
void nc_rx_worker_fail_locked(nc_rx_worker *w,int error) {
    first_error(w,error); ready_sync(w);
    if (token_write(w->control)<0) first_error(w,errno);
}
void nc_rx_worker_changed_locked(nc_rx_worker *w,bool had_capacity) {
    ready_sync(w);
    if (!had_capacity && w->ops.has_capacity(w->owner)) {
        if (token_write(w->control)<0) { first_error(w,errno); ready_sync(w); }
    }
}
static void *reader(void *argument) {
    nc_rx_worker *w=argument;
    if (w->cpu_configured) {
        int result=nc_cpu_affinity_set(w->cpu);
        int error=result==0 ? 0 : (errno ? errno : EIO);
        nc_rx_worker_lock(w);
        w->startup_error=error; w->startup_done=true;
        if (error) { first_error(w,error); w->exited=true; }
        (void)pthread_cond_signal(&w->startup_cond);
        nc_rx_worker_unlock(w);
        if (error) return NULL;
    }
    for (;;) {
        nc_rx_worker_lock(w);
        bool stop=atomic_load_explicit(&w->stop,memory_order_acquire);
        bool capacity=w->ops.has_capacity(w->owner);
        ready_sync(w);
        if (stop || w->error) { w->exited=true; nc_rx_worker_unlock(w); return NULL; }
        nc_rx_worker_unlock(w);
        /* With no free admission resources the UDP fd is absent. A readable
         * socket cannot spin this loop while a consumer holds a lease. */
        struct pollfd fds[2]={{w->control,POLLIN,0},{w->udp,POLLIN,0}};
        int n=poll(fds,capacity ? 2 : 1,250);
        int poll_error=errno;
        nc_rx_worker_lock(w);
        if (atomic_load_explicit(&w->stop,memory_order_acquire)) {
            w->exited=true; nc_rx_worker_unlock(w); return NULL;
        }
        if (n<0 && poll_error!=EINTR) first_error(w,poll_error);
        if (n>0 && (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL))) first_error(w,EIO);
        if (n>0 && (fds[0].revents&POLLIN) && token_drain(w->control)<0) first_error(w,errno);
        if (n>0 && capacity && (fds[1].revents&POLLNVAL)) first_error(w,EBADF);
        if (n>0 && capacity && (fds[1].revents&POLLHUP)) first_error(w,EIO);
        if (!w->error && n>0 && capacity && (fds[1].revents&(POLLIN|POLLERR)) && w->ops.has_capacity(w->owner)) {
            /* Exactly one batch, then unlock before checking/repeating poll.
             * UDP level readiness supplies the next batch without a second
             * queue or a busy loop when the batch observes soft EAGAIN. */
            int got=w->ops.one_batch(w->owner);
            if (got<0) first_error(w,errno);
        }
        ready_sync(w);
        nc_rx_worker_unlock(w);
    }
}
int nc_rx_worker_create(void *owner,nc_rx_worker_ops ops,nc_rx_worker **out) {
    if (!out) return failed(EINVAL);
    *out=NULL;
    if (!owner || !ops.has_records || !ops.has_capacity || !ops.one_batch) return failed(EINVAL);
    int error=worker_fault(NC_TEST_RX_ALLOC);
    if (error) return failed(error);
    nc_rx_worker *w=calloc(1,sizeof *w);
    if (!w) return -1;
    w->ready=w->control=w->udp=-1; w->owner=owner; w->ops=ops;
    atomic_init(&w->stop,false);
    error=worker_fault(NC_TEST_RX_MUTEX);
    if (!error) error=pthread_mutex_init(&w->mutex,NULL);
    if (error) { free(w); return failed(error); }
    error=worker_fault(NC_TEST_RX_READY);
    if (error) { errno=error; goto fail; }
    w->ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    if (w->ready<0) goto fail;
    error=worker_fault(NC_TEST_RX_CONTROL);
    if (error) { errno=error; goto fail; }
    w->control=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    if (w->control<0) goto fail;
    *out=w; return 0;
fail:
    error=errno;
    if (w->ready>=0) close(w->ready);
    pthread_mutex_destroy(&w->mutex); free(w); return failed(error);
}
int nc_rx_worker_set_cpu(nc_rx_worker *w,unsigned cpu) {
    if (!w || cpu>63) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (!w->startup_cond_ready) {
        int error=worker_fault(NC_TEST_RX_CPU_COND);
        if (!error) error=pthread_cond_init(&w->startup_cond,NULL);
        if (error) return failed(error);
        w->startup_cond_ready=true;
    }
    w->cpu=cpu; w->cpu_configured=true;
    return 0;
}
int nc_rx_worker_start(nc_rx_worker *w,int udp,uint64_t generation) {
    if (!w || udp<0) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    sigset_t mask; int error=pthread_sigmask(SIG_BLOCK,NULL,&mask);
    if (error) return failed(error);
    if (sigismember(&mask,SIGTERM)!=1 || sigismember(&mask,SIGINT)!=1) return failed(EPERM);
    /* Quiescent reset only: caller has joined and cancelled the old arena. */
    if (w->ops.has_records(w->owner)) return failed(EBUSY);
    if (token_drain(w->ready)<0 || token_drain(w->control)<0) return -1;
    w->error=0; w->armed=false; w->exited=false; w->udp=udp; w->generation=generation;
    if (w->cpu_configured) { w->startup_done=false; w->startup_error=0; }
    atomic_store_explicit(&w->stop,false,memory_order_release);
    pthread_attr_t attr; error=worker_fault(NC_TEST_RX_ATTR);
    if (!error) error=pthread_attr_init(&attr);
    if (error) return failed(error);
    long page=sysconf(_SC_PAGESIZE);
    if (page<=0) { error=EINVAL; goto attr_fail; }
    error=worker_fault(NC_TEST_RX_STACK_SET);
    if (!error) error=pthread_attr_setstacksize(&attr,256u*1024u);
    if (error) goto attr_fail;
    error=worker_fault(NC_TEST_RX_GUARD_SET);
    if (!error) error=pthread_attr_setguardsize(&attr,(size_t)page);
    if (error) goto attr_fail;
    error=worker_fault(NC_TEST_RX_STACK_GET);
    if (!error) error=pthread_attr_getstacksize(&attr,&w->stack_size);
    if (error) goto attr_fail;
    error=worker_fault(NC_TEST_RX_GUARD_GET);
    if (!error) error=pthread_attr_getguardsize(&attr,&w->guard_size);
    if (error) goto attr_fail;
    error=worker_fault(NC_TEST_RX_CREATE);
    if (!error) error=pthread_create(&w->thread,&attr,reader,w);
    /* attr_destroy is required, but a destroy error cannot undo a live thread.
     * Mark it running first so the caller can always stop/join on failure. */
    if (!error) w->running=true;
    {
        int destroyed=pthread_attr_destroy(&attr);
        if (error) return failed(error);
        if (destroyed) { nc_rx_worker_lock(w); nc_rx_worker_fail_locked(w,destroyed); nc_rx_worker_unlock(w); return failed(destroyed); }
    }
    if (w->cpu_configured) {
        nc_rx_worker_lock(w);
        int waited=0;
        while (!w->startup_done && !waited) waited=pthread_cond_wait(&w->startup_cond,&w->mutex);
        int startup_error=waited ? waited : w->startup_error;
        nc_rx_worker_unlock(w);
        if (startup_error) {
            /* Never join under the shared RX mutex. A failed join leaves
             * running true so the caller retains every resource for cleanup. */
            if (nc_rx_worker_stop(w)<0) return -1;
            return failed(startup_error);
        }
    }
    return 0;
attr_fail:
    pthread_attr_destroy(&attr); return failed(error);
}
int nc_rx_worker_stop(nc_rx_worker *w) {
    if (!w) return failed(EINVAL);
    if (!w->running) return 0;
    atomic_store_explicit(&w->stop,true,memory_order_release);
    int wake_error=token_write(w->control)<0 ? errno : 0;
    /* Never hold rx mutex while joining. Do not free/close on join failure. */
    int error=pthread_join(w->thread,NULL);
    if (error) return failed(error);
    w->running=false;
    if (wake_error) {
        nc_rx_worker_lock(w); first_error(w,wake_error); nc_rx_worker_unlock(w);
        return failed(wake_error);
    }
    return 0;
}
bool nc_rx_worker_joined(const nc_rx_worker *w) { return w && !w->running; }
int nc_rx_worker_destroy(nc_rx_worker *w) {
    if (!w) return 0;
    if (w->running) return failed(EBUSY);
    if (w->startup_cond_ready) {
        int error=pthread_cond_destroy(&w->startup_cond);
        if (error) return failed(error);
        w->startup_cond_ready=false;
    }
    int error=pthread_mutex_destroy(&w->mutex);
    if (error) return failed(error);
    int close_error=0;
    if (close(w->ready)<0) close_error=errno;
    if (close(w->control)<0 && !close_error) close_error=errno;
    free(w);
    return close_error ? failed(close_error) : 0;
}
int nc_rx_worker_ready_fd(const nc_rx_worker *w) { return w ? w->ready : -1; }
size_t nc_rx_worker_control_size(void) { return sizeof(nc_rx_worker); }
size_t nc_rx_worker_stack_size(const nc_rx_worker *w) { return w ? w->stack_size : 0; }
size_t nc_rx_worker_guard_size(const nc_rx_worker *w) { return w ? w->guard_size : 0; }
