#define _GNU_SOURCE
#include "tun_writer_test_api.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Real AF_UNIX datagrams preserve packet boundaries and deterministic pressure.
 * No VPN/TUN privileges, paths, mock syscall wrappers or external sockets. */
enum { MTU=256, SETUP_EXIT=2 };
static unsigned checks;
static unsigned resume=1;
static sigset_t original_mask;
static int fail(const char *what) {
    fprintf(stderr,"FAIL tun_writer_%s errno=%d\n",what,errno);return 1;
}
static int setup_fail(const char *what) {
    fprintf(stderr,"SETUP tun_writer_%s errno=%d\n",what,errno);return SETUP_EXIT;
}
static void watchdog(int sig) {
    (void)sig;
    static const char s[]="SAFETY tun_writer_deadline\n";
    ssize_t ignored=write(STDERR_FILENO,s,sizeof s-1);
    (void)ignored;_exit(SETUP_EXIT);
}
static int64_t milliseconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)<0) return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int wait_fd(int fd,short events,int64_t deadline) {
    for (;;) {
        int64_t now=milliseconds();if (now<0) return -1;
        if (now>=deadline) { errno=ETIMEDOUT;return -1; }
        struct pollfd p={fd,events,0};
        int n=poll(&p,1,(int)(deadline-now));
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { if (!n) errno=ETIMEDOUT;return -1; }
        if (p.revents&events) return 0;
        errno=EIO;return -1;
    }
}
static size_t pattern(uint8_t out[MTU],unsigned id,bool full) {
    size_t len=full ? MTU : 5u+(id*37u)%(MTU-4u);
    for (size_t i=0;i<len;++i) out[i]=(uint8_t)(id*19u+i*11u);
    out[0]=0x71;out[1]=(uint8_t)id;out[2]=(uint8_t)(id>>8);
    out[3]=(uint8_t)len;out[4]=(uint8_t)(len>>8);return len;
}
static int make_pair(int fds[2]) {
    int n=4096;
    if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds)<0) return -1;
    if (setsockopt(fds[0],SOL_SOCKET,SO_SNDBUF,&n,sizeof n)<0 ||
        setsockopt(fds[1],SOL_SOCKET,SO_RCVBUF,&n,sizeof n)<0) {
        int saved=errno;close(fds[0]);close(fds[1]);errno=saved;return -1;
    }
    return 0;
}
static int borrowed_open(int fd) {
    int flags=fcntl(fd,F_GETFL);return flags>=0 && (flags&O_NONBLOCK);
}
static int receive_packet(int fd,unsigned id,bool full,int64_t deadline) {
    uint8_t expected[MTU],got[MTU+1];size_t len=pattern(expected,id,full);
    for (;;) {
        int64_t now=milliseconds();
        if (now<0 || now>=deadline) { errno=ETIMEDOUT;return -1; }
        ssize_t n=recv(fd,got,sizeof got,0);
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
            if (wait_fd(fd,POLLIN,deadline)<0) return -1;
            continue;
        }
        if (n!=(ssize_t)len || memcmp(got,expected,len)) { errno=EBADMSG;return -1; }
        ++checks;return 0;
    }
}
static int fill_socket(int fd,unsigned *count) {
    uint8_t dummy[MTU];memset(dummy,0xd3,sizeof dummy);*count=0;
    for (unsigned i=0;i<4096;++i) {
        ssize_t n=send(fd,dummy,sizeof dummy,MSG_NOSIGNAL);
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return *count ? 0 : -1;
        if (n!=(ssize_t)sizeof dummy) return -1;
        ++*count;
    }
    errno=EOVERFLOW;return -1;
}
static int drain_dummies(int fd,unsigned count) {
    uint8_t got[MTU+1],dummy[MTU];memset(dummy,0xd3,sizeof dummy);
    for (unsigned i=0;i<count;++i) {
        ssize_t n=recv(fd,got,sizeof got,0);
        if (n!=(ssize_t)sizeof dummy || memcmp(got,dummy,sizeof dummy)) return -1;
    }
    return 0;
}
static int start_writer(nc_tun_writer **out,int fd) {
    *out=NULL;
    if (nc_tun_writer_create(MTU,out)<0 || !*out) return -1;
    if (!nc_tun_writer_joined(*out) || nc_tun_writer_idle(*out)) { errno=EBUSY;return -1; }
    if (nc_tun_writer_set_resume(*out,resume)<0 ||
        nc_tun_writer_start(*out,fd)<0 || nc_tun_writer_joined(*out)) return -1;
    if (nc_tun_writer_ready_fd(*out)<0 || nc_tun_writer_error(*out)!=0 || !nc_tun_writer_idle(*out)) return -1;
    if (nc_tun_writer_acknowledge(*out)<0) return -1;
    return 0;
}
static int enqueue_wait(nc_tun_writer *w,const uint8_t *data,size_t len,int64_t end) {
    for (;;) {
        int64_t now=milliseconds();
        if (now<0 || now>=end) { errno=ETIMEDOUT;return -1; }
        if (nc_tun_writer_enqueue(w,data,len)==0) return 0;
        if (errno!=EAGAIN) return -1;
        /* Receiving the previous ring's last datagram can precede the worker's
         * release-store of its head. Retry only the unaccepted enqueue. */
        if (nc_tun_writer_kick(w)<0 ||
            wait_fd(nc_tun_writer_ready_fd(w),POLLIN,end)<0 ||
            nc_tun_writer_acknowledge(w)<0) return -1;
    }
}
static int finish_writer(nc_tun_writer *w,int fd) {
    int64_t before=milliseconds();
    if (before<0 || nc_tun_writer_stop(w)<0 || !nc_tun_writer_joined(w)) return -1;
    int64_t after=milliseconds();
    if (after<before || after-before>1500) { errno=ETIMEDOUT;return -1; }
    if (!borrowed_open(fd) || nc_tun_writer_stop(w)<0) return -1;
    if (nc_tun_writer_destroy(w)<0 || !borrowed_open(fd)) return -1;
    ++checks;return 0;
}
static int copy_fifo(void) {
    int fds[2];nc_tun_writer *w=NULL;uint8_t data[MTU];
    if (make_pair(fds)<0) return setup_fail("copy_socketpair");
    if (start_writer(&w,fds[0])<0) return fail("create_start");
    errno=0;
    if (nc_tun_writer_destroy(w)!=-1 || errno!=EBUSY || nc_tun_writer_joined(w)) return fail("destroy_live_owner");
    ++checks;
    /* Four full rings cross slot-index wrap; each caller buffer is poisoned
     * immediately, before one batch kick permits deferred worker progress. */
    for (unsigned round=0;round<4;++round) {
        int64_t end=milliseconds()+2000;
        for (unsigned i=0;i<TW_TEST_CAPACITY;++i) {
            unsigned id=1+round*TW_TEST_CAPACITY+i;size_t len=pattern(data,id,false);
            if (enqueue_wait(w,data,len,end)<0) return fail("fifo_enqueue");
            memset(data,0xa5,sizeof data);
        }
        if (nc_tun_writer_kick(w)<0) return fail("fifo_kick");
        for (unsigned i=0;i<TW_TEST_CAPACITY;++i)
            if (receive_packet(fds[1],1+round*TW_TEST_CAPACITY+i,false,end)<0) return fail("fifo_copy_bytes");
        if (nc_tun_writer_acknowledge(w)<0 || nc_tun_writer_error(w)!=0) return fail("fifo_ack");
    }
    if (finish_writer(w,fds[0])<0) return fail("fifo_stop_destroy");
    close(fds[0]);close(fds[1]);return 0;
}
static int backpressure_retry(bool cancel) {
    int fds[2];unsigned dummy_count=0;nc_tun_writer *w=NULL;uint8_t data[MTU];
    if (make_pair(fds)<0 || fill_socket(fds[0],&dummy_count)<0) return setup_fail("pressure_socket_fill");
    if (start_writer(&w,fds[0])<0) return fail("pressure_start");
    for (unsigned i=0;i<TW_TEST_CAPACITY;++i) {
        size_t len=pattern(data,1000+i,true);
        if (nc_tun_writer_enqueue(w,data,len)<0) return fail("capacity64_accept");
        memset(data,0x5a,sizeof data);
    }
    if (nc_tun_writer_kick(w)<0) return fail("pressure_kick");
    errno=0;pattern(data,2000,true);
    if (nc_tun_writer_enqueue(w,data,sizeof data)!=-1 || errno!=EAGAIN) return fail("capacity65_backpressure");
    ++checks;
    if (cancel) {
        /* Peer remains full through STOP: no queued packet can complete.
         * STOP must interrupt its writable wait and cancel instead of drain. */
        if (finish_writer(w,fds[0])<0) return fail("blocked_stop_join");
        if (drain_dummies(fds[1],dummy_count)<0) return fail("cancel_dummy_integrity");
        ssize_t n=recv(fds[1],data,sizeof data,0);
        if (n!=-1 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) return fail("stop_did_not_cancel");
        pattern(data,3000,true);
        if (send(fds[0],data,sizeof data,MSG_NOSIGNAL)!=(ssize_t)sizeof data ||
            receive_packet(fds[1],3000,true,milliseconds()+1000)<0) return fail("borrowed_fd_survives");
    } else {
        if (nc_tun_writer_acknowledge(w)<0) return fail("full_ack");
        if (drain_dummies(fds[1],dummy_count)<0) return fail("retry_dummy_integrity");
        /* Only the original batch kick: writable retry must progress itself. */
        int64_t end=milliseconds()+2000;
        for (unsigned i=0;i<TW_TEST_CAPACITY;++i)
            if (receive_packet(fds[1],1000+i,true,end)<0) return fail("whole_packet_retry_fifo");
        if (wait_fd(nc_tun_writer_ready_fd(w),POLLIN,milliseconds()+1000)<0 ||
            nc_tun_writer_acknowledge(w)<0 || nc_tun_writer_error(w)!=0) return fail("capacity_notification");
        pattern(data,2000,true);
        if (nc_tun_writer_enqueue(w,data,sizeof data)<0 || nc_tun_writer_kick(w)<0 ||
            receive_packet(fds[1],2000,true,milliseconds()+1000)<0) return fail("capacity_reusable");
        if (finish_writer(w,fds[0])<0) return fail("retry_stop_destroy");
    }
    close(fds[0]);close(fds[1]);return 0;
}
static int sticky_failure(void) {
    int fds[2];nc_tun_writer *w=NULL;uint8_t data[MTU];
    if (make_pair(fds)<0) return setup_fail("failure_socketpair");
    if (start_writer(&w,fds[0])<0) return fail("failure_start");
    close(fds[1]);pattern(data,4000,true);
    if (nc_tun_writer_enqueue(w,data,sizeof data)<0 || nc_tun_writer_kick(w)<0 ||
        wait_fd(nc_tun_writer_ready_fd(w),POLLIN,milliseconds()+1000)<0) return fail("error_notification");
    int error=nc_tun_writer_error(w);
    if (error<=0) return fail("sticky_error_missing");
    for (unsigned i=0;i<2;++i) {
        errno=0;
        if (nc_tun_writer_acknowledge(w)!=-1 || errno!=error || nc_tun_writer_error(w)!=error)
            return fail("sticky_error_ack");
        ++checks;
    }
    if (finish_writer(w,fds[0])<0) return fail("error_stop_destroy");
    close(fds[0]);return 0;
}
int main(int argc,char **argv) {
    if (argc!=2) return setup_fail("resume_argument");
    char *end;unsigned long value=strtoul(argv[1],&end,10);
    if (!*argv[1] || *end || value<1 || value>32) return setup_fail("resume_argument");
    resume=(unsigned)value;
    if (!nc_tun_writer_set_resume || !nc_tun_writer_create || !nc_tun_writer_start || !nc_tun_writer_enqueue ||
        !nc_tun_writer_kick || !nc_tun_writer_ready_fd || !nc_tun_writer_acknowledge ||
        !nc_tun_writer_idle || !nc_tun_writer_error || !nc_tun_writer_stop || !nc_tun_writer_joined || !nc_tun_writer_destroy) {
        fprintf(stderr,"FAIL tun_writer_feature_missing\n");return 1;
    }
    struct sigaction action;memset(&action,0,sizeof action);action.sa_handler=watchdog;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM,&action,NULL)<0) return setup_fail("watchdog");
    alarm(12);
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGTERM);sigaddset(&set,SIGINT);
    int error=pthread_sigmask(SIG_BLOCK,&set,&original_mask);
    if (error) { errno=error;return setup_fail("block_signals"); }
    int rc=copy_fifo();
    if (!rc) rc=backpressure_retry(false);
    if (!rc) rc=backpressure_retry(true);
    if (!rc) rc=sticky_failure();
    error=pthread_sigmask(SIG_SETMASK,&original_mask,NULL);
    if (error && !rc) { errno=error;rc=setup_fail("restore_signals"); }
    alarm(0);
    if (!rc && !checks) rc=fail("checks_missing");
    if (!rc) printf("PASS tun_writer_native capacity64 fifo256 retry64 cancel64 sticky2 resume=%u\n",resume);
    return rc;
}
