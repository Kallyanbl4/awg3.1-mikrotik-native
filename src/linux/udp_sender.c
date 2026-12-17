#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "udp_sender.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#ifdef NC_TESTING
extern int nc_test_pthread_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
#define pthread_create nc_test_pthread_create
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif

#define NC_UDP_SENDER_CACHE_LINE 64
enum { STACK_BYTES=128*1024, GUARD_BYTES=4096, WAIT_MS=250 };
typedef struct { size_t len;nc_endpoint to;nc_kind kind; } sender_single_slot;
typedef struct { sender_single_slot packet;unsigned tunnel;uint64_t generation; } sender_slot;
struct nc_udp_sender {
    pthread_t thread;
    uint8_t *payload;
    sender_single_slot single_slots[NC_UDP_SENDER_CAPACITY];
    int ready,control,udp;
    bool connected,cheap;nc_endpoint endpoint;
    bool running;
    /* Only producer writes tail; only consumer writes head. Cursor distance
     * stays <=64, including unsigned wrap. Slot metadata follows release/acquire.
     * Each side updates its group for every packet, so they sit on separate
     * cache lines: sharing one costs a transfer between CPUs per packet. */
    _Alignas(NC_UDP_SENDER_CACHE_LINE) _Atomic uint32_t tail;
    bool reserved,need_kick;
    _Alignas(NC_UDP_SENDER_CACHE_LINE) _Atomic uint32_t head;
    nc_udp_sender_stats stats; /* producer: queue_full/wakeups/inline_*; worker: rest */
    uint64_t inline_errors,inline_icmp_errors; /* owner only, merged after join */
    _Alignas(NC_UDP_SENDER_CACHE_LINE) atomic_bool stop,waiting,idle_armed;
    atomic_int error;
    _Alignas(NC_UDP_SENDER_CACHE_LINE) pthread_mutex_t startup_mutex;
    pthread_cond_t startup_cond;
    bool startup_mutex_ready,startup_cond_ready,startup_done;
    bool cpu_configured,cpu_auto;unsigned cpu;long cpu_tid;int startup_error;
    bool nice_configured,sched_idle;int nice;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile worker_profile,lifetime_profile;
#endif
#ifdef NC_TESTING
    nc_udp_sender_test_hooks hooks;
#endif
    /* Group-only metadata follows the legacy prefix. The ordinary worker
     * retains its slot stride, scalar socket fields and hot field offsets. */
    bool paused;
    sender_slot slots[NC_UDP_SENDER_CAPACITY];
    nc_udp_sender_socket sockets[NC_UDP_SENDER_MAX_SOCKETS];
    size_t socket_count;
    nc_udp_sender_tunnel_stats tunnels[NC_UDP_SENDER_MAX_SOCKETS];
    nc_udp_sender_tunnel_stats inline_tunnels[NC_UDP_SENDER_MAX_SOCKETS];
};
static int failed(int error) {errno=error;return -1;}
static void increment(uint64_t *n) {if (*n!=UINT64_MAX) ++*n;}
static uint64_t saturated_sum(uint64_t a,uint64_t b) {return b>UINT64_MAX-a ? UINT64_MAX : a+b;}
/* Cold destruction only; packet storage contains wire bytes, never plaintext. */
/* Same guarantee as explicit_bzero without its byte loop in Zig libc: the
 * opaque asm keeps the zero stores. Release links the word-wise memset. */
static void wipe(void *bytes,size_t len) {
    if (!len) return;
    memset(bytes,0,len);
    __asm__ __volatile__("" : : "r"(bytes) : "memory");
}
static bool same_endpoint(nc_endpoint a,nc_endpoint b) {
    return a.port==b.port && !memcmp(a.ipv4,b.ipv4,4);
}
static int token_write(int fd) {
    uint64_t one=1;ssize_t n;
    do {n=write(fd,&one,sizeof one);} while (n<0 && errno==EINTR);
    if (n==(ssize_t)sizeof one || (n<0 && errno==EAGAIN)) return 0;
    return n<0 ? -1 : failed(EIO);
}
static int token_drain(int fd) {
    uint64_t value;ssize_t n;
    do {n=read(fd,&value,sizeof value);} while (n<0 && errno==EINTR);
    if (n==(ssize_t)sizeof value || (n<0 && errno==EAGAIN)) return 0;
    return n<0 ? -1 : failed(EIO);
}
static void socket_error(nc_udp_sender *w,int error,size_t tunnel) {
    /* Error and ordinal share one release CAS, so concurrent control errors
     * cannot overwrite the identity of the first failing socket. */
    int encoded=(error ? error : EIO)&0xffff;
    if (tunnel<NC_UDP_SENDER_MAX_SOCKETS) encoded|=(int)(tunnel+1)<<16;
    int expected=0;
    (void)atomic_compare_exchange_strong_explicit(&w->error,&expected,encoded,
        memory_order_acq_rel,memory_order_acquire);
    (void)token_write(w->ready);
}
static void first_error(nc_udp_sender *w,int error) { socket_error(w,error,SIZE_MAX); }
static bool stopping(const nc_udp_sender *w) {
    return atomic_load_explicit(&w->stop,memory_order_acquire) ||
        atomic_load_explicit(&w->error,memory_order_acquire);
}
static int do_poll(nc_udp_sender *w,struct pollfd *fds,nfds_t count,int timeout) {
#ifdef NC_TESTING
    if (w->hooks.poll) return w->hooks.poll(w->hooks.context,fds,count,timeout);
#else
    (void)w;
#endif
    return poll(fds,count,timeout);
}
/* A finite wait always includes the stop channel. In particular, an EAGAIN
 * retains the identical head/batch and never retries until POLLOUT (or a
 * connected socket's pending ICMP error, consumed by the next send). */
static int wait_work(nc_udp_sender *w,bool writable,const nc_udp_sender_socket *socket,size_t tunnel) {
    int fd=socket ? socket->fd : w->udp;
    bool connected=socket ? socket->connected : w->connected;
    struct pollfd fds[2]={{w->control,POLLIN,0},{fd,POLLOUT,0}};
    increment(&w->stats.poll_waits);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token token=nc_pipeline_enter(&w->worker_profile,
        writable ? NC_PIPELINE_WAIT_WRITABLE : NC_PIPELINE_WAIT_IDLE);
#endif
    int n=do_poll(w,fds,writable ? 2 : 1,WAIT_MS);int saved=errno;
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(&w->worker_profile,token);
#endif
    if (stopping(w)) return 0;
    if (n<0) {if (saved!=EINTR) first_error(w,saved);return 0;}
    if (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)) first_error(w,EIO);
    if (fds[0].revents&POLLIN) if (token_drain(w->control)<0) first_error(w,errno);
    if (writable && (fds[1].revents&(POLLHUP|POLLNVAL))) {
        if (tunnel<NC_UDP_SENDER_MAX_SOCKETS) {
            increment(&w->tunnels[tunnel].errors);increment(&w->stats.errors);
        }
        socket_error(w,(fds[1].revents&POLLNVAL) ? EBADF : EIO,tunnel);
    }
    if (writable && (fds[1].revents&POLLERR) && !connected) {
        if (tunnel<NC_UDP_SENDER_MAX_SOCKETS) {
            increment(&w->tunnels[tunnel].errors);increment(&w->stats.errors);
        }
        socket_error(w,EIO,tunnel);
    }
    return n>0 && writable &&
        (fds[1].revents&(POLLOUT|(connected ? POLLERR : 0))) && !stopping(w);
}
static void sender_finished(nc_udp_sender *w) {
    /* Keep an auto worker's TID live until STOP so repin cannot target a TID
     * recycled after a fatal send. Join ownership alone is insufficient. */
    if (w->cpu_auto) while (!atomic_load_explicit(&w->stop,memory_order_acquire)) {
        struct pollfd p={w->control,POLLIN,0};int n=poll(&p,1,WAIT_MS);
        if (n>0 && (p.revents&POLLIN)) (void)token_drain(w->control);
        if ((n<0 && errno!=EINTR) || (p.revents&(POLLERR|POLLHUP|POLLNVAL)))
            (void)poll(NULL,0,WAIT_MS);
    }
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_finish(&w->worker_profile);
#endif
    nc_thread_cpu_capture(&w->stats.cpu);
}
static inline __attribute__((always_inline)) void release_slot(nc_udp_sender *w,uint32_t head,bool group) {
    size_t slot=head%NC_UDP_SENDER_CAPACITY;
    /* engine_next writes only serialized wire output here: transport AEAD,
     * handshake/cookie packets or public CPS/junk. Release ownership without
     * scrubbing ciphertext; subsequent publication carries its exact length. */
    if (group) memset(&w->slots[slot],0,sizeof w->slots[slot]);
    else memset(&w->single_slots[slot],0,sizeof w->single_slots[slot]);
    atomic_store_explicit(&w->head,head+1,memory_order_release);
    /* An RMW even when false publishes HEAD to a producer which arms later;
     * otherwise its acquire recheck could miss our last free slot and sleep. */
    if (atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel))
        if (token_write(w->ready)<0) first_error(w,errno);
}
/* Keep the ordinary worker's release boundary out of its large send loop,
 * as before; both wrappers specialize away all mode and metadata choices. */
static void release_head(nc_udp_sender *w,uint32_t head) { release_slot(w,head,false); }
static void release_head_group(nc_udp_sender *w,uint32_t head) { release_slot(w,head,true); }
static ssize_t write_single(nc_udp_sender *w,int fd,const void *data,size_t len) {
#ifdef NC_TESTING
    if (w->hooks.write) return w->hooks.write(w->hooks.context,fd,data,len);
#else
    (void)w;
#endif
    return write(fd,data,len);
}
static inline __attribute__((always_inline)) ssize_t send_single(nc_udp_sender *w,
        const nc_udp_sender_socket *socket,uint32_t head,bool group) {
    size_t slot=head%NC_UDP_SENDER_CAPACITY;
    sender_single_slot *s=group ? &w->slots[slot].packet : &w->single_slots[slot];
    const void *data=w->payload+slot*NC_UDP_SENDER_WIRE_MAX;
    if ((group ? socket->connected : w->connected) &&
            same_endpoint(s->to,group ? socket->endpoint : w->endpoint)) {
        if (group ? socket->cheap : w->cheap) return write_single(w,group ? socket->fd : w->udp,data,s->len);
#ifdef NC_TESTING
        if (w->hooks.send) return w->hooks.send(w->hooks.context,(group ? socket->fd : w->udp),data,s->len,(MSG_DONTWAIT|MSG_NOSIGNAL));
#endif
        return send((group ? socket->fd : w->udp),data,s->len,(MSG_DONTWAIT|MSG_NOSIGNAL));
    }
    struct sockaddr_in to={.sin_family=AF_INET,.sin_port=htons(s->to.port)};
    memcpy(&to.sin_addr,s->to.ipv4,4);
#ifdef NC_TESTING
    if (w->hooks.sendto) return w->hooks.sendto(w->hooks.context,(group ? socket->fd : w->udp),data,s->len,
        (MSG_DONTWAIT|MSG_NOSIGNAL),(const struct sockaddr *)&to,sizeof to);
#endif
    return sendto((group ? socket->fd : w->udp),data,s->len,(MSG_DONTWAIT|MSG_NOSIGNAL),(const struct sockaddr *)&to,sizeof to);
}
static inline __attribute__((always_inline)) size_t batch_build(nc_udp_sender *w,uint32_t head,uint32_t tail,
        struct iovec vectors[NC_UDP_SENDER_GSO_MAX_SEGMENTS],size_t *length,bool group) {
    size_t first=head%NC_UDP_SENDER_CAPACITY;
    sender_single_slot *initial=group ? &w->slots[first].packet : &w->single_slots[first];
    size_t len=initial->len,count=1;
    vectors[0]=(struct iovec){w->payload+first*NC_UDP_SENDER_WIRE_MAX,len};
    *length=len;
    if (!w->stats.gso_enabled || !len) return 1;
    size_t available=(uint32_t)(tail-head);
    while (count<available && count<NC_UDP_SENDER_GSO_MAX_SEGMENTS) {
        size_t slot=(head+(uint32_t)count)%NC_UDP_SENDER_CAPACITY;
        sender_single_slot *next=group ? &w->slots[slot].packet : &w->single_slots[slot];
        if ((group && (w->slots[slot].tunnel!=w->slots[first].tunnel ||
                w->slots[slot].generation!=w->slots[first].generation)) ||
            next->len!=len || !same_endpoint(initial->to,next->to) ||
            len>NC_UDP_SENDER_WIRE_MAX-*length) break;
        vectors[count]=(struct iovec){w->payload+slot*NC_UDP_SENDER_WIRE_MAX,len};
        *length+=len;++count;
    }
    return count;
}
static inline __attribute__((always_inline)) ssize_t send_batch(nc_udp_sender *w,
        const nc_udp_sender_socket *socket,uint32_t head,struct iovec *vectors,size_t count,bool group) {
    size_t slot=head%NC_UDP_SENDER_CAPACITY;
    sender_single_slot *s=group ? &w->slots[slot].packet : &w->single_slots[slot];
    struct sockaddr_in to={.sin_family=AF_INET,.sin_port=htons(s->to.port)};
    memcpy(&to.sin_addr,s->to.ipv4,4);
    union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE(sizeof(uint16_t))];} control={0};
    struct msghdr message={.msg_iov=vectors,.msg_iovlen=count,
        .msg_control=control.bytes,.msg_controllen=sizeof control.bytes};
    if (!(group ? socket->connected : w->connected) ||
            !same_endpoint(s->to,group ? socket->endpoint : w->endpoint)) {
        message.msg_name=&to;message.msg_namelen=sizeof to;
    }
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);uint16_t segment=(uint16_t)s->len;
    c->cmsg_level=IPPROTO_UDP;c->cmsg_type=UDP_SEGMENT;c->cmsg_len=CMSG_LEN(sizeof segment);
    memcpy(CMSG_DATA(c),&segment,sizeof segment);
    /* UDP_SEGMENT only specifies payload segmentation. It does not override
     * IP_MTU_DISCOVER: all resulting IP headers inherit this socket's existing
     * IP_PMTUDISC_DONT policy (DF=0), set and checked by io.c. */
#ifdef NC_TESTING
    if (w->hooks.sendmsg) return w->hooks.sendmsg(w->hooks.context,(group ? socket->fd : w->udp),&message,(MSG_DONTWAIT|MSG_NOSIGNAL));
#endif
    return sendmsg((group ? socket->fd : w->udp),&message,(MSG_DONTWAIT|MSG_NOSIGNAL));
}
static bool gso_unsupported(int error) {
    return error==EINVAL || error==EIO || error==EOPNOTSUPP || error==ENOPROTOOPT;
}
static bool network_loss(const nc_udp_sender *w,const nc_udp_sender_socket *socket,int error,bool group) {
    return (group ? socket->connected : w->connected) && (error==ECONNREFUSED || error==EHOSTUNREACH || error==ENETUNREACH);
}
/* Constant group selects separate compiled loops: the single-socket worker
 * keeps its old slot path without group indexing, accounting or GSO checks. */
static inline __attribute__((always_inline)) void *sender_run(nc_udp_sender *w,bool group) {
    if (w->cpu_configured || w->cpu_auto || w->nice_configured || w->sched_idle) {
        int result=0;
        if (w->cpu_auto) {w->cpu_tid=syscall(SYS_gettid);if (w->cpu_tid<=0) result=-1;}
        else if (w->cpu_configured) result=nc_cpu_affinity_set(w->cpu);
        if (!result && w->nice_configured && nc_thread_nice_set(w->nice)<0) {
            int error=errno;result=-1;
            fprintf(stderr,"error field=thread_nice_sender line=0 code=%d errno=%d\n",(int)NC_SYS,error);
            errno=error;
        }
        if (!result && w->sched_idle && nc_thread_sched_set_idle()<0) {
            int error=errno;result=-1;
            fprintf(stderr,"error field=thread_sched_sender line=0 code=%d errno=%d\n",(int)NC_SYS,error);
            errno=error;
        }
        int error=result==0 ? 0 : (errno ? errno : EIO);
        (void)pthread_mutex_lock(&w->startup_mutex);
        w->startup_error=error;w->startup_done=true;
        if (error) atomic_store_explicit(&w->error,error,memory_order_release);
        (void)pthread_cond_signal(&w->startup_cond);
        (void)pthread_mutex_unlock(&w->startup_mutex);
        if (error) { nc_thread_cpu_capture(&w->stats.cpu);return NULL; }
    }
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_begin(&w->worker_profile);
#endif
    while (!stopping(w)) {
        uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
        uint32_t tail=atomic_load_explicit(&w->tail,memory_order_acquire);
        if (head==tail) {
            /* If producer kick wins, its release RMW publishes tail to this
             * acquire recheck; if arming wins, producer supplies the wake. */
            (void)atomic_exchange_explicit(&w->idle_armed,true,memory_order_acq_rel);
            tail=atomic_load_explicit(&w->tail,memory_order_acquire);
            if (head==tail) (void)wait_work(w,false,NULL,SIZE_MAX);
            (void)atomic_exchange_explicit(&w->idle_armed,false,memory_order_acq_rel);
            continue;
        }
        struct iovec vectors[NC_UDP_SENDER_GSO_MAX_SEGMENTS];size_t length=0;
        unsigned tunnel=group ? w->slots[head%NC_UDP_SENDER_CAPACITY].tunnel : 0;
        const nc_udp_sender_socket *socket=group ? &w->sockets[tunnel] : NULL;
        size_t count=batch_build(w,head,tail,vectors,&length,group);
        /* Vectors and selected prefix stay fixed across EAGAIN, even when the
         * producer appends slots. No head is released until a whole result. */
        for (;;) {
            if (stopping(w)) {sender_finished(w);return NULL;}
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_token token=nc_pipeline_enter(&w->worker_profile,NC_PIPELINE_SENDER_SEND);
#endif
            ssize_t n=count==1 ? send_single(w,socket,head,group) : send_batch(w,socket,head,vectors,count,group);
            int saved=errno;
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_leave(&w->worker_profile,token);
#endif
            if (n==(ssize_t)length) {
                for (size_t i=0;i<count;++i) {
                    increment(&w->stats.packets);
                    if (group) increment(&w->tunnels[tunnel].packets);
                }
                if (count>1) {
                    increment(&w->stats.gso_batches);
                    for (size_t i=0;i<count;++i) increment(&w->stats.gso_segments);
                }
#ifdef NC_PIPELINE_PROFILE
                nc_pipeline_count(&w->worker_profile,NC_PIPELINE_UDP_SENT_PACKETS,count);
#endif
                for (size_t i=0;i<count;++i) {
                    if (group) release_head_group(w,head+(uint32_t)i);
                    else release_head(w,head+(uint32_t)i);
                }
                break;
            }
            if (n<0 && saved==EINTR) continue;
            if (n<0 && (saved==EAGAIN || saved==EWOULDBLOCK)) {
                while (!stopping(w) && !wait_work(w,true,socket,group ? tunnel : SIZE_MAX)) { }
                continue;
            }
            if (n<0 && count>1 && gso_unsupported(saved)) {
                w->stats.gso_enabled=false;increment(&w->stats.gso_fallbacks);
                /* The container log keeps only its tail, so a single warning line
                 * can be gone by exit. The final counters always report this. */
                w->stats.gso_fallback_errno=saved;w->stats.gso_fallback_count=count;
                w->stats.gso_fallback_segment=group ? w->slots[head%NC_UDP_SENDER_CAPACITY].packet.len :
                    w->single_slots[head%NC_UDP_SENDER_CAPACITY].len;
                fprintf(stderr,"warning field=udp_gso disabled=1 errno=%d\n",saved);
                /* Kernel rejected the whole datagram. Keep every slot; send
                 * head singly now and remaining prefix in subsequent rounds. */
                count=1;length=group ? w->slots[head%NC_UDP_SENDER_CAPACITY].packet.len :
                    w->single_slots[head%NC_UDP_SENDER_CAPACITY].len;
                continue;
            }
            if (n<0 && network_loss(w,socket,saved,group)) {
                for (size_t i=0;i<count;++i) {
                    increment(&w->stats.icmp_errors);
                    if (group) increment(&w->tunnels[tunnel].icmp_errors);
                }
                for (size_t i=0;i<count;++i) {
                    if (group) release_head_group(w,head+(uint32_t)i);
                    else release_head(w,head+(uint32_t)i);
                }
                break; /* Network loss consumes nonces, never sent-packet counts. */
            }
            increment(&w->stats.errors);
            /* A short UDP response is an error, never a suffix retry. Leave
             * the head and every successor owned until owner STOP/join. */
            if (group) increment(&w->tunnels[tunnel].errors);
            socket_error(w,n<0 ? saved : EIO,group ? tunnel : SIZE_MAX);sender_finished(w);return NULL;
        }
    }
    sender_finished(w);return NULL;
}
static void *sender(void *argument) { return sender_run(argument,false); }
static void *sender_group(void *argument) { return sender_run(argument,true); }
int nc_udp_sender_create(bool gso,nc_udp_sender **out) {
    if (!out) return failed(EINVAL);
    *out=NULL;nc_udp_sender *w=aligned_alloc(NC_UDP_SENDER_CACHE_LINE,sizeof *w);
    if (!w) return -1;
    memset(w,0,sizeof *w);
    w->ready=w->control=w->udp=-1;
    atomic_init(&w->head,0);atomic_init(&w->tail,0);
    atomic_init(&w->stop,false);atomic_init(&w->waiting,false);atomic_init(&w->idle_armed,false);
    atomic_init(&w->error,0);w->stats.gso_enabled=gso;
    w->payload=calloc(NC_UDP_SENDER_CAPACITY,NC_UDP_SENDER_WIRE_MAX);
    if (!w->payload) goto fail;
    w->ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);if (w->ready<0) goto fail;
    w->control=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);if (w->control<0) goto fail;
    *out=w;return 0;
fail: {
    int saved=errno;
    if (w->ready>=0) (void)close(w->ready);
    if (w->payload) {wipe(w->payload,NC_UDP_SENDER_CAPACITY*NC_UDP_SENDER_WIRE_MAX);free(w->payload);}
    free(w);return failed(saved);
} }
static int cpu_startup_prepare(nc_udp_sender *w) {
    if (!w->startup_mutex_ready) {
        int error=pthread_mutex_init(&w->startup_mutex,NULL);if (error) return failed(error);
        w->startup_mutex_ready=true;
    }
    if (!w->startup_cond_ready) {
        int error=pthread_cond_init(&w->startup_cond,NULL);if (error) return failed(error);
        w->startup_cond_ready=true;
    }
    return 0;
}
int nc_udp_sender_set_cheap(nc_udp_sender *w,bool cheap) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    w->cheap=cheap;return 0;
}
int nc_udp_sender_set_cpu(nc_udp_sender *w,unsigned cpu) {
    if (!w || cpu>63 || w->cpu_auto) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->cpu=cpu;w->cpu_configured=true;return 0;
}
int nc_udp_sender_set_nice(nc_udp_sender *w,int value) {
    if (!w || value < -20 || value>19) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->nice=value;w->nice_configured=true;return 0;
}
int nc_udp_sender_set_sched_idle(nc_udp_sender *w) {
    if (!w) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->sched_idle=true;return 0;
}
int nc_udp_sender_enable_auto_cpu(nc_udp_sender *w) {
    if (!w || w->cpu_configured) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    if (cpu_startup_prepare(w)<0) return -1;
    w->cpu_auto=true;return 0;
}
int nc_udp_sender_repin(nc_udp_sender *w,int cpu,const nc_cpu_mask *original) {
    if (!w || !w->cpu_auto || !w->running || w->cpu_tid<=0 || cpu < -1) return failed(EINVAL);
    return cpu<0 ? nc_cpu_affinity_restore_tid(w->cpu_tid,original) :
        nc_cpu_affinity_set_tid(w->cpu_tid,(unsigned)cpu);
}
int nc_udp_sender_set_mask(nc_udp_sender *w,const nc_cpu_mask *mask) {
    if (!w || !w->cpu_auto || !w->running || w->cpu_tid<=0) return failed(EINVAL);
    return nc_cpu_affinity_mask_tid(w->cpu_tid,mask);
}
static int validate_socket(const nc_udp_sender_socket *socket) {
    if (!socket || socket->fd<0 || (socket->connected && !socket->endpoint.port) ||
        (socket->cheap && !socket->connected)) return failed(EINVAL);
    int flags=fcntl(socket->fd,F_GETFL);if (flags<0) return -1;
    return (flags&O_NONBLOCK) ? 0 : failed(EINVAL);
}
static int launch(nc_udp_sender *w) {
    sigset_t mask;int error=pthread_sigmask(SIG_BLOCK,NULL,&mask);
    if (error) return failed(error);
    if (sigismember(&mask,SIGTERM)!=1 || sigismember(&mask,SIGINT)!=1) return failed(EPERM);
    if (token_drain(w->ready)<0 || token_drain(w->control)<0) return -1;
    atomic_store_explicit(&w->error,0,memory_order_relaxed);
    atomic_store_explicit(&w->stop,false,memory_order_relaxed);
    atomic_store_explicit(&w->waiting,false,memory_order_relaxed);
    atomic_store_explicit(&w->idle_armed,false,memory_order_relaxed);
    w->need_kick=false;w->reserved=false;
    if (w->cpu_configured || w->cpu_auto || w->nice_configured || w->sched_idle) {w->startup_done=false;w->startup_error=0;w->cpu_tid=0;}
    pthread_attr_t attr;error=pthread_attr_init(&attr);if (error) return failed(error);
    error=pthread_attr_setstacksize(&attr,STACK_BYTES);
    if (!error) error=pthread_attr_setguardsize(&attr,GUARD_BYTES);
    size_t stack=0,guard=0;
    if (!error) error=pthread_attr_getstacksize(&attr,&stack);
    if (!error) error=pthread_attr_getguardsize(&attr,&guard);
    if (!error && (stack!=STACK_BYTES || guard!=GUARD_BYTES)) error=EINVAL;
    if (!error) {error=pthread_create(&w->thread,&attr,w->socket_count>1 ? sender_group : sender,w);if (!error) w->running=true;}
    int destroyed=pthread_attr_destroy(&attr);
    if (error) return failed(error);
    if (destroyed) {first_error(w,destroyed);return failed(destroyed);}
    if (w->cpu_configured || w->cpu_auto || w->nice_configured || w->sched_idle) {
        int waited=pthread_mutex_lock(&w->startup_mutex);
        if (!waited) {
            while (!w->startup_done && !waited) waited=pthread_cond_wait(&w->startup_cond,&w->startup_mutex);
            int startup_error=waited ? waited : w->startup_error;
            int unlocked=pthread_mutex_unlock(&w->startup_mutex);
            waited=startup_error ? startup_error : unlocked;
        }
        if (waited) {
            if ((w->socket_count>1 ? nc_udp_sender_pause(w) : nc_udp_sender_stop(w))<0) return -1;
            return failed(waited);
        }
    }
    return 0;
}
int nc_udp_sender_start(nc_udp_sender *w,int fd,bool connected,nc_endpoint endpoint) {
    if (!w) return failed(EINVAL);
    nc_udp_sender_socket socket={.fd=fd,.connected=connected,.cheap=w->cheap,.endpoint=endpoint};
    if (validate_socket(&socket)<0) return -1;
    if (w->running || w->paused) return failed(EBUSY);
    w->udp=fd;w->connected=connected;w->endpoint=endpoint;w->socket_count=1;
    return launch(w);
}
int nc_udp_sender_start_group(nc_udp_sender *w,const nc_udp_sender_socket *sockets,size_t count) {
    if (!w || !sockets || count<2 || count>NC_UDP_SENDER_MAX_SOCKETS) return failed(EINVAL);
    if (w->running || w->paused) return failed(EBUSY);
    for (size_t i=0;i<count;++i) {
        if (validate_socket(&sockets[i])<0) return -1;
        for (size_t j=0;j<i;++j) if (sockets[i].fd==sockets[j].fd) return failed(EINVAL);
    }
    memcpy(w->sockets,sockets,count*sizeof *sockets);w->socket_count=count;
    /* Only control participates in the idle wait. Actual group sends and
     * writable waits always use the corresponding immutable snapshot. */
    w->udp=sockets[0].fd;w->connected=sockets[0].connected;w->endpoint=sockets[0].endpoint;
    return launch(w);
}
int nc_udp_sender_acquire(nc_udp_sender *w,nc_buf *wire) {
    if (!w || !wire) return failed(EINVAL);
    if (!w->running || w->reserved || atomic_load_explicit(&w->stop,memory_order_acquire)) return failed(EBUSY);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);if (error) return failed(error&0xffff);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=atomic_load_explicit(&w->head,memory_order_acquire);
    if ((uint32_t)(tail-head)==NC_UDP_SENDER_CAPACITY) {
        (void)atomic_exchange_explicit(&w->waiting,true,memory_order_acq_rel);
        head=atomic_load_explicit(&w->head,memory_order_acquire);
        if ((uint32_t)(tail-head)==NC_UDP_SENDER_CAPACITY) {
            increment(&w->stats.queue_full);return failed(EAGAIN);
        }
        (void)atomic_exchange_explicit(&w->waiting,false,memory_order_acq_rel);
    }
    *wire=(nc_buf){w->payload+(tail%NC_UDP_SENDER_CAPACITY)*NC_UDP_SENDER_WIRE_MAX,
        NC_UDP_SENDER_WIRE_MAX,0};
    w->reserved=true;return 0;
}
int nc_udp_sender_publish(nc_udp_sender *w,size_t len,nc_endpoint to,nc_kind kind) {
    if (!w || !w->running || !w->reserved || len>NC_UDP_SENDER_WIRE_MAX || !to.port) return failed(EINVAL);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    w->single_slots[tail%NC_UDP_SENDER_CAPACITY]=(sender_single_slot){len,to,kind};
    w->reserved=false;
    atomic_store_explicit(&w->tail,tail+1,memory_order_release);
    w->need_kick=true;return 0;
}
int nc_udp_sender_publish_tunnel(nc_udp_sender *w,size_t len,nc_endpoint to,nc_kind kind,
        unsigned tunnel,uint64_t generation) {
    if (!w || w->socket_count<2 || tunnel>=w->socket_count || generation!=w->sockets[tunnel].generation) return failed(EINVAL);
    if (!w->running || !w->reserved || w->sockets[tunnel].fd<0 || len>NC_UDP_SENDER_WIRE_MAX || !to.port) return failed(EINVAL);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    w->slots[tail%NC_UDP_SENDER_CAPACITY]=(sender_slot){{len,to,kind},tunnel,generation};
    w->reserved=false;atomic_store_explicit(&w->tail,tail+1,memory_order_release);
    w->need_kick=true;return 0;
}
bool nc_udp_sender_idle(const nc_udp_sender *w) {
    if (!w || !w->running) return false;
    uint32_t head=atomic_load_explicit(&w->head,memory_order_acquire);
    return head==atomic_load_explicit(&w->tail,memory_order_relaxed);
}
static inline __attribute__((always_inline)) int send_reserved(nc_udp_sender *w,size_t len,
        const nc_udp_sender_socket *socket,unsigned tunnel,bool group) {
    if (!w || !w->running || !w->reserved || !(group ? socket->cheap : w->cheap) ||
        !(group ? socket->connected : w->connected) || len>NC_UDP_SENDER_WIRE_MAX) return failed(EINVAL);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);
    if (error) return failed(error&0xffff);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint8_t *data=w->payload+(tail%NC_UDP_SENDER_CAPACITY)*NC_UDP_SENDER_WIRE_MAX;
    ssize_t n;
    do {n=write_single(w,group ? socket->fd : w->udp,data,len);} while (n<0 && errno==EINTR);
    int saved=errno;
    /* Just like worker completion, releasing wire bytes needs no scrub. */
    if (n==(ssize_t)len) {
        increment(&w->stats.inline_packets);
        if (group) increment(&w->inline_tunnels[tunnel].inline_packets);
        w->reserved=false;return 0;
    }
    if (n<0 && (saved==EAGAIN || saved==EWOULDBLOCK || saved==ENOBUFS)) {
        increment(&w->stats.inline_deferred);return 1;
    }
    if (n<0 && network_loss(w,socket,saved,group)) {
        increment(&w->inline_icmp_errors);
        if (group) increment(&w->inline_tunnels[tunnel].icmp_errors);
        w->reserved=false;return 0;
    }
    increment(&w->inline_errors);error=n<0 ? saved : EIO;
    if (group) increment(&w->inline_tunnels[tunnel].errors);
    socket_error(w,error,group ? tunnel : SIZE_MAX);return failed(error);
}
int nc_udp_sender_send_reserved(nc_udp_sender *w,size_t len) {
    if (!w) return failed(EINVAL);
    return send_reserved(w,len,NULL,0,false);
}
int nc_udp_sender_send_reserved_tunnel(nc_udp_sender *w,size_t len,unsigned tunnel,uint64_t generation) {
    if (!w || w->socket_count<2 || tunnel>=w->socket_count || generation!=w->sockets[tunnel].generation) return failed(EINVAL);
    if (w->sockets[tunnel].fd<0) return failed(EINVAL);
    return send_reserved(w,len,&w->sockets[tunnel],tunnel,true);
}
/* The engine returned EMPTY or AGAIN and left the reservation unwritten. */
int nc_udp_sender_unreserve(nc_udp_sender *w) {
    if (!w || !w->reserved) return failed(EINVAL);
    w->reserved=false;return 0;
}
int nc_udp_sender_cancel(nc_udp_sender *w) {
    if (!w || !w->reserved) return failed(EINVAL);
    w->reserved=false;return 0;
}
int nc_udp_sender_kick(nc_udp_sender *w) {
    if (!w) return failed(EINVAL);
    if (!w->running) return failed(EBUSY);
    int error=atomic_load_explicit(&w->error,memory_order_acquire);if (error) return failed(error&0xffff);
    if (!w->need_kick) return 0;
    w->need_kick=false;
    /* The RMW must release tail even when idle_armed was false. */
    if (!atomic_exchange_explicit(&w->idle_armed,false,memory_order_acq_rel)) return 0;
    if (token_write(w->control)<0) {error=errno;first_error(w,error);return failed(error);}
    increment(&w->stats.wakeups);return 0;
}
int nc_udp_sender_ready_fd(const nc_udp_sender *w) {return w ? w->ready : -1;}
int nc_udp_sender_error(const nc_udp_sender *w) {
    return w ? atomic_load_explicit(&w->error,memory_order_acquire)&0xffff : 0;
}
bool nc_udp_sender_full(const nc_udp_sender *w) {
    if (!w || !w->running) return false;
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    uint32_t head=atomic_load_explicit(&w->head,memory_order_acquire);
    return (uint32_t)(tail-head)==NC_UDP_SENDER_CAPACITY;
}
int nc_udp_sender_acknowledge(nc_udp_sender *w) {
    if (!w) return failed(EINVAL);
    if (token_drain(w->ready)<0) first_error(w,errno);
    int error=nc_udp_sender_error(w);return error ? failed(error) : 0;
}
#ifdef NC_PIPELINE_PROFILE
static void profile_add(nc_pipeline_profile *p,uint64_t *n,uint64_t add) {
    if (add>UINT64_MAX-*n) {*n=UINT64_MAX;p->saturated=true;} else *n+=add;
}
static void metric_merge(nc_pipeline_profile *p,nc_pipeline_metric *to,const nc_pipeline_metric *from) {
#define ADD_FIELD(field) profile_add(p,&to->field,from->field)
    ADD_FIELD(calls);ADD_FIELD(samples);ADD_FIELD(failed);ADD_FIELD(zero_cpu);
    ADD_FIELD(wall_ns);ADD_FIELD(user_ns);ADD_FIELD(system_ns);ADD_FIELD(cpu_ns);
#undef ADD_FIELD
    if (from->max_wall_ns>to->max_wall_ns) to->max_wall_ns=from->max_wall_ns;
    if (from->max_cpu_ns>to->max_cpu_ns) to->max_cpu_ns=from->max_cpu_ns;
}
static void profile_merge(nc_pipeline_profile *to,const nc_pipeline_profile *from) {
    if (!from->begun) return;
    if (!to->begun) {
        to->begun=true;to->begin=from->begin;to->begin.user=to->begin.system=0;
        to->end.user=to->end.system=0;to->end.cpu_ok=true;
    }
    to->finished=from->finished;to->end.wall=from->end.wall;to->end.wall_ok=from->end.wall_ok;
    if (!from->begin.cpu_ok || !from->end.cpu_ok ||
        from->end.user<from->begin.user || from->end.system<from->begin.system) to->end.cpu_ok=false;
    else {
        profile_add(to,&to->end.user,from->end.user-from->begin.user);
        profile_add(to,&to->end.system,from->end.system-from->begin.system);
    }
    for (unsigned i=0;i<NC_PIPELINE_STAGE_COUNT;++i) {
        metric_merge(to,&to->stages[i],&from->stages[i]);metric_merge(to,&to->first[i],&from->first[i]);
    }
    metric_merge(to,&to->queue,&from->queue);metric_merge(to,&to->queue_first,&from->queue_first);
    for (unsigned i=0;i<NC_PIPELINE_COUNTER_COUNT;++i) profile_add(to,&to->counters[i],from->counters[i]);
    profile_add(to,&to->probe_failures,from->probe_failures);profile_add(to,&to->invalid,from->invalid);
    to->saturated=to->saturated || from->saturated;
}
#endif
int nc_udp_sender_pause(nc_udp_sender *w) {
    if (!w) return failed(EINVAL);
    if (!w->running) return 0;
    atomic_store_explicit(&w->stop,true,memory_order_release);
    if (token_write(w->control)<0) first_error(w,errno);
    int error=pthread_join(w->thread,NULL);if (error) return failed(error);
    w->running=false;w->paused=true;w->need_kick=w->reserved=false;
    atomic_store_explicit(&w->waiting,false,memory_order_relaxed);
    atomic_store_explicit(&w->idle_armed,false,memory_order_relaxed);
#ifdef NC_PIPELINE_PROFILE
    /* Metrics and packet counters accumulate across socket generations; CPU
     * lifetime uses the sum of each joined worker's own thread CPU delta. */
    profile_merge(&w->lifetime_profile,&w->worker_profile);
    memset(&w->worker_profile,0,sizeof w->worker_profile);
#endif
    return 0;
}
int nc_udp_sender_replace_socket(nc_udp_sender *w,unsigned tunnel,const nc_udp_sender_socket *socket) {
    if (!w || w->running || !w->paused || w->socket_count<2 || tunnel>=w->socket_count)
        return failed(EINVAL);
    if (!socket || socket->fd<-1) return failed(EINVAL);
    if (socket->fd<0) {
        if (w->sockets[tunnel].fd<0 || socket->generation!=w->sockets[tunnel].generation)
            return failed(EINVAL);
    } else {
        if (validate_socket(socket)<0) return -1;
        if (socket->generation<=w->sockets[tunnel].generation) return failed(EINVAL);
        for (size_t i=0;i<w->socket_count;++i)
            if (i!=tunnel && socket->fd==w->sockets[i].fd) return failed(EINVAL);
    }
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed),write=head;
    for (uint32_t read=head;read!=tail;++read) {
        size_t from=read%NC_UDP_SENDER_CAPACITY;sender_slot slot=w->slots[from];
        if (slot.tunnel==tunnel) {
            increment(&w->stats.cancelled);increment(&w->tunnels[tunnel].cancelled);continue;
        }
        size_t to=write%NC_UDP_SENDER_CAPACITY;
        if (to!=from) {
            memmove(w->payload+to*NC_UDP_SENDER_WIRE_MAX,w->payload+from*NC_UDP_SENDER_WIRE_MAX,slot.packet.len);
            w->slots[to]=slot;
        }
        ++write;
    }
    for (uint32_t cursor=write;cursor!=tail;++cursor)
        memset(&w->slots[cursor%NC_UDP_SENDER_CAPACITY],0,sizeof w->slots[0]);
    atomic_store_explicit(&w->tail,write,memory_order_relaxed);
    w->sockets[tunnel]=*socket;
    if (nc_udp_sender_error_tunnel(w)==tunnel)
        atomic_store_explicit(&w->error,0,memory_order_relaxed);
    return 0;
}
int nc_udp_sender_resume(nc_udp_sender *w) {
    if (!w || w->running || !w->paused || w->socket_count<2) return failed(EINVAL);
    int error=nc_udp_sender_error(w);if (error) return failed(error);
    int result=launch(w);
    if (!result) w->paused=false;
    return result;
}
int nc_udp_sender_stop(nc_udp_sender *w) {
    if (!w) return 0;
    if (w->running && nc_udp_sender_pause(w)<0) return -1;
    if (!w->paused) return 0;
    w->paused=false;w->udp=-1;w->connected=false;memset(&w->endpoint,0,sizeof w->endpoint);
    w->need_kick=w->reserved=false;
    uint32_t head=atomic_load_explicit(&w->head,memory_order_relaxed);
    uint32_t tail=atomic_load_explicit(&w->tail,memory_order_relaxed);
    while (head!=tail) {
        increment(&w->stats.cancelled);
        if (w->socket_count>1) increment(&w->tunnels[w->slots[head%NC_UDP_SENDER_CAPACITY].tunnel].cancelled);
        ++head;
    }
    memset(w->slots,0,sizeof w->slots);memset(w->single_slots,0,sizeof w->single_slots);
    atomic_store_explicit(&w->head,tail,memory_order_relaxed);
    return 0;
}
size_t nc_udp_sender_error_tunnel(const nc_udp_sender *w) {
    if (!w) return SIZE_MAX;
    unsigned encoded=(unsigned)atomic_load_explicit(&w->error,memory_order_acquire)>>16;
    return encoded ? encoded-1u : SIZE_MAX;
}
int nc_udp_sender_tunnel_statistics(const nc_udp_sender *w,unsigned tunnel,nc_udp_sender_tunnel_stats *out) {
    if (!w || !out || w->socket_count==1 ||
        tunnel>=(w->socket_count ? w->socket_count : NC_UDP_SENDER_MAX_SOCKETS)) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    /* The final group report may run after an earlier worker failed startup,
     * before any socket snapshot was handed to this sender. */
    *out=w->tunnels[tunnel];
    out->inline_packets=w->inline_tunnels[tunnel].inline_packets;
    out->errors=saturated_sum(out->errors,w->inline_tunnels[tunnel].errors);
    out->icmp_errors=saturated_sum(out->icmp_errors,w->inline_tunnels[tunnel].icmp_errors);
    return 0;
}
bool nc_udp_sender_joined(const nc_udp_sender *w) {return !w || !w->running;}
int nc_udp_sender_statistics(const nc_udp_sender *w,nc_udp_sender_stats *out) {
    if (!w || !out) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    *out=w->stats;
    out->errors=saturated_sum(out->errors,w->inline_errors);
    out->icmp_errors=saturated_sum(out->icmp_errors,w->inline_icmp_errors);
    return 0;
}
#ifdef NC_PIPELINE_PROFILE
int nc_udp_sender_profile_snapshot(const nc_udp_sender *w,nc_pipeline_profile *out) {
    if (!w || !out) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    *out=w->lifetime_profile;return 0;
}
#endif
#ifdef NC_TESTING
int nc_udp_sender_test_configure(nc_udp_sender *w,const nc_udp_sender_test_hooks *hooks) {
    if (!w || !hooks) return failed(EINVAL);
    if (w->running) return failed(EBUSY);
    w->hooks=*hooks;return 0;
}
bool nc_udp_sender_test_released(const nc_udp_sender *w) {
    if (!w || w->running || w->reserved) return false;
    if (atomic_load_explicit(&w->head,memory_order_relaxed)!=
        atomic_load_explicit(&w->tail,memory_order_relaxed)) return false;
    const uint8_t *slots=(const uint8_t *)w->slots;
    for (size_t i=0;i<sizeof w->slots;++i) if (slots[i]) return false;
    slots=(const uint8_t *)w->single_slots;
    for (size_t i=0;i<sizeof w->single_slots;++i) if (slots[i]) return false;
    return true;
}
#endif
int nc_udp_sender_destroy(nc_udp_sender *w) {
    if (!w) return 0;
    if (w->running) return failed(EBUSY);
    if (w->paused && nc_udp_sender_stop(w)<0) return -1;
    if (w->startup_cond_ready) {
        int error=pthread_cond_destroy(&w->startup_cond);if (error) return failed(error);w->startup_cond_ready=false;
    }
    if (w->startup_mutex_ready) {
        int error=pthread_mutex_destroy(&w->startup_mutex);if (error) return failed(error);w->startup_mutex_ready=false;
    }
    int error=0;if (close(w->ready)<0) error=errno;
    if (close(w->control)<0 && !error) error=errno;
    wipe(w->payload,NC_UDP_SENDER_CAPACITY*NC_UDP_SENDER_WIRE_MAX);free(w->payload);
    wipe(w,sizeof *w);free(w);return error ? failed(error) : 0;
}
