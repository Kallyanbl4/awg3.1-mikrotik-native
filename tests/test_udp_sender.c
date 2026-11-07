#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "support.h"
#include "../src/linux/udp_sender.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/udp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Real threads/eventfds, isolated immutable syscall hooks. The fixture gates
 * the initial idle poll so a whole ring is published before consumption.
 * No global adapter journal is touched by a worker. */
enum { LOG_CAP=256, WAIT_MS=3000 };
typedef struct {
    int fd; unsigned id; size_t len; nc_endpoint to;
} sender_record;
typedef struct {
    pthread_mutex_t lock; pthread_cond_t changed;
    bool entered,released;
    atomic_uint attempts,accepted,writable_polls;
    unsigned singles,sends,sendtos,writes,batches,batch_sizes[LOG_CAP]; size_t batch_bytes[LOG_CAP];
    sender_record records[LOG_CAP];
    int send_error,batch_error; bool always_again,short_send,short_batch;
    nc_endpoint connected;
} sender_fixture;
static const nc_endpoint endpoint_a={{127,0,0,1},41001};
static const nc_endpoint endpoint_b={{127,0,0,1},41002};

static uint64_t sender_ms(void) {
    struct timespec now;NC_ASSERT(clock_gettime(CLOCK_MONOTONIC,&now)==0);
    return (uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u;
}
static void pause_ms(void) {
    struct timespec delay={0,1000000};while (nanosleep(&delay,&delay)<0) NC_ASSERT(errno==EINTR);
}
static void wait_count(atomic_uint *value,unsigned expected) {
    uint64_t until=sender_ms()+WAIT_MS;
    while (atomic_load_explicit(value,memory_order_acquire)<expected && sender_ms()<until) pause_ms();
    NC_ASSERT(atomic_load_explicit(value,memory_order_acquire)>=expected);
}
static void fixture_init(sender_fixture *f) {
    memset(f,0,sizeof *f);NC_ASSERT(pthread_mutex_init(&f->lock,NULL)==0);
    NC_ASSERT(pthread_cond_init(&f->changed,NULL)==0);
    atomic_init(&f->attempts,0);atomic_init(&f->accepted,0);atomic_init(&f->writable_polls,0);
    f->connected=endpoint_a;
}
static void fixture_finish(sender_fixture *f) {
    NC_ASSERT(pthread_cond_destroy(&f->changed)==0);NC_ASSERT(pthread_mutex_destroy(&f->lock)==0);
}
static int fake_poll(void *opaque,struct pollfd *fds,nfds_t count,int timeout) {
    sender_fixture *f=opaque;bool writable=false;
    for (nfds_t i=0;i<count;++i) if (fds[i].events&POLLOUT) writable=true;
    if (!writable) {
        NC_ASSERT(pthread_mutex_lock(&f->lock)==0);
        f->entered=true;NC_ASSERT(pthread_cond_broadcast(&f->changed)==0);
        while (!f->released) NC_ASSERT(pthread_cond_wait(&f->changed,&f->lock)==0);
        NC_ASSERT(pthread_mutex_unlock(&f->lock)==0);
        return poll(fds,count,timeout);
    }
    atomic_fetch_add_explicit(&f->writable_polls,1,memory_order_release);
    NC_ASSERT(timeout>=0 && timeout<=1000);
    if (f->always_again) {
        /* A genuinely blocked transport: only the control event can wake it.
         * This proves STOP interrupts waiting with a full retained ring. */
        struct pollfd control[4];NC_ASSERT(count<=4);
        memcpy(control,fds,count*sizeof *fds);
        for (nfds_t i=0;i<count;++i) if (control[i].events&POLLOUT) control[i].fd=-1;
        int n=poll(control,count,timeout);
        for (nfds_t i=0;i<count;++i) fds[i].revents=control[i].revents;
        return n;
    }
    for (nfds_t i=0;i<count;++i) fds[i].revents=(short)(fds[i].events&POLLOUT);
    return 1;
}
static nc_endpoint address_of(const struct sockaddr *address,socklen_t len) {
    NC_ASSERT(address && len==sizeof(struct sockaddr_in));
    const struct sockaddr_in *in=(const struct sockaddr_in *)address;
    NC_ASSERT(in->sin_family==AF_INET);nc_endpoint to={.port=ntohs(in->sin_port)};
    memcpy(to.ipv4,&in->sin_addr,4);return to;
}
static unsigned id_of(const void *data,size_t len) {
    NC_ASSERT(data && len>=4);const uint8_t *p=data;
    return (unsigned)p[0]|((unsigned)p[1]<<8)|((unsigned)p[2]<<16)|((unsigned)p[3]<<24);
}
static void record(sender_fixture *f,int fd,const void *data,size_t len,nc_endpoint to) {
    unsigned slot=atomic_load_explicit(&f->accepted,memory_order_relaxed);NC_ASSERT(slot<LOG_CAP);
    unsigned id=len ? id_of(data,len) : 0;const uint8_t *p=data;
    for (size_t i=4;i<len;++i) NC_ASSERT(p[i]==(uint8_t)(id*17u+i*11u));
    f->records[slot]=(sender_record){fd,id,len,to};
    atomic_store_explicit(&f->accepted,slot+1,memory_order_release);
}
static ssize_t one_send(sender_fixture *f,int fd,const void *data,size_t len,nc_endpoint to) {
    atomic_fetch_add_explicit(&f->attempts,1,memory_order_release);++f->singles;
    if (f->send_error || f->always_again) {
        int error=f->always_again ? EAGAIN : f->send_error;f->send_error=0;errno=error;return -1;
    }
    if (f->short_send) return (ssize_t)len-1;
    record(f,fd,data,len,to);return (ssize_t)len;
}
static ssize_t fake_send(void *opaque,int fd,const void *data,size_t len,int flags) {
    sender_fixture *f=opaque;NC_ASSERT((flags&MSG_DONTWAIT) && (flags&MSG_NOSIGNAL));
    ++f->sends;return one_send(f,fd,data,len,f->connected);
}
static ssize_t fake_sendto(void *opaque,int fd,const void *data,size_t len,int flags,
                           const struct sockaddr *address,socklen_t address_len) {
    sender_fixture *f=opaque;NC_ASSERT((flags&MSG_DONTWAIT) && (flags&MSG_NOSIGNAL));
    ++f->sendtos;return one_send(f,fd,data,len,address_of(address,address_len));
}
static ssize_t fake_write(void *opaque,int fd,const void *data,size_t len) {
    sender_fixture *f=opaque;NC_ASSERT(fcntl(fd,F_GETFL)&O_NONBLOCK);
    ++f->writes;return one_send(f,fd,data,len,f->connected);
}
static ssize_t fake_sendmsg(void *opaque,int fd,const struct msghdr *msg,int flags) {
    sender_fixture *f=opaque;unsigned index=f->batches++;
    atomic_fetch_add_explicit(&f->attempts,1,memory_order_release);
    NC_ASSERT(index<LOG_CAP && (flags&MSG_DONTWAIT) && (flags&MSG_NOSIGNAL));
    NC_ASSERT(msg && msg->msg_iovlen>=2 && (unsigned)msg->msg_iovlen<=NC_UDP_SENDER_GSO_MAX_SEGMENTS);
    struct cmsghdr *control=CMSG_FIRSTHDR((struct msghdr *)msg);
    NC_ASSERT(control && control->cmsg_level==IPPROTO_UDP && control->cmsg_type==UDP_SEGMENT);
    NC_ASSERT(control->cmsg_len==CMSG_LEN(sizeof(uint16_t)));
    uint16_t size=0;memcpy(&size,CMSG_DATA(control),sizeof size);size_t total=0;
    for (size_t i=0;i<(size_t)msg->msg_iovlen;++i) { NC_ASSERT(msg->msg_iov[i].iov_len==size);total+=size; }
    NC_ASSERT(total<=65507);f->batch_sizes[index]=(unsigned)msg->msg_iovlen;f->batch_bytes[index]=total;
    if (f->batch_error) { int error=f->batch_error;f->batch_error=0;errno=error;return -1; }
    if (f->short_batch) return (ssize_t)total-1;
    nc_endpoint to=msg->msg_name ? address_of(msg->msg_name,msg->msg_namelen) : f->connected;
    for (size_t i=0;i<(size_t)msg->msg_iovlen;++i) record(f,fd,msg->msg_iov[i].iov_base,msg->msg_iov[i].iov_len,to);
    return (ssize_t)total;
}
static int own_socket(void) {
    /* Native descriptor lifetime/fcntl, while IPv4 sends themselves use the
     * immutable hooks. AF_UNIX is allowed in network-restricted sandboxes. */
    int pair[2];NC_ASSERT(socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)==0);
    NC_ASSERT(close(pair[1])==0);return pair[0];
}
static nc_udp_sender *started_mode(sender_fixture *f,int fd,bool gso,bool connected,bool cheap,sigset_t *old) {
    sigset_t signals;sigemptyset(&signals);sigaddset(&signals,SIGTERM);sigaddset(&signals,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&signals,old)==0);fixture_init(f);
    nc_udp_sender *w=NULL;NC_ASSERT(nc_udp_sender_create(gso,&w)==0 && w);
    nc_udp_sender_test_hooks hooks={.context=f,.send=fake_send,.sendto=fake_sendto,
        .sendmsg=fake_sendmsg,.poll=fake_poll,.write=fake_write};
    NC_ASSERT(nc_udp_sender_test_configure(w,&hooks)==0);
    if (cheap) NC_ASSERT(nc_udp_sender_set_cheap(w,true)==0);
    NC_ASSERT(nc_udp_sender_start(w,fd,connected,endpoint_a)==0);
    uint64_t until=sender_ms()+WAIT_MS;bool entered=false;
    while (!entered && sender_ms()<until) {
        NC_ASSERT(pthread_mutex_lock(&f->lock)==0);entered=f->entered;
        NC_ASSERT(pthread_mutex_unlock(&f->lock)==0);if (!entered) pause_ms();
    }
    NC_ASSERT(entered);return w;
}
static nc_udp_sender *started(sender_fixture *f,int fd,bool gso,bool connected,sigset_t *old) {
    return started_mode(f,fd,gso,connected,false,old);
}
static void released(sender_fixture *f) {
    NC_ASSERT(pthread_mutex_lock(&f->lock)==0);f->released=true;
    NC_ASSERT(pthread_cond_broadcast(&f->changed)==0);NC_ASSERT(pthread_mutex_unlock(&f->lock)==0);
}
static void offer(nc_udp_sender *w,unsigned id,size_t len,nc_endpoint to,nc_kind kind) {
    nc_buf buffer={0};NC_ASSERT(nc_udp_sender_acquire(w,&buffer)==0);
    NC_ASSERT(buffer.data && buffer.len==0 && buffer.cap==NC_UDP_SENDER_WIRE_MAX && len<=buffer.cap);
    for (size_t i=0;i<len;++i) buffer.data[i]=(uint8_t)(id*17u+i*11u);
    for (unsigned i=0;i<4;++i) buffer.data[i]=(uint8_t)(id>>(8u*i));
    NC_ASSERT(nc_udp_sender_publish(w,len,to,kind)==0);
}
static nc_udp_sender_stats stopped(nc_udp_sender *w) {
    NC_ASSERT(nc_udp_sender_stop(w)==0 && nc_udp_sender_joined(w));
    nc_udp_sender_stats stats;NC_ASSERT(nc_udp_sender_statistics(w,&stats)==0);
    return stats;
}
static void finished(nc_udp_sender *w,sender_fixture *f,int fd,const sigset_t *old) {
    NC_ASSERT(nc_udp_sender_stop(w)==0 && nc_udp_sender_joined(w));
    NC_ASSERT(nc_udp_sender_test_erased(w));
    NC_ASSERT(nc_udp_sender_destroy(w)==0);NC_ASSERT(fcntl(fd,F_GETFL)>=0);
    NC_ASSERT(close(fd)==0);fixture_finish(f);NC_ASSERT(pthread_sigmask(SIG_SETMASK,old,NULL)==0);
}
static void wait_error(nc_udp_sender *w,int expected) {
    struct pollfd ready={nc_udp_sender_ready_fd(w),POLLIN,0};
    NC_ASSERT(poll(&ready,1,WAIT_MS)>0 && (ready.revents&POLLIN));
    NC_ASSERT(nc_udp_sender_error(w)==expected);
    errno=0;NC_ASSERT(nc_udp_sender_acknowledge(w)==-1 && errno==expected);
}

static void reserve_cancel_and_full_fifo(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,false,false,&old);
    nc_buf wire={0};NC_ASSERT(nc_udp_sender_acquire(w,&wire)==0);memset(wire.data,0x7d,wire.cap);
    errno=0;NC_ASSERT(nc_udp_sender_acquire(w,&wire)==-1 && errno==EBUSY);
    NC_ASSERT(nc_udp_sender_cancel(w)==0);
    NC_ASSERT(wire.data[0]==0 && wire.data[wire.cap-1]==0);
    /* unreserve frees the reservation for the same slot and writes nothing. */
    nc_buf again={0};NC_ASSERT(nc_udp_sender_acquire(w,&again)==0 && again.data==wire.data);
    again.data[0]=0x7d;NC_ASSERT(nc_udp_sender_unreserve(w)==0 && again.data[0]==0x7d);
    errno=0;NC_ASSERT(nc_udp_sender_unreserve(w)==-1 && errno==EINVAL);
    NC_ASSERT(nc_udp_sender_acquire(w,&again)==0 && again.data==wire.data);
    NC_ASSERT(nc_udp_sender_cancel(w)==0 && again.data[0]==0);
    for (unsigned i=0;i<64;++i) offer(w,i+1,40u+i,endpoint_a,(nc_kind)(1+i%4));
    NC_ASSERT(nc_udp_sender_full(w));errno=0;
    NC_ASSERT(nc_udp_sender_acquire(w,&wire)==-1 && errno==EAGAIN);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,64);
    struct pollfd ready={nc_udp_sender_ready_fd(w),POLLIN,0};
    NC_ASSERT(poll(&ready,1,WAIT_MS)>0 && nc_udp_sender_acknowledge(w)==0);
    nc_udp_sender_stats stats=stopped(w);NC_ASSERT(stats.packets==64 && stats.queue_full==1 && !stats.errors && !stats.cancelled);
    for (unsigned i=0;i<64;++i) NC_ASSERT(f.records[i].id==i+1 && f.records[i].len==40u+i);
    finished(w,&f,fd,&old);
}
static void again_retains_packet_and_waits(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,false,true,&old);
    f.send_error=EAGAIN;offer(w,11,112,endpoint_a,NC_TRANSPORT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,1);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==1 && !stats.errors && atomic_load(&f.attempts)==2 && atomic_load(&f.writable_polls)==1);
    NC_ASSERT(stats.poll_waits>=2 && f.records[0].id==11);finished(w,&f,fd,&old);
}
static void connected_icmp_is_loss(void) {
    const int errors[]={ECONNREFUSED,EHOSTUNREACH,ENETUNREACH};
    for (unsigned error=0;error<3;++error) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,false,true,&old);
        f.send_error=errors[error];offer(w,11,112,endpoint_a,NC_INIT);offer(w,12,112,endpoint_b,NC_COOKIE);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,1);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(stats.packets==1 && stats.icmp_errors==1 && !stats.errors && !stats.cancelled);
        NC_ASSERT(f.records[0].id==12 && f.records[0].to.port==endpoint_b.port);finished(w,&f,fd,&old);
    }
}
static void fatal_and_short_are_not_sent(void) {
    for (unsigned mode=0;mode<3;++mode) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,false,false,&old);
        if (mode==0) f.send_error=EPERM;else if (mode==1) f.send_error=ECONNREFUSED;else f.short_send=true;
        offer(w,11,112,endpoint_a,NC_TRANSPORT);offer(w,12,113,endpoint_b,NC_COOKIE);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_error(w,mode==0 ? EPERM : mode==1 ? ECONNREFUSED : EIO);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(stats.packets==0 && stats.errors==1 && stats.cancelled==2 && !atomic_load(&f.accepted));
        finished(w,&f,fd,&old);
    }
}
static void gso_splits_size_and_destination(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,true,true,&old);
    const size_t sizes[]={100,100,80,80,80,80,81};
    for (unsigned i=0;i<7;++i) offer(w,i+1,sizes[i],i<4 ? endpoint_a : endpoint_b,(nc_kind)(i%4+1));
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,7);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==7 && stats.gso_batches==3 && stats.gso_segments==6 && stats.gso_enabled);
    NC_ASSERT(f.batches==3 && f.singles==1);
    for (unsigned i=0;i<7;++i) NC_ASSERT(f.records[i].id==i+1 && f.records[i].len==sizes[i] && f.records[i].to.port==(i<4 ? endpoint_a.port : endpoint_b.port));
    finished(w,&f,fd,&old);
}
static void gso_segment_and_udp_length_limits(void) {
    for (unsigned mode=0;mode<2;++mode) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,true,false,&old);
        for (unsigned i=0;i<64;++i) offer(w,i+1,mode ? 1100 : 100,endpoint_a,NC_TRANSPORT);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,64);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(stats.packets==64 && stats.gso_segments==(mode ? 64u : 63u) && stats.gso_batches==(mode ? 2u : 1u));
        NC_ASSERT(f.batch_sizes[0]==(mode ? 59u : 63u));
        if (mode) NC_ASSERT(f.batch_sizes[1]==5 && f.batch_bytes[0]==64900);
        for (unsigned i=0;i<64;++i) NC_ASSERT(f.records[i].id==i+1);
        finished(w,&f,fd,&old);
    }
}
static void gso_fallback_preserves_ring_and_restarts(void) {
    const int errors[]={EINVAL,EIO,EOPNOTSUPP,ENOPROTOOPT};
    for (unsigned mode=0;mode<4;++mode) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,true,false,&old);
        f.batch_error=errors[mode];for (unsigned i=0;i<64;++i) offer(w,i+1,100,endpoint_a,NC_TRANSPORT);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,64);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(stats.packets==64 && !stats.gso_enabled && stats.gso_fallbacks==1 && !stats.errors);
        NC_ASSERT(stats.gso_fallback_errno==errors[mode] && stats.gso_fallback_segment==100 && stats.gso_fallback_count==63);
        NC_ASSERT(f.batches==1 && f.singles==64);int replacement=own_socket();
        NC_ASSERT(nc_udp_sender_start(w,replacement,false,endpoint_a)==0);
        offer(w,65,100,endpoint_a,NC_TRANSPORT);offer(w,66,100,endpoint_a,NC_TRANSPORT);
        NC_ASSERT(nc_udp_sender_kick(w)==0);wait_count(&f.accepted,66);stats=stopped(w);
        NC_ASSERT(stats.packets==66 && stats.gso_fallbacks==1 && f.batches==1 && f.singles==66);
        for (unsigned i=0;i<66;++i) NC_ASSERT(f.records[i].id==i+1 && f.records[i].fd==(i<64 ? fd : replacement));
        NC_ASSERT(close(replacement)==0);finished(w,&f,fd,&old);
    }
}
static void gso_again_retries_whole_batch(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,true,false,&old);
    f.batch_error=EAGAIN;for (unsigned i=0;i<8;++i) offer(w,i+1,100,endpoint_a,NC_TRANSPORT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,8);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==8 && stats.gso_batches==1 && stats.gso_segments==8 && !stats.gso_fallbacks);
    NC_ASSERT(f.batches==2 && f.batch_sizes[0]==8 && f.batch_sizes[1]==8 && atomic_load(&f.writable_polls)==1);
    for (unsigned i=0;i<8;++i) NC_ASSERT(f.records[i].id==i+1);
    finished(w,&f,fd,&old);
}
static void gso_short_result_is_fatal(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,true,false,&old);
    f.short_batch=true;offer(w,1,100,endpoint_a,NC_TRANSPORT);offer(w,2,100,endpoint_a,NC_TRANSPORT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_error(w,EIO);
    nc_udp_sender_stats stats=stopped(w);NC_ASSERT(!stats.packets && stats.errors==1 && stats.cancelled==2 && !stats.gso_fallbacks);
    finished(w,&f,fd,&old);
}
static void empty_junk_stays_a_datagram(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,true,false,&old);
    const size_t sizes[]={0,0,100,100,0};
    for (unsigned i=0;i<5;++i) offer(w,i+1,sizes[i],endpoint_a,NC_INIT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,5);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==5 && stats.gso_batches==1 && stats.gso_segments==2 && !stats.errors);
    NC_ASSERT(f.singles==3 && f.batches==1);
    for (unsigned i=0;i<5;++i) NC_ASSERT(f.records[i].len==sizes[i]);
    finished(w,&f,fd,&old);
}
static void stop_full_ring_then_new_descriptor(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,false,false,&old);
    f.always_again=true;for (unsigned i=0;i<64;++i) offer(w,i+1,100,endpoint_a,NC_TRANSPORT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.writable_polls,1);
    uint64_t before=sender_ms();nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(sender_ms()-before<1000 && !stats.packets && stats.cancelled==64 && !stats.errors);
    NC_ASSERT(nc_udp_sender_test_erased(w));int replacement=own_socket();f.always_again=false;
    NC_ASSERT(nc_udp_sender_start(w,replacement,false,endpoint_a)==0);offer(w,99,120,endpoint_b,NC_COOKIE);
    NC_ASSERT(nc_udp_sender_kick(w)==0);wait_count(&f.accepted,1);stats=stopped(w);
    NC_ASSERT(stats.packets==1 && stats.cancelled==64 && f.records[0].id==99 && f.records[0].fd==replacement);
    NC_ASSERT(close(replacement)==0);finished(w,&f,fd,&old);
}
static void default_single_uses_send_and_sendto(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started(&f,fd,false,true,&old);
    offer(w,1,100,endpoint_a,NC_INIT);offer(w,2,101,endpoint_b,NC_COOKIE);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,2);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==2 && !stats.errors && f.sends==1 && f.sendtos==1 && !f.writes && !f.batches);
    finished(w,&f,fd,&old);
}
static void cheap_single_routes_and_keeps_mode_on_restart(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started_mode(&f,fd,false,true,true,&old);
    errno=0;NC_ASSERT(nc_udp_sender_set_cheap(w,false)==-1 && errno==EBUSY);
    nc_endpoint other_ip=endpoint_a;other_ip.ipv4[3]=2;
    offer(w,1,100,endpoint_a,NC_INIT);offer(w,2,101,endpoint_b,NC_COOKIE);
    offer(w,3,102,other_ip,NC_TRANSPORT);offer(w,4,0,endpoint_a,NC_INIT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,4);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==4 && !stats.errors && !f.sends && f.writes==2 && f.sendtos==2 && !f.batches);
    NC_ASSERT(f.records[0].to.port==endpoint_a.port && f.records[1].to.port==endpoint_b.port);
    NC_ASSERT(!memcmp(f.records[2].to.ipv4,other_ip.ipv4,4) && f.records[3].len==0);
    int replacement=own_socket();NC_ASSERT(nc_udp_sender_start(w,replacement,true,endpoint_a)==0);
    offer(w,5,103,endpoint_a,NC_TRANSPORT);NC_ASSERT(nc_udp_sender_kick(w)==0);wait_count(&f.accepted,5);
    stats=stopped(w);NC_ASSERT(stats.packets==5 && f.writes==3 && !f.sends);
    NC_ASSERT(f.records[4].fd==replacement && f.records[4].id==5);
    NC_ASSERT(nc_udp_sender_set_cheap(w,false)==0);
    NC_ASSERT(nc_udp_sender_start(w,replacement,true,endpoint_a)==0);
    offer(w,6,104,endpoint_a,NC_TRANSPORT);NC_ASSERT(nc_udp_sender_kick(w)==0);wait_count(&f.accepted,6);
    stats=stopped(w);NC_ASSERT(stats.packets==6 && f.writes==3 && f.sends==1);
    NC_ASSERT(close(replacement)==0);finished(w,&f,fd,&old);
}
static void cheap_write_retries_again_and_eintr(void) {
    const int errors[]={EAGAIN,EINTR};
    for (unsigned mode=0;mode<2;++mode) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started_mode(&f,fd,false,true,true,&old);
        f.send_error=errors[mode];offer(w,11,112,endpoint_a,NC_TRANSPORT);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,1);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(stats.packets==1 && !stats.errors && !stats.icmp_errors && !stats.cancelled);
        NC_ASSERT(f.writes==2 && !f.sends && !f.sendtos && atomic_load(&f.attempts)==2);
        NC_ASSERT(atomic_load(&f.writable_polls)==(mode==0 ? 1u : 0u) && f.records[0].id==11);
        finished(w,&f,fd,&old);
    }
}
static void cheap_write_icmp_consumes_only_failed_datagram(void) {
    const int errors[]={ECONNREFUSED,EHOSTUNREACH,ENETUNREACH};
    for (unsigned mode=0;mode<3;++mode) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started_mode(&f,fd,false,true,true,&old);
        f.send_error=errors[mode];offer(w,11,112,endpoint_a,NC_INIT);offer(w,12,113,endpoint_a,NC_TRANSPORT);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,1);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(stats.packets==1 && stats.icmp_errors==1 && !stats.errors && !stats.cancelled);
        NC_ASSERT(f.writes==2 && !f.sends && !f.sendtos && f.records[0].id==12);
        finished(w,&f,fd,&old);
    }
}
static void cheap_write_short_or_fatal_retains_queue(void) {
    for (unsigned mode=0;mode<2;++mode) {
        sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started_mode(&f,fd,false,true,true,&old);
        if (mode==0) f.short_send=true;else f.send_error=EPERM;
        offer(w,11,112,endpoint_a,NC_TRANSPORT);offer(w,12,113,endpoint_a,NC_COOKIE);
        NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_error(w,mode==0 ? EIO : EPERM);
        nc_udp_sender_stats stats=stopped(w);
        NC_ASSERT(!stats.packets && stats.errors==1 && stats.cancelled==2 && !stats.icmp_errors);
        NC_ASSERT(f.writes==1 && !f.sends && !f.sendtos && !atomic_load(&f.accepted));
        finished(w,&f,fd,&old);
    }
}
static void cheap_gso_batch_still_uses_sendmsg(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started_mode(&f,fd,true,true,true,&old);
    offer(w,1,100,endpoint_a,NC_TRANSPORT);offer(w,2,100,endpoint_a,NC_TRANSPORT);
    offer(w,3,80,endpoint_a,NC_INIT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,3);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==3 && stats.gso_batches==1 && stats.gso_segments==2 && !stats.errors);
    NC_ASSERT(f.batches==1 && f.batch_sizes[0]==2 && f.batch_bytes[0]==200 && f.writes==1 && !f.sends && !f.sendtos);
    for (unsigned i=0;i<3;++i) NC_ASSERT(f.records[i].id==i+1 && f.records[i].fd==fd);
    finished(w,&f,fd,&old);
}
static void cheap_gso_fallback_uses_write(void) {
    sender_fixture f;sigset_t old;int fd=own_socket();nc_udp_sender *w=started_mode(&f,fd,true,true,true,&old);
    f.batch_error=EOPNOTSUPP;
    for (unsigned i=0;i<3;++i) offer(w,i+1,100,endpoint_a,NC_TRANSPORT);
    NC_ASSERT(nc_udp_sender_kick(w)==0);released(&f);wait_count(&f.accepted,3);
    nc_udp_sender_stats stats=stopped(w);
    NC_ASSERT(stats.packets==3 && stats.gso_fallbacks==1 && !stats.gso_enabled && !stats.errors);
    NC_ASSERT(f.batches==1 && f.writes==3 && !f.sends && !f.sendtos);
    for (unsigned i=0;i<3;++i) NC_ASSERT(f.records[i].id==i+1);
    finished(w,&f,fd,&old);
}
static void cheap_configuration_rejects_invalid_start(void) {
    errno=0;NC_ASSERT(nc_udp_sender_set_cheap(NULL,true)==-1 && errno==EINVAL);
    nc_udp_sender *w=NULL;NC_ASSERT(nc_udp_sender_create(false,&w)==0);
    NC_ASSERT(nc_udp_sender_set_cheap(w,true)==0);int fd=own_socket();
    errno=0;NC_ASSERT(nc_udp_sender_start(w,fd,false,endpoint_a)==-1 && errno==EINVAL);
    NC_ASSERT(nc_udp_sender_joined(w) && nc_udp_sender_destroy(w)==0 && close(fd)==0);
}
typedef struct { atomic_uint accepted; int fd; } stream_fixture;
static size_t stream_length(unsigned id) {
    uint32_t mixed=(id/4u)*1664525u+1013904223u;
    mixed^=mixed>>13;return 4u+mixed%2045u;
}
static void stream_record(stream_fixture *f,int fd,const void *bytes,size_t len,nc_endpoint to) {
    unsigned expected=atomic_load_explicit(&f->accepted,memory_order_relaxed)+1u;
    NC_ASSERT(fd==f->fd && id_of(bytes,len)==expected && len==stream_length(expected));
    const uint8_t *data=bytes;
    for (size_t i=4;i<len;++i) NC_ASSERT(data[i]==(uint8_t)(expected*17u+i*11u));
    NC_ASSERT(to.port==((expected/8u)%2u ? endpoint_b.port : endpoint_a.port));
    atomic_store_explicit(&f->accepted,expected,memory_order_release);
}
static ssize_t stream_send(void *opaque,int fd,const void *bytes,size_t len,int flags) {
    (void)flags;stream_record(opaque,fd,bytes,len,endpoint_a);return (ssize_t)len;
}
static ssize_t stream_sendto(void *opaque,int fd,const void *bytes,size_t len,int flags,
                             const struct sockaddr *address,socklen_t address_len) {
    (void)flags;stream_record(opaque,fd,bytes,len,address_of(address,address_len));return (ssize_t)len;
}
static ssize_t stream_sendmsg(void *opaque,int fd,const struct msghdr *msg,int flags) {
    (void)flags;NC_ASSERT(msg && msg->msg_iovlen>=2 && (unsigned)msg->msg_iovlen<=NC_UDP_SENDER_GSO_MAX_SEGMENTS);
    const struct cmsghdr *control=CMSG_FIRSTHDR((struct msghdr *)msg);uint16_t length=0;
    NC_ASSERT(control && control->cmsg_level==IPPROTO_UDP && control->cmsg_type==UDP_SEGMENT);
    NC_ASSERT(control->cmsg_len==CMSG_LEN(sizeof length));memcpy(&length,CMSG_DATA(control),sizeof length);
    nc_endpoint to=msg->msg_name ? address_of(msg->msg_name,msg->msg_namelen) : endpoint_a;
    size_t total=0;
    for (size_t i=0;i<(size_t)msg->msg_iovlen;++i) {
        NC_ASSERT(msg->msg_iov[i].iov_len==length);total+=length;
        stream_record(opaque,fd,msg->msg_iov[i].iov_base,length,to);
    }
    NC_ASSERT(total<=65507);return (ssize_t)total;
}
static void concurrent_ring_wrap_stress(void) {
    enum { PACKETS=20000 };
    sigset_t signals,old;sigemptyset(&signals);sigaddset(&signals,SIGTERM);sigaddset(&signals,SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK,&signals,&old)==0);
    for (unsigned gso=0;gso<2;++gso) {
        int fd=own_socket();stream_fixture f={.fd=fd};atomic_init(&f.accepted,0);
        nc_udp_sender *w=NULL;NC_ASSERT(nc_udp_sender_create(gso!=0,&w)==0);
        nc_udp_sender_test_hooks hooks={.context=&f,.send=stream_send,.sendto=stream_sendto,
            .sendmsg=stream_sendmsg};
        NC_ASSERT(nc_udp_sender_test_configure(w,&hooks)==0 && nc_udp_sender_start(w,fd,true,endpoint_a)==0);
        uint64_t until=sender_ms()+15000;
        for (unsigned id=1;id<=PACKETS;++id) {
            nc_buf wire={0};
            while (nc_udp_sender_acquire(w,&wire)<0) {
                NC_ASSERT(errno==EAGAIN && sender_ms()<until && nc_udp_sender_kick(w)==0);
                struct pollfd ready={nc_udp_sender_ready_fd(w),POLLIN,0};
                NC_ASSERT(poll(&ready,1,WAIT_MS)>0 && nc_udp_sender_acknowledge(w)==0);
            }
            size_t len=stream_length(id);
            for (size_t i=0;i<len;++i) wire.data[i]=(uint8_t)(id*17u+i*11u);
            for (unsigned i=0;i<4;++i) wire.data[i]=(uint8_t)(id>>(8u*i));
            NC_ASSERT(nc_udp_sender_publish(w,len,(id/8u)%2u ? endpoint_b : endpoint_a,(nc_kind)(id%4u+1u))==0);
            if (id%16u==0) NC_ASSERT(nc_udp_sender_kick(w)==0);
        }
        NC_ASSERT(nc_udp_sender_kick(w)==0);wait_count(&f.accepted,PACKETS);
        nc_udp_sender_stats stats=stopped(w);NC_ASSERT(stats.packets==PACKETS && !stats.errors && !stats.cancelled);
        NC_ASSERT(nc_udp_sender_test_erased(w) && nc_udp_sender_destroy(w)==0 && close(fd)==0);
    }
    NC_ASSERT(pthread_sigmask(SIG_SETMASK,&old,NULL)==0);
}
const nc_test_case nc_udp_sender_tests[]={
    {"udp_sender","reserve_cancel_and_full_fifo",reserve_cancel_and_full_fifo},
    {"udp_sender","again_retains_packet_and_waits",again_retains_packet_and_waits},
    {"udp_sender","connected_icmp_is_loss",connected_icmp_is_loss},
    {"udp_sender","fatal_and_short_are_not_sent",fatal_and_short_are_not_sent},
    {"udp_sender","gso_splits_size_and_destination",gso_splits_size_and_destination},
    {"udp_sender","gso_segment_and_udp_length_limits",gso_segment_and_udp_length_limits},
    {"udp_sender","gso_fallback_preserves_ring_and_restarts",gso_fallback_preserves_ring_and_restarts},
    {"udp_sender","gso_again_retries_whole_batch",gso_again_retries_whole_batch},
    {"udp_sender","gso_short_result_is_fatal",gso_short_result_is_fatal},
    {"udp_sender","empty_junk_stays_a_datagram",empty_junk_stays_a_datagram},
    {"udp_sender","stop_full_ring_then_new_descriptor",stop_full_ring_then_new_descriptor},
    {"udp_sender","concurrent_ring_wrap_stress",concurrent_ring_wrap_stress},
    {"udp_sender","default_single_uses_send_and_sendto",default_single_uses_send_and_sendto},
    {"udp_sender","cheap_single_routes_and_keeps_mode_on_restart",cheap_single_routes_and_keeps_mode_on_restart},
    {"udp_sender","cheap_write_retries_again_and_eintr",cheap_write_retries_again_and_eintr},
    {"udp_sender","cheap_write_icmp_consumes_only_failed_datagram",cheap_write_icmp_consumes_only_failed_datagram},
    {"udp_sender","cheap_write_short_or_fatal_retains_queue",cheap_write_short_or_fatal_retains_queue},
    {"udp_sender","cheap_gso_batch_still_uses_sendmsg",cheap_gso_batch_still_uses_sendmsg},
    {"udp_sender","cheap_gso_fallback_uses_write",cheap_gso_fallback_uses_write},
    {"udp_sender","cheap_configuration_rejects_invalid_start",cheap_configuration_rejects_invalid_start}
};
const size_t nc_udp_sender_test_count=sizeof nc_udp_sender_tests/sizeof nc_udp_sender_tests[0];
