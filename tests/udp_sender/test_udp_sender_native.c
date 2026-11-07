#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../../src/linux/udp_sender.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* A real producer and worker exchange only loopback IPv4 datagrams. Each
 * bounded round is received before the next; receive-queue overflow cannot
 * turn the correctness check into an unrelated UDP load/loss benchmark. */
enum { PACKETS=32768, MAX_PACKET=1400, ROUND=64 };
static uint64_t ms(void) {
    struct timespec now;if (clock_gettime(CLOCK_MONOTONIC,&now)<0) return 0;
    return (uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u;
}
static void watchdog(int number) {
    (void)number;static const char message[]="FAIL udp_sender_native_deadline\n";
    ssize_t ignored=write(STDERR_FILENO,message,sizeof message-1);(void)ignored;_exit(2);
}
static int fail(const char *what) { fprintf(stderr,"FAIL udp_sender_native_%s errno=%d\n",what,errno);return 1; }
static int wait_fd(int fd,short events,uint64_t until) {
    for (;;) {
        uint64_t now=ms();if (!now || now>=until) { errno=ETIMEDOUT;return -1; }
        struct pollfd ready={fd,events,0};int n=poll(&ready,1,(int)(until-now));
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { if (!n) errno=ETIMEDOUT;return -1; }
        if (ready.revents&events) return 0;
        errno=EIO;return -1;
    }
}
static size_t length_for(unsigned id) {
    /* One equal-size full ring, then runs of eight equal-size packets mixed
     * with several sizes; packets never require IP fragmentation on lo. */
    if (id<=ROUND) return 100;
    const size_t lengths[]={32,64,128,257,512,1000,1400,65};
    return lengths[((id-1)/8)%8];
}
static void fill(uint8_t *bytes,size_t len,unsigned id) {
    for (size_t i=0;i<len;++i) bytes[i]=(uint8_t)(id*17u+i*11u);
    for (unsigned i=0;i<4;++i) bytes[i]=(uint8_t)(id>>(8u*i));
}
static int run(bool gso,bool connected,bool unix_socket) {
    int sender=-1,receiver=-1,rc=1;nc_udp_sender *w=NULL;
    if (unix_socket) {
        int pair[2];
        if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)<0) return fail("socketpair");
        sender=pair[0];receiver=pair[1];
    } else {
        sender=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
        receiver=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    }
    if (sender<0 || receiver<0) { fail("socket");goto done; }
    int receive_bytes=1024*1024;
    if (!unix_socket && setsockopt(receiver,SOL_SOCKET,SO_RCVBUF,&receive_bytes,sizeof receive_bytes)<0) { fail("receive_buffer");goto done; }
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
    if (!unix_socket && bind(receiver,(struct sockaddr *)&address,sizeof address)<0) { fail("bind");goto done; }
    socklen_t address_len=sizeof address;
    if (!unix_socket && (getsockname(receiver,(struct sockaddr *)&address,&address_len)<0 || address_len!=sizeof address)) { fail("getsockname");goto done; }
    nc_endpoint endpoint={.port=ntohs(address.sin_port)};memcpy(endpoint.ipv4,&address.sin_addr,4);
    if (unix_socket) endpoint.port=41000;
    if (!unix_socket && connected && connect(sender,(struct sockaddr *)&address,sizeof address)<0) { fail("connect");goto done; }
    if (nc_udp_sender_create(gso,&w)<0 || nc_udp_sender_start(w,sender,connected,endpoint)<0) { fail("start");goto done; }
    for (unsigned first=1;first<=PACKETS;first+=ROUND) {
        uint64_t deadline=ms()+3000;
        for (unsigned id=first;id<first+ROUND;++id) {
            nc_buf wire={0};
            while (nc_udp_sender_acquire(w,&wire)<0) {
                if (errno!=EAGAIN || nc_udp_sender_kick(w)<0 ||
                    wait_fd(nc_udp_sender_ready_fd(w),POLLIN,deadline)<0 || nc_udp_sender_acknowledge(w)<0) { fail("admission");goto done; }
            }
            size_t length=length_for(id);fill(wire.data,length,id);
            if (nc_udp_sender_publish(w,length,endpoint,(nc_kind)(id%4+1))<0) { fail("publish");goto done; }
        }
        if (nc_udp_sender_kick(w)<0) { fail("kick");goto done; }
        for (unsigned id=first;id<first+ROUND;++id) {
            uint8_t got[MAX_PACKET+1],expected[MAX_PACKET];size_t length=length_for(id);fill(expected,length,id);
            ssize_t n;
            for (;;) {
                n=recv(receiver,got,sizeof got,0);
                if (n<0 && errno==EINTR) continue;
                if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
                    if (wait_fd(receiver,POLLIN,deadline)<0) { fail("receive_deadline");goto done; }
                    continue;
                }
                break;
            }
            if (n!=(ssize_t)length || memcmp(got,expected,length)) { fail("fifo_length_bytes");goto done; }
        }
        if (nc_udp_sender_error(w)) { fail("worker_error");goto done; }
    }
    if (nc_udp_sender_stop(w)<0) { fail("stop");goto done; }
    nc_udp_sender_stats stats;
    if (nc_udp_sender_statistics(w,&stats)<0 || stats.packets!=PACKETS || stats.errors || stats.cancelled ||
        (gso && !stats.gso_batches && !stats.gso_fallbacks) || stats.gso_fallbacks>1 ||
        (!gso && (stats.gso_batches || stats.gso_segments || stats.gso_fallbacks))) { fail("statistics");goto done; }
    uint8_t extra;
    if (recv(receiver,&extra,1,0)!=-1 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) { fail("extra_packet");goto done; }
    if (fcntl(sender,F_GETFL)<0) { fail("borrowed_socket");goto done; }
    printf("PASS udp_sender_native transport=%s gso=%u connected=%u packets=%u batches=%llu segments=%llu fallbacks=%llu\n",
        unix_socket ? "unix" : "ipv4",(unsigned)gso,(unsigned)connected,PACKETS,(unsigned long long)stats.gso_batches,
        (unsigned long long)stats.gso_segments,(unsigned long long)stats.gso_fallbacks);
    rc=0;
done:
    if (w) {
        if (nc_udp_sender_stop(w)<0 || nc_udp_sender_destroy(w)<0) rc=fail("cleanup");
    }
    if (sender>=0 && close(sender)<0) rc=fail("close_sender");
    if (receiver>=0 && close(receiver)<0) rc=fail("close_receiver");
    return rc;
}
int main(int argc,char **argv) {
    if (argc!=3 || (strcmp(argv[1],"off") && strcmp(argv[1],"on")) ||
        (strcmp(argv[2],"unix") && strcmp(argv[2],"ipv4"))) return 2;
    struct sigaction action={0};action.sa_handler=watchdog;sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM,&action,NULL)<0) return fail("watchdog");
    alarm(25);
    sigset_t signals,old;sigemptyset(&signals);sigaddset(&signals,SIGTERM);sigaddset(&signals,SIGINT);
    if (pthread_sigmask(SIG_BLOCK,&signals,&old)!=0) return fail("signals");
    bool gso=!strcmp(argv[1],"on"),unix_socket=!strcmp(argv[2],"unix");
    int rc=unix_socket ? run(gso,true,true) : run(gso,false,false);
    if (!rc && !unix_socket) rc=run(gso,true,false);
    if (pthread_sigmask(SIG_SETMASK,&old,NULL)!=0) rc=fail("restore_signals");
    alarm(0);return rc;
}
