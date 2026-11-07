/* Linux-only actual worker active phase; no fake queue or kernel API. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static ssize_t dk_write(int,const void *,size_t);
static int dk_poll(struct pollfd *,nfds_t,int);
#define write dk_write
#define poll dk_poll
#ifndef NC_WRITER_SOURCE
#define NC_WRITER_SOURCE "../../src/linux/tun_writer.c"
#endif
#include NC_WRITER_SOURCE
#undef write
#undef poll
static nc_tun_writer *selected;
static atomic_bool entered,release_write;
static atomic_uint control_writes,idle_polls;
static uint64_t millis(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return 0;return(uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;}
static bool wait_bool(const atomic_bool *v){uint64_t end=millis()+1000;while(!atomic_load(v)){if(millis()>=end)return false;(void)poll(NULL,0,1);}return true;}
static int dk_poll(struct pollfd *fds,nfds_t n,int timeout){if(selected&&n==1&&fds[0].fd==selected->control)atomic_fetch_add(&idle_polls,1);return poll(fds,n,timeout);}
static ssize_t dk_write(int fd,const void *bytes,size_t len){
 if(selected&&fd==selected->control)atomic_fetch_add(&control_writes,1);
 if(selected&&fd==selected->tun&&!atomic_load(&release_write)){
  atomic_store(&entered,true);uint64_t end=millis()+1000;
  while(!atomic_load(&release_write)){if(millis()>=end){fputs("FAIL default_kick_write_gate_deadline\n",stderr);_exit(2);}(void)poll(NULL,0,1);}
 }
 return write(fd,bytes,len);
}
#define CHECK(c,n) do{if(!(c)){fprintf(stderr,"FAIL default_kick_%s errno=%d\n",n,errno);return 1;}}while(0)
int main(void){
 alarm(8);sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);CHECK(!pthread_sigmask(SIG_BLOCK,&mask,NULL),"signal_mask");
 int fds[2];CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds),"socketpair");nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(256,&w),"create");selected=w;
 CHECK(!nc_tun_writer_start(w,fds[0]),"start");uint64_t end=millis()+1000;while(!atomic_load(&idle_polls)){CHECK(millis()<end,"initial_idle");(void)poll(NULL,0,1);}
 const uint8_t a[]={1,2,3},b[]={4,5,6};CHECK(!nc_tun_writer_enqueue(w,a,sizeof a)&&!nc_tun_writer_kick(w),"first_publish");CHECK(wait_bool(&entered),"actual_active_write");
 unsigned before=atomic_load(&control_writes);CHECK(!nc_tun_writer_enqueue(w,b,sizeof b)&&!nc_tun_writer_kick(w),"second_publish");bool notified=atomic_load(&control_writes)==before+1;
 /* Release and join even for the intentional RED: failure is notification,
  * never a missing cleanup or a timeout-only recovery assertion. */
 atomic_store(&release_write,true);
 for(unsigned i=0;i<2;++i){struct pollfd fd={fds[1],POLLIN,0};CHECK(poll(&fd,1,1000)>0,"delivery_ready");uint8_t got[3];CHECK(recv(fds[1],got,sizeof got,0)==3&&!memcmp(got,i?b:a,3),"actual_fifo_integrity");}
 CHECK(!nc_tun_writer_stop(w)&&nc_tun_writer_joined(w),"stop_join");CHECK(fcntl(fds[0],F_GETFD)>=0,"borrowed_fd");CHECK(!nc_tun_writer_destroy(w),"destroy");selected=NULL;CHECK(!close(fds[0])&&!close(fds[1]),"close_owned_sockets");alarm(0);
 CHECK(notified,"active_notification_missing");puts("PASS default_kick actual_active_enqueue control_notification fifo join");return 0;
}
