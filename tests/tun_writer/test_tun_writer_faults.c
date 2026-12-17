#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/virtio_net.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Compile ONLY tun_writer.c with the aliases in the recipe. This TU
 * calls libc/pthreads directly. No production hooks, struct copy or fake fd.
 * Every nonselected fd and every noninjected call uses the real function. */
enum { MTU=256, CAPACITY=64, RETRY=1, ZERO=2, SHORT=3, IO_ERROR=4,
    GSO_RETRY=5, GSO_SHORT=6, VNET_RETRY=7, VNET_SHORT=8, VNET_UDP=9 };
struct allocation { void *pointer; size_t count,size,map_size; bool freed; };
static struct allocation allocations[3];
static atomic_uint alloc_calls,free_calls,write_calls,create_calls,join_calls;
static atomic_uint vector_calls;
static atomic_int selected_fd,write_mode;
static atomic_bool entered,released,write_bad,alloc_bad,attr_bad;
static atomic_bool create_fail_once,join_fail_once,gso_protected;
static uint8_t expected[MTU];
static uint8_t gso_expected[3*MTU+sizeof(struct virtio_net_hdr)];
static size_t gso_length;
static uint8_t vnet_second[MTU];
static size_t vnet_length;
static const void *first_vector_payload,*first_vector_header;

static int64_t milliseconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)<0) return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int fail(const char *name) {
    fprintf(stderr,"FAIL tun_writer_faults_%s errno=%d\n",name,errno);
    return 1;
}
#define CHECK(condition,name) do { if (!(condition)) return fail(name); } while (0)
static void watchdog(int signal_number) {
    (void)signal_number;
    static const char message[]="FAIL tun_writer_faults_deadline\n";
    ssize_t ignored=write(STDERR_FILENO,message,sizeof message-1);
    (void)ignored;
    _exit(2);
}

void *tw_fault_calloc(size_t count,size_t size) {
    unsigned slot=atomic_fetch_add(&alloc_calls,1);
    if (slot>=3 || (size && count>SIZE_MAX/size)) {
        atomic_store(&alloc_bad,true);errno=ENOMEM;return NULL;
    }
    void *pointer;size_t map_size=0;
    if (slot==2) {
        long page=sysconf(_SC_PAGESIZE);
        if (page<=0) {errno=EINVAL;return NULL;}
        map_size=((count*size+(size_t)page-1)/(size_t)page)*(size_t)page;
        pointer=mmap(NULL,map_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (pointer==MAP_FAILED) return NULL;
    } else pointer=calloc(count,size);
    allocations[slot]=(struct allocation){pointer,count,size,map_size,false};
    return pointer;
}
void tw_fault_free(void *pointer) {
    if (!pointer) return;
    unsigned slot;
    for (slot=0;slot<3;++slot) if (allocations[slot].pointer==pointer) break;
    if (slot==3 || allocations[slot].freed) {
        atomic_store(&alloc_bad,true);
        /* A double/foreign free is a fixed test failure, not a second free. */
        return;
    }
    const unsigned char *bytes=pointer;
    size_t size=allocations[slot].count*allocations[slot].size;
    for (size_t i=0;i<size;++i)
        if (bytes[i]!=0) { atomic_store(&alloc_bad,true);break; }
    allocations[slot].freed=true;
    atomic_fetch_add(&free_calls,1);
    if (allocations[slot].map_size) (void)munmap(pointer,allocations[slot].map_size);
    else free(pointer);
}
int tw_fault_pthread_create(pthread_t *thread,const pthread_attr_t *attr,
                            void *(*routine)(void *),void *argument) {
    size_t stack=0,guard=0;
    atomic_fetch_add(&create_calls,1);
    if (!attr || pthread_attr_getstacksize(attr,&stack)!=0 ||
        pthread_attr_getguardsize(attr,&guard)!=0 ||
        stack!=128u*1024u || guard!=4096u) {
        atomic_store(&attr_bad,true);return EINVAL;
    }
    if (atomic_exchange(&create_fail_once,false)) return EAGAIN;
    return pthread_create(thread,attr,routine,argument);
}
int tw_fault_pthread_join(pthread_t thread,void **result) {
    atomic_fetch_add(&join_calls,1);
    if (atomic_exchange(&join_fail_once,false)) return EINVAL;
    int error=pthread_join(thread,result);
    /* The production stop wipes reserves after join. Keep the guard through
     * the entire worker lifetime, then allow that owner-only cleanup. */
    if (!error && atomic_exchange(&gso_protected,false) &&
        mprotect(allocations[2].pointer,allocations[2].map_size,PROT_READ|PROT_WRITE)<0) {
        atomic_store(&alloc_bad,true);return errno;
    }
    return error;
}
static ssize_t fault_write(int fd,const void *bytes,size_t length,const struct iovec *vectors) {
    unsigned call=atomic_fetch_add(&write_calls,1)+1;
    int mode=atomic_load(&write_mode);
    if (mode==GSO_RETRY || mode==GSO_SHORT) {
        if (call==1 || call==5) {
            const uint8_t *wire=bytes;struct virtio_net_hdr zero={0};
            if (length!=sizeof expected+sizeof zero || memcmp(wire,&zero,sizeof zero) ||
                memcmp(wire+sizeof zero,expected,sizeof expected) || !vectors) atomic_store(&write_bad,true);
        } else if (length!=gso_length || memcmp(bytes,gso_expected,gso_length)) atomic_store(&write_bad,true);
    } else if (mode>=VNET_RETRY) {
        const uint8_t *wire=bytes;struct virtio_net_hdr zero={0};
        const uint8_t *want=mode==VNET_RETRY && call==3 ? vnet_second : expected;
        if (!vectors || length!=vnet_length+sizeof zero || memcmp(wire,&zero,sizeof zero) ||
            memcmp(wire+sizeof zero,want,vnet_length)) atomic_store(&write_bad,true);
        if (call==1) { first_vector_header=vectors[0].iov_base;first_vector_payload=vectors[1].iov_base; }
        else if (mode==VNET_RETRY && call==2 &&
            (vectors[0].iov_base!=first_vector_header || vectors[1].iov_base!=first_vector_payload))
            atomic_store(&write_bad,true);
    } else if (length!=sizeof expected || memcmp(bytes,expected,sizeof expected)!=0)
        atomic_store(&write_bad,true);
    if (call==1) {
        int64_t start=milliseconds();
        if (start<0) return -1;
        atomic_store(&entered,true);
        /* A bounded test-local gate lets main publish the entire batch before
         * a fatal first packet. It never depends on worker-private state. */
        for (unsigned tries=0;!atomic_load(&released);++tries) {
            int64_t now=milliseconds();
            if (now<0 || now-start>=1000 || tries>=1000) {
                atomic_store(&write_bad,true);errno=ETIMEDOUT;return -1;
            }
            (void)poll(NULL,0,1);
        }
    }
    if (mode==GSO_RETRY && (call==2 || call==3)) { errno=call==2 ? EINTR : EAGAIN;return -1; }
    if ((mode==GSO_SHORT && call==2) || (mode==VNET_SHORT && call==1) || (mode==SHORT && call==1)) {
        if (!vectors) return write(fd,bytes,length-1);
        struct iovec short_vectors[2]={vectors[0],vectors[1]};--short_vectors[1].iov_len;
        return writev(fd,short_vectors,2);
    }
    if (mode==VNET_RETRY && call==1) {errno=EAGAIN;return -1;}
    if (mode==RETRY && call<=2) { errno=call==1 ? EINTR : EAGAIN;return -1; }
    if (call==1 && mode==ZERO) return 0;
    if (call==1 && mode==IO_ERROR) { errno=EIO;return -1; }
    return vectors ? writev(fd,vectors,2) : write(fd,bytes,length);
}
ssize_t tw_fault_write(int fd,const void *bytes,size_t length) {
    if (fd!=atomic_load(&selected_fd)) return write(fd,bytes,length);
    return fault_write(fd,bytes,length,NULL);
}
ssize_t tw_fault_writev(int fd,const struct iovec *vectors,int count) {
    if (fd!=atomic_load(&selected_fd)) return writev(fd,vectors,count);
    atomic_fetch_add(&vector_calls,1);
    struct virtio_net_hdr zero={0};
    if (count!=2) {atomic_store(&write_bad,true);errno=EPROTO;return -1;}
    uintptr_t payload=(uintptr_t)vectors[1].iov_base;
    uintptr_t arena=(uintptr_t)allocations[1].pointer;
    if (vectors[0].iov_len!=sizeof zero ||
        memcmp(vectors[0].iov_base,&zero,sizeof zero) || !vectors[1].iov_len ||
        payload<arena || payload+vectors[1].iov_len>arena+CAPACITY*MTU) {
        atomic_store(&write_bad,true);errno=EPROTO;return -1;
    }
    uint8_t wire[MTU+sizeof zero];
    if (vectors[1].iov_len>MTU) {atomic_store(&write_bad,true);errno=EMSGSIZE;return -1;}
    memcpy(wire,vectors[0].iov_base,sizeof zero);memcpy(wire+sizeof zero,vectors[1].iov_base,vectors[1].iov_len);
    return fault_write(fd,wire,sizeof zero+vectors[1].iov_len,vectors);
}

static void reset_trace(int fd,int mode) {
    memset(allocations,0,sizeof allocations);
    atomic_store(&alloc_calls,0);atomic_store(&free_calls,0);
    atomic_store(&write_calls,0);atomic_store(&vector_calls,0);atomic_store(&create_calls,0);
    atomic_store(&join_calls,0);atomic_store(&selected_fd,fd);
    atomic_store(&write_mode,mode);atomic_store(&entered,false);
    atomic_store(&released,false);atomic_store(&write_bad,false);
    atomic_store(&alloc_bad,false);atomic_store(&attr_bad,false);
    atomic_store(&create_fail_once,false);atomic_store(&join_fail_once,false);
    atomic_store(&gso_protected,false);
    first_vector_payload=first_vector_header=NULL;vnet_length=0;
    for (size_t i=0;i<sizeof expected;++i) expected[i]=(uint8_t)(1+i%251);
}
static int pair(int fds[2]) {
    return socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,fds);
}
static bool borrowed_open(int fd) {
    int flags=fcntl(fd,F_GETFL);
    return flags>=0 && (flags&O_NONBLOCK);
}
static int wait_event(int fd,short event) {
    int64_t start=milliseconds();
    if (start<0) return -1;
    for (unsigned tries=0;tries<1000;++tries) {
        int64_t now=milliseconds();
        if (now<0 || now-start>=1000) break;
        struct pollfd p={fd,event,0};
        int rc=poll(&p,1,(int)(1000-(now-start)));
        if (rc<0 && errno==EINTR) continue;
        if (rc>0 && (p.revents&event)) return 0;
        if (rc>0) { errno=EIO;return -1; }
        if (rc<0) return -1;
        break;
    }
    errno=ETIMEDOUT;return -1;
}
static int wait_entered(void) {
    int64_t start=milliseconds();
    if (start<0) return -1;
    for (unsigned tries=0;tries<1000;++tries) {
        if (atomic_load(&entered)) return 0;
        int64_t now=milliseconds();
        if (now<0 || now-start>=1000) break;
        (void)poll(NULL,0,1);
    }
    errno=ETIMEDOUT;return -1;
}
static int receive_exact(int fd,size_t length) {
    uint8_t bytes[MTU+1];
    if (wait_event(fd,POLLIN)<0) return -1;
    ssize_t got=recv(fd,bytes,sizeof bytes,0);
    if (got!=(ssize_t)length || memcmp(bytes,expected,length)!=0) {
        errno=EBADMSG;return -1;
    }
    return 0;
}
static bool empty(int fd) {
    uint8_t bytes[MTU+1];
    ssize_t got=recv(fd,bytes,sizeof bytes,0);
    return got==-1 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
static int create(nc_tun_writer **out) {
    CHECK(nc_tun_writer_create(MTU,out)==0 && *out,"create");
    CHECK(atomic_load(&alloc_calls)==2 && atomic_load(&free_calls)==0 &&
          allocations[0].count==1 && allocations[0].size>0 &&
          allocations[0].pointer && allocations[1].pointer &&
          allocations[1].count==CAPACITY && allocations[1].size==MTU,
          "allocation_reserve64");
    CHECK(nc_tun_writer_joined(*out),"initial_joined");
    return 0;
}
static int begin(nc_tun_writer *writer,int fd) {
    CHECK(nc_tun_writer_start(writer,fd)==0 &&
          !nc_tun_writer_joined(writer),"start");
    CHECK(!atomic_load(&attr_bad),"stack128k_guard4k");
    return 0;
}
static int enqueue_batch(nc_tun_writer *writer,unsigned count) {
    uint8_t local[MTU];
    for (unsigned i=0;i<count;++i) {
        memcpy(local,expected,sizeof local);
        CHECK(nc_tun_writer_enqueue(writer,local,sizeof local)==0,"enqueue_batch");
        memset(local,0xa5,sizeof local);
    }
    CHECK(nc_tun_writer_kick(writer)==0,"batch_kick");
    CHECK(wait_entered()==0,"first_write_gate");
    CHECK(!nc_tun_writer_idle(writer),"inflight_is_not_idle");
    CHECK(atomic_load(&alloc_calls)==2 && atomic_load(&free_calls)==0,
          "no_enqueue_allocation");
    atomic_store(&released,true);
    return 0;
}
static int statistics(nc_tun_writer *writer,nc_tun_writer_stats *stats,
                      uint64_t enqueued,uint64_t delivered,
                      uint64_t failed,uint64_t cancelled) {
    CHECK(nc_tun_writer_statistics(writer,stats)==0,"joined_statistics");
    CHECK(stats->enqueued==enqueued && stats->delivered==delivered &&
          stats->failed==failed && stats->cancelled==cancelled &&
          stats->enqueued==stats->delivered+stats->failed+stats->cancelled,
          "statistics_balance");
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile profile;
    CHECK(nc_tun_writer_profile_snapshot(writer,&profile)==0 && profile.finished &&
          profile.stages[NC_PIPELINE_WORKER_WRITE].calls==atomic_load(&write_calls) &&
          profile.queue.calls==delivered+failed,"joined_profile_counts_retries_once");
#endif
    CHECK(!atomic_load(&write_bad) && !atomic_load(&attr_bad) &&
          !atomic_load(&alloc_bad) && atomic_load(&alloc_calls)==2 &&
          atomic_load(&free_calls)==0,"no_hot_allocation_or_packet_drift");
    return 0;
}
static int destroy(nc_tun_writer *writer,int fd) {
    CHECK(nc_tun_writer_joined(writer) && borrowed_open(fd),"joined_borrowed_open");
    CHECK(nc_tun_writer_destroy(writer)==0,"destroy");
    CHECK(atomic_load(&alloc_calls)==2 && atomic_load(&free_calls)==2 &&
          allocations[0].freed && allocations[1].freed &&
          !atomic_load(&alloc_bad),"all_owned_zero_before_free");
    CHECK(borrowed_open(fd),"destroy_keeps_borrowed_fd");
    return 0;
}
static int retry_whole(void) {
    int fds[2];nc_tun_writer *writer=NULL;nc_tun_writer_stats stats;
    CHECK(pair(fds)==0,"retry_socketpair");reset_trace(fds[0],RETRY);
    if (create(&writer) || begin(writer,fds[0]) ||
        enqueue_batch(writer,CAPACITY)) return 1;
    for (unsigned i=0;i<CAPACITY;++i)
        CHECK(receive_exact(fds[1],MTU)==0,"eintr_eagain_whole_datagram");
    /* The acquire in idle observes every release_head wipe. Check while the
     * worker is still running: stop's reserve cleanup must not hide a missed
     * per-packet plaintext wipe. No producer reuses these released slots. */
    int64_t deadline=milliseconds()+1000;
    while (!nc_tun_writer_idle(writer) && milliseconds()<deadline) (void)poll(NULL,0,1);
    CHECK(nc_tun_writer_idle(writer),"released_ring_idle");
    const uint8_t *payload=allocations[1].pointer;
    for (size_t i=0;i<CAPACITY*MTU;++i)
        CHECK(!payload[i],"released_slot_plaintext_wiped_before_stop");
    CHECK(nc_tun_writer_stop(writer)==0,"retry_stop");
    if (statistics(writer,&stats,CAPACITY,CAPACITY,0,0)) return 1;
    CHECK(stats.write_again>=2 &&
          atomic_load(&write_calls)==CAPACITY+stats.write_again &&
          stats.high_water==CAPACITY && nc_tun_writer_error(writer)==0 &&
          empty(fds[1]),"retry_exact_accounting");
    if (destroy(writer,fds[0])) return 1;
    CHECK(close(fds[0])==0 && close(fds[1])==0,"retry_close");return 0;
}
static int fatal_once(int mode) {
    int fds[2];nc_tun_writer *writer=NULL;nc_tun_writer_stats stats;
    CHECK(pair(fds)==0,"fatal_socketpair");reset_trace(fds[0],mode);
    if (create(&writer) || begin(writer,fds[0]) || enqueue_batch(writer,3)) return 1;
    CHECK(wait_event(nc_tun_writer_ready_fd(writer),POLLIN)==0,"fatal_ready");
    for (unsigned i=0;i<2;++i) {
        errno=0;
        CHECK(nc_tun_writer_acknowledge(writer)==-1 && errno==EIO &&
              nc_tun_writer_error(writer)==EIO,"fatal_sticky_ack");
    }
    errno=0;
    CHECK(nc_tun_writer_enqueue(writer,expected,sizeof expected)==-1 &&
          errno==EIO,"fatal_refuses_more_packets");
    errno=0;
    CHECK(nc_tun_writer_kick(writer)==-1 && errno==EIO,"fatal_refuses_kick");
    CHECK(nc_tun_writer_stop(writer)==0,"fatal_join");
    if (statistics(writer,&stats,3,0,1,2)) return 1;
    CHECK(atomic_load(&write_calls)==1 && stats.write_again==0,
          "fatal_once_no_suffix_write");
    if (mode==SHORT) CHECK(receive_exact(fds[1],MTU-1)==0,"short_prefix_only");
    CHECK(empty(fds[1]),"fatal_remaining_queue_cancelled");
    if (destroy(writer,fds[0])) return 1;
    CHECK(close(fds[0])==0 && close(fds[1])==0,"fatal_close");return 0;
}
static int create_failure(void) {
    int fds[2];nc_tun_writer *writer=NULL;nc_tun_writer_stats stats;
    CHECK(pair(fds)==0,"createfail_socketpair");reset_trace(fds[0],RETRY);
    if (create(&writer)) return 1;
    int ready=nc_tun_writer_ready_fd(writer);
    atomic_store(&create_fail_once,true);errno=0;
    CHECK(nc_tun_writer_start(writer,fds[0])==-1 && errno==EAGAIN &&
          nc_tun_writer_joined(writer),"pthread_create_no_owner");
    CHECK(nc_tun_writer_stop(writer)==0 && atomic_load(&join_calls)==0 &&
          atomic_load(&create_calls)==1 && borrowed_open(fds[0]) &&
          fcntl(ready,F_GETFD)>=0 && atomic_load(&free_calls)==0,
          "createfail_resources_retained");
    if (begin(writer,fds[0]) || enqueue_batch(writer,1)) return 1;
    CHECK(receive_exact(fds[1],MTU)==0 && nc_tun_writer_stop(writer)==0,
          "create_retry_real_thread");
    if (statistics(writer,&stats,1,1,0,0)) return 1;
    CHECK(atomic_load(&create_calls)==2 && atomic_load(&join_calls)==1 &&
          nc_tun_writer_error(writer)==0,
          "createfail_join_accounting");
    if (destroy(writer,fds[0])) return 1;
    CHECK(close(fds[0])==0 && close(fds[1])==0,"createfail_close");return 0;
}
static int join_failure(void) {
    int fds[2];nc_tun_writer *writer=NULL;nc_tun_writer_stats stats;
    CHECK(pair(fds)==0,"joinfail_socketpair");reset_trace(fds[0],RETRY);
    if (create(&writer) || begin(writer,fds[0])) return 1;
    int ready=nc_tun_writer_ready_fd(writer);
    nc_buf reserve={0};
    CHECK(!nc_tun_writer_reserve(writer,&reserve) && reserve.cap==MTU && !reserve.len,
          "joinfail_unpublished_reserve");
    memset(reserve.data,0xa9,reserve.cap);
    atomic_store(&join_fail_once,true);errno=0;
    CHECK(nc_tun_writer_stop(writer)==-1 && errno==EINVAL &&
          !nc_tun_writer_joined(writer),"failed_join_keeps_owner");
    for (size_t i=0;i<reserve.cap;++i)
        CHECK(!reserve.data[i],"failed_join_wipes_unpublished_reserve");
    errno=0;
    CHECK(nc_tun_writer_destroy(writer)==-1 && errno==EBUSY,
          "failed_join_destroy_busy");
    errno=0;
    CHECK(nc_tun_writer_statistics(writer,&stats)==-1 && errno==EBUSY &&
          atomic_load(&free_calls)==0 && borrowed_open(fds[0]) &&
          fcntl(ready,F_GETFD)>=0,"failed_join_no_free_or_close");
    CHECK(nc_tun_writer_stop(writer)==0 && nc_tun_writer_joined(writer) &&
          atomic_load(&join_calls)==2 && nc_tun_writer_error(writer)==0,
          "retry_real_join");
    if (statistics(writer,&stats,0,0,0,0) || destroy(writer,fds[0])) return 1;
    CHECK(write(fds[0],expected,sizeof expected)==(ssize_t)sizeof expected &&
          receive_exact(fds[1],MTU)==0,"join_keeps_usable_borrowed_fd");
    CHECK(close(fds[0])==0 && close(fds[1])==0,"joinfail_close");return 0;
}
static void gso_put16(uint8_t *p,unsigned value) { p[0]=(uint8_t)(value>>8);p[1]=(uint8_t)value; }
static unsigned gso_sum(const uint8_t *p,size_t length,unsigned sum) {
    while (length>=2) { sum+=((unsigned)p[0]<<8)|p[1];p+=2;length-=2; }
    if (length) sum+=(unsigned)p[0]<<8;
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return sum;
}
static size_t gso_packet(uint8_t packet[MTU],unsigned index) {
    const size_t length=120;memset(packet,0,MTU);
    packet[0]=0x45;gso_put16(packet+2,length);gso_put16(packet+4,index+1);
    packet[8]=64;packet[9]=6;packet[12]=10;packet[15]=1;packet[16]=10;packet[19]=2;
    uint8_t *tcp=packet+20;gso_put16(tcp,1000);gso_put16(tcp+2,2000);
    tcp[4]=0x12;tcp[5]=0x34;tcp[6]=0x56;tcp[7]=(uint8_t)(index*80);
    tcp[8]=0xab;tcp[9]=0xcd;tcp[10]=0xef;tcp[11]=0x12;
    tcp[12]=0x50;tcp[13]=index ? 0x18 : 0x10;gso_put16(tcp+14,5000);
    for (size_t i=40;i<length;++i) packet[i]=(uint8_t)(i+index*37);
    unsigned pseudo=gso_sum(packet+12,8,6+length-20);
    gso_put16(tcp+16,(uint16_t)~gso_sum(tcp,length-20,pseudo));
    gso_put16(packet+10,(uint16_t)~gso_sum(packet,20,0));return length;
}
static int receive_wire(int fd,const uint8_t *expected_wire,size_t length) {
    uint8_t bytes[sizeof gso_expected];
    if (wait_event(fd,POLLIN)<0) return -1;
    ssize_t got=recv(fd,bytes,sizeof bytes,0);
    if (got!=(ssize_t)length || memcmp(bytes,expected_wire,length)) { errno=EBADMSG;return -1; }
    return 0;
}
static int gso_worker(int mode) {
    int fds[2];nc_tun_writer *writer=NULL;nc_tun_writer_stats stats;
    CHECK(pair(fds)==0,"gso_socketpair");reset_trace(fds[0],mode);
    if (create(&writer)) return 1;
    CHECK(nc_tun_writer_set_tcp_offload(writer)==0 && nc_tun_writer_set_tcp_offload(writer)==0 &&
        atomic_load(&alloc_calls)==3 && allocations[2].count==1 &&
        allocations[2].size==NC_TUN_GSO_MAX_BYTES+sizeof(struct virtio_net_hdr),"gso_fixed_reserve");
    if (begin(writer,fds[0])) return 1;
    errno=0;
    CHECK(nc_tun_writer_set_tcp_offload(writer)==-1 && errno==EBUSY,"gso_live_configuration_refused");
    /* A non-TCP sentinel gates the first write. Only after it is in flight do
     * we publish the complete adjacent TCP pair, making batching deterministic
     * even when the worker starts between producer enqueue calls. */
    CHECK(nc_tun_writer_enqueue(writer,expected,sizeof expected)==0 &&
        nc_tun_writer_kick(writer)==0 && wait_entered()==0,"gso_sentinel_gate");
    uint8_t packets[2][MTU];const uint8_t *views[2]={packets[0],packets[1]};
    size_t lengths[2]={gso_packet(packets[0],0),gso_packet(packets[1],1)};
    CHECK(nc_tun_tcp_batch(gso_expected,sizeof gso_expected,views,lengths,2,&gso_length)==2,
        "gso_expected_pair");
    for (unsigned i=0;i<2;++i) CHECK(nc_tun_writer_enqueue(writer,packets[i],lengths[i])==0,"gso_pair_enqueue");
    CHECK(nc_tun_writer_enqueue(writer,expected,sizeof expected)==0 && nc_tun_writer_kick(writer)==0,"gso_trailer_enqueue");
    memset(packets,0xa5,sizeof packets);atomic_store(&released,true);
    uint8_t singleton[sizeof expected+sizeof(struct virtio_net_hdr)]={0};
    memcpy(singleton+sizeof(struct virtio_net_hdr),expected,sizeof expected);
    CHECK(receive_wire(fds[1],singleton,sizeof singleton)==0,"gso_zero_header_singleton");
    if (mode==GSO_RETRY) {
        CHECK(receive_wire(fds[1],gso_expected,gso_length)==0 &&
            receive_wire(fds[1],singleton,sizeof singleton)==0,"gso_eintr_eagain_immutable_fifo");
        /* recv can precede release_head; wait for the owner-visible idle state. */
        int64_t deadline=milliseconds()+1000;
        while (!nc_tun_writer_idle(writer) && milliseconds()<deadline) (void)poll(NULL,0,1);
        CHECK(nc_tun_writer_idle(writer) && nc_tun_writer_stop(writer)==0,"gso_retry_join");
        CHECK(nc_tun_writer_statistics(writer,&stats)==0 && stats.enqueued==4 &&
            stats.delivered==4 && !stats.failed && !stats.cancelled && stats.write_again==2 &&
            stats.tun_gso_writes==1 && stats.tun_gso_segments==2 && atomic_load(&write_calls)==5,
            "gso_retry_segment_accounting");
    } else {
        CHECK(receive_wire(fds[1],gso_expected,gso_length-1)==0,"gso_short_prefix_once");
        CHECK(wait_event(nc_tun_writer_ready_fd(writer),POLLIN)==0 &&
            nc_tun_writer_error(writer)==EIO && nc_tun_writer_stop(writer)==0,"gso_short_sticky_join");
        CHECK(nc_tun_writer_statistics(writer,&stats)==0 && stats.enqueued==4 &&
            stats.delivered==1 && stats.failed==2 && stats.cancelled==1 && !stats.write_again &&
            !stats.tun_gso_writes && !stats.tun_gso_segments && atomic_load(&write_calls)==2,
            "gso_short_whole_group_failed_no_suffix_retry");
    }
    CHECK(empty(fds[1]) && !atomic_load(&write_bad) && !atomic_load(&alloc_bad) &&
        !atomic_load(&attr_bad) && atomic_load(&alloc_calls)==3 && !atomic_load(&free_calls),"gso_no_hot_allocation");
    CHECK(nc_tun_writer_destroy(writer)==0 && atomic_load(&free_calls)==3 &&
        !atomic_load(&alloc_bad) && borrowed_open(fds[0]),"gso_all_plaintext_wiped");
    CHECK(close(fds[0])==0 && close(fds[1])==0,"gso_close");return 0;
}
static int vnet_singleton(int mode) {
    int fds[2];nc_tun_writer *writer=NULL;nc_tun_writer_stats stats;
    CHECK(pair(fds)==0,"vnet_socketpair");reset_trace(fds[0],mode);
    if (create(&writer)) return 1;
    CHECK(nc_tun_writer_set_tcp_offload(writer)==0 && allocations[2].map_size,
        "vnet_gso_guard_allocation");
    vnet_length=gso_packet(expected,0);(void)gso_packet(vnet_second,1);
    if (mode==VNET_UDP) {
        /* A regular UDP IPv4 packet, passed through without checksum work. */
        expected[9]=17;expected[10]=expected[11]=0;
        gso_put16(expected+24,(unsigned)(vnet_length-20));gso_put16(expected+26,0);
        gso_put16(expected+10,(uint16_t)~gso_sum(expected,20,0));
    }
    /* The entire aggregate allocation is inaccessible. Either reading,
     * copying into it, or wiping it on the singleton path is a hard failure. */
    CHECK(mprotect(allocations[2].pointer,allocations[2].map_size,PROT_NONE)==0,
        "vnet_gso_inaccessible");
    atomic_store(&gso_protected,true);
    if (begin(writer,fds[0])) return 1;
    CHECK(nc_tun_writer_enqueue(writer,expected,vnet_length)==0 &&
        nc_tun_writer_kick(writer)==0 && wait_entered()==0,"vnet_first_selected_alone");
    const uint8_t *following=mode==VNET_UDP ? expected : vnet_second;
    CHECK(nc_tun_writer_enqueue(writer,following,vnet_length)==0 &&
        nc_tun_writer_kick(writer)==0,"vnet_following_arrives_during_retained_write");
    if (mode==VNET_UDP) {
        /* After the gated first write, both UDP neighbours are visible in
         * one tail snapshot: exercise non-TCP with available>=2 as well. */
        CHECK(nc_tun_writer_enqueue(writer,following,vnet_length)==0 &&
            nc_tun_writer_kick(writer)==0,"vnet_udp_following_pair_visible_together");
    }
    atomic_store(&released,true);
    uint8_t singleton[MTU+sizeof(struct virtio_net_hdr)]={0};
    memcpy(singleton+sizeof(struct virtio_net_hdr),expected,vnet_length);
    size_t wire_length=sizeof(struct virtio_net_hdr)+vnet_length;
    if (mode==VNET_SHORT) {
        CHECK(receive_wire(fds[1],singleton,wire_length-1)==0,"vnet_partial_exact_prefix");
        CHECK(wait_event(nc_tun_writer_ready_fd(writer),POLLIN)==0 &&
            nc_tun_writer_error(writer)==EIO && nc_tun_writer_stop(writer)==0,"vnet_partial_fatal");
        CHECK(nc_tun_writer_statistics(writer,&stats)==0 && stats.enqueued==2 &&
            !stats.delivered && stats.failed==1 && stats.cancelled==1 &&
            !stats.write_again && atomic_load(&write_calls)==1,"vnet_partial_no_suffix_or_following");
    } else {
        CHECK(receive_wire(fds[1],singleton,wire_length)==0,"vnet_singleton_exact_bytes");
        memcpy(singleton+sizeof(struct virtio_net_hdr),following,vnet_length);
        CHECK(receive_wire(fds[1],singleton,wire_length)==0,"vnet_following_separate_fifo");
        if (mode==VNET_UDP)
            CHECK(receive_wire(fds[1],singleton,wire_length)==0,"vnet_udp_second_neighbour_separate_fifo");
        int64_t deadline=milliseconds()+1000;
        while (!nc_tun_writer_idle(writer) && milliseconds()<deadline) (void)poll(NULL,0,1);
        CHECK(nc_tun_writer_idle(writer) && nc_tun_writer_stop(writer)==0,"vnet_idle_join");
        CHECK(nc_tun_writer_statistics(writer,&stats)==0 && stats.enqueued==(mode==VNET_UDP ? 3u : 2u) &&
            stats.delivered==stats.enqueued && !stats.failed && !stats.cancelled &&
            stats.write_again==(mode==VNET_RETRY ? 1u : 0u) &&
            atomic_load(&write_calls)==3,"vnet_retry_keeps_selected_group");
    }
    CHECK(!stats.tun_gso_writes && !stats.tun_gso_segments &&
        atomic_load(&vector_calls)==atomic_load(&write_calls) && empty(fds[1]) &&
        !atomic_load(&write_bad) && !atomic_load(&alloc_bad) && !atomic_load(&attr_bad),
        "vnet_two_vectors_without_gso_or_hot_allocation");
    CHECK(!atomic_load(&gso_protected),"vnet_guard_removed_only_after_join");
    CHECK(nc_tun_writer_destroy(writer)==0 && atomic_load(&free_calls)==3 &&
        !atomic_load(&alloc_bad) && borrowed_open(fds[0]),"vnet_destroy_wipes_owned_bytes");
    CHECK(close(fds[0])==0 && close(fds[1])==0,"vnet_close");return 0;
}
int main(void) {
    struct sigaction action;memset(&action,0,sizeof action);
    action.sa_handler=watchdog;sigemptyset(&action.sa_mask);
    CHECK(sigaction(SIGALRM,&action,NULL)==0,"watchdog_setup");alarm(8);
    sigset_t blocked,original;sigemptyset(&blocked);
    sigaddset(&blocked,SIGINT);sigaddset(&blocked,SIGTERM);
    int error=pthread_sigmask(SIG_BLOCK,&blocked,&original);
    if (error) { errno=error;return fail("block_signals"); }
    int rc=retry_whole();
    if (!rc) rc=fatal_once(ZERO);
    if (!rc) rc=fatal_once(SHORT);
    if (!rc) rc=fatal_once(IO_ERROR);
    if (!rc) rc=create_failure();
    if (!rc) rc=join_failure();
    if (!rc) rc=gso_worker(GSO_RETRY);
    if (!rc) rc=gso_worker(GSO_SHORT);
    if (!rc) rc=vnet_singleton(VNET_UDP);
    if (!rc) rc=vnet_singleton(VNET_RETRY);
    if (!rc) rc=vnet_singleton(VNET_SHORT);
    error=pthread_sigmask(SIG_SETMASK,&original,NULL);
    if (error && !rc) { errno=error;rc=fail("restore_signals"); }
    alarm(0);
    if (!rc) puts("PASS tun_writer_faults retry64 fatal3 create_once join_once reserve_wipe gso_retry2 gso_short_group vnet_udp_writev vnet_eagain_fifo vnet_partial_fatal gso_no_access");
    return rc;
}
