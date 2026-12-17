/* Production ring/worker with syscall doubles. No sockets, namespaces or VPN. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <arpa/inet.h>
static int packet_send(int,struct mmsghdr *,unsigned,int);
static int packet_poll(struct pollfd *,nfds_t,int);
static ssize_t packet_write(int,const void *,size_t);
static ssize_t packet_writev(int,const struct iovec *,int);
static ssize_t packet_gso_writev(const struct iovec *,int);
static ssize_t packet_sendmsg(int,const struct msghdr *,int);
static ssize_t packet_tx_ring_send(int,const void *,size_t,int);
static ssize_t packet_tx_ring_sendto(int,const void *,size_t,int,const struct sockaddr *,socklen_t);
#define send packet_tx_ring_send
#define sendto packet_tx_ring_sendto
#define sendmsg packet_sendmsg
#define sendmmsg packet_send
#define poll packet_poll
#define write packet_write
#define writev packet_writev
#include "../../src/linux/tun_writer.c"
#undef send
#undef sendto
#undef sendmsg
#undef sendmmsg
#undef poll
#undef write
#undef writev

enum { TEST_MTU=1500,TEST_LEN=256 };
static nc_tun_writer worker;
static nc_tun_packet_path path;
static uint8_t storage[64*TEST_MTU];
static unsigned calls,max_batch,writes,writevs,polls,event_count;
static unsigned events[128],actions[64],action_count,action_index;
static bool disable_poll,stop_send,stop_control,short_message_length;
static unsigned short_writev_at;
static ssize_t short_writev_result;
static unsigned gsos,gso_actions[8],gso_action_count,gso_action_index;
static unsigned gso_segments_seen[32];
static uint8_t gso_flags_seen[32];
static bool gso_short;
static unsigned gso_busy_after,gso_drop_after,gso_stop_after,nohook_sends;
static bool expect_original;
static uint8_t expected_slots[sizeof storage];
static uint8_t last_tun[TEST_LEN];
static size_t last_tun_len;
enum { TX_RING_FRAMES=64,TX_RING_FRAME_SIZE=2048,TX_RING_FD=46 };
static uint8_t tx_ring_mem[TX_RING_FRAMES*TX_RING_FRAME_SIZE];
static nc_tun_tx_ring tx_ring;
static unsigned tx_ring_sends,tx_ring_sendtos,tx_ring_max_batch,tx_ring_read_cursor;
static unsigned tx_ring_actions[16],tx_ring_action_count,tx_ring_action_index;
static bool tx_ring_keep_busy;
static int check_failed;
#define CHECK(c,n) do {if (!(c)) {fprintf(stderr,"FAIL tun_packet_%s line=%d\n",n,__LINE__);check_failed=1;return 1;}} while (0)
#define MOCK_CHECK(c) do {if (!(c)) {fprintf(stderr,"FAIL tun_packet_mock line=%d\n",__LINE__);check_failed=1;return -1;}} while (0)
static uint16_t reference_checksum(const uint8_t *ip) {
    uint32_t sum=0;
    for (unsigned i=0;i<20;i+=2) if (i!=10) sum+=((unsigned)ip[i]<<8)|ip[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (uint16_t)~sum;
}
static void checksum(uint8_t *ip) {uint16_t c=reference_checksum(ip);ip[10]=(uint8_t)(c>>8);ip[11]=(uint8_t)c;}
static void make_packet(uint8_t *ip,size_t len,unsigned id,unsigned ttl,unsigned proto) {
    memset(ip,0,len);ip[0]=0x45;ip[2]=(uint8_t)(len>>8);ip[3]=(uint8_t)len;
    ip[4]=(uint8_t)id;ip[8]=(uint8_t)ttl;ip[9]=(uint8_t)proto;
    ip[12]=203;ip[13]=0;ip[14]=113;ip[15]=8;memcpy(ip+16,path.destinations[0],4);
    checksum(ip);
}
static void setup(unsigned count) {
    memset(&worker,0,sizeof worker);memset(&path,0,sizeof path);memset(storage,0,sizeof storage);
    nc_tun_packet_path_init(&path);path.packet_fd=42;path.ifindex=2;path.mtu=TEST_MTU;
    path.source_mac[0]=2;path.source_mac[5]=1;path.gateway_mac[0]=2;path.gateway_mac[5]=2;
    path.destinations[0][0]=192;path.destinations[0][1]=0;path.destinations[0][2]=2;path.destinations[0][3]=7;path.destination_count=1;
    path.prefixes[0]=(nc_tun_packet_prefix){{198,51,100,0},24};path.prefix_count=1;
    (void)nc_tun_packet_path_arm(&path);
    worker.payload=storage;worker.mtu=TEST_MTU;worker.tun=41;worker.control=43;worker.ready=44;
    worker.packet_path=&path;worker.resume=8;
    atomic_init(&worker.head,0);atomic_init(&worker.tail,count);
    atomic_init(&worker.stop,false);atomic_init(&worker.waiting,false);atomic_init(&worker.error,0);atomic_init(&worker.write_blocked,false);
    calls=max_batch=writes=writevs=polls=event_count=action_count=action_index=0;disable_poll=stop_send=stop_control=short_message_length=false;
    short_writev_at=0;short_writev_result=0;
    gsos=gso_action_count=gso_action_index=0;gso_short=false;
    memset(gso_segments_seen,0,sizeof gso_segments_seen);memset(gso_flags_seen,0,sizeof gso_flags_seen);
    gso_busy_after=gso_drop_after=gso_stop_after=nohook_sends=0;
    expect_original=false;
    memset(last_tun,0,sizeof last_tun);last_tun_len=0;
    nc_tun_tx_ring_init(&tx_ring);
    tx_ring_sends=tx_ring_sendtos=tx_ring_max_batch=tx_ring_read_cursor=tx_ring_action_count=tx_ring_action_index=0;
    tx_ring_keep_busy=false;
    for (unsigned i=0;i<count;++i) {worker.length[i]=TEST_LEN;make_packet(storage+i*TEST_MTU,TEST_LEN,i+1,64,17);}
}
static int packet_send(int fd,struct mmsghdr *messages,unsigned count,int flags) {
    MOCK_CHECK(fd==42 && flags==MSG_DONTWAIT && count && count<=32);
    ++calls;if (count>max_batch) max_batch=count;
    unsigned action=action_index<action_count ? actions[action_index++] : count;
    if (stop_send) atomic_store(&worker.stop,true);
    if (action>=1000) {errno=(int)action-1000;return -1;}
    MOCK_CHECK(action && action<=count);
    for (unsigned i=0;i<action;++i) {
        const struct msghdr *m=&messages[i].msg_hdr;MOCK_CHECK(m->msg_iovlen==2);
        const struct iovec *v=m->msg_iov;
        MOCK_CHECK(v[0].iov_len==14 && v[1].iov_len>=28);
        const uint8_t *eth=v[0].iov_base,*ip=v[1].iov_base;
        MOCK_CHECK(!memcmp(eth,path.gateway_mac,6) && !memcmp(eth+6,path.source_mac,6) && eth[12]==8 && !eth[13]);
        MOCK_CHECK(ip[8]==63 && be16(ip+10)==reference_checksum(ip));
        MOCK_CHECK(ip>=storage && ip<storage+sizeof storage);
        if (expect_original) {
            size_t slot=(size_t)(ip-storage)/TEST_MTU;
            MOCK_CHECK(!memcmp(ip+20,expected_slots+slot*TEST_MTU+20,v[1].iov_len-20));
        }
        events[event_count++]=ip[4];messages[i].msg_len=(unsigned)(v[0].iov_len+v[1].iov_len);
        if (short_message_length && i==0) --messages[i].msg_len;
    }
    return (int)action;
}
static ssize_t packet_writev(int fd,const struct iovec *v,int count) {
    if (fd==45) return packet_gso_writev(v,count);
    MOCK_CHECK(fd==42 && count==2 && v[0].iov_len==14 && v[1].iov_len>=28);
    const uint8_t *eth=v[0].iov_base,*ip=v[1].iov_base;
    MOCK_CHECK(!memcmp(eth,path.gateway_mac,6) && !memcmp(eth+6,path.source_mac,6) && eth[12]==8 && !eth[13]);
    MOCK_CHECK(ip[8]==63 && be16(ip+10)==reference_checksum(ip));
    MOCK_CHECK(ip>=storage && ip<storage+sizeof storage);
    if (expect_original) {
        size_t slot=(size_t)(ip-storage)/TEST_MTU;
        MOCK_CHECK(!memcmp(ip+20,expected_slots+slot*TEST_MTU+20,v[1].iov_len-20));
    }
    ++writevs;
    unsigned action=action_index<action_count ? actions[action_index++] : 1;
    if (stop_send) atomic_store(&worker.stop,true);
    if (action>=1000) {errno=(int)action-1000;return -1;}
    MOCK_CHECK(action==1);
    if (writevs==short_writev_at) return short_writev_result;
    events[event_count++]=ip[4];return (ssize_t)(v[0].iov_len+v[1].iov_len);
}
static ssize_t packet_tx_ring_send(int fd,const void *buf,size_t len,int flags) {
    MOCK_CHECK(fd==TX_RING_FD && buf==NULL && len==0 && flags==MSG_DONTWAIT);
    ++tx_ring_sends;
    unsigned action=tx_ring_action_index<tx_ring_action_count ? tx_ring_actions[tx_ring_action_index++] : 0;
    if (action>=1000) {
        int err=(int)action-1000;
        if (err==ENOBUFS || err==ENOMEM) {
            /* Kernel dropped queued slots; mark them available again. */
            for (unsigned n=0;n<tx_ring.frame_nr;++n) {
                struct tpacket2_hdr *h=(struct tpacket2_hdr *)(tx_ring.base+(size_t)tx_ring_read_cursor*tx_ring.frame_size);
                if (__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE)!=TP_STATUS_SEND_REQUEST) break;
                __atomic_store_n(&h->tp_status,TP_STATUS_AVAILABLE,__ATOMIC_RELEASE);
                tx_ring_read_cursor=(tx_ring_read_cursor+1u)%tx_ring.frame_nr;
            }
        }
        errno=err;return -1;
    }
    unsigned drained=0;
    ssize_t bytes=0;
    while (drained<tx_ring.frame_nr) {
        struct tpacket2_hdr *h=(struct tpacket2_hdr *)(tx_ring.base+(size_t)tx_ring_read_cursor*tx_ring.frame_size);
        uint32_t st=__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);
        if (st!=TP_STATUS_SEND_REQUEST) break;
        const uint8_t *eth=(const uint8_t *)h+tx_ring.data_off;
        const uint8_t *ip=eth+14;
        MOCK_CHECK(h->tp_len>=14+28);
        MOCK_CHECK(!memcmp(eth,path.gateway_mac,6) && !memcmp(eth+6,path.source_mac,6) && eth[12]==8 && !eth[13]);
        MOCK_CHECK(ip[8]==63 && be16(ip+10)==reference_checksum(ip));
        events[event_count++]=ip[4];
        bytes+=(ssize_t)h->tp_len;
        __atomic_store_n(&h->tp_status,tx_ring_keep_busy ? TP_STATUS_SENDING : TP_STATUS_AVAILABLE,__ATOMIC_RELEASE);
        tx_ring_read_cursor=(tx_ring_read_cursor+1u)%tx_ring.frame_nr;
        ++drained;
    }
    if (drained>tx_ring_max_batch) tx_ring_max_batch=drained;
    return bytes;
}
static ssize_t packet_tx_ring_sendto(int fd,const void *buf,size_t len,int flags,
        const struct sockaddr *addr,socklen_t addrlen) {
    MOCK_CHECK(addr!=NULL && addrlen==sizeof(struct sockaddr_ll));
    const struct sockaddr_ll *ll=(const struct sockaddr_ll *)addr;
    MOCK_CHECK(ll->sll_family==AF_PACKET && ll->sll_protocol==htons(ETH_P_IP) &&
        ll->sll_ifindex==(int)path.ifindex);
    ++tx_ring_sendtos;
    return packet_tx_ring_send(fd,buf,len,flags);
}
static int packet_poll(struct pollfd *fds,nfds_t count,int timeout) {
    (void)timeout;++polls;
    if (count==2) {
        MOCK_CHECK(fds[0].fd==43 && (fds[1].fd==42 || fds[1].fd==45 || fds[1].fd==TX_RING_FD) && fds[1].events==POLLOUT);
        if (disable_poll) nc_tun_packet_path_disable(&path);
        if (fds[1].fd==TX_RING_FD && tx_ring_keep_busy) {
            tx_ring_keep_busy=false;
            for (unsigned i=0;i<tx_ring.frame_nr;++i) {
                struct tpacket2_hdr *h=(struct tpacket2_hdr *)(tx_ring.base+(size_t)i*tx_ring.frame_size);
                if (__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE)==TP_STATUS_SENDING)
                    __atomic_store_n(&h->tp_status,TP_STATUS_AVAILABLE,__ATOMIC_RELEASE);
            }
        }
        fds[1].revents=POLLOUT;return 1;
    }
    MOCK_CHECK(count==1 && fds[0].fd==43);
    atomic_store(&worker.stop,true);return 0;
}
static ssize_t packet_write(int fd,const void *bytes,size_t len) {
    if (fd==43 && stop_control && len==sizeof(uint64_t)) return (ssize_t)len;
    MOCK_CHECK(fd==41 && len>=28);const uint8_t *ip=bytes;
    /* Original TTL/checksum, including a restored packet-path suffix. */
    uint16_t reference=reference_checksum(ip),actual=be16(ip+10);
    MOCK_CHECK(ip[8]==64 && (actual==reference || (!reference && actual==65535)));
    if (len<=sizeof last_tun) {memcpy(last_tun,ip,len);last_tun_len=len;}
    ++writes;events[event_count++]=1000+ip[4];return (ssize_t)len;
}
static bool erased(void) {for (unsigned i=0;i<sizeof storage;++i) if (storage[i]) return false;return true;}
static int eligibility(void) {
    setup(1);uint8_t *ip=storage;
    CHECK(nc_tun_packet_eligible(&path,ip,TEST_LEN),"eligible_udp");
    ip[8]=1;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"ttl1");
    ip[8]=2;checksum(ip);CHECK(nc_tun_packet_eligible(&path,ip,TEST_LEN),"ttl2");
    ip[9]=6;checksum(ip);CHECK(nc_tun_packet_eligible(&path,ip,TEST_LEN),"tcp");
    ip[0]=0x46;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"options");ip[0]=0x45;
    ip[6]=0x20;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"fragment_more");
    ip[6]=0;ip[7]=1;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"fragment_offset");ip[7]=0;
    path.mtu=TEST_LEN-1;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"mtu");path.mtu=TEST_MTU;
    ip[19]^=1;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"destination");ip[19]^=1;
    ip[12]=198;ip[13]=51;ip[14]=100;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"own_prefix");
    make_packet(ip,TEST_LEN,1,64,17);ip[10]^=1;CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"bad_checksum");
    make_packet(ip,TEST_LEN,1,64,17);ip[3]--;checksum(ip);CHECK(!nc_tun_packet_eligible(&path,ip,TEST_LEN),"exact_length");
    make_packet(ip,TEST_LEN,1,2,6);uint8_t saved[TEST_LEN];memcpy(saved,ip,sizeof saved);
    nc_tun_packet_ttl(ip,true);CHECK(ip[8]==1 && be16(ip+10)==reference_checksum(ip),"ttl_checksum_reference");
    nc_tun_packet_ttl(ip,false);CHECK(!memcmp(ip,saved,sizeof saved),"ttl_restore");return 0;
}
static int batching(void) {
    const unsigned sizes[]={1,2,3,32,33,34};
    for (unsigned t=0;t<sizeof sizes/sizeof sizes[0];++t) {
        unsigned count=sizes[t],small=count<3 ? count : count>32 ? count-32 : 0;
        setup(count);writer(&worker);
        CHECK(!check_failed && writevs==small && calls==(count<3 ? 0u : 1u) && !writes,"small_batch_threshold");
        CHECK(worker.stats.tun_packet_frames==count && worker.stats.tun_packet_writev_frames==small &&
            worker.stats.tun_packet_batches==calls && !worker.stats.tun_packet_partial &&
            worker.stats.delivered==count && event_count==count && erased(),"small_batch_counts_wipe");
        for (unsigned i=0;i<count;++i) CHECK(events[i]==i+1,"small_batch_order");
    }
    setup(40);writer(&worker);CHECK(!check_failed && calls==2 && max_batch==32 && !writes,"batch32");
    CHECK(event_count==40,"batch_count");for (unsigned i=0;i<40;++i) CHECK(events[i]==i+1,"batch_order");
    CHECK(worker.stats.tun_packet_frames==40 && worker.stats.delivered==40 && erased(),"batch_wipe");
    setup(6);storage[2*TEST_MTU+9]=1;checksum(storage+2*TEST_MTU);
    writer(&worker);const unsigned want[]={1,2,1003,4,5,6};
    CHECK(!check_failed && calls==1 && writevs==2 && writes==1 && !memcmp(events,want,sizeof want),"tun_barrier_order");
    CHECK(worker.stats.tun_packet_fallback==1 && worker.stats.tun_packet_writev_frames==2 &&
        worker.stats.tun_packet_batches==1 && erased(),"fallback_wipe");
    setup(7);actions[0]=2;action_count=1;writer(&worker);
    CHECK(!check_failed && calls==2 && worker.stats.tun_packet_partial==1 && worker.stats.tun_packet_frames==7 && erased(),"partial");
    for (unsigned i=0;i<7;++i) CHECK(events[i]==i+1,"partial_no_duplicates");
    return 0;
}
static int writev_errors(void) {
    setup(2);actions[0]=1000+EINTR;actions[1]=1000+EAGAIN;action_count=2;writer(&worker);
    CHECK(!check_failed && !calls && writevs==4 && polls==2 && !writes &&
        worker.stats.write_again==1 && worker.stats.tun_packet_writev_frames==2 &&
        worker.stats.tun_packet_frames==2 && !worker.stats.tun_packet_batches &&
        !worker.stats.tun_packet_partial && event_count==2 && erased(),"writev_retry_counts");
    CHECK(events[0]==1 && events[1]==2,"writev_retry_order");
    setup(2);actions[0]=1000+ENOBUFS;actions[1]=1000+ENOMEM;action_count=2;writer(&worker);
    CHECK(!check_failed && !calls && writevs==2 && !writes && !event_count &&
        worker.stats.tun_packet_dropped==2 && worker.stats.failed==2 &&
        !worker.stats.delivered && !worker.stats.tun_packet_frames &&
        !worker.stats.tun_packet_writev_frames && nc_tun_packet_path_ready(&path) && erased(),"writev_drop_counts");
    setup(2);actions[0]=1000+ENOBUFS;action_count=1;writer(&worker);
    CHECK(!check_failed && writevs==2 && event_count==1 && events[0]==2 &&
        worker.stats.tun_packet_dropped==1 && worker.stats.tun_packet_writev_frames==1 &&
        worker.stats.delivered==1 && erased(),"writev_drop_one_progress");
    for (unsigned first=0;first<2;++first) {
        setup(2);actions[0]=1;actions[first]=1000+EIO;action_count=first+1;writer(&worker);
        const unsigned want[]={first ? 1u : 1001u,1002};
        CHECK(!check_failed && !calls && writevs==first+1 && writes==2-first &&
            event_count==2 && !memcmp(events,want,sizeof want) &&
            worker.stats.tun_packet_writev_frames==first && worker.stats.tun_packet_frames==first &&
            !worker.stats.tun_packet_fallback && atomic_load(&path.disabled)==1 && erased(),"writev_fatal_suffix_restore");
    }
    const ssize_t short_lengths[]={0,13,14+TEST_LEN-1,14+TEST_LEN+1};
    for (unsigned first=0;first<2;++first) for (unsigned t=0;t<sizeof short_lengths/sizeof short_lengths[0];++t) {
        setup(2);short_writev_at=first+1;short_writev_result=short_lengths[t];writer(&worker);
        const unsigned want[]={first ? 1u : 1001u,1002};
        CHECK(!check_failed && !calls && writevs==first+1 && writes==2-first &&
            event_count==2 && !memcmp(events,want,sizeof want) &&
            worker.stats.tun_packet_frames==first && worker.stats.tun_packet_writev_frames==first &&
            !worker.stats.tun_packet_dropped && !worker.stats.tun_packet_batches &&
            atomic_load(&path.disabled)==1 && erased(),"writev_short_restore");
    }
    setup(2);actions[0]=1;actions[1]=1000+EAGAIN;action_count=2;disable_poll=true;writer(&worker);
    CHECK(!check_failed && !calls && writevs==2 && writes==1 && event_count==2 &&
        events[0]==1 && events[1]==1002 && worker.stats.tun_packet_writev_frames==1 &&
        worker.stats.write_again==1 && atomic_load(&path.disabled)==1 && erased(),"writev_disable_wait_restore");
    setup(2);uint8_t original[2*TEST_MTU];memcpy(original,storage,sizeof original);
    actions[0]=1000+EINTR;action_count=1;stop_send=true;
    CHECK(packet_prefix(&worker,0,2) && !check_failed && writevs==1 && !calls &&
        !atomic_load(&worker.head) && !memcmp(original,storage,sizeof original),"writev_stop_restores_owned_suffix");
    return 0;
}
static int errors(void) {
    setup(4);actions[0]=1000+EINTR;actions[1]=1000+EAGAIN;action_count=2;writer(&worker);
    CHECK(!check_failed && calls==3 && polls==2 && worker.stats.write_again==1 && erased(),"eintr_eagain");
    setup(4);actions[0]=1000+ENOBUFS;actions[1]=1000+ENOMEM;action_count=2;writer(&worker);
    CHECK(!check_failed && calls==3 && event_count==2 && events[0]==3 && events[1]==4 && erased(),"enobufs_progress");
    CHECK(worker.stats.tun_packet_dropped==2 && worker.stats.failed==2 && worker.stats.delivered==2,"drop_counts");
    setup(4);actions[0]=2;actions[1]=1000+EIO;action_count=2;writer(&worker);
    const unsigned fatal[]={1,2,1003,1004};
    CHECK(!check_failed && !memcmp(events,fatal,sizeof fatal) && writes==2 && erased(),"fatal_suffix_tun_restore");
    CHECK(!nc_tun_packet_path_ready(&path) && atomic_load(&path.disabled)==1 && !worker.stats.tun_packet_fallback,"fatal_disable_once");
    nc_tun_packet_path_disable(&path);CHECK(atomic_load(&path.disabled)==1 && !nc_tun_packet_path_arm(&path),"no_reenable");
    setup(3);actions[0]=1000+EAGAIN;action_count=1;disable_poll=true;writer(&worker);
    CHECK(!check_failed && calls==1 && writes==3 && erased() && atomic_load(&path.disabled)==1,"monitor_disable_wait_restore");
    setup(2);atomic_store(&path.state,0);writer(&worker);
    CHECK(!calls && !writevs && writes==2 && !worker.stats.tun_packet_fallback && erased(),"pending_tun");
    setup(2);worker.packet_path=NULL;writer(&worker);
    CHECK(!calls && !writevs && writes==2 && !worker.stats.tun_packet_frames &&
        !worker.stats.tun_packet_writev_frames && erased(),"default_tun");
    setup(1);uint8_t *ip=storage;ip[4]=ip[5]=0;
    uint16_t adjustment=reference_checksum(ip);ip[4]=(uint8_t)(adjustment>>8);ip[5]=(uint8_t)adjustment;
    CHECK(!reference_checksum(ip),"negative_zero_fixture");ip[10]=ip[11]=255;
    CHECK(nc_tun_packet_eligible(&path,ip,TEST_LEN),"negative_zero_eligible");
    uint8_t original[TEST_LEN];memcpy(original,ip,sizeof original);
    actions[0]=1000+EIO;action_count=1;writer(&worker);
    CHECK(!check_failed && writevs==1 && !calls && writes==1 && last_tun_len==sizeof original &&
        !memcmp(last_tun,original,sizeof original) && erased(),"negative_zero_exact_rollback");
    return 0;
}
static uint32_t reference_sum(const uint8_t *bytes,size_t len,uint32_t sum) {
    for (size_t i=0;i<len;++i) sum+=(uint32_t)bytes[i]<<(i%2 ? 0 : 8);
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return sum;
}
static void make_tcp(unsigned slot,size_t data,uint32_t seq,unsigned flow,unsigned flags) {
    uint8_t *ip=storage+slot*TEST_MTU;size_t len=40+data;worker.length[slot]=len;
    memset(ip,0,TEST_MTU);make_packet(ip,len,slot+1,64,6);uint8_t *tcp=ip+20;
    tcp[0]=(uint8_t)flow;tcp[1]=7;tcp[2]=1;tcp[3]=187;tcp[8]=9;tcp[14]=127;
    for (unsigned i=0;i<4;++i) tcp[4+i]=(uint8_t)(seq>>(24-8*i));
    tcp[12]=0x50;tcp[13]=(uint8_t)flags;
    memset(tcp+20,(int)(slot+1),data);
    uint32_t pseudo=reference_sum(ip+12,8,6+(uint32_t)(len-20));
    put_be16(tcp+16,(uint16_t)~reference_sum(tcp,len-20,pseudo));
}
static void enable_gso(unsigned limit) {path.gso_fd=45;path.gso_tcp=limit;}
static ssize_t packet_sendmsg(int fd,const struct msghdr *message,int flags) {
    MOCK_CHECK(fd==45 && flags==MSG_DONTWAIT && path.nohook && message->msg_name &&
        message->msg_namelen==sizeof(struct sockaddr_ll));
    const struct sockaddr_ll *destination=message->msg_name;
    MOCK_CHECK(destination->sll_family==AF_PACKET && destination->sll_protocol==htons(ETH_P_IP) &&
        destination->sll_ifindex==(int)path.ifindex);
    ++nohook_sends;return packet_gso_writev(message->msg_iov,(int)message->msg_iovlen);
}
static ssize_t packet_gso_writev(const struct iovec *v,int count) {
    ++gsos;
    if (gso_busy_after==gsos) atomic_store(&path.gso_busy_allowed,false);
    if (gso_drop_after==gsos) atomic_store(&path.gso_drop_allowed,false);
    if (gso_stop_after==gsos) atomic_store(&worker.stop,true);
    MOCK_CHECK(count>=5 && count<=3+16);
    const struct virtio_net_hdr *vh=v[0].iov_base;
    const uint8_t *eth=v[1].iov_base,*ip=v[2].iov_base;
    MOCK_CHECK(v[0].iov_len==sizeof *vh && v[1].iov_len==14 && v[2].iov_len==40);
    MOCK_CHECK(vh->flags==VIRTIO_NET_HDR_F_NEEDS_CSUM && vh->gso_type==VIRTIO_NET_HDR_GSO_TCPV4);
    MOCK_CHECK(le16toh(vh->hdr_len)==54 && le16toh(vh->csum_start)==34 && le16toh(vh->csum_offset)==16);
    MOCK_CHECK(!memcmp(eth,path.gateway_mac,6) && !memcmp(eth+6,path.source_mac,6));
    MOCK_CHECK(ip[8]==63 && be16(ip+10)==reference_checksum(ip));
    MOCK_CHECK(gsos<=32);gso_segments_seen[gsos-1]=(unsigned)count-3;gso_flags_seen[gsos-1]=ip[33];
    size_t len=40;
    for (int i=3;i<count;++i) {
        const uint8_t *payload=v[i].iov_base;
        MOCK_CHECK(payload>=storage+40 && payload<storage+sizeof storage);
        size_t slot=(size_t)(payload-storage)/TEST_MTU;
        MOCK_CHECK(payload==storage+slot*TEST_MTU+40 && v[i].iov_len==worker.length[slot]-40);
        MOCK_CHECK(storage[slot*TEST_MTU+8]==64 && be16(storage+slot*TEST_MTU+10)==reference_checksum(storage+slot*TEST_MTU));
        MOCK_CHECK(i==count-1 || v[i].iov_len==le16toh(vh->gso_size));
        len+=v[i].iov_len;
    }
    MOCK_CHECK(be16(ip+2)==len && be16(ip+36)==reference_sum(ip+12,8,6+(uint32_t)(len-20)));
    MOCK_CHECK(le16toh(vh->gso_size)==v[3].iov_len);
    unsigned action=gso_action_index<gso_action_count ? gso_actions[gso_action_index++] : 1;
    if (stop_send) atomic_store(&worker.stop,true);
    if (action>=1000) {errno=(int)action-1000;return -1;}
    if (gso_short) return 0;
    for (int i=3;i<count;++i) {
        size_t slot=(size_t)((uint8_t *)v[i].iov_base-storage)/TEST_MTU;
        events[event_count++]=storage[slot*TEST_MTU+4];
    }
    return (ssize_t)(sizeof *vh+14+len);
}
/* Flatten the borrowed vectors just as the kernel does, then independently
 * finish CHECKSUM_PARTIAL and validate the resulting complete IP/TCP packet. */
static int check_psh_aggregate(const nc_tun_packet_gso *batch,unsigned count,unsigned flags) {
    uint8_t frame[TEST_MTU];size_t length=40;
    CHECK(batch->segments==count && batch->header[33]==flags,"psh_frame_flags_count");
    memcpy(frame,batch->header,40);
    for (unsigned i=0;i<count;++i) {
        const struct iovec *v=&batch->vectors[3+i];
        CHECK(v->iov_base==storage+i*TEST_MTU+40 && v->iov_len==worker.length[i]-40,"psh_payload_vectors");
        CHECK(length+v->iov_len<=sizeof frame,"psh_fixture_capacity");
        memcpy(frame+length,v->iov_base,v->iov_len);
        for (size_t j=0;j<v->iov_len;++j) CHECK(frame[length+j]==i+1,"psh_payload_bytes");
        length+=v->iov_len;
    }
    CHECK(batch->bytes==sizeof batch->vnet+14+length && be16(frame+2)==length &&
        frame[8]==63 && be16(frame+10)==reference_checksum(frame),"psh_ip_length_checksum");
    CHECK(be16(frame+36)==reference_sum(frame+12,8,6+(uint32_t)(length-20)),"psh_partial_checksum");
    uint16_t partial=be16(frame+36);put_be16(frame+36,0);
    put_be16(frame+36,(uint16_t)~reference_sum(frame+20,length-20,partial));
    CHECK(reference_sum(frame+20,length-20,reference_sum(frame+12,8,6+(uint32_t)(length-20)))==65535,
        "psh_completed_tcp_checksum");
    return 0;
}
static int gso_psh_builder(void) {
    setup(5);const uint8_t *packets[5];size_t sizes[5];
    for (unsigned i=0;i<5;++i) {make_tcp(i,31,100+i*31,1,i%2 ? 0x18 : 0x10);packets[i]=storage+i*TEST_MTU;sizes[i]=worker.length[i];}
    uint8_t original[sizeof storage];memcpy(original,storage,sizeof original);
    nc_tun_packet_gso batch;nc_tun_packet_gso_stats stats={.diag_tcp=true};
    CHECK(nc_tun_packet_tcp_batch(&batch,path.gateway_mac,path.source_mac,packets,sizes,4,8,&stats)==2 &&
        batch.header[33]==0x18 && !batch.psh_inner,"psh_legacy_first_series");
    CHECK(nc_tun_packet_tcp_batch(&batch,path.gateway_mac,path.source_mac,packets+2,sizes+2,2,8,&stats)==2 &&
        batch.header[33]==0x18 && !batch.psh_inner,"psh_legacy_second_series");
    CHECK(nc_tun_packet_tcp_batch_psh(&batch,path.gateway_mac,path.source_mac,packets,sizes,4,8,true,&stats)==4 &&
        batch.psh_inner==1 && !stats.tcp_diag.gso_psh_inner,"psh_build_not_yet_delivered");
    if (check_psh_aggregate(&batch,4,0x18)) return 1;
    CHECK(!memcmp(original,storage,sizeof original),"psh_borrowed_input_unchanged");
    /* A PSH at the start is retained even when the last segment has only ACK. */
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,i==0 ? 0x18 : 0x10);
    CHECK(nc_tun_packet_tcp_batch_psh(&batch,path.gateway_mac,path.source_mac,packets,sizes,4,8,true,&stats)==4 &&
        batch.psh_inner==1,"psh_first_not_last");
    if (check_psh_aggregate(&batch,4,0x18)) return 1;
    /* Short last stays a hard boundary after crossing an interior PSH. */
    make_tcp(3,7,193,1,0x10);sizes[3]=worker.length[3];make_tcp(4,31,200,1,0x10);
    CHECK(nc_tun_packet_tcp_batch_psh(&batch,path.gateway_mac,path.source_mac,packets,sizes,5,8,true,&stats)==4 &&
        batch.psh_inner==1 && stats.refuse_size,"psh_short_last_boundary");
    if (check_psh_aggregate(&batch,4,0x18)) return 1;
    memset(&batch,0xa5,sizeof batch);nc_tun_packet_gso untouched=batch;
    CHECK(nc_tun_packet_tcp_batch_psh(&batch,path.gateway_mac,path.source_mac,packets,sizes,1,8,true,&stats)==1 &&
        !memcmp(&batch,&untouched,sizeof batch),"psh_singleton_untouched");
    return 0;
}
static int gso_psh_writer(void) {
    for (unsigned flows=1;flows<=4;flows+=3) for (unsigned enabled=0;enabled<2;++enabled) {
        setup(flows==1 ? 4 : 8);enable_gso(8);path.gso_flows=flows;path.gso_psh=enabled!=0;path.diag_tcp=true;
        CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"psh_diag_attach");
        unsigned count=flows==1 ? 4 : 8;
        for (unsigned i=0;i<count;++i) {
            unsigned ordinal=flows==1 ? i : i/2,flow=flows==1 ? 1 : 1+i%2;
            make_tcp(i,31,100+ordinal*31,flow,ordinal%2 ? 0x18 : 0x10);
        }
        writer(&worker);nc_tcp_writer_diag diag;nc_tun_writer_tcp_diag_snapshot(&worker,&diag);
        unsigned expected_frames=(flows==1 ? 1u : 2u)*(enabled ? 1u : 2u);
        CHECK(!check_failed && erased() && event_count==count && gsos==expected_frames &&
            !calls && !writevs && !writes && worker.stats.delivered==count,"psh_writer_groups");
        CHECK(diag.frames==expected_frames && diag.segments==count &&
            diag.gso_psh_inner==(enabled ? (flows==1 ? 1u : 2u) : 0u),"psh_writer_diag_count");
        for (unsigned i=0;i<gsos;++i) CHECK(gso_segments_seen[i]==(enabled ? 4u : 2u) &&
            gso_flags_seen[i]==0x18,"psh_writer_frame_flags");
        const unsigned multiflow_enabled[]={1,3,5,7,2,4,6,8},multiflow_legacy[]={1,3,2,4,5,7,6,8};
        if (flows==1) for (unsigned i=0;i<count;++i) CHECK(events[i]==i+1,"psh_adjacent_order");
        else CHECK(!memcmp(events,enabled ? multiflow_enabled : multiflow_legacy,count*sizeof events[0]),"psh_multiflow_order");
        CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"psh_diag_destroy");
    }
    /* Retry a PSH aggregate: attempts do not multiply successful diagnostics. */
    setup(4);enable_gso(8);path.gso_psh=true;path.diag_tcp=true;
    CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"psh_retry_attach");
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,i%2 ? 0x18 : 0x10);
    gso_actions[0]=1000+EINTR;gso_actions[1]=1000+EAGAIN;gso_action_count=2;writer(&worker);
    CHECK(!check_failed && gsos==3 && worker.stats.tun_packet_gso.tcp_diag.gso_psh_inner==1 &&
        worker.stats.delivered==4 && erased(),"psh_retry_count_once");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"psh_retry_destroy");
    return 0;
}
static int gso_psh_errors(void) {
    const unsigned failures[]={0,EIO,ENOBUFS,ENOMEM,EINVAL,EBADF};
    for (unsigned flows=1;flows<=4;flows+=3) for (unsigned t=0;t<sizeof failures/sizeof failures[0];++t) {
        setup(4);enable_gso(8);path.gso_flows=flows;path.gso_psh=true;path.diag_tcp=true;
        CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"psh_error_attach");
        for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,i%2 ? 0x18 : 0x10);
        memcpy(expected_slots,storage,sizeof storage);expect_original=true;
        if (failures[t]) {gso_actions[0]=1000+failures[t];gso_action_count=1;} else gso_short=true;
        writer(&worker);nc_tcp_writer_diag diag;nc_tun_writer_tcp_diag_snapshot(&worker,&diag);
        CHECK(!check_failed && gsos==1 && calls==1 && !writevs && !writes && event_count==4 && erased() &&
            worker.stats.delivered==4 && worker.stats.tun_packet_gso.send_errors==1 &&
            !diag.gso_psh_inner && !diag.frames && diag.packet_frames==4,"psh_error_exact_rollback_counts");
        for (unsigned i=0;i<4;++i) CHECK(events[i]==i+1,"psh_error_retry_order");
        CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"psh_error_destroy");
    }
    /* The first tuple was accepted; only its interior PSH counts after the
     * second tuple fails and retries its unchanged source packets. */
    setup(8);enable_gso(8);path.gso_flows=4;path.gso_psh=true;path.diag_tcp=true;
    CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"psh_partial_attach");
    for (unsigned i=0;i<8;++i) make_tcp(i,31,100+(i/2)*31,1+i%2,(i/2)%2 ? 0x18 : 0x10);
    memcpy(expected_slots,storage,sizeof storage);expect_original=true;
    gso_actions[0]=1;gso_actions[1]=1000+EIO;gso_action_count=2;writer(&worker);
    const unsigned expected[]={1,3,5,7,2,4,6,8};
    CHECK(!check_failed && gsos==2 && event_count==8 && !memcmp(events,expected,sizeof expected) && erased() &&
        worker.stats.delivered==8 && worker.stats.tun_packet_gso.tcp_diag.frames==1 &&
        worker.stats.tun_packet_gso.tcp_diag.gso_psh_inner==1 && !worker.packet_accepted,"psh_partial_error_count");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"psh_partial_destroy");
    return 0;
}
static int gso_groups(void) {
    const unsigned limits[]={4,8,16};
    for (unsigned t=0;t<3;++t) {
        setup(18);enable_gso(limits[t]);
        for (unsigned i=0;i<18;++i) make_tcp(i,31,UINT32_MAX-50+i*31,1,i==17 ? 0x18 : 0x10);
        writer(&worker);
        CHECK(!check_failed && erased() && event_count==18 && !calls && !writevs && !writes,"gso_all_frames");
        for (unsigned i=0;i<18;++i) CHECK(events[i]==i+1,"gso_limit_order");
        CHECK(worker.stats.tun_packet_gso.max_segments==limits[t] &&
            worker.stats.tun_packet_gso.frames==(16/limits[t])+1 &&
            worker.stats.tun_packet_gso.segments==18 && worker.stats.tun_gso_segments==18 &&
            worker.stats.tun_packet_frames==18 && worker.stats.delivered==18,"gso_limit_counters");
    }
    setup(14);enable_gso(8);
    /* UDP, flow A, flow B singleton, UDP pair, A, short+PSH final, UDP,
     * and a new series: grouping must never cross one of these boundaries. */
    make_tcp(1,32,100,1,0x10);make_tcp(2,32,132,1,0x10);
    make_tcp(3,32,164,2,0x10);
    make_tcp(6,32,1000,1,0x10);make_tcp(7,7,1032,1,0x18);
    make_tcp(9,32,2000,1,0x10);make_tcp(10,32,2032,1,0x10);
    make_tcp(11,32,2064,1,0x10);make_tcp(12,32,2096,1,0x10);
    writer(&worker);
    CHECK(!check_failed && event_count==14 && gsos==3 && calls==1 && writevs==3 && !writes && erased(),"gso_mixed_groups");
    for (unsigned i=0;i<14;++i) CHECK(events[i]==i+1,"gso_mixed_order");
    CHECK(worker.stats.delivered==14 && worker.stats.tun_packet_frames==14 &&
        worker.stats.tun_packet_gso.segments==8 && worker.stats.tun_packet_gso.max_segments==4,"gso_mixed_counts");
    setup(5);enable_gso(8);
    for (unsigned i=0;i<5;++i) make_tcp(i,32,100+i*32,1,0x10);
    storage[2*TEST_MTU+36]^=1;
    memcpy(expected_slots,storage,sizeof storage);expect_original=true;
    writer(&worker);
    CHECK(!check_failed && gsos==2 && writevs==1 && !calls && !writes && erased() &&
        worker.stats.tun_packet_gso.refuse_csum && worker.stats.delivered==5,"gso_bad_tcp_singleton");
    for (unsigned i=0;i<5;++i) CHECK(events[i]==i+1,"gso_bad_tcp_order");
    /* A bad IPv4 checksum uses the existing TUN fallback with exact bytes. */
    setup(1);enable_gso(8);make_tcp(0,32,100,1,0x10);storage[10]^=1;
    CHECK(!packet_prefix(&worker,0,1) && !gsos && !writevs && !calls &&
        !worker.stats.tun_packet_gso.refuse_csum,"gso_bad_ip_fallback");
    return 0;
}
static int gso_errors(void) {
    const int failures[]={EIO,ENOBUFS,ENOMEM,EINVAL,EBADF,0};
    for (unsigned t=0;t<sizeof failures/sizeof failures[0];++t) {
        setup(4);enable_gso(8);
        for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
        if (failures[t]) {gso_actions[0]=1000+(unsigned)failures[t];gso_action_count=1;}
        else gso_short=true;
        memcpy(expected_slots,storage,sizeof storage);expect_original=true;
        writer(&worker);
        CHECK(!check_failed && gsos==1 && calls==1 && !writevs && !writes && erased(),"gso_error_plain_retry");
        for (unsigned i=0;i<4;++i) CHECK(events[i]==i+1,"gso_error_no_loss_or_reorder");
        CHECK(worker.stats.tun_packet_gso.send_errors==1 &&
            worker.stats.tun_packet_gso.last_errno==(failures[t] ? failures[t] : EIO) &&
            atomic_load(&path.gso_disabled)==1 && nc_tun_packet_path_ready(&path) &&
            !worker.stats.tun_packet_gso.frames && !worker.stats.tun_packet_dropped &&
            worker.stats.delivered==4,"gso_error_disable_counts");
    }
    setup(4);enable_gso(8);for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    gso_actions[0]=1000+EINTR;gso_actions[1]=1000+EAGAIN;gso_action_count=2;
    writer(&worker);
    CHECK(!check_failed && gsos==3 && polls==2 && !calls && !writevs && erased() &&
        worker.stats.write_again==1 && !worker.stats.tun_packet_gso.send_errors &&
        !atomic_load(&path.gso_disabled) && worker.stats.delivered==4,"gso_retry");
    setup(4);enable_gso(8);for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    uint8_t original[sizeof storage];memcpy(original,storage,sizeof original);
    gso_actions[0]=1000+EINTR;gso_action_count=1;stop_send=true;
    CHECK(packet_prefix(&worker,0,4) && !check_failed && gsos==1 &&
        !atomic_load(&worker.head) && !memcmp(original,storage,sizeof original) &&
        !worker.stats.delivered,"gso_stop_retains_original_slots");
    setup(4);enable_gso(8);for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    memcpy(original,storage,sizeof original);gso_actions[0]=1000+EAGAIN;gso_action_count=1;disable_poll=true;
    CHECK(packet_prefix(&worker,0,4) && !check_failed && gsos==1 &&
        !atomic_load(&worker.head) && !memcmp(original,storage,sizeof original),"gso_monitor_retains_original_slots");
    return 0;
}
static void interleaved(unsigned count) {
    setup(count);enable_gso(8);path.gso_flows=4;
    for (unsigned i=0;i<count;++i) make_tcp(i,31,100+(i/2)*31,1+i%2,0x10);
}
static int gso_multiple_flows(void) {
    interleaved(5);writer(&worker);const unsigned interleave[]={1,3,5,2,4};
    CHECK(!check_failed && gsos==2 && event_count==5 && !memcmp(events,interleave,sizeof interleave) &&
        !calls && !writevs && !writes && erased() && !worker.packet_accepted &&
        worker.stats.tun_packet_gso.frames==2 && worker.stats.tun_packet_gso.segments==5,"gso_interleaved");
    /* With one flow retain the original adjacent-only behavior. */
    interleaved(5);path.gso_flows=1;writer(&worker);
    CHECK(!check_failed && !gsos && calls==1 && erased(),"gso_one_flow_legacy");
    for (unsigned i=0;i<5;++i) CHECK(events[i]==i+1,"gso_one_flow_order");
    interleaved(5);make_packet(storage+TEST_MTU,TEST_LEN,2,64,17);worker.length[1]=TEST_LEN;
    make_packet(storage+3*TEST_MTU,TEST_LEN,4,64,17);worker.length[3]=TEST_LEN;
    writer(&worker);
    CHECK(!check_failed && gsos==1 && writevs==2 && event_count==5 &&
        !memcmp(events,interleave,sizeof interleave) && erased(),"gso_cross_udp_preserves_udp_order");
    setup(6);enable_gso(8);path.gso_flows=2;path.diag_tcp=true;
    CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"gso_window_diag_attach");
    for (unsigned i=0;i<6;++i) make_tcp(i,31,100+(i/3)*31,1+i%3,0x10);
    writer(&worker);nc_tcp_writer_diag wdiag;nc_tun_writer_tcp_diag_snapshot(&worker,&wdiag);
    CHECK(!check_failed && !gsos && calls==1 && !writevs && event_count==6 && erased() &&
        worker.stats.tun_packet_gso.refuse_window==4 && wdiag.end_batch==6 &&
        wdiag.packet_frames==6 && wdiag.hist[0]==6,"gso_window_eviction");
    for (unsigned i=0;i<6;++i) CHECK(events[i]==i+1,"gso_evicted_flow_order");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"gso_window_diag_destroy");
    /* An invalid TCP segment in the same tuple is a barrier, even when a
     * later valid segment would match the first segment's seq/metadata. */
    for (unsigned mutation=0;mutation<3;++mutation) {
        interleaved(5);
        if (mutation==0) storage[2*TEST_MTU+33]=0x11;
        if (mutation==1) storage[2*TEST_MTU+36]^=1;
        if (mutation==2) storage[2*TEST_MTU+28]^=1;
        writer(&worker);const unsigned want[]={1,2,4,3,5};
        CHECK(!check_failed && gsos==1 && event_count==5 && !memcmp(events,want,sizeof want) && erased(),
            "gso_same_tuple_barrier");
    }
    /* A short+PSH last segment closes only its own tuple. */
    interleaved(6);make_tcp(2,7,131,1,0x18);make_tcp(4,31,138,1,0x10);
    writer(&worker);const unsigned short_want[]={1,3,2,4,6,5};
    CHECK(!check_failed && gsos==2 && event_count==6 && !memcmp(events,short_want,sizeof short_want) &&
        erased(),"gso_multiflow_short_psh");
    /* Pure UDP bursts with multiflow GSO enabled still batch up to 32 via sendmmsg. */
    const unsigned udp_sizes[]={1,2,3,32,33,34};
    for (unsigned flows=1;flows<=4;flows+=3) for (unsigned t=0;t<sizeof udp_sizes/sizeof udp_sizes[0];++t) {
        unsigned count=udp_sizes[t],small=count<3 ? count : count>32 ? count-32 : 0;
        setup(count);enable_gso(16);path.gso_flows=flows;
        writer(&worker);
        CHECK(!check_failed && !gsos && writevs==small && calls==(count<3 ? 0u : 1u) && !writes &&
            worker.stats.tun_packet_batches==calls && worker.stats.tun_packet_writev_frames==small &&
            worker.stats.tun_packet_frames==count && worker.stats.delivered==count &&
            !worker.stats.tun_packet_fallback && !worker.stats.tun_packet_gso.refuse_flow &&
            event_count==count && erased(),"gso_udp_sendmmsg_batching");
        for (unsigned i=0;i<count;++i) CHECK(events[i]==i+1,"gso_udp_order");
    }
    /* Pure zero-payload TCP ACKs batch via sendmmsg and preserve parse diagnostics. */
    setup(16);enable_gso(16);path.gso_flows=4;path.diag_tcp=true;
    CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"gso_ack_diag_attach");
    for (unsigned i=0;i<16;++i) make_tcp(i,0,1000+i,1+(i&3),0x10);
    writer(&worker);nc_tcp_writer_diag adiag;nc_tun_writer_tcp_diag_snapshot(&worker,&adiag);
    CHECK(!check_failed && !gsos && calls==1 && max_batch==16 && !writevs && !writes &&
        worker.stats.tun_packet_batches==1 && worker.stats.tun_packet_frames==16 &&
        worker.stats.tun_packet_gso.refuse_flow==16 && adiag.flow[NC_TCP_FLOW_PARSE]==16 &&
        adiag.packet_frames==16 && event_count==16 && erased(),"gso_multiflow_tcpack_sendmmsg");
    for (unsigned i=0;i<16;++i) CHECK(events[i]==i+1,"gso_multiflow_tcpack_order");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"gso_ack_diag_destroy");
    /* Mixed batch: 3 UDP -> GSO {3,7} -> 3 UDP before hole 7 -> 4 UDP after hole. */
    setup(12);enable_gso(16);path.gso_flows=4;
    make_tcp(3,31,100,1,0x10);make_tcp(7,31,131,1,0x10);
    writer(&worker);const unsigned mixed_want[]={1,2,3,4,8,5,6,7,9,10,11,12};
    CHECK(!check_failed && gsos==1 && calls==3 && !writevs && !writes && event_count==12 &&
        !memcmp(events,mixed_want,sizeof mixed_want) && worker.stats.tun_packet_batches==3 &&
        worker.stats.tun_packet_gso.segments==2 && worker.stats.delivered==12 &&
        !worker.packet_accepted && erased(),"gso_multiflow_mixed_udp_sendmmsg_around_hole");
    return 0;
}
static void *joined_worker(void *argument) { return argument; }
static int gso_multiple_flow_errors(void) {
    for (unsigned first=0;first<2;++first) {
        interleaved(5);gso_actions[0]=1;gso_actions[first]=1000+EIO;gso_action_count=first+1;
        memcpy(expected_slots,storage,sizeof storage);expect_original=true;
        writer(&worker);const unsigned accepted_first[]={1,3,5,2,4};
        CHECK(!check_failed && gsos==first+1 && event_count==5 && erased() && !worker.packet_accepted &&
            worker.stats.tun_packet_gso.send_errors==1 && atomic_load(&path.gso_disabled)==1 &&
            worker.stats.delivered==5 && worker.stats.tun_packet_gso.frames==first,"gso_multiflow_error_counts");
        if (first) CHECK(!memcmp(events,accepted_first,sizeof accepted_first),"gso_multiflow_unsent_order");
        else for (unsigned i=0;i<5;++i) CHECK(events[i]==i+1,"gso_multiflow_full_rollback");
    }
    /* An ordinary-socket failure after accepting A must not resend A on TUN. */
    interleaved(5);gso_actions[0]=1;gso_actions[1]=1000+EIO;gso_action_count=2;
    actions[0]=1000+EIO;action_count=1;writer(&worker);
    const unsigned tun_want[]={1,3,5,1002,1004};
    CHECK(!check_failed && event_count==5 && !memcmp(events,tun_want,sizeof tun_want) &&
        writes==2 && worker.stats.delivered==5 && erased() && !worker.packet_accepted,"gso_packet_failure_accepted_holes");
    /* Stop after accepting A retains only B as undelivered; A's future slots
     * remain pinned and are skipped by a later fallback, never sent twice. */
    interleaved(5);gso_actions[0]=1;gso_actions[1]=1000+EINTR;gso_action_count=2;gso_stop_after=2;
    CHECK(packet_prefix(&worker,0,5) && !check_failed && event_count==3 &&
        atomic_load(&worker.head)==1 && worker.packet_accepted==((UINT64_C(1)<<2)|(UINT64_C(1)<<4)) &&
        worker.stats.delivered==3 && worker.length[1] && worker.length[2] && worker.length[3] && worker.length[4],
        "gso_stop_pins_accepted_holes");
    atomic_store(&worker.stop,false);atomic_store(&path.gso_disabled,1);writer(&worker);
    const unsigned stop_want[]={1,3,5,2,4};
    CHECK(!check_failed && event_count==5 && !memcmp(events,stop_want,sizeof stop_want) &&
        erased() && !worker.packet_accepted && worker.stats.delivered==5,"gso_stop_fallback_skips_accepted");
    interleaved(5);gso_actions[0]=1;gso_actions[1]=1000+EINTR;gso_action_count=2;gso_stop_after=2;
    CHECK(packet_prefix(&worker,0,5) && worker.packet_accepted && worker.stats.delivered==3,"gso_stop_fixture");
    CHECK(!pthread_create(&worker.thread,NULL,joined_worker,NULL),"gso_stop_join_fixture");
    worker.running=true;stop_control=true;
    CHECK(!nc_tun_writer_stop(&worker) && !check_failed && worker.stats.cancelled==2 &&
        worker.stats.delivered==3 && !worker.packet_accepted && erased(),"gso_stop_does_not_cancel_delivered_holes");
    /* Partial sendmmsg + EAGAIN retry and ENOBUFS drop inside mixed multiflow singletons. */
    setup(12);enable_gso(16);path.gso_flows=4;
    make_tcp(3,31,100,1,0x10);make_tcp(7,31,131,1,0x10);
    actions[0]=3;actions[1]=1;actions[2]=1000+EAGAIN;actions[3]=2;actions[4]=4;action_count=5;
    writer(&worker);const unsigned retry_want[]={1,2,3,4,8,5,6,7,9,10,11,12};
    CHECK(!check_failed && gsos==1 && calls==5 && !writevs && !writes && event_count==12 &&
        !memcmp(events,retry_want,sizeof retry_want) && worker.stats.tun_packet_partial==1 &&
        worker.stats.write_again==1 && !worker.packet_accepted && erased(),"gso_multiflow_singleton_partial_eagain");
    setup(12);enable_gso(16);path.gso_flows=4;
    make_tcp(3,31,100,1,0x10);make_tcp(7,31,131,1,0x10);
    actions[0]=3;actions[1]=1000+ENOBUFS;actions[2]=2;actions[3]=4;action_count=4;
    writer(&worker);const unsigned drop_want[]={1,2,3,4,8,6,7,9,10,11,12};
    CHECK(!check_failed && gsos==1 && calls==4 && !writevs && !writes && event_count==11 &&
        !memcmp(events,drop_want,sizeof drop_want) && worker.stats.tun_packet_dropped==1 &&
        worker.stats.delivered==11 && !worker.packet_accepted && erased(),"gso_multiflow_singleton_enobufs");
    /* Fatal EIO mid-singleton batch restores unsent packets and skips accepted hole 7 on TUN. */
    setup(12);enable_gso(16);path.gso_flows=4;
    make_tcp(3,31,100,1,0x10);make_tcp(7,31,131,1,0x10);
    actions[0]=3;actions[1]=1;actions[2]=1000+EIO;action_count=3;
    writer(&worker);const unsigned eio_want[]={1,2,3,4,8,5,1006,1007,1009,1010,1011,1012};
    CHECK(!check_failed && gsos==1 && calls==3 && !writevs && writes==6 && event_count==12 &&
        !memcmp(events,eio_want,sizeof eio_want) && worker.stats.delivered==12 &&
        !worker.packet_accepted && erased(),"gso_multiflow_singleton_eio_skips_hole");
    /* Pre-existing accepted hole right at `end` must terminate fallback cleanly when
     * packet_release_accepted advances head past `end` (including across uint32 wrap). */
    for (unsigned wrap=0;wrap<2;++wrap) {
        setup(0);enable_gso(16);path.gso_flows=4;
        uint32_t base=wrap ? UINT32_MAX-2u : 0u;
        atomic_store(&worker.head,base);atomic_store(&worker.tail,base+7u);
        for (unsigned i=0;i<7;++i) {
            size_t slot=(base+i)%CAPACITY;worker.length[slot]=TEST_LEN;
            make_packet(storage+slot*TEST_MTU,TEST_LEN,(unsigned)slot+1u,64,17);
        }
        make_tcp((base+0u)%CAPACITY,31,100,1,0x10);make_tcp((base+5u)%CAPACITY,31,131,1,0x10);
        make_tcp((base+1u)%CAPACITY,31,200,2,0x10);make_tcp((base+3u)%CAPACITY,31,231,2,0x10);
        make_tcp((base+2u)%CAPACITY,31,300,3,0x10);make_tcp((base+4u)%CAPACITY,31,331,3,0x10);
        gso_actions[0]=1;gso_actions[1]=1000+EINTR;gso_action_count=2;gso_stop_after=2;
        CHECK(packet_prefix(&worker,base,base+7u) && !check_failed && event_count==2 &&
            atomic_load(&worker.head)==base+1u &&
            worker.packet_accepted==(UINT64_C(1)<<((base+5u)%CAPACITY)),"gso_hole_at_end_fixture");
        atomic_store(&worker.stop,false);gso_stop_after=0;
        gso_actions[0]=1000+EIO;gso_action_count=1;gso_action_index=0;
        writer(&worker);const unsigned hole_order[]={0,5,1,2,3,4,6};
        unsigned hole_want[7];
        for (unsigned j=0;j<7;++j) hole_want[j]=(unsigned)((base+hole_order[j])%CAPACITY)+1u;
        CHECK(!check_failed && gsos==3 && calls==1 && writevs==1 && !writes && event_count==7 &&
            !memcmp(events,hole_want,sizeof hole_want) && worker.stats.delivered==7 &&
            !worker.packet_accepted && erased(),"gso_fallback_stops_past_end_hole");
    }
    return 0;
}
static int gso_busy_gate(void) {
    for (unsigned flows=1;flows<=4;flows+=3) for (unsigned allowed=0;allowed<2;++allowed) {
        setup(4);enable_gso(8);path.gso_flows=flows;path.gso_busy=60;
        atomic_store(&path.gso_busy_allowed,allowed!=0);
        for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
        writer(&worker);
        CHECK(!check_failed && erased() && event_count==4 && gsos==allowed &&
            worker.stats.tun_packet_gso.busy_skips==(allowed ? 0u : 1u),"gso_busy_allowed_or_plain");
        for (unsigned i=0;i<4;++i) CHECK(events[i]==i+1,"gso_busy_order");
    }
    for (unsigned flows=1;flows<=4;flows+=3) {
        setup(4);enable_gso(8);path.gso_flows=flows;path.gso_busy=60;
        atomic_store(&path.gso_busy_allowed,true);
        for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
        gso_actions[0]=1000+EAGAIN;gso_action_count=1;gso_busy_after=1;
        writer(&worker);
        CHECK(!check_failed && gsos==1 && event_count==4 && erased() &&
            worker.stats.tun_packet_gso.busy_skips==1 && !atomic_load(&path.gso_disabled),"gso_busy_recheck_after_eagain");
        for (unsigned i=0;i<4;++i) CHECK(events[i]==i+1,"gso_busy_retry_original_order");
    }
    interleaved(5);path.gso_busy=60;atomic_store(&path.gso_busy_allowed,true);gso_busy_after=1;
    writer(&worker);const unsigned want[]={1,3,5,2,4};
    CHECK(!check_failed && gsos==1 && event_count==5 && !memcmp(events,want,sizeof want) &&
        erased() && worker.stats.tun_packet_gso.busy_skips==1 && !atomic_load(&path.gso_disabled),"gso_busy_between_frames");
    interleaved(5);path.nohook=true;writer(&worker);
    CHECK(!check_failed && gsos==2 && nohook_sends==2 && event_count==5 &&
        !memcmp(events,want,sizeof want) && erased(),"gso_nohook_explicit_protocol");
    return 0;
}
static int gso_drop_gate(void) {
    for (unsigned flows=1;flows<=4;flows+=3) {
        setup(4);enable_gso(8);path.gso_flows=flows;
        CHECK(!path.gso_drop_ms && atomic_load(&path.gso_drop_allowed),"gso_drop_default_open");
        /* An unused flag must never influence the existing GSO decision. */
        atomic_store(&path.gso_drop_allowed,false);
        for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
        writer(&worker);
        CHECK(!check_failed && gsos==1 && erased() && !worker.stats.tun_packet_gso.drop_skips,"gso_drop_disabled_unchanged");
        for (unsigned drop=0;drop<2;++drop) for (unsigned busy=0;busy<2;++busy) {
            setup(4);enable_gso(8);path.gso_flows=flows;path.gso_busy=60;path.gso_drop_ms=300;
            atomic_store(&path.gso_busy_allowed,busy!=0);atomic_store(&path.gso_drop_allowed,drop!=0);
            for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
            writer(&worker);
            CHECK(!check_failed && erased() && event_count==4 && gsos==(drop && busy) &&
                worker.stats.tun_packet_gso.drop_skips==(drop ? 0u : 4u) &&
                worker.stats.tun_packet_gso.busy_skips==(busy ? 0u : 1u),"gso_drop_and_busy");
            for (unsigned i=0;i<4;++i) CHECK(events[i]==i+1,"gso_drop_and_busy_order");
        }
        /* Closing after an interrupted/blocked send retries the exact source
         * packets once through the ordinary socket, on either grouping path. */
        const unsigned retries[]={EINTR,EAGAIN};
        for (unsigned retry=0;retry<2;++retry) {
            setup(4);enable_gso(8);path.gso_flows=flows;path.gso_drop_ms=300;
            for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
            memcpy(expected_slots,storage,sizeof storage);expect_original=true;
            gso_actions[0]=1000+retries[retry];gso_action_count=1;gso_drop_after=1;
            writer(&worker);
            CHECK(!check_failed && gsos==1 && event_count==4 && erased() &&
                worker.stats.tun_packet_gso.drop_skips==4 && !atomic_load(&path.gso_disabled),"gso_drop_recheck_retry");
            for (unsigned i=0;i<4;++i) CHECK(events[i]==i+1,"gso_drop_retry_original_order");
        }
    }
    /* An already accepted multiflow series is never resent or counted. */
    interleaved(5);path.gso_drop_ms=300;gso_drop_after=1;writer(&worker);
    const unsigned want[]={1,3,5,2,4};
    CHECK(!check_failed && gsos==1 && event_count==5 && !memcmp(events,want,sizeof want) &&
        erased() && worker.stats.tun_packet_gso.drop_skips==2,"gso_drop_between_multiflow_frames");
    setup(9);enable_gso(4);path.gso_drop_ms=300;gso_drop_after=1;
    for (unsigned i=0;i<9;++i) make_tcp(i,31,100+i*31,1,0x10);
    writer(&worker);
    CHECK(!check_failed && gsos==1 && event_count==9 && erased() &&
        worker.stats.tun_packet_gso.drop_skips==5,"gso_drop_between_adjacent_frames");
    for (unsigned i=0;i<9;++i) CHECK(events[i]==i+1,"gso_drop_adjacent_order");
    /* Ordinary retries and partial sends count only successfully written TCP
     * frames; the UDP middle slot and ENOBUFS-discarded frames do not count. */
    setup(3);enable_gso(8);path.gso_drop_ms=300;atomic_store(&path.gso_drop_allowed,false);
    make_tcp(0,31,100,1,0x10);make_tcp(2,31,131,1,0x10);
    actions[0]=1000+EINTR;actions[1]=1000+EAGAIN;actions[2]=1;action_count=3;writer(&worker);
    CHECK(!check_failed && !gsos && event_count==3 && erased() &&
        worker.stats.tun_packet_gso.drop_skips==2,"gso_drop_plain_retry_partial_udp");
    setup(2);enable_gso(8);path.gso_drop_ms=300;atomic_store(&path.gso_drop_allowed,false);
    for (unsigned i=0;i<2;++i) make_tcp(i,31,100+i*31,1,0x10);
    actions[0]=1000+EAGAIN;actions[1]=1000+ENOBUFS;action_count=2;writer(&worker);
    CHECK(!check_failed && !gsos && event_count==1 && erased() &&
        worker.stats.tun_packet_gso.drop_skips==1 && worker.stats.failed==1,"gso_drop_plain_drops_excluded");
    setup(4);enable_gso(8);path.gso_drop_ms=300;atomic_store(&path.gso_drop_allowed,false);
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    actions[0]=1000+EIO;action_count=1;writer(&worker);
    CHECK(!check_failed && writes==4 && erased() && !worker.stats.tun_packet_gso.drop_skips,"gso_drop_tun_fallback_excluded");
    setup(4);enable_gso(8);path.gso_drop_ms=300;atomic_store(&path.gso_drop_allowed,false);
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    short_message_length=true;writer(&worker);
    CHECK(!check_failed && event_count==4 && erased() && worker.stats.tun_packet_gso.drop_skips==3,"gso_drop_short_frame_excluded");
    setup(4);enable_gso(8);path.gso_drop_ms=300;atomic_store(&path.gso_drop_allowed,false);
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    worker.stats.tun_packet_gso.drop_skips=UINT64_MAX-1;writer(&worker);
    CHECK(!check_failed && erased() && worker.stats.tun_packet_gso.drop_skips==UINT64_MAX,"gso_drop_skip_saturates");
    setup(4);enable_gso(8);path.gso_drop_ms=300;atomic_store(&path.gso_drop_allowed,false);atomic_store(&path.gso_disabled,1);
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    writer(&worker);
    CHECK(!check_failed && erased() && !worker.stats.tun_packet_gso.drop_skips,"gso_drop_unavailable_gso_excluded");
    return 0;
}
static int diagnostic_histograms(void) {
    const unsigned sizes[]={1,2,3,4,5,7,8,16};
    for (unsigned gso=0;gso<2;++gso) for (unsigned t=0;t<sizeof sizes/sizeof sizes[0];++t) {
        unsigned count=sizes[t];setup(count);
        path.diag_tcp=true;CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"diag_attach");
        if (gso) enable_gso(16);
        for (unsigned i=0;i<count;++i) make_tcp(i,31,100+i*31,1,0x10);
        writer(&worker);
        unsigned histogram=count<=4 ? count-1 : count<=7 ? 4 : 5;
        unsigned batch=count==1 ? 0 : count==2 ? 1 : count<=4 ? 2 : count<=8 ? 3 : 4;
        nc_tcp_writer_diag d;nc_tun_writer_tcp_diag_snapshot(&worker,&d);
        CHECK(!check_failed && erased() && d.packet_frames==count,"diag_delivered");
        for (unsigned i=0;i<6;++i) {
            CHECK(d.batch[i]==(i==batch),"diag_batch_hist");
            CHECK(d.hist[i]==(gso ? (unsigned)(i==histogram) : i==0 ? count : 0),"diag_frame_hist");
        }
        CHECK(d.frames==(gso && count>1) && d.segments==(gso && count>1 ? count : 0),"diag_gso_hist");
        CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"diag_mutex_destroy");
    }
    /* Kernel rejection must not become a successful singleton observation. */
    setup(4);path.diag_tcp=true;CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"diag_drop_attach");
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    actions[0]=1000+ENOBUFS;actions[1]=1000+ENOMEM;action_count=2;writer(&worker);
    nc_tcp_writer_diag d;nc_tun_writer_tcp_diag_snapshot(&worker,&d);
    CHECK(!check_failed && d.hist[0]==2 && d.packet_frames==2 && d.batch[2]==1,"diag_drop_not_frame");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"diag_drop_mutex_destroy");
    setup(3);path.diag_tcp=true;CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"diag_short_attach");
    for (unsigned i=0;i<3;++i) make_tcp(i,31,100+i*31,1,0x10);
    short_message_length=true;writer(&worker);nc_tun_writer_tcp_diag_snapshot(&worker,&d);
    CHECK(!check_failed && !nc_tun_packet_path_ready(&path) && d.hist[0]==2 &&
        d.packet_frames==3 && d.packet_frames==worker.stats.tun_packet_frames && d.batch[2]==1,
        "diag_short_hist_excludes_and_legacy_total_matches");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"diag_short_mutex_destroy");
    setup(4);enable_gso(8);
    for (unsigned i=0;i<4;++i) make_tcp(i,31,100+i*31,1,0x10);
    writer(&worker);nc_tcp_writer_diag zero={0};nc_tun_writer_tcp_diag_snapshot(&worker,&d);
    CHECK(!memcmp(&d,&zero,sizeof d) && !memcmp(&worker.stats.tun_packet_gso.tcp_diag,&zero,sizeof zero),"diag_disabled_zero");
    return 0;
}
static atomic_bool diagnostic_published;
static void *diagnostic_publish_thread(void *argument) {
    nc_tun_writer *w=argument;
    for (uint64_t i=1;i<=20000;++i) {
        w->stats.tun_packet_gso.tcp_diag.frames=i;
        w->stats.tun_packet_gso.tcp_diag.segments=i*3;
        w->stats.tun_packet_gso.tcp_diag.hist[2]=i;
        w->stats.tun_packet_gso.tcp_diag.packet_frames=i*3;
        tcp_diag_publish(w);
    }
    atomic_store_explicit(&diagnostic_published,true,memory_order_release);
    return NULL;
}
static int diagnostic_concurrent_snapshot(void) {
    setup(0);path.diag_tcp=true;
    CHECK(!nc_tun_writer_set_packet_path(&worker,&path),"diag_concurrent_attach");
    atomic_init(&diagnostic_published,false);
    pthread_t thread;CHECK(!pthread_create(&thread,NULL,diagnostic_publish_thread,&worker),"diag_concurrent_start");
    nc_tcp_writer_diag d;uint64_t previous=0;bool coherent=true;
    do {
        nc_tun_writer_tcp_diag_snapshot(&worker,&d);
        coherent&=d.frames>=previous && d.segments==d.frames*3 &&
            d.hist[2]==d.frames && d.packet_frames==d.frames*3;
        previous=d.frames;
    } while (!atomic_load_explicit(&diagnostic_published,memory_order_acquire));
    CHECK(!pthread_join(thread,NULL),"diag_concurrent_join");
    nc_tun_writer_tcp_diag_snapshot(&worker,&d);
    CHECK(coherent && d.frames==20000 && d.segments==60000 && d.hist[2]==20000 && d.packet_frames==60000,
        "diag_concurrent_coherent_monotonic");
    CHECK(!pthread_mutex_destroy(&worker.tcp_diag_mutex),"diag_concurrent_destroy");
    return 0;
}
static void enable_tx_ring(unsigned frames) {
    memset(tx_ring_mem,0,sizeof tx_ring_mem);
    tx_ring=(nc_tun_tx_ring){
        .fd=TX_RING_FD,.base=tx_ring_mem,.map_len=(size_t)frames*TX_RING_FRAME_SIZE,
        .frame_size=TX_RING_FRAME_SIZE,.frame_nr=frames,.cursor=0,
        .data_off=(unsigned)TPACKET_ALIGN(sizeof(struct tpacket2_hdr)),
        .ifindex=path.ifindex,.ready=true,.nohook=false
    };
    tx_ring_read_cursor=0;
    worker.tx_ring=&tx_ring;
}
static int tx_ring_tests(void) {
    /* 1. 40 UDP frames batch up to 32 per send() call and preserve strict FIFO + wipe. */
    setup(40);enable_tx_ring(64);
    writer(&worker);
    CHECK(!check_failed && tx_ring_sends==2 && !tx_ring_sendtos && tx_ring_max_batch==32 && !calls && !writevs && !writes &&
        event_count==40 && worker.stats.tun_packet_frames==40 && worker.stats.tun_packet_batches==2 &&
        worker.stats.delivered==40 && erased(),"txr_batch32_fifo");
    for (unsigned i=0;i<40;++i) CHECK(events[i]==i+1,"txr_order");

    /* 1b. nohook=true sends via sendto() with explicit ETH_P_IP + ifindex and extended data_off=48. */
    setup(10);enable_tx_ring(64);tx_ring.nohook=true;tx_ring.data_off=48u;
    writer(&worker);
    CHECK(!check_failed && tx_ring_sends==1 && tx_ring_sendtos==1 && tx_ring_max_batch==10 &&
        !calls && !writevs && !writes && event_count==10 && erased(),"txr_nohook_sendto");
    for (unsigned i=0;i<10;++i) CHECK(events[i]==i+1,"txr_nohook_order");

    /* 2. With TCP GSO enabled, leading UDP frames bypass GSO and still use 32-frame TX_RING;
     * trailing TCP frames still coalesce via TCP GSO. */
    setup(24);enable_gso(16);enable_tx_ring(64);
    for (unsigned i=20;i<24;++i) make_tcp(i,31,100+(i-20)*31,1,0x10);
    writer(&worker);
    CHECK(!check_failed && tx_ring_sends==1 && tx_ring_max_batch==20 && gsos==1 &&
        gso_segments_seen[0]==4 && !calls && !writevs && !writes &&
        worker.stats.tun_packet_frames==24 && worker.stats.tun_packet_gso.segments==4 && erased(),
        "txr_udp_bypass_then_tcp_gso");

    /* 3. Ring smaller than batch (8 frames for 16 packets) with busy slots drains & polls cleanly. */
    setup(16);enable_tx_ring(8);
    tx_ring_keep_busy=true;
    writer(&worker);
    CHECK(!check_failed && event_count==16 && polls>=1 && worker.stats.write_again>=1 &&
        worker.stats.tun_packet_frames==16 && erased(),"txr_busy_poll_drain");
    for (unsigned i=0;i<16;++i) CHECK(events[i]==i+1,"txr_busy_order");

    /* 4. EINTR and EAGAIN retry on send(), ENOBUFS drops cleanly, EIO disables tx_ring and
     * subsequent packets fall back seamlessly to sendmmsg without disabling packet_path. */
    setup(6);enable_tx_ring(64);
    tx_ring_actions[0]=1000+EINTR;tx_ring_actions[1]=1000+EAGAIN;tx_ring_action_count=2;
    writer(&worker);
    CHECK(!check_failed && event_count==6 && polls>=1 && tx_ring_sends==3 && tx_ring.ready && erased(),
        "txr_eintr_eagain_retry");

    setup(4);enable_tx_ring(64);
    tx_ring_actions[0]=1000+ENOBUFS;tx_ring_action_count=1;
    writer(&worker);
    CHECK(!check_failed && worker.stats.tun_packet_dropped==4 && worker.stats.failed==4 &&
        tx_ring.ready && erased(),"txr_enobufs_drop");

    /* 5. TP_STATUS_WRONG_FORMAT disables tx_ring and falls back immediately to sendmmsg. */
    setup(5);enable_tx_ring(64);
    ((struct tpacket2_hdr *)tx_ring.base)->tp_status=TP_STATUS_WRONG_FORMAT;
    writer(&worker);
    CHECK(!check_failed && !tx_ring.ready && !tx_ring_sends && calls==1 && event_count==5 &&
        nc_tun_packet_path_ready(&path) && erased(),"txr_wrong_format_fallback");
    for (unsigned i=0;i<5;++i) CHECK(events[i]==i+1,"txr_wrong_format_order");
    return 0;
}
int main(void) {
    if (eligibility() || batching() || writev_errors() || errors() || gso_psh_builder() || gso_psh_writer() || gso_psh_errors() || gso_groups() || gso_errors() || gso_multiple_flows() || gso_multiple_flow_errors() || gso_busy_gate() || gso_drop_gate() || diagnostic_histograms() || diagnostic_concurrent_snapshot() || tx_ring_tests()) return 1;
    puts("PASS tun_writer_packet eligible tcp ttl checksum writev1 writev2 sendmmsg3 batch16 order partial EINTR EAGAIN ENOBUFS ENOMEM short disable rollback wipe default gso_iovec gso_order gso_limits gso_fallback gso_multiflow gso_window gso_busy gso_drop gso_accepted_holes gso_psh gso_psh_inner gso_psh_rollback tx_ring");return 0;
}
