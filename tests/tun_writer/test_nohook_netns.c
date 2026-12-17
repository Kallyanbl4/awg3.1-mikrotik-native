/* Standalone integration check. Every network operation is guarded by fresh
 * user AND network namespaces. Namespace exit removes only this test's veth. */
#define _GNU_SOURCE
#include "tun_writer.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define LEFT "t076-nh-tx"
#define RIGHT "t076-nh-rx"
enum { SEGMENTS=4, DATA=1000, LAST_DATA=117, IP_TCP=40 };
static const uint8_t source_mac[6]={2,0,0,0,7,1},destination_mac[6]={2,0,0,0,7,2};
static const uint8_t source_ip[4]={198,51,100,1},destination_ip[4]={192,0,2,2};
static int context(const char *stage) {
    fprintf(stderr,"NEEDS_CONTEXT packet_nohook_netns stage=%s errno=%d\n",stage,errno);return 2;
}
static int failure(const char *stage) {
    fprintf(stderr,"FAIL packet_nohook_netns stage=%s errno=%d\n",stage,errno);return 1;
}
static int map_id(const char *path,unsigned outer) {
    int fd=open(path,O_WRONLY|O_CLOEXEC);if (fd<0) return -1;
    char text[64];int size=snprintf(text,sizeof text,"0 %u 1\n",outer);
    ssize_t n=write(fd,text,(size_t)size);int saved=errno;close(fd);errno=saved;
    return n==size ? 0 : -1;
}
static int namespaces(void) {
    struct stat user_before,net_before,user_after,net_after;
    unsigned outer_uid=(unsigned)getuid(),outer_gid=(unsigned)getgid();
    if (stat("/proc/self/ns/user",&user_before)<0 || stat("/proc/self/ns/net",&net_before)<0)
        return context("namespace_stat");
    if (unshare(CLONE_NEWUSER|CLONE_NEWNET)<0) return context("usernetns");
    /* This guard precedes commands, packet sockets and interface discovery. */
    if (stat("/proc/self/ns/user",&user_after)<0 || stat("/proc/self/ns/net",&net_after)<0 ||
        user_before.st_ino==user_after.st_ino || net_before.st_ino==net_after.st_ino)
        return context("namespace_guard");
    int fd=open("/proc/self/setgroups",O_WRONLY|O_CLOEXEC);
    if (fd<0) return context("setgroups_open");
    ssize_t written=write(fd,"deny",4);int saved=errno;close(fd);errno=saved;
    if (written!=4) return context("setgroups_deny");
    if (map_id("/proc/self/uid_map",outer_uid)<0 || map_id("/proc/self/gid_map",outer_gid)<0)
        return context("id_map");
    return 0;
}
static int command(char *const argv[]) {
    pid_t child=fork();if (child<0) return context("fork");
    if (!child) {execvp(argv[0],argv);_exit(127);}
    int status;pid_t result;
    do {result=waitpid(child,&status,0);} while (result<0 && errno==EINTR);
    if (result<0 || !WIFEXITED(status) || WEXITSTATUS(status)) return context(argv[0]);
    return 0;
}
static int setup(void) {
    char *add[]={"ip","link","add",LEFT,"type","veth","peer","name",RIGHT,NULL};
    char *left_mac[]={"ip","link","set",LEFT,"address","02:00:00:00:07:01",NULL};
    char *right_mac[]={"ip","link","set",RIGHT,"address","02:00:00:00:07:02",NULL};
    char *left_up[]={"ip","link","set",LEFT,"mtu","1500","up",NULL};
    char *right_up[]={"ip","link","set",RIGHT,"mtu","1500","up",NULL};
    char *left_off[]={"ethtool","-K",LEFT,"tso","off","gso","off","gro","off","tx","off",NULL};
    char *right_off[]={"ethtool","-K",RIGHT,"tso","off","gso","off","gro","off",NULL};
    char **commands[]={add,left_mac,right_mac,left_up,right_up,left_off,right_off};
    for (size_t i=0;i<sizeof commands/sizeof commands[0];++i) {
        int result=command(commands[i]);if (result) return result;
    }
    return 0;
}
/* Independent byte-at-a-time oracle, including an odd final payload. */
static uint32_t sum_bytes(const uint8_t *bytes,size_t count,uint32_t sum) {
    for (size_t i=0;i<count;++i) sum+=(uint32_t)bytes[i]<<(i%2 ? 0 : 8);
    return sum;
}
static uint16_t checksum(uint32_t sum) {
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (uint16_t)~sum;
}
static void put16(uint8_t *p,uint16_t v) {p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void put32(uint8_t *p,uint32_t v) {
    p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;
}
static unsigned get16(const uint8_t *p) {return (unsigned)p[0]*256+p[1];}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}
static void fixture(uint8_t packets[SEGMENTS][IP_TCP+DATA],size_t lengths[SEGMENTS]) {
    memset(packets,0,SEGMENTS*(IP_TCP+DATA));
    for (unsigned i=0;i<SEGMENTS;++i) {
        uint8_t *ip=packets[i],*tcp=ip+20;size_t data=i+1==SEGMENTS ? LAST_DATA : DATA;
        lengths[i]=IP_TCP+data;ip[0]=0x45;put16(ip+2,(uint16_t)lengths[i]);put16(ip+4,(uint16_t)(900+i));
        ip[8]=64;ip[9]=6;memcpy(ip+12,source_ip,4);memcpy(ip+16,destination_ip,4);
        put16(tcp,43076);put16(tcp+2,443);put32(tcp+4,100000+i*DATA);put32(tcp+8,271828);
        tcp[12]=0x50;tcp[13]=(uint8_t)(i+1==SEGMENTS ? 0x18 : 0x10);put16(tcp+14,32768);
        for (size_t j=0;j<data;++j) tcp[20+j]=(uint8_t)((i*DATA+j)*37+11);
        put16(tcp+16,checksum(sum_bytes(tcp,20+data,sum_bytes(ip+12,8,6+(uint32_t)(20+data)))));
        put16(ip+10,checksum(sum_bytes(ip,20,0)));
    }
}
static int packet_socket(unsigned interface,unsigned protocol,bool vnet) {
    int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,(int)htons((uint16_t)protocol));
    if (fd<0) return -1;
    int enabled=1;
    if (vnet && setsockopt(fd,SOL_PACKET,PACKET_VNET_HDR,&enabled,sizeof enabled)<0) {
        int saved=errno;close(fd);errno=saved;return -1;
    }
    struct sockaddr_ll address={.sll_family=AF_PACKET,.sll_ifindex=(int)interface,
        .sll_protocol=htons((uint16_t)protocol)};
    if (bind(fd,(const struct sockaddr *)&address,sizeof address)<0) {
        int saved=errno;close(fd);errno=saved;return -1;
    }
    return fd;
}
static int is_fixture(const uint8_t *frame,size_t bytes) {
    return bytes>=14+IP_TCP && !memcmp(frame,destination_mac,6) && !memcmp(frame+6,source_mac,6) &&
        frame[12]==8 && !frame[13] && !memcmp(frame+26,source_ip,4) && !memcmp(frame+30,destination_ip,4) &&
        get16(frame+34)==43076;
}
static int receive_case(int receiver,const uint8_t packets[SEGMENTS][IP_TCP+DATA],
        const size_t lengths[SEGMENTS],unsigned count) {
    unsigned received=0;
    /* Noise is bounded, and poll never blocks longer than three seconds. */
    for (unsigned attempts=0;attempts<64;++attempts) {
        struct pollfd descriptor={receiver,POLLIN,0};
        int ready=poll(&descriptor,1,received<count ? 3000 : 100);
        if (ready<0 && errno==EINTR) {--attempts;continue;}
        if (ready<0) return failure("receive_poll");
        if (!ready) return received==count ? 0 : failure("receive_count");
        uint8_t frame[65536];ssize_t bytes=recv(receiver,frame,sizeof frame,0);
        if (bytes<0 && (errno==EAGAIN || errno==EINTR)) continue;
        if (bytes<0) return failure("receive");
        if (!is_fixture(frame,(size_t)bytes)) continue;
        if (received>=count) return failure("duplicate_segment");
        const uint8_t *ip=frame+14,*tcp=ip+20;size_t length=lengths[received];
        if ((size_t)bytes!=14+length || ip[0]!=0x45 || get16(ip+2)!=length || ip[8]!=63 || ip[9]!=6 ||
            checksum(sum_bytes(ip,20,0)) || get16(tcp+2)!=443 || get32(tcp+4)!=100000+received*DATA ||
            get32(tcp+8)!=271828 || tcp[12]!=0x50 || tcp[13]!=(received+1==SEGMENTS ? 0x18 : 0x10) ||
            checksum(sum_bytes(tcp,length-20,sum_bytes(ip+12,8,6+(uint32_t)(length-20)))) ||
            memcmp(tcp+20,packets[received]+IP_TCP,length-IP_TCP)) return failure("wire_oracle");
        ++received;
    }
    return failure("receive_noise_limit");
}
static int no_receive_hook(int tx,int receiver,int observer,const uint8_t *packet,size_t length) {
    uint8_t ethernet[14];memcpy(ethernet,source_mac,6);memcpy(ethernet+6,destination_mac,6);
    ethernet[12]=8;ethernet[13]=0;
    uint8_t frame[65536];ssize_t bytes;
    /* The hooked observer proves arrival at LEFT, rather than inferring it
     * merely from a successful write on the opposite interface. */
    do {bytes=recv(observer,frame,sizeof frame,0);} while (bytes>=0 || errno==EINTR);
    if (errno!=EAGAIN && errno!=EWOULDBLOCK) return failure("observer_drain");
    struct iovec vectors[2]={{ethernet,sizeof ethernet},{(void *)packet,length}};
    ssize_t sent;do {sent=writev(receiver,vectors,2);} while (sent<0 && errno==EINTR);
    if (sent!=(ssize_t)(sizeof ethernet+length)) return failure("reverse_send");
    bool observed=false;
    for (unsigned attempts=0;attempts<64;++attempts) {
        struct pollfd incoming={observer,POLLIN,0};int available=poll(&incoming,1,3000);
        if (available<0 && errno==EINTR) {--attempts;continue;}
        if (available<=0) return failure("reverse_arrival_poll");
        bytes=recv(observer,frame,sizeof frame,0);
        if (bytes<0 && (errno==EAGAIN || errno==EINTR)) continue;
        if (bytes<0) return failure("reverse_arrival_receive");
        if ((size_t)bytes==sizeof ethernet+length && !memcmp(frame,ethernet,sizeof ethernet) &&
            !memcmp(frame+sizeof ethernet,packet,length)) {observed=true;break;}
    }
    if (!observed) return failure("reverse_arrival_missing");
    struct pollfd descriptor={tx,POLLIN,0};int ready;
    do {ready=poll(&descriptor,1,100);} while (ready<0 && errno==EINTR);
    return ready==0 ? 0 : failure("nohook_received_copy");
}
int main(void) {
    int result=namespaces();if (result) return result;
    result=setup();if (result) return result;
    unsigned left=if_nametoindex(LEFT),right=if_nametoindex(RIGHT);
    if (!left || !right) return context("ifindex");
    int receiver=packet_socket(right,ETH_P_ALL,false),observer=packet_socket(left,ETH_P_IP,false);
    int ordinary=packet_socket(left,0,false),gso=packet_socket(left,0,true);
    if (receiver<0 || observer<0 || ordinary<0 || gso<0) return context("packet_socket");
    uint8_t packets[SEGMENTS][IP_TCP+DATA];size_t lengths[SEGMENTS];fixture(packets,lengths);
    uint8_t original[sizeof packets];memcpy(original,packets,sizeof original);
    uint8_t ethernet[14],ordinary_ip[IP_TCP+DATA];
    memcpy(ethernet,destination_mac,6);memcpy(ethernet+6,source_mac,6);ethernet[12]=8;ethernet[13]=0;
    memcpy(ordinary_ip,packets[0],lengths[0]);ordinary_ip[8]=63;put16(ordinary_ip+10,0);
    put16(ordinary_ip+10,checksum(sum_bytes(ordinary_ip,20,0)));
    struct iovec vectors[2]={{ethernet,sizeof ethernet},{ordinary_ip,lengths[0]}};
    ssize_t sent;do {sent=writev(ordinary,vectors,2);} while (sent<0 && errno==EINTR);
    if (sent!=(ssize_t)(sizeof ethernet+lengths[0])) return failure("ordinary_writev");
    result=receive_case(receiver,packets,lengths,1);if (result) return result;
    result=no_receive_hook(ordinary,receiver,observer,packets[0],lengths[0]);if (result) return result;
    const uint8_t *input[SEGMENTS];for (unsigned i=0;i<SEGMENTS;++i) input[i]=packets[i];
    nc_tun_packet_gso aggregate;
    if (nc_tun_packet_tcp_batch(&aggregate,destination_mac,source_mac,input,lengths,SEGMENTS,4,NULL)!=SEGMENTS)
        return failure("production_batch");
    if (memcmp(original,packets,sizeof original)) return failure("source_changed_by_batch");
    struct sockaddr_ll destination={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_IP),
        .sll_ifindex=(int)left,.sll_halen=6};
    memcpy(destination.sll_addr,destination_mac,6);
    struct msghdr message={.msg_name=&destination,.msg_namelen=sizeof destination,
        .msg_iov=aggregate.vectors,.msg_iovlen=3+SEGMENTS};
    do {sent=sendmsg(gso,&message,0);} while (sent<0 && errno==EINTR);
    if (sent!=(ssize_t)aggregate.bytes) return failure("gso_sendmsg");
    result=receive_case(receiver,packets,lengths,SEGMENTS);if (result) return result;
    if (memcmp(original,packets,sizeof original)) return failure("source_changed_by_send");
    result=no_receive_hook(gso,receiver,observer,packets[0],lengths[0]);if (result) return result;
    close(gso);close(ordinary);close(observer);close(receiver);
    puts("PASS packet_nohook_netns ordinary_writev gso_sendmsg protocol0 bind0 no_rx_copy ipv4_csum tcp_csum seq payload ttl63");
    return 0;
}
