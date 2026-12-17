#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "packet8_path.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef NC_TESTING
typedef nc_packet8_path_test_ops path_ops;
#else
typedef struct {
    int (*socket)(void *,int,int,int);
    int (*bind)(void *,int,const struct sockaddr *,socklen_t);
    int (*getsockname)(void *,int,struct sockaddr *,socklen_t *);
    ssize_t (*sendto)(void *,int,const void *,size_t,int,const struct sockaddr *,socklen_t);
    ssize_t (*recvmsg)(void *,int,struct msghdr *,int);
    int (*poll)(void *,struct pollfd *,nfds_t,int);
    int (*close)(void *,int);
    int (*read_proc)(void *,const char *,unsigned *);
    pid_t (*getpid)(void *);
    uid_t (*geteuid)(void *);
    int (*wait_ipv6)(void *,unsigned);
    int (*setsockopt)(void *,int,int,int,const void *,socklen_t);
} path_ops;
#endif
#ifdef NC_TESTING
typedef nc_packet8_ipv6_wait_ops ipv6_wait_ops;
#else
typedef struct {
    ssize_t (*snapshot)(void *,uint8_t *,size_t);
    int (*clock_ms)(void *,uint64_t *);
    int (*sleep_ms)(void *,unsigned);
} ipv6_wait_ops;
#endif
typedef union { struct nlmsghdr align; uint8_t bytes[16384]; } nl_buffer;
struct nc_packet8_path {
    nc_packet8_link link;
    nl_buffer receive;
    path_ops ops;
    void *user;
    int query_fd;
    uint32_t seq,port;
    unsigned tun_index,lo_index;
    uint8_t gateway[4];
    bool ready,failed,router_mode,monitor_reject_reported;
    const char *stage;
    char tun_name[IFNAMSIZ],eth_name[IFNAMSIZ];
};
#define MONITOR_GROUPS (RTMGRP_LINK|RTMGRP_NEIGH|RTMGRP_IPV4_IFADDR|RTMGRP_IPV6_IFADDR|RTMGRP_IPV4_ROUTE|RTMGRP_IPV6_ROUTE|RTMGRP_IPV4_RULE|(1u<<(RTNLGRP_IPV6_RULE-1)))
typedef struct { const uint8_t *bytes; size_t left; } attributes;
static nc_status fail(nc_packet8_path *p,int error) {
    if(p){p->failed=true;p->ready=false;}errno=error?error:EPROTO;return NC_SYS;
}
static bool mac_valid(const uint8_t mac[6]) {
    static const uint8_t zero[6]={0};return !(mac[0]&1)&&memcmp(mac,zero,6);
}
static bool ip_unicast(const uint8_t ip[4]) {
    return ip[0]&&ip[0]!=127&&ip[0]<224;
}
static bool next_attr(attributes *it,unsigned *type,const void **data,size_t *size) {
    if(it->left<sizeof(struct rtattr))return false;
    struct rtattr a;memcpy(&a,it->bytes,sizeof a);
    if(a.rta_len<sizeof a||a.rta_len>it->left||RTA_ALIGN(a.rta_len)>it->left)return false;
    *type=a.rta_type;*data=it->bytes+sizeof a;*size=a.rta_len-sizeof a;
    it->bytes+=RTA_ALIGN(a.rta_len);it->left-=RTA_ALIGN(a.rta_len);return true;
}
static attributes attrs(const struct nlmsghdr *h,size_t payload) {
    return (attributes){(const uint8_t *)NLMSG_DATA(h)+NLMSG_ALIGN(payload),
        h->nlmsg_len-NLMSG_LENGTH(payload)};
}
static bool unique_attr(uint64_t *seen,unsigned type) {
    if(!type||type>=64||(*seen&(UINT64_C(1)<<type)))return false;
    *seen|=UINT64_C(1)<<type;return true;
}
static bool scalar(const void *data,size_t size,uint32_t *value) {
    if(size!=sizeof *value)return false;
    memcpy(value,data,sizeof *value);return true;
}
static int real_socket(void *u,int d,int t,int p){(void)u;return socket(d,t,p);}
static int real_bind(void *u,int f,const struct sockaddr *a,socklen_t n){(void)u;return bind(f,a,n);}
static int real_name(void *u,int f,struct sockaddr *a,socklen_t *n){(void)u;return getsockname(f,a,n);}
static ssize_t real_send(void *u,int f,const void *b,size_t n,int flags,const struct sockaddr *a,socklen_t z){
    (void)u;return sendto(f,b,n,flags,a,z);
}
static ssize_t real_recv(void *u,int f,struct msghdr *m,int flags){(void)u;return recvmsg(f,m,flags);}
static int real_poll(void *u,struct pollfd *p,nfds_t n,int t){(void)u;return poll(p,n,t);}
static int real_close(void *u,int f){(void)u;return close(f);}
static int real_option(void *u,int f,int level,int option,const void *v,socklen_t n){
    (void)u;return setsockopt(f,level,option,v,n);
}
static pid_t real_pid(void *u){(void)u;return getpid();}
static uid_t real_uid(void *u){(void)u;return geteuid();}
enum { IPV6_ROW_KEY=38, IPV6_ROW_MAX=64 };
typedef struct {
    bool pending;
    size_t matching;
    uint8_t rows[IPV6_ROW_MAX][IPV6_ROW_KEY];
} ipv6_snapshot;
typedef struct {const uint8_t *data;size_t len;} ipv6_token;
static unsigned ipv6_nibble(uint8_t ch) {
    return ch>='0'&&ch<='9'?(unsigned)(ch-'0'):ch>='a'&&ch<='f'?ch-'a'+10u:
        ch>='A'&&ch<='F'?ch-'A'+10u:16u;
}
static bool ipv6_hex(ipv6_token token,uint32_t *out) {
    if(!token.len||token.len>8)return false;
    uint32_t n=0;
    for(size_t i=0;i<token.len;++i){
        unsigned digit=ipv6_nibble(token.data[i]);
        if(digit>15)return false;
        n=(n<<4)|digit;
    }
    *out=n;return true;
}
/* Pure bounded parser. Canonical row keys have explicit initialized bytes,
 * sorted by content; no struct padding or unrelated interface state is used. */
static int ipv6_parse_snapshot(nc_span input,unsigned eth,ipv6_snapshot *out) {
    if(!out||!eth||eth>INT_MAX||(!input.data&&input.len)){errno=EINVAL;return -1;}
    memset(out,0,sizeof *out);
    if(input.len>NC_PACKET8_IPV6_SNAPSHOT_MAX){errno=EOVERFLOW;return -1;}
    if(input.len&&memchr(input.data,0,input.len)){errno=EPROTO;return -1;}
    size_t offset=0;unsigned rows=0;
    while(offset<input.len){
        const uint8_t *start=input.data+offset,*nl=memchr(start,'\n',input.len-offset);
        if(!nl){errno=EPROTO;return -1;}
        size_t length=(size_t)(nl-start)+1;
        if(length>192||++rows>IPV6_ROW_MAX){errno=EOVERFLOW;return -1;}
        offset+=length;ipv6_token token[6];unsigned count=0;size_t at=0;
        while(at<length-1){
            while(at<length-1&&(start[at]==' '||start[at]=='\t'))++at;
            if(at==length-1)break;
            size_t begin=at;
            while(at<length-1&&start[at]!=' '&&start[at]!='\t')++at;
            if(count==6){errno=EPROTO;return -1;}
            token[count++]=(ipv6_token){start+begin,at-begin};
        }
        if(count!=6||token[0].len!=32||!token[5].len||token[5].len>=IFNAMSIZ){errno=EPROTO;return -1;}
        uint8_t key[IPV6_ROW_KEY]={0};
        for(unsigned i=0;i<16;++i){
            unsigned hi=ipv6_nibble(token[0].data[i*2]),lo=ipv6_nibble(token[0].data[i*2+1]);
            if(hi>15||lo>15){errno=EPROTO;return -1;}key[i]=(uint8_t)((hi<<4)|lo);
        }
        uint32_t index,prefix,scope,flags;
        if(!ipv6_hex(token[1],&index)||!index||index>INT_MAX||!ipv6_hex(token[2],&prefix)||prefix>128||
            !ipv6_hex(token[3],&scope)||scope>255||!ipv6_hex(token[4],&flags)){errno=EPROTO;return -1;}
        for(size_t i=0;i<token[5].len;++i)
            if(token[5].data[i]<=32||token[5].data[i]==127){errno=EPROTO;return -1;}
        if(index!=eth)continue;
        if(flags&IFA_F_DADFAILED){errno=EADDRNOTAVAIL;return -1;}
        if(flags&IFA_F_TENTATIVE)out->pending=true;
        key[16]=(uint8_t)prefix;key[17]=(uint8_t)scope;
        for(unsigned i=0;i<4;++i)key[18+i]=(uint8_t)(flags>>((3-i)*8));
        memcpy(key+22,token[5].data,token[5].len);
        size_t position=out->matching;
        while(position&&memcmp(key,out->rows[position-1],sizeof key)<0){
            memcpy(out->rows[position],out->rows[position-1],sizeof key);--position;
        }
        memcpy(out->rows[position],key,sizeof key);++out->matching;
    }
    return 0;
}
static int ipv6_clock_check(const ipv6_wait_ops *ops,void *user,uint64_t start,uint64_t *last,uint64_t *now) {
    if(ops->clock_ms(user,now)<0)return -1;
    if(*now<*last){errno=EPROTO;return -1;}*last=*now;
    if(*now-start>=5000){errno=ETIMEDOUT;return -1;}return 0;
}
static int wait_ipv6(unsigned eth,const ipv6_wait_ops *ops,void *user) {
    if(!eth||eth>INT_MAX||!ops||!ops->snapshot||!ops->clock_ms||!ops->sleep_ms){errno=EINVAL;return -1;}
    int entry_errno=errno;uint64_t start,last,now,stable_at=0;
    if(ops->clock_ms(user,&start)<0)return -1;
    last=start;
    uint8_t input[NC_PACKET8_IPV6_SNAPSHOT_MAX+1],previous[IPV6_ROW_MAX][IPV6_ROW_KEY]={{0}};
    size_t previous_count=0;bool have=false;
    for(unsigned attempt=0;attempt<128;++attempt){
        if(ipv6_clock_check(ops,user,start,&last,&now)<0)return -1;
        ssize_t n=ops->snapshot(user,input,sizeof input);int read_error=errno;
        if(ipv6_clock_check(ops,user,start,&last,&now)<0)return -1;
        bool interrupted=n<0&&read_error==EINTR;
        if(n<0&&!interrupted&&read_error!=ENOENT){errno=read_error;return -1;}
        if(interrupted)have=false;
        else {
            if(n<0)n=0; /* ENOENT: IPv6 unavailable; an empty set may stabilize. */
            if((size_t)n>NC_PACKET8_IPV6_SNAPSHOT_MAX){errno=EOVERFLOW;return -1;}
            ipv6_snapshot current;
            if(ipv6_parse_snapshot((nc_span){input,(size_t)n},eth,&current)<0)return -1;
            if(ipv6_clock_check(ops,user,start,&last,&now)<0)return -1;
            if(current.pending)have=false;
            else if(have&&current.matching==previous_count&&
                !memcmp(current.rows,previous,current.matching*IPV6_ROW_KEY)){
                if(now-stable_at>=50){errno=entry_errno;return 0;}
            } else {
                memcpy(previous,current.rows,sizeof previous);previous_count=current.matching;
                stable_at=now;have=true;
            }
        }
        if(attempt==127)break;
        if(ops->sleep_ms(user,50)<0){if(errno!=EINTR)return -1;have=false;}
    }
    errno=ETIMEDOUT;return -1;
}
static ssize_t real_ipv6_snapshot(void *u,uint8_t *out,size_t capacity) {
    (void)u;int fd=open("/proc/net/if_inet6",O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    size_t used=0;int error=0;
    while(used<capacity){
        ssize_t n=read(fd,out+used,capacity-used);
        if(n<0){error=errno;break;}if(!n)break;used+=(size_t)n;
    }
    int closed=close(fd);if(error){errno=error;return -1;}if(closed<0)return -1;
    return (ssize_t)used;
}
static int real_ipv6_clock(void *u,uint64_t *out) {
    (void)u;struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)<0)return -1;
    if(t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000){errno=EPROTO;return -1;}
    if((uint64_t)t.tv_sec>(UINT64_MAX-999)/1000){errno=EOVERFLOW;return -1;}
    *out=(uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;return 0;
}
static int real_ipv6_sleep(void *u,unsigned ms) {
    (void)u;int result=poll(NULL,0,(int)ms);
    if(result<0)return -1;
    if(result){errno=EPROTO;return -1;}
    return 0;
}
static int real_wait_ipv6(void *u,unsigned eth) {
    (void)u;static const ipv6_wait_ops ops={real_ipv6_snapshot,real_ipv6_clock,real_ipv6_sleep};
    return wait_ipv6(eth,&ops,NULL);
}
static int real_proc(void *u,const char *path,unsigned *out) {
    (void)u;int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return -1;
    char bytes[16];ssize_t n=read(fd,bytes,sizeof bytes);int saved=errno;close(fd);errno=saved;
    if(n<1||n==(ssize_t)sizeof bytes||bytes[0]<'0'||bytes[0]>'2'){errno=EPROTO;return -1;}
    for(ssize_t i=1;i<n;++i)if(bytes[i]!='\n'&&bytes[i]!=' '&&bytes[i]!='\t'){errno=EPROTO;return -1;}
    *out=(unsigned)(bytes[0]-'0');return 0;
}
static const path_ops real_ops={real_socket,real_bind,real_name,real_send,real_recv,
    real_poll,real_close,real_proc,real_pid,real_uid,real_wait_ipv6,real_option};
static bool ops_valid(const path_ops *o) {
    return o&&o->socket&&o->bind&&o->getsockname&&o->sendto&&o->recvmsg&&o->poll&&
        o->close&&o->read_proc&&o->getpid&&o->geteuid&&o->wait_ipv6;
}
static bool proc_value(nc_packet8_path *p,const char *path,unsigned expected) {
    unsigned value;return p->ops.read_proc(p->user,path,&value)==0&&value==expected;
}
static bool prerequisites(nc_packet8_path *p,const char **stage) {
    *stage="cold_ip_forward";
    if(!proc_value(p,"/proc/sys/net/ipv4/ip_forward",1))return false;
    const char *names[]={"all","default",p->eth_name,p->tun_name};char path[128];
    const char *rpf_stages[]={"cold_rpf_all","cold_rpf_default","cold_rpf_eth","cold_rpf_tun"};
    for(unsigned i=0;i<4;++i){
        *stage=rpf_stages[i];
        int n=snprintf(path,sizeof path,"/proc/sys/net/ipv4/conf/%s/rp_filter",names[i]);
        if(n<0||(size_t)n>=sizeof path||!proc_value(p,path,0))return false;
    }
    for(unsigned i=2;i<4;++i){
        *stage=i==2?"cold_forwarding_eth":"cold_forwarding_tun";
        int n=snprintf(path,sizeof path,"/proc/sys/net/ipv4/conf/%s/forwarding",names[i]);
        if(n<0||(size_t)n>=sizeof path||!proc_value(p,path,1))return false;
    }
    return true;
}
/* Cold open/arm failure only. Structural numbers never include attribute values,
 * packet bytes, addresses or keys. The caller's errno is preserved. */
static void arm_diagnostic(nc_packet8_path *p,const char *stage,const char *reason,
    const void *bytes,size_t available,const struct sockaddr_nl *from,unsigned receive_flags) {
    if(!stage||(p&&p->router_mode))return;
    int saved=errno;char line[1024];size_t used=0;
    int n=snprintf(line,sizeof line,
        "packet8_path_arm phase=%s reason=%s errno=%d available=%zu recv_flags=%u expected_seq=%u port=%u tun=%u eth=%u",
        stage,reason,saved,available,receive_flags,p?p->seq:0,p?p->port:0,
        p?p->tun_index:0,p?p->link.ifindex:0);
    if(n>0)used=(size_t)n<sizeof line?(size_t)n:sizeof line-1;
    if(from&&used<sizeof line-1){
        n=snprintf(line+used,sizeof line-used," sender_family=%u sender_pid=%u sender_groups=%u",
            (unsigned)from->nl_family,from->nl_pid,from->nl_groups);
        if(n>0)used+=(size_t)n<sizeof line-used?(size_t)n:sizeof line-used-1;
    }
    if(bytes&&available>=NLMSG_HDRLEN&&used<sizeof line-1){
        struct nlmsghdr h;memcpy(&h,bytes,sizeof h);
        n=snprintf(line+used,sizeof line-used," nl_len=%u nl_type=%u nl_flags=%u nl_seq=%u nl_pid=%u",
            h.nlmsg_len,(unsigned)h.nlmsg_type,(unsigned)h.nlmsg_flags,h.nlmsg_seq,h.nlmsg_pid);
        if(n>0)used+=(size_t)n<sizeof line-used?(size_t)n:sizeof line-used-1;
        size_t bounded=h.nlmsg_len<available?h.nlmsg_len:available;
        if((h.nlmsg_type==RTM_NEWADDR||h.nlmsg_type==RTM_DELADDR)&&
            bounded>=NLMSG_LENGTH(sizeof(struct ifaddrmsg))&&used<sizeof line-1){
            struct ifaddrmsg a;memcpy(&a,(const uint8_t*)bytes+NLMSG_HDRLEN,sizeof a);
            n=snprintf(line+used,sizeof line-used," ifa_family=%u ifa_index=%u ifa_prefix=%u ifa_flags=%u ifa_scope=%u",
                (unsigned)a.ifa_family,a.ifa_index,(unsigned)a.ifa_prefixlen,(unsigned)a.ifa_flags,(unsigned)a.ifa_scope);
            if(n>0)used+=(size_t)n<sizeof line-used?(size_t)n:sizeof line-used-1;
        }
        if((h.nlmsg_type==RTM_NEWNEIGH||h.nlmsg_type==RTM_DELNEIGH)&&
            bounded>=NLMSG_LENGTH(sizeof(struct ndmsg))){
            struct ndmsg m;memcpy(&m,(const uint8_t*)bytes+NLMSG_HDRLEN,sizeof m);
            if(used<sizeof line-1){
                n=snprintf(line+used,sizeof line-used," nd_family=%u nd_index=%d nd_state=%u nd_type=%u nd_flags=%u attrs=",
                    (unsigned)m.ndm_family,m.ndm_ifindex,(unsigned)m.ndm_state,(unsigned)m.ndm_type,(unsigned)m.ndm_flags);
                if(n>0)used+=(size_t)n<sizeof line-used?(size_t)n:sizeof line-used-1;
            }
            size_t offset=NLMSG_LENGTH(sizeof m);
            for(unsigned i=0;i<16&&offset<bounded&&used<sizeof line-1;++i){
                if(bounded-offset<sizeof(struct rtattr))break;
                struct rtattr a;memcpy(&a,(const uint8_t*)bytes+offset,sizeof a);
                n=snprintf(line+used,sizeof line-used,"%s%u/%u",i?",":"",(unsigned)a.rta_type,
                    a.rta_len>=sizeof a?(unsigned)(a.rta_len-sizeof a):(unsigned)a.rta_len);
                if(n>0)used+=(size_t)n<sizeof line-used?(size_t)n:sizeof line-used-1;
                if(a.rta_len<sizeof a||a.rta_len>bounded-offset||RTA_ALIGN(a.rta_len)>bounded-offset)break;
                offset+=RTA_ALIGN(a.rta_len);
            }
        }
    }
    if(used>=sizeof line-1)used=sizeof line-2;
    line[used++]='\n';(void)fwrite(line,1,used,stderr);errno=saved;
}
static bool arm_reject(nc_packet8_path *p,const char *stage,const char *reason,
    const void *bytes,size_t available,const struct sockaddr_nl *from,unsigned receive_flags) {
    if(p&&p->router_mode&&strcmp(reason,"send_errno")&&strcmp(reason,"recv_errno")&&strcmp(reason,"poll"))errno=EPROTO;
    arm_diagnostic(p,stage,reason,bytes,available,from,receive_flags);return false;
}
/* A router monitor failure is sticky. Print only bounded structural fields,
 * including when the failing message itself is truncated or malformed. */
static void router_monitor_diagnostic(nc_packet8_path *p,const char *reason,
    const void *bytes,size_t available) {
    if(!p||!p->router_mode||p->monitor_reject_reported)return;
    p->monitor_reject_reported=true;
    int saved=errno;unsigned type=0,family=0,state=0;int ifindex=0;
    if(bytes&&available>=NLMSG_HDRLEN){
        struct nlmsghdr h;memcpy(&h,bytes,sizeof h);type=h.nlmsg_type;
        size_t bounded=h.nlmsg_len<available?h.nlmsg_len:available;
        const uint8_t *payload=(const uint8_t *)bytes+NLMSG_HDRLEN;
        if((type==RTM_NEWNEIGH||type==RTM_DELNEIGH)&&bounded>=NLMSG_LENGTH(sizeof(struct ndmsg))){
            struct ndmsg m;memcpy(&m,payload,sizeof m);
            family=m.ndm_family;ifindex=m.ndm_ifindex;state=m.ndm_state;
        }else if((type==RTM_NEWLINK||type==RTM_DELLINK)&&bounded>=NLMSG_LENGTH(sizeof(struct ifinfomsg))){
            struct ifinfomsg m;memcpy(&m,payload,sizeof m);
            family=m.ifi_family;ifindex=m.ifi_index;state=m.ifi_flags;
        }else if((type==RTM_NEWADDR||type==RTM_DELADDR)&&bounded>=NLMSG_LENGTH(sizeof(struct ifaddrmsg))){
            struct ifaddrmsg m;memcpy(&m,payload,sizeof m);
            family=m.ifa_family;ifindex=m.ifa_index<=INT_MAX?(int)m.ifa_index:0;state=m.ifa_flags;
        }else if((type==RTM_NEWROUTE||type==RTM_DELROUTE)&&bounded>=NLMSG_LENGTH(sizeof(struct rtmsg))){
            struct rtmsg m;memcpy(&m,payload,sizeof m);family=m.rtm_family;
        }else if((type==RTM_NEWRULE||type==RTM_DELRULE)&&bounded>=NLMSG_LENGTH(sizeof(struct fib_rule_hdr))){
            struct fib_rule_hdr m;memcpy(&m,payload,sizeof m);family=m.family;
        }
    }
    (void)fprintf(stderr,"io_diag tun_packet_monitor_reject=%s nl_type=%u family=%u ifindex=%d state=%u\n",
        reason,type,family,ifindex,state);errno=saved;
}
static nc_status drain_reject(nc_packet8_path *p,const char *stage,const char *reason,int error,
    const void *bytes,size_t available,const struct sockaddr_nl *from,unsigned receive_flags) {
    if(p&&p->router_mode)p->stage=stage;
    router_monitor_diagnostic(p,reason,bytes,available);
    arm_diagnostic(p,stage,reason,bytes,available,from,receive_flags);return fail(p,error);
}
/* A request/dump is bounded independently of kernel timestamps: at most one
 * one-second wait, 64 receives, 32 messages and 16KiB per datagram. */
typedef bool (*decode)(nc_packet8_path *,const struct nlmsghdr *,void *);
static bool exchange(nc_packet8_path *p,unsigned request,unsigned response,unsigned family,
    const uint8_t *destination,bool dump,decode decoder,void *context,const char *arm_stage) {
    if(p->router_mode)p->stage=arm_stage;
    union {struct nlmsghdr align;uint8_t bytes[128];} req={0};
    struct nlmsghdr *h=(void *)req.bytes;size_t payload;
    if(request==RTM_GETLINK)payload=sizeof(struct ifinfomsg);
    else if(request==RTM_GETADDR)payload=sizeof(struct ifaddrmsg);
    else if(request==RTM_GETRULE)payload=sizeof(struct fib_rule_hdr);
    else if(request==RTM_GETNEIGH)payload=sizeof(struct ndmsg);
    else payload=sizeof(struct rtmsg);
    h->nlmsg_len=NLMSG_LENGTH(payload);h->nlmsg_type=(uint16_t)request;
    h->nlmsg_flags=(uint16_t)(NLM_F_REQUEST|(dump?NLM_F_DUMP:0));h->nlmsg_seq=++p->seq;
    *(uint8_t *)NLMSG_DATA(h)=(uint8_t)family;
    if(destination){struct rtmsg *m=NLMSG_DATA(h);m->rtm_dst_len=32;
        struct rtattr *a=(void *)(req.bytes+NLMSG_ALIGN(h->nlmsg_len));
        a->rta_type=RTA_DST;a->rta_len=RTA_LENGTH(4);memcpy(RTA_DATA(a),destination,4);
        h->nlmsg_len=(uint32_t)(NLMSG_ALIGN(h->nlmsg_len)+RTA_SPACE(4));}
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    ssize_t sent=p->ops.sendto(p->user,p->query_fd,h,h->nlmsg_len,MSG_DONTWAIT,
        (const struct sockaddr *)&kernel,sizeof kernel);
    if(sent<0||(size_t)sent!=h->nlmsg_len)return arm_reject(p,arm_stage,sent<0?"send_errno":"send_short",NULL,0,NULL,0);
    unsigned messages=0;bool waited=false;
    for(unsigned attempt=0;attempt<64;++attempt){
        struct sockaddr_nl from={0};struct iovec vec={p->receive.bytes,sizeof p->receive.bytes};
        struct msghdr msg={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&vec,.msg_iovlen=1};
        ssize_t n=p->ops.recvmsg(p->user,p->query_fd,&msg,MSG_DONTWAIT);
        if(n<0){if(errno==EINTR)continue;
            if((errno!=EAGAIN&&errno!=EWOULDBLOCK)||waited)return arm_reject(p,arm_stage,"recv_errno",NULL,0,NULL,0);
            struct pollfd fd={p->query_fd,POLLIN,0};waited=true;
            int polled=p->ops.poll(p->user,&fd,1,1000);
            if(polled!=1||fd.revents!=POLLIN){
                if(p->router_mode&&polled>=0)errno=polled==0?ETIMEDOUT:EPROTO;
                return arm_reject(p,arm_stage,"poll",NULL,0,NULL,0);
            }
            continue;}
        if(!n||(size_t)n>sizeof p->receive.bytes||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||
            msg.msg_namelen!=sizeof from||from.nl_family!=AF_NETLINK||from.nl_pid||from.nl_groups)
            return arm_reject(p,arm_stage,"recv_metadata",p->receive.bytes,
                (size_t)n<sizeof p->receive.bytes?(size_t)n:sizeof p->receive.bytes,&from,(unsigned)msg.msg_flags);
        size_t left=(size_t)n;const uint8_t *cursor=p->receive.bytes;bool done=false;
        while(left){
            if(left<NLMSG_HDRLEN)return arm_reject(p,arm_stage,"header_short",cursor,left,&from,(unsigned)msg.msg_flags);
            const struct nlmsghdr *r=(const void *)cursor;
            if(r->nlmsg_len<NLMSG_HDRLEN||r->nlmsg_len>left||NLMSG_ALIGN(r->nlmsg_len)>left||
                ++messages>32||r->nlmsg_seq!=p->seq||r->nlmsg_pid!=p->port||
                (r->nlmsg_flags&~(unsigned)(NLM_F_MULTI|NLM_F_DUMP_FILTERED))||done)
                return arm_reject(p,arm_stage,"header",r,left,&from,(unsigned)msg.msg_flags);
            if(r->nlmsg_type==NLMSG_DONE){
                if(!dump)return arm_reject(p,arm_stage,"unexpected_done",r,left,&from,(unsigned)msg.msg_flags);
                size_t length=r->nlmsg_len-NLMSG_HDRLEN;int error=0;
                if(length){if(length!=sizeof error)return arm_reject(p,arm_stage,"done_length",r,left,&from,(unsigned)msg.msg_flags);memcpy(&error,NLMSG_DATA(r),sizeof error);}
                if(error)return arm_reject(p,arm_stage,"done_error",r,left,&from,(unsigned)msg.msg_flags);
                done=true;
            }else {
                if(r->nlmsg_type!=response)return arm_reject(p,arm_stage,"message_type",r,left,&from,(unsigned)msg.msg_flags);
                if(!decoder(p,r,context))return arm_reject(p,arm_stage,"decoder",r,left,&from,(unsigned)msg.msg_flags);
                if(!dump)done=true;
            }
            size_t step=NLMSG_ALIGN(r->nlmsg_len);cursor+=step;left-=step;
        }
        if(done)return true;
    }
    return arm_reject(p,arm_stage,"attempt_limit",NULL,0,NULL,0);
}
typedef struct {
    unsigned count,seen,metadata_messages;
    uint32_t eth_mtu;
    bool invalid;
} link_dump;
/* Failure-only identifiers: no names, addresses, MACs or attribute values.
 * Numeric suffixes describe UAPI types, lengths, flags or interface metadata. */
static bool link_reject(nc_packet8_path *p,const struct nlmsghdr *h,const char *reason) {
    arm_diagnostic(p,"cold_link_details",reason,h,h->nlmsg_len,NULL,0);return false;
}
static bool link_reject_number(nc_packet8_path *p,const struct nlmsghdr *h,
    const char *reason,unsigned number) {
    int saved=errno;char detail[80];
    (void)snprintf(detail,sizeof detail,"%s_%u",reason,number);errno=saved;
    return link_reject(p,h,detail);
}
static bool decode_link(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    link_dump *d=context;
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)))return link_reject(p,h,"link_payload_short");
    const struct ifinfomsg *m=NLMSG_DATA(h);unsigned bit;
    if(m->ifi_family!=AF_UNSPEC)return link_reject_number(p,h,"link_family",m->ifi_family);
    if(m->ifi_index<=0)return link_reject(p,h,"link_index_nonpositive");
    if((unsigned)m->ifi_index==p->tun_index)bit=4;
    else if((unsigned)m->ifi_index==p->link.ifindex)bit=2;
    else if(m->ifi_flags&IFF_LOOPBACK)bit=1;
    else return link_reject_number(p,h,"unexpected_interface",(unsigned)m->ifi_index);
    if(d->seen&bit)return link_reject_number(p,h,"duplicate_link_bit",bit);
    if(++d->count>3)return link_reject_number(p,h,"link_count",d->count);
    d->seen|=bit;
    attributes it=attrs(h,sizeof *m);unsigned type,names=0,mtus=0,macs=0,opaque202=0;
    const void *data;size_t size;uint32_t mtu=0;char name[IFNAMSIZ]={0};uint8_t mac[6]={0};
    while(it.left){
        if(!next_attr(&it,&type,&data,&size))return link_reject_number(p,h,"attr_shape_left",(unsigned)it.left);
        if(type&NLA_F_NET_BYTEORDER)return link_reject_number(p,h,"attr_net_byteorder_type",type);
        if(type&NLA_F_NESTED){
            unsigned base=type&(unsigned)NLA_TYPE_MASK;
            if(base!=IFLA_DEVLINK_PORT&&base!=IFLA_DPLL_PIN&&base!=IFLA_AF_SPEC)
                return link_reject_number(p,h,"attr_nested_type",type);
            /* Known informational containers under the dedicated LAB contract;
             * their presence is not an inspection of guest policy. */
            continue;
        }
        /* Exact opaque wire shape under the existing dedicated LAB contract.
         * No vendor semantic meaning or payload interpretation is assumed. */
        if(type==202){
            if(++opaque202!=1)return link_reject_number(p,h,"opaque202_count",opaque202);
            if(size!=4)return link_reject_number(p,h,"opaque202_size",(unsigned)size);
        }
        else if(type==IFLA_IFNAME){
            if(++names!=1)return link_reject_number(p,h,"attr_name_count",names);
            if(size<2)return link_reject_number(p,h,"attr_name_short",(unsigned)size);
            if(size>sizeof name)return link_reject_number(p,h,"attr_name_long",(unsigned)size);
            if(((const char*)data)[size-1])return link_reject(p,h,"attr_name_unterminated");
            if(strnlen(data,size)!=size-1)return link_reject(p,h,"attr_name_embedded_nul");
            memcpy(name,data,size);
        }
        else if(type==IFLA_MTU){
            if(++mtus!=1)return link_reject_number(p,h,"attr_mtu_count",mtus);
            if(!scalar(data,size,&mtu))return link_reject_number(p,h,"attr_mtu_size",(unsigned)size);
        }
        else if(type==IFLA_ADDRESS){
            ++macs;if(size==6)memcpy(mac,data,6);
            else if(bit==2)return link_reject_number(p,h,"ether_address_size",(unsigned)size);
        }
        else if(type==IFLA_MASTER){uint32_t master;
            if(!scalar(data,size,&master))return link_reject_number(p,h,"attr_master_size",(unsigned)size);
            if(master)return link_reject(p,h,"attr_master_nonzero");
        }
        /* Other known link metadata is informational under the dedicated image
         * contract; this is deliberately not a tc/XDP policy inspector. */
        else if(type>IFLA_MAX)return link_reject_number(p,h,"attr_unknown_type",type);
    }
    if(names!=1)return link_reject_number(p,h,"link_name_count",names);
    if(mtus!=1)return link_reject_number(p,h,"link_mtu_count",mtus);
    if(!mtu)return link_reject(p,h,"link_mtu_zero");
    if(bit==1){p->lo_index=(unsigned)m->ifi_index;
        if(strcmp(name,"lo"))return link_reject(p,h,"loopback_name");
        if(m->ifi_type!=ARPHRD_LOOPBACK)return link_reject_number(p,h,"loopback_type",m->ifi_type);
        if(!(m->ifi_flags&IFF_UP))return link_reject(p,h,"loopback_down");
        return true;
    }
    if(!(m->ifi_flags&IFF_UP))return link_reject(p,h,bit==4?"tun_down":"ether_down");
    if(bit==4){
        if(strcmp(name,p->tun_name))return link_reject(p,h,"tun_name");
        if(m->ifi_type!=ARPHRD_NONE)return link_reject_number(p,h,"tun_type",m->ifi_type);
        if(mtu<p->link.mtu)return link_reject(p,h,"tun_mtu_below_configured");
        return true;
    }
    if(m->ifi_type!=ARPHRD_ETHER)return link_reject_number(p,h,"ether_type",m->ifi_type);
    if(macs!=1)return link_reject_number(p,h,"ether_address_count",macs);
    if(!mac_valid(mac))return link_reject(p,h,"ether_mac_invalid");
    if(mtu<512)return link_reject(p,h,"ether_mtu_below_minimum");
    if(!strcmp(name,"lo"))return link_reject(p,h,"ether_name_loopback");
    if(!strcmp(name,p->tun_name))return link_reject(p,h,"ether_name_tun");
    memcpy(p->eth_name,name,sizeof p->eth_name);memcpy(p->link.source_mac,mac,6);d->eth_mtu=mtu;return true;
}
/* Diagnostic prepass only. Unknown TLVs remain rejected by decode_link. At most
 * 15 metadata records plus one truncation notice are emitted across the dump;
 * neither payload bytes nor interpreted vendor values leave this function. */
static void link_unknown_metadata(nc_packet8_path *p,const struct nlmsghdr *h,link_dump *d) {
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)))return;
    const struct ifinfomsg *m=NLMSG_DATA(h);
    const char *role=(unsigned)m->ifi_index==p->tun_index?"tun":
        (unsigned)m->ifi_index==p->link.ifindex?"ethernet":
        (m->ifi_flags&IFF_LOOPBACK)?"loopback":"other";
    attributes it=attrs(h,sizeof *m);unsigned type;const void *data;size_t size;
    while(it.left){
        if(!next_attr(&it,&type,&data,&size))return;
        if(type==202&&size==4)continue;
        if((type&(unsigned)NLA_TYPE_MASK)<=IFLA_MAX||d->metadata_messages>=16)continue;
        if(d->metadata_messages==15){
            ++d->metadata_messages;(void)link_reject(p,h,"attr_unknown_metadata_truncated");continue;
        }
        unsigned zero=1;const uint8_t *bytes=data;
        for(size_t i=0;i<size;++i)if(bytes[i]){zero=0;break;}
        int saved=errno;char detail[80];
        (void)snprintf(detail,sizeof detail,"attr_unknown_type_%u_size_%zu_zero_%u_if_%u_role_%s",
            type,size,zero,(unsigned)m->ifi_index,role);errno=saved;
        ++d->metadata_messages;(void)link_reject(p,h,detail);
    }
}
static bool decode_link_record(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    link_dump *d=context;
    link_unknown_metadata(p,h,d);
    if(!decode_link(p,h,d))d->invalid=true;
    /* Finish this same bounded GETLINK dump for diagnostics. open_path rejects
     * the sticky invalid flag before prerequisites or any subsequent query. */
    return true;
}
static bool decode_address(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    (void)context;if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifaddrmsg)))return false;
    const struct ifaddrmsg *m=NLMSG_DATA(h);if(m->ifa_family!=AF_INET||m->ifa_prefixlen>32||
        (m->ifa_index!=p->tun_index&&m->ifa_index!=p->link.ifindex&&m->ifa_index!=p->lo_index))return false;
    if(p->link.prefix_count>=NC_PACKET8_PREFIX_MAX)return false;
    attributes it=attrs(h,sizeof *m);unsigned type,locals=0,addresses=0;const void *data;size_t size;
    uint8_t local[4]={0},address[4]={0};uint32_t flags=m->ifa_flags;uint64_t seen=0;
    while(it.left){if(!next_attr(&it,&type,&data,&size)||!unique_attr(&seen,type))return false;
        if(type==IFA_LOCAL){if(++locals!=1||size!=4)return false;memcpy(local,data,4);}
        else if(type==IFA_ADDRESS){if(++addresses!=1||size!=4)return false;memcpy(address,data,4);}
        else if(type==IFA_BROADCAST){if(size!=4)return false;}
        else if(type==IFA_FLAGS){if(!scalar(data,size,&flags))return false;}
        else if(type==IFA_LABEL){if(!size||size>IFNAMSIZ||((const char*)data)[size-1])return false;}
        else if(type==IFA_CACHEINFO){if(size!=sizeof(struct ifa_cacheinfo))return false;}
        else return false;
    }
    if((flags&(IFA_F_TENTATIVE|IFA_F_DADFAILED))||!addresses||!locals||memcmp(local,address,4))return false;
    nc_packet8_ipv4_prefix *prefix=&p->link.prefixes[p->link.prefix_count++];
    memcpy(prefix->address,local,4);prefix->prefix=m->ifa_prefixlen;return true;
}
/* RouterOS containers may have arbitrary additional links and RPDB entries.
 * Only the selected gateway interface supplies immutable frame metadata. */
static bool decode_router_link(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    link_dump *d=context;
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)))return false;
    const struct ifinfomsg *m=NLMSG_DATA(h);
    if(m->ifi_index<=0)return false;
    if((unsigned)m->ifi_index!=p->link.ifindex)return true;
    if(d->count++||m->ifi_family!=AF_UNSPEC||m->ifi_type!=ARPHRD_ETHER||!(m->ifi_flags&IFF_UP))return false;
    attributes it=attrs(h,sizeof *m);unsigned type,names=0,mtus=0,macs=0,masters=0;
    const void *data;size_t size;uint32_t mtu=0;uint8_t mac[6]={0};
    while(it.left){
        if(!next_attr(&it,&type,&data,&size))return false;
        unsigned base=type&(unsigned)NLA_TYPE_MASK;
        if(base==IFLA_IFNAME||base==IFLA_MTU||base==IFLA_ADDRESS||base==IFLA_MASTER){
            if(type!=base)return false;
            if(type==IFLA_IFNAME){
                if(++names!=1||size<2||size>IFNAMSIZ||((const char *)data)[size-1]||strnlen(data,size)!=size-1)return false;
                memcpy(p->eth_name,data,size);
            } else if(type==IFLA_MTU){if(++mtus!=1||!scalar(data,size,&mtu))return false;}
            else if(type==IFLA_ADDRESS){if(++macs!=1||size!=6)return false;memcpy(mac,data,6);}
            else {uint32_t master;if(++masters!=1||!scalar(data,size,&master)||master)return false;}
        }
        /* Other attributes describe unrelated link features; RAW Ethernet
         * needs only a live Ethernet device, MTU and its own unicast MAC. */
    }
    if(names!=1||mtus!=1||macs!=1||mtu<68||mtu>UINT16_MAX||!mac_valid(mac))return false;
    memcpy(p->link.source_mac,mac,6);p->link.mtu=(uint16_t)mtu;return true;
}
static bool decode_router_address(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    (void)context;
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifaddrmsg)))return false;
    const struct ifaddrmsg *m=NLMSG_DATA(h);
    if(m->ifa_family!=AF_INET||!m->ifa_index||m->ifa_prefixlen>32)return false;
    attributes it=attrs(h,sizeof *m);unsigned type,locals=0,addresses=0;const void *data;size_t size;
    uint8_t local[4]={0},address[4]={0};uint32_t flags=m->ifa_flags;
    while(it.left){
        if(!next_attr(&it,&type,&data,&size))return false;
        if(type==IFA_LOCAL){if(++locals!=1||size!=4)return false;memcpy(local,data,4);}
        else if(type==IFA_ADDRESS){if(++addresses!=1||size!=4)return false;memcpy(address,data,4);}
        else if(type==IFA_FLAGS){if(!scalar(data,size,&flags))return false;}
    }
    if((flags&(IFA_F_TENTATIVE|IFA_F_DADFAILED))||(!locals&&!addresses)||p->link.prefix_count>=NC_PACKET8_PREFIX_MAX)return false;
    nc_packet8_ipv4_prefix *prefix=&p->link.prefixes[p->link.prefix_count++];
    memcpy(prefix->address,locals?local:address,4);prefix->prefix=m->ifa_prefixlen;return true;
}
typedef struct {unsigned count;uint32_t priority;} rule_dump;
static bool decode_rule(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    (void)p;rule_dump *d=context;if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct fib_rule_hdr)))return false;
    const struct fib_rule_hdr *m=NLMSG_DATA(h);
    if(m->family!=AF_INET||m->dst_len||m->src_len||m->tos||m->res1||m->res2||
        m->action!=FR_ACT_TO_TBL||(m->flags&~(unsigned)FIB_RULE_PERMANENT)||d->count>=3)return false;
    uint32_t table=m->table,priority=0;unsigned priorities=0,tables=0,protocols=0,suppressions=0;
    attributes it=attrs(h,sizeof *m);unsigned type;const void *data;size_t size;
    while(it.left){if(!next_attr(&it,&type,&data,&size))return false;
        if(type==FRA_PRIORITY){if(++priorities!=1||!scalar(data,size,&priority))return false;}
        else if(type==FRA_TABLE){uint32_t t;if(++tables!=1||!scalar(data,size,&t)||(table&&table!=t))return false;table=t;}
        else if(type==FRA_PROTOCOL){if(++protocols!=1||size!=1)return false;}
        else if(type==FRA_SUPPRESS_PREFIXLEN){
            uint32_t prefix;
            if(++suppressions!=1||!scalar(data,size,&prefix)||prefix!=UINT32_MAX)return false;
        }
        else if(type==FRA_PAD){if(size)return false;}
        else return false;
    }
    static const unsigned expected[3]={RT_TABLE_LOCAL,RT_TABLE_MAIN,RT_TABLE_DEFAULT};
    if(table!=expected[d->count]||(d->count&&priority<=d->priority))return false;
    d->priority=priority;++d->count;return true;
}
static bool decode_route(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    const uint8_t *destination=context;if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct rtmsg)))return false;
    const struct rtmsg *m=NLMSG_DATA(h);
    if(m->rtm_family!=AF_INET||m->rtm_dst_len!=32||m->rtm_src_len||m->rtm_tos||
        m->rtm_type!=RTN_UNICAST||m->rtm_scope!=RT_SCOPE_UNIVERSE||(m->rtm_flags&~(unsigned)RTM_F_CLONED))return false;
    unsigned dsts=0,gws=0,oifs=0,tables=0;uint32_t table=m->rtm_table,oif=0;uint64_t seen=0;
    attributes it=attrs(h,sizeof *m);unsigned type;const void *data;size_t size;
    while(it.left){if(!next_attr(&it,&type,&data,&size)||!unique_attr(&seen,type))return false;
        if(type==RTA_DST){if(++dsts!=1||size!=4||memcmp(data,destination,4))return false;}
        else if(type==RTA_GATEWAY){if(++gws!=1||size!=4||memcmp(data,p->gateway,4))return false;}
        else if(type==RTA_OIF){if(++oifs!=1||!scalar(data,size,&oif))return false;}
        else if(type==RTA_TABLE){uint32_t t;if(++tables!=1||!scalar(data,size,&t)||(table&&table!=t))return false;table=t;}
        else if(type==RTA_PREFSRC){if(size!=4)return false;}
        else if(type==RTA_CACHEINFO){if(size!=sizeof(struct rta_cacheinfo))return false;}
        else if(type==RTA_UID){uint32_t uid;if(!scalar(data,size,&uid)||(!p->router_mode&&uid))return false;}
        else return false;
    }
    return dsts==1&&gws==1&&oifs==1&&oif==p->link.ifindex&&
        (p->router_mode?table!=RT_TABLE_UNSPEC:table==RT_TABLE_MAIN);
}
typedef struct {bool found;uint8_t mac[6];} neighbour_dump;
static bool complete_state(unsigned state) {
    unsigned valid=NUD_REACHABLE|NUD_STALE|NUD_DELAY|NUD_PROBE|NUD_NOARP|NUD_PERMANENT;
    return (state&valid)&&!(state&~valid)&&!(state&(state-1));
}
/* Parse first, then decide relevance. A malformed unknown neighbour cannot be
 * proved unrelated; it is an observation failure rather than silent success. */
static bool neighbour(nc_packet8_path *p,const struct nlmsghdr *h,bool snapshot,
    bool racing,neighbour_dump *result) {
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ndmsg)))return false;
    const struct ndmsg *m=NLMSG_DATA(h);if(m->ndm_family!=AF_INET&&m->ndm_family!=AF_INET6)return false;
    if(m->ndm_ifindex<=0)return false;
    attributes it=attrs(h,sizeof *m);unsigned type,dsts=0,macs=0;const void *data;size_t size;
    uint8_t ip[16]={0},mac[6]={0};uint64_t seen=0;
    while(it.left){if(!next_attr(&it,&type,&data,&size)||!unique_attr(&seen,type))return false;
        if(type==NDA_DST){if(++dsts!=1||size!=(m->ndm_family==AF_INET?4u:16u))return false;memcpy(ip,data,size);}
        else if(type==NDA_LLADDR){
            if(++macs!=1)return false;
            /* The cold link snapshot certifies the exclusive own TUN as
             * ARPHRD_NONE. Its valid NOARP entry has device addr_len0. */
            bool own_tun_noarp=(m->ndm_family==AF_INET||m->ndm_family==AF_INET6)&&
                (unsigned)m->ndm_ifindex==p->tun_index&&m->ndm_state==NUD_NOARP&&
                (m->ndm_type==RTN_UNICAST||
                 (m->ndm_family==AF_INET&&m->ndm_type==RTN_BROADCAST))&&!m->ndm_flags;
            if(size==0&&own_tun_noarp)continue;
            if(size!=6)return false;
            memcpy(mac,data,6);
        }
        else if(type==NDA_CACHEINFO){if(size!=sizeof(struct nda_cacheinfo))return false;}
        else if(type==NDA_PROBES){uint32_t probes;if(!scalar(data,size,&probes))return false;}
        else return false;
    }
    if(dsts!=1)return false;
    bool relevant=m->ndm_family==AF_INET&&(unsigned)m->ndm_ifindex==p->link.ifindex&&!memcmp(ip,p->gateway,4);
    if(!relevant)return true;
    if(racing)return false;
    if(!snapshot&&!p->ready)return true; /* Natural ARP learning during ARMING. */
    if(h->nlmsg_type!=RTM_NEWNEIGH||m->ndm_type!=RTN_UNICAST||m->ndm_flags||
        !complete_state(m->ndm_state)||macs!=1||!mac_valid(mac))return false;
    if(snapshot){if(result->found)return false;result->found=true;memcpy(result->mac,mac,6);return true;}
    return !memcmp(mac,p->link.gateway_mac,6);
}
/* Unrelated devices can have non-Ethernet neighbour entries. Parse bounded
 * TLVs, then apply the Ethernet/state contract only to our pinned next hop. */
static bool router_neighbour(nc_packet8_path *p,const struct nlmsghdr *h,bool snapshot,
    bool racing,neighbour_dump *result) {
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ndmsg)))return false;
    const struct ndmsg *m=NLMSG_DATA(h);
    if(m->ndm_ifindex<=0)return false;
    if(m->ndm_family!=AF_INET||(unsigned)m->ndm_ifindex!=p->link.ifindex)return true;
    attributes it=attrs(h,sizeof *m);unsigned type,dsts=0,macs=0;const void *data;size_t size,mac_size=0;
    uint8_t ip[4]={0},mac[6]={0};
    while(it.left){
        if(!next_attr(&it,&type,&data,&size))return false;
        if(type==NDA_DST){if(++dsts!=1||size!=4)return false;memcpy(ip,data,4);}
        else if(type==NDA_LLADDR){if(++macs!=1)return false;mac_size=size;if(size==6)memcpy(mac,data,6);}
    }
    if(dsts!=1)return false;
    if(memcmp(ip,p->gateway,4))return true;
    if(!snapshot&&!p->ready&&!racing)return true;
    if(h->nlmsg_type!=RTM_NEWNEIGH||m->ndm_type!=RTN_UNICAST||
        (m->ndm_flags&~(unsigned)NTF_ROUTER)||!complete_state(m->ndm_state)||macs!=1||mac_size!=6||!mac_valid(mac))return false;
    if(snapshot){if(result->found)return false;result->found=true;memcpy(result->mac,mac,6);return true;}
    /* A same-MAC update racing the dump is safe. Pin the snapshot MAC before
     * the post-drain, and refuse changes/removals even during cold arm. */
    return !memcmp(mac,p->link.gateway_mac,6);
}
static bool decode_neighbour(nc_packet8_path *p,const struct nlmsghdr *h,void *context) {
    return p->router_mode?router_neighbour(p,h,true,false,context):neighbour(p,h,true,false,context);
}
/* The frame path uses no IPv6 state. Still consume the fixed header and every
 * attribute boundary before treating an IPv6 notification as unrelated. */
static const char *router_family_event(const struct nlmsghdr *h,size_t payload) {
    if(h->nlmsg_len<NLMSG_LENGTH(payload))return "event_decode";
    unsigned family=*(const uint8_t *)NLMSG_DATA(h);
    if(family==AF_INET)return "ipv4_change";
    if(family!=AF_INET6)return "family";
    attributes it=attrs(h,payload);unsigned type;const void *data;size_t size;
    while(it.left)if(!next_attr(&it,&type,&data,&size))return "ipv6_decode";
    return NULL;
}
static const char *router_link_event(nc_packet8_path *p,const struct nlmsghdr *h) {
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)))return "link_decode";
    const struct ifinfomsg *m=NLMSG_DATA(h);
    if(m->ifi_index<=0)return "link_decode";
    bool gateway=(unsigned)m->ifi_index==p->link.ifindex;
    attributes it=attrs(h,sizeof *m);unsigned type,mtus=0,macs=0;
    const void *data;size_t size;uint32_t mtu=0;uint8_t mac[6]={0};bool master=false;
    while(it.left){
        if(!next_attr(&it,&type,&data,&size))return "link_decode";
        if(!gateway)continue;
        unsigned base=type&(unsigned)NLA_TYPE_MASK;
        if(base==IFLA_MASTER)master=true; /* Presence, including master=0. */
        else if(base==IFLA_MTU){
            if(type!=base||++mtus!=1||!scalar(data,size,&mtu))return "link_decode";
        }else if(base==IFLA_ADDRESS){
            if(type!=base||++macs!=1||size!=6)return "link_decode";
            memcpy(mac,data,6);
        }
    }
    if(!gateway)return NULL;
    if(h->nlmsg_type!=RTM_NEWLINK||m->ifi_family!=AF_UNSPEC||m->ifi_type!=ARPHRD_ETHER||
        !(m->ifi_flags&IFF_UP)||master||mtus!=1||macs!=1||mtu!=p->link.mtu||
        memcmp(mac,p->link.source_mac,6))return "link_changed";
    return NULL;
}
static const char *router_monitor_event(nc_packet8_path *p,const struct nlmsghdr *h,bool racing) {
    switch(h->nlmsg_type){
    case RTM_NEWNEIGH:case RTM_DELNEIGH:
        return router_neighbour(p,h,false,racing,NULL)?NULL:"decoder";
    case RTM_NEWADDR:case RTM_DELADDR:
        return router_family_event(h,sizeof(struct ifaddrmsg));
    case RTM_NEWROUTE:case RTM_DELROUTE:
        return router_family_event(h,sizeof(struct rtmsg));
    case RTM_NEWRULE:case RTM_DELRULE:
        return router_family_event(h,sizeof(struct fib_rule_hdr));
    case RTM_NEWLINK:case RTM_DELLINK:
        return router_link_event(p,h);
    default:return "message_type";
    }
}
static nc_status drain(nc_packet8_path *p,bool racing,const char *arm_stage) {
    if(!p||p->failed)return drain_reject(p,arm_stage,"invalid_state",EPROTO,NULL,0,NULL,0);
    unsigned messages=0,interrupts=0;
    for(unsigned reads=0;reads<38;++reads){
        struct sockaddr_nl from={0};struct iovec vec={p->receive.bytes,sizeof p->receive.bytes};
        struct msghdr msg={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&vec,.msg_iovlen=1};
        ssize_t n=p->ops.recvmsg(p->user,p->link.monitor_fd,&msg,MSG_DONTWAIT);
        if(n<0){if(errno==EAGAIN||errno==EWOULDBLOCK)return NC_OK;
            if(errno==EINTR&&++interrupts<=4)continue;
            return drain_reject(p,arm_stage,"recv_errno",errno,NULL,0,NULL,0);}
        if(!n||(size_t)n>sizeof p->receive.bytes||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||
            msg.msg_namelen!=sizeof from||from.nl_family!=AF_NETLINK||from.nl_pid||(from.nl_groups&~(unsigned)MONITOR_GROUPS))
            return drain_reject(p,arm_stage,"recv_metadata",EPROTO,p->receive.bytes,
                (size_t)n<sizeof p->receive.bytes?(size_t)n:sizeof p->receive.bytes,&from,(unsigned)msg.msg_flags);
        size_t left=(size_t)n;const uint8_t *cursor=p->receive.bytes;
        while(left){if(left<NLMSG_HDRLEN)return drain_reject(p,arm_stage,"header_short",EPROTO,cursor,left,&from,(unsigned)msg.msg_flags);
            const struct nlmsghdr *h=(const void*)cursor;
            /* Kernel route notifications carry the request's NLM_F_CREATE and
             * similar flags (IPv6 addrconf routes too); in router mode the type
             * decoder decides, so only the lab path keeps flags at zero. */
            if(h->nlmsg_len<NLMSG_HDRLEN||h->nlmsg_len>left||NLMSG_ALIGN(h->nlmsg_len)>left||
                ++messages>32||h->nlmsg_seq||h->nlmsg_pid||(!p->router_mode&&h->nlmsg_flags))
                return drain_reject(p,arm_stage,"header",EPROTO,h,left,&from,(unsigned)msg.msg_flags);
            if(p->router_mode){
                const char *reason=router_monitor_event(p,h,racing);
                if(reason)return drain_reject(p,arm_stage,reason,EPROTO,h,left,&from,(unsigned)msg.msg_flags);
            }else {
                if(h->nlmsg_type!=RTM_NEWNEIGH&&h->nlmsg_type!=RTM_DELNEIGH)
                    return drain_reject(p,arm_stage,"message_type",EPROTO,h,left,&from,(unsigned)msg.msg_flags);
                if(!neighbour(p,h,false,racing,NULL))
                    return drain_reject(p,arm_stage,"decoder",EPROTO,h,left,&from,(unsigned)msg.msg_flags);
            }
            size_t step=NLMSG_ALIGN(h->nlmsg_len);cursor+=step;left-=step;
        }
    }
    return drain_reject(p,arm_stage,"read_limit",EOVERFLOW,NULL,0,NULL,0);
}
static nc_status open_path(const nc_settings *s,const nc_netplan *plan,unsigned tun,
    unsigned eth,const char *name,const path_ops *ops,void *user,nc_packet8_path **out) {
    if(!out)return NC_INVALID;
    *out=NULL;
    if(!s||!plan||!name||!ops_valid(ops)||!tun||!eth||tun==eth||tun>INT_MAX||eth>INT_MAX||
        !name[0]||strnlen(name,IFNAMSIZ)==IFNAMSIZ||!s->mtu||!s->address_count||s->address_count>8||
        plan->router_gateway4.family!=4||!ip_unicast(plan->router_gateway4.addr))return NC_INVALID;
    nc_packet8_path *p=calloc(1,sizeof *p);if(!p)return NC_NOMEM;
    const char *stage="cold_destinations",*reason="semantic";
    p->query_fd=p->link.packet_fd=p->link.monitor_fd=-1;p->ops=*ops;p->user=user;
    p->tun_index=tun;p->link.ifindex=eth;p->link.mtu=s->mtu;memcpy(p->tun_name,name,strlen(name)+1);
    memcpy(p->gateway,plan->router_gateway4.addr,4);
    for(size_t i=0;i<s->address_count;++i){const nc_cidr *a=&s->addresses[i];
        if(a->family==6)continue;
        if(a->family!=4||!ip_unicast(a->addr)){errno=EINVAL;goto failed;}
        for(unsigned j=0;j<p->link.destination_count;++j)if(!memcmp(a->addr,p->link.destinations[j],4)){errno=EINVAL;goto failed;}
        memcpy(p->link.destinations[p->link.destination_count++],a->addr,4);
    }
    stage="cold_identity";
    if(!p->link.destination_count||p->ops.getpid(user)<=0||p->ops.geteuid(user)!=0){errno=EPERM;goto failed;}
    stage="cold_ipv6_settle";reason="syscall";
    if(p->ops.wait_ipv6(user,eth)<0)goto failed;
    stage="cold_monitor_socket";reason="syscall";
    p->link.monitor_fd=p->ops.socket(user,AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(p->link.monitor_fd<0)goto failed;
    struct sockaddr_nl monitor={.nl_family=AF_NETLINK,.nl_groups=MONITOR_GROUPS};
    stage="cold_monitor_bind";
    if(p->ops.bind(user,p->link.monitor_fd,(const struct sockaddr*)&monitor,sizeof monitor)<0)goto failed;
    stage="cold_query_socket";
    p->query_fd=p->ops.socket(user,AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(p->query_fd<0)goto failed;
    struct sockaddr_nl query={.nl_family=AF_NETLINK};
    stage="cold_query_bind";
    if(p->ops.bind(user,p->query_fd,(const struct sockaddr*)&query,sizeof query)<0)goto failed;
    socklen_t length=sizeof query;
    stage="cold_query_name";
    if(p->ops.getsockname(user,p->query_fd,(struct sockaddr*)&query,&length)<0)goto failed;
    reason="semantic";
    if(length!=sizeof query||query.nl_family!=AF_NETLINK||!query.nl_pid||query.nl_groups)goto failed;
    p->port=query.nl_pid;link_dump links={0};rule_dump rules={0};
    if(!exchange(p,RTM_GETLINK,RTM_NEWLINK,AF_UNSPEC,NULL,true,decode_link_record,&links,"cold_links")){stage=NULL;goto failed;}
    stage="cold_links_invalid";
    if(links.invalid)goto failed;
    stage="cold_links_complete";
    if(links.seen!=7)goto failed;
    if(!prerequisites(p,&stage))goto failed;
    if(!exchange(p,RTM_GETADDR,RTM_NEWADDR,AF_INET,NULL,true,decode_address,NULL,"cold_addresses")){stage=NULL;goto failed;}
    if(!exchange(p,RTM_GETRULE,RTM_NEWRULE,AF_INET,NULL,true,decode_rule,&rules,"cold_rules")){stage=NULL;goto failed;}
    stage="cold_rules_complete";
    if(rules.count!=3)goto failed;
    if(links.eth_mtu<p->link.mtu)p->link.mtu=(uint16_t)links.eth_mtu;
    for(unsigned i=0;i<p->link.destination_count;++i)if(!exchange(p,RTM_GETROUTE,RTM_NEWROUTE,AF_INET,
        p->link.destinations[i],false,decode_route,p->link.destinations[i],"cold_routes")){stage=NULL;goto failed;}
    if(drain(p,false,"cold_monitor_drain")!=NC_OK){stage=NULL;goto failed;}
    stage="cold_packet_socket";reason="syscall";
    p->link.packet_fd=p->ops.socket(user,AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(p->link.packet_fd<0)goto failed;
    struct sockaddr_ll packet={.sll_family=AF_PACKET,.sll_ifindex=(int)eth};
    stage="cold_packet_bind";
    if(p->ops.bind(user,p->link.packet_fd,(const struct sockaddr*)&packet,sizeof packet)<0)goto failed;
    *out=p;return NC_OK;
failed:;
    int saved=errno?errno:EPROTO;
    arm_diagnostic(p,stage,reason,NULL,0,NULL,0);
    nc_packet8_path_close(p);errno=saved;return NC_SYS;
}
static nc_status open_router(const nc_cidr *addresses,size_t address_count,const nc_netplan *plan,unsigned eth,
    const path_ops *ops,void *user,nc_packet8_path **out,const char **stage) {
    const char *ignored=NULL;if(!stage)stage=&ignored;*stage="arguments";
    if(!out){errno=EINVAL;return NC_INVALID;}*out=NULL;
    if(!addresses||!plan||!ops||!ops->socket||!ops->bind||!ops->getsockname||!ops->sendto||
        !ops->recvmsg||!ops->poll||!ops->close||!eth||eth>INT_MAX||!address_count||
        address_count>NC_PACKET8_DESTINATION_MAX||plan->router_gateway4.family!=4||
        !ip_unicast(plan->router_gateway4.addr)){errno=EINVAL;return NC_INVALID;}
    *stage="allocate";nc_packet8_path *p=calloc(1,sizeof *p);if(!p)return NC_NOMEM;
    p->query_fd=p->link.packet_fd=p->link.monitor_fd=-1;p->ops=*ops;p->user=user;
    p->router_mode=true;p->link.ifindex=eth;memcpy(p->gateway,plan->router_gateway4.addr,4);
    p->stage="destinations";
    for(size_t i=0;i<address_count;++i){const nc_cidr *a=&addresses[i];
        if(a->family==6)continue;
        if(a->family!=4||!ip_unicast(a->addr)){errno=EINVAL;goto failed;}
        for(unsigned j=0;j<p->link.destination_count;++j)
            if(!memcmp(a->addr,p->link.destinations[j],4)){errno=EINVAL;goto failed;}
        memcpy(p->link.destinations[p->link.destination_count++],a->addr,4);
    }
    if(!p->link.destination_count){errno=EAFNOSUPPORT;goto failed;}
    p->stage="monitor_socket";
    p->link.monitor_fd=p->ops.socket(user,AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(p->link.monitor_fd<0)goto failed;
    p->stage="monitor_bind";
    struct sockaddr_nl monitor={.nl_family=AF_NETLINK,.nl_groups=MONITOR_GROUPS};
    if(p->ops.bind(user,p->link.monitor_fd,(const struct sockaddr *)&monitor,sizeof monitor)<0)goto failed;
    p->stage="query_socket";
    p->query_fd=p->ops.socket(user,AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(p->query_fd<0)goto failed;
    p->stage="query_bind";struct sockaddr_nl query={.nl_family=AF_NETLINK};
    if(p->ops.bind(user,p->query_fd,(const struct sockaddr *)&query,sizeof query)<0)goto failed;
    p->stage="query_name";socklen_t length=sizeof query;
    if(p->ops.getsockname(user,p->query_fd,(struct sockaddr *)&query,&length)<0)goto failed;
    if(length!=sizeof query||query.nl_family!=AF_NETLINK||!query.nl_pid||query.nl_groups){errno=EPROTO;goto failed;}
    p->port=query.nl_pid;link_dump links={0};
    errno=0;
    if(!exchange(p,RTM_GETLINK,RTM_NEWLINK,AF_UNSPEC,NULL,true,decode_router_link,&links,"link"))goto failed;
    p->stage="link_missing";if(links.count!=1){errno=ENODEV;goto failed;}
    errno=0;
    if(!exchange(p,RTM_GETADDR,RTM_NEWADDR,AF_INET,NULL,true,decode_router_address,NULL,"addresses"))goto failed;
    for(unsigned i=0;i<p->link.destination_count;++i){
        errno=0;
        if(!exchange(p,RTM_GETROUTE,RTM_NEWROUTE,AF_INET,p->link.destinations[i],false,
            decode_route,p->link.destinations[i],"route"))goto failed;
    }
    p->stage="monitor_drain";
    if(drain(p,false,p->stage)!=NC_OK)goto failed;
    p->stage=plan->tun_packet_nohook ? "nohook_packet_socket" : "packet_socket";
    p->link.packet_fd=p->ops.socket(user,AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,plan->tun_packet_nohook ? 0 : htons(ETH_P_IP));
    if(p->link.packet_fd<0)goto failed;
    p->stage=plan->tun_packet_nohook ? "nohook_packet_bind" : "packet_bind";
    struct sockaddr_ll packet={.sll_family=AF_PACKET,.sll_protocol=plan->tun_packet_nohook ? 0 : htons(ETH_P_IP),.sll_ifindex=(int)eth};
    if(p->ops.bind(user,p->link.packet_fd,(const struct sockaddr *)&packet,sizeof packet)<0)goto failed;
#ifdef PACKET_QDISC_BYPASS
    if(p->ops.setsockopt){int one=1;int saved=errno;
        (void)p->ops.setsockopt(user,p->link.packet_fd,SOL_PACKET,PACKET_QDISC_BYPASS,&one,sizeof one);errno=saved;}
#endif
    p->stage="awaiting_handshake";*stage=p->stage;*out=p;return NC_OK;
failed:;
    int saved=errno?errno:EPROTO;*stage=p->stage;
    nc_packet8_path_close(p);errno=saved;return NC_SYS;
}
#ifdef NC_TESTING
static path_ops router_test_ops;
static void *router_test_user;
static bool router_test_enabled;
void nc_packet8_path_test_router_ops(const nc_packet8_path_test_ops *ops,void *user){
    router_test_ops=ops?*ops:(path_ops){0};router_test_user=user;router_test_enabled=ops!=NULL;
}
#endif
nc_status nc_packet8_path_open_router(const nc_settings *s,const nc_netplan *plan,unsigned eth,
    nc_packet8_path **out,const char **stage){
#ifdef NC_TESTING
    if(router_test_enabled)return open_router(s?s->addresses:NULL,s?s->address_count:0,plan,eth,&router_test_ops,router_test_user,out,stage);
#endif
    return open_router(s?s->addresses:NULL,s?s->address_count:0,plan,eth,&real_ops,NULL,out,stage);
}
nc_status nc_packet8_path_open_router_group(const nc_settings *const *settings,size_t count,
    const nc_netplan *plan,unsigned eth,nc_packet8_path **out,const char **stage){
    if(out)*out=NULL;
    if(stage)*stage="arguments";
    if(!out||!settings||count<2||count>NC_LINUX_MAX_TUNNELS){errno=EINVAL;return NC_INVALID;}
    nc_cidr addresses[NC_PACKET8_DESTINATION_MAX];size_t address_count=0;
    for(size_t i=0;i<count;++i){
        if(!settings[i]||!settings[i]->address_count||
            settings[i]->address_count>NC_PACKET8_DESTINATION_MAX - address_count){errno=EINVAL;return NC_INVALID;}
        memcpy(addresses+address_count,settings[i]->addresses,settings[i]->address_count*sizeof addresses[0]);
        address_count+=settings[i]->address_count;
    }
#ifdef NC_TESTING
    if(router_test_enabled)return open_router(addresses,address_count,plan,eth,&router_test_ops,router_test_user,out,stage);
#endif
    return open_router(addresses,address_count,plan,eth,&real_ops,NULL,out,stage);
}
const char *nc_packet8_path_stage(const nc_packet8_path *p){return p&&p->stage?p->stage:"unavailable";}
nc_status nc_packet8_path_open(const nc_settings *s,const nc_netplan *p,unsigned tun,
    unsigned eth,const char *name,nc_packet8_path **out){return open_path(s,p,tun,eth,name,&real_ops,NULL,out);}
nc_status nc_packet8_path_arm(nc_packet8_path *p) {
    if(!p||p->failed)return fail(p,EPROTO);
    if(p->ready)return drain(p,false,"recheck");
    p->stage="arm_monitor_predrain";
    if(drain(p,false,p->router_mode?p->stage:"predrain")!=NC_OK)return NC_SYS;
    neighbour_dump n={0};p->stage="neighbour";
    if(!exchange(p,RTM_GETNEIGH,RTM_NEWNEIGH,AF_INET,NULL,true,decode_neighbour,&n,
        p->router_mode?p->stage:"query"))return fail(p,p->router_mode&&errno?errno:EPROTO);
    if(!n.found){p->stage="neighbour_missing";arm_diagnostic(p,"missing_gateway","not_found",NULL,0,NULL,0);return fail(p,EPROTO);}
    if(p->router_mode)memcpy(p->link.gateway_mac,n.mac,6);
    p->stage="arm_monitor_postdrain";
    if(drain(p,true,p->router_mode?p->stage:"postdrain")!=NC_OK)return NC_SYS;
    memcpy(p->link.gateway_mac,n.mac,6);p->ready=true;p->stage="ready";return NC_OK;
}
nc_status nc_packet8_path_check(nc_packet8_path *p){return drain(p,false,"monitor");}
bool nc_packet8_path_ready(const nc_packet8_path *p){return p&&p->ready&&!p->failed;}
const nc_packet8_link *nc_packet8_path_link(const nc_packet8_path *p){return p?&p->link:NULL;}
size_t nc_packet8_path_memory_bytes(const nc_packet8_path *p){return p?sizeof *p:0;}
void nc_packet8_path_close(nc_packet8_path *p){
    if(!p)return;
    int saved=errno;
    if(p->link.packet_fd>=0)p->ops.close(p->user,p->link.packet_fd);
    if(p->query_fd>=0)p->ops.close(p->user,p->query_fd);
    if(p->link.monitor_fd>=0)p->ops.close(p->user,p->link.monitor_fd);
    memset(p,0,sizeof *p);free(p);errno=saved;
}
#ifdef NC_TESTING
int nc_packet8_path_test_ipv6_parse(nc_span bytes,unsigned eth,bool *pending,size_t *matching){
    if(!pending||!matching){errno=EINVAL;return -1;}
    ipv6_snapshot snapshot;int result=ipv6_parse_snapshot(bytes,eth,&snapshot);
    if(!result){*pending=snapshot.pending;*matching=snapshot.matching;}return result;
}
int nc_packet8_path_test_wait_ipv6(unsigned eth,const nc_packet8_ipv6_wait_ops *ops,void *user){
    return wait_ipv6(eth,ops,user);
}
nc_status nc_packet8_path_test_open(const nc_settings *s,const nc_netplan *p,unsigned tun,
    unsigned eth,const char *name,const nc_packet8_path_test_ops *ops,void *user,nc_packet8_path **out){
    return open_path(s,p,tun,eth,name,ops,user,out);
}
nc_status nc_packet8_path_test_open_router(const nc_settings *s,const nc_netplan *p,unsigned eth,
    const nc_packet8_path_test_ops *ops,void *user,nc_packet8_path **out,const char **stage){
    return open_router(s?s->addresses:NULL,s?s->address_count:0,p,eth,ops,user,out,stage);
}
#endif
