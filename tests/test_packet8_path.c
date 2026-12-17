#include "support.h"
#include "engine_support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include "../src/linux/packet8_path.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <limits.h>
#include <linux/fib_rules.h>
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#undef close

enum { MON=100, QUERY=101, PACKET=102, PORT=4242 };
static const uint8_t gw[4]={172,20,0,1},dst[4]={198,18,0,2};
static const uint8_t local_mac[6]={2,0,0,0,0,2},gw_mac[6]={2,0,0,0,0,1};
enum bad {
    GOOD,EXTRA_LINK,DOWN_LINK,BAD_MAC,LOW_MTU,BAD_HARDWARE,MISSING_TUN,
    BAD_ADDRESS_PREFIX,TOO_MANY_ADDRESSES,BAD_ADDRESS_INDEX,
    BAD_ROUTE_DEST,BAD_ROUTE_GATEWAY,BAD_ROUTE_OIF,BAD_ROUTE_TYPE,
    MULTIPATH_ROUTE,ENCAP_ROUTE,UNKNOWN_ROUTE,EXTRA_RULE,SELECTOR_RULE,
    REORDER_RULE,TRUNC_REPLY,BAD_SENDER,BAD_SEQUENCE,SHORT_MESSAGE,
    BAD_FORWARDING,BAD_RPF,BAD_PID,BAD_UID,MALFORMED_ATTR,DUMP_INTERRUPTED
};
typedef union { struct nlmsghdr align; uint8_t bytes[16384]; } blob;
typedef struct {
    enum bad bad;
    blob reply,events,post_events;
    size_t reply_len,event_len,post_event_len;
    uint16_t request;
    uint32_t seq,query_port;
    pid_t pid_value;
    unsigned live,sockets,closes,binds,queries,monitor_reads,neighbour_queries,proc_reads,ipv6_waits;
    bool monitor_bound,packet_bound,post_race,neighbour_read;
    unsigned neighbour_state;
    int socket_fail_at,read_error,monitor_bind_error,ipv6_wait_error;
    unsigned recv_flags,sender_groups,sender_pid,interrupts_left;
    unsigned flagged_link_attribute,link_attribute_flags,extra_link_attribute;
    unsigned extra_link_size;
    uint8_t extra_link_payload[8];
    unsigned additional_link_attribute;
    bool unknown_link_tail,extra_link_duplicate;
    bool known_nested_link_metadata,rule_suppress,rule_suppress_duplicate,rule_suppress_ifgroup;
    uint32_t rule_suppress_value;
    unsigned rule_suppress_size,rule_suppress_flags;
    unsigned dump_tun_family,post_tun_family;
    bool gateway_empty_lladdr,dump_tun_broadcast,post_tun_broadcast,loopback_down;
    bool router,nohook,missing_router_link,query_wait_once,post_gateway_loss;
    int bind_fail_fd,name_error,bypass_error,poll_result,poll_error;
    short poll_events;
    unsigned query_fail_type,bypass_calls,uid_reads,pid_reads,router_ifindex;
    bool route_echo;
    unsigned route_queries,route_bad_at;
    uint8_t query_destination[4],route_destinations[NC_PACKET8_DESTINATION_MAX][4];
} fixture;

static struct nlmsghdr *message(blob *b,size_t *used,unsigned type,size_t payload,
    unsigned flags,uint32_t seq,uint32_t port) {
    NC_ASSERT(*used+NLMSG_SPACE(payload)<=sizeof b->bytes);
    struct nlmsghdr *h=(void *)(b->bytes+*used);
    memset(h,0,NLMSG_SPACE(payload));h->nlmsg_len=NLMSG_LENGTH(payload);
    h->nlmsg_type=(uint16_t)type;h->nlmsg_flags=(uint16_t)flags;
    h->nlmsg_seq=seq;h->nlmsg_pid=port;*used+=NLMSG_ALIGN(h->nlmsg_len);return h;
}
static void attribute(blob *b,size_t *used,struct nlmsghdr *h,unsigned type,
    const void *data,size_t n) {
    size_t start=(size_t)((uint8_t *)h-b->bytes);
    NC_ASSERT(start+NLMSG_ALIGN(h->nlmsg_len)==*used);
    NC_ASSERT(*used+RTA_SPACE(n)<=sizeof b->bytes);
    struct rtattr *a=(void *)(b->bytes+*used);memset(a,0,RTA_SPACE(n));
    a->rta_type=(uint16_t)type;a->rta_len=(uint16_t)RTA_LENGTH(n);
    if(n)memcpy(RTA_DATA(a),data,n);
    h->nlmsg_len=(uint32_t)(NLMSG_ALIGN(h->nlmsg_len)+RTA_SPACE(n));
    *used=start+NLMSG_ALIGN(h->nlmsg_len);
}
static void finish(fixture *f) {
    struct nlmsghdr *h=message(&f->reply,&f->reply_len,NLMSG_DONE,sizeof(int),
        f->bad==DUMP_INTERRUPTED?NLM_F_DUMP_INTR:0,f->seq,f->query_port);
    int ok=0;memcpy(NLMSG_DATA(h),&ok,sizeof ok);
}
static void link_record(fixture *f,unsigned index,const char *name,unsigned hardware,
    unsigned flags,unsigned mtu,const uint8_t *mac) {
    struct nlmsghdr *h=message(&f->reply,&f->reply_len,RTM_NEWLINK,
        sizeof(struct ifinfomsg),NLM_F_MULTI,f->seq,f->query_port);
    struct ifinfomsg *m=NLMSG_DATA(h);m->ifi_family=AF_UNSPEC;m->ifi_index=(int)index;
    m->ifi_type=(unsigned short)hardware;m->ifi_flags=flags;
    if(f->extra_link_duplicate){
        NC_ASSERT(f->extra_link_attribute&&f->extra_link_size<=sizeof f->extra_link_payload);
        attribute(&f->reply,&f->reply_len,h,f->extra_link_attribute,f->extra_link_payload,f->extra_link_size);
    }
    attribute(&f->reply,&f->reply_len,h,IFLA_IFNAME|
        (f->flagged_link_attribute==IFLA_IFNAME?f->link_attribute_flags:0),name,strlen(name)+1);
    attribute(&f->reply,&f->reply_len,h,IFLA_MTU|
        (f->flagged_link_attribute==IFLA_MTU?f->link_attribute_flags:0),&mtu,sizeof mtu);
    if(mac)attribute(&f->reply,&f->reply_len,h,IFLA_ADDRESS|
        (f->flagged_link_attribute==IFLA_ADDRESS?f->link_attribute_flags:0),mac,6);
    if(f->flagged_link_attribute==IFLA_MASTER){uint32_t master=0;
        attribute(&f->reply,&f->reply_len,h,IFLA_MASTER|f->link_attribute_flags,&master,sizeof master);}
    if(f->known_nested_link_metadata){
        /* Actual kernel ABI: empty flagged DEVLINK_PORT/DPLL_PIN containers
         * observed as raw types32830/32833 even on loopback. AF_SPEC is also
         * an informational nested container defined by the same link UAPI. */
        NC_ASSERT((IFLA_DEVLINK_PORT|NLA_F_NESTED)==32830);
        NC_ASSERT((IFLA_DPLL_PIN|NLA_F_NESTED)==32833);
        attribute(&f->reply,&f->reply_len,h,IFLA_DEVLINK_PORT|NLA_F_NESTED,NULL,0);
        attribute(&f->reply,&f->reply_len,h,IFLA_DPLL_PIN|NLA_F_NESTED,NULL,0);
        attribute(&f->reply,&f->reply_len,h,IFLA_AF_SPEC|NLA_F_NESTED,NULL,0);
    }
    if(f->extra_link_attribute){
        NC_ASSERT(f->extra_link_size<=sizeof f->extra_link_payload);
        attribute(&f->reply,&f->reply_len,h,f->extra_link_attribute,f->extra_link_payload,f->extra_link_size);
    }
    if(f->additional_link_attribute){
        const uint8_t opaque[4]={0};
        attribute(&f->reply,&f->reply_len,h,f->additional_link_attribute,opaque,sizeof opaque);
    }
    if(f->unknown_link_tail){
        const uint8_t nonzero[4]={0x5a,0,0,0},zero[4]={0};
        attribute(&f->reply,&f->reply_len,h,200,nonzero,sizeof nonzero);
        attribute(&f->reply,&f->reply_len,h,201,zero,sizeof zero);
    }
}
static void address_record(fixture *f,unsigned index,const uint8_t address[4],unsigned prefix) {
    struct nlmsghdr *h=message(&f->reply,&f->reply_len,RTM_NEWADDR,
        sizeof(struct ifaddrmsg),NLM_F_MULTI,f->seq,f->query_port);
    struct ifaddrmsg *m=NLMSG_DATA(h);m->ifa_family=AF_INET;m->ifa_index=index;
    m->ifa_prefixlen=(uint8_t)prefix;m->ifa_scope=index==1?RT_SCOPE_HOST:RT_SCOPE_UNIVERSE;
    attribute(&f->reply,&f->reply_len,h,IFA_LOCAL,address,4);
    attribute(&f->reply,&f->reply_len,h,IFA_ADDRESS,address,4);
}
static void rule_record(fixture *f,unsigned table,unsigned priority,bool selector) {
    struct nlmsghdr *h=message(&f->reply,&f->reply_len,RTM_NEWRULE,
        sizeof(struct fib_rule_hdr),NLM_F_MULTI,f->seq,f->query_port);
    struct fib_rule_hdr *m=NLMSG_DATA(h);m->family=AF_INET;m->table=(uint8_t)table;
    m->action=FR_ACT_TO_TBL;m->flags=FIB_RULE_PERMANENT;
    attribute(&f->reply,&f->reply_len,h,FRA_PRIORITY,&priority,sizeof priority);
    /* Kernel metadata is allowed; this is not an RPDB selector. */
    uint8_t protocol=RTPROT_KERNEL;
    attribute(&f->reply,&f->reply_len,h,FRA_PROTOCOL,&protocol,sizeof protocol);
    if(selector){uint32_t mark=1;attribute(&f->reply,&f->reply_len,h,FRA_FWMARK,&mark,sizeof mark);}
    if(f->rule_suppress){
        uint8_t value[8]={0};memcpy(value,&f->rule_suppress_value,sizeof f->rule_suppress_value);
        NC_ASSERT(f->rule_suppress_size<=sizeof value);
        attribute(&f->reply,&f->reply_len,h,FRA_SUPPRESS_PREFIXLEN|f->rule_suppress_flags,
            value,f->rule_suppress_size);
        if(f->rule_suppress_duplicate)attribute(&f->reply,&f->reply_len,h,FRA_SUPPRESS_PREFIXLEN,value,4);
    }
    if(f->rule_suppress_ifgroup){uint32_t disabled=UINT32_MAX;
        attribute(&f->reply,&f->reply_len,h,FRA_SUPPRESS_IFGROUP,&disabled,sizeof disabled);}
}
static void neighbour_record(blob *b,size_t *len,uint32_t seq,uint32_t port,
    unsigned state,const uint8_t *mac,unsigned index,const uint8_t ip[4],unsigned flags) {
    struct nlmsghdr *h=message(b,len,RTM_NEWNEIGH,sizeof(struct ndmsg),flags,seq,port);
    struct ndmsg *m=NLMSG_DATA(h);m->ndm_family=AF_INET;m->ndm_ifindex=(int)index;
    m->ndm_state=(uint16_t)state;m->ndm_type=RTN_UNICAST;
    attribute(b,len,h,NDA_DST,ip,4);
    if(mac)attribute(b,len,h,NDA_LLADDR,mac,6);
}
/* Present length0 NDA_LLADDR differs from a missing attribute. Linux exports
 * dev->addr_len for valid NUD, including the certified ARPHRD_NONE own TUN. */
static struct nlmsghdr *noarp_record(blob *b,size_t *len,uint32_t seq,uint32_t port,
    unsigned family,unsigned index,unsigned state,unsigned mac_size,unsigned mac_type,
    bool gateway,unsigned message_flags) {
    struct nlmsghdr *h=message(b,len,RTM_NEWNEIGH,sizeof(struct ndmsg),message_flags,seq,port);
    struct ndmsg *m=NLMSG_DATA(h);m->ndm_family=(uint8_t)family;m->ndm_ifindex=(int)index;
    m->ndm_state=(uint16_t)state;m->ndm_type=RTN_UNICAST;
    const uint8_t ip[16]={0xfd,0x23,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const uint8_t ip4[4]={10,23,45,1};
    attribute(b,len,h,NDA_DST,family==AF_INET?(gateway?gw:ip4):ip,family==AF_INET?4:16);
    uint8_t mac[8]={0};NC_ASSERT(mac_size<=sizeof mac);attribute(b,len,h,mac_type,mac,mac_size);
    return h;
}
/* Exact B6 kernel record shape: AF_INET own TUN NOARP/BROADCAST,
 * DST4, present empty LLADDR, PROBES4, CACHEINFO16 -> nlmsg_len68. */
static struct nlmsghdr *broadcast_noarp_record(blob *b,size_t *len,uint32_t seq,uint32_t port,
    unsigned family,unsigned index,unsigned state,unsigned nd_flags,unsigned message_flags) {
    struct nlmsghdr *h=noarp_record(b,len,seq,port,family,index,state,0,NDA_LLADDR,false,message_flags);
    struct ndmsg *m=NLMSG_DATA(h);m->ndm_type=RTN_BROADCAST;m->ndm_flags=(uint8_t)nd_flags;
    uint32_t probes=0;struct nda_cacheinfo cache={0};
    attribute(b,len,h,NDA_PROBES,&probes,sizeof probes);
    attribute(b,len,h,NDA_CACHEINFO,&cache,sizeof cache);
    NC_ASSERT(h->nlmsg_len==(family==AF_INET?68u:80u));
    return h;
}
static void route_reply(fixture *f) {
    struct nlmsghdr *h=message(&f->reply,&f->reply_len,RTM_NEWROUTE,
        sizeof(struct rtmsg),0,f->seq,f->query_port);
    struct rtmsg *m=NLMSG_DATA(h);m->rtm_family=AF_INET;m->rtm_dst_len=32;
    m->rtm_table=RT_TABLE_MAIN;m->rtm_protocol=RTPROT_STATIC;
    m->rtm_scope=RT_SCOPE_UNIVERSE;m->rtm_type=f->bad==BAD_ROUTE_TYPE?RTN_LOCAL:RTN_UNICAST;
    uint8_t destination[4];memcpy(destination,f->route_echo?f->query_destination:dst,4);if(f->bad==BAD_ROUTE_DEST)destination[3]++;
    uint8_t gateway[4];memcpy(gateway,gw,4);if(f->bad==BAD_ROUTE_GATEWAY||
        (f->route_bad_at&&f->route_bad_at==f->route_queries))gateway[3]++;
    unsigned oif=f->bad==BAD_ROUTE_OIF?7:f->router_ifindex;
    attribute(&f->reply,&f->reply_len,h,RTA_DST,destination,4);
    attribute(&f->reply,&f->reply_len,h,RTA_GATEWAY,gateway,4);
    attribute(&f->reply,&f->reply_len,h,RTA_OIF,&oif,sizeof oif);
    if(f->bad==MULTIPATH_ROUTE){struct rtnexthop nh={.rtnh_len=sizeof nh,.rtnh_ifindex=5};
        attribute(&f->reply,&f->reply_len,h,RTA_MULTIPATH,&nh,sizeof nh);}
    if(f->bad==ENCAP_ROUTE){uint16_t type=1;attribute(&f->reply,&f->reply_len,h,RTA_ENCAP_TYPE,&type,2);}
    if(f->bad==UNKNOWN_ROUTE){uint32_t x=0;attribute(&f->reply,&f->reply_len,h,0x3fff,&x,4);}
}
static int fake_socket(void *user,int domain,int type,int protocol) {
    fixture *f=user;++f->sockets;
    NC_ASSERT(f->router?f->ipv6_waits==0:f->ipv6_waits==1);
    NC_ASSERT((type&(SOCK_NONBLOCK|SOCK_CLOEXEC))==(SOCK_NONBLOCK|SOCK_CLOEXEC));
    if(f->socket_fail_at==(int)f->sockets){errno=EMFILE;return -1;}
    int fd;
    if(domain==AF_PACKET){NC_ASSERT(protocol==(f->router&&!f->nohook?htons(ETH_P_IP):0));fd=PACKET;}
    else{NC_ASSERT(domain==AF_NETLINK&&protocol==NETLINK_ROUTE);fd=f->sockets==1?MON:QUERY;}
    ++f->live;return fd;
}
static int fake_bind(void *user,int fd,const struct sockaddr *sa,socklen_t n) {
    fixture *f=user;++f->binds;
    if(f->bind_fail_fd==fd){errno=EACCES;return -1;}
    if(fd==MON){NC_ASSERT(n==sizeof(struct sockaddr_nl));const struct sockaddr_nl *nl=(const void*)sa;
        NC_ASSERT(nl->nl_family==AF_NETLINK&&(nl->nl_groups&RTMGRP_LINK)&&
            (nl->nl_groups&RTMGRP_NEIGH)&&(nl->nl_groups&RTMGRP_IPV4_RULE));
        if(f->monitor_bind_error){errno=f->monitor_bind_error;return -1;}
        f->monitor_bound=true;}
    else if(fd==PACKET){NC_ASSERT(n==sizeof(struct sockaddr_ll));const struct sockaddr_ll *ll=(const void*)sa;
        NC_ASSERT(ll->sll_family==AF_PACKET&&ll->sll_protocol==(f->router&&!f->nohook?htons(ETH_P_IP):0)&&ll->sll_ifindex==(int)f->router_ifindex);f->packet_bound=true;}
    else NC_ASSERT(fd==QUERY&&n==sizeof(struct sockaddr_nl));
    return 0;
}
static int fake_getsockname(void *user,int fd,struct sockaddr *sa,socklen_t *n) {
    fixture *f=user;NC_ASSERT(fd==QUERY&&*n>=sizeof(struct sockaddr_nl));
    if(f->name_error){errno=f->name_error;return -1;}
    struct sockaddr_nl nl={.nl_family=AF_NETLINK,.nl_pid=f->query_port};memcpy(sa,&nl,sizeof nl);*n=sizeof nl;return 0;
}
static ssize_t fake_sendto(void *user,int fd,const void *bytes,size_t n,int flags,
    const struct sockaddr *sa,socklen_t namelen) {
    fixture *f=user;(void)flags;NC_ASSERT(f->monitor_bound&&fd==QUERY&&n>=NLMSG_HDRLEN);
    NC_ASSERT(namelen==sizeof(struct sockaddr_nl)&&((const struct sockaddr_nl*)(const void*)sa)->nl_pid==0);
    const struct nlmsghdr *h=bytes;NC_ASSERT(h->nlmsg_flags&NLM_F_REQUEST);
    ++f->queries;f->request=h->nlmsg_type;f->seq=h->nlmsg_seq;f->reply_len=0;
    if(f->request==RTM_GETLINK){
        link_record(f,1,"lo",ARPHRD_LOOPBACK,IFF_LOOPBACK|(f->loopback_down?0:IFF_UP),65536,NULL);
        uint8_t mac[6];memcpy(mac,local_mac,6);if(f->bad==BAD_MAC)mac[0]=1;
        if(!f->missing_router_link)link_record(f,f->router_ifindex,"eth0",f->bad==BAD_HARDWARE?ARPHRD_LOOPBACK:ARPHRD_ETHER,
            f->bad==DOWN_LINK?0:IFF_UP,f->bad==LOW_MTU?511:1500,mac);
        if(f->bad!=MISSING_TUN)link_record(f,7,"ncawg0",ARPHRD_NONE,IFF_UP|IFF_POINTOPOINT,1420,NULL);
        if(f->bad==EXTRA_LINK)link_record(f,9,"other0",ARPHRD_ETHER,IFF_UP,1500,local_mac);
        finish(f);
    }else if(f->request==RTM_GETADDR){
        const uint8_t loop[4]={127,0,0,1},eth[4]={172,20,0,2};address_record(f,1,loop,8);
        address_record(f,f->bad==BAD_ADDRESS_INDEX?9:f->router_ifindex,eth,f->bad==BAD_ADDRESS_PREFIX?33:24);
        if(f->bad==TOO_MANY_ADDRESSES)for(unsigned i=0;i<15;++i){uint8_t ip[4]={172,20,0,(uint8_t)(3+i)};address_record(f,5,ip,24);}
        finish(f);
    }else if(f->request==RTM_GETRULE){
        rule_record(f,RT_TABLE_LOCAL,f->bad==REORDER_RULE?4:1,false);
        rule_record(f,RT_TABLE_MAIN,2,f->bad==SELECTOR_RULE);rule_record(f,RT_TABLE_DEFAULT,3,false);
        if(f->bad==EXTRA_RULE)rule_record(f,RT_TABLE_MAIN,4,false);
        finish(f);
    }else if(f->request==RTM_GETROUTE){
        if(f->route_echo){
            const uint8_t *cursor=(const uint8_t *)bytes+NLMSG_LENGTH(sizeof(struct rtmsg));
            size_t left=h->nlmsg_len-NLMSG_LENGTH(sizeof(struct rtmsg));unsigned found=0;
            while(left){
                NC_ASSERT(left>=sizeof(struct rtattr));const struct rtattr *a=(const void *)cursor;
                NC_ASSERT(a->rta_len>=sizeof *a&&a->rta_len<=left&&RTA_ALIGN(a->rta_len)<=left);
                if(a->rta_type==RTA_DST){NC_ASSERT(RTA_PAYLOAD(a)==4);memcpy(f->query_destination,RTA_DATA(a),4);++found;}
                left-=RTA_ALIGN(a->rta_len);cursor+=RTA_ALIGN(a->rta_len);
            }
            NC_ASSERT(found==1&&f->route_queries<NC_PACKET8_DESTINATION_MAX);
            memcpy(f->route_destinations[f->route_queries++],f->query_destination,4);
        }
        route_reply(f);
    }
    else if(f->request==RTM_GETNEIGH){++f->neighbour_queries;
        if(f->dump_tun_broadcast)broadcast_noarp_record(&f->reply,&f->reply_len,f->seq,f->query_port,
            AF_INET,7,NUD_NOARP,0,NLM_F_MULTI);
        else if(f->dump_tun_family)noarp_record(&f->reply,&f->reply_len,f->seq,f->query_port,
            f->dump_tun_family,7,NUD_NOARP,0,NDA_LLADDR,false,NLM_F_MULTI);
        if(f->gateway_empty_lladdr)noarp_record(&f->reply,&f->reply_len,f->seq,f->query_port,
            AF_INET,5,f->neighbour_state,0,NDA_LLADDR,true,NLM_F_MULTI);
        else neighbour_record(&f->reply,&f->reply_len,f->seq,f->query_port,f->neighbour_state,
            f->neighbour_state==NUD_INCOMPLETE?NULL:gw_mac,f->router_ifindex,gw,NLM_F_MULTI);
        finish(f);}
    else NC_ASSERT(false);
    if(f->router&&f->bad==MALFORMED_ATTR&&f->request==RTM_GETLINK){
        size_t at=0;
        while(at<f->reply_len){struct nlmsghdr *r=(void *)(f->reply.bytes+at);
            if(r->nlmsg_type==RTM_NEWLINK&&((struct ifinfomsg *)NLMSG_DATA(r))->ifi_index==5){
                struct rtattr *a=(void *)((uint8_t *)r+NLMSG_LENGTH(sizeof(struct ifinfomsg)));a->rta_len=3;break;}
            at+=NLMSG_ALIGN(r->nlmsg_len);
        }
    }
    if(f->bad==BAD_SEQUENCE)((struct nlmsghdr*)(void*)f->reply.bytes)->nlmsg_seq++;
    if(f->bad==SHORT_MESSAGE)((struct nlmsghdr*)(void*)f->reply.bytes)->nlmsg_len=3;
    if(f->bad==MALFORMED_ATTR&&f->request==RTM_GETLINK){struct nlmsghdr *m=(void*)f->reply.bytes;
        struct rtattr *a=(void*)(f->reply.bytes+NLMSG_LENGTH(sizeof(struct ifinfomsg)));a->rta_len=3;(void)m;}
    return (ssize_t)n;
}
static ssize_t deliver(fixture *f,struct msghdr *m,const blob *b,size_t n,bool query) {
    NC_ASSERT(m->msg_iovlen==1&&m->msg_iov[0].iov_len>=n&&m->msg_namelen>=sizeof(struct sockaddr_nl));
    memcpy(m->msg_iov[0].iov_base,b->bytes,n);
    struct sockaddr_nl from={.nl_family=AF_NETLINK,.nl_pid=query?(f->bad==BAD_SENDER?77u:0u):f->sender_pid,
        .nl_groups=query?0:f->sender_groups};
    memcpy(m->msg_name,&from,sizeof from);m->msg_namelen=sizeof from;
    m->msg_flags=(int)(f->recv_flags|(query&&f->bad==TRUNC_REPLY?MSG_TRUNC:0));return (ssize_t)n;
}
static ssize_t fake_recvmsg(void *user,int fd,struct msghdr *m,int flags) {
    fixture *f=user;NC_ASSERT(flags&MSG_DONTWAIT);
    if(fd==MON){++f->monitor_reads;
        if(f->interrupts_left){--f->interrupts_left;errno=EINTR;return -1;}
        if(f->read_error){errno=f->read_error;f->read_error=0;return -1;}
        if(f->post_event_len&&f->neighbour_read){
            NC_ASSERT(!f->event_len);f->events=f->post_events;
            f->event_len=f->post_event_len;f->post_event_len=0;
        }
        if(f->post_race&&f->neighbour_read){f->post_race=false;
            neighbour_record(&f->events,&f->event_len,0,0,NUD_REACHABLE,gw_mac,5,gw,0);}
        if(f->post_gateway_loss&&f->neighbour_read){f->post_gateway_loss=false;
            neighbour_record(&f->events,&f->event_len,0,0,NUD_REACHABLE,gw_mac,f->router_ifindex,gw,0);
            ((struct nlmsghdr *)(void *)f->events.bytes)->nlmsg_type=RTM_DELNEIGH;
        }
        if(f->post_tun_broadcast&&f->neighbour_read){
            broadcast_noarp_record(&f->events,&f->event_len,0,0,AF_INET,7,NUD_NOARP,0,0);
            f->post_tun_broadcast=false;
        }
        if(f->post_tun_family&&f->neighbour_read){
            noarp_record(&f->events,&f->event_len,0,0,f->post_tun_family,7,NUD_NOARP,0,NDA_LLADDR,false,0);
            f->post_tun_family=0;
        }
        if(!f->event_len){errno=EAGAIN;return -1;}
        size_t n=f->event_len;f->event_len=0;return deliver(f,m,&f->events,n,false);
    }
    NC_ASSERT(fd==QUERY);
    if(f->query_wait_once){f->query_wait_once=false;errno=EAGAIN;return -1;}
    if(f->query_fail_type==f->request){errno=EIO;return -1;}
    if(!f->reply_len){errno=EAGAIN;return -1;}
    size_t n=f->reply_len;f->reply_len=0;
    if(f->request==RTM_GETNEIGH)f->neighbour_read=true;
    return deliver(f,m,&f->reply,n,true);
}
static int fake_poll(void *user,struct pollfd *p,nfds_t n,int timeout) {
    fixture *f=user;NC_ASSERT(n==1&&timeout>=0&&timeout<=1000);p[0].revents=f->poll_events;
    if(f->poll_result<0)errno=f->poll_error;
    return f->poll_result;
}
static int fake_close(void *user,int fd) {
    fixture *f=user;NC_ASSERT((fd==MON||fd==QUERY||fd==PACKET)&&f->live);--f->live;++f->closes;return 0;
}
static int fake_proc(void *user,const char *path,unsigned *out) {
    fixture *f=user;++f->proc_reads;bool rpf=strstr(path,"rp_filter")!=NULL;
    NC_ASSERT(rpf||strstr(path,"forwarding")||strstr(path,"ip_forward"));
    *out=rpf?0:1;if((rpf&&f->bad==BAD_RPF)||(!rpf&&f->bad==BAD_FORWARDING))*out=rpf?1:0;return 0;
}
static pid_t fake_pid(void *user){fixture *f=user;++f->pid_reads;return f->bad==BAD_PID?0:f->pid_value;}
static uid_t fake_uid(void *user){fixture *f=user;++f->uid_reads;return f->bad==BAD_UID?1:0;}
static int fake_wait_ipv6(void *user,unsigned eth) {
    fixture *f=user;NC_ASSERT(eth==5&&!f->sockets&&!f->live&&!f->monitor_bound);
    ++f->ipv6_waits;
    if(f->ipv6_wait_error){errno=f->ipv6_wait_error;return -1;}
    return 0;
}
static int fake_setsockopt(void *user,int fd,int level,int option,const void *value,socklen_t n) {
    fixture *f=user;NC_ASSERT(f->router&&fd==PACKET&&level==SOL_PACKET&&option==PACKET_QDISC_BYPASS);
    NC_ASSERT(n==sizeof(int)&&*(const int *)value==1);++f->bypass_calls;
    if(f->bypass_error){errno=f->bypass_error;return -1;}return 0;
}
static const nc_packet8_path_test_ops ops={fake_socket,fake_bind,fake_getsockname,
    fake_sendto,fake_recvmsg,fake_poll,fake_close,fake_proc,fake_pid,fake_uid,fake_wait_ipv6,fake_setsockopt};
static void setup(fixture *f) {memset(f,0,sizeof *f);f->neighbour_state=NUD_REACHABLE;
    f->pid_value=1;f->query_port=PORT;f->router_ifindex=5;f->poll_result=1;f->poll_events=POLLIN;f->rule_suppress_value=UINT32_MAX;f->rule_suppress_size=4;}
static nc_status open_fixture(fixture *f,nc_packet8_path **out) {
    nc_settings s={0};nc_netplan p={0};s.mtu=1420;s.address_count=1;
    s.addresses[0].family=4;s.addresses[0].prefix=24;memcpy(s.addresses[0].addr,dst,4);
    p.router_gateway4.family=4;memcpy(p.router_gateway4.addr,gw,4);
    return nc_packet8_path_test_open(&s,&p,7,5,"ncawg0",&ops,f,out);
}
static nc_status open_router_fixture(fixture *f,nc_packet8_path **out,const char **stage) {
    nc_settings s={0};nc_netplan plan={0};s.mtu=1420;s.address_count=1;
    s.addresses[0].family=4;s.addresses[0].prefix=24;memcpy(s.addresses[0].addr,dst,4);
    plan.router_gateway4.family=4;memcpy(plan.router_gateway4.addr,gw,4);f->router=true;
    return nc_packet8_path_test_open_router(&s,&plan,f->router_ifindex,&ops,f,out,stage);
}
static nc_packet8_path *router_opened(fixture *f) {
    nc_packet8_path *p=NULL;const char *stage=NULL;
    NC_ASSERT(open_router_fixture(f,&p,&stage)==NC_OK&&p&&stage&&!strcmp(stage,"awaiting_handshake"));return p;
}
static nc_packet8_path *opened(fixture *f) {
    nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(f,&p)==NC_OK&&p);return p;
}
static void cold_snapshot(void) {
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);
    const nc_packet8_link *l=nc_packet8_path_link(p);
    NC_ASSERT(l&&l->packet_fd==PACKET&&l->monitor_fd==MON&&l->ifindex==5&&l->mtu==1420);
    NC_ASSERT(!memcmp(l->source_mac,local_mac,6)&&l->prefix_count==2&&l->destination_count==1);
    NC_ASSERT(l->prefixes[1].prefix==24&&!memcmp(l->destinations[0],dst,4));
    NC_ASSERT(!nc_packet8_path_ready(p)&&f.monitor_bound&&f.packet_bound&&f.queries>=4);
    NC_ASSERT(nc_packet8_path_memory_bytes(p)>=sizeof *l&&nc_packet8_path_memory_bytes(NULL)==0);
    nc_packet8_path_close(p);NC_ASSERT(!f.live&&f.closes==f.sockets);
}
/* Break caught: cold monitor-bind failures lose their syscall boundary or errno. */
static void cold_monitor_bind_diagnostic(void) {
    fixture f;setup(&f);f.monitor_bind_error=ENOPROTOOPT;nc_packet8_path *p=NULL;
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
    NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
    errno=0;nc_status status=open_fixture(&f,&p);int error=errno;
    NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
    NC_ASSERT(status==NC_SYS&&!p&&error==ENOPROTOOPT);
    NC_ASSERT(!f.live&&f.sockets==1&&f.binds==1&&f.closes==1&&!f.queries&&!f.monitor_reads);
    NC_ASSERT(fseek(capture,0,SEEK_SET)==0);char text[1024];size_t n=fread(text,1,sizeof text-1,capture);
    NC_ASSERT(!ferror(capture)&&n<sizeof text-1&&fclose(capture)==0);text[n]=0;
    NC_ASSERT(strstr(text,"packet8_path_arm phase=cold_monitor_bind reason=syscall ")==text);
    char expected[48];NC_ASSERT(snprintf(expected,sizeof expected,"errno=%d ",ENOPROTOOPT)>0);
    NC_ASSERT(strstr(text,expected)&&strchr(text,'\n')&&strchr(text,'\n')[1]==0);
}
static void capture_cold_link_rejection(fixture *f,char *text,size_t capacity) {
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
    NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
    nc_packet8_path *p=NULL;errno=ENOPROTOOPT;nc_status status=open_fixture(f,&p);int error=errno;
    NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
    NC_ASSERT(status==NC_SYS&&!p&&error==ENOPROTOOPT&&!f->live);
    NC_ASSERT(f->sockets==2&&f->binds==2&&f->closes==2&&f->queries==1&&!f->monitor_reads&&!f->proc_reads);
    NC_ASSERT(fseek(capture,0,SEEK_SET)==0);size_t n=fread(text,1,capacity-1,capture);
    NC_ASSERT(!ferror(capture)&&n<capacity-1&&fclose(capture)==0);text[n]=0;
}
/* Break caught: a down loopback is collapsed into the generic decoder reason. */
static void cold_link_loopback_down_diagnostic(void) {
    fixture f;setup(&f);f.loopback_down=true;char text[2048];
    capture_cold_link_rejection(&f,text,sizeof text);
    NC_ASSERT(strstr(text,"packet8_path_arm phase=cold_link_details reason=loopback_down ")==text);
}
/* Break caught: rejected attribute flags lose their exact raw UAPI type. */
static void cold_link_attribute_type_diagnostic(void) {
    fixture f;setup(&f);f.flagged_link_attribute=IFLA_MTU;f.link_attribute_flags=NLA_F_NESTED;
    char text[2048];capture_cold_link_rejection(&f,text,sizeof text);
    NC_ASSERT(strstr(text,"packet8_path_arm phase=cold_link_details reason=attr_nested_type_32772 ")==text);
}
/* Synthetic shape only: no vendor-ID mapping or acceptance claim is assumed. */
static void cold_link_unknown_attribute_size_diagnostic(void) {
    fixture f;setup(&f);f.extra_link_attribute=203;f.extra_link_size=4;char text[2048];
    capture_cold_link_rejection(&f,text,sizeof text);
    NC_ASSERT(strstr(text,"packet8_path_arm phase=cold_link_details reason=attr_unknown_type_203_size_4_zero_1_if_1_role_loopback ")==text);
}
/* Break caught: diagnostic inspection stops at the first rejected unknown TLV. */
static void cold_link_unknown_attributes_all_diagnostic(void) {
    fixture f;setup(&f);f.extra_link_attribute=203;f.extra_link_size=4;f.unknown_link_tail=true;
    char text[8192];capture_cold_link_rejection(&f,text,sizeof text);
    const char *a=strstr(text,"reason=attr_unknown_type_203_size_4_zero_1_if_1_role_loopback ");
    const char *b=strstr(text,"reason=attr_unknown_type_200_size_4_zero_0_if_1_role_loopback ");
    const char *c=strstr(text,"reason=attr_unknown_type_201_size_4_zero_1_if_1_role_loopback ");
    NC_ASSERT(a&&b&&c&&a<b&&b<c);
}
/* Break caught: inspection stops after the first invalid link or opens despite it. */
static void cold_link_unknown_all_records_stay_rejected(void) {
    fixture f;setup(&f);f.extra_link_attribute=203;f.extra_link_size=4;
    char text[4096];capture_cold_link_rejection(&f,text,sizeof text);
    const char *lo=strstr(text,"reason=attr_unknown_type_203_size_4_zero_1_if_1_role_loopback ");
    const char *eth=strstr(text,"reason=attr_unknown_type_203_size_4_zero_1_if_5_role_ethernet ");
    const char *tun=strstr(text,"reason=attr_unknown_type_203_size_4_zero_1_if_7_role_tun ");
    NC_ASSERT(lo&&eth&&tun&&lo<eth&&eth<tun);
}
/* Dedicated LAB contract only: payload is opaque, with no PRIV_FLAGS mapping.
 * The same singleton is present independently on lo, Ethernet and own TUN. */
static void opaque202_absent_or_singleton_certifies_and_arms(void) {
    const uint32_t payloads[]={0,UINT32_MAX,UINT32_C(0x13579bdf),UINT32_C(0x80000000)};
    for(unsigned variant=0;variant<=sizeof payloads/sizeof payloads[0];++variant){
        fixture f;setup(&f);
        if(variant){f.extra_link_attribute=202;f.extra_link_size=4;memcpy(f.extra_link_payload,&payloads[variant-1],4);}
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
        nc_packet8_path *p=NULL;nc_status status=open_fixture(&f,&p),armed=NC_INVALID;bool certified=false,ready=false;
        if(status==NC_OK&&p){
            const nc_packet8_link *link=nc_packet8_path_link(p);
            certified=link&&link->ifindex==5&&link->mtu==1420&&link->prefix_count==2&&
                link->destination_count==1&&!memcmp(link->source_mac,local_mac,6);
            armed=nc_packet8_path_arm(p);ready=nc_packet8_path_ready(p);
        }
        nc_packet8_path_close(p);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
        NC_ASSERT(status==NC_OK&&certified&&armed==NC_OK&&ready);
        NC_ASSERT(!f.live&&f.sockets==3&&f.closes==3&&f.queries==5&&f.packet_bound);
        NC_ASSERT(fseek(capture,0,SEEK_END)==0&&ftell(capture)==0&&fclose(capture)==0);
    }
}
static void opaque202_wrong_shape_and_neighbor_ids_rejected(void) {
    const unsigned sizes[]={0,1,2,3,5,8};
    for(unsigned i=0;i<sizeof sizes/sizeof sizes[0];++i){
        fixture f;setup(&f);f.extra_link_attribute=202;f.extra_link_size=sizes[i];
        nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    const unsigned flags[]={NLA_F_NESTED,NLA_F_NET_BYTEORDER,NLA_F_NESTED|NLA_F_NET_BYTEORDER};
    for(unsigned i=0;i<sizeof flags/sizeof flags[0];++i){
        fixture f;setup(&f);f.extra_link_attribute=202|flags[i];f.extra_link_size=4;
        nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    /* Two202 TLVs separated by the existing IFNAME/MTU/MAC attributes. */
    fixture f;setup(&f);f.extra_link_attribute=202;f.extra_link_size=4;f.extra_link_duplicate=true;
    nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    const unsigned neighbors[]={201,203,IFLA_MAX+1u};
    for(unsigned i=0;i<sizeof neighbors/sizeof neighbors[0];++i){
        setup(&f);f.extra_link_attribute=202;f.extra_link_size=4;f.additional_link_attribute=neighbors[i];p=NULL;
        NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
}
static void opaque202_preserves_critical_rejections(void) {
    for(enum bad b=EXTRA_LINK;b<=DUMP_INTERRUPTED;b=(enum bad)(b+1)){
        fixture f;setup(&f);f.bad=b;f.extra_link_attribute=202;f.extra_link_size=4;
        nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    const unsigned critical[]={IFLA_IFNAME,IFLA_MTU,IFLA_ADDRESS,IFLA_MASTER};
    const unsigned flags[]={NLA_F_NESTED,NLA_F_NET_BYTEORDER,NLA_F_NESTED|NLA_F_NET_BYTEORDER};
    for(unsigned i=0;i<sizeof critical/sizeof critical[0];++i){
        for(unsigned j=0;j<sizeof flags/sizeof flags[0];++j){
            fixture f;setup(&f);f.extra_link_attribute=202;f.extra_link_size=4;
            f.flagged_link_attribute=critical[i];f.link_attribute_flags=flags[j];
            nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
        }
    }
    fixture f;setup(&f);f.loopback_down=true;f.extra_link_attribute=202;f.extra_link_size=4;
    nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
}
static void known_nested_link_metadata(void) {
    fixture f;setup(&f);f.known_nested_link_metadata=true;
    nc_packet8_path *p=opened(&f);
    const nc_packet8_link *link=nc_packet8_path_link(p);
    NC_ASSERT(link&&link->ifindex==5&&link->mtu==1420&&!memcmp(link->source_mac,local_mac,6));
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void link_attribute_flags_rejected(void) {
    const unsigned critical[]={IFLA_IFNAME,IFLA_MTU,IFLA_ADDRESS,IFLA_MASTER};
    const unsigned flags[]={NLA_F_NESTED,NLA_F_NET_BYTEORDER,NLA_F_NESTED|NLA_F_NET_BYTEORDER};
    for(unsigned i=0;i<sizeof critical/sizeof critical[0];++i){
        for(unsigned j=0;j<sizeof flags/sizeof flags[0];++j){
            fixture f;setup(&f);f.flagged_link_attribute=critical[i];f.link_attribute_flags=flags[j];
            nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
        }
    }
    const unsigned extra[]={IFLA_DEVLINK_PORT|NLA_F_NET_BYTEORDER,
        IFLA_DEVLINK_PORT|NLA_F_NET_BYTEORDER|NLA_F_NESTED,
        IFLA_DPLL_PIN|NLA_F_NET_BYTEORDER,IFLA_AF_SPEC|NLA_F_NET_BYTEORDER,
        (IFLA_MAX+1u)|NLA_F_NESTED,(IFLA_MAX+1u)|NLA_F_NET_BYTEORDER,IFLA_MAX+1u};
    for(unsigned i=0;i<sizeof extra/sizeof extra[0];++i){
        fixture f;setup(&f);f.extra_link_attribute=extra[i];nc_packet8_path *p=NULL;
        NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
}
static void default_rule_disabled_suppression(void) {
    fixture f;setup(&f);f.rule_suppress=true;
    nc_packet8_path *p=opened(&f);
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void rule_suppression_metadata_rejected(void) {
    const uint32_t values[]={0,1,32,33,UINT32_MAX-1,INT32_MAX,UINT32_C(2147483648)};
    for(unsigned i=0;i<sizeof values/sizeof values[0];++i){
        fixture f;setup(&f);f.rule_suppress=true;f.rule_suppress_value=values[i];
        nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    const unsigned sizes[]={0,1,3,8};
    for(unsigned i=0;i<sizeof sizes/sizeof sizes[0];++i){
        fixture f;setup(&f);f.rule_suppress=true;f.rule_suppress_size=sizes[i];
        nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    const unsigned flags[]={NLA_F_NESTED,NLA_F_NET_BYTEORDER,NLA_F_NESTED|NLA_F_NET_BYTEORDER};
    for(unsigned i=0;i<sizeof flags/sizeof flags[0];++i){
        fixture f;setup(&f);f.rule_suppress=true;f.rule_suppress_flags=flags[i];
        nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    fixture f;setup(&f);f.rule_suppress=true;f.rule_suppress_duplicate=true;
    nc_packet8_path *p=NULL;NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    setup(&f);f.rule_suppress_ifgroup=true;p=NULL;
    NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
}
static void trusted_measurement_child(void) {
    fixture f;setup(&f);f.pid_value=42;f.query_port=42;
    nc_packet8_path *p=opened(&f);
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
    const pid_t invalid[]={0,-1};
    for(unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i){
        setup(&f);f.pid_value=invalid[i];p=NULL;
        NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
    setup(&f);f.pid_value=42;f.bad=BAD_UID;p=NULL;
    NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
}
static void cold_reject(void) {
    for(enum bad b=EXTRA_LINK;b<=DUMP_INTERRUPTED;b=(enum bad)(b+1)) {
        fixture f;setup(&f);f.bad=b;nc_packet8_path *p=NULL;
        NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live);
    }
}
static void owned_fd_cleanup(void) {
    for(int i=1;i<=3;++i){fixture f;setup(&f);f.socket_fail_at=i;nc_packet8_path *p=NULL;
        NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&!p&&!f.live&&f.sockets==(unsigned)i);}
}
static void own_tun_ipv4_broadcast_noarp(void) {
    for(unsigned phase=0;phase<4;++phase){
        fixture f;setup(&f);nc_packet8_path *p=opened(&f);
        if(phase==0){
            broadcast_noarp_record(&f.events,&f.event_len,0,0,AF_INET,7,NUD_NOARP,0,0);
            NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&!nc_packet8_path_ready(p));
        }
        if(phase==1)f.dump_tun_broadcast=true;
        if(phase==2)f.post_tun_broadcast=true;
        NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
        if(phase==3){
            broadcast_noarp_record(&f.events,&f.event_len,0,0,AF_INET,7,NUD_NOARP,0,0);
            NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&nc_packet8_path_ready(p));
        }
        NC_ASSERT(!memcmp(nc_packet8_path_link(p)->gateway_mac,gw_mac,6));
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static void own_tun_broadcast_bad_metadata(void) {
    for(unsigned ready=0;ready<2;++ready){
        for(unsigned variant=0;variant<10;++variant){
            fixture f;setup(&f);nc_packet8_path *p=opened(&f);if(ready)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
            unsigned index=variant==0?5:variant==1?99:variant==2?1:7;
            unsigned state=variant==3?NUD_REACHABLE:variant==4?NUD_INCOMPLETE:variant==5?NUD_FAILED:
                variant==6?(NUD_NOARP|NUD_REACHABLE):NUD_NOARP;
            unsigned flags=variant==7?NTF_ROUTER:variant==8?NTF_PROXY:0;
            unsigned family=variant==9?AF_INET6:AF_INET;
            broadcast_noarp_record(&f.events,&f.event_len,0,0,family,index,state,flags,0);
            NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));
            nc_packet8_path_close(p);NC_ASSERT(!f.live);
        }
    }
    /* Even a complete six-byte Ethernet gateway must be RTN_UNICAST. */
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
    neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,gw_mac,5,gw,0);
    struct nlmsghdr *h=(void*)f.events.bytes;struct ndmsg *m=NLMSG_DATA(h);m->ndm_type=RTN_BROADCAST;
    NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void own_tun_empty_arming(void) {
    const unsigned families[]={AF_INET,AF_INET6};
    for(unsigned i=0;i<sizeof families/sizeof families[0];++i){
        fixture f;setup(&f);nc_packet8_path *p=opened(&f);
        noarp_record(&f.events,&f.event_len,0,0,families[i],7,NUD_NOARP,0,NDA_LLADDR,false,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&!nc_packet8_path_ready(p));
        NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
        NC_ASSERT(!memcmp(nc_packet8_path_link(p)->gateway_mac,gw_mac,6));
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static void own_tun_empty_arm_dump(void) {
    /* The actual arm request dumps AF_INET; IPv6 is covered by monitor tests. */
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);f.dump_tun_family=AF_INET;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
    NC_ASSERT(!memcmp(nc_packet8_path_link(p)->gateway_mac,gw_mac,6));
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void own_tun_empty_post_arm(void) {
    const unsigned families[]={AF_INET,AF_INET6};
    for(unsigned i=0;i<sizeof families/sizeof families[0];++i){
        fixture f;setup(&f);nc_packet8_path *p=opened(&f);f.post_tun_family=families[i];
        NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
        NC_ASSERT(!memcmp(nc_packet8_path_link(p)->gateway_mac,gw_mac,6));
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static void own_tun_empty_ready(void) {
    const unsigned families[]={AF_INET,AF_INET6};
    for(unsigned i=0;i<sizeof families/sizeof families[0];++i){
        fixture f;setup(&f);nc_packet8_path *p=opened(&f);NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        noarp_record(&f.events,&f.event_len,0,0,families[i],7,NUD_NOARP,0,NDA_LLADDR,false,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&nc_packet8_path_ready(p));
        NC_ASSERT(!memcmp(nc_packet8_path_link(p)->gateway_mac,gw_mac,6));
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static void empty_lladdr_bad_interface(void) {
    const unsigned indexes[]={5,5,99,1},families[]={AF_INET,AF_INET6};
    for(unsigned ready=0;ready<2;++ready){
        for(unsigned i=0;i<sizeof indexes/sizeof indexes[0];++i){
            for(unsigned j=0;j<sizeof families/sizeof families[0];++j){
                fixture f;setup(&f);nc_packet8_path *p=opened(&f);if(ready)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
                noarp_record(&f.events,&f.event_len,0,0,families[j],indexes[i],NUD_NOARP,0,NDA_LLADDR,i==0,0);
                NC_ASSERT(nc_packet8_path_check(p)==NC_SYS);nc_packet8_path_close(p);NC_ASSERT(!f.live);
            }
        }
    }
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);f.gateway_empty_lladdr=true;f.dump_tun_family=AF_INET;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void own_tun_empty_bad_metadata(void) {
    const unsigned families[]={AF_INET,AF_INET6};
    for(unsigned ready=0;ready<2;++ready){
        for(unsigned family=0;family<sizeof families/sizeof families[0];++family){
            for(unsigned variant=0;variant<15;++variant){
                fixture f;setup(&f);nc_packet8_path *p=opened(&f);if(ready)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
                unsigned state=variant==0?NUD_REACHABLE:variant==1?NUD_INCOMPLETE:variant==2?NUD_FAILED:
                    variant==3?(NUD_NOARP|NUD_REACHABLE):variant==4?NUD_PERMANENT:NUD_NOARP;
                unsigned size=variant==8?1:variant==9?5:variant==10?7:0;
                unsigned type=NDA_LLADDR|(variant==12?NLA_F_NESTED:variant==13?NLA_F_NET_BYTEORDER:0);
                struct nlmsghdr *h=noarp_record(&f.events,&f.event_len,0,0,families[family],7,state,size,type,false,0);
                struct ndmsg *m=NLMSG_DATA(h);
                if(variant==5)m->ndm_flags=NTF_ROUTER;
                if(variant==6)m->ndm_type=RTN_LOCAL;
                if(variant==7)m->ndm_type=RTN_MULTICAST;
                if(variant==11)attribute(&f.events,&f.event_len,h,NDA_LLADDR,NULL,0);
                if(variant==14)attribute(&f.events,&f.event_len,h,0x3fff,NULL,0);
                NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));
                nc_packet8_path_close(p);NC_ASSERT(!f.live);
            }
        }
    }
}
static void arming_learning(void) {
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);
    neighbour_record(&f.events,&f.event_len,0,0,NUD_INCOMPLETE,NULL,5,gw,0);
    neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,gw_mac,5,gw,0);
    NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&!nc_packet8_path_ready(p));
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
    NC_ASSERT(!memcmp(nc_packet8_path_link(p)->gateway_mac,gw_mac,6));
    unsigned queries=f.neighbour_queries;NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&f.neighbour_queries==queries);
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void arm_race(void) {
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);f.post_race=true;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS&&!nc_packet8_path_ready(p));
    NC_ASSERT(nc_packet8_path_check(p)==NC_SYS);nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void incomplete_arm(void) {
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);f.neighbour_state=NUD_INCOMPLETE;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);
}
static void ready_nud(void) {
    const unsigned states[]={NUD_REACHABLE,NUD_STALE,NUD_DELAY,NUD_PROBE,NUD_PERMANENT,NUD_NOARP};
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
    f.sender_groups=RTMGRP_NEIGH;
    for(unsigned i=0;i<sizeof states/sizeof states[0];++i){
        neighbour_record(&f.events,&f.event_len,0,0,states[i],gw_mac,5,gw,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&nc_packet8_path_ready(p));}
    nc_packet8_path_close(p);
}
static void ready_invalid(void) {
    for(unsigned i=0;i<4;++i){fixture f;setup(&f);nc_packet8_path *p=opened(&f);NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        uint8_t changed[6];memcpy(changed,gw_mac,6);changed[5]++;
        neighbour_record(&f.events,&f.event_len,0,0,i==0?NUD_FAILED:i==1?NUD_INCOMPLETE:NUD_REACHABLE,
            i<2||i==3?NULL:changed,5,gw,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));
        NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS);nc_packet8_path_close(p);}
}
static void config_events(void) {
    const unsigned types[]={RTM_NEWLINK,RTM_DELLINK,RTM_NEWADDR,RTM_DELADDR,
        RTM_NEWROUTE,RTM_DELROUTE,RTM_NEWRULE,RTM_DELRULE};
    for(unsigned state=0;state<2;++state)for(unsigned i=0;i<sizeof types/sizeof types[0];++i){
        fixture f;setup(&f);nc_packet8_path *p=opened(&f);if(state)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        message(&f.events,&f.event_len,types[i],sizeof(struct ifinfomsg),0,0,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);}
}
static void monitor_bounds(void) {
    for(unsigned n=32;n<=33;++n){fixture f;setup(&f);nc_packet8_path *p=opened(&f);
        const uint8_t unrelated[4]={172,20,0,99};
        for(unsigned i=0;i<n;++i)neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,gw_mac,5,unrelated,0);
        NC_ASSERT(nc_packet8_path_check(p)==(n==32?NC_OK:NC_SYS));nc_packet8_path_close(p);}
    for(unsigned i=0;i<4;++i){fixture f;setup(&f);nc_packet8_path *p=opened(&f);
        if(i==0)f.read_error=ENOBUFS;
        else if(i==1)message(&f.events,&f.event_len,NLMSG_OVERRUN,0,0,0,0);
        else {const uint8_t unrelated[4]={172,20,0,99};
            neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,gw_mac,5,unrelated,0);
            f.recv_flags=i==2?MSG_TRUNC:MSG_CTRUNC;}
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS);nc_packet8_path_close(p);}
}
static void monitor_eintr_bounded(void) {
    for(unsigned n=4;n<=5;++n){fixture f;setup(&f);nc_packet8_path *p=opened(&f);f.interrupts_left=n;
        unsigned before=f.monitor_reads;
        NC_ASSERT(nc_packet8_path_check(p)==(n==4?NC_OK:NC_SYS));
        NC_ASSERT(f.monitor_reads-before==5);nc_packet8_path_close(p);}
}
static void monitor_malformed(void) {
    for(unsigned i=0;i<7;++i){fixture f;setup(&f);nc_packet8_path *p=opened(&f);
        neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,gw_mac,5,gw,0);
        struct nlmsghdr *h=(void*)f.events.bytes;
        if(i==0)h->nlmsg_type=0x3fff;
        else if(i==1)h->nlmsg_len=NLMSG_HDRLEN-1;
        else if(i==2){struct rtattr *a=(void*)(f.events.bytes+NLMSG_LENGTH(sizeof(struct ndmsg)));a->rta_len=3;}
        else if(i==3)f.sender_pid=7;
        else if(i==4)f.sender_groups=0x80000000u;
        else if(i==5)h->nlmsg_flags=NLM_F_DUMP_INTR;
        else h->nlmsg_seq=7;
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);
    }
}
#define V6_READY "fe800000000000000000000000000001 05 40 20 80 uplink7\n"
#define V6_CHANGED "fe800000000000000000000000000002 05 40 20 80 uplink7\n"
#define V6_TENTATIVE "fe800000000000000000000000000001 05 40 20 c0 uplink7\n"
#define V6_DADFAILED "fe800000000000000000000000000001 05 40 20 88 uplink7\n"
#define V6_OTHER_TENTATIVE "fe800000000000000000000000000003 02 40 20 c0 eth0\n"
#define V6_OTHER_DADFAILED "fe800000000000000000000000000003 02 40 20 88 eth0\n"
typedef struct {
    const char *text[8];int error[8];unsigned count,reads,sleeps,clocks;
    uint64_t now,advance,read_cost;
    unsigned backward_at,clock_error_at,sleep_error_at;int sleep_error;
    bool oversize;
} ipv6_script;
static ssize_t ipv6_snapshot(void *u,uint8_t *out,size_t capacity) {
    ipv6_script *f=u;unsigned i=f->reads++;if(i>=f->count)i=f->count?f->count-1:0;
    f->now+=f->read_cost;
    if(f->error[i]){errno=f->error[i];return -1;}
    if(f->oversize)return (ssize_t)capacity+1;
    const char *text=f->text[i]?f->text[i]:"";size_t n=strlen(text);NC_ASSERT(n<=capacity);
    memcpy(out,text,n);return (ssize_t)n;
}
static int ipv6_clock(void *u,uint64_t *out) {
    ipv6_script *f=u;++f->clocks;
    if(f->clocks==f->clock_error_at){errno=EIO;return -1;}
    *out=f->clocks==f->backward_at?1:f->now;return 0;
}
static int ipv6_sleep(void *u,unsigned ms) {
    ipv6_script *f=u;NC_ASSERT(ms==50);++f->sleeps;f->now+=f->advance;
    if(f->sleeps==f->sleep_error_at){errno=f->sleep_error;return -1;}return 0;
}
static const nc_packet8_ipv6_wait_ops ipv6_ops={ipv6_snapshot,ipv6_clock,ipv6_sleep};
static void ipv6_setup(ipv6_script *f) {memset(f,0,sizeof *f);f->now=100;f->advance=50;}
static int ipv6_parse(const char *text,bool *pending,size_t *matching) {
    return nc_packet8_path_test_ipv6_parse((nc_span){(const uint8_t *)text,strlen(text)},5,pending,matching);
}
static void ipv6_parser_index_flags_and_empty(void) {
    const struct {const char *text;bool pending;size_t matching;} cases[]={
        {V6_READY,false,1},{V6_TENTATIVE,true,1},{V6_READY V6_OTHER_DADFAILED,false,1},
        {V6_OTHER_TENTATIVE,false,0},{"",false,0}};
    for(unsigned i=0;i<sizeof cases/sizeof cases[0];++i){
        bool pending=!cases[i].pending;size_t matching=999;
        NC_ASSERT(ipv6_parse(cases[i].text,&pending,&matching)==0);
        NC_ASSERT(pending==cases[i].pending&&matching==cases[i].matching);
    }
    bool pending=false;size_t matching=0;errno=0;
    NC_ASSERT(ipv6_parse(V6_DADFAILED,&pending,&matching)<0&&errno==EADDRNOTAVAIL);
}
static void ipv6_parser_malformed_and_bounds(void) {
    const char *bad[]={
        "ge800000000000000000000000000001 05 40 20 80 uplink7\n",
        "fe800000000000000000000000000001 05 81 20 80 uplink7\n",
        "fe800000000000000000000000000001 05 40 100 80 uplink7\n",
        "fe800000000000000000000000000001 00 40 20 80 uplink7\n",
        "fe800000000000000000000000000001 80000000 40 20 80 uplink7\n",
        "fe800000000000000000000000000001 05 40 20 100000000 uplink7\n",
        "fe800000000000000000000000000001 05 40 20 80 abcdefghijklmnop\n",
        "fe800000000000000000000000000001 05 40 20 80 uplink7 extra\n",
        "fe800000000000000000000000000001 05 40 20 80 uplink7"," \n"};
    bool pending;size_t matching;
    for(unsigned i=0;i<sizeof bad/sizeof bad[0];++i)NC_ASSERT(ipv6_parse(bad[i],&pending,&matching)<0);
    const uint8_t nul[]={0,'\n'};
    NC_ASSERT(nc_packet8_path_test_ipv6_parse((nc_span){nul,sizeof nul},5,&pending,&matching)<0);
    uint8_t data[NC_PACKET8_IPV6_SNAPSHOT_MAX+1];memset(data,' ',sizeof data);data[192]='\n';
    NC_ASSERT(nc_packet8_path_test_ipv6_parse((nc_span){data,193},5,&pending,&matching)<0);
    NC_ASSERT(nc_packet8_path_test_ipv6_parse((nc_span){data,sizeof data},5,&pending,&matching)<0);
    size_t n=0;for(unsigned i=0;i<65;++i){memcpy(data+n,V6_READY,sizeof V6_READY-1);n+=sizeof V6_READY-1;}
    NC_ASSERT(n<sizeof data&&nc_packet8_path_test_ipv6_parse((nc_span){data,n},5,&pending,&matching)<0);
    NC_ASSERT(nc_packet8_path_test_ipv6_parse((nc_span){NULL,0},0,&pending,&matching)<0);
}
static void ipv6_wait_requires_two_stable_snapshots(void) {
    const char *stable[]={V6_READY,"",V6_OTHER_TENTATIVE};
    for(unsigned i=0;i<sizeof stable/sizeof stable[0];++i){
        ipv6_script f;ipv6_setup(&f);f.count=1;f.text[0]=stable[i];
        NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==2&&f.sleeps==1);
    }
    ipv6_script f;ipv6_setup(&f);f.count=3;f.text[0]=V6_TENTATIVE;f.text[1]=f.text[2]=V6_READY;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==3&&f.sleeps==2);
    ipv6_setup(&f);f.count=3;f.text[0]=V6_READY;f.text[1]=f.text[2]=V6_CHANGED;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==3);
    ipv6_setup(&f);f.count=2;f.text[0]=V6_READY V6_OTHER_TENTATIVE;f.text[1]=V6_READY V6_OTHER_DADFAILED;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==2);
    ipv6_setup(&f);f.count=2;f.text[0]=V6_READY V6_CHANGED;f.text[1]=V6_CHANGED V6_READY;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==2);
    ipv6_setup(&f);f.count=1;f.error[0]=ENOENT;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==2);
}
static void ipv6_wait_interruptions_reset_stability(void) {
    ipv6_script f;ipv6_setup(&f);f.count=4;f.text[0]=f.text[2]=f.text[3]=V6_READY;f.error[1]=EINTR;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==4);
    ipv6_setup(&f);f.count=1;f.text[0]=V6_READY;f.sleep_error_at=1;f.sleep_error=EINTR;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)==0&&f.reads==3);
}
static void ipv6_wait_deadlines_clock_and_io_fail_closed(void) {
    ipv6_script f;ipv6_setup(&f);f.count=1;f.text[0]=V6_TENTATIVE;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==ETIMEDOUT&&f.reads<=128&&f.sleeps<=128&&f.now<=5200);
    ipv6_setup(&f);f.count=1;f.text[0]=V6_READY;f.advance=0;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==ETIMEDOUT&&f.reads==128&&f.sleeps<=128);
    ipv6_setup(&f);f.count=1;f.text[0]=V6_READY;f.read_cost=5000;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==ETIMEDOUT&&f.reads==1);
    ipv6_setup(&f);f.count=1;f.text[0]=V6_READY;f.backward_at=3;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==EPROTO);
    ipv6_setup(&f);f.count=1;f.error[0]=EACCES;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==EACCES&&f.reads==1);
    ipv6_setup(&f);f.count=1;f.text[0]=V6_DADFAILED;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==EADDRNOTAVAIL);
    ipv6_setup(&f);f.count=1;f.text[0]=V6_READY;f.sleep_error_at=1;f.sleep_error=EIO;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==EIO);
    ipv6_setup(&f);f.clock_error_at=1;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==EIO&&!f.reads);
    ipv6_setup(&f);f.oversize=true;errno=0;
    NC_ASSERT(nc_packet8_path_test_wait_ipv6(5,&ipv6_ops,&f)<0&&errno==EOVERFLOW);
}
static void ipv6_settle_precedes_every_path_socket(void) {
    fixture f;setup(&f);nc_packet8_path *p=opened(&f);
    NC_ASSERT(f.ipv6_waits==1&&f.sockets==3);nc_packet8_path_close(p);NC_ASSERT(!f.live);
    setup(&f);f.ipv6_wait_error=ETIMEDOUT;p=NULL;errno=0;
    NC_ASSERT(open_fixture(&f,&p)==NC_SYS&&errno==ETIMEDOUT&&!p&&f.ipv6_waits==1);
    NC_ASSERT(!f.sockets&&!f.live&&!f.closes&&!f.binds&&!f.queries&&!f.proc_reads);
}
static void router_snapshot_and_optional_bypass(void) {
    const enum bad relaxed[]={EXTRA_LINK,MISSING_TUN,EXTRA_RULE,SELECTOR_RULE,BAD_UID,BAD_PID,BAD_FORWARDING,BAD_RPF};
    for(unsigned i=0;i<sizeof relaxed/sizeof relaxed[0];++i){
        fixture f;setup(&f);f.bad=relaxed[i];f.bypass_error=i&1?ENOPROTOOPT:0;
        nc_packet8_path *p=router_opened(&f);const nc_packet8_link *l=nc_packet8_path_link(p);
        NC_ASSERT(!nc_packet8_path_ready(p)&&l->mtu==1500&&l->ifindex==5&&l->prefix_count==2);
        NC_ASSERT(!memcmp(l->source_mac,local_mac,6)&&l->destination_count==1&&!memcmp(l->destinations[0],dst,4));
        NC_ASSERT(!f.proc_reads&&!f.ipv6_waits&&!f.uid_reads&&!f.pid_reads&&f.bypass_calls==1&&f.queries==3);
        NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p)&&!strcmp(nc_packet8_path_stage(p),"ready"));
        nc_packet8_path_close(p);NC_ASSERT(!f.live&&f.closes==3);
    }
    fixture f;setup(&f);f.router=true;nc_settings s={0};nc_netplan plan={0};
    s.address_count=2;s.addresses[0].family=4;memcpy(s.addresses[0].addr,dst,4);s.addresses[1].family=6;
    plan.router_gateway4.family=4;memcpy(plan.router_gateway4.addr,gw,4);
    nc_packet8_path_test_router_ops(&ops,&f);nc_packet8_path *p=NULL;const char *stage=NULL;
    NC_ASSERT(nc_packet8_path_open_router(&s,&plan,5,&p,&stage)==NC_OK&&p);
    nc_packet8_path_test_router_ops(NULL,NULL);
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static void configure_router_failure(fixture *f,unsigned variant,const char **stage,int *error) {
    setup(f);*error=EIO;
    switch(variant){
    case 0:f->socket_fail_at=1;*stage="monitor_socket";*error=EMFILE;break;
    case 1:f->monitor_bind_error=EACCES;*stage="monitor_bind";*error=EACCES;break;
    case 2:f->socket_fail_at=2;*stage="query_socket";*error=EMFILE;break;
    case 3:f->bind_fail_fd=QUERY;*stage="query_bind";*error=EACCES;break;
    case 4:f->name_error=EIO;*stage="query_name";break;
    case 5:f->query_fail_type=RTM_GETLINK;*stage="link";break;
    case 6:f->missing_router_link=true;*stage="link_missing";*error=ENODEV;break;
    case 7:f->query_fail_type=RTM_GETADDR;*stage="addresses";break;
    case 8:f->query_fail_type=RTM_GETROUTE;*stage="route";break;
    case 9:f->read_error=EIO;*stage="monitor_drain";break;
    case 10:f->socket_fail_at=3;*stage="packet_socket";*error=EMFILE;break;
    case 11:f->bind_fail_fd=PACKET;*stage="packet_bind";*error=EACCES;break;
    case 12:f->query_wait_once=true;f->poll_result=0;*stage="link";*error=ETIMEDOUT;break;
    case 13:f->query_wait_once=true;f->poll_result=-1;f->poll_error=EIO;*stage="link";break;
    case 14:f->query_wait_once=true;f->poll_events=POLLHUP;*stage="link";*error=EPROTO;break;
    default:NC_ASSERT(false);
    }
}
static void router_setup_failure_stages_and_cleanup(void) {
    for(unsigned i=0;i<15;++i){
        fixture f;const char *expected=NULL,*stage=NULL;int error;configure_router_failure(&f,i,&expected,&error);
        nc_packet8_path *p=NULL;errno=0;
        NC_ASSERT(open_router_fixture(&f,&p,&stage)==NC_SYS&&!p&&errno==error&&stage&&!strcmp(stage,expected));
        NC_ASSERT(!f.live&&f.closes==f.sockets-(f.socket_fail_at?1u:0u));
    }
    const enum bad invalid[]={DOWN_LINK,BAD_MAC,BAD_HARDWARE,BAD_ADDRESS_PREFIX,TOO_MANY_ADDRESSES,
        BAD_ROUTE_DEST,BAD_ROUTE_GATEWAY,BAD_ROUTE_OIF,BAD_ROUTE_TYPE,MULTIPATH_ROUTE,ENCAP_ROUTE,
        UNKNOWN_ROUTE,TRUNC_REPLY,BAD_SENDER,BAD_SEQUENCE,SHORT_MESSAGE,MALFORMED_ATTR,DUMP_INTERRUPTED};
    for(unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i){
        fixture f;setup(&f);f.bad=invalid[i];nc_packet8_path *p=NULL;const char *stage=NULL;
        NC_ASSERT(open_router_fixture(&f,&p,&stage)==NC_SYS&&!p&&stage&&!f.live);
    }
    fixture f;setup(&f);f.router=true;nc_packet8_path *p=NULL;const char *stage=NULL;nc_settings s={0};nc_netplan plan={0};
    NC_ASSERT(nc_packet8_path_test_open_router(&s,&plan,0,&ops,&f,&p,&stage)==NC_INVALID&&!p&&!strcmp(stage,"arguments"));
    s.address_count=1;s.addresses[0].family=6;plan.router_gateway4.family=4;memcpy(plan.router_gateway4.addr,gw,4);
    NC_ASSERT(nc_packet8_path_test_open_router(&s,&plan,5,&ops,&f,&p,&stage)==NC_SYS&&!p&&!strcmp(stage,"destinations")&&!f.sockets);
}
static void router_neighbour_and_monitor(void) {
    const unsigned states[]={NUD_REACHABLE,NUD_STALE,NUD_DELAY,NUD_PROBE,NUD_PERMANENT,NUD_NOARP};
    fixture f;setup(&f);nc_packet8_path *p=router_opened(&f);f.post_race=true;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_ready(p));
    for(unsigned i=0;i<sizeof states/sizeof states[0];++i){
        neighbour_record(&f.events,&f.event_len,0,0,states[i],gw_mac,5,gw,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&nc_packet8_path_ready(p));
    }
    noarp_record(&f.events,&f.event_len,0,0,AF_INET,7,NUD_NOARP,0,NDA_LLADDR,false,0);
    NC_ASSERT(nc_packet8_path_check(p)==NC_OK&&nc_packet8_path_ready(p));
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
    for(unsigned i=0;i<5;++i){
        setup(&f);p=router_opened(&f);NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        uint8_t changed[6];memcpy(changed,gw_mac,6);changed[5]++;
        neighbour_record(&f.events,&f.event_len,0,0,i==0?NUD_FAILED:i==1?NUD_INCOMPLETE:NUD_REACHABLE,
            i<2||i==3?NULL:i==2?changed:gw_mac,5,gw,0);
        if(i==4)((struct nlmsghdr *)(void *)f.events.bytes)->nlmsg_type=RTM_DELNEIGH;
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p)&&!strcmp(nc_packet8_path_stage(p),"monitor"));
        NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS);nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
    const unsigned types[]={RTM_NEWLINK,RTM_DELLINK,RTM_NEWADDR,RTM_DELADDR,RTM_NEWROUTE,RTM_DELROUTE,RTM_NEWRULE,RTM_DELRULE};
    for(unsigned i=0;i<sizeof types/sizeof types[0];++i){
        setup(&f);p=router_opened(&f);NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        message(&f.events,&f.event_len,types[i],sizeof(struct ifinfomsg),0,0,0);
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
    setup(&f);p=router_opened(&f);f.query_fail_type=RTM_GETNEIGH;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS&&!nc_packet8_path_ready(p)&&!strcmp(nc_packet8_path_stage(p),"neighbour"));
    nc_packet8_path_close(p);NC_ASSERT(!f.live);
    setup(&f);p=router_opened(&f);f.neighbour_state=NUD_INCOMPLETE;
    NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS&&!nc_packet8_path_ready(p));nc_packet8_path_close(p);NC_ASSERT(!f.live);
}
static struct nlmsghdr *router_family_event(fixture *f,unsigned type,unsigned family) {
    size_t size=type==RTM_NEWADDR||type==RTM_DELADDR?sizeof(struct ifaddrmsg):
        type==RTM_NEWROUTE||type==RTM_DELROUTE?sizeof(struct rtmsg):sizeof(struct fib_rule_hdr);
    struct nlmsghdr *h=message(&f->events,&f->event_len,type,size,0,0,0);
    uint8_t address[16]={0};memcpy(address,dst,4);
    if(type==RTM_NEWADDR||type==RTM_DELADDR){
        struct ifaddrmsg *m=NLMSG_DATA(h);m->ifa_family=(uint8_t)family;m->ifa_index=7;m->ifa_prefixlen=24;
        attribute(&f->events,&f->event_len,h,IFA_ADDRESS,address,family==AF_INET?4:16);
    }else if(type==RTM_NEWROUTE||type==RTM_DELROUTE){
        struct rtmsg *m=NLMSG_DATA(h);m->rtm_family=(uint8_t)family;m->rtm_dst_len=24;
        m->rtm_table=RT_TABLE_MAIN;m->rtm_type=RTN_UNICAST;
        attribute(&f->events,&f->event_len,h,RTA_DST,address,family==AF_INET?4:16);
    }else {
        struct fib_rule_hdr *m=NLMSG_DATA(h);m->family=(uint8_t)family;m->table=RT_TABLE_MAIN;
        m->action=FR_ACT_TO_TBL;uint32_t priority=100;
        attribute(&f->events,&f->event_len,h,FRA_PRIORITY,&priority,sizeof priority);
    }
    return h;
}
static struct nlmsghdr *router_link_event(fixture *f,unsigned type,unsigned index,
    unsigned flags,unsigned mtu,const uint8_t *mac) {
    struct nlmsghdr *h=message(&f->events,&f->event_len,type,sizeof(struct ifinfomsg),0,0,0);
    struct ifinfomsg *m=NLMSG_DATA(h);m->ifi_family=AF_UNSPEC;m->ifi_index=(int)index;
    m->ifi_type=ARPHRD_ETHER;m->ifi_flags=flags;
    attribute(&f->events,&f->event_len,h,IFLA_MTU,&mtu,sizeof mtu);
    attribute(&f->events,&f->event_len,h,IFLA_ADDRESS,mac,6);
    return h;
}
/* Three distinct boundaries: queued before arm, arriving during the neighbour
 * snapshot, and a notification after READY. The production drain is exercised. */
static nc_status router_monitor_dispatch(fixture *f,nc_packet8_path *p,unsigned phase) {
    if(phase==1){f->post_events=f->events;f->post_event_len=f->event_len;f->event_len=0;}
    return phase==2?nc_packet8_path_check(p):nc_packet8_path_arm(p);
}
/* Exactly one structural diagnostic: extra fields or address/MAC payloads fail
 * this parser, which returns only the text following the complete line. */
static const char *monitor_diagnostic(const char *text,unsigned type,unsigned family,
    unsigned index,unsigned state) {
    char reason[96];unsigned actual_type=0,actual_family=0,actual_index=0,actual_state=0;int used=0;
    NC_ASSERT(sscanf(text,"io_diag tun_packet_monitor_reject=%95[a-z_0-9] nl_type=%u family=%u ifindex=%u state=%u%n",
        reason,&actual_type,&actual_family,&actual_index,&actual_state,&used)==5);
    NC_ASSERT(used>0&&text[used]=='\n'&&actual_type==type&&actual_family==family&&actual_index==index&&actual_state==state);
    NC_ASSERT(!strstr(text+used+1,"tun_packet_monitor_reject="));return text+used+1;
}
static void router_monitor_irrelevant_and_unchanged_events(void) {
    const unsigned types[]={RTM_NEWADDR,RTM_DELADDR,RTM_NEWROUTE,RTM_DELROUTE,RTM_NEWRULE,RTM_DELRULE};
    FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
    NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
    for(unsigned phase=0;phase<3;++phase)for(unsigned variant=0;variant<10;++variant){
        fixture f;setup(&f);nc_packet8_path *p=router_opened(&f);
        if(phase==2)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        if(variant<6){
            struct nlmsghdr *h=router_family_event(&f,types[variant],AF_INET6);
            /* Kernel route notifications carry the creating request's flags. */
            if(types[variant]==RTM_NEWROUTE)h->nlmsg_flags=NLM_F_CREATE|NLM_F_EXCL;
        }
        else if(variant<9)router_link_event(&f,variant==7?RTM_DELLINK:RTM_NEWLINK,
            variant==8?5:7,variant==8?IFF_UP:0,1500,local_mac);
        else noarp_record(&f.events,&f.event_len,0,0,AF_INET6,5,NUD_NOARP,0,NDA_LLADDR,false,0);
        NC_ASSERT(router_monitor_dispatch(&f,p,phase)==NC_OK&&nc_packet8_path_ready(p));
        NC_ASSERT(nc_packet8_path_arm(p)==NC_OK&&nc_packet8_path_check(p)==NC_OK);
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
    NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
    NC_ASSERT(fseek(capture,0,SEEK_END)==0&&ftell(capture)==0&&fclose(capture)==0);
}
static void router_monitor_ipv4_and_gateway_changes(void) {
    const unsigned types[]={RTM_NEWADDR,RTM_DELADDR,RTM_NEWROUTE,RTM_DELROUTE,RTM_NEWRULE,RTM_DELRULE};
    for(unsigned phase=0;phase<3;++phase)for(unsigned variant=0;variant<13;++variant){
        fixture f;setup(&f);nc_packet8_path *p=router_opened(&f);
        if(phase==2)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        if(variant<6)router_family_event(&f,types[variant],AF_INET);
        else if(variant==12){uint8_t changed[6];memcpy(changed,gw_mac,6);changed[5]++;
            neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,changed,5,gw,0);
            /* During predrain natural learning is replaced by the arm snapshot;
             * the same notification after the snapshot must disable the path. */
            if(phase==0){nc_packet8_path_close(p);NC_ASSERT(!f.live);continue;}
        }else {
            uint8_t changed[6];memcpy(changed,local_mac,6);if(variant==7)changed[5]++;
            struct nlmsghdr *h=router_link_event(&f,variant==9?RTM_DELLINK:RTM_NEWLINK,
                5,variant==8?0:IFF_UP,variant==6?1400:1500,changed);
            if(variant==10||variant==11){uint32_t master=variant==10?0:3;
                attribute(&f.events,&f.event_len,h,IFLA_MASTER,&master,sizeof master);}
        }
        NC_ASSERT(router_monitor_dispatch(&f,p,phase)==NC_SYS&&!nc_packet8_path_ready(p));
        NC_ASSERT(nc_packet8_path_arm(p)==NC_SYS&&nc_packet8_path_check(p)==NC_SYS);
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static void router_monitor_malformed_ipv6_and_unknown_events(void) {
    const unsigned types[]={RTM_NEWADDR,RTM_DELADDR,RTM_NEWROUTE,RTM_DELROUTE,RTM_NEWRULE,RTM_DELRULE};
    for(unsigned phase=0;phase<3;++phase)for(unsigned variant=0;variant<20;++variant){
        fixture f;setup(&f);nc_packet8_path *p=router_opened(&f);
        if(phase==2)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        if(variant<18){
            struct nlmsghdr *h=router_family_event(&f,types[variant%6],AF_INET6);
            size_t payload=variant%6<2?sizeof(struct ifaddrmsg):variant%6<4?sizeof(struct rtmsg):sizeof(struct fib_rule_hdr);
            if(variant<6){h->nlmsg_len=NLMSG_LENGTH(payload)-1;f.event_len=NLMSG_ALIGN(h->nlmsg_len);}
            else {struct rtattr *a=(void *)((uint8_t *)NLMSG_DATA(h)+NLMSG_ALIGN(payload));
                a->rta_len=(uint16_t)(variant<12?sizeof *a-1:h->nlmsg_len);}
        }else if(variant==18)router_family_event(&f,RTM_NEWROUTE,AF_UNSPEC);
        else message(&f.events,&f.event_len,0x3fff,0,0,0,0);
        NC_ASSERT(router_monitor_dispatch(&f,p,phase)==NC_SYS&&!nc_packet8_path_ready(p));
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static void router_monitor_diagnostic_once_without_payload(void) {
    for(unsigned phase=0;phase<3;++phase)for(unsigned variant=0;variant<3;++variant){
        fixture f;setup(&f);nc_packet8_path *p=router_opened(&f);
        if(phase==2)NC_ASSERT(nc_packet8_path_arm(p)==NC_OK);
        unsigned type=RTM_NEWROUTE,family=AF_INET,index=0,state=0;
        if(variant==0)router_family_event(&f,type,family);
        else if(variant==1){type=RTM_NEWLINK;family=AF_UNSPEC;index=5;state=IFF_UP;
            router_link_event(&f,type,index,state,1400,local_mac);
        }else {type=RTM_NEWNEIGH;index=5;state=NUD_FAILED;
            neighbour_record(&f.events,&f.event_len,0,0,state,gw_mac,index,gw,0);
            if(phase==0){nc_packet8_path_close(p);NC_ASSERT(!f.live);continue;}
        }
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
        NC_ASSERT(router_monitor_dispatch(&f,p,phase)==NC_SYS&&!nc_packet8_path_ready(p));
        NC_ASSERT(nc_packet8_path_check(p)==NC_SYS&&nc_packet8_path_arm(p)==NC_SYS);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
        NC_ASSERT(fseek(capture,0,SEEK_SET)==0);char text[1024];size_t n=fread(text,1,sizeof text-1,capture);
        NC_ASSERT(!ferror(capture)&&feof(capture)&&fclose(capture)==0);text[n]=0;
        NC_ASSERT(!*monitor_diagnostic(text,type,family,index,state));
        nc_packet8_path_close(p);NC_ASSERT(!f.live);
    }
}
static nc_status router_io_open_gso(fixture *f,nc_linux **out,unsigned gso) {
    nc_settings s;nc_test_settings(&s);s.listen_port=0;
    memcpy(s.addresses[0].addr,dst,4);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writer_path=NC_TUN_WRITER_PATH_PACKET,
        .router_gateway4={4,{172,20,0,1}},.tun_writer_gso_tcp=gso,.tun_packet_nohook=f->nohook};
    f->router=true;f->router_ifindex=2;nc_packet8_path_test_router_ops(&ops,f);
    nc_status result=nc_linux_open(&s,&plan,out);nc_packet8_path_test_router_ops(NULL,NULL);return result;
}
static nc_status router_io_open(fixture *f,nc_linux **out) {
    nc_test_linux_reset();return router_io_open_gso(f,out,0);
}
static nc_netplan router_group_plan(void) {
    return (nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writer_path=NC_TUN_WRITER_PATH_PACKET,
        .tun_writers=2,.tun_packet_nohook=true,.router_gateway4={4,{172,20,0,1}}};
}
static nc_status router_group_open(fixture *f,nc_settings *settings,size_t count,
        const nc_netplan *plan,nc_linux **out) {
    const nc_settings *members[NC_LINUX_MAX_TUNNELS];
    for(size_t i=0;i<count;++i)members[i]=&settings[i];
    f->router=true;f->router_ifindex=2;f->route_echo=true;f->nohook=plan->tun_packet_nohook;
    nc_packet8_path_test_router_ops(&ops,f);
    nc_status result=nc_linux_open_group(members,count,plan,out);
    nc_packet8_path_test_router_ops(NULL,NULL);return result;
}
static void router_group_settings(nc_settings settings[NC_LINUX_MAX_TUNNELS],size_t count) {
    for(size_t i=0;i<count;++i){
        nc_test_settings(&settings[i]);settings[i].sk[1]=(uint8_t)(i+1);settings[i].address_count=2;
        for(size_t j=0;j<2;++j)settings[i].addresses[j]=(nc_cidr){4,{198,18,(uint8_t)i,(uint8_t)(j+2)},32};
    }
}
static void router_group_union_metadata_and_invalidation_use_tun(void) {
    for(size_t count=2;count<=NC_LINUX_MAX_TUNNELS;++count){
        nc_test_linux_reset();fixture f;setup(&f);nc_settings settings[NC_LINUX_MAX_TUNNELS];
        router_group_settings(settings,count);nc_netplan plan=router_group_plan();nc_linux *io=NULL;
        NC_ASSERT(router_group_open(&f,settings,count,&plan,&io)==NC_OK&&io&&io->tun_writer&&io->tun_writer2);
        const nc_packet8_link *link=nc_packet8_path_link(io->tun_packet_path);
        NC_ASSERT(link&&link->destination_count==2*count&&f.route_queries==2*count&&f.sockets==3);
        NC_ASSERT(!nc_tun_packet_path_ready(&io->tun_packet)&&!f.neighbour_queries);
        nc_linux_tun_packet_arm(io);
        NC_ASSERT(nc_tun_packet_path_ready(&io->tun_packet)&&io->tun_packet.destination_count==2*count&&f.neighbour_queries==1);
        for(size_t i=0;i<count;++i)for(size_t j=0;j<2;++j){
            size_t index=i*2+j;const uint8_t *destination=settings[i].addresses[j].addr;
            NC_ASSERT(!memcmp(link->destinations[index],destination,4)&&
                !memcmp(io->tun_packet.destinations[index],destination,4)&&!memcmp(f.route_destinations[index],destination,4));
            uint8_t packet[28]={0x45,0,0,28,0,0,0x40,0,63,17};
            memcpy(packet+12,"\xcb\x00\x71\x05",4);memcpy(packet+16,destination,4);
            nc_tun_packet_ttl(packet,false);NC_ASSERT(nc_tun_packet_eligible(&io->tun_packet,packet,sizeof packet));
        }
        router_family_event(&f,RTM_NEWROUTE,AF_INET);nc_linux_tun_packet_check(io,POLLIN);
        NC_ASSERT(!nc_tun_packet_path_ready(&io->tun_packet)&&atomic_load(&io->tun_packet.disabled)==1);
        unsigned writes=nc_test_tun_writes();
        for(size_t i=0;i<count;++i){
            uint8_t packet[28]={0x45,0,0,28,0,0,0x40,0,63,17},original[28];
            memcpy(packet+12,"\xcb\x00\x71\x05",4);memcpy(packet+16,settings[i].addresses[0].addr,4);
            nc_tun_packet_ttl(packet,false);memcpy(original,packet,sizeof packet);
            NC_ASSERT(nc_tun_owner_write(io,(nc_span){packet,sizeof packet})==NC_OK&&!memcmp(packet,original,sizeof packet));
        }
        NC_ASSERT(nc_test_tun_writes()==writes+count&&io->tun_packet_owner_fallback==count&&!io->tun_packet_frames);
        nc_linux_close(io);NC_ASSERT(!f.live&&!nc_test_open_fds());
    }
}
static void router_group_last_destination_keeps_strict_certificate(void) {
    nc_test_linux_reset();fixture f;setup(&f);nc_settings settings[NC_LINUX_MAX_TUNNELS];
    router_group_settings(settings,4);f.route_bad_at=8;nc_netplan plan=router_group_plan();nc_linux *io=NULL;
    NC_ASSERT(router_group_open(&f,settings,4,&plan,&io)==NC_OK&&io&&f.route_queries==8);
    NC_ASSERT(!io->tun_packet_path&&!nc_tun_packet_path_ready(&io->tun_packet)&&!strcmp(io->tun_packet_stage,"route"));
    NC_ASSERT(!f.live&&f.sockets==2);nc_linux_tun_packet_arm(io);NC_ASSERT(!nc_tun_packet_path_ready(&io->tun_packet));
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
extern nc_status nc_test_linux_receive_udp_multi(nc_linux *,size_t,nc_time);
static void router_group_second_tunnel_handshake_arms_shared_path(void) {
    nc_test_linux_reset();fixture f;setup(&f);nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_time now={1000,1700000000,0};nc_settings settings[2],remote_settings;
    nc_engine *engines[2]={0},*remote=NULL;
    nc_test_pair(crypto,&settings[1],&remote_settings,&engines[1],&remote,now);
    settings[0]=settings[1];settings[0].sk[1]^=1;memcpy(settings[0].addresses[0].addr,dst,4);
    NC_ASSERT(nc_engine_new(crypto,&settings[0],now,&engines[0])==NC_OK);
    uint8_t packet[24],bytes[1600],ipbytes[1600];nc_test_ip4(packet,true);
    nc_buf wire={bytes,sizeof bytes,0},ip={ipbytes,sizeof ipbytes,0};nc_kind kind;nc_rx_result received;
    NC_ASSERT(nc_engine_enqueue(engines[1],(nc_span){packet,sizeof packet},now)==NC_OK);
    nc_engine_tick(engines[1],now);nc_engine_tick(remote,now);
    NC_ASSERT(nc_engine_next(engines[1],now,&wire,&kind)==NC_OK&&kind==NC_INIT);nc_engine_sent(engines[1],NC_OK,now);
    NC_ASSERT(nc_engine_receive(remote,(nc_span){bytes,wire.len},nc_test_source,now,&ip,&received)==NC_OK&&!received.handshake_complete);
    NC_ASSERT(nc_engine_next(remote,now,&wire,&kind)==NC_OK&&kind==NC_RESPONSE);nc_engine_sent(remote,NC_OK,now);
    nc_netplan plan=router_group_plan();plan.rx_reorder=NC_RX_REORDER_SERVICE;nc_linux *io=NULL;
    NC_ASSERT(router_group_open(&f,settings,2,&plan,&io)==NC_OK&&io&&nc_linux_set_engines(io,engines,2)==NC_OK);
    int descriptors[2];NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer,descriptors[1])&&!nc_tun_writer_start(io->tun_writer2,descriptors[1]));
    NC_ASSERT(nc_test_linux_receive_udp_multi(io,0,now)==NC_OK&&!nc_tun_packet_path_ready(&io->tun_packet)&&!f.neighbour_queries);
    nc_test_rx((nc_span){bytes,wire.len},nc_test_source,0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io,1,now)==NC_OK&&nc_tun_packet_path_ready(&io->tun_packet)&&f.neighbour_queries==1);
    nc_stats a,b;nc_engine_stats(engines[0],&a);nc_engine_stats(engines[1],&b);
    NC_ASSERT(!a.handshake_seen&&b.handshake_seen&&io->tun_packet.destination_count==2);
    nc_linux_tun_packet_arm(io);NC_ASSERT(f.neighbour_queries==1);
    nc_linux_close(io);nc_engine_free(engines[0]);nc_engine_free(engines[1]);nc_engine_free(remote);nc_crypto_free(crypto);
    NC_ASSERT(!close(descriptors[0])&&!close(descriptors[1])&&!pthread_sigmask(SIG_SETMASK,&old,NULL));
    NC_ASSERT(!f.live&&!nc_test_open_fds());
}
static void router_io_nohook_socket_and_bind_protocol_zero(void) {
    for (unsigned gso=0;gso<2;++gso) {
        nc_test_linux_reset();fixture f;setup(&f);f.nohook=true;nc_linux *io=NULL;
        NC_ASSERT(router_io_open_gso(&f,&io,gso ? 8 : 0)==NC_OK && io && io->tun_packet_nohook && io->tun_packet.nohook);
        const nc_packet8_link *link=nc_packet8_path_link(io->tun_packet_path);
        NC_ASSERT(f.packet_bound && link && link->packet_fd==PACKET && io->tun_packet.packet_fd==-1);
        nc_linux_tun_packet_arm(io);
        NC_ASSERT(nc_tun_packet_path_ready(&io->tun_packet) && io->tun_packet.packet_fd==PACKET);
        if (gso) {
            NC_ASSERT(io->tun_packet.gso_fd>=0 && !atomic_load(&io->tun_packet.gso_disabled));
            bool socket_zero=false,bind_zero=false;
            for (size_t i=0;i<nc_test_journal_count;++i) {
                const nc_test_call *call=&nc_test_journal[i];
                if (call->fd!=io->tun_packet.gso_fd) continue;
                if (!strcmp(call->name,"socket")) {NC_ASSERT(call->arg==AF_PACKET && !call->oif);socket_zero=true;}
                if (!strcmp(call->name,"bind")) {NC_ASSERT(call->oif==2 && !call->arg);bind_zero=true;}
            }
            NC_ASSERT(socket_zero && bind_zero);
        }
        nc_linux_close(io);NC_ASSERT(!f.live && !nc_test_open_fds());
    }
}
static void router_io_gso_socket_capabilities_and_fallback(void) {
    const char *failures[]={NULL,"gso-ifname","gso-sset-info","gso-strings","gso-features",
        "gso-vnet","gso-vnet-readback","gso-bind"};
    const char *stages[]={"ready","ifname","sset_info","strings","features","vnet_hdr","vnet_readback","bind"};
    for (unsigned option=0;option<sizeof failures/sizeof failures[0]+5;++option) {
        nc_test_linux_reset();fixture f;setup(&f);nc_linux *io=NULL;
        unsigned active=7,mask=7;const char *stage="ready";int error=0;
        if (option<sizeof failures/sizeof failures[0]) {
            stage=stages[option];
            if (failures[option]) {nc_test_syscall_fail(failures[option],EIO,1);error=EIO;}
            if (option>0 && option<=4)mask=0;
        } else {
            unsigned variant=option-(unsigned)(sizeof failures/sizeof failures[0]);
            active=variant==0?6:variant==1?5:variant==2?3:variant==3?11:0;
            mask=(active&3)|((active&12)?4:0);
            if(mask!=7){error=EOPNOTSUPP;stage="requirements";}
        }
        nc_test_tun_gso_features(active);
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
        NC_ASSERT(router_io_open_gso(&f,&io,8)==NC_OK && io);
        NC_ASSERT(io->tun_packet.gso_tcp==8 && io->tun_writer_gso_tcp==8);
        NC_ASSERT((io->tun_packet.gso_fd>=0)==!error && atomic_load(&io->tun_packet.gso_disabled)==(unsigned)!!error);
        int gso_fd=io->tun_packet.gso_fd;
        if(!error) {
            NC_ASSERT(gso_fd!=io->tun_packet.packet_fd);
            bool vnet=false,bound=false;
            for(size_t i=0;i<nc_test_journal_count;++i) {
                const nc_test_call *call=&nc_test_journal[i];
                if(call->fd!=gso_fd)continue;
                if(!strcmp(call->name,"socket"))NC_ASSERT(call->arg==AF_PACKET && call->flags==(SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC));
                if(!strcmp(call->name,"setsockopt")) {NC_ASSERT(call->arg==PACKET_VNET_HDR);vnet=true;}
                if(!strcmp(call->name,"bind")){NC_ASSERT(call->oif==2);bound=true;}
            }
            NC_ASSERT(vnet&&bound);
        }
        nc_linux_tun_packet_arm(io);nc_linux_tun_packet_arm(io);
        NC_ASSERT(nc_tun_packet_path_ready(&io->tun_packet) && io->tun_packet.packet_fd==PACKET);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
        NC_ASSERT(fseek(capture,0,SEEK_SET)==0);char log[512];size_t n=fread(log,1,sizeof log-1,capture);
        NC_ASSERT(!ferror(capture)&&feof(capture)&&fclose(capture)==0);log[n]=0;
        char expected[256];NC_ASSERT(snprintf(expected,sizeof expected,
            "io_diag tun_gso_ready=%u tun_gso_stage=%s tun_gso_errno=%d tun_gso_features=%u\n",(unsigned)!error,stage,error,mask)>0);
        NC_ASSERT(!strcmp(log,expected));
        nc_linux_close(io);NC_ASSERT(!f.live&&!nc_test_open_fds());
    }
}
static void router_io_failed_setup_continues_tun_and_reports_once(void) {
    for(unsigned i=0;i<15;++i){
        fixture f;const char *stage=NULL;int error;configure_router_failure(&f,i,&stage,&error);
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
        nc_linux *io=NULL;nc_status status=router_io_open(&f,&io);NC_ASSERT(status==NC_OK&&io);
        NC_ASSERT(!io->tun_packet_path&&!nc_tun_packet_path_ready(&io->tun_packet));
        NC_ASSERT(!strcmp(io->tun_packet_stage,stage)&&io->tun_packet_failure_reported);
        nc_linux_tun_packet_arm(io);nc_linux_tun_packet_arm(io);
        const uint8_t packet[24]={0x45};unsigned writes=nc_test_tun_writes();
        NC_ASSERT(nc_tun_write(io,(nc_span){packet,sizeof packet})==NC_OK&&nc_test_tun_writes()==writes+1);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
        nc_linux_close(io);NC_ASSERT(!f.live&&!nc_test_open_fds());
        NC_ASSERT(fseek(capture,0,SEEK_SET)==0);char text[2048];size_t n=fread(text,1,sizeof text-1,capture);
        NC_ASSERT(!ferror(capture)&&feof(capture)&&fclose(capture)==0);text[n]=0;
        char expected[256];NC_ASSERT(snprintf(expected,sizeof expected,
            "io_diag tun_packet_path_ready=0 tun_packet_path_stage=%s tun_packet_path_errno=%d\n",stage,error)>0);
        const char *stage_text=i==9?monitor_diagnostic(text,0,0,0,0):text;
        NC_ASSERT(!strcmp(stage_text,expected));
    }
}
static void router_io_arms_and_monitor_disables_once(void) {
    for(unsigned variant=0;variant<5;++variant){
        fixture f;setup(&f);nc_linux *io=NULL;NC_ASSERT(router_io_open(&f,&io)==NC_OK&&io);
        NC_ASSERT(io->tun_packet_path&&!nc_tun_packet_path_ready(&io->tun_packet)&&nc_linux_tun_packet_monitor(io)==MON);
        nc_linux_tun_packet_arm(io);NC_ASSERT(nc_tun_packet_path_ready(&io->tun_packet));
        NC_ASSERT(io->tun_packet.packet_fd==PACKET&&io->tun_packet.ifindex==2&&io->tun_packet.mtu==1500);
        neighbour_record(&f.events,&f.event_len,0,0,NUD_STALE,gw_mac,2,gw,0);
        nc_linux_tun_packet_check(io,POLLIN);NC_ASSERT(nc_tun_packet_path_ready(&io->tun_packet));
        if(variant==0){uint8_t changed[6];memcpy(changed,gw_mac,6);changed[5]++;
            neighbour_record(&f.events,&f.event_len,0,0,NUD_REACHABLE,changed,2,gw,0);}
        if(variant==1)router_family_event(&f,RTM_NEWROUTE,AF_INET);
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
        nc_linux_tun_packet_check(io,variant==2?POLLHUP:variant==3?POLLERR:variant==4?POLLNVAL:POLLIN);
        NC_ASSERT(!nc_tun_packet_path_ready(&io->tun_packet)&&nc_linux_tun_packet_monitor(io)==-1);
        NC_ASSERT(atomic_load_explicit(&io->tun_packet.disabled,memory_order_acquire)==1);
        nc_linux_tun_packet_arm(io);nc_linux_tun_packet_check(io,POLLIN|POLLERR);
        NC_ASSERT(!nc_tun_packet_path_ready(&io->tun_packet)&&atomic_load_explicit(&io->tun_packet.disabled,memory_order_acquire)==1);
        const uint8_t packet[24]={0x45};NC_ASSERT(nc_tun_write(io,(nc_span){packet,sizeof packet})==NC_OK);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
        NC_ASSERT(fseek(capture,0,SEEK_SET)==0);char text[1024];size_t n=fread(text,1,sizeof text-1,capture);
        NC_ASSERT(!ferror(capture)&&feof(capture)&&fclose(capture)==0);text[n]=0;
        NC_ASSERT(!*monitor_diagnostic(text,variant==0?RTM_NEWNEIGH:variant==1?RTM_NEWROUTE:0,
            variant<2?AF_INET:0,variant==0?2:0,variant==0?NUD_REACHABLE:0));
        const char *reason=variant==0?"decoder":variant==1?"ipv4_change":"poll";
        char expected[128];NC_ASSERT(snprintf(expected,sizeof expected,"io_diag tun_packet_monitor_reject=%s ",reason)>0);
        NC_ASSERT(!strncmp(text,expected,strlen(expected)));
        nc_linux_close(io);NC_ASSERT(!f.live&&!nc_test_open_fds());
    }
}
static void router_io_arm_and_pending_monitor_failure_reports_once(void) {
    for(unsigned variant=0;variant<8;++variant){
        fixture f;setup(&f);nc_linux *io=NULL;NC_ASSERT(router_io_open(&f,&io)==NC_OK&&io);
        const char *stage=variant==2?"arm_monitor_predrain":variant==3?"arm_monitor_postdrain":variant==4?"monitor":variant>=5?"monitor_poll":"neighbour";
        int error=variant==0||variant==2||variant>=4?EIO:EPROTO;
        if(variant==0)f.query_fail_type=RTM_GETNEIGH;
        if(variant==1)f.neighbour_state=NUD_INCOMPLETE;
        if(variant==2||variant==4)f.read_error=EIO;
        if(variant==3)f.post_gateway_loss=true;
        FILE *capture=tmpfile(),*saved=fdopen(dup(STDERR_FILENO),"w");NC_ASSERT(capture&&saved);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(capture),STDERR_FILENO)>=0);
        if(variant>=4)nc_linux_tun_packet_check(io,variant==4?POLLIN:variant==5?POLLHUP:variant==6?POLLERR:POLLNVAL);
        else nc_linux_tun_packet_arm(io);
        NC_ASSERT(!nc_tun_packet_path_ready(&io->tun_packet)&&io->tun_packet_failure_reported);
        nc_linux_tun_packet_arm(io);nc_linux_tun_packet_check(io,POLLIN|POLLERR);
        const uint8_t packet[24]={0x45};NC_ASSERT(nc_tun_write(io,(nc_span){packet,sizeof packet})==NC_OK);
        NC_ASSERT(fflush(stderr)==0&&dup2(fileno(saved),STDERR_FILENO)>=0&&fclose(saved)==0);
        nc_linux_close(io);NC_ASSERT(!f.live&&!nc_test_open_fds());
        NC_ASSERT(fseek(capture,0,SEEK_SET)==0);char text[2048];size_t n=fread(text,1,sizeof text-1,capture);
        NC_ASSERT(!ferror(capture)&&feof(capture)&&fclose(capture)==0);text[n]=0;
        char expected[256];NC_ASSERT(snprintf(expected,sizeof expected,
            "io_diag tun_packet_path_ready=0 tun_packet_path_stage=%s tun_packet_path_errno=%d\n",stage,error)>0);
        const char *stage_text=text;
        if(variant==2||variant>=4)stage_text=monitor_diagnostic(text,0,0,0,0);
        if(variant==3)stage_text=monitor_diagnostic(text,RTM_DELNEIGH,AF_INET,f.router_ifindex,NUD_REACHABLE);
        if(variant>=5)NC_ASSERT(!strncmp(text,"io_diag tun_packet_monitor_reject=poll ",strlen("io_diag tun_packet_monitor_reject=poll ")));
        NC_ASSERT(!strcmp(stage_text,expected));
    }
}
const nc_test_case nc_packet8_path_tests[]={
    {"multi_io","packet_union_metadata_and_invalidation_use_tun",router_group_union_metadata_and_invalidation_use_tun},
    {"multi_io","packet_last_destination_keeps_strict_certificate",router_group_last_destination_keeps_strict_certificate},
    {"multi_io","packet_second_tunnel_handshake_arms_shared_path",router_group_second_tunnel_handshake_arms_shared_path},
    {"io","tun_packet_router_monitor_irrelevant_and_unchanged_events",router_monitor_irrelevant_and_unchanged_events},
    {"io","tun_packet_router_monitor_ipv4_and_gateway_changes",router_monitor_ipv4_and_gateway_changes},
    {"io","tun_packet_router_monitor_malformed_ipv6_and_unknown_events",router_monitor_malformed_ipv6_and_unknown_events},
    {"io","tun_packet_router_monitor_diagnostic_once_without_payload",router_monitor_diagnostic_once_without_payload},
    {"io","tun_packet_router_io_arm_and_pending_monitor_failure_reports_once",router_io_arm_and_pending_monitor_failure_reports_once},
    {"io","tun_packet_router_io_failed_setup_continues_tun_and_reports_once",router_io_failed_setup_continues_tun_and_reports_once},
    {"io","tun_packet_router_io_arms_and_monitor_disables_once",router_io_arms_and_monitor_disables_once},
    {"io","tun_packet_router_snapshot_and_optional_bypass",router_snapshot_and_optional_bypass},
    {"io","tun_packet_router_setup_failure_stages_and_cleanup",router_setup_failure_stages_and_cleanup},
    {"io","tun_packet_router_gso_socket_capabilities_and_fallback",router_io_gso_socket_capabilities_and_fallback},
    {"io","tun_packet_router_nohook_socket_and_bind_protocol_zero",router_io_nohook_socket_and_bind_protocol_zero},
    {"io","tun_packet_router_neighbour_and_monitor",router_neighbour_and_monitor},
    {"io","packet8_path_cold_snapshot",cold_snapshot},
    {"io","packet8_path_cold_monitor_bind_diagnostic",cold_monitor_bind_diagnostic},
    {"io","packet8_path_cold_link_loopback_down_diagnostic",cold_link_loopback_down_diagnostic},
    {"io","packet8_path_cold_link_attribute_type_diagnostic",cold_link_attribute_type_diagnostic},
    {"io","packet8_path_cold_link_unknown_attribute_size_diagnostic",cold_link_unknown_attribute_size_diagnostic},
    {"io","packet8_path_cold_link_unknown_attributes_all_diagnostic",cold_link_unknown_attributes_all_diagnostic},
    {"io","packet8_path_cold_link_unknown_all_records_stay_rejected",cold_link_unknown_all_records_stay_rejected},
    {"io","packet8_path_opaque202_absent_or_singleton_certifies_and_arms",opaque202_absent_or_singleton_certifies_and_arms},
    {"io","packet8_path_opaque202_wrong_shape_and_neighbor_ids_rejected",opaque202_wrong_shape_and_neighbor_ids_rejected},
    {"io","packet8_path_opaque202_preserves_critical_rejections",opaque202_preserves_critical_rejections},
    {"io","packet8_path_known_nested_link_metadata",known_nested_link_metadata},
    {"io","packet8_path_link_attribute_flags_rejected",link_attribute_flags_rejected},
    {"io","packet8_path_default_rule_disabled_suppression",default_rule_disabled_suppression},
    {"io","packet8_path_rule_suppression_metadata_rejected",rule_suppression_metadata_rejected},
    {"io","packet8_path_trusted_measurement_child",trusted_measurement_child},
    {"io","packet8_path_cold_rejections",cold_reject},
    {"io","packet8_path_owned_fd_cleanup",owned_fd_cleanup},
    {"io","packet8_path_own_tun_ipv4_broadcast_noarp",own_tun_ipv4_broadcast_noarp},
    {"io","packet8_path_own_tun_broadcast_bad_metadata",own_tun_broadcast_bad_metadata},
    {"io","packet8_path_own_tun_empty_arming",own_tun_empty_arming},
    {"io","packet8_path_own_tun_empty_arm_dump",own_tun_empty_arm_dump},
    {"io","packet8_path_own_tun_empty_post_arm",own_tun_empty_post_arm},
    {"io","packet8_path_own_tun_empty_ready",own_tun_empty_ready},
    {"io","packet8_path_empty_lladdr_bad_interface",empty_lladdr_bad_interface},
    {"io","packet8_path_own_tun_empty_bad_metadata",own_tun_empty_bad_metadata},
    {"io","packet8_path_arming_learning",arming_learning},
    {"io","packet8_path_arm_snapshot_race",arm_race},
    {"io","packet8_path_arm_incomplete_reject",incomplete_arm},
    {"io","packet8_path_ready_same_mac_nud",ready_nud},
    {"io","packet8_path_ready_invalid_neighbour",ready_invalid},
    {"io","packet8_path_config_events",config_events},
    {"io","packet8_path_monitor_bounds_and_loss",monitor_bounds},
    {"io","packet8_path_monitor_malformed",monitor_malformed},
    {"io","packet8_path_monitor_eintr_bounded",monitor_eintr_bounded},
    {"io","packet8_path_ipv6_parser_index_flags_and_empty",ipv6_parser_index_flags_and_empty},
    {"io","packet8_path_ipv6_parser_malformed_and_bounds",ipv6_parser_malformed_and_bounds},
    {"io","packet8_path_ipv6_wait_requires_two_stable_snapshots",ipv6_wait_requires_two_stable_snapshots},
    {"io","packet8_path_ipv6_wait_interruptions_reset_stability",ipv6_wait_interruptions_reset_stability},
    {"io","packet8_path_ipv6_wait_deadlines_clock_and_io_fail_closed",ipv6_wait_deadlines_clock_and_io_fail_closed},
    {"io","packet8_path_ipv6_settle_precedes_every_path_socket",ipv6_settle_precedes_every_path_socket}
};
const size_t nc_packet8_path_test_count=sizeof nc_packet8_path_tests/sizeof nc_packet8_path_tests[0];
