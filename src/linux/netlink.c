#define NC_LINUX_INTERNAL
#include "io.h"
#include <inttypes.h>
#include <linux/fib_rules.h>
#include <linux/ipv6_route.h>
#include <linux/rtnetlink.h>
typedef union { struct nlmsghdr align; uint8_t bytes[512]; } request;
static struct nlmsghdr *start(nc_linux *io,request *r,unsigned type,size_t payload,unsigned flags) {
    memset(r,0,sizeof *r); struct nlmsghdr *h=(void *)r->bytes;
    h->nlmsg_len=NLMSG_LENGTH(payload); h->nlmsg_type=(uint16_t)type;
    h->nlmsg_flags=(uint16_t)(NLM_F_REQUEST|flags); h->nlmsg_seq=++io->seq; return h;
}
static void attr(struct nlmsghdr *h,unsigned type,const void *data,size_t size) {
    struct rtattr *a=(void *)((uint8_t *)h+NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type=(uint16_t)type; a->rta_len=(uint16_t)RTA_LENGTH(size); memcpy(RTA_DATA(a),data,size);
    h->nlmsg_len=(uint32_t)(NLMSG_ALIGN(h->nlmsg_len)+RTA_ALIGN(a->rta_len));
}
static bool send_request(int fd,const struct nlmsghdr *h) {
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    ssize_t n=sendto(fd,h,h->nlmsg_len,0,(const struct sockaddr *)&kernel,sizeof kernel);
    if (n<0) return false;
    if ((size_t)n==h->nlmsg_len) return true;
    errno=EIO; return false;
}
static ssize_t receive_kernel(int fd,void *buffer,size_t capacity) {
    struct sockaddr_nl from={0}; struct iovec vec={buffer,capacity};
    struct msghdr msg={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&vec,.msg_iovlen=1};
    ssize_t n=recvmsg(fd,&msg,MSG_DONTWAIT);
    if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
        struct pollfd watch={fd,POLLIN,0};
        int ready=poll(&watch,1,1000);
        if (ready<0) return -1;
        if (ready!=1 || !(watch.revents&POLLIN)) { errno=ready ? EPROTO : ETIMEDOUT; return -1; }
        n=recvmsg(fd,&msg,MSG_DONTWAIT);
    }
    if (n<0) return -1;
    if (n<(ssize_t)NLMSG_HDRLEN || (size_t)n>capacity || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) ||
        msg.msg_namelen!=sizeof from || from.nl_family!=AF_NETLINK || from.nl_pid || from.nl_groups) {
        errno=EPROTO; return -1;
    }
    return n;
}
/* One request at a time, bounded wait; never accept a raw/foreign ACK. */
static nc_status exchange(int fd,const struct nlmsghdr *h,request *reply,bool route,bool *uncertain) {
    if (!send_request(fd,h)) return NC_SYS;
    if (uncertain) *uncertain=true;
    ssize_t n=receive_kernel(fd,reply->bytes,sizeof reply->bytes);
    if (n<0) return NC_SYS;
    struct nlmsghdr *a=(void *)reply->bytes;
    if (a->nlmsg_len>(size_t)n || a->nlmsg_len<NLMSG_HDRLEN || a->nlmsg_seq!=h->nlmsg_seq) goto malformed;
    if (route && a->nlmsg_type==RTM_NEWROUTE && a->nlmsg_len>=NLMSG_LENGTH(sizeof(struct rtmsg))) return NC_OK;
    if (a->nlmsg_type!=NLMSG_ERROR || a->nlmsg_len<NLMSG_LENGTH(sizeof(struct nlmsgerr))) goto malformed;
    const struct nlmsgerr *e=NLMSG_DATA(a);
    if (e->msg.nlmsg_seq!=h->nlmsg_seq || e->msg.nlmsg_type!=h->nlmsg_type || e->msg.nlmsg_len!=h->nlmsg_len ||
        e->msg.nlmsg_flags!=h->nlmsg_flags || e->error>0 || e->error< -4095) goto malformed;
    if (uncertain) *uncertain=false;
    if (e->error) {
        errno=-e->error; return NC_SYS;
    }
    if (!route) return NC_OK;
malformed:
    errno=EPROTO; return NC_SYS;
}
nc_status nc_nl_gateway(nc_linux *io,nc_ipaddr gateway,unsigned *index) {
    request r,reply; struct nlmsghdr *h=start(io,&r,RTM_GETROUTE,sizeof(struct rtmsg),0);
    struct rtmsg *m=NLMSG_DATA(h); m->rtm_family=gateway.family==4 ? AF_INET : AF_INET6;
    m->rtm_dst_len=gateway.family==4 ? 32 : 128; attr(h,RTA_DST,gateway.addr,gateway.family==4 ? 4 : 16);
    if (exchange(io->nl,h,&reply,true,NULL)!=NC_OK) return NC_SYS;
    h=(void *)reply.bytes; m=NLMSG_DATA(h);
    if (m->rtm_family!=(gateway.family==4 ? AF_INET : AF_INET6) || m->rtm_type!=RTN_UNICAST) return NC_SYS;
    int len=RTM_PAYLOAD(h); unsigned found=0;
    for (struct rtattr *a=RTM_RTA(m); RTA_OK(a,len); a=RTA_NEXT(a,len)) {
        if (a->rta_type==RTA_OIF) { if (RTA_PAYLOAD(a)!=sizeof found || found) return NC_SYS; memcpy(&found,RTA_DATA(a),sizeof found); }
        if (a->rta_type==RTA_GATEWAY) return NC_SYS;
    }
    if (len || !found || found==io->tun_index) return NC_SYS;
    *index=found; return NC_OK;
}
nc_status nc_nl_link(nc_linux *io) {
    request r,reply; struct nlmsghdr *h=start(io,&r,RTM_NEWLINK,sizeof(struct ifinfomsg),NLM_F_ACK);
    struct ifinfomsg *m=NLMSG_DATA(h); m->ifi_family=AF_UNSPEC; m->ifi_index=(int)io->tun_index;
    m->ifi_flags=IFF_UP; m->ifi_change=IFF_UP;
    unsigned mtu=io->mtu; attr(h,IFLA_MTU,&mtu,sizeof mtu);
    uint32_t queue=NC_LINUX_TUN_TXQLEN; attr(h,IFLA_TXQLEN,&queue,sizeof queue);
    return exchange(io->nl,h,&reply,false,NULL);
}
enum { EGRESS_TABLE=240, EGRESS_GUARD_METRIC=32767 };

static int netlink_open(void) {
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if (fd<0) return -1;
    const struct sockaddr_nl local={.nl_family=AF_NETLINK};
    if (bind(fd,(const struct sockaddr *)&local,sizeof local)==0) return fd;
    int saved=errno; close(fd); errno=saved; return -1;
}

static bool replace_netlink(int *fd) {
    int fresh=netlink_open();
    if (fresh<0) return false;
    close(*fd); *fd=fresh; return true;
}

static bool attr_value(const struct rtattr *a,const void *value,size_t len) {
    return RTA_PAYLOAD(a)==len && !memcmp(RTA_DATA(a),value,len);
}

/* A dump can add canonical attributes which the create request omitted. */
static bool dump_default_attr(const struct rtattr *a,const struct nlmsghdr *wanted) {
    const uint32_t unset=UINT32_MAX;
    const uint8_t zero[16]={0};
    if (wanted->nlmsg_type==RTM_NEWRULE) {
        const struct fib_rule_hdr *m=NLMSG_DATA(wanted);
        uint32_t table=m->table;
        switch (a->rta_type) {
        case FRA_TABLE: return attr_value(a,&table,sizeof table);
        case FRA_SUPPRESS_PREFIXLEN: case FRA_SUPPRESS_IFGROUP: return attr_value(a,&unset,sizeof unset);
        case FRA_PAD: return !RTA_PAYLOAD(a);
        default: return false;
        }
    }
    const struct rtmsg *m=NLMSG_DATA(wanted);
    bool ipv6=m->rtm_family==AF_INET6;
    uint32_t table=m->rtm_table,metric=ipv6 ? IP6_RT_PRIO_USER : 0;
    switch (a->rta_type) {
    case RTA_TABLE: return attr_value(a,&table,sizeof table);
    case RTA_DST: return !m->rtm_dst_len && attr_value(a,zero,ipv6 ? 16 : 4);
    case RTA_PRIORITY: return attr_value(a,&metric,sizeof metric);
    case RTA_CACHEINFO: return ipv6 && RTA_PAYLOAD(a)==sizeof(struct rta_cacheinfo);
    case RTA_PREF: return ipv6 && attr_value(a,zero,1);
    default: return false;
    }
}

/* A malformed candidate cannot certify the object's absence. */
static int dump_matches_create(const struct nlmsghdr *record,const struct nlmsghdr *wanted,bool rule) {
    unsigned table_attr;
    bool table_missing;
    if (rule) {
        const struct fib_rule_hdr *m=NLMSG_DATA(record),*w=NLMSG_DATA(wanted);
        if (m->family!=w->family || m->dst_len!=w->dst_len || m->src_len!=w->src_len ||
            m->tos || m->res1 || m->res2 || m->action!=w->action ||
            (m->flags&~(unsigned)FIB_RULE_IIF_DETACHED) || (m->table && m->table!=w->table)) return 0;
        table_attr=FRA_TABLE; table_missing=!m->table && w->table;
    } else {
        const struct rtmsg *m=NLMSG_DATA(record),*w=NLMSG_DATA(wanted);
        uint8_t scope=w->rtm_family==AF_INET6 ? RT_SCOPE_UNIVERSE : w->rtm_scope;
        const unsigned state_flags=RTNH_F_DEAD|RTNH_F_LINKDOWN|RTM_F_OFFLOAD|RTM_F_TRAP|RTM_F_OFFLOAD_FAILED;
        if (m->rtm_family!=w->rtm_family || m->rtm_dst_len!=w->rtm_dst_len || m->rtm_src_len ||
            m->rtm_tos || m->rtm_protocol!=w->rtm_protocol || m->rtm_scope!=scope ||
            m->rtm_type!=w->rtm_type || (m->rtm_flags&~state_flags) ||
            (m->rtm_table && m->rtm_table!=w->rtm_table)) return 0;
        table_attr=RTA_TABLE; table_missing=!m->rtm_table && w->rtm_table;
    }
    size_t base=NLMSG_LENGTH(rule ? sizeof(struct fib_rule_hdr) : sizeof(struct rtmsg));
    const struct rtattr *expected[64]={0};
    uint64_t required=table_missing ? UINT64_C(1)<<table_attr : 0,seen=0;
    int left=(int)(wanted->nlmsg_len-base);
    for (const struct rtattr *a=(const void *)((const uint8_t *)wanted+base);RTA_OK(a,left);a=RTA_NEXT(a,left)) {
        expected[a->rta_type]=a;
        required|=UINT64_C(1)<<a->rta_type;
    }
    bool match=true;
    left=(int)(record->nlmsg_len-base);
    for (const struct rtattr *a=(const void *)((const uint8_t *)record+base);RTA_OK(a,left);a=RTA_NEXT(a,left)) {
        unsigned type=a->rta_type;
        if (type>=64) { match=false; continue; }
        if (seen&(UINT64_C(1)<<type)) return -1;
        seen|=UINT64_C(1)<<type;
        const struct rtattr *w=expected[type];
        if (w ? !attr_value(a,RTA_DATA(w),RTA_PAYLOAD(w)) : !dump_default_attr(a,wanted)) match=false;
    }
    if (left) return -1;
    return match && (seen&required)==required;
}

static int dump_done_error(const struct nlmsghdr *h,unsigned left) {
    int error=0;
    if (left!=NLMSG_ALIGN(h->nlmsg_len)) return EPROTO;
    if (h->nlmsg_len==NLMSG_HDRLEN) return 0;
    if (h->nlmsg_len!=NLMSG_LENGTH(sizeof error)) return EPROTO;
    memcpy(&error,NLMSG_DATA(h),sizeof error);
    return error<0 && error>=-4095 ? -error : error ? EPROTO : 0;
}

static int dump_find_create(nc_linux *io,int fd,const struct nlmsghdr *wanted) {
    bool rule=wanted->nlmsg_type==RTM_NEWRULE;
    size_t payload=rule ? sizeof(struct fib_rule_hdr) : sizeof(struct rtmsg);
    request req;
    struct nlmsghdr *query=start(io,&req,rule ? RTM_GETRULE : RTM_GETROUTE,payload,NLM_F_DUMP);
    *(uint8_t *)NLMSG_DATA(query)=*(const uint8_t *)NLMSG_DATA(wanted);
    if (!send_request(fd,query)) return -1;
    int matches=0;
    for (unsigned datagram=0;datagram<8;++datagram) {
        union { struct nlmsghdr align; uint8_t bytes[8192]; } reply;
        ssize_t received=receive_kernel(fd,reply.bytes,sizeof reply.bytes);
        if (received<0) return -1;
        unsigned left=(unsigned)received;
        for (const struct nlmsghdr *h=(const void *)reply.bytes;NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)) {
            if (h->nlmsg_seq!=query->nlmsg_seq || NLMSG_ALIGN(h->nlmsg_len)>left ||
                !(h->nlmsg_flags&NLM_F_MULTI) || (h->nlmsg_flags&NLM_F_DUMP_INTR)) goto malformed;
            if (h->nlmsg_type==NLMSG_DONE) {
                int error=dump_done_error(h,left);
                if (error) { errno=error; return -1; }
                return matches;
            }
            if (h->nlmsg_type!=wanted->nlmsg_type || h->nlmsg_len<NLMSG_LENGTH(payload)) goto malformed;
            int match=dump_matches_create(h,wanted,rule);
            if (match<0) goto malformed;
            matches+=match;
        }
        if (left) goto malformed;
    }
    errno=EOVERFLOW; return -1;
malformed:
    errno=EPROTO; return -1;
}

static bool rollback_create(nc_linux *io,int *fd,struct nlmsghdr *h) {
    /* Keep delayed ACKs on the retired socket, including during the rest of rollback. */
    if (!replace_netlink(fd)) return false;
    int matches=dump_find_create(io,*fd,h);
    if (matches<0) {
        int saved=errno; (void)replace_netlink(fd); errno=saved;
        return false;
    }
    if (!matches) return true;
    if (matches!=1) { errno=EEXIST; return false; }
    h->nlmsg_type=h->nlmsg_type==RTM_NEWRULE ? RTM_DELRULE : RTM_DELROUTE;
    h->nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK; h->nlmsg_seq=++io->seq;
    request reply; bool uncertain=false;
    if (exchange(*fd,h,&reply,false,&uncertain)==NC_OK) return true;
    if (uncertain) { int saved=errno; (void)replace_netlink(fd); errno=saved; }
    return false;
}

static nc_status change(nc_linux *io,int *fd,struct nlmsghdr *h,bool add,bool *unresolved) {
    request reply; bool uncertain=false;
    nc_status status=exchange(*fd,h,&reply,false,add ? &uncertain : NULL);
    if (uncertain) {
        int saved=errno;
        unsigned type=h->nlmsg_type;
        if (!rollback_create(io,fd,h)) {
            if (unresolved) *unresolved=true;
            fprintf(stderr,"warning field=netlink_create_cleanup type=%u errno=%d\n",type,errno);
        }
        errno=saved;
    }
    return status;
}

static nc_status change_route(nc_linux *io,int *fd,const nc_owned_route *route,uint8_t table,uint8_t type,bool add) {
    request r; struct nlmsghdr *h=start(io,&r,add ? RTM_NEWROUTE : RTM_DELROUTE,sizeof(struct rtmsg),
                                               NLM_F_ACK|(add ? NLM_F_CREATE|NLM_F_EXCL : 0));
    struct rtmsg *m=NLMSG_DATA(h); m->rtm_family=route->dst.family==4 ? AF_INET : AF_INET6;
    m->rtm_dst_len=route->dst.prefix; m->rtm_table=table; m->rtm_protocol=RTPROT_STATIC;
    m->rtm_scope=route->gateway.family || type==RTN_UNREACHABLE ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    m->rtm_type=type;
    if (route->dst.prefix) attr(h,RTA_DST,route->dst.addr,route->dst.family==4 ? 4 : 16);
    if (route->oif) attr(h,RTA_OIF,&route->oif,sizeof route->oif);
    if (route->gateway.family) attr(h,RTA_GATEWAY,route->gateway.addr,route->gateway.family==4 ? 4 : 16);
    if (type==RTN_UNREACHABLE) {
        const uint32_t metric=EGRESS_GUARD_METRIC;
        attr(h,RTA_PRIORITY,&metric,sizeof metric);
    }
    return change(io,fd,h,add,NULL);
}
nc_status nc_nl_route(nc_linux *io,const nc_owned_route *route,bool add) {
    return change_route(io,&io->nl,route,RT_TABLE_MAIN,RTN_UNICAST,add);
}

typedef struct {
    uint32_t table,priority,flags,attribute,value;
    unsigned family,action;
} egress_dump_metadata;

static bool reject_egress_dump(bool rules,const char *reason,unsigned index,
        const struct nlmsghdr *h,egress_dump_metadata m,int error) {
    fprintf(stderr,"error field=egress_preflight kind=%s reason=%s record=%u type=%u flags=%u "
                   "family=%u action=%u table=%" PRIu32 " priority=%" PRIu32 " record_flags=%" PRIu32
                   " attr=%" PRIu32 " value=%" PRIu32 " errno=%d\n",
        rules ? "rules" : "routes",reason,index,h ? h->nlmsg_type : 0,h ? h->nlmsg_flags : 0,
        m.family,m.action,m.table,m.priority,m.flags,m.attribute,m.value,error);
    errno=error;
    return false;
}

/* A dedicated namespace with the ordinary IPv4 RPDB keeps these priorities
 * private. Refuse custom rules or a pre-existing route in our reserved table. */
static const char *ordinary_rule(const struct nlmsghdr *h,unsigned index,egress_dump_metadata *metadata) {
    static const uint32_t tables[]={RT_TABLE_LOCAL,RT_TABLE_MAIN,RT_TABLE_DEFAULT};
    if (h->nlmsg_len<NLMSG_LENGTH(sizeof(struct fib_rule_hdr))) return "short_record";
    const struct fib_rule_hdr *m=NLMSG_DATA(h);
    metadata->family=m->family; metadata->action=m->action; metadata->flags=m->flags; metadata->table=m->table;
    if (m->family!=AF_INET || m->dst_len || m->src_len || m->tos || m->res1 || m->res2 ||
        m->action!=FR_ACT_TO_TBL || (m->flags&~(unsigned)FIB_RULE_PERMANENT)) return "rule_header";
    bool have_table=false,have_priority=false,have_protocol=false,have_suppress=false,have_ifgroup=false;
    int left=(int)(h->nlmsg_len-NLMSG_LENGTH(sizeof *m));
    const struct rtattr *a=(const void *)((const uint8_t *)m+NLMSG_ALIGN(sizeof *m));
    for (;RTA_OK(a,left);a=RTA_NEXT(a,left)) {
        metadata->attribute=a->rta_type; metadata->value=0;
        switch (a->rta_type) {
        case FRA_TABLE: {
            uint32_t value;
            if (have_table || RTA_PAYLOAD(a)!=sizeof value) return "table_attribute";
            memcpy(&value,RTA_DATA(a),sizeof value);
            metadata->value=value;
            if (metadata->table && metadata->table!=value) return "table_mismatch";
            metadata->table=value; have_table=true; break;
        }
        case FRA_PRIORITY:
            if (have_priority || RTA_PAYLOAD(a)!=sizeof metadata->priority) return "priority_attribute";
            memcpy(&metadata->priority,RTA_DATA(a),sizeof metadata->priority); have_priority=true; break;
        case FRA_PROTOCOL:
            if (have_protocol || RTA_PAYLOAD(a)!=1) return "protocol_attribute";
            have_protocol=true; break;
        case FRA_SUPPRESS_PREFIXLEN: {
            uint32_t value;
            if (have_suppress || RTA_PAYLOAD(a)!=sizeof value) return "suppress_attribute";
            memcpy(&value,RTA_DATA(a),sizeof value);
            metadata->value=value;
            if (value!=UINT32_MAX) return "rule_suppression";
            have_suppress=true; break;
        }
        case FRA_PAD:
            if (RTA_PAYLOAD(a)) return "pad_attribute";
            break;
        case FRA_SUPPRESS_IFGROUP:
            if (have_ifgroup || RTA_PAYLOAD(a)!=sizeof metadata->value) return "ifgroup_attribute";
            memcpy(&metadata->value,RTA_DATA(a),sizeof metadata->value);
            if (metadata->value!=UINT32_MAX) return "rule_ifgroup";
            have_ifgroup=true; break;
        default: return "rule_attribute";
        }
    }
    metadata->attribute=metadata->value=0;
    if (left) return "record_alignment";
    if (index>=3) return "extra_rule";
    if (metadata->table!=tables[index]) return "rule_order";
    return NULL;
}

static const char *outside_egress_table(const struct nlmsghdr *h,egress_dump_metadata *metadata) {
    if (h->nlmsg_len<NLMSG_LENGTH(sizeof(struct rtmsg))) return "short_record";
    const struct rtmsg *m=NLMSG_DATA(h);
    metadata->family=m->rtm_family; metadata->action=m->rtm_type;
    metadata->flags=m->rtm_flags; metadata->table=m->rtm_table;
    if (m->rtm_family!=AF_INET) return "route_family";
    if (m->rtm_table==EGRESS_TABLE) return "table_occupied";
    int left=RTM_PAYLOAD(h); bool have_table=false;
    for (const struct rtattr *a=RTM_RTA(m);RTA_OK(a,left);a=RTA_NEXT(a,left)) {
        if (a->rta_type!=RTA_TABLE) continue;
        uint32_t table;
        if (have_table || RTA_PAYLOAD(a)!=sizeof table) return "table_attribute";
        memcpy(&table,RTA_DATA(a),sizeof table);
        metadata->table=table;
        if (table==EGRESS_TABLE) return "table_occupied";
        have_table=true;
    }
    return left ? "record_alignment" : NULL;
}

static bool egress_preflight_dump(nc_linux *io,bool rules) {
    request req;
    struct nlmsghdr *h=start(io,&req,rules ? RTM_GETRULE : RTM_GETROUTE,
                            rules ? sizeof(struct fib_rule_hdr) : sizeof(struct rtmsg),NLM_F_DUMP);
    *(uint8_t *)NLMSG_DATA(h)=AF_INET;
    egress_dump_metadata empty={0};
    if (!send_request(io->egress.nl,h)) return reject_egress_dump(rules,"send",0,h,empty,errno);
    uint32_t seq=h->nlmsg_seq;
    unsigned count=0; uint32_t priorities[3]={0};
    for (unsigned datagram=0;datagram<8;++datagram) {
        union { struct nlmsghdr align; uint8_t bytes[8192]; } reply;
        ssize_t received=receive_kernel(io->egress.nl,reply.bytes,sizeof reply.bytes);
        if (received<0) return reject_egress_dump(rules,"receive",count,NULL,empty,errno);
        unsigned left=(unsigned)received;
        for (h=(void *)reply.bytes;NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)) {
            if (h->nlmsg_seq!=seq || NLMSG_ALIGN(h->nlmsg_len)>left)
                return reject_egress_dump(rules,"message_header",count,h,empty,EPROTO);
            if (h->nlmsg_type==NLMSG_ERROR && h->nlmsg_len>=NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                const struct nlmsgerr *e=NLMSG_DATA(h);
                int error=e->error<0 && e->error>=-4095 ? -e->error : EPROTO;
                return reject_egress_dump(rules,"kernel_error",count,h,empty,error);
            }
            if (!(h->nlmsg_flags&NLM_F_MULTI) || (h->nlmsg_flags&NLM_F_DUMP_INTR))
                return reject_egress_dump(rules,"message_flags",count,h,empty,EPROTO);
            if (h->nlmsg_type==NLMSG_DONE) {
                int error=0;
                if (h->nlmsg_len!=NLMSG_HDRLEN) {
                    if (h->nlmsg_len!=NLMSG_LENGTH(sizeof error))
                        return reject_egress_dump(rules,"done_size",count,h,empty,EPROTO);
                    memcpy(&error,NLMSG_DATA(h),sizeof error);
                }
                if (error || left!=NLMSG_ALIGN(h->nlmsg_len))
                    return reject_egress_dump(rules,"done_payload",count,h,empty,
                        error<0 && error>=-4095 ? -error : EPROTO);
                if (rules) {
                    if (count!=3) return reject_egress_dump(rules,"rule_count",count,h,empty,EPROTO);
                    bool standard=priorities[0]==0 && priorities[1]==32766 && priorities[2]==32767;
                    io->egress.table_guard=!standard;
                    io->egress.lookup_priority=standard ? 32764 : priorities[0];
                }
                return true;
            }
            if (h->nlmsg_type!=(rules ? RTM_NEWRULE : RTM_NEWROUTE))
                return reject_egress_dump(rules,"message_type",count,h,empty,EPROTO);
            egress_dump_metadata metadata={0};
            const char *reason=rules ? ordinary_rule(h,count,&metadata) : outside_egress_table(h,&metadata);
            if (reason) return reject_egress_dump(rules,reason,count,h,metadata,EPROTO);
            if (rules) {
                if (count && metadata.priority<=priorities[count-1])
                    return reject_egress_dump(rules,"rule_priority_order",count,h,metadata,EPROTO);
                priorities[count]=metadata.priority;
            }
            ++count;
        }
        if (left) return reject_egress_dump(rules,"datagram_alignment",count,NULL,empty,EPROTO);
    }
    return reject_egress_dump(rules,"datagram_limit",count,NULL,empty,EOVERFLOW);
}

static nc_status egress_rule(nc_linux *io,bool lookup,bool add,bool *unresolved) {
    request req;
    struct nlmsghdr *h=start(io,&req,add ? RTM_NEWRULE : RTM_DELRULE,sizeof(struct fib_rule_hdr),
                            NLM_F_ACK|(add ? NLM_F_CREATE|NLM_F_EXCL : 0));
    struct fib_rule_hdr *m=NLMSG_DATA(h);
    m->family=AF_INET; m->src_len=io->tunnel_count>1 ? 0 : 32;
    m->table=lookup ? EGRESS_TABLE : RT_TABLE_UNSPEC;
    m->action=lookup ? FR_ACT_TO_TBL : FR_ACT_UNREACHABLE;
    /* Linux appends equal-priority rules. Keep a nonstandard local lookup
     * first so route input for ARP can resolve the container address. */
    uint32_t priority=lookup ? io->egress.lookup_priority : 32765;
    const uint8_t protocol=RTPROT_STATIC;
    if (io->tunnel_count<=1) attr(h,FRA_SRC,io->egress.source,sizeof io->egress.source);
    attr(h,FRA_IIFNAME,io->egress.ingress,strlen(io->egress.ingress)+1);
    attr(h,FRA_PRIORITY,&priority,sizeof priority);
    attr(h,FRA_PROTOCOL,&protocol,sizeof protocol);
    return change(io,&io->egress.nl,h,add,unresolved);
}

static nc_status egress_default(nc_linux *io,bool add) {
    nc_owned_route route={.dst={.family=4},.oif=io->tun_index};
    return change_route(io,&io->egress.nl,&route,EGRESS_TABLE,RTN_UNICAST,add);
}

static nc_status egress_guard(nc_linux *io,bool add) {
    if (!io->egress.table_guard) return egress_rule(io,false,add,NULL);
    /* An unreachable default also handles adjacent priorities and
     * remains in the private table if the TUN dies. */
    nc_owned_route route={.dst={.family=4}};
    return change_route(io,&io->egress.nl,&route,EGRESS_TABLE,RTN_UNREACHABLE,add);
}

nc_status nc_nl_egress_open(nc_linux *io,const nc_cidr *source) {
    struct ifreq ingress={.ifr_ifindex=(int)io->gateway4_index};
    if (ioctl(io->tunnel.udp,SIOCGIFNAME,&ingress)<0 || !ingress.ifr_name[0] ||
        !memchr(ingress.ifr_name,0,IFNAMSIZ)) return NC_SYS;
    /* A rejected multipart dump or an uncertain policy ACK must not consume
     * acknowledgments for the separately owned main-table host routes. */
    io->egress.nl=netlink_open();
    if (io->egress.nl<0) return NC_SYS;
    if (!egress_preflight_dump(io,true) || !egress_preflight_dump(io,false)) return NC_SYS;
    memcpy(io->egress.source,source->addr,sizeof io->egress.source);
    memcpy(io->egress.ingress,ingress.ifr_name,sizeof io->egress.ingress);
    if (egress_guard(io,true)!=NC_OK) return NC_SYS;
    io->egress.guard_owned=true;
    if (egress_default(io,true)!=NC_OK) return NC_SYS;
    io->egress.default_owned=true;
    if (egress_rule(io,true,true,&io->egress.lookup_uncertain)!=NC_OK) return NC_SYS;
    io->egress.lookup_owned=true;
    return NC_OK;
}

void nc_nl_egress_close(nc_linux *io) {
    if (io->egress.lookup_owned && egress_rule(io,true,false,NULL)!=NC_OK)
        io->egress.lookup_uncertain=true;
    if (io->egress.default_owned && egress_default(io,false)!=NC_OK)
        fprintf(stderr,"warning field=egress_default_cleanup line=0 code=SYS\n");
    if (io->egress.lookup_uncertain) {
        fprintf(stderr,"warning field=egress_lookup_cleanup line=0 code=SYS reason=guard_retained\n");
    } else if (io->egress.guard_owned && egress_guard(io,false)!=NC_OK) {
        fprintf(stderr,"warning field=egress_guard_cleanup line=0 code=SYS\n");
    }
    close(io->egress.nl); io->egress.nl=-1;
}
static bool monotonic_ms(uint64_t *now) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)<0 || t.tv_sec<0 || t.tv_nsec<0 || t.tv_nsec>=1000000000 ||
        (uint64_t)t.tv_sec>(UINT64_MAX-1000)/1000) return false;
    *now=(uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000; return true;
}
static nc_tun_diagnostics link_diagnostics(const uint8_t *bytes,size_t size,uint32_t seq,uint32_t port,
                                         unsigned index,const char *name) {
    nc_tun_diagnostics unknown={0},d={0};
    if (size<NLMSG_LENGTH(sizeof(struct ifinfomsg))) return unknown;
    const struct nlmsghdr *h=(const void *)bytes;
    if (h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)) || h->nlmsg_len>size ||
        NLMSG_ALIGN(h->nlmsg_len)!=size || h->nlmsg_type!=RTM_NEWLINK || h->nlmsg_flags ||
        h->nlmsg_seq!=seq || h->nlmsg_pid!=port) return unknown;
    const struct ifinfomsg *m=NLMSG_DATA(h);
    if (m->ifi_index<=0 || (unsigned)m->ifi_index!=index || m->ifi_family!=AF_UNSPEC) return unknown;
    unsigned names=0,stats=0,queues=0; bool named=false;
    int left=(int)(h->nlmsg_len-NLMSG_LENGTH(sizeof *m));
    const struct rtattr *a=(const void *)(bytes+NLMSG_LENGTH(sizeof *m));
    for (;RTA_OK(a,left);a=RTA_NEXT(a,left)) {
        size_t length=RTA_PAYLOAD(a);
        if (a->rta_type==IFLA_IFNAME) {
            ++names; named=length==strlen(name)+1 && !memcmp(RTA_DATA(a),name,length);
        } else if (a->rta_type==IFLA_STATS64) {
            ++stats;
            /* The first eight u64 fields are stable across UAPI versions.
             * Attributes have only four-byte alignment, including on ARMv7. */
            if (length>=8*sizeof(uint64_t)) {
                uint64_t values[8]; memcpy(values,RTA_DATA(a),sizeof values);
                d.rx_packets=values[0]; d.tx_packets=values[1]; d.rx_bytes=values[2]; d.tx_bytes=values[3];
                d.rx_errors=values[4]; d.tx_errors=values[5]; d.rx_dropped=values[6]; d.tx_dropped=values[7];
                d.stats_ok=true;
            }
        } else if (a->rta_type==IFLA_TXQLEN) {
            ++queues;
            if (length==sizeof d.txqlen) { memcpy(&d.txqlen,RTA_DATA(a),sizeof d.txqlen); d.txqlen_ok=true; }
        }
    }
    if (left || names!=1 || !named) return unknown;
    if (stats!=1 || !d.stats_ok) {
        d.stats_ok=false; d.rx_packets=d.tx_packets=d.rx_bytes=d.tx_bytes=0;
        d.rx_errors=d.tx_errors=d.rx_dropped=d.tx_dropped=0;
    }
    if (queues!=1 || !d.txqlen_ok) { d.txqlen_ok=false; d.txqlen=0; }
    return d;
}
nc_tun_diagnostics nc_nl_tun_diagnostics(nc_linux *io) {
    nc_tun_diagnostics unknown={0}; uint64_t now;
    if (!io || io->nl<0 || io->tun<0 || !io->tun_index || io->tun_index>INT_MAX ||
        !io->tun_name[0] || strnlen(io->tun_name,IFNAMSIZ)==IFNAMSIZ || !monotonic_ms(&now) ||
        now>UINT64_MAX-1000) return unknown;
    uint64_t deadline=now+1000;
    struct sockaddr_nl local={0}; socklen_t local_size=sizeof local;
    if (getsockname(io->nl,(struct sockaddr *)&local,&local_size)<0 || local_size!=sizeof local ||
        local.nl_family!=AF_NETLINK || !local.nl_pid || local.nl_groups) return unknown;
    request r; struct nlmsghdr *h=start(io,&r,RTM_GETLINK,sizeof(struct ifinfomsg),0);
    struct ifinfomsg *m=NLMSG_DATA(h); m->ifi_family=AF_UNSPEC; m->ifi_index=(int)io->tun_index;
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    ssize_t sent=sendto(io->nl,h,h->nlmsg_len,MSG_DONTWAIT,(const struct sockaddr *)&kernel,sizeof kernel);
    if (sent<0 || (size_t)sent!=h->nlmsg_len) return unknown;
    union { struct nlmsghdr align; uint8_t bytes[8192]; } reply;
    /* A fixed attempt bound also limits an interrupted/foreign datagram flood;
     * all waits share one deadline. No ACK or dump was requested. */
    for (unsigned attempt=0;attempt<4;++attempt) {
        if (!monotonic_ms(&now) || now>=deadline) return unknown;
        struct sockaddr_nl from={0}; struct iovec vec={reply.bytes,sizeof reply.bytes};
        struct msghdr msg={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&vec,.msg_iovlen=1};
        ssize_t n=recvmsg(io->nl,&msg,MSG_DONTWAIT);
        if (n<0) {
            if (errno==EINTR) continue;
            if (errno!=EAGAIN && errno!=EWOULDBLOCK) return unknown;
            if (!monotonic_ms(&now) || now>=deadline) return unknown;
            struct pollfd fd={io->nl,POLLIN,0};
            int ready=poll(&fd,1,(int)(deadline-now));
            if (ready<0 && errno==EINTR) continue;
            if (ready!=1 || fd.revents!=POLLIN) return unknown;
            continue;
        }
        if (n<=0 || (size_t)n>sizeof reply.bytes || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) ||
            msg.msg_namelen!=sizeof from || from.nl_family!=AF_NETLINK || from.nl_pid!=0 || from.nl_groups!=0 ||
            !monotonic_ms(&now) || now>=deadline) return unknown;
        return link_diagnostics(reply.bytes,(size_t)n,h->nlmsg_seq,local.nl_pid,io->tun_index,io->tun_name);
    }
    return unknown;
}
