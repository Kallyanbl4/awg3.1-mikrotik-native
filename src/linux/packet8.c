#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "packet8.h"
#include "nc/crypto.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

struct nc_packet8 {
    nc_packet8_path *path;
    uint8_t frames[NC_PACKET8_CAPACITY][NC_PACKET8_FRAME_MAX];
    size_t lengths[NC_PACKET8_CAPACITY];
    struct iovec vectors[NC_PACKET8_CAPACITY];
    struct mmsghdr messages[NC_PACKET8_CAPACITY];
    struct sockaddr_ll address;
    uint8_t ethernet[14];
    unsigned head,count;
    bool blocked,failed,prepared;
    uint64_t deadline;
    nc_packet8_stats stats;
#ifdef NC_TESTING
    nc_packet8_test_ops ops;
#endif
};
#ifdef NC_TESTING
static nc_packet8_test_ops test_ops;
void nc_packet8_test_set_ops(const nc_packet8_test_ops *ops) {
    test_ops=ops ? *ops : (nc_packet8_test_ops){0};
}
nc_status nc_packet8_test_slot(const nc_packet8 *p,unsigned slot,nc_span *out) {
    if (!p || !out || slot>=NC_PACKET8_CAPACITY) return NC_INVALID;
    *out=(nc_span){p->frames[slot],NC_PACKET8_FRAME_MAX}; return NC_OK;
}
#endif
static void add(uint64_t *counter,uint64_t n) {
    *counter=n>UINT64_MAX-*counter ? UINT64_MAX : *counter+n;
}
static const nc_packet8_link *link_of(const nc_packet8 *p) {
    if (!p) return NULL;
#ifdef NC_TESTING
    if (p->ops.link) return p->ops.link(p->ops.userdata,p->path);
#endif
    return nc_packet8_path_link(p->path);
}
static bool path_ready(const nc_packet8 *p) {
#ifdef NC_TESTING
    if (p->ops.ready) return p->ops.ready(p->ops.userdata,p->path);
#endif
    return nc_packet8_path_ready(p->path);
}
static void path_close(nc_packet8 *p) {
    if (!p->path) return;
#ifdef NC_TESTING
    if (p->ops.close) p->ops.close(p->ops.userdata,p->path);else
#endif
    nc_packet8_path_close(p->path);
    p->path=NULL;
}
static nc_status fail_with(nc_packet8 *p,int error) {
    p->failed=true;nc_packet8_cancel(p);errno=error;return NC_SYS;
}
static nc_status fail(nc_packet8 *p) {
    return fail_with(p,EPROTO);
}
static bool unicast_mac(const uint8_t mac[6]) {
    uint8_t bits=0;for (unsigned i=0;i<6;++i) bits|=mac[i];
    return bits && !(mac[0]&1);
}
/* Gateway MAC is deliberately prepared after successful cold arm, not open.
 * A later arm/rekey only checks the pinned path and never rewrites metadata. */
static nc_status prepare(nc_packet8 *p) {
    const nc_packet8_link *l=link_of(p);
    if (!l || l->packet_fd<0 || l->monitor_fd<0 || !l->ifindex || l->ifindex>INT_MAX ||
        l->prefix_count>NC_PACKET8_PREFIX_MAX || !l->destination_count ||
        l->destination_count>NC_PACKET8_DESTINATION_MAX ||
        !unicast_mac(l->source_mac) || !unicast_mac(l->gateway_mac)) return fail(p);
    for (unsigned i=0;i<l->prefix_count;++i) if (l->prefixes[i].prefix>32) return fail(p);
    p->address=(struct sockaddr_ll){.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_IP),
        .sll_ifindex=(int)l->ifindex,.sll_halen=6};
    memcpy(p->address.sll_addr,l->gateway_mac,6);
    memcpy(p->ethernet,l->gateway_mac,6);memcpy(p->ethernet+6,l->source_mac,6);
    p->ethernet[12]=8;p->ethernet[13]=0;p->prepared=true;return NC_OK;
}
nc_status nc_packet8_open(const nc_settings *s,const nc_netplan *plan,unsigned ti,unsigned ei,
                         const char *name,nc_packet8 **out) {
    if (!out) return NC_INVALID;
    *out=NULL;
    if (!s || !plan || !name) return NC_INVALID;
    nc_packet8 *p=calloc(1,sizeof *p); if (!p) return NC_NOMEM;
    p->deadline=UINT64_MAX;
#ifdef NC_TESTING
    p->ops=test_ops;
    unsigned hooks=!!p->ops.open+!!p->ops.arm+!!p->ops.check+!!p->ops.ready+
        !!p->ops.link+!!p->ops.memory_bytes+!!p->ops.close;
    if (hooks && hooks!=7) { free(p);return NC_INVALID; }
    nc_status status=p->ops.open ? p->ops.open(p->ops.userdata,s,plan,ti,ei,name,&p->path) :
        nc_packet8_path_open(s,plan,ti,ei,name,&p->path);
#else
    nc_status status=nc_packet8_path_open(s,plan,ti,ei,name,&p->path);
#endif
    if (status!=NC_OK || !p->path) {
        path_close(p);nc_wipe(p,sizeof *p);free(p);return status==NC_OK ? NC_SYS : status;
    }
    for (unsigned i=0;i<NC_PACKET8_CAPACITY;++i) {
        p->vectors[i].iov_base=p->frames[i];
        p->messages[i].msg_hdr=(struct msghdr){.msg_name=&p->address,.msg_namelen=sizeof p->address,.msg_iovlen=1};
    }
    *out=p; return NC_OK;
}
nc_status nc_packet8_arm(nc_packet8 *p) {
    if (!p) return NC_INVALID;
    if (p->failed) return NC_SYS;
    if (p->prepared) return nc_packet8_check(p);
    nc_status status;
#ifdef NC_TESTING
    if (p->ops.arm) status=p->ops.arm(p->ops.userdata,p->path);else
#endif
    status=nc_packet8_path_arm(p->path);
    if (status!=NC_OK) return fail_with(p,errno ? errno : EIO);
    if (!path_ready(p)) return fail(p);
    return prepare(p);
}
nc_status nc_packet8_check(nc_packet8 *p) {
    if (!p) return NC_INVALID;
    if (p->failed) return NC_SYS;
    nc_status status;
#ifdef NC_TESTING
    if (p->ops.check) status=p->ops.check(p->ops.userdata,p->path);else
#endif
    status=nc_packet8_path_check(p->path);
    if (status!=NC_OK) return fail_with(p,errno ? errno : EIO);
    if (p->prepared && !path_ready(p)) return fail(p);
    return NC_OK;
}
bool nc_packet8_ready(const nc_packet8 *p) {
    return p && !p->failed && p->prepared && path_ready(p);
}
static unsigned checksum_sum(const uint8_t *ip) {
    unsigned sum=0;
    for (unsigned i=0;i<20;i+=2) sum+=((unsigned)ip[i]<<8)|ip[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return sum;
}
static bool in_prefix(const uint8_t source[4],const nc_packet8_ipv4_prefix *prefix) {
    unsigned bits=prefix->prefix;
    for (unsigned i=0;i<4;++i) {
        unsigned n=bits>=8 ? 8 : bits;
        uint8_t mask=(uint8_t)(n ? 255u<<(8-n) : 0);
        if ((source[i]&mask)!=(prefix->address[i]&mask)) return false;
        bits-=n;
    }
    return true;
}
bool nc_packet8_eligible(const nc_packet8 *p,nc_span ip) {
    if (!nc_packet8_ready(p) || !ip.data || ip.len<28 || ip.len>NC_PACKET8_IP_MAX) return false;
    const nc_packet8_link *l=link_of(p);const uint8_t *b=ip.data;
    if (!l || ip.len>l->mtu || l->prefix_count>NC_PACKET8_PREFIX_MAX ||
        l->destination_count>NC_PACKET8_DESTINATION_MAX || b[0]!=0x45 || b[1] || b[9]!=17 ||
        (((unsigned)b[2]<<8)|b[3])!=ip.len || (b[6]&0xbf) || b[7] || b[8]<=1 || checksum_sum(b)!=65535) return false;
    const uint8_t *source=b+12,*destination=b+16;
    if (!source[0] || source[0]==127 || source[0]>=224) return false;
    for (unsigned i=0;i<l->prefix_count;++i)
        if (l->prefixes[i].prefix>32 || in_prefix(source,&l->prefixes[i])) return false;
    bool match=false;
    for (unsigned i=0;i<l->destination_count;++i) {
        if (!memcmp(source,l->destinations[i],4)) return false;
        if (!memcmp(destination,l->destinations[i],4)) match=true;
    }
    return match;
}
unsigned nc_packet8_count(const nc_packet8 *p) { return p ? p->count : 0; }
bool nc_packet8_blocked(const nc_packet8 *p) { return p && p->blocked; }
nc_status nc_packet8_offer(nc_packet8 *p,nc_span ip) {
    if (!p) return NC_INVALID;
    if (p->failed) return NC_SYS;
    if (p->blocked) return NC_AGAIN;
    if (p->count==NC_PACKET8_CAPACITY) return NC_LIMIT;
    if (!nc_packet8_eligible(p,ip)) return NC_INVALID;
    unsigned slot=(p->head+p->count)%NC_PACKET8_CAPACITY;
    uint8_t *frame=p->frames[slot];memcpy(frame,p->ethernet,14);memcpy(frame+14,ip.data,ip.len);
    uint8_t *b=frame+14;--b[8];b[10]=b[11]=0;
    unsigned checksum=(~checksum_sum(b))&65535;b[10]=(uint8_t)(checksum>>8);b[11]=(uint8_t)checksum;
    p->lengths[slot]=14+ip.len;p->vectors[slot].iov_len=p->lengths[slot];
    ++p->count;add(&p->stats.offered,1);return NC_OK;
}
static nc_status retain(nc_packet8 *p,uint64_t now) {
    if (!p->blocked) {
        /* UINT64_MAX is the no-deadline sentinel, never a real deadline. */
        if (now>=UINT64_MAX-2000) return fail_with(p,EOVERFLOW);
        p->deadline=now+2000;p->blocked=true;
    }
    add(&p->stats.again,1);return NC_AGAIN;
}
static void accept_prefix(nc_packet8 *p,unsigned count) {
    for (unsigned i=0;i<count;++i) {
        unsigned slot=p->head;
        /* The tail is zero from allocation or its previous acceptance. */
        nc_wipe(p->frames[slot],p->lengths[slot]);
        p->lengths[slot]=0;p->vectors[slot].iov_len=0;
        p->head=(p->head+1)%NC_PACKET8_CAPACITY;--p->count;
    }
    add(&p->stats.accepted,count);
}
nc_status nc_packet8_flush(nc_packet8 *p,uint64_t now) {
    nc_status status=nc_packet8_tick(p,now);if (status!=NC_OK) return status;
    if (!p->count) return NC_OK;
    if (!nc_packet8_ready(p)) return fail(p);
    if (nc_packet8_check(p)!=NC_OK) return NC_SYS;
    const nc_packet8_link *l=link_of(p);if (!l || l->packet_fd<0) return fail(p);
    unsigned count=p->count;
    for (unsigned i=0;i<count;++i) {
        unsigned slot=(p->head+i)%NC_PACKET8_CAPACITY;
        p->messages[i].msg_hdr.msg_iov=&p->vectors[slot];p->messages[i].msg_len=0;
    }
    add(&p->stats.send_calls,1);int sent;
#ifdef NC_TESTING
    if (p->ops.sendmmsg) sent=p->ops.sendmmsg(p->ops.userdata,l->packet_fd,p->messages,count,MSG_DONTWAIT);else
#endif
    sent=sendmmsg(l->packet_fd,p->messages,count,MSG_DONTWAIT);
    if (sent<0) {
        if (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR) return retain(p,now);
        return fail_with(p,errno);
    }
    if (!sent || (unsigned)sent>count) return fail(p);
    bool lengths_ok=true;
    for (unsigned i=0;i<(unsigned)sent;++i) {
        unsigned slot=(p->head+i)%NC_PACKET8_CAPACITY;
        if (p->messages[i].msg_len!=p->lengths[slot]) lengths_ok=false;
    }
    /* A positive report transfers its whole prefix even if its lengths are
     * invalid. Never issue it again through either RAW or TUN. */
    accept_prefix(p,(unsigned)sent);
    if (!lengths_ok) return fail(p);
    if (p->count) { add(&p->stats.partial,1);return retain(p,now); }
    p->blocked=false;p->deadline=UINT64_MAX;return NC_OK;
}
nc_status nc_packet8_tick(nc_packet8 *p,uint64_t now) {
    if (!p) return NC_INVALID;
    if (p->failed) return NC_SYS;
    if (p->blocked && now>=p->deadline) return fail_with(p,ETIMEDOUT);
    return NC_OK;
}
uint64_t nc_packet8_deadline(const nc_packet8 *p) { return p ? p->deadline : UINT64_MAX; }
int nc_packet8_write_fd(const nc_packet8 *p) { const nc_packet8_link *l=link_of(p);return l ? l->packet_fd : -1; }
int nc_packet8_monitor_fd(const nc_packet8 *p) { const nc_packet8_link *l=link_of(p);return l ? l->monitor_fd : -1; }
void nc_packet8_cancel(nc_packet8 *p) {
    if (!p) return;
    add(&p->stats.cancelled,p->count);nc_wipe(p->frames,sizeof p->frames);
    memset(p->lengths,0,sizeof p->lengths);
    for (unsigned i=0;i<NC_PACKET8_CAPACITY;++i) { p->vectors[i].iov_len=0;p->messages[i].msg_len=0; }
    p->head=p->count=0;p->blocked=false;p->deadline=UINT64_MAX;
}
void nc_packet8_close(nc_packet8 *p) {
    if (!p) return;
    nc_packet8_cancel(p);
    path_close(p);
    nc_wipe(p,sizeof *p);free(p);
}
nc_status nc_packet8_statistics(const nc_packet8 *p,nc_packet8_stats *out) {
    if (!p || !out) return NC_INVALID;
    size_t path_bytes;
#ifdef NC_TESTING
    path_bytes=p->ops.memory_bytes ? p->ops.memory_bytes(p->ops.userdata,p->path) : nc_packet8_path_memory_bytes(p->path);
#else
    path_bytes=nc_packet8_path_memory_bytes(p->path);
#endif
    if (path_bytes>SIZE_MAX-sizeof *p) return NC_LIMIT;
    *out=p->stats;out->memory_bytes=sizeof *p+path_bytes;return NC_OK;
}
