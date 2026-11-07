#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "support.h"
#include "../src/linux/packet8.h"
#include <errno.h>
#include <limits.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <string.h>
#include <sys/socket.h>

typedef struct {
    nc_packet8_link link;
    bool ready;
    nc_status check_status;
    unsigned checks,closes,sends;
    int result[16],error[16],short_slot[16];
    unsigned sizes[16];
    size_t lengths[16][8];
    uint8_t frames[16][8][526];
} fixture;

static nc_status fake_open(void *u,const nc_settings *s,const nc_netplan *p,unsigned ti,unsigned ei,
                           const char *name,nc_packet8_path **out) {
    (void)s;(void)p;NC_ASSERT(ti==7 && ei==4 && !strcmp(name,"awg-test"));
    /* Real ARMING has no gateway MAC until authenticated outer UDP resolves it. */
    memset(((fixture *)u)->link.gateway_mac,0,6);
    *out=(nc_packet8_path *)u;return NC_OK;
}
static nc_status fake_arm(void *u,nc_packet8_path *p) {
    NC_ASSERT((void *)p==u);fixture *f=u;
    memcpy(f->link.gateway_mac,"\x02\xaa\xbb\xcc\xdd\xee",6);f->ready=true;return NC_OK;
}
static nc_status fake_check(void *u,nc_packet8_path *p) {
    fixture *f=u;NC_ASSERT((void *)p==u);++f->checks;return f->check_status;
}
static bool fake_ready(void *u,const nc_packet8_path *p) { NC_ASSERT((const void *)p==u);return ((fixture *)u)->ready; }
static const nc_packet8_link *fake_link(void *u,const nc_packet8_path *p) {
    NC_ASSERT((const void *)p==u);return &((fixture *)u)->link;
}
static size_t fake_memory(void *u,const nc_packet8_path *p) { NC_ASSERT((const void *)p==u);return 77; }
static void fake_close(void *u,nc_packet8_path *p) { NC_ASSERT((void *)p==u);++((fixture *)u)->closes; }
static int fake_send(void *u,int fd,struct mmsghdr *messages,unsigned count,int flags) {
    fixture *f=u;unsigned call=f->sends++;
    NC_ASSERT(call<16 && fd==71 && count>0 && count<=8 && (flags&MSG_DONTWAIT));
    f->sizes[call]=count;
    for (unsigned i=0;i<count;++i) {
        struct msghdr *m=&messages[i].msg_hdr;
        NC_ASSERT(m->msg_iovlen==1 && m->msg_iov && !m->msg_control && !m->msg_controllen);
        const struct sockaddr_ll *to=m->msg_name;
        NC_ASSERT(to && m->msg_namelen==sizeof *to && to->sll_family==AF_PACKET && to->sll_ifindex==4);
        NC_ASSERT(to->sll_halen==6 && !memcmp(to->sll_addr,f->link.gateway_mac,6));
        const uint8_t *proto=(const uint8_t *)&to->sll_protocol;
        NC_ASSERT(proto[0]==8 && proto[1]==0);
        size_t n=m->msg_iov[0].iov_len;NC_ASSERT(n>=42 && n<=526);
        f->lengths[call][i]=n;memcpy(f->frames[call][i],m->msg_iov[0].iov_base,n);
    }
    int result=f->result[call]==INT_MAX ? (int)count : f->result[call];
    if (result<0) { errno=f->error[call];return result; }
    for (unsigned i=0;i<count && i<(unsigned)result;++i) {
        messages[i].msg_len=(unsigned)messages[i].msg_hdr.msg_iov[0].iov_len;
        if (f->short_slot[call]==(int)i) --messages[i].msg_len;
    }
    return result;
}
static nc_packet8 *opened(fixture *f) {
    memset(f,0,sizeof *f);
    f->link=(nc_packet8_link){.packet_fd=71,.monitor_fd=72,.ifindex=4,.mtu=1400,
        .source_mac={2,0x11,0x22,0x33,0x44,0x55},.gateway_mac={2,0xaa,0xbb,0xcc,0xdd,0xee},
        .prefixes={{{172,31,32,2},24},{{192,168,5,1},32}},.prefix_count=2,
        .destinations={{10,10,31,3},{192,0,2,5}},.destination_count=2};
    for (unsigned i=0;i<16;++i) { f->result[i]=INT_MAX;f->short_slot[i]=-1; }
    nc_packet8_test_ops ops={f,fake_open,fake_arm,fake_check,fake_ready,fake_link,fake_memory,fake_close,fake_send};
    nc_packet8_test_set_ops(&ops);
    nc_settings s;nc_test_settings(&s);nc_netplan plan={0};nc_packet8 *p=NULL;
    NC_ASSERT(nc_packet8_open(&s,&plan,7,4,"awg-test",&p)==NC_OK && p);
    nc_packet8_test_set_ops(NULL); /* Live context must keep its own callbacks. */
    NC_ASSERT(!nc_packet8_ready(p) && nc_packet8_arm(p)==NC_OK && nc_packet8_ready(p));
    NC_ASSERT(nc_packet8_write_fd(p)==71 && nc_packet8_monitor_fd(p)==72);
    return p;
}
static void be16(uint8_t *p,unsigned n) { p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n; }
/* Independent fixture checksum, never calls production checksum code. */
static void checksum(uint8_t *p) {
    p[10]=p[11]=0;unsigned sum=0;
    for (unsigned i=0;i<20;i+=2) sum+=((unsigned)p[i]<<8)|p[i+1];
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    be16(p+10,(~sum)&65535);
}
static void packet(uint8_t *p,size_t n,unsigned id) {
    memset(p,0,n);p[0]=0x45;be16(p+2,(unsigned)n);be16(p+4,id);p[8]=64;p[9]=17;
    memcpy(p+12,"\x0a\x63\x02\x03",4);memcpy(p+16,"\x0a\x0a\x1f\x03",4);
    if (n>=28) { be16(p+20,0x1234);be16(p+22,0xfde8);be16(p+24,(unsigned)n-20); }
    for (size_t i=28;i<n;++i) p[i]=(uint8_t)(i+id);
    checksum(p);
}
static nc_packet8_stats stats(nc_packet8 *p) {
    nc_packet8_stats s;NC_ASSERT(nc_packet8_statistics(p,&s)==NC_OK);return s;
}
static void all_zero(nc_packet8 *p,unsigned slot) {
    nc_span data={0};NC_ASSERT(nc_packet8_test_slot(p,slot,&data)==NC_OK && data.len==526);
    for (size_t j=0;j<data.len;++j) NC_ASSERT(!data.data[j]);
}
static void fill(nc_packet8 *p,unsigned count) {
    uint8_t ip[28];for (unsigned i=0;i<count;++i) {
        packet(ip,sizeof ip,0x1234+i);NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,sizeof ip})==NC_OK);
    }
}

/* Break caught: accepting malformed headers or rejecting legal size endpoints. */
static void eligibility_ipv4_udp_boundaries(void) {
    fixture f;nc_packet8 *p=opened(&f);uint8_t ip[600];
    const size_t sizes[]={27,28,512,513};const bool want[]={false,true,true,false};
    for (unsigned i=0;i<4;++i) { packet(ip,sizes[i],0x1234);NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,sizes[i]})==want[i]); }
    const struct { unsigned byte,value; } bad[]={{0,0x46},{0,0x65},{1,1},{6,0x80},{6,0x20},{7,1},{8,0},{8,1},{9,6}};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        packet(ip,28,0x1234);ip[bad[i].byte]=(uint8_t)bad[i].value;checksum(ip);
        NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,28}));
    }
    packet(ip,28,0x1234);ip[8]=2;checksum(ip);NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,28}));
    ip[8]=255;checksum(ip);NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,28}));
    packet(ip,28,0x1234);ip[10]^=1;NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,28}));
    packet(ip,28,0x1234);NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,29}));
    NC_ASSERT(!nc_packet8_eligible(p,(nc_span){NULL,28}));
    f.link.mtu=27;NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,28}));
    f.link.mtu=1400;f.ready=false;NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,28}));
    nc_packet8_close(p);NC_ASSERT(f.closes==1);
}
/* Break caught: rejecting unfragmented DF1, or bypassing size/MTU bounds for DF1. */
static void eligibility_df0_df1_size_and_mtu_boundaries(void) {
    fixture f;nc_packet8 *p=opened(&f);uint8_t ip[513];
    const size_t sizes[]={27,28,512,513};const bool want[]={false,true,true,false};
    for (unsigned df=0;df<2;++df) {
        for (unsigned i=0;i<4;++i) {
            packet(ip,sizes[i],0x1234);ip[6]=(uint8_t)(df ? 0x40 : 0);checksum(ip);
            f.link.mtu=1400;
            NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,sizes[i]})==want[i]);
            if (want[i]) {
                f.link.mtu=(unsigned)sizes[i];
                NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,sizes[i]}));
                --f.link.mtu;
                NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,sizes[i]}));
            }
        }
    }
    nc_packet8_close(p);
}
/* Break caught: allowing reserved/MF/offset bits alongside the newly legal DF bit. */
static void eligibility_fragment_flags_stay_fallback(void) {
    fixture f;nc_packet8 *p=opened(&f);uint8_t ip[28];
    const uint8_t flags[][2]={{0x80,0},{0xc0,0},{0x20,0},{0x60,0},
        {1,0},{0x41,0},{2,0},{0x42,0},{4,0},{0x44,0},{8,0},{0x48,0},
        {0x10,0},{0x50,0},{0,1},{0x40,1},{0,0xff},{0x40,0xff}};
    for (unsigned i=0;i<sizeof flags/sizeof flags[0];++i) {
        packet(ip,sizeof ip,0x1234);ip[6]=flags[i][0];ip[7]=flags[i][1];checksum(ip);
        NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,sizeof ip}));
        NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,sizeof ip})==NC_INVALID);
        NC_ASSERT(!nc_packet8_count(p) && !stats(p).offered && !f.sends);
    }
    nc_packet8_close(p);
}
/* Break caught: raw bypass for local/martian sources or unpinned destinations. */
static void eligibility_source_and_destination_boundaries(void) {
    fixture f;nc_packet8 *p=opened(&f);uint8_t ip[28];
    const uint8_t sources[][4]={{0,1,2,3},{127,255,1,2},{224,0,0,1},{255,255,255,255},
        {172,31,32,0},{172,31,32,1},{172,31,32,255},{192,168,5,1},{10,10,31,3},{192,0,2,5},
        {172,31,31,255},{172,31,33,0},{192,168,5,2},{10,99,2,3},{223,255,255,254}};
    for (unsigned i=0;i<sizeof sources/sizeof sources[0];++i) {
        packet(ip,28,0x1234);memcpy(ip+12,sources[i],4);checksum(ip);
        NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,28})==(i>=10));
    }
    packet(ip,28,0x1234);memcpy(ip+16,f.link.destinations[1],4);be16(ip+20,1);be16(ip+22,65535);checksum(ip);
    NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,28}));
    ip[19]^=1;checksum(ip);NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,28}));
    f.link.prefix_count=1;f.link.prefixes[0]=(nc_packet8_ipv4_prefix){{198,18,128,1},17};
    const uint8_t boundary17[][4]={{198,18,127,255},{198,18,128,0},{198,18,255,255},{198,19,0,0}};
    const bool outside17[]={true,false,false,true};
    for (unsigned i=0;i<4;++i) {
        packet(ip,28,0x1234);memcpy(ip+12,boundary17[i],4);checksum(ip);
        NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,28})==outside17[i]);
    }
    f.link.prefixes[0]=(nc_packet8_ipv4_prefix){{192,168,5,2},31};
    for (unsigned last=1;last<=4;++last) {
        packet(ip,28,0x1234);memcpy(ip+12,"\xc0\xa8\x05\x00",4);ip[15]=(uint8_t)last;checksum(ip);
        NC_ASSERT(nc_packet8_eligible(p,(nc_span){ip,28})==(last==1 || last==4));
    }
    f.link.prefixes[0].prefix=0;packet(ip,28,0x1234);NC_ASSERT(!nc_packet8_eligible(p,(nc_span){ip,28}));
    nc_packet8_close(p);
}
/* Break caught: in-place plaintext edits, TTL/checksum error, changed UDP/ID. */
static void offer_copies_frame_and_only_ttl_checksum_change(void) {
    fixture f;nc_packet8 *p=opened(&f);uint8_t ip[512],before[512];
    packet(ip,28,0x1234);NC_ASSERT(ip[10]==0x33 && ip[11]==0x2b);memcpy(before,ip,28);
    NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,28})==NC_OK && !memcmp(ip,before,28));
    memset(ip,0xee,28);NC_ASSERT(nc_packet8_flush(p,100)==NC_OK && f.sends==1);
    const uint8_t eth[]={2,0xaa,0xbb,0xcc,0xdd,0xee,2,0x11,0x22,0x33,0x44,0x55,8,0};
    NC_ASSERT(f.lengths[0][0]==42 && !memcmp(f.frames[0][0],eth,14));
    before[8]=63;before[10]=0x34;before[11]=0x2b;
    NC_ASSERT(!memcmp(f.frames[0][0]+14,before,28));
    packet(ip,512,0x1234);memcpy(before,ip,512);
    NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,512})==NC_OK && nc_packet8_flush(p,101)==NC_OK);
    NC_ASSERT(!memcmp(ip,before,512) && f.lengths[1][0]==526);
    NC_ASSERT(!memcmp(f.frames[1][0]+14+12,before+12,500));
    nc_packet8_close(p);
}
/* Break caught: clearing DF1, mutating input, or changing forwarded bytes beyond TTL/checksum. */
static void offer_df1_preserves_flag_and_valid_checksum(void) {
    fixture f;nc_packet8 *p=opened(&f);uint8_t ip[512],before[512];
    const struct { size_t length;uint8_t before_hi,after_hi,lo; } cases[]={
        {28,0xf3,0xf4,0x2a},{512,0xf1,0xf2,0x46}};
    const uint8_t eth[]={2,0xaa,0xbb,0xcc,0xdd,0xee,2,0x11,0x22,0x33,0x44,0x55,8,0};
    for (unsigned i=0;i<sizeof cases/sizeof cases[0];++i) {
        size_t n=cases[i].length;packet(ip,n,0x1234);ip[6]=0x40;checksum(ip);
        NC_ASSERT(ip[10]==cases[i].before_hi && ip[11]==cases[i].lo);memcpy(before,ip,n);
        NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,n})==NC_OK && !memcmp(ip,before,n));
        memset(ip,0xee,n);NC_ASSERT(nc_packet8_flush(p,100+i)==NC_OK && f.sends==i+1);
        NC_ASSERT(f.lengths[i][0]==14+n && !memcmp(f.frames[i][0],eth,14));
        before[8]=63;before[10]=cases[i].after_hi;before[11]=cases[i].lo;
        NC_ASSERT(!memcmp(f.frames[i][0]+14,before,n));
    }
    NC_ASSERT(stats(p).offered==2 && stats(p).accepted==2);
    nc_packet8_close(p);
}
/* Break caught: offer I/O, overflow admission, stale plaintext after admission. */
static void offer_has_no_io_and_bounded_pool(void) {
    fixture f;nc_packet8 *p=opened(&f);unsigned checks=f.checks;fill(p,8);
    NC_ASSERT(nc_packet8_count(p)==8 && !f.sends && f.checks==checks);
    uint8_t ip[28];packet(ip,28,1);NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,28})==NC_LIMIT);
    NC_ASSERT(stats(p).offered==8 && stats(p).memory_bytes>=8*526+77);
    NC_ASSERT(nc_packet8_flush(p,100)==NC_OK && f.sends==1 && f.sizes[0]==8 && nc_packet8_count(p)==0);
    NC_ASSERT(stats(p).accepted==8 && stats(p).send_calls==1 && stats(p).cancelled==0);
    for (unsigned i=0;i<8;++i) all_zero(p,i);
    /* Drain a short batch so the next full batch straddles physical slot7. */
    fill(p,3);NC_ASSERT(nc_packet8_flush(p,101)==NC_OK && f.sizes[1]==3);
    fill(p,8);NC_ASSERT(nc_packet8_flush(p,102)==NC_OK && f.sizes[2]==8);
    for (unsigned i=0;i<8;++i) {
        NC_ASSERT(f.frames[2][i][18]==0x12 && f.frames[2][i][19]==0x34+i);all_zero(p,i);
    }
    NC_ASSERT(stats(p).offered==19 && stats(p).accepted==19 && stats(p).send_calls==3);
    nc_packet8_close(p);
}
/* Break caught: retrying accepted prefix, suffix mutation, partial wipe. */
static void partial_prefix_preserves_immutable_suffix(void) {
    for (unsigned n=1;n<8;++n) {
        fixture f;nc_packet8 *p=opened(&f);fill(p,8);f.result[0]=(int)n;
        uint8_t saved[8][526];
        for (unsigned i=0;i<8;++i) { nc_span s;NC_ASSERT(nc_packet8_test_slot(p,i,&s)==NC_OK);memcpy(saved[i],s.data,526); }
        NC_ASSERT(nc_packet8_flush(p,100)==NC_AGAIN && f.sends==1 && nc_packet8_count(p)==8-n);
        for (unsigned i=0;i<8;++i) {
            if (i<n) all_zero(p,i);else { nc_span s;NC_ASSERT(nc_packet8_test_slot(p,i,&s)==NC_OK);NC_ASSERT(!memcmp(saved[i],s.data,526)); }
        }
        NC_ASSERT(nc_packet8_flush(p,101)==NC_OK && f.sizes[1]==8-n);
        for (unsigned i=0;i<8-n;++i) NC_ASSERT(!memcmp(f.frames[1][i],f.frames[0][n+i],42));
        NC_ASSERT(stats(p).accepted==8 && stats(p).partial==1 && stats(p).send_calls==2);
        for (unsigned i=0;i<8;++i) all_zero(p,i);
        nc_packet8_close(p);
    }
}
/* Reuse long-frame slots across wrap, then release only the accepted prefix. */
static void accepted_wipe_preserves_mixed_reuse_suffix(void) {
    fixture f;
    nc_packet8 *p=opened(&f);
    uint8_t ip[NC_PACKET8_IP_MAX];
    for (unsigned i=0;i<NC_PACKET8_CAPACITY;++i) {
        packet(ip,sizeof ip,0x220a+i);
        NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,sizeof ip})==NC_OK);
    }
    NC_ASSERT(nc_packet8_flush(p,100)==NC_OK);
    for (unsigned i=0;i<NC_PACKET8_CAPACITY;++i) all_zero(p,i);

    /* Advance head to slot 7 so the next batch reuses slots 7, 0 and 1. */
    fill(p,NC_PACKET8_CAPACITY-1);
    NC_ASSERT(nc_packet8_flush(p,101)==NC_OK);
    const size_t lengths[]={28,284,36};
    const unsigned slots[]={NC_PACKET8_CAPACITY-1,0,1};
    uint8_t saved[3][NC_PACKET8_FRAME_MAX];
    for (unsigned i=0;i<3;++i) {
        packet(ip,lengths[i],0x330a+i);
        NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,lengths[i]})==NC_OK);
        nc_span frame={0};
        NC_ASSERT(nc_packet8_test_slot(p,slots[i],&frame)==NC_OK);
        NC_ASSERT(frame.len==sizeof saved[i]);
        memcpy(saved[i],frame.data,frame.len);
        for (size_t j=14+lengths[i];j<frame.len;++j) NC_ASSERT(!frame.data[j]);
    }

    f.result[2]=1;
    NC_ASSERT(nc_packet8_flush(p,102)==NC_AGAIN && nc_packet8_count(p)==2);
    all_zero(p,slots[0]);
    for (unsigned i=1;i<3;++i) {
        nc_span frame={0};
        NC_ASSERT(nc_packet8_test_slot(p,slots[i],&frame)==NC_OK);
        NC_ASSERT(frame.len==sizeof saved[i] && !memcmp(frame.data,saved[i],frame.len));
    }
    NC_ASSERT(nc_packet8_flush(p,103)==NC_OK && nc_packet8_count(p)==0);
    NC_ASSERT(f.sends==4 && f.sizes[3]==2);
    for (unsigned i=1;i<3;++i) {
        NC_ASSERT(f.lengths[3][i-1]==14+lengths[i]);
        NC_ASSERT(!memcmp(f.frames[3][i-1],saved[i],14+lengths[i]));
    }
    for (unsigned i=0;i<NC_PACKET8_CAPACITY;++i) all_zero(p,i);
    NC_ASSERT(stats(p).offered==18 && stats(p).accepted==18 && stats(p).partial==1);
    nc_packet8_close(p);
}
/* Break caught: inline EINTR retries, prefix replay, moving blocked deadline. */
static void again_eintr_single_call_deadline(void) {
    const int errors[]={EAGAIN,EINTR};
    for (unsigned k=0;k<2;++k) {
        fixture f;nc_packet8 *p=opened(&f);fill(p,3);f.result[0]=-1;f.error[0]=errors[k];f.result[1]=1;
        NC_ASSERT(nc_packet8_flush(p,100)==NC_AGAIN && f.sends==1 && nc_packet8_count(p)==3);
        NC_ASSERT(nc_packet8_blocked(p) && nc_packet8_deadline(p)==2100);
        uint8_t ip[28];packet(ip,28,99);NC_ASSERT(nc_packet8_offer(p,(nc_span){ip,28})==NC_AGAIN && stats(p).offered==3);
        NC_ASSERT(nc_packet8_tick(p,2099)==NC_OK && f.sends==1);
        NC_ASSERT(nc_packet8_flush(p,200)==NC_AGAIN && f.sends==2 && nc_packet8_deadline(p)==2100);
        NC_ASSERT(nc_packet8_flush(p,300)==NC_OK && f.sends==3 && !nc_packet8_blocked(p));
        NC_ASSERT(nc_packet8_deadline(p)==UINT64_MAX && stats(p).accepted==3 && stats(p).again==2);
        nc_packet8_close(p);
    }
}
/* Break caught: swallowing invalid send reports, hard errors, path invalidation. */
static void invalid_send_and_monitor_fail_stop(void) {
    for (unsigned kind=0;kind<6;++kind) {
        fixture f;nc_packet8 *p=opened(&f);fill(p,3);
        if (kind==0) f.result[0]=0;
        if (kind==1) f.result[0]=4;
        if (kind==2) { f.result[0]=1;f.short_slot[0]=0; }
        if (kind==3 || kind==4) { f.result[0]=-1;f.error[0]=kind==3 ? ENOBUFS : EIO; }
        if (kind==5) f.check_status=NC_SYS;
        NC_ASSERT(nc_packet8_flush(p,100)==NC_SYS && !nc_packet8_ready(p) && nc_packet8_count(p)==0);
        if (kind==2) NC_ASSERT(stats(p).accepted==1 && stats(p).cancelled==2);
        unsigned calls=f.sends;NC_ASSERT(calls==(kind==5 ? 0u : 1u));
        NC_ASSERT(nc_packet8_flush(p,101)==NC_SYS && nc_packet8_check(p)==NC_SYS && f.sends==calls);
        for (unsigned i=0;i<8;++i) all_zero(p,i);
        nc_packet8_close(p);
    }
}
/* Break caught: accepting expired suffix, extending deadline, overflow sentinel. */
static void deadline_expiry_and_overflow(void) {
    for (unsigned via_flush=0;via_flush<2;++via_flush) {
        fixture f;nc_packet8 *p=opened(&f);fill(p,2);f.result[0]=-1;f.error[0]=EAGAIN;
        NC_ASSERT(nc_packet8_flush(p,100)==NC_AGAIN && nc_packet8_tick(p,2099)==NC_OK);
        NC_ASSERT((via_flush ? nc_packet8_flush(p,2100) : nc_packet8_tick(p,2100))==NC_SYS);
        NC_ASSERT(f.sends==1 && !nc_packet8_count(p) && stats(p).cancelled==2);
        for (unsigned i=0;i<8;++i) all_zero(p,i);
        nc_packet8_close(p);
    }
    fixture f;nc_packet8 *p=opened(&f);fill(p,1);f.result[0]=-1;f.error[0]=EAGAIN;
    NC_ASSERT(nc_packet8_flush(p,UINT64_MAX-2000)==NC_SYS && !nc_packet8_count(p));
    NC_ASSERT(nc_packet8_deadline(p)==UINT64_MAX && stats(p).cancelled==1);all_zero(p,0);
    nc_packet8_close(p);
}
/* Break caught: cancel retransmit, counting accepted bytes as cancelled, wrong ops cleanup. */
static void cancel_wipes_only_unaccepted_frames(void) {
    fixture f;nc_packet8 *p=opened(&f);fill(p,8);f.result[0]=3;
    NC_ASSERT(nc_packet8_flush(p,100)==NC_AGAIN);nc_packet8_cancel(p);nc_packet8_cancel(p);
    NC_ASSERT(!nc_packet8_count(p) && !nc_packet8_blocked(p) && nc_packet8_deadline(p)==UINT64_MAX);
    NC_ASSERT(stats(p).accepted==3 && stats(p).cancelled==5 && stats(p).offered==8);
    for (unsigned i=0;i<8;++i) all_zero(p,i);
    NC_ASSERT(nc_packet8_flush(p,101)==NC_OK && f.sends==1);
    nc_packet8_close(p);NC_ASSERT(f.closes==1);nc_packet8_close(NULL);nc_packet8_cancel(NULL);
}

const nc_test_case nc_packet8_tests[]={
    {"io","packet8_eligibility_ipv4_udp_boundaries",eligibility_ipv4_udp_boundaries},
    {"io","packet8_eligibility_df0_df1_size_and_mtu_boundaries",eligibility_df0_df1_size_and_mtu_boundaries},
    {"io","packet8_eligibility_fragment_flags_stay_fallback",eligibility_fragment_flags_stay_fallback},
    {"io","packet8_eligibility_source_and_destination_boundaries",eligibility_source_and_destination_boundaries},
    {"io","packet8_offer_copies_frame_and_only_ttl_checksum_change",offer_copies_frame_and_only_ttl_checksum_change},
    {"io","packet8_offer_df1_preserves_flag_and_valid_checksum",offer_df1_preserves_flag_and_valid_checksum},
    {"io","packet8_offer_has_no_io_and_bounded_pool",offer_has_no_io_and_bounded_pool},
    {"io","packet8_partial_prefix_preserves_immutable_suffix",partial_prefix_preserves_immutable_suffix},
    {"io","packet8_accepted_wipe_preserves_mixed_reuse_suffix",accepted_wipe_preserves_mixed_reuse_suffix},
    {"io","packet8_again_eintr_single_call_deadline",again_eintr_single_call_deadline},
    {"io","packet8_invalid_send_and_monitor_fail_stop",invalid_send_and_monitor_fail_stop},
    {"io","packet8_deadline_expiry_and_overflow",deadline_expiry_and_overflow},
    {"io","packet8_cancel_wipes_only_unaccepted_frames",cancel_wipes_only_unaccepted_frames},
};
const size_t nc_packet8_test_count=sizeof nc_packet8_tests/sizeof nc_packet8_tests[0];
