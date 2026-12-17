#include "support.h"
#include "../src/linux/tun_writer.h"
#include <string.h>

/* Small independent IPv4/TCP fixtures; addresses/ports never leave memory. */
static uint16_t sum16(const uint8_t *p,size_t len,uint32_t sum) {
    for (;len>=2;p+=2,len-=2) sum+=((uint32_t)p[0]<<8)|p[1];
    if (len) sum+=(uint32_t)p[0]<<8;
    while (sum>>16) sum=(sum&65535u)+(sum>>16);
    return (uint16_t)~sum;
}
static void put16(uint8_t *p,uint16_t value) {p[0]=(uint8_t)(value>>8);p[1]=(uint8_t)value;}
static void put32(uint8_t *p,uint32_t value) {
    p[0]=(uint8_t)(value>>24);p[1]=(uint8_t)(value>>16);p[2]=(uint8_t)(value>>8);p[3]=(uint8_t)value;
}
static void fix(uint8_t *p,size_t len) {
    p[10]=p[11]=p[36]=p[37]=0;
    put16(p+10,sum16(p,20,0));
    uint32_t pseudo=6+(uint32_t)(len-20);
    for (unsigned i=12;i<20;i+=2) pseudo+=((uint32_t)p[i]<<8)|p[i+1];
    put16(p+36,sum16(p+20,len-20,pseudo));
}
static void make(uint8_t *p,uint32_t seq) {
    memset(p,0,60);p[0]=0x45;put16(p+2,60);p[8]=64;p[9]=6;p[12]=11;p[16]=12;
    put16(p+20,100);put16(p+22,200);put32(p+24,seq);put32(p+28,10);
    p[32]=0x60;p[33]=0x10;put16(p+34,1000);p[40]=1;p[41]=1;p[42]=1;p[43]=1;
    memset(p+44,42,16);fix(p,60);
}
static size_t batch(uint8_t packets[16][60],unsigned count,nc_tun_packet_gso_stats *stats,nc_tun_packet_gso *out) {
    const uint8_t *pointers[16];size_t sizes[16];const uint8_t mac[6]={2};
    for (unsigned i=0;i<count;++i) {pointers[i]=packets[i];sizes[i]=60;}
    return nc_tun_packet_tcp_batch(out,mac,mac,pointers,sizes,count,8,stats);
}
static void tcp_diag_flow_boundaries(void) {
    for (unsigned reason=0;reason<NC_TCP_FLOW_REASONS;++reason) {
        uint8_t p[16][60];make(p[0],100);make(p[1],116);
        switch (reason) {
        case NC_TCP_FLOW_TUPLE:p[1][23]^=1;break;
        case NC_TCP_FLOW_OPTS:p[1][43]=2;break;
        case NC_TCP_FLOW_ACKWIN:p[1][29]^=1;break;
        case NC_TCP_FLOW_PSH:p[0][33]=0x18;break;
        case NC_TCP_FLOW_IPF:p[1][8]=63;break;
        case NC_TCP_FLOW_PARSE:p[1][33]=0x11;break;
        }
        fix(p[0],60);fix(p[1],60);
        nc_tun_packet_gso_stats stats={.diag_tcp=true};nc_tun_packet_gso out;
        NC_ASSERT(batch(p,2,&stats,&out)==1 && stats.refuse_flow==1);
        for (unsigned i=0;i<NC_TCP_FLOW_REASONS;++i) NC_ASSERT(stats.tcp_diag.flow[i]==(i==reason));
        NC_ASSERT(!stats.tcp_diag.end_batch);
    }
    /* ACK and window changes share a category; tuple wins over options. */
    uint8_t p[16][60];make(p[0],100);make(p[1],116);p[1][35]^=1;fix(p[1],60);
    nc_tun_packet_gso_stats stats={.diag_tcp=true};nc_tun_packet_gso out;
    NC_ASSERT(batch(p,2,&stats,&out)==1 && stats.tcp_diag.flow[NC_TCP_FLOW_ACKWIN]==1);
    make(p[1],116);p[1][12]^=1;p[1][43]=2;fix(p[1],60);memset(&stats,0,sizeof stats);stats.diag_tcp=true;
    NC_ASSERT(batch(p,2,&stats,&out)==1 && stats.tcp_diag.flow[NC_TCP_FLOW_TUPLE]==1);
}
static void tcp_diag_sequence_and_end_batch(void) {
    const uint32_t sequences[]={117,99,0,UINT32_MAX-20};
    const uint32_t firsts[]={100,100,UINT32_MAX-16,UINT32_MAX-16};
    const unsigned directions[]={0,1,0,1};
    for (unsigned test=0;test<4;++test) {
        uint8_t p[16][60];make(p[0],firsts[test]);make(p[1],sequences[test]);
        nc_tun_packet_gso_stats stats={.diag_tcp=true};nc_tun_packet_gso out;
        NC_ASSERT(batch(p,2,&stats,&out)==1 && stats.refuse_seq==1 && !stats.tcp_diag.end_batch);
        NC_ASSERT(stats.tcp_diag.seq[directions[test]]==1 && !stats.tcp_diag.seq[1-directions[test]]);
    }
    for (unsigned count=1;count<=8;++count) {
        uint8_t p[16][60];for (unsigned i=0;i<count;++i) make(p[i],UINT32_MAX-16+i*16);
        nc_tun_packet_gso_stats stats={.diag_tcp=true};nc_tun_packet_gso out;
        NC_ASSERT(batch(p,count,&stats,&out)==count && stats.tcp_diag.end_batch==1 && !stats.refuse_seq);
    }
    uint8_t p[16][60];for (unsigned i=0;i<9;++i) make(p[i],100+i*16);
    nc_tun_packet_gso_stats stats={.diag_tcp=true};nc_tun_packet_gso out;
    NC_ASSERT(batch(p,9,&stats,&out)==8 && stats.refuse_size==1 && stats.tcp_diag.refuse_size==1 && !stats.tcp_diag.end_batch);
    make(p[0],100);make(p[1],116);p[1][59]^=1;memset(&stats,0,sizeof stats);stats.diag_tcp=true;
    NC_ASSERT(batch(p,2,&stats,&out)==1 && stats.refuse_csum==1 && stats.tcp_diag.refuse_csum==1);
}
static void tcp_diag_disabled_preserves_output_and_counters(void) {
    for (unsigned mutation=0;mutation<4;++mutation) {
        uint8_t p[16][60];make(p[0],100);make(p[1],116);
        if (mutation==1) {p[1][43]=2;fix(p[1],60);}
        if (mutation==2) {put32(p[1]+24,117);fix(p[1],60);}
        if (mutation==3) p[1][59]^=1;
        nc_tun_packet_gso_stats off={0},on={.diag_tcp=true};nc_tun_packet_gso a={0},b={0};
        size_t na=batch(p,2,&off,&a),nb=batch(p,2,&on,&b);
        NC_ASSERT(na==nb && !memcmp(&a.vnet,&b.vnet,sizeof a.vnet) &&
            !memcmp(a.ethernet,b.ethernet,sizeof a.ethernet) && !memcmp(a.header,b.header,sizeof a.header) &&
            a.bytes==b.bytes && a.segments==b.segments);
        if (na>1) for (unsigned i=0;i<3+na;++i) {
            NC_ASSERT(a.vectors[i].iov_len==b.vectors[i].iov_len);
            if (i>=3) NC_ASSERT(a.vectors[i].iov_base==b.vectors[i].iov_base);
        }
        nc_tcp_writer_diag zero={0};NC_ASSERT(!memcmp(&off.tcp_diag,&zero,sizeof zero));
        NC_ASSERT(off.refuse_flow==on.refuse_flow && off.refuse_seq==on.refuse_seq && off.refuse_csum==on.refuse_csum);
    }
    nc_tcp_writer_diag zero={0},out;memset(&out,255,sizeof out);
    nc_tun_writer_tcp_diag_snapshot(NULL,&out);NC_ASSERT(!memcmp(&out,&zero,sizeof zero));
}
static void tcp_diag_psh_keeps_other_boundaries(void) {
    for (unsigned mutation=0;mutation<6;++mutation) {
        uint8_t p[16][60];make(p[0],100);make(p[1],116);p[0][33]=0x18;
        switch (mutation) {
        case 1:p[1][23]^=1;break;
        case 2:p[1][43]=2;break;
        case 3:p[1][29]^=1;break;
        case 4:put32(p[1]+24,117);break;
        case 5:p[1][8]=63;break;
        }
        fix(p[0],60);fix(p[1],60);
        const uint8_t *packets[]={p[0],p[1]};const size_t lengths[]={60,60};const uint8_t mac[6]={2};
        nc_tun_packet_gso_stats stats={.diag_tcp=true};nc_tun_packet_gso out={0};
        size_t count=nc_tun_packet_tcp_batch_psh(&out,mac,mac,packets,lengths,2,8,true,&stats);
        NC_ASSERT(count==(mutation ? 1u : 2u) && !stats.tcp_diag.flow[NC_TCP_FLOW_PSH]);
        if (!mutation) NC_ASSERT(out.header[33]==0x18 && out.psh_inner==1);
        else if (mutation==4) NC_ASSERT(stats.refuse_seq==1 && stats.tcp_diag.seq[0]==1);
        else {
            const unsigned reasons[]={0,NC_TCP_FLOW_TUPLE,NC_TCP_FLOW_OPTS,NC_TCP_FLOW_ACKWIN,0,NC_TCP_FLOW_IPF};
            NC_ASSERT(stats.refuse_flow==1 && stats.tcp_diag.flow[reasons[mutation]]==1);
        }
        /* Building a candidate does not count an unsent superframe. */
        NC_ASSERT(!stats.tcp_diag.gso_psh_inner);
    }
}
const nc_test_case nc_tcp_writer_diag_tests[]={
    {"tcp_writer_diag","flow_boundaries",tcp_diag_flow_boundaries},
    {"tcp_writer_diag","sequence_and_end_batch",tcp_diag_sequence_and_end_batch},
    {"tcp_writer_diag","disabled_preserves_output_and_counters",tcp_diag_disabled_preserves_output_and_counters},
    {"tcp_writer_diag","psh_keeps_other_boundaries",tcp_diag_psh_keeps_other_boundaries},
};
const size_t nc_tcp_writer_diag_test_count=sizeof nc_tcp_writer_diag_tests/sizeof nc_tcp_writer_diag_tests[0];
