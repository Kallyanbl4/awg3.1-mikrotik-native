#include "nc/ip.h"
#include "nc/padding.h"
#include "crypto_faults.h"
#include "support.h"
#include "../src/linux/tun_writer.h"
#include <linux/virtio_net.h>
#include <string.h>

static void be16(uint8_t *p, size_t n) { p[0] = (uint8_t)(n>>8); p[1] = (uint8_t)n; }
static void ipv4(uint8_t *p, size_t n, unsigned ihl, bool outbound) {
    memset(p,0,n); p[0] = (uint8_t)(0x40|ihl); be16(p+2,n);
    p[8] = 64; p[9] = 17; p[10] = 0x71; p[11] = 0x92;
    memcpy(p+12,outbound ? "\x0a\x0a\x1f\x03" : "\x0a\x0a\x1f\x01",4);
    memcpy(p+16,outbound ? "\x0a\x0a\x1f\x01" : "\x0a\x0a\x1f\x03",4);
}
static void ipv6(uint8_t *p, size_t n, bool outbound) {
    memset(p,0,n); p[0] = 0x60; be16(p+4,n-40); p[6] = 59; p[7] = 64;
    p[8] = p[24] = 0xfd; p[23] = outbound ? 3 : 1; p[39] = outbound ? 1 : 3;
}
static nc_settings settings6(void) {
    nc_settings s; nc_test_settings(&s);
    s.addresses[1] = (nc_cidr){6,{0xfd},128}; s.addresses[1].addr[15] = 3;
    s.allowed[1] = (nc_cidr){6,{0xfd},128}; s.allowed[1].addr[15] = 1;
    s.address_count = s.allowed_count = 2; return s;
}
static void dropped(nc_span p, const nc_settings *s, bool outbound) {
    size_t n = SIZE_MAX; NC_ASSERT(nc_ip_validate(p,s,outbound,&n) == NC_DROP && !n);
}

/* Explicit total length must preserve zero-valued IP payload and checksums. */
static void test_lengths_options_fragments_preserved(void) {
    nc_settings s; nc_test_settings(&s); uint8_t p[160], before[160]; size_t n;
    for (unsigned ihl = 5; ihl <= 15; ++ihl) {
        ipv4(p,ihl*4+4,ihl,false);
        memset(p+20,1,ihl*4-20); /* NOP options. */
        p[6] = 0x20; p[7] = 1; /* Legal fragments are not upper-layer parsed. */
        size_t total = ihl*4+4; memset(p+total,0,16);
        memcpy(before,p,total+16);
        NC_ASSERT(nc_ip_validate((nc_span){p,total+16},&s,false,&n) == NC_OK && n == total);
        bool keep = true;
        NC_ASSERT(nc_ip_unpad((nc_span){p,total+16},&s,&n,&keep) == NC_OK && n == total && !keep);
        NC_ASSERT(!memcmp(before,p,total+16) && p[total-1] == 0);
    }
    ipv4(p,24,5,true);
    NC_ASSERT(nc_ip_validate((nc_span){p,24},&s,true,&n) == NC_OK && n == 24);
}
static void test_malformed_ipv4_and_mtu(void) {
    nc_settings s; nc_test_settings(&s); uint8_t p[1281];
    ipv4(p,60,15,false);
    for (size_t n = 0; n < 60; ++n) dropped((nc_span){p,n},&s,false);
    for (unsigned ihl = 0; ihl < 5; ++ihl) {
        p[0] = (uint8_t)(0x40|ihl); dropped((nc_span){p,60},&s,false);
    }
    p[0] = 0x4f; be16(p+2,59); dropped((nc_span){p,60},&s,false);
    be16(p+2,61); dropped((nc_span){p,60},&s,false);
    ipv4(p,1281,5,false); dropped((nc_span){p,1281},&s,false);
    ipv4(p,1280,5,false); size_t n;
    NC_ASSERT(nc_ip_validate((nc_span){p,1280},&s,false,&n) == NC_OK && n == 1280);
}
static void test_directional_cidr_ownership(void) {
    nc_settings s = settings6(); uint8_t p[64]; size_t n;
    for (unsigned family = 4; family <= 6; family += 2) {
        size_t total = family == 4 ? 24 : 40, src = family == 4 ? 12 : 8, dst = family == 4 ? 16 : 24;
        size_t last = family == 4 ? 3 : 15;
        for (unsigned out = 0; out < 2; ++out) {
            if (family == 4) ipv4(p,total,5,out); else ipv6(p,total,out);
            NC_ASSERT(nc_ip_validate((nc_span){p,total},&s,out,&n) == NC_OK && n == total);
            p[src+last] = 4; dropped((nc_span){p,total},&s,out);
            p[src+last] = out ? 3 : 1; p[dst+last] = 4; dropped((nc_span){p,total},&s,out);
            p[src+last] = out ? 1 : 3; p[dst+last] = out ? 3 : 1; dropped((nc_span){p,total},&s,out);
        }
    }
    /* Host bits in stored CIDRs and non-byte prefixes must not imply /32. */
    nc_test_settings(&s); s.addresses[0].prefix = 31; s.allowed[0].prefix = 31;
    ipv4(p,24,5,true); p[15] = 2; p[19] = 0;
    NC_ASSERT(nc_ip_validate((nc_span){p,24},&s,true,&n) == NC_OK);
    p[15] = 4; dropped((nc_span){p,24},&s,true);
    s.addresses[0].prefix = s.allowed[0].prefix = 0;
    NC_ASSERT(nc_ip_validate((nc_span){p,24},&s,true,&n) == NC_OK);
    s = settings6(); s.addresses[1].prefix = s.allowed[1].prefix = 127;
    ipv6(p,40,true); p[23] = 2; p[39] = 0;
    NC_ASSERT(nc_ip_validate((nc_span){p,40},&s,true,&n) == NC_OK);
    p[23] = 4; dropped((nc_span){p,40},&s,true);
    s.address_count = 0; dropped((nc_span){p,40},&s,true);
}
static void test_ipv6_lengths_extensions_no_jumbograms(void) {
    nc_settings s = settings6(); uint8_t p[80], before[80]; size_t n;
    ipv6(p,40,false);
    NC_ASSERT(nc_ip_validate((nc_span){p,40},&s,false,&n) == NC_OK && n == 40);
    for (size_t len = 0; len < 40; ++len) dropped((nc_span){p,len},&s,false);
    be16(p+4,1); dropped((nc_span){p,40},&s,false);
    /* Hop-by-hop -> routing -> fragment -> UDP. */
    ipv6(p,72,false); p[6] = 0; p[40] = 43; p[48] = 44; p[56] = 17;
    memset(p+72,0,8); memcpy(before,p,sizeof p);
    bool keep = true;
    NC_ASSERT(nc_ip_unpad((nc_span){p,sizeof p},&s,&n,&keep) == NC_OK && n == 72 && !keep);
    NC_ASSERT(!memcmp(before,p,sizeof p));
    p[49] = 7; dropped((nc_span){p,sizeof p},&s,false);
    ipv6(p,48,false); p[6] = 0; p[40] = 59; p[42] = 0xc2; p[43] = 4;
    dropped((nc_span){p,48},&s,false);
    be16(p+4,0); dropped((nc_span){p,48},&s,false); /* No jumbo via padding. */
    ipv6(p,48,false); p[6] = 44; p[40] = 60; p[43] = 8;
    NC_ASSERT(nc_ip_validate((nc_span){p,48},&s,false,&n) == NC_OK); /* Non-first fragment. */
    ipv6(p,52,false); p[6] = 51; p[40] = 59; p[41] = 1;
    NC_ASSERT(nc_ip_validate((nc_span){p,52},&s,false,&n) == NC_OK);
    p[41] = 2; dropped((nc_span){p,52},&s,false);
    ipv6(p,48,false); p[6] = 60; p[40] = 59; p[42] = 1; p[43] = 7;
    dropped((nc_span){p,48},&s,false); /* Option exceeds extension. */
}
static void test_keepalive_and_invalid_api(void) {
    nc_settings s; nc_test_settings(&s); uint8_t p[64] = {0}; size_t n = SIZE_MAX; bool keep = false;
    NC_ASSERT(nc_ip_unpad((nc_span){NULL,0},&s,&n,&keep) == NC_OK && !n && keep);
    for (size_t len = 1; len <= sizeof p; ++len) {
        NC_ASSERT(nc_ip_unpad((nc_span){p,len},&s,&n,&keep) == NC_OK && !n && keep);
    }
    p[63] = 1; n = 99; keep = true;
    NC_ASSERT(nc_ip_unpad((nc_span){p,sizeof p},&s,&n,&keep) == NC_DROP && !n && !keep);
    p[0] = 0x70; dropped((nc_span){p,sizeof p},&s,false);
    NC_ASSERT(nc_ip_validate((nc_span){NULL,1},&s,false,&n) == NC_INVALID && !n);
    NC_ASSERT(nc_ip_validate((nc_span){p,20},NULL,false,&n) == NC_INVALID && !n);
    NC_ASSERT(nc_ip_validate((nc_span){p,20},&s,false,NULL) == NC_INVALID);
    n = 99; keep = true;
    NC_ASSERT(nc_ip_unpad((nc_span){NULL,1},&s,&n,&keep) == NC_INVALID && !n && !keep);
    NC_ASSERT(nc_ip_unpad((nc_span){p,20},&s,NULL,&keep) == NC_INVALID && !keep);
    NC_ASSERT(nc_ip_unpad((nc_span){p,20},&s,&n,NULL) == NC_INVALID && !n);
    NC_ASSERT(nc_ip_unpad((nc_span){p,SIZE_MAX},&s,&n,&keep) == NC_DROP && !n && !keep);
    s.address_count = 9;
    NC_ASSERT(nc_ip_validate((nc_span){p,20},&s,false,&n) == NC_INVALID && !n);
    s.address_count = 1; s.allowed[0].prefix = 33;
    NC_ASSERT(nc_ip_validate((nc_span){p,20},&s,false,&n) == NC_INVALID && !n);
}

/* Caller contract exercised with real WG tickets, without engine/TUN/socket
 * effects. Invalid authenticated IP is discarded without replay/window commit;
 * validated borrowed plaintext must be copied before accept wipes it. */
static void test_authenticated_ticket_copy_before_accept(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb; nc_test_wg_fixture(c,false,false,&fa); nc_test_wg_fixture(c,false,true,&fb);
    nc_wg *a = NULL, *b = NULL;
    NC_ASSERT(nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&a) == NC_OK);
    NC_ASSERT(nc_wg_new(c,fb.sk,fb.server_pk,fb.psk,&b) == NC_OK);
    nc_test_wg_establish(a,b,fa.now);
    nc_settings s; nc_test_settings(&s); s.s[3] = 16; s.cpa = (nc_range){64,64};
    uint8_t payload[1000] = {0}, bytes[1200], bad[1200], owned[24];
    payload[999] = 1; nc_buf wire = {bytes,sizeof bytes,0}, plain;
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){payload,sizeof payload},fa.now,180000,&wire) == NC_OK);
    nc_wg_ticket t; size_t n; bool keep; nc_udp_window w = {80};
    for (unsigned retry = 0; retry < 2; ++retry) {
        NC_ASSERT(nc_wg_open(b,(nc_span){bytes,wire.len},fa.now,180000,&plain,&t) == NC_OK);
        uint8_t *borrowed = plain.data;
        NC_ASSERT(nc_ip_unpad((nc_span){plain.data,plain.len},&s,&n,&keep) == NC_DROP && !n && !keep);
        nc_wg_discard(b,t);
        for (size_t i = 0; i < sizeof payload; ++i) NC_ASSERT(!borrowed[i]);
        NC_ASSERT(w.bytes == 80);
    }
    ipv4(payload,24,5,false); size_t addition;
    NC_ASSERT(nc_padding_size(c,&s,(nc_udp_window){500},24,&addition) == NC_OK && addition == 64);
    memset(payload+24,0,addition);
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){payload,24+addition},fa.now,180000,&wire) == NC_OK);
    memcpy(bad,bytes,wire.len); bad[wire.len-1] ^= 1;
    NC_ASSERT(nc_wg_open(b,(nc_span){bad,wire.len},fa.now,180000,&plain,&t) == NC_AUTH && !plain.len && !t.state);
    NC_ASSERT(w.bytes == 80);
    NC_ASSERT(nc_wg_open(b,(nc_span){bytes,wire.len},fa.now,180000,&plain,&t) == NC_OK);
    NC_ASSERT(nc_ip_unpad((nc_span){plain.data,plain.len},&s,&n,&keep) == NC_OK && n == 24 && !keep);
    size_t authenticated_len = plain.len; uint8_t *borrowed = plain.data;
    memcpy(owned,plain.data,n);
    NC_ASSERT(nc_wg_accept(b,t) == NC_OK);
    for (size_t i = 0; i < authenticated_len; ++i) NC_ASSERT(!borrowed[i]);
    NC_ASSERT(!memcmp(owned,payload,24) && !owned[23]);
    nc_window_rx(&w,s.s[3],authenticated_len); NC_ASSERT(w.bytes == 120);
    NC_ASSERT(nc_wg_open(b,(nc_span){bytes,wire.len},fa.now,180000,&plain,&t) == NC_REPLAY && !plain.len);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(!nc_test_crypto_live());
}

/* Классификатор выбирает владельца уже валидированного authenticated span.
 * Это не новый security validator: все IPv4 protocol17, включая фрагменты
 * без UDP header, должны сохранять один и тот же путь в worker FIFO. */
static void test_ipv4_udp_writer_classification_preserves_fragments_and_options(void) {
    nc_settings s; nc_test_settings(&s);
    uint8_t p[96], before[96]; size_t n;
    const unsigned fragments[] = {0,0x4000,0x2000,1,0x2001,0x1fff,0x3fff};
    const uint8_t protocols[] = {17,6,1};
    for (unsigned ihl = 5; ihl <= 15; ++ihl) {
        for (unsigned f = 0; f < sizeof fragments/sizeof fragments[0]; ++f) {
            for (unsigned k = 0; k < sizeof protocols/sizeof protocols[0]; ++k) {
                size_t total = ihl*4+8;
                ipv4(p,total,ihl,false); memset(p+20,1,ihl*4-20);
                be16(p+6,fragments[f]); p[9] = protocols[k];
                memcpy(before,p,total);
                NC_ASSERT(nc_ip_validate((nc_span){p,total},&s,false,&n) == NC_OK && n == total);
                NC_ASSERT(nc_ip_is_ipv4_udp((nc_span){p,n}) == (protocols[k] == 17));
                NC_ASSERT(!memcmp(before,p,total));
            }
        }
    }
    /* Non-first fragment with no UDP bytes still has protocol17 ownership. */
    ipv4(p,20,5,false); be16(p+6,1); memcpy(before,p,20);
    NC_ASSERT(nc_ip_validate((nc_span){p,20},&s,false,&n) == NC_OK && n == 20);
    NC_ASSERT(nc_ip_is_ipv4_udp((nc_span){p,n}) && !memcmp(before,p,20));
}
static void test_ipv6_and_defensive_short_spans_stay_inline(void) {
    nc_settings s = settings6(); uint8_t p[80], before[80]; size_t n;
    const uint8_t protocols[] = {17,6,59,50};
    for (unsigned k = 0; k < sizeof protocols/sizeof protocols[0]; ++k) {
        ipv6(p,48,false); p[6] = protocols[k]; memcpy(before,p,48);
        NC_ASSERT(nc_ip_validate((nc_span){p,48},&s,false,&n) == NC_OK && n == 48);
        NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){p,n}) && !memcmp(before,p,48));
    }
    /* IPv6 hop-by-hop -> routing -> fragment -> UDP remains inline. */
    ipv6(p,72,false); p[6] = 0; p[40] = 43; p[48] = 44; p[56] = 17;
    memcpy(before,p,72);
    NC_ASSERT(nc_ip_validate((nc_span){p,72},&s,false,&n) == NC_OK && n == 72);
    NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){p,n}) && !memcmp(before,p,72));
    ipv6(p,48,false); p[6] = 44; p[40] = 17; be16(p+42,8);
    NC_ASSERT(nc_ip_validate((nc_span){p,48},&s,false,&n) == NC_OK && n == 48);
    NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){p,n}));
    ipv4(p,28,5,false);
    for (size_t len = 0; len < 20; ++len) NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){p,len}));
    NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){NULL,0}));
    NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){NULL,20}));
    p[0] = 0x70; NC_ASSERT(!nc_ip_is_ipv4_udp((nc_span){p,28}));
}


/* Independent byte-oriented checksum oracle: no production parser/checksum
 * helper is reused to construct or segment the expected GSO wire image. */
static uint32_t gso_sum(const uint8_t *p,size_t n,uint32_t sum) {
    for (size_t i=0;i<n;++i) sum+=(uint32_t)p[i]<<((i&1) ? 0 : 8);
    return sum;
}
static uint16_t gso_fold(uint32_t sum) {
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (uint16_t)sum;
}
static void gso_u32(uint8_t *p,uint32_t value) {
    for (unsigned i=0;i<4;++i) p[i]=(uint8_t)(value>>(24-8*i));
}
static uint16_t gso_pseudo(const uint8_t *p,size_t net,size_t tcp_len) {
    bool v4=(p[0]>>4)==4;
    uint32_t sum=gso_sum(p+(v4 ? 12 : 8),v4 ? 8 : 32,0);
    (void)net;
    return gso_fold(sum+6+(uint32_t)tcp_len);
}
static void gso_checksums(uint8_t *p,size_t len,size_t net) {
    uint8_t *tcp=p+net;
    tcp[16]=tcp[17]=0;
    be16(tcp+16,(uint16_t)~gso_fold(gso_sum(tcp,len-net,gso_pseudo(p,net,len-net))));
    if ((p[0]>>4)==4) {
        p[10]=p[11]=0;be16(p+10,(uint16_t)~gso_fold(gso_sum(p,(p[0]&15)*4,0)));
    }
}
static size_t gso_packet(uint8_t *p,unsigned family,size_t payload,uint32_t seq,unsigned id,bool psh,bool options) {
    size_t net=family==4 ? 20 : 40,tcp=options ? 32 : 20,len=net+tcp+payload;
    memset(p,0,len);
    if (family==4) {
        p[0]=0x45;p[1]=0x2a;be16(p+2,len);be16(p+4,id);be16(p+6,0x4000);p[8]=57;p[9]=6;
        memcpy(p+12,"\x0a\x01\x02\x03\x0a\x04\x05\x06",8);
    } else {
        p[0]=0x62;p[1]=0xa0;be16(p+4,len-40);p[6]=6;p[7]=57;
        p[8]=p[24]=0xfd;p[23]=1;p[39]=2;
    }
    uint8_t *t=p+net;be16(t,12345);be16(t+2,443);gso_u32(t+4,seq);gso_u32(t+8,0x76543210);
    t[12]=(uint8_t)(tcp/4*16);t[13]=psh ? 0x18 : 0x10;be16(t+14,24680);
    if (options) memcpy(t+20,"\x01\x01\x08\x0a\x01\x02\x03\x04\x05\x06\x07\x08",12);
    for (size_t j=0;j<payload;++j) t[tcp+j]=(uint8_t)(seq+(uint32_t)j);
    gso_checksums(p,len,net);return len;
}
static uint8_t gso_output[65535+sizeof(struct virtio_net_hdr)];
static void gso_zero_single(const uint8_t *p,size_t len) {
    const uint8_t *packets[]={p};size_t lengths[]={len},out=SIZE_MAX;
    memset(gso_output,0xa5,sizeof gso_output);
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,1,&out)==1);
    NC_ASSERT(out==len+sizeof(struct virtio_net_hdr));
    for (size_t i=0;i<sizeof(struct virtio_net_hdr);++i) NC_ASSERT(!gso_output[i]);
    NC_ASSERT(!memcmp(gso_output+sizeof(struct virtio_net_hdr),p,len));
}
static void gso_exact_roundtrip(unsigned family) {
    uint8_t p[3][128],before[3][128],expected[512]={0},recovered[128];
    const uint8_t *packets[]={p[0],p[1],p[2]};size_t lengths[3],out=0;
    size_t net=family==4 ? 20 : 40,header=net+32,total=header+37;
    uint32_t seq=UINT32_MAX-20;
    for (unsigned i=0;i<3;++i) {
        lengths[i]=gso_packet(p[i],family,i==2 ? 7 : 15,seq+i*15,100+i,i==2,true);
        memcpy(before[i],p[i],lengths[i]);
    }
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,3,&out)==3);
    /* Exact little-endian virtio fields, including pseudoheader checksum seed. */
    expected[0]=VIRTIO_NET_HDR_F_NEEDS_CSUM;
    expected[1]=family==4 ? VIRTIO_NET_HDR_GSO_TCPV4 : VIRTIO_NET_HDR_GSO_TCPV6;
    expected[2]=(uint8_t)header;expected[4]=15;expected[6]=(uint8_t)net;expected[8]=16;
    uint8_t *ip=expected+sizeof(struct virtio_net_hdr);memcpy(ip,p[0],header);ip[net+13]=0x18;
    for (unsigned i=0;i<3;++i) memcpy(ip+header+i*15,p[i]+header,lengths[i]-header);
    if (family==4) { be16(ip+2,total);ip[10]=ip[11]=0;be16(ip+10,(uint16_t)~gso_fold(gso_sum(ip,20,0))); }
    else be16(ip+4,total-40);
    be16(ip+net+16,gso_pseudo(ip,net,total-net));
    NC_ASSERT(out==total+sizeof(struct virtio_net_hdr) && !memcmp(gso_output,expected,out));
    /* Emulate TCP GSO: recalculate lengths, IP IDs, seq/PSH, then complete
     * checksum using the per-segment pseudoheader. Every original byte agrees. */
    for (unsigned i=0;i<3;++i) {
        size_t payload=lengths[i]-header;memcpy(recovered,ip,header);
        memcpy(recovered+header,ip+header+i*15,payload);gso_u32(recovered+net+4,seq+i*15);
        recovered[net+13]=i==2 ? 0x18 : 0x10;
        if (family==4) { be16(recovered+2,lengths[i]);be16(recovered+4,100+i); }
        else be16(recovered+4,lengths[i]-40);
        gso_checksums(recovered,lengths[i],net);
        NC_ASSERT(!memcmp(recovered,before[i],lengths[i]));
        NC_ASSERT(!memcmp(p[i],before[i],lengths[i]));
    }
}
static void gso_ipv4_exact_bytes_and_segmentation(void) { gso_exact_roundtrip(4); }
static void gso_ipv6_exact_bytes_and_segmentation(void) { gso_exact_roundtrip(6); }

/* Each mutation independently leaves all other merge predicates satisfied.
 * Recompute checksums after semantic mutations so a checksum failure cannot
 * accidentally provide the tested refusal. Also try the malformed first slot. */
enum gso_mutation {
    GSO_SOURCE,GSO_DEST,GSO_SPORT,GSO_DPORT,GSO_TTL,GSO_TC,GSO_TC_LOW,GSO_DF,
    GSO_SEQ,GSO_ACK,GSO_WINDOW,GSO_TCP_LENGTH,GSO_OPTIONS,GSO_TIMESTAMP,
    GSO_SYN,GSO_FIN,GSO_RST,GSO_URG,GSO_CWR,GSO_ECE,GSO_NO_ACK,GSO_PSH_FIRST,
    GSO_MF,GSO_OFFSET,GSO_IP_OPTIONS,GSO_EXTENSION,GSO_FRAGMENT6,GSO_PROTOCOL,
    GSO_EMPTY,GSO_LONG,GSO_BAD_TCP,GSO_BAD_IP,GSO_RESERVED,GSO_MUTATIONS
};
static void gso_refuse_mutation(unsigned family,enum gso_mutation change) {
    uint8_t p[2][256];const uint8_t *packets[]={p[0],p[1]};size_t lengths[2],out=0;
    size_t net=family==4 ? 20 : 40;
    if (family==6 && (change==GSO_DF || change==GSO_MF || change==GSO_OFFSET || change==GSO_IP_OPTIONS || change==GSO_BAD_IP)) return;
    if (family==4 && (change==GSO_EXTENSION || change==GSO_FRAGMENT6)) return;
    if (family==4 && change==GSO_TC_LOW) return;
    for (unsigned first=0;first<2;++first) {
        lengths[0]=gso_packet(p[0],family,32,100,1,false,true);
        lengths[1]=gso_packet(p[1],family,32,132,2,false,true);
        unsigned index=(change==GSO_PSH_FIRST || change==GSO_LONG) ? 0 : first;
        uint8_t *ip=p[index],*t=ip+net;size_t checksum_net=net;
        switch (change) {
        case GSO_SOURCE: ip[family==4 ? 12 : 8]^=1;break;
        case GSO_DEST: ip[family==4 ? 16 : 24]^=1;break;
        case GSO_SPORT: t[0]^=1;break;
        case GSO_DPORT: t[2]^=1;break;
        case GSO_TTL: ip[family==4 ? 8 : 7]^=1;break;
        case GSO_TC: ip[family==4 ? 1 : 0]^=1;break;
        case GSO_TC_LOW: ip[1]^=0x10;break;
        case GSO_DF: ip[6]^=0x40;break;
        case GSO_SEQ: t[7]^=1;break;
        case GSO_ACK: t[11]^=1;break;
        case GSO_WINDOW: t[15]^=1;break;
        case GSO_TCP_LENGTH:
            /* Header length necessarily changes the option byte count. Add
             * four NOP options without changing payload length or contiguous
             * seq; all preexisting option bytes remain equal. In particular,
             * mutating the later segment isolates the TCP-length check from
             * the first segment's option-prefix comparison. */
            memmove(t+36,t+32,lengths[index]-net-32);memset(t+32,1,4);t[12]=0x90;
            lengths[index]+=4;
            be16(ip+(family==4 ? 2 : 4),lengths[index]-(family==4 ? 0 : 40));break;
        case GSO_OPTIONS: t[20]^=1;break;
        case GSO_TIMESTAMP: t[27]^=1;break;
        case GSO_SYN: t[13]|=2;break;
        case GSO_FIN: t[13]|=1;break;
        case GSO_RST: t[13]|=4;break;
        case GSO_URG: t[13]|=0x20;break;
        case GSO_CWR: t[13]|=0x80;break;
        case GSO_ECE: t[13]|=0x40;break;
        case GSO_NO_ACK: t[13]=0;break;
        case GSO_PSH_FIRST: t[13]|=8;break;
        case GSO_MF: ip[6]|=0x20;break;
        case GSO_OFFSET: ip[7]=1;break;
        case GSO_IP_OPTIONS:
            memmove(ip+24,ip+20,lengths[index]-20);memset(ip+20,1,4);ip[0]=0x46;
            lengths[index]+=4;be16(ip+2,lengths[index]);checksum_net=24;break;
        case GSO_EXTENSION: ip[6]=0;break;
        case GSO_FRAGMENT6: ip[6]=44;break;
        case GSO_PROTOCOL: ip[family==4 ? 9 : 6]=17;break;
        case GSO_EMPTY:
            lengths[index]-=32;
            be16(ip+(family==4 ? 2 : 4),lengths[index]-(family==4 ? 0 : 40));break;
        case GSO_LONG:
            /* First gso_size=31, next payload32 cannot fit. */
            lengths[0]-=1;be16(ip+(family==4 ? 2 : 4),lengths[0]-(family==4 ? 0 : 40));
            gso_u32(p[1]+net+4,131);gso_checksums(p[1],lengths[1],net);break;
        case GSO_BAD_TCP: case GSO_BAD_IP: break;
        case GSO_RESERVED: t[12]|=1;break;
        default: NC_ASSERT(false);
        }
        gso_checksums(ip,lengths[index],checksum_net);
        if (change==GSO_BAD_TCP) ip[net+16]^=1;
        if (change==GSO_BAD_IP) ip[10]^=1;
        NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,2,&out)==1);
        gso_zero_single(p[index],lengths[index]);
    }
}
#define GSO_FORBID(name,mutation) static void name(void) { gso_refuse_mutation(4,mutation);gso_refuse_mutation(6,mutation); }
GSO_FORBID(gso_different_source,GSO_SOURCE)
GSO_FORBID(gso_different_destination,GSO_DEST)
GSO_FORBID(gso_different_source_port,GSO_SPORT)
GSO_FORBID(gso_different_destination_port,GSO_DPORT)
GSO_FORBID(gso_different_ttl_hop_limit,GSO_TTL)
static void gso_different_tos_traffic_class(void) {
    gso_refuse_mutation(4,GSO_TC);gso_refuse_mutation(6,GSO_TC);
    gso_refuse_mutation(6,GSO_TC_LOW);
}
GSO_FORBID(gso_different_df,GSO_DF)
GSO_FORBID(gso_noncontiguous_sequence,GSO_SEQ)
GSO_FORBID(gso_different_ack,GSO_ACK)
GSO_FORBID(gso_different_window,GSO_WINDOW)
GSO_FORBID(gso_different_tcp_header_length,GSO_TCP_LENGTH)
GSO_FORBID(gso_different_tcp_options,GSO_OPTIONS)
GSO_FORBID(gso_different_tcp_timestamp,GSO_TIMESTAMP)
GSO_FORBID(gso_syn_forbidden,GSO_SYN)
GSO_FORBID(gso_fin_forbidden,GSO_FIN)
GSO_FORBID(gso_rst_forbidden,GSO_RST)
GSO_FORBID(gso_urg_forbidden,GSO_URG)
GSO_FORBID(gso_cwr_forbidden,GSO_CWR)
GSO_FORBID(gso_ece_forbidden,GSO_ECE)
GSO_FORBID(gso_ack_required,GSO_NO_ACK)
GSO_FORBID(gso_psh_terminates_batch,GSO_PSH_FIRST)
GSO_FORBID(gso_ipv4_more_fragments_forbidden,GSO_MF)
GSO_FORBID(gso_ipv4_fragment_offset_forbidden,GSO_OFFSET)
GSO_FORBID(gso_ipv4_options_forbidden,GSO_IP_OPTIONS)
GSO_FORBID(gso_ipv6_extensions_forbidden,GSO_EXTENSION)
GSO_FORBID(gso_ipv6_fragment_forbidden,GSO_FRAGMENT6)
GSO_FORBID(gso_non_tcp_forbidden,GSO_PROTOCOL)
GSO_FORBID(gso_empty_payload_forbidden,GSO_EMPTY)
GSO_FORBID(gso_larger_following_payload_forbidden,GSO_LONG)
GSO_FORBID(gso_bad_tcp_checksum_singleton,GSO_BAD_TCP)
GSO_FORBID(gso_bad_ipv4_checksum_singleton,GSO_BAD_IP)
GSO_FORBID(gso_tcp_reserved_bits_forbidden,GSO_RESERVED)

static void gso_mixed_flows_keep_adjacency(void) {
    uint8_t p[3][96];const uint8_t *packets[]={p[0],p[1],p[2]};size_t lengths[3],out;
    for (unsigned i=0;i<3;++i) lengths[i]=gso_packet(p[i],4,16,100+(i==2 ? 16 : 0),1+i,false,false);
    p[1][20]^=1;gso_checksums(p[1],lengths[1],20);
    for (unsigned i=0;i<3;++i) {
        NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets+i,lengths+i,3-i,&out)==1);
        NC_ASSERT(!memcmp(gso_output+sizeof(struct virtio_net_hdr),p[i],lengths[i]));
    }
}
static void gso_short_final_stops_before_next_segment(void) {
    uint8_t p[3][96];const uint8_t *packets[]={p[0],p[1],p[2]};size_t lengths[3],out;
    lengths[0]=gso_packet(p[0],6,16,100,1,false,false);
    lengths[1]=gso_packet(p[1],6,7,116,2,false,false);
    lengths[2]=gso_packet(p[2],6,16,123,3,false,false);
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,3,&out)==2);
    NC_ASSERT(out==sizeof(struct virtio_net_hdr)+60+23);
}
static void gso_segment_limit_is_32(void) {
    uint8_t p[33][96];const uint8_t *packets[33];size_t lengths[33],out;
    for (unsigned i=0;i<33;++i) { packets[i]=p[i];lengths[i]=gso_packet(p[i],4,16,100+i*16,1+i,false,false); }
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,33,&out)==32);
    NC_ASSERT(out==sizeof(struct virtio_net_hdr)+40+32*16);
}
static void gso_byte_limit_is_65535(void) {
    static uint8_t big[3][33000];const uint8_t *packets[]={big[0],big[1],big[2]};size_t lengths[3],out;
    for (unsigned family=4;family<=6;family+=2) {
        size_t header=family==4 ? 40 : 60,chunk=(65536-header)/2;
        lengths[0]=gso_packet(big[0],family,chunk,100,1,false,false);
        lengths[1]=gso_packet(big[1],family,chunk,100+(uint32_t)chunk,2,false,false);
        NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,2,&out)==1); /* 65536 rejected */
        lengths[1]=gso_packet(big[1],family,chunk-1,100+(uint32_t)chunk,2,false,false);
        lengths[2]=gso_packet(big[2],family,1,99+(uint32_t)chunk*2,3,false,false);
        NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,3,&out)==2);
        NC_ASSERT(out==sizeof(struct virtio_net_hdr)+65535);
    }
}
static void gso_invalid_checksums_form_separate_barriers(void) {
    uint8_t p[4][96];const uint8_t *packets[]={p[0],p[1],p[2],p[3]};size_t lengths[4],out;
    for (unsigned i=0;i<4;++i) lengths[i]=gso_packet(p[i],4,16,100+i*16,1+i,false,false);
    p[1][40]^=1;
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,4,&out)==1);
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets+1,lengths+1,3,&out)==1);
    NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets+2,lengths+2,2,&out)==2);
}
static void gso_single_tcp_does_not_compute_checksums(void) {
    uint8_t p[128];
    for (unsigned family=4;family<=6;family+=2) {
        size_t net=family==4 ? 20 : 40;
        size_t length=gso_packet(p,family,23,100,1,false,true);
        size_t before=nc_tun_tcp_test_checksum_calls();
        gso_zero_single(p,length);
        NC_ASSERT(nc_tun_tcp_test_checksum_calls()==before);
        /* A singleton forwards even deliberately incorrect sums unchanged. */
        p[net+16]^=1;if (family==4) p[10]^=1;
        gso_zero_single(p,length);
        NC_ASSERT(nc_tun_tcp_test_checksum_calls()==before);
    }
}
static void gso_udp_does_not_compute_checksums(void) {
    uint8_t p[2][128];const uint8_t *packets[]={p[0],p[1]};size_t lengths[2],out;
    for (unsigned family=4;family<=6;family+=2) {
        for (unsigned i=0;i<2;++i) {
            lengths[i]=gso_packet(p[i],family,23,100+i*23,1+i,false,true);
            p[i][family==4 ? 9 : 6]=17;
        }
        size_t before=nc_tun_tcp_test_checksum_calls();
        NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,2,&out)==1);
        NC_ASSERT(out==sizeof(struct virtio_net_hdr)+lengths[0] &&
            !memcmp(gso_output+sizeof(struct virtio_net_hdr),p[0],lengths[0]));
        gso_zero_single(p[0],lengths[0]);
        NC_ASSERT(nc_tun_tcp_test_checksum_calls()==before);
    }
}
static void gso_different_flow_does_not_compute_checksums(void) {
    uint8_t p[2][128];const uint8_t *packets[]={p[0],p[1]};size_t lengths[2],out;
    for (unsigned family=4;family<=6;family+=2) {
        size_t net=family==4 ? 20 : 40;
        for (unsigned i=0;i<2;++i) lengths[i]=gso_packet(p[i],family,23,100+i*23,1+i,false,true);
        p[1][net+2]^=1;gso_checksums(p[1],lengths[1],net);
        size_t before=nc_tun_tcp_test_checksum_calls();
        NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,2,&out)==1);
        NC_ASSERT(nc_tun_tcp_test_checksum_calls()==before);
    }
}
static void gso_ineligible_candidates_do_not_compute_checksums(void) {
    uint8_t p[2][128];const uint8_t *packets[]={p[0],p[1]};size_t lengths[2],out;
    for (unsigned family=4;family<=6;family+=2) {
        size_t net=family==4 ? 20 : 40;
        for (unsigned reason=0;reason<5;++reason) {
            lengths[0]=gso_packet(p[0],family,23,100,1,false,true);
            lengths[1]=gso_packet(p[1],family,reason==2 ? 24 : 23,123,2,false,true);
            size_t capacity=sizeof gso_output;
            if (reason==0) {p[0][net+13]|=8;gso_checksums(p[0],lengths[0],net);}
            if (reason==1) {p[1][net+7]^=1;gso_checksums(p[1],lengths[1],net);}
            if (reason==3) capacity=sizeof(struct virtio_net_hdr)+lengths[0];
            if (reason==4) {p[1][net+13]|=2;gso_checksums(p[1],lengths[1],net);}
            size_t before=nc_tun_tcp_test_checksum_calls();
            NC_ASSERT(nc_tun_tcp_batch(gso_output,capacity,packets,lengths,2,&out)==1);
            NC_ASSERT(nc_tun_tcp_test_checksum_calls()==before);
        }
    }
}
static void gso_real_candidate_requires_both_segment_checksums(void) {
    uint8_t p[2][128];const uint8_t *packets[]={p[0],p[1]};size_t lengths[2],out;
    for (unsigned family=4;family<=6;family+=2) {
        size_t net=family==4 ? 20 : 40;
        unsigned variations=family==4 ? 5 : 3;
        for (unsigned mutation=0;mutation<variations;++mutation) {
            for (unsigned i=0;i<2;++i) lengths[i]=gso_packet(p[i],family,23,100+i*23,1+i,false,true);
            if (mutation==1 || mutation==2) p[mutation-1][net+16]^=1;
            if (mutation==3 || mutation==4) p[mutation-3][10]^=1;
            size_t before=nc_tun_tcp_test_checksum_calls();
            NC_ASSERT(nc_tun_tcp_batch(gso_output,sizeof gso_output,packets,lengths,2,&out)==(mutation ? 1u : 2u));
            NC_ASSERT(nc_tun_tcp_test_checksum_calls()>before);
            if (mutation) {
                NC_ASSERT(out==sizeof(struct virtio_net_hdr)+lengths[0] &&
                    !memcmp(gso_output+sizeof(struct virtio_net_hdr),p[0],lengths[0]));
                before=nc_tun_tcp_test_checksum_calls();
                gso_zero_single(p[1],lengths[1]);
                NC_ASSERT(nc_tun_tcp_test_checksum_calls()==before);
            }
        }
    }
}
const nc_test_case nc_ip_tests[] = {
    {"tun_offload","gso_single_tcp_does_not_compute_checksums",gso_single_tcp_does_not_compute_checksums},
    {"tun_offload","gso_udp_does_not_compute_checksums",gso_udp_does_not_compute_checksums},
    {"tun_offload","gso_different_flow_does_not_compute_checksums",gso_different_flow_does_not_compute_checksums},
    {"tun_offload","gso_ineligible_candidates_do_not_compute_checksums",gso_ineligible_candidates_do_not_compute_checksums},
    {"tun_offload","gso_real_candidate_requires_both_segment_checksums",gso_real_candidate_requires_both_segment_checksums},
    {"tun_offload","gso_ipv4_exact_bytes_and_segmentation",gso_ipv4_exact_bytes_and_segmentation},
    {"tun_offload","gso_ipv6_exact_bytes_and_segmentation",gso_ipv6_exact_bytes_and_segmentation},
    {"tun_offload","gso_different_source",gso_different_source},
    {"tun_offload","gso_different_destination",gso_different_destination},
    {"tun_offload","gso_different_source_port",gso_different_source_port},
    {"tun_offload","gso_different_destination_port",gso_different_destination_port},
    {"tun_offload","gso_different_ttl_hop_limit",gso_different_ttl_hop_limit},
    {"tun_offload","gso_different_tos_traffic_class",gso_different_tos_traffic_class},
    {"tun_offload","gso_different_df",gso_different_df},
    {"tun_offload","gso_noncontiguous_sequence",gso_noncontiguous_sequence},
    {"tun_offload","gso_different_ack",gso_different_ack},
    {"tun_offload","gso_different_window",gso_different_window},
    {"tun_offload","gso_different_tcp_header_length",gso_different_tcp_header_length},
    {"tun_offload","gso_different_tcp_options",gso_different_tcp_options},
    {"tun_offload","gso_different_tcp_timestamp",gso_different_tcp_timestamp},
    {"tun_offload","gso_syn_forbidden",gso_syn_forbidden},
    {"tun_offload","gso_fin_forbidden",gso_fin_forbidden},
    {"tun_offload","gso_rst_forbidden",gso_rst_forbidden},
    {"tun_offload","gso_urg_forbidden",gso_urg_forbidden},
    {"tun_offload","gso_cwr_forbidden",gso_cwr_forbidden},
    {"tun_offload","gso_ece_forbidden",gso_ece_forbidden},
    {"tun_offload","gso_ack_required",gso_ack_required},
    {"tun_offload","gso_psh_terminates_batch",gso_psh_terminates_batch},
    {"tun_offload","gso_ipv4_more_fragments_forbidden",gso_ipv4_more_fragments_forbidden},
    {"tun_offload","gso_ipv4_fragment_offset_forbidden",gso_ipv4_fragment_offset_forbidden},
    {"tun_offload","gso_ipv4_options_forbidden",gso_ipv4_options_forbidden},
    {"tun_offload","gso_ipv6_extensions_forbidden",gso_ipv6_extensions_forbidden},
    {"tun_offload","gso_ipv6_fragment_forbidden",gso_ipv6_fragment_forbidden},
    {"tun_offload","gso_non_tcp_forbidden",gso_non_tcp_forbidden},
    {"tun_offload","gso_empty_payload_forbidden",gso_empty_payload_forbidden},
    {"tun_offload","gso_larger_following_payload_forbidden",gso_larger_following_payload_forbidden},
    {"tun_offload","gso_bad_tcp_checksum_singleton",gso_bad_tcp_checksum_singleton},
    {"tun_offload","gso_bad_ipv4_checksum_singleton",gso_bad_ipv4_checksum_singleton},
    {"tun_offload","gso_tcp_reserved_bits_forbidden",gso_tcp_reserved_bits_forbidden},
    {"tun_offload","gso_mixed_flows_keep_adjacency",gso_mixed_flows_keep_adjacency},
    {"tun_offload","gso_short_final_stops_before_next_segment",gso_short_final_stops_before_next_segment},
    {"tun_offload","gso_segment_limit_is_32",gso_segment_limit_is_32},
    {"tun_offload","gso_byte_limit_is_65535",gso_byte_limit_is_65535},
    {"tun_offload","gso_invalid_checksums_form_separate_barriers",gso_invalid_checksums_form_separate_barriers},

    {"ip","ipv4_udp_writer_classification_preserves_fragments_and_options",test_ipv4_udp_writer_classification_preserves_fragments_and_options},
    {"ip","ipv6_and_defensive_short_spans_stay_inline",test_ipv6_and_defensive_short_spans_stay_inline},
    {"ip","lengths_options_fragments_preserved",test_lengths_options_fragments_preserved},
    {"ip","malformed_ipv4_and_mtu",test_malformed_ipv4_and_mtu},
    {"ip","directional_cidr_ownership",test_directional_cidr_ownership},
    {"ip","ipv6_lengths_extensions_no_jumbograms",test_ipv6_lengths_extensions_no_jumbograms},
    {"ip","keepalive_and_invalid_api",test_keepalive_and_invalid_api},
    {"ip","authenticated_ticket_copy_before_accept",test_authenticated_ticket_copy_before_accept},
};
const size_t nc_ip_test_count = sizeof nc_ip_tests/sizeof nc_ip_tests[0];
