#include "nc/codec.h"
#include "../src/codec/envelope_internal.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "support.h"
#include <stdio.h>
#include <string.h>

static nc_crypto *create(void) {
    nc_crypto *c = NULL;
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    return c;
}
static void destroy(nc_crypto *c) {
    nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}
static void bytes_are(const uint8_t *p, size_t n, uint8_t v) {
    for (size_t i = 0; i < n; ++i) NC_ASSERT(p[i] == v);
}

/* Independent body bytes or framing fixtures supply the expectation. This
 * catches a copied suffix, dropped tag bytes, type normalization and writes
 * beyond the restored header, including on unaligned input/output. */
static void split_matches(nc_crypto *c,const nc_settings *s,nc_span wire,nc_kind expected,nc_span body) {
    uint8_t output[151]; memset(output,0xa5,sizeof output);
    nc_buf header={output+1,148,99}; nc_kind kind=NC_COOKIE; nc_span suffix={(const uint8_t *)1,99};
    NC_ASSERT(nc_envelope_decode_split(c,s,wire,&kind,&header,&suffix)==(expected ? NC_OK : NC_DROP));
    if (expected) {
        size_t n=expected==NC_TRANSPORT ? 16 : body.len;
        NC_ASSERT(kind==expected && header.len==n && !memcmp(header.data,body.data,n));
        if (expected==NC_TRANSPORT) {
            NC_ASSERT(suffix.data==wire.data+s->s[3]+16 && suffix.len==wire.len-s->s[3]-16);
            NC_ASSERT(suffix.len==body.len-16 && !memcmp(suffix.data,body.data+16,suffix.len));
        } else NC_ASSERT(!suffix.data && !suffix.len);
        bytes_are(output+1+n,sizeof output-1-n,0xa5);
    } else {
        NC_ASSERT(kind==NC_COOKIE && !header.len && !suffix.data && !suffix.len);
        bytes_are(output,sizeof output,0xa5);
    }
    NC_ASSERT(output[0]==0xa5);
}
void test_short_envelopes(void) {
    nc_settings s = {0}; s.header_protection = true;
    for (unsigned i = 0; i < 4; ++i) { s.s[i] = 12; s.h[i] = (nc_range){i+1,i+1}; }
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    uint8_t in[64] = {0}, out[148]; nc_kind kind = NC_INIT;
    for (size_t n = 0; n < 32; ++n) {
        nc_buf body = {out, sizeof out, 0};
        NC_ASSERT(nc_envelope_decode(c, &s, (nc_span){in,n}, &kind, &body) == NC_DROP);
        NC_ASSERT(body.len == 0);
    }
    nc_crypto_free(c);
}

typedef struct { nc_span key, prefix, input, trailer, wire, body; nc_kind kind; } envelope_vector;
#define VECTOR(k) {nc_fixture_envelope_kind_##k##_input_key, \
    nc_fixture_envelope_kind_##k##_input_prefix, nc_fixture_envelope_kind_##k##_input_body, \
    nc_fixture_envelope_kind_##k##_input_trailer, nc_fixture_envelope_kind_##k##_expected_wire, \
    nc_fixture_envelope_kind_##k##_expected_body, nc_fixture_envelope_kind_##k##_expected_kind}
static void vector_settings(nc_settings *s, envelope_vector v) {
    nc_test_settings(s);
    s->header_protection = true; s->random_trailers = true;
    memcpy(s->hp_key, v.key.data, 32);
    for (unsigned i = 0; i < 4; ++i) {
        s->s[i] = (uint16_t)v.prefix.len;
        s->h[i] = (nc_range){nc_fixture_envelope_kind_1_input_headers[i], nc_fixture_envelope_kind_1_input_headers[i]};
    }
}
/* C encode must match independent send bytes, not merely decode itself.
 * Wrong cursor reset/double-H-XOR/type normalization/HP tail coverage all fail. */
static void test_go_vectors_actual_h_mac(void) {
    const envelope_vector cases[] = {VECTOR(1), VECTOR(2), VECTOR(3), VECTOR(4)};
    nc_crypto *c = create();
    for (size_t i = 0; i < 4; ++i) {
        envelope_vector v = cases[i]; nc_settings s; vector_settings(&s, v);
        uint8_t input[148], entropy[104], wire_bytes[258], body_bytes[150];
        memcpy(input, v.input.data, v.input.len);
        memcpy(entropy, v.prefix.data, v.prefix.len);
        memcpy(entropy + v.prefix.len, v.trailer.data, v.trailer.len);
        NC_ASSERT(nc_test_crypto_random(c, (nc_span){entropy,v.prefix.len+v.trailer.len}) == NC_OK);
        memset(wire_bytes, 0xa5, sizeof wire_bytes);
        nc_buf wire = {wire_bytes+1, sizeof wire_bytes-2, SIZE_MAX};
        NC_ASSERT(nc_envelope_encode(c,&s,v.kind,(nc_span){input,v.input.len},v.trailer.len,&wire) == NC_OK);
        NC_ASSERT(wire.len == v.wire.len && !memcmp(wire.data,v.wire.data,wire.len));
        NC_ASSERT(!memcmp(input,v.input.data,v.input.len));
        NC_ASSERT(wire_bytes[0] == 0xa5 && wire_bytes[1+wire.len] == 0xa5);
        memset(body_bytes,0xa5,sizeof body_bytes);
        nc_buf body = {body_bytes+1,sizeof body_bytes-2,SIZE_MAX}; nc_kind kind = NC_INIT;
        NC_ASSERT(nc_envelope_decode(c,&s,v.wire,&kind,&body) == NC_OK);
        NC_ASSERT(kind == v.kind && body.len == v.body.len && !memcmp(body.data,v.body.data,body.len));
        split_matches(c,&s,v.wire,v.kind,v.body);
        NC_ASSERT(body_bytes[0] == 0xa5 && body_bytes[1+body.len] == 0xa5);
        nc_wipe(body.data,body.len);
    }
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){0}) == NC_OK);
    destroy(c);
}

/* Pinned Go bytes are independent of the decode implementation. Repeated
 * stream initialization on transport, wrong mask span, or weakened H/S/nonce
 * classification fails these byte and operation bounds. */
static void test_hp_decode_operation_budget_and_refusals(void) {
    const envelope_vector cases[]={VECTOR(1),VECTOR(2),VECTOR(3),VECTOR(4)};
    nc_crypto *c=create();
    for (unsigned i=0;i<4;++i) {
        envelope_vector v=cases[i]; nc_settings s; vector_settings(&s,v);
        uint8_t output[150],wire[258]; nc_buf body={output,sizeof output,99}; nc_kind kind=NC_COOKIE;
        nc_crypto_counts before=nc_test_crypto_counts();
        NC_ASSERT(nc_envelope_decode(c,&s,v.wire,&kind,&body)==NC_OK);
        NC_ASSERT(kind==v.kind && body.len==v.body.len && !memcmp(output,v.body.data,body.len));
        nc_crypto_counts after=nc_test_crypto_counts();
        /* Count provider stream initializations independently from installing
         * a key: classify and full handshake decode share the cached HP key. */
        NC_ASSERT(after.stream_inits-before.stream_inits==(i==3 ? 1u : 2u));
        bool key_changed=!i || !nc_equal(cases[i-1].key,v.key);
        NC_ASSERT(after.key_installs-before.key_installs==(key_changed ? 1u : 0u));
        for (unsigned mutation=0;mutation<3;++mutation) {
            vector_settings(&s,v); memcpy(wire,v.wire.data,v.wire.len);
            if (mutation==0) s.h[i]=(nc_range){0,0};
            else if (mutation==1) ++s.s[i];
            else wire[0]^=1;
            memset(output,0xa5,sizeof output); kind=NC_COOKIE;
            NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){wire,v.wire.len},&kind,&body)==NC_DROP);
            NC_ASSERT(!body.len && kind==NC_COOKIE); bytes_are(output,sizeof output,0xa5);
        }
    }
    envelope_vector v=cases[3]; nc_settings s; vector_settings(&s,v);
    for (unsigned nth=1;nth<=4;++nth) {
        uint8_t output[150]; memset(output,0xa5,sizeof output);
        nc_buf body={output,sizeof output,99}; nc_kind kind=NC_COOKIE;
        nc_test_crypto_fault(c,NC_CRYPTO,nth);
        nc_status status=nc_envelope_decode(c,&s,v.wire,&kind,&body);
        nc_test_crypto_fault(c,NC_OK,0);
        if (nth<=2) { /* HP: Init and Update; the stream Final is gone. */
            NC_ASSERT(status==NC_CRYPTO && !body.len && kind==NC_COOKIE);
            bytes_are(output,sizeof output,0xa5);
        } else NC_ASSERT(status==NC_OK && body.len==v.body.len && !memcmp(output,v.body.data,body.len));
    }
    destroy(c);
}

typedef struct { unsigned s; bool trailers; nc_span packet; unsigned kind; size_t size, padding; } framing_vector;
#define FRAME(s,k,t,e) {nc_fixture_framing_##s##_##k##_##t##_##e##_input_s, \
    nc_fixture_framing_##s##_##k##_##t##_##e##_input_random_trailers, \
    nc_fixture_framing_##s##_##k##_##t##_##e##_input_packet, \
    nc_fixture_framing_##s##_##k##_##t##_##e##_expected_kind, \
    nc_fixture_framing_##s##_##k##_##t##_##e##_expected_message_size, \
    nc_fixture_framing_##s##_##k##_##t##_##e##_expected_padding}
#define TRAILERS(s,k) FRAME(s,k,false,0), FRAME(s,k,false,1), FRAME(s,k,false,2), \
    FRAME(s,k,true,0), FRAME(s,k,true,1), FRAME(s,k,true,2)
#define KINDS(s) TRAILERS(s,1), TRAILERS(s,2), TRAILERS(s,3), TRAILERS(s,4)
static void test_go_classification_matrix(void) {
    const framing_vector cases[] = {KINDS(0), KINDS(11), KINDS(12), KINDS(41), KINDS(97)};
    nc_crypto *c = create();
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        framing_vector v = cases[i]; nc_settings s; nc_test_settings(&s);
        for (unsigned j = 0; j < 4; ++j) { s.s[j] = v.s; s.h[j] = (nc_range){j*0x10000,j*0x10000}; }
        s.random_trailers = v.trailers;
        uint8_t output[150]; memset(output,0xa5,sizeof output);
        nc_buf body = {output+1,sizeof output-2,99}; nc_kind kind = NC_COOKIE;
        NC_ASSERT(nc_envelope_decode(c,&s,v.packet,&kind,&body) == (v.kind ? NC_OK : NC_DROP));
        if (v.kind) {
            size_t expected = v.kind == NC_TRANSPORT ? v.packet.len-v.padding : v.size;
            NC_ASSERT(kind == (nc_kind)v.kind && body.len == expected);
            NC_ASSERT(!memcmp(body.data,v.packet.data+v.padding,body.len));
        } else { NC_ASSERT(kind == NC_COOKIE && !body.len); bytes_are(output,sizeof output,0xa5); }
        NC_ASSERT(output[0] == 0xa5 && output[1+body.len] == 0xa5);
        split_matches(c,&s,v.packet,(nc_kind)v.kind,(nc_span){v.packet.data+v.padding,v.kind==NC_TRANSPORT ? v.packet.len-v.padding : v.size});
    }
    /* Deliberately NOT parser-valid: the legacy fixture characterizes ordering. */
    nc_settings s; nc_test_settings(&s); s.random_trailers = true;
    for (unsigned i = 0; i < 4; ++i) s.h[i] = (nc_range){7,7};
    uint8_t output[148]; nc_buf body = {output,sizeof output,99}; nc_kind kind = NC_COOKIE;
    NC_ASSERT(nc_envelope_decode(c,&s,nc_fixture_framing_branch_order_input_packet,&kind,&body) == NC_OK);
    NC_ASSERT(kind == nc_fixture_framing_branch_order_expected_kind && body.len == nc_fixture_framing_branch_order_expected_message_size);
    split_matches(c,&s,nc_fixture_framing_branch_order_input_packet,kind,(nc_span){body.data,body.len});
    destroy(c);
}

/* Wrong kind-to-range mapping, exclusive hi, overflow or swallowed RNG errors. */
static void test_header_pick_ranges(void) {
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s);
    const uint32_t headers[] = {0,0x11223344,0x80000000,UINT32_MAX};
    uint32_t h = 99;
    for (unsigned i = 0; i < 4; ++i) {
        s.h[i] = (nc_range){headers[i],headers[i]};
        nc_test_crypto_fault(c,NC_CRYPTO,1);
        NC_ASSERT(nc_header_pick(c,&s,(nc_kind)(i+1),&h) == NC_OK && h == headers[i]);
        nc_test_crypto_fault(c,NC_OK,0);
        if (i < 3) s.h[i] = (nc_range){headers[i],headers[i]+2};
        else s.h[i] = (nc_range){UINT32_MAX-2,UINT32_MAX};
        const uint8_t endpoints[] = {0,0,0,0,2,0,0,0};
        NC_ASSERT(nc_test_crypto_random(c,(nc_span){endpoints,sizeof endpoints}) == NC_OK);
        NC_ASSERT(nc_header_pick(c,&s,(nc_kind)(i+1),&h) == NC_OK && h == s.h[i].lo);
        NC_ASSERT(nc_header_pick(c,&s,(nc_kind)(i+1),&h) == NC_OK && h == s.h[i].hi);
        h = 99;
        NC_ASSERT(nc_header_pick(c,&s,(nc_kind)(i+1),&h) == NC_CRYPTO && h == 99);
    }
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){0}) == NC_OK);
    for (unsigned i = 0; i < 4; ++i) for (unsigned j = 0; j < 512; ++j) {
        NC_ASSERT(nc_header_pick(c,&s,(nc_kind)(i+1),&h) == NC_OK);
        NC_ASSERT(h >= s.h[i].lo && h <= s.h[i].hi);
    }
    h = 99;
    NC_ASSERT(nc_header_pick(c,&s,0,&h) == NC_INVALID && h == 99);
    NC_ASSERT(nc_header_pick(c,&s,5,&h) == NC_INVALID && h == 99);
    NC_ASSERT(nc_header_pick(c,NULL,NC_INIT,&h) == NC_INVALID && h == 99);
    NC_ASSERT(nc_header_pick(c,&s,NC_INIT,NULL) == NC_INVALID);
    NC_ASSERT(nc_header_pick(NULL,&s,NC_INIT,&h) == NC_INVALID && h == 99);
    s.h[0] = (nc_range){2,1};
    NC_ASSERT(nc_header_pick(c,&s,NC_INIT,&h) == NC_INVALID && h == 99);
    destroy(c);
}

/* Independent prefix lengths, literal LE32 extremes/endpoints, HP on/off,
 * max-fit UDP size, all body minima and trailer contracts. */
static void test_prefix_h_size_matrix(void) {
    nc_crypto *c = create();
    const size_t sizes[] = {148,92,64,32};
    const uint32_t headers[] = {0,0x11223344,0x80000000,UINT32_MAX};
    const uint8_t le[][4] = {{0,0,0,0},{0x44,0x33,0x22,0x11},{0,0,0,0x80},{0xff,0xff,0xff,0xff}};
    const unsigned prefixes[] = {0,11,12,41,97};
    uint8_t original[148], wire_data[65509], decoded[150];
    for (unsigned hp = 0; hp < 2; ++hp) for (unsigned p = 0; p < 6; ++p) for (unsigned k = 0; k < 4; ++k) {
        nc_settings s; nc_test_settings(&s); s.header_protection = hp;
        for (unsigned j = 0; j < 4; ++j) {
            s.s[j] = (uint16_t)(p < 5 ? prefixes[p] : 65507-sizes[j]-(j == 3 ? 1280 : 0));
            s.h[j] = (nc_range){headers[j],headers[j]};
        }
        if (hp && s.s[k] < 12) continue; /* Parser forbids nonzero HP with short S. */
        memcpy(s.hp_key,nc_fixture_hp_kind_1_input_key.data,32);
        for (size_t j = 0; j < sizes[k]; ++j) original[j] = (uint8_t)(0x20+j);
        memcpy(original,le[k],4);
        memset(wire_data,0xa5,sizeof wire_data); memset(decoded,0xa5,sizeof decoded);
        nc_buf wire = {wire_data+1,sizeof wire_data-2,99};
        NC_ASSERT(nc_envelope_encode(c,&s,(nc_kind)(k+1),(nc_span){original,sizes[k]},0,&wire) == NC_OK);
        NC_ASSERT(wire.len == s.s[k]+sizes[k]);
        if (!hp) NC_ASSERT(!memcmp(wire.data+s.s[k],original,sizes[k]));
        nc_buf body = {decoded+1,sizeof decoded-2,99}; nc_kind kind = NC_INIT;
        NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){wire.data,wire.len},&kind,&body) == NC_OK);
        NC_ASSERT(kind == (nc_kind)(k+1) && body.len == sizes[k] && !memcmp(body.data,original,body.len));
        split_matches(c,&s,(nc_span){wire.data,wire.len},(nc_kind)(k+1),(nc_span){original,sizes[k]});
        NC_ASSERT(wire_data[0] == 0xa5 && wire_data[wire.len+1] == 0xa5);
        NC_ASSERT(decoded[0] == 0xa5 && decoded[body.len+1] == 0xa5);
    }
    /* Distinct S candidates: wrong use of S1 for every kind fails. */
    nc_settings s; nc_test_settings(&s); s.random_trailers = true;
    s.s[0] = 97; s.s[1] = 41; s.s[2] = 12; s.s[3] = 11;
    memset(wire_data,0,sizeof wire_data);
    wire_data[97] = 1; wire_data[41] = 2; wire_data[12] = 3; wire_data[11] = 4;
    nc_kind kind = NC_COOKIE; nc_buf body = {decoded,148,99};
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){wire_data,245},&kind,&body) == NC_OK && kind == NC_INIT);
    wire_data[97] = 0;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){wire_data,245},&kind,&body) == NC_OK && kind == NC_RESPONSE);
    nc_test_settings(&s);
    const nc_range ranges[] = {{0,2},{0x11223342,0x11223344},{0x80000000,0x80000002},{UINT32_MAX-2,UINT32_MAX}};
    memcpy(s.h,ranges,sizeof ranges);
    for (unsigned k = 0; k < 4; ++k) for (unsigned end = 0; end < 2; ++end) {
        memset(wire_data,0,sizeof wire_data);
        nc_store_le32(wire_data,end ? ranges[k].hi : ranges[k].lo);
        body = (nc_buf){decoded,148,99};
        NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){wire_data,sizes[k]},&kind,&body) == NC_OK);
        NC_ASSERT(kind == (nc_kind)(k+1) && body.len == sizes[k]);
        NC_ASSERT(!memcmp(body.data,wire_data,body.len));
    }
    /* Zero key disables via validated settings, not a per-packet key heuristic. */
    nc_config *config = NULL; nc_config_error err;
    NC_ASSERT(nc_config_parse(nc_test_ini_plain_wg,&config,&err) == NC_OK);
    NC_ASSERT(!nc_config_view(config)->header_protection);
    const uint8_t zero[32] = {0};
    NC_ASSERT(!memcmp(nc_config_view(config)->hp_key,zero,32));
    memset(original,0,148); original[0] = 1;
    nc_buf wire = {wire_data,sizeof wire_data,99};
    NC_ASSERT(nc_envelope_encode(c,nc_config_view(config),NC_INIT,(nc_span){original,148},0,&wire) == NC_OK);
    NC_ASSERT(wire.len == 148 && !memcmp(wire.data,original,148));
    nc_config_free(config);
    destroy(c);
}

static void test_mutations_are_not_authentication(void) {
    nc_crypto *c = create(); envelope_vector v = (envelope_vector)VECTOR(1);
    nc_settings s; vector_settings(&s,v);
    uint8_t packet[258], output[150]; nc_kind kind = NC_COOKIE;
    const size_t dropped[] = {0,11,12,159};
    for (unsigned i = 0; i < sizeof dropped/sizeof dropped[0]; ++i) {
        nc_buf body = {output,sizeof output,99};
        NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){v.wire.data,dropped[i]},&kind,&body) == NC_DROP && !body.len);
    }
    memcpy(packet,v.wire.data,v.wire.len); packet[12] ^= 1;
    nc_buf body = {output,sizeof output,99};
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){packet,v.wire.len},&kind,&body) == NC_DROP && kind == NC_COOKIE && !body.len);
    memcpy(packet,v.wire.data,v.wire.len); packet[0] ^= 1;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){packet,v.wire.len},&kind,&body) == NC_DROP && !body.len);
    memcpy(packet,v.wire.data,v.wire.len); packet[12+90] ^= 1;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){packet,v.wire.len},&kind,&body) == NC_OK);
    NC_ASSERT(kind == NC_INIT && body.len == 148 && output[90] == (uint8_t)(v.body.data[90]^1));
    /* HP is unauthenticated; corrupt MAC/body are passed intact to the WG core. */
    NC_ASSERT(!memcmp(output,v.body.data,90) && !memcmp(output+91,v.body.data+91,57));
    memcpy(packet,v.wire.data,v.wire.len); packet[v.wire.len-1] ^= 1;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){packet,v.wire.len},&kind,&body) == NC_OK);
    NC_ASSERT(body.len == 148 && !memcmp(output,v.body.data,148));
    s.random_trailers = false;
    NC_ASSERT(nc_envelope_decode(c,&s,v.wire,&kind,&body) == NC_DROP && !body.len);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){v.wire.data,160},&kind,&body) == NC_OK);
    v = (envelope_vector)VECTOR(4); vector_settings(&s,v);
    memcpy(packet,v.wire.data,v.wire.len); packet[v.wire.len-1] ^= 1;
    s.random_trailers = false;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){packet,v.wire.len},&kind,&body) == NC_OK);
    NC_ASSERT(kind == NC_TRANSPORT && body.len == 79 && output[78] == (uint8_t)(v.body.data[78]^1));
    destroy(c);
}

static void test_validation_capacity_overlap_overflow(void) {
    nc_crypto *c = create(); nc_settings s; nc_test_settings(&s);
    uint8_t input[256] = {1}, output[300];
    const struct { nc_kind kind; size_t len, trailer; nc_status status; } cases[] = {
        {NC_INIT,147,0,NC_INVALID},{NC_INIT,149,0,NC_INVALID},
        {NC_RESPONSE,91,0,NC_INVALID},{NC_RESPONSE,93,0,NC_INVALID},
        {NC_COOKIE,63,0,NC_INVALID},{NC_COOKIE,65,0,NC_INVALID},
        {NC_TRANSPORT,31,0,NC_INVALID},{NC_TRANSPORT,32,1,NC_INVALID},
        {NC_INIT,148,1,NC_INVALID},{NC_INIT,148,SIZE_MAX,NC_LIMIT},
        {NC_TRANSPORT,SIZE_MAX,0,NC_LIMIT},{0,148,0,NC_INVALID},{5,148,0,NC_INVALID},
    };
    for (size_t i = 0; i < sizeof cases/sizeof cases[0]; ++i) {
        memset(output,0xa5,sizeof output); nc_buf wire = {output,sizeof output,99};
        NC_ASSERT(nc_envelope_encode(c,&s,cases[i].kind,(nc_span){input,cases[i].len},cases[i].trailer,&wire) == cases[i].status);
        NC_ASSERT(!wire.len); bytes_are(output,sizeof output,0xa5);
    }
    nc_buf wire = {output,147,99}; memset(output,0xa5,sizeof output);
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},0,&wire) == NC_LIMIT && !wire.len);
    bytes_are(output,sizeof output,0xa5);
    nc_buf body = {output,147,99}; nc_kind kind = NC_COOKIE;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},&kind,&body) == NC_LIMIT && !body.len && kind == NC_COOKIE);
    bytes_are(output,sizeof output,0xa5);
    const int shifts[] = {-1,0,1};
    for (unsigned i = 0; i < 3; ++i) {
        memset(output,0xa5,sizeof output); output[2] = 1; output[3] = output[4] = output[5] = 0;
        uint8_t before[300]; memcpy(before,output,sizeof before);
        wire = (nc_buf){output+2+shifts[i],148,99};
        NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){output+2,148},0,&wire) == NC_INVALID && !wire.len);
        body = (nc_buf){output+2+shifts[i],148,99};
        NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){output+2,148},&kind,&body) == NC_INVALID && !body.len);
        NC_ASSERT(!memcmp(output,before,sizeof output));
    }
    body = (nc_buf){output,sizeof output,99}; wire = body;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,SIZE_MAX},&kind,&body) == NC_LIMIT && !body.len);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,65508},&kind,&body) == NC_LIMIT && !body.len);
    const uint8_t *wrapped = (const uint8_t *)(uintptr_t)(UINTPTR_MAX-3);
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){wrapped,148},0,&wire) == NC_LIMIT && !wire.len);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){wrapped,148},&kind,&body) == NC_LIMIT && !body.len);
    wire = (nc_buf){(uint8_t *)(uintptr_t)(UINTPTR_MAX-3),148,99};
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},0,&wire) == NC_LIMIT && !wire.len);
    body = wire;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},&kind,&body) == NC_LIMIT && !body.len);
    body = (nc_buf){output,sizeof output,99}; wire = body;
    s.s[0] = 97; s.random_trailers = true;
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},SIZE_MAX-100,&wire) == NC_LIMIT && !wire.len);
    s.s[0] = 0; s.random_trailers = false;
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){NULL,148},0,&wire) == NC_INVALID && !wire.len);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){NULL,148},&kind,&body) == NC_INVALID && !body.len);
    NC_ASSERT(nc_envelope_encode(NULL,&s,NC_INIT,(nc_span){input,148},0,&wire) == NC_INVALID);
    NC_ASSERT(nc_envelope_decode(NULL,&s,(nc_span){input,148},&kind,&body) == NC_INVALID);
    NC_ASSERT(nc_envelope_encode(c,NULL,NC_INIT,(nc_span){input,148},0,&wire) == NC_INVALID);
    NC_ASSERT(nc_envelope_decode(c,NULL,(nc_span){input,148},&kind,&body) == NC_INVALID);
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},0,NULL) == NC_INVALID);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},&kind,NULL) == NC_INVALID);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},NULL,&body) == NC_INVALID && !body.len);
    wire = (nc_buf){(uint8_t *)&s,sizeof s,99};
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},0,&wire) == NC_INVALID && !wire.len);
    body = wire;
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},&kind,&body) == NC_INVALID && !body.len);
    body = (nc_buf){NULL,148,99}; wire = body;
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},0,&wire) == NC_INVALID && !wire.len);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},&kind,&body) == NC_INVALID && !body.len);
    s.header_protection = true;
    body = (nc_buf){output,sizeof output,99}; wire = body;
    NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,(nc_span){input,148},0,&wire) == NC_INVALID && !wire.len);
    NC_ASSERT(nc_envelope_decode(c,&s,(nc_span){input,148},&kind,&body) == NC_INVALID && !body.len);
    destroy(c);
}

static void test_faults_wipe_and_bounded_reuse(void) {
    nc_crypto *c = create(); envelope_vector v = (envelope_vector)VECTOR(1);
    nc_settings s; vector_settings(&s,v);
    uint8_t entropy[19], output[169];
    memcpy(entropy,v.prefix.data,12); memcpy(entropy+12,v.trailer.data,7);
    for (unsigned i = 1; i <= 4; ++i) { /* One HP call lost its stream Final seam. */
        NC_ASSERT(nc_test_crypto_random(c,(nc_span){entropy,sizeof entropy}) == NC_OK);
        memset(output,0xa5,sizeof output); nc_buf wire = {output+1,167,99};
        nc_test_crypto_fault(c,NC_CRYPTO,i);
        NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,v.input,7,&wire) == NC_CRYPTO && !wire.len);
        bytes_are(output+1,167,0); NC_ASSERT(output[0] == 0xa5 && output[168] == 0xa5);
        nc_test_crypto_fault(c,NC_OK,0);
        NC_ASSERT(nc_test_crypto_random(c,(nc_span){entropy,sizeof entropy}) == NC_OK);
        NC_ASSERT(nc_envelope_encode(c,&s,NC_INIT,v.input,7,&wire) == NC_OK && wire.len == 167);
        NC_ASSERT(!memcmp(wire.data,v.wire.data,167));
    }
    for (unsigned i = 1; i <= 4; ++i) {
        memset(output,0xa5,sizeof output); nc_buf body = {output+1,148,99}; nc_kind kind = NC_COOKIE;
        nc_test_crypto_fault(c,NC_CRYPTO,i);
        NC_ASSERT(nc_envelope_decode(c,&s,v.wire,&kind,&body) == NC_CRYPTO && !body.len && kind == NC_COOKIE);
        bytes_are(output+1,148,i <= 2 ? 0xa5 : 0); /* Probe hasn't started caller output. */
        NC_ASSERT(output[0] == 0xa5 && output[149] == 0xa5);
        nc_test_crypto_fault(c,NC_OK,0);
        NC_ASSERT(nc_envelope_decode(c,&s,v.wire,&kind,&body) == NC_OK);
        NC_ASSERT(!memcmp(body.data,v.body.data,148));
    }
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){0}) == NC_OK);
    uint8_t random[1024]; NC_ASSERT(nc_random(c,random,sizeof random,false) == NC_OK);
    nc_crypto_counts before = nc_test_crypto_counts(); size_t live = nc_test_crypto_live();
    for (unsigned i = 0; i < 10000; ++i) {
        nc_buf body = {output+1,148,99}; nc_kind kind = NC_COOKIE;
        if (i & 1) {
            NC_ASSERT(nc_envelope_decode(c,&s,v.wire,&kind,&body) == NC_OK);
            NC_ASSERT(body.len == 148 && !memcmp(body.data,v.body.data,148));
        } else {
            nc_status status = nc_envelope_decode(c,&s,(nc_span){random,i%1024},&kind,&body);
            NC_ASSERT(status == NC_DROP || status == NC_LIMIT || status == NC_OK);
            NC_ASSERT(status == NC_OK || !body.len);
        }
        NC_ASSERT(nc_test_crypto_live() == live);
    }
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(after.acquisitions == before.acquisitions && after.fetches == before.fetches);
    NC_ASSERT(after.cipher_contexts == before.cipher_contexts && after.openssl_live == before.openssl_live);
    NC_ASSERT(after.openssl_allocations == before.openssl_allocations && after.openssl_reallocations == before.openssl_reallocations);
    printf("Envelope: 5 encode + 6 decode fault boundaries recovered; 10000 valid/random datagrams; acquisitions/fetches/contexts/malloc/realloc growth=0\n");
    destroy(c);
}

/* Cap16 must decode transport while the public full-copy API requires its
 * whole body. Error paths clear the borrow without writing unsafe/aliased
 * scratch; HP failures retain the existing prefix wipe behavior. */
static void test_split_capacity_alias_and_faults(void) {
    nc_crypto *c=create(); const envelope_vector cases[]={VECTOR(1),VECTOR(2),VECTOR(3),VECTOR(4)};
    for (unsigned i=0;i<4;++i) {
        envelope_vector v=cases[i]; nc_settings s; vector_settings(&s,v);
        uint8_t wire[260]={0},saved[260],output[151]; memcpy(wire+1,v.wire.data,v.wire.len);
        memcpy(saved,wire,sizeof wire);
        nc_span input={wire+1,v.wire.len},suffix={(const uint8_t *)1,99}; nc_kind kind=NC_COOKIE;
        size_t n=i==3 ? 16 : v.body.len;
        nc_buf head={output+1,n-1,99}; memset(output,0xa5,sizeof output);
        NC_ASSERT(nc_envelope_decode_split(c,&s,input,&kind,&head,&suffix)==NC_LIMIT);
        NC_ASSERT(!head.len && !suffix.data && !suffix.len && kind==NC_COOKIE); bytes_are(output,sizeof output,0xa5);
        head.cap=n;
        NC_ASSERT(nc_envelope_decode_split(c,&s,input,&kind,&head,&suffix)==NC_OK && head.len==n);
        NC_ASSERT(!memcmp(output+1,v.body.data,n) && output[0]==0xa5); bytes_are(output+1+n,sizeof output-1-n,0xa5);
        if (i==3) {
            NC_ASSERT(suffix.data==input.data+v.prefix.len+16 && suffix.len==v.body.len-16);
            head.len=99;
            NC_ASSERT(nc_envelope_decode(c,&s,input,&kind,&head)==NC_LIMIT && !head.len);
        }
        for (unsigned nth=1;nth<=7;++nth) {
            memset(output,0xa5,sizeof output); head=(nc_buf){output+1,148,99}; kind=NC_COOKIE; suffix=(nc_span){(const uint8_t *)1,99};
            nc_test_crypto_fault(c,NC_CRYPTO,nth);
            nc_status status=nc_envelope_decode_split(c,&s,input,&kind,&head,&suffix);
            nc_test_crypto_fault(c,NC_OK,0);
            if (nth<=(i==3 ? 2u : 4u)) {
                NC_ASSERT(status==NC_CRYPTO && !head.len && !suffix.data && !suffix.len && kind==NC_COOKIE);
                bytes_are(output+1,n,nth<=2 ? 0xa5 : 0);
            } else {
                NC_ASSERT(status==NC_OK && head.len==n && kind==v.kind && !memcmp(output+1,v.body.data,n));
            }
            bytes_are(output+1+n,sizeof output-1-n,0xa5); NC_ASSERT(output[0]==0xa5);
        }
        NC_ASSERT(!memcmp(wire,saved,sizeof wire));
        head=(nc_buf){wire+1+v.prefix.len,148,99}; suffix=(nc_span){(const uint8_t *)1,99};
        NC_ASSERT(nc_envelope_decode_split(c,&s,input,&kind,&head,&suffix)==NC_INVALID && !head.len && !suffix.data && !suffix.len);
        NC_ASSERT(!memcmp(wire,saved,sizeof wire));
        head=(nc_buf){(uint8_t *)&s,sizeof s,99};
        NC_ASSERT(nc_envelope_decode_split(c,&s,input,&kind,&head,&suffix)==NC_INVALID && !head.len && !suffix.data && !suffix.len);
        head=(nc_buf){output,148,99};
        NC_ASSERT(nc_envelope_decode_split(c,&s,(nc_span){(const uint8_t *)(uintptr_t)(UINTPTR_MAX-3),148},&kind,&head,&suffix)==NC_LIMIT);
        NC_ASSERT(!head.len && !suffix.data && !suffix.len);
        NC_ASSERT(nc_envelope_decode_split(c,&s,input,&kind,NULL,&suffix)==NC_INVALID && !suffix.data && !suffix.len);
        NC_ASSERT(nc_envelope_decode_split(c,&s,input,&kind,&head,NULL)==NC_INVALID && !head.len);
    }
    destroy(c);
}
const nc_test_case nc_envelope_tests[] = {
    {"envelope","split_capacity_alias_and_faults",test_split_capacity_alias_and_faults},
    {"envelope","hp_decode_operation_budget_and_refusals",test_hp_decode_operation_budget_and_refusals},
    {"envelope","short_envelopes",test_short_envelopes},
    {"envelope","go_vectors_actual_h_mac",test_go_vectors_actual_h_mac},
    {"envelope","go_classification_matrix",test_go_classification_matrix},
    {"envelope","header_pick_ranges",test_header_pick_ranges},
    {"envelope","prefix_h_size_matrix",test_prefix_h_size_matrix},
    {"envelope","mutations_are_not_authentication",test_mutations_are_not_authentication},
    {"envelope","validation_capacity_overlap_overflow",test_validation_capacity_overlap_overflow},
    {"envelope","faults_wipe_and_bounded_reuse",test_faults_wipe_and_bounded_reuse},
};
const size_t nc_envelope_test_count = sizeof nc_envelope_tests / sizeof nc_envelope_tests[0];
