#include "nc/cps.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "support.h"
#include <stdlib.h>
#include <string.h>

static nc_cps *compile_span(nc_span text) {
    nc_cps *p = NULL;
    NC_ASSERT(nc_cps_compile(text,&p) == NC_OK && p);
    return p;
}
static nc_cps *compile(const char *text) {
    return compile_span((nc_span){(const uint8_t *)text,strlen(text)});
}
static nc_crypto *create(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK); return c;
}
static void destroy(nc_crypto *c, nc_cps *p) {
    nc_cps_free(p); nc_crypto_free(c);
    NC_ASSERT(!nc_test_crypto_live() && !nc_test_parser_live());
}
static void bytes_are(const uint8_t *p, size_t n, uint8_t v) {
    for (size_t i = 0; i < n; ++i) NC_ASSERT(p[i] == v);
}

/* Wrong endian, monotonic time, nanoseconds, or failure to truncate unixsec. */
static void test_timestamp(void) {
    static const struct { uint64_t sec; uint8_t wire[6]; } cases[] = {
        {1,{0,1,0,0,0,1}}, {0,{0,1,0,0,0,0}},
        {UINT32_MAX,{0,1,255,255,255,255}},
        {UINT64_C(4294967296),{0,1,0,0,0,0}},
        {UINT64_C(4294967297),{0,1,0,0,0,1}},
        {UINT64_MAX,{0,1,255,255,255,255}},
    };
    nc_cps *p = compile("<b 0x0001><t>"); nc_crypto *c = create();
    for (size_t i = 0; i < sizeof cases/sizeof cases[0]; ++i) {
        uint8_t data[8]; memset(data,0xa5,sizeof data);
        nc_buf out = {data+1,6,SIZE_MAX};
        NC_ASSERT(nc_cps_emit(p,c,(nc_time){123,cases[i].sec,999999999},&out) == NC_OK);
        NC_ASSERT(out.len == 6 && !memcmp(out.data,cases[i].wire,6));
        NC_ASSERT(data[0] == 0xa5 && data[7] == 0xa5);
    }
    destroy(c,p);
}

/* Exact source byte modulo, not unbiased alphabet sampling or swapped case. */
static void test_modulo_alphabets_and_raw_bytes(void) {
    static const uint8_t tape[] = {
        0,25,26,51,52,103,104,207,208,254,255,
        0,9,10,19,20,249,250,254,255, 0,255,128,1,
    };
    static const uint8_t expected[] = {
        'a','z','A','Z','a','Z','a','Z','a','U','V',
        '0','9','0','9','0','9','0','4','5', 0,255,128,1,
    };
    nc_cps *p = compile("<rc 11><rd 9><r 4>"); nc_crypto *c = create();
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    uint8_t data[24]; nc_buf out = {data,sizeof data,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_OK);
    NC_ASSERT(out.len == sizeof expected && !memcmp(data,expected,sizeof expected));
    /* The entire tape is consumed, with no alphabet rejection draws. */
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_CRYPTO && !out.len);
    bytes_are(data,sizeof data,0);
    destroy(c,p);
}

static void test_go_public_properties(void) {
    nc_crypto *c = create();
    nc_cps *p = compile_span(nc_fixture_cps_0_input_cps);
    uint8_t data[104]; nc_buf out = {data,sizeof data,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){7,nc_fixture_cps_0_input_unix_sec,8},&out) == NC_OK);
    NC_ASSERT(out.len == nc_fixture_cps_0_expected_bytes.len);
    NC_ASSERT(!memcmp(data,nc_fixture_cps_0_expected_bytes.data,out.len));
    nc_cps_free(p);
    p = compile_span(nc_fixture_cps_1_input_cps);
    for (unsigned i = 0; i < 16; ++i) {
        NC_ASSERT(nc_cps_emit(p,c,(nc_time){9,nc_fixture_cps_1_input_unix_sec,10},&out) == NC_OK);
        NC_ASSERT(out.len == nc_fixture_cps_1_expected_length);
        size_t prefix = nc_fixture_cps_1_expected_prefix.len;
        NC_ASSERT(!memcmp(data,nc_fixture_cps_1_expected_prefix.data,prefix));
        for (size_t j = 0; j < nc_fixture_cps_1_expected_rc_length; ++j)
            NC_ASSERT(memchr(nc_fixture_cps_1_expected_rc_alphabet.data,data[prefix+j],
                             nc_fixture_cps_1_expected_rc_alphabet.len));
        NC_ASSERT(out.len-prefix-nc_fixture_cps_1_expected_rc_length-4 == nc_fixture_cps_1_expected_r_length);
        NC_ASSERT(!memcmp(data+out.len-4,nc_fixture_cps_1_expected_timestamp.data,4));
    }
    nc_cps_free(p); p = compile_span(nc_fixture_cps_2_input_cps);
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_OK);
    NC_ASSERT(out.len == nc_fixture_cps_2_expected_length);
    for (size_t i = 0; i < out.len; ++i)
        NC_ASSERT(memchr(nc_fixture_cps_2_expected_rd_alphabet.data,data[i],nc_fixture_cps_2_expected_rd_alphabet.len));
    destroy(c,p);
}

static void test_fresh_emission_without_allocations(void) {
    nc_cps *p = compile("<r 2>"); nc_crypto *c = create();
    const uint8_t tape[] = {1,2,3,4};
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
    nc_test_parser_fault(1);
    nc_crypto_counts before = nc_test_crypto_counts();
    uint8_t data[2]; nc_buf out = {data,sizeof data,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_OK && out.len == 2);
    NC_ASSERT(data[0] == 1 && data[1] == 2);
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_OK && out.len == 2);
    NC_ASSERT(data[0] == 3 && data[1] == 4);
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(before.openssl_allocations == after.openssl_allocations && before.fetches == after.fetches);
    NC_ASSERT(nc_test_parser_live() == 1);
    nc_test_parser_fault(0); destroy(c,p);
}

/* Any later RNG failure must erase earlier literal/timestamp/random fragments. */
static void test_rng_failure_wipes_whole_attempt(void) {
    nc_cps *p = compile("<b aabb><t><r 2><rc 2><rd 2><b cc>"); nc_crypto *c = create();
    const uint8_t tape[] = {1,2,3,4,5,6};
    for (unsigned nth = 1; nth <= 3; ++nth) {
        NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,sizeof tape}) == NC_OK);
        nc_test_crypto_fault(c,NC_CRYPTO,nth);
        uint8_t data[16]; memset(data,0xa5,sizeof data);
        nc_buf out = {data+1,14,99};
        NC_ASSERT(nc_cps_emit(p,c,(nc_time){0,1,0},&out) == NC_CRYPTO && !out.len);
        bytes_are(data+1,13,0);
        NC_ASSERT(data[0] == 0xa5 && data[14] == 0xa5 && data[15] == 0xa5);
    }
    nc_test_crypto_fault(c,NC_CRYPTO,0);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,3}) == NC_OK);
    uint8_t data[13]; memset(data,0xa5,sizeof data); nc_buf out = {data,sizeof data,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_CRYPTO && !out.len);
    bytes_are(data,sizeof data,0);
    destroy(c,p);
}

static void test_capacity_invalid_and_zero(void) {
    nc_cps *p = compile("<b aabb><t>"); nc_crypto *c = create();
    uint8_t data[8]; memset(data,0xa5,sizeof data); nc_buf out = {data,5,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_LIMIT && !out.len);
    bytes_are(data,sizeof data,0xa5);
    out.cap = sizeof data;
    NC_ASSERT(nc_cps_emit(NULL,c,(nc_time){0},&out) == NC_INVALID && !out.len);
    NC_ASSERT(nc_cps_emit(p,NULL,(nc_time){0},&out) == NC_INVALID && !out.len);
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},NULL) == NC_INVALID);
    out = (nc_buf){NULL,6,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_INVALID && !out.len);
    nc_cps_free(p); p = compile("<r 0><rc 0><rd 0>");
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    out = (nc_buf){NULL,0,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_OK && !out.len);
    nc_test_crypto_fault(c,NC_CRYPTO,0); destroy(c,p);
}

static void test_udp_limit(void) {
    nc_cps *p = compile("<r 65507>"); nc_crypto *c = create();
    uint8_t *data = malloc(65509), *tape = malloc(65507); NC_ASSERT(data && tape);
    memset(data,0xa5,65509); memset(tape,0x38,65507);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){tape,65507}) == NC_OK);
    nc_buf out = {data+1,65506,99};
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_LIMIT && !out.len);
    bytes_are(data,65509,0xa5);
    out.cap = 65507;
    NC_ASSERT(nc_cps_emit(p,c,(nc_time){0},&out) == NC_OK && out.len == 65507);
    bytes_are(data+1,65507,0x38);
    NC_ASSERT(data[0] == 0xa5 && data[65508] == 0xa5);
    destroy(c,p); free(tape); free(data);
}

const nc_test_case nc_cps_emit_tests[] = {
    {"cps-emit","timestamp",test_timestamp},
    {"cps-emit","modulo_alphabets_and_raw_bytes",test_modulo_alphabets_and_raw_bytes},
    {"cps-emit","go_public_properties",test_go_public_properties},
    {"cps-emit","fresh_emission_without_allocations",test_fresh_emission_without_allocations},
    {"cps-emit","rng_failure_wipes_whole_attempt",test_rng_failure_wipes_whole_attempt},
    {"cps-emit","capacity_invalid_and_zero",test_capacity_invalid_and_zero},
    {"cps-emit","udp_limit",test_udp_limit},
};
const size_t nc_cps_emit_test_count = sizeof nc_cps_emit_tests/sizeof nc_cps_emit_tests[0];
