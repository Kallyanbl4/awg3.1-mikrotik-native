#include "nc/crypto.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "support.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

static nc_crypto *create(void) {
    nc_crypto *c = NULL;
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    return c;
}
static void destroy(nc_crypto *c) {
    nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live() == 0);
}
static void bytes_are(const uint8_t *p, size_t n, uint8_t byte) {
    for (size_t i = 0; i < n; ++i) NC_ASSERT(p[i] == byte);
}
static void kat(nc_crypto *c, nc_span key, nc_span nonce, uint32_t counter, nc_span plain, nc_span wire) {
    uint8_t buf[150];
    NC_ASSERT(plain.len == wire.len && plain.len <= sizeof buf - 2);
    for (unsigned inplace = 0; inplace < 2; ++inplace) {
        memset(buf, 0xa5, sizeof buf);
        if (inplace) memcpy(buf + 1, plain.data, plain.len);
        nc_buf out = {buf + 1, plain.len, SIZE_MAX};
        NC_ASSERT(nc_chacha_xor(c, key.data, nonce.data, counter,
            inplace ? (nc_span){buf + 1, plain.len} : plain, &out) == NC_OK);
        NC_ASSERT(out.len == wire.len && !memcmp(buf + 1, wire.data, out.len));
        NC_ASSERT(buf[0] == 0xa5 && buf[wire.len + 1] == 0xa5);
        NC_ASSERT(nc_chacha_xor(c, key.data, nonce.data, counter, (nc_span){out.data, out.len}, &out) == NC_OK);
        NC_ASSERT(out.len == plain.len && !memcmp(out.data, plain.data, out.len));
    }
}
static void test_rfc_counter1(void) {
    nc_crypto *c = create();
    kat(c, nc_fixture_chacha20_rfc8439_input_key, nc_fixture_chacha20_rfc8439_input_nonce,
        1, nc_fixture_chacha20_rfc8439_input_plaintext, nc_fixture_chacha20_rfc8439_expected_ciphertext);
    destroy(c);
}
static void hp_kats(nc_crypto *c) {
    const struct { nc_span key, nonce, body, wire; size_t protected; } cases[] = {
        {nc_fixture_hp_kind_1_input_key, nc_fixture_hp_kind_1_input_prefix, nc_fixture_hp_kind_1_input_body, nc_fixture_hp_kind_1_expected_wire, 148},
        {nc_fixture_hp_kind_2_input_key, nc_fixture_hp_kind_2_input_prefix, nc_fixture_hp_kind_2_input_body, nc_fixture_hp_kind_2_expected_wire, 92},
        {nc_fixture_hp_kind_3_input_key, nc_fixture_hp_kind_3_input_prefix, nc_fixture_hp_kind_3_input_body, nc_fixture_hp_kind_3_expected_wire, 64},
        {nc_fixture_hp_kind_4_input_key, nc_fixture_hp_kind_4_input_prefix, nc_fixture_hp_kind_4_input_body, nc_fixture_hp_kind_4_expected_wire, 16},
    };
    for (size_t i = 0; i < 4; ++i) {
        kat(c, cases[i].key, cases[i].nonce, 0, (nc_span){cases[i].body.data, cases[i].protected},
            (nc_span){cases[i].wire.data + 12, cases[i].protected});
        NC_ASSERT(!memcmp(cases[i].wire.data, cases[i].nonce.data, 12));
        /* Kind4 transport payload is not part of header protection. */
        NC_ASSERT(!memcmp(cases[i].wire.data + 12 + cases[i].protected,
            cases[i].body.data + cases[i].protected, cases[i].body.len - cases[i].protected));
    }
}
static void test_go_hp_counter0(void) {
    nc_crypto *c = create(); hp_kats(c); destroy(c);
}
static void test_limits_overlap_overflow(void) {
    nc_crypto *c = create();
    const uint8_t *key = nc_fixture_chacha20_rfc8439_input_key.data;
    const uint8_t *nonce = nc_fixture_chacha20_rfc8439_input_nonce.data;
    nc_span input = nc_fixture_chacha20_rfc8439_input_plaintext;
    uint8_t buf[256];
    for (size_t cap = 0; cap <= 64; cap += cap == 0 ? 63 : 1) {
        memset(buf, 0xa5, sizeof buf);
        nc_buf out = {buf + 1, cap, 99};
        NC_ASSERT(nc_chacha_xor(c, key, nonce, 1, input, &out) == (cap == 64 ? NC_OK : NC_LIMIT));
        NC_ASSERT(out.len == (cap == 64 ? 64 : 0));
        if (cap != 64) bytes_are(buf, sizeof buf, 0xa5);
    }
    const size_t shifts[] = {1, 63};
    for (size_t i = 0; i < 2; ++i) for (unsigned reverse = 0; reverse < 2; ++reverse) {
        memset(buf, 0xa5, sizeof buf);
        nc_buf out = {buf + 1 + (reverse ? 0 : shifts[i]), 64, 99};
        nc_span src = {buf + 1 + (reverse ? shifts[i] : 0), 64};
        NC_ASSERT(nc_chacha_xor(c, key, nonce, 1, src, &out) == NC_INVALID && !out.len);
        bytes_are(buf, sizeof buf, 0xa5);
    }
    memcpy(buf, input.data, 64);
    nc_buf out = {buf + 64, 64, 99};
    NC_ASSERT(nc_chacha_xor(c, key, nonce, 1, (nc_span){buf,64}, &out) == NC_OK);
    NC_ASSERT(!memcmp(out.data, nc_fixture_chacha20_rfc8439_expected_ciphertext.data, 64));
    const struct { uint32_t counter; size_t len; nc_status status; } limits[] = {
        {UINT32_MAX, 0, NC_OK}, {UINT32_MAX, 1, NC_OK}, {UINT32_MAX, 64, NC_OK},
        {UINT32_MAX, 65, NC_LIMIT}, {UINT32_MAX - 1, 128, NC_OK}, {UINT32_MAX - 1, 129, NC_LIMIT},
        {0, (size_t)INT_MAX + 1, NC_LIMIT}, {0, SIZE_MAX, NC_LIMIT},
    };
    for (size_t i = 0; i < sizeof limits / sizeof limits[0]; ++i) {
        memset(buf, 0xa5, sizeof buf);
        out = (nc_buf){buf, sizeof buf, 99};
        NC_ASSERT(nc_chacha_xor(c, key, nonce, limits[i].counter, (nc_span){buf, limits[i].len}, &out) == limits[i].status);
        NC_ASSERT(out.len == (limits[i].status == NC_OK ? limits[i].len : 0));
        if (limits[i].status != NC_OK) bytes_are(buf, sizeof buf, 0xa5);
    }
    out = (nc_buf){NULL,0,99};
    NC_ASSERT(nc_chacha_xor(c, key, nonce, 0, (nc_span){NULL,0}, &out) == NC_OK && !out.len);
    out = (nc_buf){buf,sizeof buf,99}; memset(buf, 0xa5, sizeof buf);
    NC_ASSERT(nc_chacha_xor(c, buf + 1, nonce, 0, input, &out) == NC_INVALID);
    NC_ASSERT(nc_chacha_xor(c, key, buf + 1, 0, input, &out) == NC_INVALID);
    NC_ASSERT(nc_chacha_xor(c, NULL, nonce, 0, input, &out) == NC_INVALID);
    NC_ASSERT(nc_chacha_xor(c, key, NULL, 0, input, &out) == NC_INVALID);
    NC_ASSERT(nc_chacha_xor(NULL, key, nonce, 0, input, &out) == NC_INVALID);
    NC_ASSERT(nc_chacha_xor(c, key, nonce, 0, (nc_span){NULL,1}, &out) == NC_INVALID);
    NC_ASSERT(nc_chacha_xor(c, key, nonce, 0, input, NULL) == NC_INVALID);
    out = (nc_buf){NULL,1,99};
    NC_ASSERT(nc_chacha_xor(c, key, nonce, 0, input, &out) == NC_INVALID && !out.len);
    bytes_are(buf, sizeof buf, 0xa5);
    destroy(c);
}
static void test_faults_and_10000_reuse(void) {
    nc_crypto *c = create(), *other = create();
    size_t live = nc_test_crypto_live();
    uint8_t buf[66];
    unsigned failed = 0;
    for (unsigned i = 1; i < 32; ++i) {
        memset(buf, 0xa5, sizeof buf);
        nc_buf out = {buf + 1,64,99};
        nc_test_crypto_fault(c, NC_CRYPTO, i);
        hp_kats(other);
        nc_status status = nc_chacha_xor(c, nc_fixture_chacha20_rfc8439_input_key.data,
            nc_fixture_chacha20_rfc8439_input_nonce.data, 1, nc_fixture_chacha20_rfc8439_input_plaintext, &out);
        nc_test_crypto_fault(c, NC_OK, 0);
        NC_ASSERT(nc_test_crypto_live() == live);
        if (status == NC_OK) break;
        NC_ASSERT(status == NC_CRYPTO && !out.len);
        bytes_are(buf + 1, 64, 0);
        NC_ASSERT(buf[0] == 0xa5 && buf[65] == 0xa5);
        ++failed; hp_kats(c);
    }
    NC_ASSERT(failed == 3);
    nc_test_crypto_fault(c, NC_NOMEM, 1); hp_kats(c); nc_test_crypto_fault(c, NC_OK, 0);
    nc_crypto_counts before = nc_test_crypto_counts();
    for (unsigned i = 0; i < 10000; ++i) { hp_kats(c); NC_ASSERT(nc_test_crypto_live() == live); }
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(after.acquisitions == before.acquisitions && after.fetches == before.fetches);
    NC_ASSERT(after.cipher_contexts == before.cipher_contexts);
    NC_ASSERT(after.openssl_allocations == before.openssl_allocations && after.openssl_reallocations == before.openssl_reallocations);
    NC_ASSERT(after.openssl_live == before.openssl_live);
    printf("HP: %u fault boundaries wiped/recovered; 10000 x 4 KATs x 4 operations; acquisitions=0 fetches=0 contexts=0 OpenSSL-malloc/realloc=0 live=%zu\n", failed, live);
    nc_crypto_free(other); destroy(c);
}
const nc_test_case nc_header_stream_tests[] = {
    {"header-stream", "rfc_counter1", test_rfc_counter1},
    {"header-stream", "go_hp_counter0", test_go_hp_counter0},
    {"header-stream", "limits_overlap_overflow", test_limits_overlap_overflow},
    {"header-stream", "faults_and_10000_reuse", test_faults_and_10000_reuse},
};
const size_t nc_header_stream_test_count = sizeof nc_header_stream_tests / sizeof nc_header_stream_tests[0];
