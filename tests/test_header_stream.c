#include "nc/crypto.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "support.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>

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
static void test_changing_iv_against_fresh_context(void) {
    nc_crypto *c = create();
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "CHACHA20", "provider=default");
    NC_ASSERT(cipher != NULL);
    const size_t sizes[] = {0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256};
    const nc_span keys[] = {nc_fixture_chacha20_rfc8439_input_key, nc_fixture_hp_kind_1_input_key};
    uint8_t input[256], expected[256], buf[258], nonce[12], iv[16], final[16];
    for (size_t j = 0; j < sizeof input; ++j) input[j] = (uint8_t)j;
    for (unsigned i = 0; i < 4096; ++i) {
        size_t size = sizes[i % (sizeof sizes / sizeof sizes[0])];
        nc_span key = keys[(i / 97) % 2];
        uint32_t counter = i % 3 == 0 ? 0 : i % 3 == 1 ? 1 : UINT32_MAX - 3;
        nc_store_le32(nonce, i ^ UINT32_C(0x81927364));
        nc_store_le64(nonce + 4, (uint64_t)i << 32 | (4095u - i));
        nc_store_le32(iv, counter); memcpy(iv + 4, nonce, sizeof nonce);
        /* A fresh keyed context with Final is independent of the adapter's
         * cached key and unfinished partial block from the previous packet. */
        EVP_CIPHER_CTX *reference = EVP_CIPHER_CTX_new();
        NC_ASSERT(reference != NULL);
        int len = 0;
        NC_ASSERT(EVP_EncryptInit_ex2(reference, cipher, key.data, iv, NULL) == 1);
        if (size) NC_ASSERT(EVP_EncryptUpdate(reference, expected, &len, input, (int)size) == 1 && len == (int)size);
        NC_ASSERT(EVP_EncryptFinal_ex(reference, final, &len) == 1 && !len);
        EVP_CIPHER_CTX_free(reference);
        memset(buf, 0xa5, sizeof buf);
        if (i & 1) memcpy(buf + 1, input, size);
        nc_span plain = {i & 1 ? buf + 1 : input, size};
        if (!size) plain.data = NULL;
        nc_buf out = {buf + 1, size, SIZE_MAX};
        NC_ASSERT(nc_chacha_xor(c, key.data, nonce, counter, plain, &out) == NC_OK);
        NC_ASSERT(out.len == size && !memcmp(out.data, expected, size));
        NC_ASSERT(buf[0] == 0xa5 && buf[size + 1] == 0xa5);
        if (i % 127 == 0) hp_kats(c);
    }
    EVP_CIPHER_free(cipher);
    hp_kats(c);
    destroy(c);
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
        if (i <= 2) ERR_raise(ERR_LIB_EVP, i & 1 ? ERR_R_MALLOC_FAILURE : ERR_R_INTERNAL_ERROR);
        nc_status status = nc_chacha_xor(c, nc_fixture_chacha20_rfc8439_input_key.data,
            nc_fixture_chacha20_rfc8439_input_nonce.data, 1, nc_fixture_chacha20_rfc8439_input_plaintext, &out);
        nc_test_crypto_fault(c, NC_OK, 0);
        NC_ASSERT(nc_test_crypto_live() == live);
        if (status == NC_OK) break;
        NC_ASSERT(status == NC_CRYPTO && !out.len);
        NC_ASSERT(ERR_peek_error() == 0);
        bytes_are(buf + 1, 64, 0);
        NC_ASSERT(buf[0] == 0xa5 && buf[65] == 0xa5);
        ++failed; hp_kats(c);
    }
    NC_ASSERT(failed == 2); /* Init, Update; stream Final produces no bytes. */
    nc_buf empty_out = {NULL,0,99};
    nc_test_crypto_fault(c, NC_CRYPTO, 1);
    ERR_raise(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR);
    NC_ASSERT(nc_chacha_xor(c, nc_fixture_hp_kind_4_input_key.data,
        nc_fixture_hp_kind_4_input_prefix.data, 0, (nc_span){NULL,0}, &empty_out) == NC_CRYPTO);
    NC_ASSERT(!empty_out.len && ERR_peek_error() == 0);
    nc_test_crypto_fault(c, NC_OK, 0); hp_kats(c);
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

static void test_key_reuse_and_switch(void) {
    nc_crypto *c = create();
    nc_crypto_counts before = nc_test_crypto_counts();
    const nc_span key = nc_fixture_chacha20_rfc8439_input_key;
    const nc_span nonce = nc_fixture_chacha20_rfc8439_input_nonce;
    const nc_span plain = nc_fixture_chacha20_rfc8439_input_plaintext;
    const nc_span wire = nc_fixture_chacha20_rfc8439_expected_ciphertext;
    kat(c, key, nonce, 1, plain, wire);
    NC_ASSERT(nc_test_crypto_counts().key_installs == before.key_installs + 1);
    for (unsigned i = 0; i < 1000; ++i) kat(c, key, nonce, 1, plain, wire);
    NC_ASSERT(nc_test_crypto_counts().key_installs == before.key_installs + 1);
    NC_ASSERT(!nc_equal(key, nc_fixture_hp_kind_1_input_key));
    hp_kats(c);
    nc_crypto_counts changed = nc_test_crypto_counts();
    NC_ASSERT(changed.key_installs > before.key_installs + 1);
    kat(c, key, nonce, 1, plain, wire);
    NC_ASSERT(nc_test_crypto_counts().key_installs == changed.key_installs + 1);
    destroy(c); /* The owner-free observer verifies every byte, including key. */
}

static void test_preflight_error_queue(void) {
    nc_crypto *c = create();
    uint8_t bytes[65];
    nc_buf out = {bytes,sizeof bytes,99};
    const uint8_t *key = nc_fixture_chacha20_rfc8439_input_key.data;
    const uint8_t *nonce = nc_fixture_chacha20_rfc8439_input_nonce.data;
    ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
    NC_ASSERT(nc_chacha_xor(c, key, nonce, UINT32_MAX, (nc_span){bytes,65}, &out) == NC_LIMIT);
    NC_ASSERT(!out.len && ERR_peek_error() == 0);
    ERR_raise(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR);
    NC_ASSERT(nc_chacha_xor(c, NULL, nonce, 0, (nc_span){bytes,16}, &out) == NC_INVALID);
    NC_ASSERT(!out.len && ERR_peek_error() == 0);
    hp_kats(c);
    destroy(c);
}
const nc_test_case nc_header_stream_tests[] = {
    {"header-stream", "rfc_counter1", test_rfc_counter1},
    {"header-stream", "go_hp_counter0", test_go_hp_counter0},
    {"header-stream", "changing_iv_against_fresh_context", test_changing_iv_against_fresh_context},
    {"header-stream", "limits_overlap_overflow", test_limits_overlap_overflow},
    {"header-stream", "faults_and_10000_reuse", test_faults_and_10000_reuse},
    {"header-stream", "key_reuse_and_switch", test_key_reuse_and_switch},
    {"header-stream", "preflight_error_queue", test_preflight_error_queue},
};
const size_t nc_header_stream_test_count = sizeof nc_header_stream_tests / sizeof nc_header_stream_tests[0];
