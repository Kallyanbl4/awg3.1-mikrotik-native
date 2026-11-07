#include "aead_checks.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include <stdio.h>

typedef struct { nc_crypto *c; const uint8_t *key; } cookie_owner;
static nc_status seal(void *ctx, const uint8_t *n, nc_span ad, nc_span in, nc_buf *out) {
    cookie_owner *o = ctx;
    return nc_cookie_seal(o->c, o->key, n, ad, in, out);
}
static nc_status open_packet(void *ctx, const uint8_t *n, nc_span ad, nc_span in, nc_buf *out) {
    cookie_owner *o = ctx;
    return nc_cookie_open(o->c, o->key, n, ad, in, out);
}
static nc_test_packet_vector cookie(void) {
    return (nc_test_packet_vector){nc_fixture_xchacha_cookie_input_key, nc_fixture_xchacha_cookie_input_nonce,
        nc_fixture_xchacha_cookie_input_aad, nc_fixture_xchacha_cookie_input_plaintext, nc_fixture_xchacha_cookie_expected_ciphertext};
}
static cookie_owner create(void) {
    cookie_owner o = {NULL, cookie().key.data};
    NC_ASSERT(nc_crypto_new(&o.c) == NC_OK);
    return o;
}
static void destroy(cookie_owner o) {
    nc_crypto_free(o.c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}
static void test_known_answers(void) {
    cookie_owner o = create();
    nc_test_packet_ops ops = {&o, seal, open_packet};
    packet_kat(ops, cookie());
    packet_kat(ops, (nc_test_packet_vector){nc_fixture_xchachapoly_sodium_input_key,
        nc_fixture_xchachapoly_sodium_input_nonce, nc_fixture_xchachapoly_sodium_input_aad,
        nc_fixture_xchachapoly_sodium_input_plaintext, nc_fixture_xchachapoly_sodium_expected_ciphertext});
    packet_kat(ops, (nc_test_packet_vector){nc_fixture_xchacha_empty_input_key,
        nc_fixture_xchacha_empty_input_nonce, {NULL,0}, {NULL,0}, nc_fixture_xchacha_empty_expected_ciphertext});
    destroy(o);
}
static void test_wrong_mac1_nonce_cipher_tag(void) {
    cookie_owner o = create();
    packet_bad_auth((nc_test_packet_ops){&o, seal, open_packet}, cookie());
    packet_bad_auth((nc_test_packet_ops){&o, seal, open_packet},
        (nc_test_packet_vector){cookie().key, cookie().nonce, {NULL,0}, {NULL,0}, nc_fixture_xchacha_empty_expected_ciphertext});
    uint8_t key[32], buf[16];
    memcpy(key, o.key, 32); key[0] ^= 1;
    nc_buf out = {buf, sizeof buf, 99}; memset(buf, 0xa5, sizeof buf);
    NC_ASSERT(nc_cookie_open(o.c, key, cookie().nonce.data, cookie().aad, cookie().wire, &out) == NC_AUTH);
    NC_ASSERT(!out.len); bytes_are(buf, sizeof buf, 0);
    destroy(o);
}
static void test_limits_and_overlap(void) {
    cookie_owner o = create();
    packet_limits((nc_test_packet_ops){&o, seal, open_packet}, cookie());
    packet_overlap((nc_test_packet_ops){&o, seal, open_packet}, cookie());
    uint8_t buf[128]; memset(buf, 0xa5, sizeof buf);
    nc_buf out = {buf, sizeof buf, 99};
    NC_ASSERT(nc_cookie_seal(o.c, buf + 1, cookie().nonce.data, cookie().aad, cookie().plain, &out) == NC_INVALID);
    NC_ASSERT(nc_cookie_open(o.c, buf + 1, cookie().nonce.data, cookie().aad, cookie().wire, &out) == NC_INVALID);
    NC_ASSERT(nc_cookie_seal(NULL, o.key, cookie().nonce.data, cookie().aad, cookie().plain, &out) == NC_INVALID);
    NC_ASSERT(nc_cookie_open(o.c, NULL, cookie().nonce.data, cookie().aad, cookie().wire, &out) == NC_INVALID);
    NC_ASSERT(!out.len); bytes_are(buf, sizeof buf, 0xa5);
    destroy(o);
}
static void test_10000_reuse(void) {
    cookie_owner o = create();
    nc_crypto_counts before = nc_test_crypto_counts();
    size_t live = nc_test_crypto_live();
    uint8_t wire[32], plain[16];
    nc_buf tx = {wire, sizeof wire, 0}, rx = {plain, sizeof plain, 0};
    for (unsigned i = 0; i < 10000; ++i) {
        NC_ASSERT(seal(&o, cookie().nonce.data, cookie().aad, cookie().plain, &tx) == NC_OK);
        NC_ASSERT(tx.len == 32 && !memcmp(wire, cookie().wire.data, 32));
        wire[31] ^= 1;
        NC_ASSERT(open_packet(&o, cookie().nonce.data, cookie().aad, (nc_span){wire,32}, &rx) == NC_AUTH && !rx.len);
        bytes_are(plain, 16, 0);
        NC_ASSERT(open_packet(&o, cookie().nonce.data, cookie().aad, cookie().wire, &rx) == NC_OK);
        NC_ASSERT(rx.len == 16 && !memcmp(plain, cookie().plain.data, 16));
        NC_ASSERT(nc_test_crypto_live() == live);
    }
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(after.acquisitions == before.acquisitions && after.sodium_inits == before.sodium_inits);
    NC_ASSERT(after.fetches == before.fetches && after.cipher_contexts == before.cipher_contexts);
    NC_ASSERT(after.sodium_inits == 1);
    NC_ASSERT(after.openssl_allocations == before.openssl_allocations && after.openssl_reallocations == before.openssl_reallocations);
    printf("cookie reuse: seal=10000 bad-open=10000 valid-open=10000; acquisitions=0 sodium-init=0; init-total=1 live=%zu\n", live);
    destroy(o);
}
static void test_operation_faults(void) {
    cookie_owner o = create(), other = create();
    size_t baseline = nc_test_crypto_live();
    const nc_test_packet_op functions[] = {seal, open_packet};
    for (size_t f = 0; f < 2; ++f) {
        uint8_t buf[34]; memset(buf, 0xa5, sizeof buf);
        size_t needed = f ? 16 : 32;
        nc_buf out = {buf + 1, needed + 1, 99};
        nc_test_crypto_fault(o.c, NC_CRYPTO, 1);
        packet_kat((nc_test_packet_ops){&other, seal, open_packet}, cookie());
        NC_ASSERT(functions[f](&o, cookie().nonce.data, cookie().aad, f ? cookie().wire : cookie().plain, &out) == NC_CRYPTO);
        NC_ASSERT(!out.len); bytes_are(buf + 1, needed, 0);
        NC_ASSERT(buf[0] == 0xa5 && buf[needed + 1] == 0xa5);
        nc_test_crypto_fault(o.c, NC_CRYPTO, 2);
        NC_ASSERT(functions[f](&o, cookie().nonce.data, cookie().aad, f ? cookie().wire : cookie().plain, &out) == NC_OK);
        nc_test_crypto_fault(o.c, NC_OK, 0);
        packet_kat((nc_test_packet_ops){&o, seal, open_packet}, cookie());
        nc_test_crypto_fault(o.c, NC_NOMEM, 1);
        packet_kat((nc_test_packet_ops){&o, seal, open_packet}, cookie());
        nc_test_crypto_fault(o.c, NC_OK, 0);
        NC_ASSERT(nc_test_crypto_live() == baseline);
    }
    printf("cookie seal/open: 1 boundary each wiped/recovered, no allocation boundaries\n");
    nc_crypto_free(other.c);
    destroy(o);
}
const nc_test_case nc_cookie_aead_tests[] = {
    {"cookie-aead", "known_answers", test_known_answers},
    {"cookie-aead", "wrong_mac1_nonce_cipher_tag", test_wrong_mac1_nonce_cipher_tag},
    {"cookie-aead", "limits_and_overlap", test_limits_and_overlap},
    {"cookie-aead", "10000_reuse", test_10000_reuse},
    {"cookie-aead", "operation_faults", test_operation_faults},
};
const size_t nc_cookie_aead_test_count = sizeof nc_cookie_aead_tests / sizeof nc_cookie_aead_tests[0];
