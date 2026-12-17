#include "aead_checks.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include <stdio.h>
#include <openssl/err.h>

static const nc_span empty = {NULL, 0};
static nc_test_packet_vector rfc(void) {
    return (nc_test_packet_vector){nc_fixture_chachapoly_rfc8439_input_key,
        nc_fixture_chachapoly_rfc8439_input_nonce, nc_fixture_chachapoly_rfc8439_input_aad,
        nc_fixture_chachapoly_rfc8439_input_plaintext, nc_fixture_chachapoly_rfc8439_expected_ciphertext};
}
static nc_status seal(void *a, const uint8_t *n, nc_span ad, nc_span in, nc_buf *out) {
    return nc_aead_seal(a, n, ad, in, out);
}
static nc_status open_packet(void *a, const uint8_t *n, nc_span ad, nc_span in, nc_buf *out) {
    return nc_aead_open(a, n, ad, in, out);
}
static nc_aead *create(nc_crypto **c) {
    nc_aead *a = NULL;
    NC_ASSERT(nc_crypto_new(c) == NC_OK);
    NC_ASSERT(nc_aead_new(*c, rfc().key.data, &a) == NC_OK);
    return a;
}
static void destroy(nc_crypto *c, nc_aead *a) {
    nc_aead_free(a);
    nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}
static void test_rfc8439(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    packet_kat((nc_test_packet_ops){a, seal, open_packet}, rfc());
    destroy(c, a);
}
static void test_empty_transport_counters(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    const struct { nc_span nonce, wire; uint64_t counter; } cases[] = {
        {nc_fixture_transport_empty_0_expected_nonce, nc_fixture_transport_empty_0_expected_ciphertext, 0},
        {nc_fixture_transport_empty_1_expected_nonce, nc_fixture_transport_empty_1_expected_ciphertext, 1},
        {nc_fixture_transport_empty_4294967295_expected_nonce, nc_fixture_transport_empty_4294967295_expected_ciphertext, UINT64_C(4294967295)},
        {nc_fixture_transport_empty_4294967296_expected_nonce, nc_fixture_transport_empty_4294967296_expected_ciphertext, UINT64_C(4294967296)},
        {nc_fixture_transport_empty_18446744073709543423_expected_nonce, nc_fixture_transport_empty_18446744073709543423_expected_ciphertext, UINT64_C(18446744073709543423)},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        uint8_t nonce[12] = {0};
        nc_store_le64(nonce + 4, cases[i].counter);
        NC_ASSERT(!memcmp(nonce, cases[i].nonce.data, 12));
        nc_test_packet_vector v = {rfc().key, {nonce, 12}, empty, empty, cases[i].wire};
        packet_kat((nc_test_packet_ops){a, seal, open_packet}, v);
        packet_bad_auth((nc_test_packet_ops){a, seal, open_packet}, v);
    }
    destroy(c, a);
}
static void test_bad_tag_then_valid(void) {
    nc_crypto *c = NULL; nc_aead *a = NULL;
    const uint8_t key[32] = {1}, nonce[12] = {2}, text[3] = {3,4,5};
    uint8_t wire[19], output[3];
    nc_buf sealed = {wire, sizeof wire, 0}, plain = {output, sizeof output, 0};
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    NC_ASSERT(nc_aead_new(c, key, &a) == NC_OK);
    NC_ASSERT(nc_aead_seal(a, nonce, (nc_span){NULL,0}, (nc_span){text,3}, &sealed) == NC_OK);
    wire[18] ^= 1;
    memset(output, 0xa5, sizeof output);
    NC_ASSERT(nc_aead_open(a, nonce, (nc_span){NULL,0}, (nc_span){wire,19}, &plain) == NC_AUTH);
    NC_ASSERT(ERR_peek_error() == 0);
    NC_ASSERT(plain.len == 0 && output[0] == 0 && output[1] == 0 && output[2] == 0);
    wire[18] ^= 1;
    NC_ASSERT(nc_aead_open(a, nonce, (nc_span){NULL,0}, (nc_span){wire,19}, &plain) == NC_OK);
    NC_ASSERT(plain.len == 3 && memcmp(output, text, 3) == 0);
    packet_bad_auth((nc_test_packet_ops){a, seal, open_packet},
        (nc_test_packet_vector){{key,32},{nonce,12},empty,{text,3},{wire,19}});
    destroy(c, a);
    a = create(&c);
    packet_bad_auth((nc_test_packet_ops){a, seal, open_packet}, rfc());
    destroy(c, a);
}
static void test_bad_tag_boundary_lengths(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    const size_t sizes[] = {0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129};
    uint8_t input[129], wire[145], nonce[12] = {0};
    for (size_t j = 0; j < sizeof input; ++j) input[j] = (uint8_t)(j * 7 + 3);
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        for (unsigned aad = 0; aad < 2; ++aad) {
            nc_store_le64(nonce + 4, i * 2 + aad + 1);
            nc_span plain = {sizes[i] ? input : NULL, sizes[i]};
            nc_span associated = aad ? rfc().aad : empty;
            nc_buf sealed = {wire, sizeof wire, 99};
            NC_ASSERT(nc_aead_seal(a, nonce, associated, plain, &sealed) == NC_OK);
            nc_test_packet_vector v = {rfc().key, {nonce, sizeof nonce}, associated,
                plain, {wire, sealed.len}};
            packet_kat((nc_test_packet_ops){a, seal, open_packet}, v);
            /* Includes corrupt tag -> valid packet, disjoint/in-place output,
             * tentative plaintext wipe and untouched tag/capacity guards. */
            packet_bad_auth((nc_test_packet_ops){a, seal, open_packet}, v);
            NC_ASSERT(ERR_peek_error() == 0);
        }
    }
    destroy(c, a);
}
static void test_limits_and_overlap(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    nc_test_packet_ops ops = {a, seal, open_packet};
    packet_limits(ops, rfc());
    packet_overlap(ops, rfc());
    uint8_t buf[256];
    nc_buf out = {buf, sizeof buf, 99};
    NC_ASSERT(nc_aead_seal(NULL, rfc().nonce.data, empty, empty, &out) == NC_INVALID && !out.len);
    NC_ASSERT(nc_aead_open(NULL, rfc().nonce.data, empty, rfc().wire, &out) == NC_INVALID);
    nc_aead *missing = a;
    NC_ASSERT(nc_aead_new(NULL, rfc().key.data, &missing) == NC_INVALID && !missing);
    missing = a;
    NC_ASSERT(nc_aead_new(c, NULL, &missing) == NC_INVALID && !missing);
    missing = a;
    NC_ASSERT(nc_aead_new_pair(c, rfc().key.data, NULL, &missing) == NC_INVALID && !missing);
    NC_ASSERT(nc_aead_new(c, rfc().key.data, NULL) == NC_INVALID);
    nc_aead_free(NULL);
    destroy(c, a);
}
static void test_distinct_directions(void) {
    nc_crypto *c = NULL;
    nc_aead *a = NULL;
    nc_test_packet_vector rx = {nc_fixture_transport_direction_input_key,
        nc_fixture_transport_direction_input_nonce, nc_fixture_transport_direction_input_aad,
        nc_fixture_transport_direction_input_plaintext, nc_fixture_transport_direction_expected_ciphertext};
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    size_t baseline = nc_test_crypto_live();
    nc_crypto_counts before = nc_test_crypto_counts();
    uint8_t txkey[32], rxkey[32], buf[256];
    memcpy(txkey, rfc().key.data, 32); memcpy(rxkey, rx.key.data, 32);
    NC_ASSERT(nc_aead_new_pair(c, txkey, rxkey, &a) == NC_OK);
    NC_ASSERT(nc_test_crypto_live() == baseline + 3);
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(after.cipher_contexts == before.cipher_contexts + 2);
    NC_ASSERT(after.key_installs == before.key_installs + 2 && after.fetches == before.fetches);
    memset(txkey, 0, 32); memset(rxkey, 0, 32);
    nc_buf out = {buf, sizeof buf, 0};
    NC_ASSERT(nc_aead_seal(a, rfc().nonce.data, rfc().aad, rfc().plain, &out) == NC_OK);
    NC_ASSERT(out.len == rfc().wire.len && !memcmp(buf, rfc().wire.data, out.len));
    NC_ASSERT(nc_aead_open(a, rx.nonce.data, rx.aad, rx.wire, &out) == NC_OK);
    NC_ASSERT(out.len == rx.plain.len && !memcmp(buf, rx.plain.data, out.len));
    memset(buf, 0xa5, sizeof buf);
    NC_ASSERT(nc_aead_open(a, rfc().nonce.data, rfc().aad, rfc().wire, &out) == NC_AUTH && !out.len);
    bytes_are(buf, rfc().plain.len, 0);
    NC_ASSERT(nc_aead_open(a, rx.nonce.data, rx.aad, rx.wire, &out) == NC_OK);
    destroy(c, a);
}
static void test_10000_reuse(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    uint8_t nonce[12] = {0}, wire[130], plain[114];
    nc_buf tx = {wire, sizeof wire, 0}, rx = {plain, sizeof plain, 0};
    packet_kat((nc_test_packet_ops){a, seal, open_packet}, rfc());
    size_t live = nc_test_crypto_live();
    nc_crypto_counts before = nc_test_crypto_counts();
    for (unsigned i = 0; i < 10000; ++i) {
        nc_store_le64(nonce + 4, i);
        NC_ASSERT(nc_aead_seal(a, nonce, rfc().aad, rfc().plain, &tx) == NC_OK);
        wire[129] ^= 1;
        NC_ASSERT(nc_aead_open(a, nonce, rfc().aad, (nc_span){wire, tx.len}, &rx) == NC_AUTH && !rx.len);
        bytes_are(plain, sizeof plain, 0);
        wire[129] ^= 1;
        NC_ASSERT(nc_aead_open(a, nonce, rfc().aad, (nc_span){wire, tx.len}, &rx) == NC_OK);
        NC_ASSERT(rx.len == rfc().plain.len && !memcmp(plain, rfc().plain.data, rx.len));
        NC_ASSERT(nc_test_crypto_live() == live);
    }
    nc_crypto_counts after = nc_test_crypto_counts();
    NC_ASSERT(after.acquisitions == before.acquisitions && after.fetches == before.fetches);
    NC_ASSERT(after.cipher_contexts == before.cipher_contexts && after.key_installs == before.key_installs);
    NC_ASSERT(after.openssl_allocations == before.openssl_allocations && after.openssl_reallocations == before.openssl_reallocations);
    NC_ASSERT(after.openssl_live == before.openssl_live);
    printf("reuse: seal=10000 bad-open=10000 valid-open=10000; acquisitions=0 fetches=0 contexts=0 key-installs=0 OpenSSL-malloc/realloc=0; live=%zu\n", live);
    packet_kat((nc_test_packet_ops){a, seal, open_packet}, rfc());
    destroy(c, a);
}
static void test_constructor_faults(void) {
    nc_crypto *c = NULL;
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    size_t baseline = nc_test_crypto_live();
    const nc_status kinds[] = {NC_NOMEM, NC_CRYPTO};
    for (size_t k = 0; k < 2; ++k) {
        unsigned failed = 0;
        for (unsigned i = 1; i < 32; ++i) {
            nc_aead *a = (nc_aead *)&failed;
            nc_test_crypto_fault(c, kinds[k], i);
            nc_status status = nc_aead_new_pair(c, rfc().key.data, nc_fixture_transport_direction_input_key.data, &a);
            nc_test_crypto_fault(c, NC_OK, 0);
            if (status == NC_OK) { nc_aead_free(a); break; }
            NC_ASSERT(status == kinds[k] && !a && nc_test_crypto_live() == baseline);
            ++failed;
            NC_ASSERT(nc_aead_new(c, rfc().key.data, &a) == NC_OK);
            packet_kat((nc_test_packet_ops){a, seal, open_packet}, rfc());
            nc_aead_free(a);
        }
        NC_ASSERT(failed == (k ? 2u : 3u));
        printf("aead-new fault class %u: %u boundaries cleaned\n", (unsigned)kinds[k], failed);
    }
    destroy(c, NULL);
}
static void test_unknown_provider_algorithm(void) {
    const struct { const char *provider, *aead, *stream; } names[] = {
        {"nc-missing-provider", NULL, NULL}, {NULL, "nc-missing-aead", NULL},
        {NULL, NULL, "nc-missing-stream"},
    };
    for (size_t i = 0; i < 3; ++i) {
        nc_crypto *c = (nc_crypto *)&names;
        nc_test_crypto_backend_names(names[i].provider, names[i].aead, names[i].stream);
        NC_ASSERT(nc_crypto_new(&c) == NC_CRYPTO && !c);
        nc_test_crypto_backend_names(NULL, NULL, NULL);
        NC_ASSERT(nc_test_crypto_live() == 0);
        nc_aead *a = create(&c);
        packet_kat((nc_test_packet_ops){a, seal, open_packet}, rfc());
        destroy(c, a);
    }
}

static void test_operation_faults(void) {
    nc_crypto *c, *other;
    nc_aead *a = create(&c), *b = create(&other);
    size_t baseline = nc_test_crypto_live();
    const nc_test_packet_op functions[] = {seal, open_packet};
    for (unsigned profile = 0; profile < 4; ++profile) {
        nc_test_packet_vector v = rfc();
        if (profile & 1) v.aad = empty;
        if (profile & 2) v.plain = empty;
        uint8_t wire[130];
        nc_buf sealed = {wire, sizeof wire, 99};
        NC_ASSERT(nc_aead_seal(a, v.nonce.data, v.aad, v.plain, &sealed) == NC_OK);
        v.wire = (nc_span){wire, sealed.len};
        for (size_t f = 0; f < 2; ++f) {
        unsigned failed = 0;
        unsigned boundaries = (f ? 2u : 3u) + (v.aad.len != 0) + (v.plain.len != 0);
        nc_span in = f ? v.wire : v.plain;
        size_t needed = f ? v.plain.len : v.wire.len;
        for (unsigned i = 1; i < 32; ++i) {
            uint8_t buf[256]; memset(buf, 0xa5, sizeof buf);
            nc_buf out = {buf + 1, needed + 1, 99};
            nc_test_crypto_fault(c, NC_CRYPTO, i);
            packet_kat((nc_test_packet_ops){b, seal, open_packet}, rfc());
            /* The fault seam does not call OpenSSL. Seed a real queued error
             * so failed packet cleanup must drain it before recovery. */
            if (i <= boundaries) ERR_raise(ERR_LIB_EVP, i & 1 ? ERR_R_MALLOC_FAILURE : ERR_R_INTERNAL_ERROR);
            nc_status status = functions[f](a, v.nonce.data, v.aad, in, &out);
            nc_test_crypto_fault(c, NC_OK, 0);
            NC_ASSERT(nc_test_crypto_live() == baseline);
            if (status == NC_OK) break;
            NC_ASSERT(status == NC_CRYPTO && !out.len);
            NC_ASSERT(ERR_peek_error() == 0);
            bytes_are(buf + 1, needed, 0);
            NC_ASSERT(buf[0] == 0xa5 && buf[needed + 1] == 0xa5);
            ++failed;
            packet_kat((nc_test_packet_ops){a, seal, open_packet}, v);
        }
        NC_ASSERT(failed == boundaries);
        printf("aead-%s profile %u fault class %u: %u boundaries wiped/recovered\n", f ? "open" : "seal", profile, (unsigned)NC_CRYPTO, failed);
        nc_test_crypto_fault(c, NC_NOMEM, 1);
        packet_kat((nc_test_packet_ops){a, seal, open_packet}, v);
        nc_test_crypto_fault(c, NC_OK, 0);
        }
    }
    nc_aead_free(b); nc_crypto_free(other);
    destroy(c, a);
}

static void test_packet_memory_audit_1000(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    uint8_t input[1200] = {0}, wire[1216], plain[1200], stream[16], nonce[12] = {0};
    nc_buf tx = {wire, sizeof wire, 0}, rx = {plain, sizeof plain, 0};
    nc_buf hp = {stream, sizeof stream, 0};
    const size_t sizes[] = {256, 1200};
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; ++s) {
        nc_span payload = {input, sizes[s]};
        /* Complete every direction once before measuring: this also warms
         * the raw stream provider context, which is initialized lazily. */
        NC_ASSERT(nc_aead_seal(a, nonce, rfc().aad, payload, &tx) == NC_OK);
        NC_ASSERT(nc_aead_open(a, nonce, rfc().aad, (nc_span){wire, tx.len}, &rx) == NC_OK);
        NC_ASSERT(nc_chacha_xor(c, rfc().key.data, nonce, 0, (nc_span){input,16}, &hp) == NC_OK);

        nc_test_crypto_memory_audit_begin();
        for (unsigned i = 0; i < 1000; ++i) {
            nc_store_le64(nonce + 4, s * 1000 + i + 1);
            NC_ASSERT(nc_aead_seal(a, nonce, rfc().aad, payload, &tx) == NC_OK);
        }
        nc_crypto_memory_audit counts = nc_test_crypto_memory_audit_end(
            s ? "seal 1200B x1000" : "seal 256B x1000");
        NC_ASSERT(!counts.allocations && !counts.reallocations && !counts.frees);

        nc_test_crypto_memory_audit_begin();
        for (unsigned i = 0; i < 1000; ++i) {
            NC_ASSERT(nc_aead_open(a, nonce, rfc().aad, (nc_span){wire, tx.len}, &rx) == NC_OK);
            NC_ASSERT(rx.len == payload.len && !memcmp(rx.data, payload.data, payload.len));
        }
        counts = nc_test_crypto_memory_audit_end(s ? "open 1200B x1000" : "open 256B x1000");
        NC_ASSERT(!counts.allocations && !counts.reallocations && !counts.frees);

        nc_crypto_counts before = nc_test_crypto_counts();
        nc_test_crypto_memory_audit_begin();
        for (unsigned i = 0; i < 1000; ++i) {
            nc_store_le64(nonce + 4, s * 1000 + i + 1);
            NC_ASSERT(nc_chacha_xor(c, rfc().key.data, nonce, 0, (nc_span){input,16}, &hp) == NC_OK);
        }
        counts = nc_test_crypto_memory_audit_end("chacha HP16B x1000");
        NC_ASSERT(!counts.allocations && !counts.reallocations && !counts.frees);
        NC_ASSERT(nc_test_crypto_counts().key_installs == before.key_installs);
    }
    destroy(c, a);
}

static void test_preflight_error_queue(void) {
    nc_crypto *c;
    nc_aead *a = create(&c);
    uint8_t bytes[256];
    nc_buf out = {bytes,0,99};
    ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
    NC_ASSERT(nc_aead_seal(a, rfc().nonce.data, rfc().aad, rfc().plain, &out) == NC_LIMIT);
    NC_ASSERT(!out.len && ERR_peek_error() == 0);
    ERR_raise(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR);
    NC_ASSERT(nc_aead_open(NULL, rfc().nonce.data, rfc().aad, rfc().wire, &out) == NC_INVALID);
    NC_ASSERT(!out.len && ERR_peek_error() == 0);
    packet_kat((nc_test_packet_ops){a,seal,open_packet}, rfc());
    destroy(c, a);
}

const nc_test_case nc_aead_tests[] = {
    {"aead", "rfc8439", test_rfc8439},
    {"aead", "empty_transport_counters", test_empty_transport_counters},
    {"aead", "bad_tag_then_valid", test_bad_tag_then_valid},
    {"aead", "bad_tag_boundary_lengths", test_bad_tag_boundary_lengths},
    {"aead", "limits_and_overlap", test_limits_and_overlap},
    {"aead", "distinct_directions", test_distinct_directions},
    {"aead", "10000_reuse", test_10000_reuse},
    {"aead", "constructor_faults", test_constructor_faults},
    {"aead", "operation_faults", test_operation_faults},
    {"aead", "unknown_provider_algorithm", test_unknown_provider_algorithm},
    {"aead", "packet_memory_audit_1000", test_packet_memory_audit_1000},
    {"aead", "preflight_error_queue", test_preflight_error_queue},
};
const size_t nc_aead_test_count = sizeof nc_aead_tests / sizeof nc_aead_tests[0];
