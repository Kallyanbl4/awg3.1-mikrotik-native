#include "nc/crypto.h"
#include "crypto_faults.h"
#include "fixtures.h"
#include "support.h"
#include "../src/crypto/internal.h"
#include <errno.h>
#include <limits.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

static const nc_span empty = {NULL, 0};

static nc_crypto *create(void) {
    nc_crypto *c = NULL;
    NC_ASSERT(nc_crypto_new(&c) == NC_OK && c);
    return c;
}

static void destroy(nc_crypto *c) {
    nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

static void expect_hex(const uint8_t *got, const char *hex, size_t len) {
    uint8_t expected[32];
    NC_ASSERT(len <= sizeof expected);
    nc_test_hex(hex, expected, len);
    NC_ASSERT(memcmp(got, expected, len) == 0);
}

static void expect_zero(const uint8_t *got, size_t len) {
    for (size_t i = 0; i < len; ++i) NC_ASSERT(got[i] == 0);
}

static void expect_bytes(const uint8_t *got, nc_span expected) {
    if (memcmp(got, expected.data, expected.len)) {
        fprintf(stderr, "known-answer mismatch: got ");
        for (size_t i = 0; i < expected.len; ++i) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, " expected ");
        for (size_t i = 0; i < expected.len; ++i) fprintf(stderr, "%02x", expected.data[i]);
        fprintf(stderr, "\n");
        NC_ASSERT(0);
    }
}

static void test_hash_known_answers(void) {
    nc_crypto *c = create();
    uint8_t out[32];
    NC_ASSERT(nc_hash(c, nc_fixture_blake2s_abc_input_message, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_blake2s_abc_expected_digest.data, 32) == 0);
    NC_ASSERT(nc_hash(c, empty, out) == NC_OK);
    expect_hex(out, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", 32);
    destroy(c);
}

static void test_hmac_key_lengths(void) {
    /* Independent Python stdlib hmac/hashlib BLAKE2s, key = 'A' repeated. */
    static const struct { size_t len; const char *message, *empty; } cases[] = {
        {0, "d46d334e7fde586c24f1a6c4ac0c006c2ebf169c6bb88c6ae7657597eba2d9d4",
            "eaf4bb25938f4d20e72656bbbc7a9bf63c0c18537333c35bdb67db1402661acd"},
        {32, "ddd1f10489ff4da109fed7027a5260f040e1b7b5916c330cbf10d0c6b11f8ba4",
             "b49df41570b07b608c02a27711c0a9173f30d83207877179104186faafd1ed10"},
        {64, "108a6dd398796131e45f55d284b3b0591e07cee3172d1a75c66938993f8395e7",
             "0bda5345bed42051ddce69f184a6e1ab8ff318ad3e85e853b5a84b2f6ae084a7"},
        {65, "ca04849544ff7ba34565791e0f061f3fea8aed1c268e448c78e15ccac09df952",
             "18db3447098bd667bd6d4a33198b4f7cf96f40fc36a4bac4eaf980eba0537f34"},
        {128, "b5ba5410a99f1264b6303fc616cc3a0b70da21cf451b8c5af97de1f9b9f547de",
              "1e09c555052d6747d547dd2d064346a79d4dccecd4bcdbe9eef19ce027f330f4"},
    };
    nc_crypto *c = create();
    uint8_t key[128], out[32];
    memset(key, 'A', sizeof key);
    NC_ASSERT(nc_hmac(c, nc_fixture_hmac1_input_key, nc_fixture_hmac1_input_message, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_hmac1_expected_digest.data, 32) == 0);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        nc_span k = {cases[i].len ? key : NULL, cases[i].len};
        NC_ASSERT(nc_hmac(c, k, nc_fixture_hmac1_input_message, out) == NC_OK);
        expect_hex(out, cases[i].message, 32);
        NC_ASSERT(nc_hmac(c, k, empty, out) == NC_OK);
        expect_hex(out, cases[i].empty, 32);
    }
    /* A non-NULL empty key must also mean empty, never reuse the previous key. */
    NC_ASSERT(nc_hmac(c, (nc_span){key, 0}, empty, out) == NC_OK);
    expect_hex(out, cases[0].empty, 32);
    destroy(c);
}

static void test_mac128_parameterization(void) {
    static const struct { size_t len; const char *message, *empty; } cases[] = {
        {1, "942d11e400aaa69ca99a2ebb575a9154", "36741529eb4f0db2debcef28e9803bdb"},
        {2, "d130ed909d231990507671f9718e7509", "c31d628603bc3a7ff4c00d590d5b6c09"},
        {3, "252194cb41fc351d540befb2edb95e52", "cb892a090a4f602d8fc3976c8c970b3a"},
        {4, "fba3e6498999597192ed6ace03601b95", "e978c88a0350ce3ad6912b65cac4bfc2"},
        {5, "ca4da58bd3dbc6a724f2394234da3763", "90933f90c7893910b0c3515dd28a3d7c"},
        {6, "d59d4f0d6504fe677b83ee20653a18e6", "37f9320b66ef7810a945806a680c2b1c"},
        {7, "6dc48b42ff6da8da5b5506730e80594d", "0d6574901c82bca18e7138629474ce20"},
        {8, "2b954124e75ba81185257be2f54b16c0", "05b79b2c3ec414a5cc401578c11d529b"},
        {9, "a8bd7a6d8541a43fc27e20bf2e58e3fa", "893e03b9ae158dd50bdae99f9538f841"},
        {10, "ba7af85fd3cdcd021438971a26eade6b", "e6481bf6708d71b28f4f16d3fe2d3faa"},
        {11, "bf2236438e9ab7b24ab1ac8d21f329d8", "eb04b39e43bf238c441e89d34401f6e0"},
        {12, "783f2da6445e82484bcb9cc99511de79", "a04904fb5f80a1ee05f66538fca46771"},
        {13, "cf74bd4888f6c079f94e71e51b0c95e2", "37f4eda1a33e9dcf744a36006893c1a1"},
        {14, "fd1f6e53cbcd8c26f802135093198e44", "1ba7c2f7119013f48c474cb794507911"},
        {15, "b2367f24a6ad11c94647fe3ff95d90b8", "7753b2dd4ccc0735d56618fe2cf8b2b6"},
        {16, "6b556e2a46df0f3474a01c8d074a0092", "a3b120b75dad6d4b866c96e50a22d0a3"},
        {17, "09d20d0852bf20df2c9542e0a660a6f3", "3b47f47b3c346c45b63edd33e66b1e19"},
        {18, "0d2ec5120560c095e04ac443d1d96633", "8988aa4b94945fe1f0f1404d84848afd"},
        {19, "a94a6d0c52e64a0e87458885b4d27cc8", "0b871ef7a2eb50cea1fb64af4a98e735"},
        {20, "3f5a88e37a3427d2432457712a7b5694", "ebb991661809f738ec5cbdf5131fde8e"},
        {21, "6adf20cef1cbc580748ce1f682bbf7f1", "d54d5012935bac688767007a48d9ca52"},
        {22, "24c99e04caf85c105f86e87a5afe344b", "c941fbc0f61725e81a79bf7156f84995"},
        {23, "07bc910819ec3f271f46bcb776f44945", "dcdb5ba52b1ec347c0848a9bc69312ea"},
        {24, "8938820e260dc3e4c88b03e0401128a0", "57644b6db13a5d9b259faa4d9ed476da"},
        {25, "c28f6bc9dd16442941bf643e89ebb707", "5fa4a2f897bb5e432b3adc59ce7d3bf9"},
        {26, "c0de2b13742363b155f3af59e461859a", "a92168d4809e86618c828be8dc6a18f3"},
        {27, "c5cde20c03e2d9a8077d0a88cb1684a1", "b11d0f6f4253e621724adb91799c525d"},
        {28, "559897052c4fe55de04a44e5d513db2c", "44f8cc973e4a683c1868d8cd96191001"},
        {29, "c4d964ab0986dfc3b59cea4e60c10e58", "0f000f4e8d080fbf5439669f57d6104e"},
        {30, "1f7eccf240c05ea59bd8adae7b5aef23", "2ad640fb8a7a498c218466effc328cb0"},
        {31, "7b8480ab63eb60acbe4b1bc5384e51d3", "d31f0c1eb2297334d056bf8fc43384c4"},
        {32, "89df0fac9269f8a9e72e9dcc151015c7", "d0c1a4d3ed7f9558ef6a649424cbf5b6"},
    };
    nc_crypto *c = create();
    uint8_t key[32], guarded[18];
    memset(key, 'A', sizeof key);
    memset(guarded, 0xa5, sizeof guarded);
    NC_ASSERT(nc_mac128(c, nc_fixture_blake2s_mac128_input_key,
                       nc_fixture_blake2s_mac128_input_message, guarded + 1) == NC_OK);
    expect_bytes(guarded + 1, nc_fixture_blake2s_mac128_expected_digest);
    uint8_t truncated[16];
    nc_test_hex("4842f987aeb814d1c382a2c4e35913d9", truncated, 16);
    NC_ASSERT(memcmp(guarded + 1, truncated, 16) != 0);
    NC_ASSERT(guarded[0] == 0xa5 && guarded[17] == 0xa5);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        NC_ASSERT(nc_mac128(c, (nc_span){key, cases[i].len},
                           nc_fixture_blake2s_mac128_input_message, guarded + 1) == NC_OK);
        expect_hex(guarded + 1, cases[i].message, 16);
        NC_ASSERT(nc_mac128(c, (nc_span){key, cases[i].len}, empty, guarded + 1) == NC_OK);
        expect_hex(guarded + 1, cases[i].empty, 16);
        NC_ASSERT(guarded[0] == 0xa5 && guarded[17] == 0xa5);
    }
    destroy(c);
}

static void test_x25519_known_answers(void) {
    nc_crypto *c = create();
    uint8_t out[32], scalar[32];
    NC_ASSERT(nc_x25519_public(c, nc_fixture_x25519_rfc7748_input_scalar_a.data, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_x25519_rfc7748_expected_public_a.data, 32) == 0);
    NC_ASSERT(nc_x25519_public(c, nc_fixture_x25519_rfc7748_input_scalar_b.data, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_x25519_rfc7748_expected_public_b.data, 32) == 0);
    NC_ASSERT(nc_x25519_shared(c, nc_fixture_x25519_rfc7748_input_scalar_a.data,
                              nc_fixture_x25519_rfc7748_expected_public_b.data, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_x25519_rfc7748_expected_shared.data, 32) == 0);
    NC_ASSERT(nc_x25519_shared(c, nc_fixture_x25519_rfc7748_input_scalar_b.data,
                              nc_fixture_x25519_rfc7748_expected_public_a.data, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_x25519_rfc7748_expected_shared.data, 32) == 0);
    memcpy(scalar, nc_fixture_x25519_rfc7748_input_scalar_a.data, 32);
    scalar[0] ^= 7;
    scalar[31] ^= 0xc0;
    NC_ASSERT(nc_x25519_public(c, scalar, out) == NC_OK);
    NC_ASSERT(memcmp(out, nc_fixture_x25519_rfc7748_expected_public_a.data, 32) == 0);
    destroy(c);
}

static void test_low_order_refusal(void) {
    /* Public low-order encodings from pinned libsodium x25519_ref10.c. */
    static const char *points[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    };
    nc_crypto *c = create();
    uint8_t out[32], point[32];
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_x25519_shared(c, nc_fixture_x25519_zero_input_scalar.data,
                              nc_fixture_x25519_zero_input_public.data, out) == NC_CRYPTO);
    NC_ASSERT(nc_fixture_x25519_zero_expected_rejected);
    NC_ASSERT(memcmp(out, nc_fixture_x25519_zero_expected_shared.data, 32) == 0);
    for (size_t i = 0; i < sizeof points / sizeof points[0]; ++i) {
        nc_test_hex(points[i], point, 32);
        for (unsigned high = 0; high < 2; ++high) {
            point[31] |= (uint8_t)(high << 7);
            memset(out, 0xa5, sizeof out);
            NC_ASSERT(nc_x25519_shared(c, nc_fixture_x25519_zero_input_scalar.data, point, out) == NC_CRYPTO);
            expect_zero(out, 32);
        }
    }
    destroy(c);
}

static void test_invalid_arguments_wipe(void) {
    nc_crypto *c = create();
    uint8_t out[32], key[33] = {1};
    nc_span invalid = {NULL, 1};
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_hash(c, invalid, out) == NC_INVALID);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_hash(NULL, empty, out) == NC_INVALID);
    expect_zero(out, 32);
    NC_ASSERT(nc_hash(c, empty, NULL) == NC_INVALID);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_hmac(c, invalid, empty, out) == NC_INVALID);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_hmac(NULL, empty, empty, out) == NC_INVALID);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_hmac(c, (nc_span){key, (size_t)INT_MAX + 1}, empty, out) == NC_LIMIT);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_hmac(c, empty, invalid, out) == NC_INVALID);
    expect_zero(out, 32);
    NC_ASSERT(nc_hmac(c, empty, empty, NULL) == NC_INVALID);
    const nc_span bad_keys[] = {empty, {key, 0}, invalid, {key, 33}, {key, SIZE_MAX}};
    for (size_t i = 0; i < sizeof bad_keys / sizeof bad_keys[0]; ++i) {
        memset(out, 0xa5, sizeof out);
        NC_ASSERT(nc_mac128(c, bad_keys[i], empty, out) == NC_INVALID);
        expect_zero(out, 16);
        NC_ASSERT(out[16] == 0xa5);
    }
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_mac128(c, (nc_span){key, 32}, invalid, out) == NC_INVALID);
    expect_zero(out, 16);
    NC_ASSERT(nc_mac128(c, (nc_span){key, 32}, empty, NULL) == NC_INVALID);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_mac128(NULL, (nc_span){key, 32}, empty, out) == NC_INVALID);
    expect_zero(out, 16);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_x25519_public(c, NULL, out) == NC_INVALID);
    expect_zero(out, 32);
    NC_ASSERT(nc_x25519_public(c, key, NULL) == NC_INVALID);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_x25519_public(NULL, key, out) == NC_INVALID);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_x25519_shared(c, key, NULL, out) == NC_INVALID);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_x25519_shared(c, NULL, key, out) == NC_INVALID);
    expect_zero(out, 32);
    NC_ASSERT(nc_x25519_shared(c, key, key, NULL) == NC_INVALID);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_x25519_shared(NULL, key, key, out) == NC_INVALID);
    expect_zero(out, 32);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_random(NULL, out, sizeof out, true) == NC_INVALID);
    expect_zero(out, sizeof out);
    NC_ASSERT(nc_random(c, NULL, 1, false) == NC_INVALID);
    NC_ASSERT(nc_crypto_new(NULL) == NC_INVALID);
    nc_crypto_free(NULL);
    destroy(c);
}

static void test_fixed_output_alias_kats_and_failure_wipe(void) {
    nc_crypto *c = create();
    uint8_t buf[64];
    memcpy(buf, nc_fixture_blake2s_abc_input_message.data, 3);
    NC_ASSERT(nc_hash(c, (nc_span){buf,3}, buf) == NC_OK);
    expect_bytes(buf, nc_fixture_blake2s_abc_expected_digest);
    for (unsigned key_alias = 0; key_alias < 2; ++key_alias) {
        memcpy(buf, key_alias ? nc_fixture_hmac1_input_key.data : nc_fixture_hmac1_input_message.data,
            key_alias ? 32 : nc_fixture_hmac1_input_message.len);
        NC_ASSERT(nc_hmac(c, key_alias ? (nc_span){buf,32} : nc_fixture_hmac1_input_key,
            key_alias ? nc_fixture_hmac1_input_message : (nc_span){buf,nc_fixture_hmac1_input_message.len}, buf) == NC_OK);
        expect_bytes(buf, nc_fixture_hmac1_expected_digest);
        memcpy(buf, key_alias ? nc_fixture_blake2s_mac128_input_key.data : nc_fixture_blake2s_mac128_input_message.data,
            key_alias ? 32 : nc_fixture_blake2s_mac128_input_message.len);
        NC_ASSERT(nc_mac128(c, key_alias ? (nc_span){buf,32} : nc_fixture_blake2s_mac128_input_key,
            key_alias ? nc_fixture_blake2s_mac128_input_message : (nc_span){buf,nc_fixture_blake2s_mac128_input_message.len}, buf) == NC_OK);
        expect_bytes(buf, nc_fixture_blake2s_mac128_expected_digest);
    }
    memcpy(buf, nc_fixture_x25519_rfc7748_input_scalar_a.data, 32);
    NC_ASSERT(nc_x25519_public(c, buf, buf) == NC_OK);
    expect_bytes(buf, nc_fixture_x25519_rfc7748_expected_public_a);
    memcpy(buf, nc_fixture_x25519_rfc7748_input_scalar_a.data, 32);
    NC_ASSERT(nc_x25519_shared(c, buf, nc_fixture_x25519_rfc7748_expected_public_b.data, buf) == NC_OK);
    expect_bytes(buf, nc_fixture_x25519_rfc7748_expected_shared);
    memcpy(buf, nc_fixture_x25519_rfc7748_expected_public_b.data, 32);
    NC_ASSERT(nc_x25519_shared(c, nc_fixture_x25519_rfc7748_input_scalar_a.data, buf, buf) == NC_OK);
    expect_bytes(buf, nc_fixture_x25519_rfc7748_expected_shared);
    for (unsigned op = 0; op < 5; ++op) {
        memset(buf, 0xa5, sizeof buf);
        nc_test_crypto_fault(c, NC_CRYPTO, 1);
        nc_status status;
        if (op == 0) status = nc_hash(c, (nc_span){buf,32}, buf);
        else if (op == 1) status = nc_hmac(c, (nc_span){buf,32}, (nc_span){buf,32}, buf);
        else if (op == 2) status = nc_mac128(c, (nc_span){buf,32}, (nc_span){buf,32}, buf);
        else if (op == 3) status = nc_x25519_public(c, buf, buf);
        else status = nc_x25519_shared(c, nc_fixture_x25519_rfc7748_input_scalar_a.data, buf, buf);
        nc_test_crypto_fault(c, NC_OK, 0);
        NC_ASSERT(status == NC_CRYPTO);
        size_t n = op == 2 ? 16 : 32;
        expect_zero(buf, n); NC_ASSERT(buf[n] == 0xa5);
    }
    memset(buf, 0xa5, sizeof buf);
    NC_ASSERT(nc_mac128(c, (nc_span){buf,33}, (nc_span){buf,32}, buf) == NC_INVALID);
    expect_zero(buf,16); NC_ASSERT(buf[16] == 0xa5);
    memset(buf, 0xa5, sizeof buf);
    NC_ASSERT(nc_x25519_shared(c, buf, nc_fixture_x25519_zero_input_public.data, buf) == NC_CRYPTO);
    expect_zero(buf,32); NC_ASSERT(buf[32] == 0xa5);
    destroy(c);
}

static void test_equal_and_wipe(void) {
    uint8_t a[32], b[32];
    memset(a, 0xa5, sizeof a);
    memcpy(b, a, sizeof b);
    NC_ASSERT(nc_equal((nc_span){a, 32}, (nc_span){b, 32}));
    for (size_t i = 0; i < 32; ++i) {
        b[i] ^= 1;
        NC_ASSERT(!nc_equal((nc_span){a, 32}, (nc_span){b, 32}));
        b[i] ^= 1;
    }
    NC_ASSERT(!nc_equal((nc_span){a, 31}, (nc_span){b, 32}));
    NC_ASSERT(nc_equal(empty, empty));
    NC_ASSERT(!nc_equal((nc_span){NULL, 1}, (nc_span){NULL, 1}));
    nc_wipe(a + 1, 30);
    expect_zero(a + 1, 30);
    NC_ASSERT(a[0] == 0xa5 && a[31] == 0xa5);
    nc_wipe(NULL, 0);
    nc_wipe(a, 0);
    NC_ASSERT(a[0] == 0xa5);
}

static void test_random_checked(void) {
    nc_crypto *c = create();
    uint8_t guarded[66];
    for (unsigned secret = 0; secret < 2; ++secret) {
        memset(guarded, 0xa5, sizeof guarded);
        NC_ASSERT(nc_random(c, guarded + 1, 64, secret != 0) == NC_OK);
        NC_ASSERT(guarded[0] == 0xa5 && guarded[65] == 0xa5);
        /* Smoke test only, not an entropy or distribution proof. */
        NC_ASSERT(memcmp(guarded + 1, guarded + 33, 32) != 0);
        nc_test_crypto_fault(c, NC_CRYPTO, 1);
        memset(guarded + 1, 0xa5, 64);
        NC_ASSERT(nc_random(c, guarded + 1, 64, secret != 0) == NC_CRYPTO);
        expect_zero(guarded + 1, 64);
        NC_ASSERT(guarded[0] == 0xa5 && guarded[65] == 0xa5);
        NC_ASSERT(nc_random(c, guarded + 1, 64, secret != 0) == NC_OK);
    }
    NC_ASSERT(nc_random(c, NULL, 0, true) == NC_OK);
    NC_ASSERT(nc_random(c, guarded, 0, false) == NC_OK);
    destroy(c);
}

/* These tests keep the tape disabled: bytes come from pinned OpenSSL. */
static void expect_empty_pool(const nc_crypto *c) {
    NC_ASSERT(!c->public_remaining && !c->public_pid);
    expect_zero(c->public_pool, sizeof c->public_pool);
}

static void test_public_pool_real_reuse(void) {
    nc_crypto *c = create();
    uint8_t guarded[66], next[64];
    NC_ASSERT(nc_random(c, guarded + 1, 1, false) == NC_OK);
    NC_ASSERT(nc_random(c, guarded + 1, 4, false) == NC_OK);
    /* This fails on the former direct-per-request path. */
    NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == 1);
    NC_ASSERT(nc_test_crypto_rng_counts(c).last_public == 256);
    const size_t lengths[] = {16, 24, 64, 64, 64};
    size_t consumed = 5;
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
        size_t len = lengths[i];
        memcpy(next, c->public_pool + consumed, len);
        memset(guarded, 0xa5, sizeof guarded);
        NC_ASSERT(nc_random(c, guarded + 1, len, false) == NC_OK);
        NC_ASSERT(!memcmp(guarded + 1, next, len));
        NC_ASSERT(guarded[0] == 0xa5 && guarded[len + 1] == 0xa5);
        consumed += len;
        expect_zero(c->public_pool, consumed);
        NC_ASSERT(c->public_remaining == 256 - consumed);
        NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == 1);
    }
    /* Nineteen bytes remain: discard all of them before a full refill. */
    nc_test_crypto_rng_failure(c, 0, true);
    NC_ASSERT(nc_random(c, guarded + 1, 24, false) == NC_OK);
    NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == 2);
    NC_ASSERT(nc_test_crypto_rng_counts(c).last_public == 256);
    NC_ASSERT(c->public_remaining == 232 && c->public_pid == getpid());
    expect_zero(c->public_pool, 24);
    /* Consuming the exact remainder must not refill early. */
    for (unsigned i = 0; i < 3; ++i) NC_ASSERT(nc_random(c, guarded + 1, 64, false) == NC_OK);
    NC_ASSERT(nc_random(c, guarded + 1, 40, false) == NC_OK);
    NC_ASSERT(!c->public_remaining && nc_test_crypto_rng_counts(c).public_calls == 2);
    expect_zero(c->public_pool, sizeof c->public_pool);
    nc_test_crypto_rng_failure(c, 0, true);
    NC_ASSERT(nc_random(c, guarded + 1, 1, false) == NC_OK);
    NC_ASSERT(c->public_remaining == 255 && nc_test_crypto_rng_counts(c).public_calls == 3);
    nc_wipe(next, sizeof next);
    destroy(c);
}

static void test_public_pool_bypass_owners_free(void) {
    nc_crypto *c = create(), *other = create();
    uint8_t out[65], saved[256];
    NC_ASSERT(nc_random(c, out, 4, false) == NC_OK);
    memcpy(saved, c->public_pool, sizeof saved);
    NC_ASSERT(nc_random(c, out, 32, true) == NC_OK);
    NC_ASSERT(nc_random(c, out, 65, false) == NC_OK);
    nc_rng_counts counts = nc_test_crypto_rng_counts(c);
    NC_ASSERT(counts.public_calls == 2 && counts.last_public == 65);
    NC_ASSERT(counts.private_calls == 1 && counts.last_private == 32);
    NC_ASSERT(c->public_remaining == 252 && !memcmp(saved, c->public_pool, sizeof saved));
    NC_ASSERT(nc_random(other, out, 16, false) == NC_OK);
    NC_ASSERT(nc_test_crypto_rng_counts(other).public_calls == 1);
    NC_ASSERT(c->public_remaining == 252 && !memcmp(saved, c->public_pool, sizeof saved));
    size_t frees = nc_test_crypto_wiped_owners();
    nc_crypto_free(other);
    destroy(c);
    NC_ASSERT(nc_test_crypto_wiped_owners() == frees + 2);
    nc_wipe(saved, sizeof saved);
}

static void test_public_pool_failures(void) {
    nc_crypto *c = create();
    uint8_t out[66];
    NC_ASSERT(nc_random(c, out, 16, false) == NC_OK);
    nc_test_crypto_fault(c, NC_CRYPTO, 1);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_random(c, out + 1, 24, false) == NC_CRYPTO);
    expect_zero(out + 1, 24);
    NC_ASSERT(out[0] == 0xa5 && out[25] == 0xa5);
    NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == 1);
    expect_empty_pool(c);
    NC_ASSERT(nc_random(c, out, 64, false) == NC_OK);
    NC_ASSERT(nc_random(c, out, 64, false) == NC_OK);
    NC_ASSERT(nc_random(c, out, 64, false) == NC_OK);
    NC_ASSERT(nc_random(c, out, 48, false) == NC_OK);
    NC_ASSERT(c->public_remaining == 16);
    /* A partially written failed refill must expose no cached tail/output. */
    nc_test_crypto_rng_failure(c, 1, true);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_random(c, out + 1, 24, false) == NC_CRYPTO);
    expect_zero(out + 1, 24);
    NC_ASSERT(out[0] == 0xa5 && out[25] == 0xa5);
    expect_empty_pool(c);
    NC_ASSERT(nc_test_crypto_rng_counts(c).last_public == 256);
    NC_ASSERT(nc_random(c, out, 24, false) == NC_OK);
    NC_ASSERT(c->public_remaining == 232);
    /* A known failure on either bypass path also invalidates cached bytes. */
    for (unsigned secret = 0; secret < 2; ++secret) {
        nc_test_crypto_rng_failure(c, 1, false);
        memset(out, 0xa5, sizeof out);
        size_t len = secret ? 32 : 65;
        NC_ASSERT(nc_random(c, out, len, secret != 0) == NC_CRYPTO);
        expect_zero(out, len);
        NC_ASSERT(out[len] == 0xa5);
        expect_empty_pool(c);
        NC_ASSERT(nc_random(c, out, 4, false) == NC_OK);
        NC_ASSERT(c->public_remaining == 252);
    }
    /* A refill adds no second logical boundary: call 2 fails on a cache hit. */
    NC_ASSERT(nc_test_crypto_random(c, empty) == NC_OK);
    size_t calls = nc_test_crypto_rng_counts(c).public_calls;
    nc_test_crypto_fault(c, NC_CRYPTO, 2);
    NC_ASSERT(nc_random(c, out, 16, false) == NC_OK);
    NC_ASSERT(nc_random(c, out, 16, false) == NC_CRYPTO);
    expect_zero(out, 16);
    expect_empty_pool(c);
    NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == calls + 1);
    destroy(c);
}

static void test_public_pool_empty_invalid_and_tape(void) {
    nc_crypto *c = create();
    uint8_t out[65], saved[256], tape[100];
    for (size_t i = 0; i < sizeof tape; ++i) tape[i] = (uint8_t)i;
    NC_ASSERT(nc_random(c, out, 4, false) == NC_OK);
    memcpy(saved, c->public_pool, sizeof saved);
    nc_test_crypto_fault(c, NC_CRYPTO, 1);
    NC_ASSERT(nc_random(c, NULL, 0, false) == NC_OK);
    NC_ASSERT(nc_random(c, out, 0, true) == NC_OK);
    NC_ASSERT(nc_random(c, NULL, 4, false) == NC_INVALID);
    NC_ASSERT(nc_random(NULL, NULL, 0, false) == NC_INVALID);
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_random(NULL, out, 4, false) == NC_INVALID);
    expect_zero(out, 4);
    NC_ASSERT(c->public_remaining == 252 && !memcmp(saved, c->public_pool, sizeof saved));
    NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == 1);
    NC_ASSERT(nc_random(c, out, 1, false) == NC_CRYPTO); /* boundary was not consumed */
    expect_empty_pool(c);
    NC_ASSERT(nc_random(c, out, 4, false) == NC_OK);
    NC_ASSERT(nc_test_crypto_random(c, (nc_span){NULL, 1}) == NC_INVALID);
    NC_ASSERT(c->public_remaining == 252);
    nc_rng_counts before = nc_test_crypto_rng_counts(c);
    NC_ASSERT(nc_test_crypto_random(c, (nc_span){tape, sizeof tape}) == NC_OK);
    expect_empty_pool(c);
    NC_ASSERT(nc_random(c, out, 4, false) == NC_OK && !memcmp(out, tape, 4));
    NC_ASSERT(nc_random(c, out, 32, true) == NC_OK && !memcmp(out, tape + 4, 32));
    NC_ASSERT(nc_random(c, out, 64, false) == NC_OK && !memcmp(out, tape + 36, 64));
    memset(out, 0xa5, sizeof out);
    NC_ASSERT(nc_random(c, out, 1, false) == NC_CRYPTO);
    expect_zero(out, 1);
    nc_rng_counts after = nc_test_crypto_rng_counts(c);
    NC_ASSERT(after.public_calls == before.public_calls && after.private_calls == before.private_calls);
    NC_ASSERT(nc_test_crypto_random(c, (nc_span){tape, sizeof tape}) == NC_OK);
    nc_test_crypto_fault(c, NC_CRYPTO, 2);
    NC_ASSERT(nc_random(c, out, 4, false) == NC_OK && !memcmp(out, tape, 4));
    NC_ASSERT(nc_random(c, out, 16, false) == NC_CRYPTO);
    expect_zero(out, 16);
    NC_ASSERT(nc_random(c, out, 16, false) == NC_OK && !memcmp(out, tape + 4, 16));
    NC_ASSERT(nc_test_crypto_random(c, empty) == NC_OK);
    expect_empty_pool(c);
    NC_ASSERT(nc_random(c, out, 16, false) == NC_OK);
    NC_ASSERT(nc_test_crypto_rng_counts(c).public_calls == before.public_calls + 1);
    nc_wipe(saved, sizeof saved);
    destroy(c);
}

typedef struct { uint8_t out[32]; bool correct; } fork_result;

static void test_public_pool_fork(void) {
    nc_crypto *c = create();
    uint8_t out[16], inherited[32];
    NC_ASSERT(nc_random(c, out, sizeof out, false) == NC_OK);
    memcpy(inherited, c->public_pool + 16, sizeof inherited);
    for (unsigned fail = 0; fail < 2; ++fail) {
        int fds[2];
        NC_ASSERT(pipe(fds) == 0);
        fflush(NULL);
        pid_t pid = fork();
        NC_ASSERT(pid >= 0);
        if (!pid) {
            close(fds[0]);
            fork_result result = {{0}, false};
            size_t calls = nc_test_crypto_rng_counts(c).public_calls;
            nc_test_crypto_rng_failure(c, fail ? 1 : 0, true);
            memset(result.out, 0xa5, sizeof result.out);
            nc_status first = nc_random(c, result.out, 16, false);
            bool wiped = true;
            if (fail) {
                wiped = !c->public_remaining && !c->public_pid;
                for (size_t i = 0; i < 16; ++i) wiped &= result.out[i] == 0;
                for (size_t i = 0; i < sizeof c->public_pool; ++i) wiped &= c->public_pool[i] == 0;
            }
            nc_status second = nc_random(c, result.out + 16, 16, false);
            result.correct = first == (fail ? NC_CRYPTO : NC_OK) && second == NC_OK && wiped &&
                c->public_pid == getpid() && c->public_remaining == (fail ? 240 : 224) &&
                nc_test_crypto_rng_counts(c).public_calls == calls + (fail ? 2 : 1);
            nc_crypto_free(c);
            const uint8_t *data = (const uint8_t *)&result;
            size_t written = 0;
            while (written < sizeof result) {
                ssize_t n = write(fds[1], data + written, sizeof result - written);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                written += (size_t)n;
            }
            close(fds[1]);
            _exit(written == sizeof result ? 0 : 1);
        }
        close(fds[1]);
        fork_result result = {{0}, false};
        size_t received = 0;
        while (received < sizeof result) {
            ssize_t n = read(fds[0], (uint8_t *)&result + received, sizeof result - received);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            received += (size_t)n;
        }
        close(fds[0]);
        int status = 0;
        pid_t waited;
        do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        /* Reap every child even when its report is missing or incorrect. */
        NC_ASSERT(waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        NC_ASSERT(received == sizeof result && result.correct);
        NC_ASSERT(memcmp(result.out + (fail ? 16 : 0), inherited, 16) != 0);
        NC_ASSERT(c->public_pid == getpid() && c->public_remaining == 240);
        NC_ASSERT(!memcmp(c->public_pool + 16, inherited, sizeof inherited));
        nc_wipe(&result, sizeof result);
    }
    nc_wipe(inherited, sizeof inherited);
    destroy(c);
}

static void test_startup_failures_cleanup(void) {
    const nc_status failures[] = {NC_NOMEM, NC_CRYPTO};
    for (size_t f = 0; f < 2; ++f) {
        unsigned failed = 0;
        for (unsigned index = 1; index < 64; ++index) {
            nc_crypto *c = (nc_crypto *)&failed;
            nc_test_crypto_fault(NULL, failures[f], index);
            nc_status status = nc_crypto_new(&c);
            nc_test_crypto_fault(NULL, NC_OK, 0);
            if (status == NC_OK) {
                destroy(c);
                break;
            }
            NC_ASSERT(status == failures[f] && c == NULL);
            NC_ASSERT(nc_test_crypto_live() == 0);
            ++failed;
            destroy(create());
        }
        NC_ASSERT(failed > 0 && failed < 62);
        printf("startup fault class %u: %u boundaries cleaned\n", (unsigned)failures[f], failed);
    }
}

static nc_status hash_op(nc_crypto *c, uint8_t *out) {
    return nc_hash(c, nc_fixture_blake2s_abc_input_message, out);
}
static nc_status hmac_op(nc_crypto *c, uint8_t *out) {
    return nc_hmac(c, nc_fixture_hmac1_input_key, nc_fixture_hmac1_input_message, out);
}
static nc_status mac_op(nc_crypto *c, uint8_t *out) {
    return nc_mac128(c, nc_fixture_blake2s_mac128_input_key, nc_fixture_blake2s_mac128_input_message, out);
}
static nc_status public_op(nc_crypto *c, uint8_t *out) {
    return nc_x25519_public(c, nc_fixture_x25519_rfc7748_input_scalar_a.data, out);
}
static nc_status shared_op(nc_crypto *c, uint8_t *out) {
    return nc_x25519_shared(c, nc_fixture_x25519_rfc7748_input_scalar_a.data,
                          nc_fixture_x25519_rfc7748_expected_public_b.data, out);
}

static void test_operation_failures_cleanup(void) {
    const struct { nc_status (*op)(nc_crypto *, uint8_t *); size_t len; const char *name; } ops[] = {
        {hash_op, 32, "hash"}, {hmac_op, 32, "hmac"}, {mac_op, 16, "mac128"},
        {public_op, 32, "public"}, {shared_op, 32, "shared"},
    };
    const nc_status failures[] = {NC_NOMEM, NC_CRYPTO};
    nc_crypto *c = create(), *other = create();
    size_t baseline = nc_test_crypto_live();
    uint8_t out[34];
    for (size_t op = 0; op < sizeof ops / sizeof ops[0]; ++op) {
        for (size_t f = 0; f < 2; ++f) {
            unsigned failed = 0;
            for (unsigned index = 1; index < 64; ++index) {
                memset(out, 0xa5, sizeof out);
                nc_test_crypto_fault(c, failures[f], index);
                uint8_t unrelated[32];
                NC_ASSERT(ops[op].op(other, unrelated) == NC_OK);
                nc_status status = ops[op].op(c, out + 1);
                nc_test_crypto_fault(c, NC_OK, 0);
                NC_ASSERT(nc_test_crypto_live() == baseline);
                if (status == NC_OK) break;
                NC_ASSERT(status == failures[f]);
                expect_zero(out + 1, ops[op].len);
                NC_ASSERT(out[0] == 0xa5 && out[ops[op].len + 1] == 0xa5);
                ++failed;
                NC_ASSERT(ops[op].op(c, out + 1) == NC_OK);
                NC_ASSERT(ops[op].op(other, out + 1) == NC_OK);
            }
            NC_ASSERT(failed > 0 && failed < 62);
            printf("%s fault class %u: %u boundaries cleaned\n", ops[op].name, (unsigned)failures[f], failed);
        }
    }
    nc_crypto_free(other);
    destroy(c);
}

const nc_test_case nc_crypto_base_tests[] = {
    {"crypto-base", "hash_known_answers", test_hash_known_answers},
    {"crypto-base", "hmac_key_lengths", test_hmac_key_lengths},
    {"crypto-base", "mac128_parameterization", test_mac128_parameterization},
    {"crypto-base", "x25519_known_answers", test_x25519_known_answers},
    {"crypto-base", "low_order_refusal", test_low_order_refusal},
    {"crypto-base", "invalid_arguments_wipe", test_invalid_arguments_wipe},
    {"crypto-base", "equal_and_wipe", test_equal_and_wipe},
    {"crypto-base", "fixed_output_alias_kats_and_failure_wipe", test_fixed_output_alias_kats_and_failure_wipe},
    {"crypto-base", "random_checked", test_random_checked},
    {"crypto-base", "public_pool_real_reuse", test_public_pool_real_reuse},
    {"crypto-base", "public_pool_bypass_owners_free", test_public_pool_bypass_owners_free},
    {"crypto-base", "public_pool_failures", test_public_pool_failures},
    {"crypto-base", "public_pool_empty_invalid_and_tape", test_public_pool_empty_invalid_and_tape},
    {"crypto-base", "public_pool_fork", test_public_pool_fork},
    {"crypto-base", "startup_failures_cleanup", test_startup_failures_cleanup},
    {"crypto-base", "operation_failures_cleanup", test_operation_failures_cleanup},
};
const size_t nc_crypto_base_test_count = sizeof nc_crypto_base_tests / sizeof nc_crypto_base_tests[0];
