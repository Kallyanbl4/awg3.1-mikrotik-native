#include "internal.h"
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#if OPENSSL_VERSION_MAJOR != 4 || OPENSSL_VERSION_MINOR != 0 || OPENSSL_VERSION_PATCH != 3
#error "the pinned OpenSSL 4.0.3 backend is required"
#endif

static const char properties[] = "provider=default";
static const uint8_t dummy;

/* Fork generation eliminates per-packet getpid() syscalls in nc_random while
 * still invalidating inherited public RNG pools across fork(). */
static pthread_once_t public_atfork_once = PTHREAD_ONCE_INIT;
static atomic_uint_least64_t public_fork_gen = 1u;
static atomic_bool public_atfork_ready = false;

static void public_pool_atfork_child(void) {
    (void)atomic_fetch_add_explicit(&public_fork_gen, 1u, memory_order_release);
}

static void public_pool_atfork_register(void) {
    if (pthread_atfork(NULL, NULL, public_pool_atfork_child) == 0)
        atomic_store_explicit(&public_atfork_ready, true, memory_order_release);
}

#if defined(__arm__) && defined(__ARM_ARCH) && __ARM_ARCH == 7
/* Narrow pinned ABI from OpenSSL 4.0.3 crypto/arm_arch.h. Read the library's
 * choice after initialization; never infer it from compiler NEON support. */
extern unsigned int OPENSSL_armcap_P;
#define ARMV7_NEON (1u << 0)
bool nc_crypto_armv7_neon(void) {
    return (OPENSSL_armcap_P & ARMV7_NEON) != 0;
}
#endif

static bool valid_span(nc_span span) { return span.data || !span.len; }
static const uint8_t *span_data(nc_span span) { return span.data ? span.data : &dummy; }

/* Fault boundaries replace only the library call; cleanup stays real. */
#define CHECK(c, kind, expression) do { \
    status = NC_BOUNDARY(c, kind); \
    if (status != NC_OK) goto cleanup; \
    if (!(expression)) { status = kind; goto cleanup; } \
} while (0)
#define ACQUIRE(c, kind, target, expression) do { \
    CHECK(c, kind, ((target) = (expression)) != NULL); \
    NC_OWN(target); \
} while (0)
#define RELEASE(p, function) do { NC_DISOWN(p); function(p); } while (0)

/* memset followed by an opaque asm barrier, as glibc explicit_bzero does:
 * the asm receives the pointer and clobbers memory, so the zero stores must
 * be complete and cannot be removed as dead even when the object is never
 * read again. The release build links the word-wise memset of src/memset.c
 * instead of the byte loop of Zig compiler_rt; OPENSSL_cleanse was a word
 * loop with the same guarantee. */
void nc_wipe(void *p, size_t len) {
    if (!len) return;
    memset(p, 0, len);
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

bool nc_equal(nc_span a, nc_span b) {
    if (!valid_span(a) || !valid_span(b) || a.len != b.len) return false;
    return !a.len || CRYPTO_memcmp(a.data, b.data, a.len) == 0;
}

void nc_crypto_free(nc_crypto *c) {
    if (!c) return;
    RELEASE(c->stream, EVP_CIPHER_CTX_free);
    RELEASE(c->chacha, EVP_CIPHER_free);
    RELEASE(c->aead, EVP_CIPHER_free);
    RELEASE(c->x25519_keyexch, EVP_KEYEXCH_free);
    RELEASE(c->x25519_keymgmt, EVP_KEYMGMT_free);
    RELEASE(c->mac128, EVP_MAC_free);
    RELEASE(c->hmac, EVP_MAC_free);
    RELEASE(c->hash, EVP_MD_free);
    NC_DISOWN(c->provider);
    if (c->provider) (void)OSSL_PROVIDER_unload(c->provider);
    RELEASE(c->libctx, OSSL_LIB_CTX_free);
    nc_wipe(c, sizeof *c);
    NC_FREE_OWNER(c);
    RELEASE(c, free);
}

nc_status nc_crypto_new(nc_crypto **out) {
    nc_crypto *c = NULL;
    nc_status status = NC_INVALID;
    if (!out) return status;
    *out = NULL;
    ERR_clear_error();
    CHECK(NULL, NC_CRYPTO, OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) == 1);
    ACQUIRE(NULL, NC_NOMEM, c, calloc(1, sizeof *c));
    ACQUIRE(NULL, NC_NOMEM, c->libctx, OSSL_LIB_CTX_new());
    ACQUIRE(NULL, NC_CRYPTO, c->provider, OSSL_PROVIDER_load(c->libctx, NC_NAME("default")));
    CHECK(NULL, NC_CRYPTO, EVP_set_default_properties(c->libctx, properties) == 1);
    ACQUIRE(NULL, NC_CRYPTO, c->hash, EVP_MD_fetch(c->libctx, "BLAKE2S-256", properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_CRYPTO, c->hmac, EVP_MAC_fetch(c->libctx, "HMAC", properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_CRYPTO, c->mac128, EVP_MAC_fetch(c->libctx, "BLAKE2SMAC", properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_CRYPTO, c->x25519_keymgmt, EVP_KEYMGMT_fetch(c->libctx, "X25519", properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_CRYPTO, c->x25519_keyexch, EVP_KEYEXCH_fetch(c->libctx, "X25519", properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_CRYPTO, c->aead, EVP_CIPHER_fetch(c->libctx, NC_NAME("CHACHA20-POLY1305"), properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_CRYPTO, c->chacha, EVP_CIPHER_fetch(c->libctx, NC_NAME("CHACHA20"), properties));
    NC_EVENT(NC_EVENT_FETCH);
    ACQUIRE(NULL, NC_NOMEM, c->stream, EVP_CIPHER_CTX_new());
    NC_EVENT(NC_EVENT_CIPHER_CTX);
    CHECK(NULL, NC_CRYPTO, EVP_CIPHER_get_key_length(c->aead) == 32 &&
        EVP_CIPHER_get_iv_length(c->aead) == 12 && EVP_CIPHER_get_block_size(c->aead) == 1 &&
        EVP_CIPHER_get_key_length(c->chacha) == 32 && EVP_CIPHER_get_iv_length(c->chacha) == 16 &&
        EVP_CIPHER_get_block_size(c->chacha) == 1);
    CHECK(NULL, NC_CRYPTO, nc_cookie_init() == NC_OK);
    CHECK(NULL, NC_CRYPTO, RAND_set_seed_source_type(c->libctx, "SEED-SRC", properties) == 1);
    CHECK(NULL, NC_CRYPTO, RAND_set_DRBG_type(c->libctx, "CTR-DRBG", properties, "AES-256-CTR", NULL) == 1);
    CHECK(NULL, NC_CRYPTO, RAND_get0_public(c->libctx) != NULL);
    CHECK(NULL, NC_CRYPTO, RAND_get0_private(c->libctx) != NULL);
    (void)pthread_once(&public_atfork_once, public_pool_atfork_register);
    *out = c;
    return NC_OK;
cleanup:
    nc_crypto_free(c);
    return status;
}

void nc_aead_free(nc_aead *a) {
    if (!a) return;
    RELEASE(a->rx, EVP_CIPHER_CTX_free);
    RELEASE(a->tx, EVP_CIPHER_CTX_free);
    nc_wipe(a, sizeof *a);
    RELEASE(a, free);
}

nc_status nc_aead_new_pair(nc_crypto *c, const uint8_t tx_key[32], const uint8_t rx_key[32], nc_aead **out) {
    nc_aead *a = NULL;
    nc_status status = NC_INVALID;
    if (!out) return status;
    *out = NULL;
    if (!c || !tx_key || !rx_key) return status;
    ERR_clear_error();
    ACQUIRE(c, NC_NOMEM, a, calloc(1, sizeof *a));
    a->owner = c;
    ACQUIRE(c, NC_NOMEM, a->tx, EVP_CIPHER_CTX_new());
    NC_EVENT(NC_EVENT_CIPHER_CTX);
    ACQUIRE(c, NC_NOMEM, a->rx, EVP_CIPHER_CTX_new());
    NC_EVENT(NC_EVENT_CIPHER_CTX);
    CHECK(c, NC_CRYPTO, EVP_EncryptInit_ex2(a->tx, c->aead, tx_key, NULL, NULL) == 1);
    NC_EVENT(NC_EVENT_KEY);
    CHECK(c, NC_CRYPTO, EVP_DecryptInit_ex2(a->rx, c->aead, rx_key, NULL, NULL) == 1);
    NC_EVENT(NC_EVENT_KEY);
    *out = a;
    return NC_OK;
cleanup:
    nc_aead_free(a);
    return status;
}

nc_status nc_aead_new(nc_crypto *c, const uint8_t key[32], nc_aead **out) {
    return nc_aead_new_pair(c, key, key, out);
}

struct nc_rx_key_handle {
    atomic_uint refcount;
    unsigned workers;
    EVP_CIPHER_CTX *ctx[NC_RX_DECRYPT_MAX_WORKERS];
};

static void rx_key_destroy(nc_rx_key_handle *h) {
    if (!h) return;
    for (unsigned i = h->workers; i > 0; --i)
        RELEASE(h->ctx[i - 1], EVP_CIPHER_CTX_free);
    nc_wipe(h, sizeof *h);
    RELEASE(h, free);
}

nc_status nc_rx_key_new(nc_crypto *c, const uint8_t rx_key[32], unsigned workers, nc_rx_key_handle **out) {
    nc_rx_key_handle *h = NULL;
    nc_status status = NC_INVALID;
    if (!out) return status;
    *out = NULL;
    if (!c || !rx_key || !workers || workers > NC_RX_DECRYPT_MAX_WORKERS) return status;
    ERR_clear_error();
    ACQUIRE(c, NC_NOMEM, h, calloc(1, sizeof *h));
    atomic_init(&h->refcount, 1u);
    h->workers = workers;
    for (unsigned i = 0; i < workers; ++i) {
        ACQUIRE(c, NC_NOMEM, h->ctx[i], EVP_CIPHER_CTX_new());
        NC_EVENT(NC_EVENT_CIPHER_CTX);
        CHECK(c, NC_CRYPTO, EVP_DecryptInit_ex2(h->ctx[i], c->aead, rx_key, NULL, NULL) == 1);
        NC_EVENT(NC_EVENT_KEY);
    }
    *out = h;
    return NC_OK;
cleanup:
    rx_key_destroy(h);
    return status;
}

void nc_rx_key_retain(nc_rx_key_handle *h) {
    if (!h) return;
    (void)atomic_fetch_add_explicit(&h->refcount, 1u, memory_order_relaxed);
}

void nc_rx_key_release(nc_rx_key_handle *h) {
    if (!h) return;
    if (atomic_fetch_sub_explicit(&h->refcount, 1u, memory_order_acq_rel) != 1u) return;
    rx_key_destroy(h);
}

nc_status nc_rx_key_open(nc_rx_key_handle *h, unsigned worker_id,
                         const uint8_t nonce[12], nc_span cipher_tag, nc_buf *out) {
    if (!h || !nonce || worker_id >= h->workers || !h->ctx[worker_id]) {
        if (out) out->len = 0;
        return NC_INVALID;
    }
    size_t needed = 0;
    nc_status status = nc_crypto_packet_check((nc_span){NULL, 0}, (nc_span){nonce, 12},
        (nc_span){NULL, 0}, cipher_tag, out, 16, true, &needed);
    if (status != NC_OK) return status;
    EVP_CIPHER_CTX *ctx = h->ctx[worker_id];
    int len = 0;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
        (void *)(cipher_tag.data + needed), 16);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_CipherInit_ex2(ctx, NULL, NULL, nonce, 0, params) != 1) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    if (needed && (EVP_CipherUpdate(ctx, out->data, &len, cipher_tag.data, (int)needed) != 1 ||
                   len != (int)needed)) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    if (EVP_CipherFinal_ex(ctx, NULL, &len) != 1) {
        status = NC_AUTH;
        goto cleanup;
    }
    if (len != 0) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    status = NC_OK;
cleanup:
    return nc_crypto_packet_finish(status, out, needed);
}

struct nc_tx_key_handle {
    atomic_uint refcount;
    unsigned workers;
    EVP_CIPHER_CTX *ctx[NC_TX_ENCRYPT_MAX_WORKERS];
};

#ifdef NC_TESTING
/* Before publication only. The next nonce-only init on this worker's
 * context fails in EVP itself, without sharing the owner's fault state. */
bool nc_test_reset_rx_cipher(nc_rx_key_handle *h) {
    return h && EVP_CIPHER_CTX_reset(h->ctx[0]) == 1;
}
bool nc_test_reset_tx_cipher(nc_tx_key_handle *h) {
    return h && EVP_CIPHER_CTX_reset(h->ctx[0]) == 1;
}
#endif

static void tx_key_destroy(nc_tx_key_handle *h) {
    if (!h) return;
    for (unsigned i = h->workers; i > 0; --i)
        RELEASE(h->ctx[i - 1], EVP_CIPHER_CTX_free);
    nc_wipe(h, sizeof *h);
    RELEASE(h, free);
}

nc_status nc_tx_key_new(nc_crypto *c, const uint8_t tx_key[32], unsigned workers, nc_tx_key_handle **out) {
    nc_tx_key_handle *h = NULL;
    nc_status status = NC_INVALID;
    if (!out) return status;
    *out = NULL;
    if (!c || !tx_key || !workers || workers > NC_TX_ENCRYPT_MAX_WORKERS) return status;
    ERR_clear_error();
    ACQUIRE(c, NC_NOMEM, h, calloc(1, sizeof *h));
    atomic_init(&h->refcount, 1u);
    h->workers = workers;
    for (unsigned i = 0; i < workers; ++i) {
        ACQUIRE(c, NC_NOMEM, h->ctx[i], EVP_CIPHER_CTX_new());
        NC_EVENT(NC_EVENT_CIPHER_CTX);
        CHECK(c, NC_CRYPTO, EVP_EncryptInit_ex2(h->ctx[i], c->aead, tx_key, NULL, NULL) == 1);
        NC_EVENT(NC_EVENT_KEY);
    }
    *out = h;
    return NC_OK;
cleanup:
    tx_key_destroy(h);
    return status;
}

void nc_tx_key_retain(nc_tx_key_handle *h) {
    if (!h) return;
    (void)atomic_fetch_add_explicit(&h->refcount, 1u, memory_order_relaxed);
}

void nc_tx_key_release(nc_tx_key_handle *h) {
    if (!h) return;
    if (atomic_fetch_sub_explicit(&h->refcount, 1u, memory_order_acq_rel) != 1u) return;
    tx_key_destroy(h);
}

nc_status nc_tx_key_seal(nc_tx_key_handle *h, unsigned worker_id,
                         const uint8_t nonce[12], nc_span plain, nc_buf *out) {
    if (!h || !nonce || worker_id >= h->workers || !h->ctx[worker_id]) {
        if (out) out->len = 0;
        return NC_INVALID;
    }
    size_t needed = 0;
    nc_status status = nc_crypto_packet_check((nc_span){NULL, 0}, (nc_span){nonce, 12},
        (nc_span){NULL, 0}, plain, out, 16, false, &needed);
    if (status != NC_OK) return status;
    EVP_CIPHER_CTX *ctx = h->ctx[worker_id];
    int len = 0;
    if (EVP_CipherInit_ex2(ctx, NULL, NULL, nonce, 1, NULL) != 1) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    if (plain.len && (EVP_CipherUpdate(ctx, out->data, &len, plain.data, (int)plain.len) != 1 ||
                      len != (int)plain.len)) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    if (EVP_CipherFinal_ex(ctx, NULL, &len) != 1 || len != 0) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out->data + plain.len) != 1) {
        status = NC_CRYPTO;
        goto cleanup;
    }
    status = NC_OK;
cleanup:
    return nc_crypto_packet_finish(status, out, needed);
}

static bool addressable(nc_span s) {
    return !s.len || (uintptr_t)s.data <= UINTPTR_MAX - s.len;
}

/* Integer differences avoid undefined ordering/subtraction between unrelated
 * allocations. All ranges have been checked against address wrap first. */
static bool overlaps(nc_span a, nc_span b) {
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return a.len && b.len && (x <= y ? y - x < a.len : x - y < b.len);
}

nc_status nc_crypto_packet_check(nc_span key, nc_span nonce, nc_span aad, nc_span input,
                                 nc_buf *out, size_t tag, bool decrypt, size_t *needed) {
    if (!out) return NC_INVALID;
    out->len = 0;
    if (!valid_span(key) || !valid_span(nonce) || !valid_span(aad) || !valid_span(input) ||
        (!out->data && out->cap)) return NC_INVALID;
    if (decrypt && input.len < tag) return NC_INVALID;
    size_t payload = decrypt ? input.len - tag : input.len;
    if (payload > INT_MAX || aad.len > INT_MAX) return NC_LIMIT;
    if (decrypt) *needed = payload;
    else if (!nc_add_size(payload, tag, needed)) return NC_LIMIT;
    if (*needed > out->cap) return NC_LIMIT;
    nc_span dest = {out->data, *needed};
    if (!addressable(input) || !addressable(dest) || !addressable(aad) ||
        !addressable(key) || !addressable(nonce)) return NC_LIMIT;
    if ((input.data != dest.data && overlaps(input, dest)) || overlaps(aad, dest) ||
        overlaps(key, dest) || overlaps(nonce, dest)) return NC_INVALID;
    return NC_OK;
}

nc_status nc_crypto_packet_finish(nc_status status, nc_buf *out, size_t needed) {
    if (status == NC_OK) out->len = needed;
    else { nc_wipe(out->data, needed); out->len = 0; }
    return status;
}

static nc_status aead_packet(nc_aead *a, const uint8_t nonce[12], nc_span aad,
                             nc_span input, nc_buf *out, bool decrypt) {
    if (!a || !nonce) { if (out) out->len = 0; ERR_clear_error(); return NC_INVALID; }
    size_t needed = 0;
    nc_status status = nc_crypto_packet_check((nc_span){NULL,0}, (nc_span){nonce,12},
        aad, input, out, 16, decrypt, &needed);
    if (status != NC_OK) { ERR_clear_error(); return status; }
    nc_crypto *c = a->owner;
    EVP_CIPHER_CTX *ctx = decrypt ? a->rx : a->tx;
    size_t payload = decrypt ? needed : input.len;
    int len = 0;
    OSSL_PARAM params[2];
    if (decrypt) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
            (void *)(input.data + payload), 16);
        params[1] = OSSL_PARAM_construct_end();
    }
    /* NULL cipher/key preserves the keyed provider context; a fresh IV resets
     * the packet operation, including after a failed authentication final.
     * OpenSSL 4.0.3 cipher_chacha20_poly1305.c:270-280 resets the nonce state
     * before applying params, which copy the expected tag into the context. */
    CHECK(c, NC_CRYPTO, EVP_CipherInit_ex2(ctx, NULL, NULL, nonce, decrypt ? 0 : 1,
        decrypt ? params : NULL) == 1);
    if (aad.len) CHECK(c, NC_CRYPTO, EVP_CipherUpdate(ctx, NULL, &len, aad.data, (int)aad.len) == 1);
    if (payload) CHECK(c, NC_CRYPTO, EVP_CipherUpdate(ctx, out->data, &len, input.data, (int)payload) == 1 && len == (int)payload);
    /* The pinned non-TLS provider final writes only its internal tag (seal)
     * or compares it (open), never output: cipher_chacha20_poly1305_hw.c:338-390.
     * Final still supplies the authentication verdict; no scratch is needed. */
    if (decrypt) {
        status = NC_BOUNDARY(c, NC_CRYPTO);
        if (status != NC_OK) goto cleanup;
        if (EVP_CipherFinal_ex(ctx, NULL, &len) != 1) { status = NC_AUTH; goto cleanup; }
        if (len != 0) { status = NC_CRYPTO; goto cleanup; }
    } else {
        CHECK(c, NC_CRYPTO, EVP_CipherFinal_ex(ctx, NULL, &len) == 1 && len == 0);
        CHECK(c, NC_CRYPTO, EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out->data + payload) == 1);
    }
    status = NC_OK;
cleanup:
    /* Keep the operation's failure class (including the fault seam and AUTH)
     * before draining provider errors. Successful packets never touch ERR. */
    if (status != NC_OK) ERR_clear_error();
    return nc_crypto_packet_finish(status, out, needed);
}

nc_status nc_aead_seal(nc_aead *a, const uint8_t nonce[12], nc_span aad, nc_span plain, nc_buf *out) {
    return aead_packet(a, nonce, aad, plain, out, false);
}
nc_status nc_aead_open(nc_aead *a, const uint8_t nonce[12], nc_span aad, nc_span cipher_tag, nc_buf *out) {
    return aead_packet(a, nonce, aad, cipher_tag, out, true);
}

nc_status nc_chacha_xor(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t counter, nc_span in, nc_buf *out) {
    if (!c || !key || !nonce) { if (out) out->len = 0; ERR_clear_error(); return NC_INVALID; }
    size_t needed = 0;
    nc_status status = nc_crypto_packet_check((nc_span){key,32}, (nc_span){nonce,12},
        (nc_span){NULL,0}, in, out, 0, false, &needed);
    if (status != NC_OK) { ERR_clear_error(); return status; }
    uint64_t blocks = (uint64_t)(in.len / 64) + (in.len % 64 != 0);
    if (blocks > (uint64_t)UINT32_MAX - counter + 1) { ERR_clear_error(); return NC_LIMIT; }
    /* Only public packet data: block counter and the wire prefix nonce. */
    uint8_t iv[16];
    nc_store_le32(iv, counter);
    memcpy(iv + 4, nonce, 12);
    int len = 0;
    bool install_key = !c->stream_key_set || CRYPTO_memcmp(c->stream_key, key, 32) != 0;
    /* Select the fetched cipher only on the first operation. An unchanged
     * key stays in the provider context; only IV/counter restart per packet.
     * OpenSSL 4.0.3 cipher_chacha20_hw.c:28-38 reloads all counter words and
     * clears partial_len on a new IV, so no previous partial block survives. */
    if (install_key) {
        nc_wipe(c->stream_key, sizeof c->stream_key);
        c->stream_key_set = false;
    }
    CHECK(c, NC_CRYPTO, EVP_EncryptInit_ex2(c->stream,
        EVP_CIPHER_CTX_get0_cipher(c->stream) ? NULL : c->chacha,
        install_key ? key : NULL, iv, NULL) == 1);
    NC_EVENT(NC_EVENT_STREAM_INIT);
    if (install_key) {
        memcpy(c->stream_key, key, sizeof c->stream_key);
        c->stream_key_set = true;
        NC_EVENT(NC_EVENT_KEY);
    }
    if (in.len) CHECK(c, NC_CRYPTO, EVP_EncryptUpdate(c->stream, out->data, &len, in.data, (int)in.len) == 1 && len == (int)in.len);
    /* ciphercommon.c:513-527: stream Final emits zero bytes and has no state
     * needed by the next packet, which always starts with a fresh IV. */
    status = NC_OK;
cleanup:
    if (status != NC_OK) {
        /* Init failure may have partly changed the provider key. Force a
         * complete installation next time, also after injected failures. */
        nc_wipe(c->stream_key, sizeof c->stream_key);
        c->stream_key_set = false;
        ERR_clear_error();
    }
    return nc_crypto_packet_finish(status, out, needed);
}

static nc_status finish(nc_status status, uint8_t *out, uint8_t *staged, size_t size) {
    if (out) {
        if (status == NC_OK) memcpy(out, staged, size);
        else nc_wipe(out, size);
    }
    nc_wipe(staged, 32);
    return status;
}

nc_status nc_hash(nc_crypto *c, nc_span in, uint8_t out[32]) {
    uint8_t staged[32] = {0};
    EVP_MD_CTX *ctx = NULL;
    unsigned len = 0;
    nc_status status = NC_INVALID;
    if (!c || !out || !valid_span(in)) goto cleanup;
    ERR_clear_error();
    ACQUIRE(c, NC_NOMEM, ctx, EVP_MD_CTX_new());
    CHECK(c, NC_CRYPTO, EVP_MD_get_size(c->hash) == 32);
    CHECK(c, NC_CRYPTO, EVP_DigestInit_ex2(ctx, c->hash, NULL) == 1);
    CHECK(c, NC_CRYPTO, EVP_DigestUpdate(ctx, span_data(in), in.len) == 1);
    CHECK(c, NC_CRYPTO, EVP_DigestFinal_ex(ctx, staged, &len) == 1 && len == 32);
    status = NC_OK;
cleanup:
    RELEASE(ctx, EVP_MD_CTX_free);
    return finish(status, out, staged, 32);
}

static nc_status mac(nc_crypto *c, nc_span key, nc_span in, uint8_t *out, bool hmac) {
    uint8_t staged[32] = {0};
    EVP_MAC_CTX *ctx = NULL;
    size_t len = 0, size = hmac ? 32 : 16;
    nc_status status = NC_INVALID;
    const size_t output_size = hmac ? 32 : 16;
    char digest[] = "BLAKE2S-256", props[] = "provider=default";
    OSSL_PARAM hparams[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_PROPERTIES, props, 0),
        OSSL_PARAM_construct_end(),
    };
    OSSL_PARAM bparams[] = {
        OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size),
        OSSL_PARAM_construct_end(),
    };
    if (!c || !out || !valid_span(key) || !valid_span(in)) goto cleanup;
    if (!hmac && (!key.len || key.len > 32)) goto cleanup;
    if (hmac && key.len > INT_MAX) { status = NC_LIMIT; goto cleanup; }
    ERR_clear_error();
    ACQUIRE(c, NC_NOMEM, ctx, EVP_MAC_CTX_new(hmac ? c->hmac : c->mac128));
    CHECK(c, NC_CRYPTO, EVP_MAC_init(ctx, span_data(key), key.len, hmac ? hparams : bparams) == 1);
    /* Check configured length BEFORE final, not just the returned length. */
    CHECK(c, NC_CRYPTO, EVP_MAC_CTX_get_mac_size(ctx) == size);
    CHECK(c, NC_CRYPTO, EVP_MAC_update(ctx, span_data(in), in.len) == 1);
    CHECK(c, NC_CRYPTO, EVP_MAC_final(ctx, staged, &len, size) == 1 && len == size);
    status = NC_OK;
cleanup:
    RELEASE(ctx, EVP_MAC_CTX_free);
    return finish(status, out, staged, output_size);
}

nc_status nc_hmac(nc_crypto *c, nc_span key, nc_span in, uint8_t out[32]) {
    return mac(c, key, in, out, true);
}

nc_status nc_mac128(nc_crypto *c, nc_span key, nc_span in, uint8_t out[16]) {
    return mac(c, key, in, out, false);
}

/* Raw key creation can also fail for provider reasons, not only allocation. */
static nc_status key_failure(void) {
    return ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_MALLOC_FAILURE ? NC_NOMEM : NC_CRYPTO;
}

nc_status nc_x25519_public(nc_crypto *c, const uint8_t sk[32], uint8_t pk[32]) {
    uint8_t staged[32] = {0};
    EVP_PKEY *key = NULL;
    size_t len = sizeof staged;
    nc_status status = NC_INVALID;
    if (!c || !sk || !pk) goto cleanup;
    ERR_clear_error();
    status = NC_BOUNDARY(c, NC_NOMEM);
    if (status != NC_OK) goto cleanup;
    key = EVP_PKEY_new_raw_private_key_ex(c->libctx, "X25519", properties, sk, 32);
    if (!key) { status = key_failure(); goto cleanup; }
    NC_OWN(key);
    CHECK(c, NC_CRYPTO, EVP_PKEY_get_raw_public_key(key, staged, &len) == 1 && len == 32);
    status = NC_OK;
cleanup:
    RELEASE(key, EVP_PKEY_free);
    return finish(status, pk, staged, 32);
}

nc_status nc_x25519_shared(nc_crypto *c, const uint8_t sk[32], const uint8_t pk[32], uint8_t shared[32]) {
    uint8_t staged[32] = {0};
    const uint8_t zero[32] = {0};
    EVP_PKEY *key = NULL, *peer = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t len = sizeof staged;
    nc_status status = NC_INVALID;
    if (!c || !sk || !pk || !shared) goto cleanup;
    ERR_clear_error();
    status = NC_BOUNDARY(c, NC_NOMEM);
    if (status != NC_OK) goto cleanup;
    key = EVP_PKEY_new_raw_private_key_ex(c->libctx, "X25519", properties, sk, 32);
    if (!key) { status = key_failure(); goto cleanup; }
    NC_OWN(key);
    status = NC_BOUNDARY(c, NC_NOMEM);
    if (status != NC_OK) goto cleanup;
    peer = EVP_PKEY_new_raw_public_key_ex(c->libctx, "X25519", properties, pk, 32);
    if (!peer) { status = key_failure(); goto cleanup; }
    NC_OWN(peer);
    status = NC_BOUNDARY(c, NC_NOMEM);
    if (status != NC_OK) goto cleanup;
    ctx = EVP_PKEY_CTX_new_from_pkey(c->libctx, key, properties);
    if (!ctx) { status = key_failure(); goto cleanup; }
    NC_OWN(ctx);
    CHECK(c, NC_CRYPTO, EVP_PKEY_derive_init(ctx) == 1);
    CHECK(c, NC_CRYPTO, EVP_PKEY_derive_set_peer(ctx, peer) == 1);
    CHECK(c, NC_CRYPTO, EVP_PKEY_derive(ctx, staged, &len) == 1 && len == 32);
    CHECK(c, NC_CRYPTO, CRYPTO_memcmp(staged, zero, 32) != 0);
    status = NC_OK;
cleanup:
    RELEASE(ctx, EVP_PKEY_CTX_free);
    RELEASE(peer, EVP_PKEY_free);
    RELEASE(key, EVP_PKEY_free);
    return finish(status, shared, staged, 32);
}

static int random_backend(nc_crypto *c, uint8_t *out, size_t len, bool secret) {
#ifdef NC_TESTING
    if (!nc_crypto_test_rand(c, out, len, secret)) return 0;
#endif
    return secret ? RAND_priv_bytes_ex(c->libctx, out, len, 256)
                  : RAND_bytes_ex(c->libctx, out, len, 256);
}

static void public_pool_clear(nc_crypto *c) {
    nc_wipe(c->public_pool, sizeof c->public_pool);
    c->public_remaining = 0;
    c->public_pid = 0;
    c->public_fork_gen = 0;
}

nc_status nc_random(nc_crypto *c, uint8_t *out, size_t len, bool secret) {
    nc_status status = NC_INVALID;
    if (!c || (!out && len)) goto cleanup;
    if (!len) return NC_OK;
    /* One logical boundary per nonempty request, including tape/cache hits. */
    status = NC_BOUNDARY(c, NC_CRYPTO);
    if (status != NC_OK) goto cleanup;
#ifdef NC_TESTING
    if (c->entropy_enabled) {
        if (len > c->entropy_tape.len - c->entropy_offset) { status = NC_CRYPTO; goto cleanup; }
        memcpy(out, c->entropy_tape.data + c->entropy_offset, len);
        c->entropy_offset += len;
        return NC_OK;
    }
#endif
    if (!secret && len <= 64) {
        /* Check every consumption: a fork can inherit a nonempty pool. */
        uint64_t fork_gen = atomic_load_explicit(&public_fork_gen, memory_order_acquire);
        bool atfork = atomic_load_explicit(&public_atfork_ready, memory_order_relaxed);
        pid_t pid = atfork ? c->public_pid : getpid();
        bool stale = atfork ? (c->public_fork_gen != fork_gen || !pid) : (c->public_pid != pid);
        if (stale || c->public_remaining < len) {
            if (atfork && stale) pid = getpid();
            /* Discard the tail before refill; never publish partial output. */
            public_pool_clear(c);
            ERR_clear_error();
            if (random_backend(c, c->public_pool, sizeof c->public_pool, false) != 1) {
                status = NC_CRYPTO;
                goto cleanup;
            }
            c->public_pid = pid;
            c->public_fork_gen = fork_gen;
            c->public_remaining = sizeof c->public_pool;
        }
        size_t offset = sizeof c->public_pool - c->public_remaining;
        memcpy(out, c->public_pool + offset, len);
        nc_wipe(c->public_pool + offset, len);
        c->public_remaining -= len;
        return NC_OK;
    }
    ERR_clear_error();
    if (random_backend(c, out, len, secret) == 1) return NC_OK;
    status = NC_CRYPTO;
cleanup:
    /* Known RNG failures must not permit later use of cached public bytes. */
    if (c && status == NC_CRYPTO) public_pool_clear(c);
    if (out) nc_wipe(out, len);
    return status;
}
