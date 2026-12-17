#ifndef NC_CRYPTO_INTERNAL_H
#define NC_CRYPTO_INTERNAL_H

#include "nc/crypto.h"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <sys/types.h>

#ifdef NC_TESTING
typedef struct { nc_status failure; unsigned index, seen; } nc_crypto_fault_state;
enum nc_crypto_event { NC_EVENT_FETCH, NC_EVENT_CIPHER_CTX, NC_EVENT_KEY,
    NC_EVENT_SODIUM_INIT, NC_EVENT_STREAM_INIT };
#endif

struct nc_crypto {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *provider;
    EVP_MD *hash;
    EVP_MAC *hmac, *mac128;
    EVP_KEYMGMT *x25519_keymgmt;
    EVP_KEYEXCH *x25519_keyexch;
    EVP_CIPHER *aead, *chacha;
    EVP_CIPHER_CTX *stream;
    /* Last successfully installed raw stream key; never shared with AEAD. */
    uint8_t stream_key[32];
    bool stream_key_set;
    uint8_t public_pool[256];
    size_t public_remaining;
    pid_t public_pid;
    uint64_t public_fork_gen;
#ifdef NC_TESTING
    nc_crypto_fault_state fault;
    nc_span entropy_tape;
    size_t entropy_offset;
    bool entropy_enabled;
    size_t rng_public_calls, rng_private_calls, rng_last_public, rng_last_private;
    unsigned rng_failure_index, rng_failure_seen;
    bool rng_expect_empty_pool;
#endif
};

struct nc_aead {
    nc_crypto *owner;
    EVP_CIPHER_CTX *tx, *rx;
};

nc_status nc_cookie_init(void);
nc_status nc_crypto_packet_check(nc_span key, nc_span nonce, nc_span aad, nc_span input,
                                 nc_buf *out, size_t tag, bool decrypt, size_t *needed);
nc_status nc_crypto_packet_finish(nc_status status, nc_buf *out, size_t needed);

#ifdef NC_TESTING
nc_status nc_crypto_test_boundary(nc_crypto *c, nc_status kind);
int nc_crypto_test_rand(nc_crypto *c, uint8_t *out, size_t len, bool secret);
void nc_crypto_test_free(nc_crypto *c);
#define NC_FREE_OWNER(c) nc_crypto_test_free(c)
void nc_crypto_test_owned(bool present, bool acquire);
void nc_crypto_test_event(enum nc_crypto_event kind);
const char *nc_crypto_test_name(const char *normal);
#define NC_BOUNDARY(c, kind) nc_crypto_test_boundary(c, kind)
#define NC_OWN(p) nc_crypto_test_owned((p) != NULL, true)
#define NC_DISOWN(p) nc_crypto_test_owned((p) != NULL, false)
#define NC_EVENT(kind) nc_crypto_test_event(kind)
#define NC_NAME(normal) nc_crypto_test_name(normal)
#else
#define NC_FREE_OWNER(c) ((void)0)
#define NC_BOUNDARY(c, kind) ((void)(c), NC_OK)
#define NC_OWN(p) ((void)0)
#define NC_DISOWN(p) ((void)0)
#define NC_EVENT(kind) ((void)0)
#define NC_NAME(normal) (normal)
#endif

#endif
