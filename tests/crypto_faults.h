#ifndef NC_TEST_CRYPTO_FAULTS_H
#define NC_TEST_CRYPTO_FAULTS_H

#ifndef NC_TESTING
#error "crypto faults are test-only"
#endif
#include "nc/crypto.h"

/* One-shot, 1-based index among boundaries of the requested failure class.
 * NULL targets startup; zero disables. NC_NOMEM: allocations; NC_CRYPTO:
 * provider/fetch/EVP/RAND. State is never read from environment variables. */
void nc_test_crypto_fault(nc_crypto *c, nc_status failure, unsigned call_index);
/* Clear worker 0's EVP context before starting its pool. */
bool nc_test_reset_rx_cipher(nc_rx_key_handle *h);
bool nc_test_reset_tx_cipher(nc_tx_key_handle *h);
/* Borrowed test-only INPUT bytes, valid until replaced; empty disables tape. */
nc_status nc_test_crypto_random(nc_crypto *c, nc_span tape);
size_t nc_test_crypto_live(void);
/* Real OpenSSL calls unless the selected 1-based backend call fails once.
 * Separate from logical NC_CRYPTO boundaries; tape never enters this seam. */
void nc_test_crypto_rng_failure(nc_crypto *c, unsigned call_index, bool expect_empty_pool);
typedef struct { size_t public_calls, private_calls, last_public, last_private; } nc_rng_counts;
nc_rng_counts nc_test_crypto_rng_counts(const nc_crypto *c);
size_t nc_test_crypto_wiped_owners(void);
typedef struct {
    size_t acquisitions, fetches, cipher_contexts, key_installs, sodium_inits;
    size_t openssl_allocations, openssl_reallocations, openssl_live;
    size_t stream_inits;
} nc_crypto_counts;
nc_crypto_counts nc_test_crypto_counts(void);
void nc_test_crypto_memory_start(void);
/* Counts every OpenSSL hook call, including free(NULL) and failed attempts.
 * A fixed-size file:line histogram is printed when the interval is nonempty. */
typedef struct { size_t allocations, reallocations, frees; } nc_crypto_memory_audit;
void nc_test_crypto_memory_audit_begin(void);
nc_crypto_memory_audit nc_test_crypto_memory_audit_end(const char *label);
/* Only startup names for real unknown-provider/algorithm refusal tests. */
void nc_test_crypto_backend_names(const char *provider, const char *aead, const char *stream);

#endif
