#ifndef NC_CRYPTO_H
#define NC_CRYPTO_H

#include "nc/base.h"

typedef struct nc_crypto nc_crypto;
typedef struct nc_aead nc_aead;

/* Single event-loop owner. On failure *out is NULL; free(NULL) is allowed. */
nc_status nc_crypto_new(nc_crypto **out);
void nc_crypto_free(nc_crypto *c);

/* c outlives its AEAD objects. Each object owns exactly two keyed TX/RX
 * contexts; new uses the same key for both directions. Failure sets *out=NULL. */
nc_status nc_aead_new_pair(nc_crypto *c, const uint8_t tx_key[32], const uint8_t rx_key[32], nc_aead **out);
nc_status nc_aead_new(nc_crypto *c, const uint8_t key[32], nc_aead **out);
void nc_aead_free(nc_aead *a);

/* Packet adapters replace out->len, ignoring its incoming value. Tag is exactly
 * 16 bytes appended to ciphertext. Empty spans may be NULL; payload/AAD > INT_MAX
 * return NC_LIMIT. Exact in-place or disjoint data is allowed; partial overlap,
 * and output overlap with AAD/key/nonce, is NC_INVALID. Validation failures
 * leave bytes untouched (len=0). Once an operation starts, any failure wipes
 * the entire attempted output, not unused capacity, and sets len=0.
 * Decryption output must remain private until NC_OK. Nonces are caller-owned. */
nc_status nc_aead_seal(nc_aead *a, const uint8_t nonce[12], nc_span aad, nc_span plain, nc_buf *out);
nc_status nc_aead_open(nc_aead *a, const uint8_t nonce[12], nc_span aad, nc_span cipher_tag, nc_buf *out);
nc_status nc_chacha_xor(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, nc_span in, nc_buf *out);
nc_status nc_cookie_seal(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[24], nc_span aad, nc_span plain, nc_buf *out);
nc_status nc_cookie_open(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[24], nc_span aad, nc_span cipher_tag, nc_buf *out);

/* All supplied output bytes are wiped on failure, including invalid input.
 * Empty spans may have NULL data. HMAC keys above INT_MAX return NC_LIMIT;
 * keyed BLAKE2s-128 accepts only 1..32 byte keys. Output may alias input. */
nc_status nc_hash(nc_crypto *c, nc_span in, uint8_t out[32]);
nc_status nc_hmac(nc_crypto *c, nc_span key, nc_span in, uint8_t out[32]);
nc_status nc_mac128(nc_crypto *c, nc_span key, nc_span in, uint8_t out[16]);
nc_status nc_x25519_public(nc_crypto *c, const uint8_t sk[32], uint8_t pk[32]);
nc_status nc_x25519_shared(nc_crypto *c, const uint8_t sk[32], const uint8_t pk[32], uint8_t shared[32]);
nc_status nc_random(nc_crypto *c, uint8_t *out, size_t len, bool secret);
bool nc_equal(nc_span a, nc_span b);
/* NULL is permitted only for len=0. */
void nc_wipe(void *p, size_t len);

#endif
