#include "internal.h"
#include <sodium.h>
#include <string.h>

_Static_assert(crypto_aead_xchacha20poly1305_ietf_KEYBYTES == 32, "cookie key size");
_Static_assert(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES == 24, "cookie nonce size");
_Static_assert(crypto_aead_xchacha20poly1305_ietf_ABYTES == 16, "cookie tag size");

nc_status nc_cookie_init(void) {
    /* Single event-loop ownership, same as nc_crypto. Never retry a failed
     * process-wide initialization or silently replace the cookie backend. */
    static bool attempted;
    static nc_status status = NC_CRYPTO;
    if (!attempted) {
        attempted = true;
        NC_EVENT(NC_EVENT_SODIUM_INIT);
        if (!strcmp(sodium_version_string(), "1.0.22") && sodium_init() >= 0) status = NC_OK;
    }
    return status;
}

static nc_status cookie_packet(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[24],
                               nc_span aad, nc_span input, nc_buf *out, bool decrypt) {
    if (!c || !key || !nonce) { if (out) out->len = 0; return NC_INVALID; }
    size_t needed = 0;
    nc_status status = nc_crypto_packet_check((nc_span){key,32}, (nc_span){nonce,24},
        aad, input, out, 16, decrypt, &needed);
    if (status != NC_OK) return status;
    size_t payload = decrypt ? needed : input.len;
    if (payload > crypto_aead_xchacha20poly1305_ietf_MESSAGEBYTES_MAX) return NC_LIMIT;
    status = NC_BOUNDARY(c, NC_CRYPTO);
    if (status != NC_OK) return nc_crypto_packet_finish(status, out, needed);
    unsigned long long len = 0;
    uint8_t dummy = 0;
    uint8_t *dest = out->data ? out->data : &dummy;
    const uint8_t *src = input.data ? input.data : &dummy;
    const uint8_t *ad = aad.data ? aad.data : &dummy;
    if (decrypt) {
        int result = crypto_aead_xchacha20poly1305_ietf_decrypt(dest, &len, NULL,
            src, input.len, ad, aad.len, nonce, key);
        status = result == 0 ? (len == needed ? NC_OK : NC_CRYPTO) : NC_AUTH;
    } else {
        int result = crypto_aead_xchacha20poly1305_ietf_encrypt(dest, &len,
            src, input.len, ad, aad.len, NULL, nonce, key);
        status = result == 0 && len == needed ? NC_OK : NC_CRYPTO;
    }
    nc_wipe(&dummy, sizeof dummy);
    return nc_crypto_packet_finish(status, out, needed);
}

nc_status nc_cookie_seal(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[24],
                         nc_span aad, nc_span plain, nc_buf *out) {
    return cookie_packet(c, key, nonce, aad, plain, out, false);
}
nc_status nc_cookie_open(nc_crypto *c, const uint8_t key[32], const uint8_t nonce[24],
                         nc_span aad, nc_span cipher_tag, nc_buf *out) {
    return cookie_packet(c, key, nonce, aad, cipher_tag, out, true);
}
