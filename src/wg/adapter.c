/* Checked adaptations of Daniel Hope's wireguard.c KDF/mix paths (BSD-3-Clause).
 * Full upstream notice is retained in core.c and licenses/wireguard-lwip.BSD-3-Clause.txt. */
#include "core.h"
#include <string.h>

nc_status nc_core_mix(nc_crypto *c, uint8_t hash[32], nc_span in) {
    uint8_t data[80] = {0};
    if (in.len > sizeof data - 32 || (!in.data && in.len)) return NC_INVALID;
    memcpy(data, hash, 32);
    if (in.len) memcpy(data + 32, in.data, in.len);
    nc_status status = nc_hash(c, (nc_span){data, 32 + in.len}, hash);
    nc_wipe(data, sizeof data);
    return status;
}
nc_status nc_core_kdf(nc_crypto *c, const uint8_t chain[32], nc_span in,
                      uint8_t a[32], uint8_t *b, uint8_t *d) {
    uint8_t tau[32] = {0}, output[33] = {1}, first[32] = {0}, second[32] = {0}, third[32] = {0};
    nc_status status;
    NC_TRY(nc_hmac(c, (nc_span){chain,32}, in, tau));
    NC_TRY(nc_hmac(c, NC_BYTES(tau), (nc_span){output,1}, first));
    if (b) {
        memcpy(output, first, 32); output[32] = 2;
        NC_TRY(nc_hmac(c, NC_BYTES(tau), NC_BYTES(output), second));
    }
    if (d) {
        memcpy(output, second, 32); output[32] = 3;
        NC_TRY(nc_hmac(c, NC_BYTES(tau), NC_BYTES(output), third));
    }
    memcpy(a, first, 32);
    if (b) memcpy(b, second, 32);
    if (d) memcpy(d, third, 32);
cleanup:
    nc_wipe(tau, sizeof tau); nc_wipe(output, sizeof output);
    nc_wipe(first, sizeof first); nc_wipe(second, sizeof second); nc_wipe(third, sizeof third);
    return status;
}
nc_status nc_core_label(nc_crypto *c, const uint8_t pk[32], const char label[8], uint8_t out[32]) {
    uint8_t data[40];
    memcpy(data, label, 8); memcpy(data + 8, pk, 32);
    nc_status status = nc_hash(c, NC_BYTES(data), out);
    nc_wipe(data, sizeof data);
    return status;
}
nc_status nc_core_aead(nc_crypto *c, const uint8_t key[32], const uint8_t hash[32],
                       nc_span in, uint8_t *out, size_t cap, bool decrypt) {
    nc_aead *a = NULL;
    nc_status status = nc_aead_new(c, key, &a);
    uint8_t nonce[12] = {0};
    nc_buf result = {out, cap, 0};
    if (status == NC_OK) status = decrypt ? nc_aead_open(a, nonce, (nc_span){hash,32}, in, &result)
                                         : nc_aead_seal(a, nonce, (nc_span){hash,32}, in, &result);
    nc_aead_free(a);
    return status;
}
nc_status nc_core_timestamp(nc_time now, uint8_t out[12]) {
    if (now.unix_nsec >= 1000000000 || now.unix_sec > UINT64_MAX - UINT64_C(0x400000000000000a)) return NC_INVALID;
    uint64_t sec = now.unix_sec + UINT64_C(0x400000000000000a);
    uint32_t nsec = now.unix_nsec & ~UINT32_C(0xffffff);
    for (unsigned i = 0; i < 8; ++i) out[7-i] = (uint8_t)(sec >> (8*i));
    for (unsigned i = 0; i < 4; ++i) out[11-i] = (uint8_t)(nsec >> (8*i));
    return NC_OK;
}
