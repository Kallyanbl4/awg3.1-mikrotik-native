#ifndef NC_WG_CORE_H
#define NC_WG_CORE_H
#include "nc/wg.h"
#include "../replay_internal.h"
#define NC_WG_LIMIT (UINT64_MAX - UINT64_C(8192))
#define NC_WG_PLAIN_MAX 65535
typedef struct {
    uint8_t hash[32], chain[32], ephemeral[32], remote_ephemeral[32];
    uint32_t local, remote;
    nc_kind state;
} nc_noise;
typedef struct {
    nc_aead *aead;
    nc_rx_key_handle *rx_handle;
    nc_tx_key_handle *tx_handle;
    uint32_t local, remote;
    uint64_t birth, send_counter, serial;
    /* Engine diagnostic identity, fixed by the first accepted RX ticket.
     * Zero until observed; cleared with the key, never used by WG/replay. */
    uint64_t rx_id;
    bool initiator;
    nc_replay replay;
} nc_key;
struct nc_wg_rx {
    nc_wg *owner;
    nc_key *key;
    uint64_t generation;
    bool active;
    nc_replay_update update;
    size_t len;
    uint8_t plain[NC_WG_PLAIN_MAX];
};
struct nc_wg {
    nc_crypto *c;
    unsigned rx_workers;
    unsigned tx_workers;
    uint64_t key_serial_seq;
    uint8_t sk[32], pk[32], remote_pk[32], psk[32], static_dh[32];
    uint8_t initial_chain[32], initial_hash[32], greatest_timestamp[12];
    bool had_initiation;
    uint64_t last_initiation;
    nc_noise hs;
    nc_key slots[3], *current, *previous, *next;
    nc_wg_rx rx;
    struct {
        nc_key *key;
        nc_noise hs;
        uint64_t generation;
        uint8_t mac1[16];
        uint32_t index;
        bool active;
    } tx;
    uint8_t own_mac_key[32], remote_mac_key[32], own_cookie_key[32], remote_cookie_key[32];
    uint8_t cookie[16], last_mac1[16], cookie_secret[32], challenge_mac1[16];
    uint64_t cookie_birth, secret_birth;
    uint32_t last_mac_index, challenge_index;
    bool has_cookie, has_secret, has_mac, has_challenge;
    nc_endpoint challenge_source;
};
/* Private synchronous receive entry. header is exactly16 restored bytes;
 * cipher_tag is the whole immutable wire suffix, including tag16. Both spans
 * must be disjoint from w and the output/ticket descriptors. Every attempt
 * invalidates previous RX/tickets and empties outputs, including refusal. */
nc_status nc_wg_open_split(nc_wg *w,nc_span header,nc_span cipher_tag,nc_time now,
                            uint64_t reject_ms,nc_buf *plain,nc_wg_ticket *pending);
nc_status nc_core_mix(nc_crypto *c, uint8_t hash[32], nc_span in);
nc_status nc_core_kdf(nc_crypto *c, const uint8_t chain[32], nc_span in,
                      uint8_t a[32], uint8_t *b, uint8_t *d);
nc_status nc_core_label(nc_crypto *c, const uint8_t pk[32], const char label[8], uint8_t out[32]);
nc_status nc_core_aead(nc_crypto *c, const uint8_t key[32], const uint8_t hash[32],
                       nc_span in, uint8_t *out, size_t cap, bool decrypt);
nc_status nc_core_timestamp(nc_time now, uint8_t out[12]);
nc_status nc_core_init(nc_wg *w, nc_noise *h, uint8_t msg[148], nc_time now, bool consume);
nc_status nc_core_response(nc_wg *w, nc_noise *h, uint8_t msg[92], bool consume);
nc_status nc_wg_macs(nc_wg *w, uint8_t *msg, size_t len, nc_time now);
nc_status nc_wg_check_macs(nc_wg *w, nc_span msg, nc_endpoint source, nc_time now,
                          bool disable, bool underload);
nc_status nc_wg_cookie_reply(nc_wg *w, uint32_t type, nc_time now, uint8_t msg[64]);
nc_status nc_wg_cookie_consume(nc_wg *w, nc_span msg, nc_time now);
#define NC_TRY(expr) do { status = (expr); if (status != NC_OK) goto cleanup; } while (0)
#define NC_BYTES(p) ((nc_span){(p), sizeof(p)})
#endif
