/* MAC/cookie paths adapted from wireguard-lwip (Daniel Hope, BSD-3-Clause),
 * with lifetime/DisableCookies behavior from pinned AWG-Go cookie.go/receive.go
 * (Copyright 2017-2025 WireGuard LLC, MIT). No endpoint publication here. */
#include "core.h"
#include <string.h>

static bool live(uint64_t birth, nc_time now) {
    return now.mono_ms >= birth && now.mono_ms - birth <= 120000;
}
/* conn.StdNetEndpoint.DstToBytes uses netip.AddrPort.MarshalBinary:
 * IPv4 bytes followed by LE16 port, NOT network-order sockaddr bytes. */
static void source_bytes(nc_endpoint source, uint8_t out[6]) {
    memcpy(out,source.ipv4,4); out[4] = (uint8_t)source.port; out[5] = (uint8_t)(source.port >> 8);
}
nc_status nc_wg_macs(nc_wg *w, uint8_t *msg, size_t len, nc_time now) {
    uint8_t mac1[16] = {0}, mac2[16] = {0};
    nc_status status;
    NC_TRY(nc_mac128(w->c,NC_BYTES(w->remote_mac_key),(nc_span){msg,len-32},mac1));
    memcpy(msg+len-32,mac1,16);
    if (w->has_cookie && live(w->cookie_birth,now))
        NC_TRY(nc_mac128(w->c,NC_BYTES(w->cookie),(nc_span){msg,len-16},mac2));
    memcpy(msg+len-16,mac2,16);
    memcpy(w->last_mac1,mac1,16); w->has_mac = true; w->last_mac_index = nc_load_le32(msg+4);
cleanup:
    nc_wipe(mac1,sizeof mac1); nc_wipe(mac2,sizeof mac2);
    return status;
}
nc_status nc_wg_check_macs(nc_wg *w, nc_span msg, nc_endpoint source, nc_time now,
                          bool disable, bool underload) {
    uint8_t mac[16] = {0}, cookie[16] = {0}, src[6];
    source_bytes(source,src);
    nc_status status;
    NC_TRY(nc_mac128(w->c,NC_BYTES(w->own_mac_key),(nc_span){msg.data,msg.len-32},mac));
    if (!nc_equal(NC_BYTES(mac),(nc_span){msg.data+msg.len-32,16})) { status = NC_AUTH; goto cleanup; }
    if (!disable && underload) {
        bool valid = false;
        if (w->has_secret && live(w->secret_birth,now)) {
            NC_TRY(nc_mac128(w->c,NC_BYTES(w->cookie_secret),NC_BYTES(src),cookie));
            NC_TRY(nc_mac128(w->c,NC_BYTES(cookie),(nc_span){msg.data,msg.len-16},mac));
            valid = nc_equal(NC_BYTES(mac),(nc_span){msg.data+msg.len-16,16});
        }
        if (!valid) {
            memcpy(w->challenge_mac1,msg.data+msg.len-32,16);
            w->challenge_index = nc_load_le32(msg.data+4); w->challenge_source = source;
            w->has_challenge = true; status = NC_AGAIN;
        }
    }
cleanup:
    nc_wipe(mac,sizeof mac); nc_wipe(cookie,sizeof cookie); nc_wipe(src,sizeof src);
    return status;
}
nc_status nc_wg_cookie_reply(nc_wg *w, uint32_t type, nc_time now, uint8_t msg[64]) {
    uint8_t secret[32] = {0}, cookie[16] = {0}, src[6];
    nc_status status = NC_AGAIN;
    if (!w->has_challenge) goto cleanup;
    bool refresh = !w->has_secret || !live(w->secret_birth,now);
    if (refresh) NC_TRY(nc_random(w->c,secret,32,true));
    else memcpy(secret,w->cookie_secret,32);
    source_bytes(w->challenge_source,src);
    NC_TRY(nc_mac128(w->c,NC_BYTES(secret),NC_BYTES(src),cookie));
    nc_store_le32(msg,type); nc_store_le32(msg+4,w->challenge_index);
    NC_TRY(nc_random(w->c,msg+8,24,false));
    nc_buf out = {msg+32,32,0};
    NC_TRY(nc_cookie_seal(w->c,w->own_cookie_key,msg+8,NC_BYTES(w->challenge_mac1),NC_BYTES(cookie),&out));
    if (refresh) {
        nc_wipe(w->cookie_secret,sizeof w->cookie_secret);
        memcpy(w->cookie_secret,secret,32); w->secret_birth = now.mono_ms; w->has_secret = true;
    }
    w->has_challenge = false;
    nc_wipe(w->challenge_mac1,sizeof w->challenge_mac1);
    memset(&w->challenge_source,0,sizeof w->challenge_source);
cleanup:
    nc_wipe(secret,sizeof secret); nc_wipe(cookie,sizeof cookie); nc_wipe(src,sizeof src);
    return status;
}
nc_status nc_wg_cookie_consume(nc_wg *w, nc_span msg, nc_time now) {
    uint8_t cookie[16] = {0};
    nc_status status = NC_AUTH;
    uint32_t index = nc_load_le32(msg.data+4);
    bool known = w->hs.state && w->hs.local == index;
    for (size_t i = 0; i < 3; ++i) known |= w->slots[i].aead && w->slots[i].local == index;
    if (!known || !w->has_mac || w->last_mac_index != index) goto cleanup;
    nc_buf out = {cookie,sizeof cookie,0};
    NC_TRY(nc_cookie_open(w->c,w->remote_cookie_key,msg.data+8,NC_BYTES(w->last_mac1),(nc_span){msg.data+32,32},&out));
    nc_wipe(w->cookie,sizeof w->cookie);
    memcpy(w->cookie,cookie,16); w->cookie_birth = now.mono_ms; w->has_cookie = true;
cleanup:
    nc_wipe(cookie,sizeof cookie);
    return status;
}
