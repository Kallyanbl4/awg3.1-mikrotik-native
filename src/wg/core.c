/*
 * Copyright (c) 2021 Daniel Hope (www.floorsense.nz)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *  list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this
 *  list of conditions and the following disclaimer in the documentation and/or
 *  other materials provided with the distribution.
 *
 * 3. Neither the name of "Floorsense Ltd", "Agile Workspace Ltd" nor the names of
 *  its contributors may be used to endorse or promote products derived from this
 *   software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Author: Daniel Hope <daniel.hope@smartalock.com>
 * Adapted Noise/KDF paths; slot/replay/cookie behavior reconciled with pinned
 * AWG-Go (WireGuard LLC 2017-2025, MIT; see licenses/amneziawg-go.MIT.txt).
 */
#include "core.h"
#include <stdlib.h>
#include <string.h>
#ifdef NC_PIPELINE_PROFILE
#include "../linux/pipeline_profile.h"
#endif
#ifdef NC_TESTING
extern void *nc_test_wg_owner_calloc(size_t count, size_t size);
#define NC_WG_CALLOC nc_test_wg_owner_calloc
extern void nc_test_wg_replay_wipe(void *dst, size_t len);
#define NC_REPLAY_WIPE nc_test_wg_replay_wipe
#else
#define NC_WG_CALLOC calloc
#define NC_REPLAY_WIPE nc_wipe
#endif
static const uint8_t construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const uint8_t identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static void tx_clear(nc_wg *w);
nc_status nc_wg_new(nc_crypto *c, const uint8_t sk[32], const uint8_t pk[32],
                    const uint8_t psk[32], nc_wg **out) {
    nc_wg *w = NULL;
    nc_status status = NC_INVALID;
    if (!out) return status;
    *out = NULL;
    if (!c || !sk || !pk || !psk) return status;
    w = NC_WG_CALLOC(1, sizeof *w);
    if (!w) return NC_NOMEM;
    w->c = c; w->rx.owner = w;
    memcpy(w->sk, sk, 32); memcpy(w->remote_pk, pk, 32); memcpy(w->psk, psk, 32);
    NC_TRY(nc_x25519_public(c, sk, w->pk));
    NC_TRY(nc_x25519_shared(c, sk, pk, w->static_dh));
    NC_TRY(nc_hash(c, (nc_span){construction,37}, w->initial_chain));
    memcpy(w->initial_hash, w->initial_chain, 32);
    NC_TRY(nc_core_mix(c, w->initial_hash, (nc_span){identifier,34}));
    NC_TRY(nc_core_label(c, w->pk, "mac1----", w->own_mac_key));
    NC_TRY(nc_core_label(c, pk, "mac1----", w->remote_mac_key));
    NC_TRY(nc_core_label(c, w->pk, "cookie--", w->own_cookie_key));
    NC_TRY(nc_core_label(c, pk, "cookie--", w->remote_cookie_key));
    *out = w;
    return NC_OK;
cleanup:
    nc_wg_free(w);
    return status;
}
nc_status nc_wg_set_rx_workers(nc_wg *w, unsigned rx_workers) {
    if (!w || rx_workers > NC_RX_DECRYPT_MAX_WORKERS) return NC_INVALID;
    if (w->rx_workers == rx_workers) return NC_OK;
    if (nc_wg_keypairs(w)) return NC_INVALID;
    w->rx_workers = rx_workers;
    return NC_OK;
}
nc_status nc_wg_set_tx_workers(nc_wg *w, unsigned tx_workers) {
    if (!w || tx_workers > NC_TX_ENCRYPT_MAX_WORKERS) return NC_INVALID;
    if (w->tx_workers == tx_workers) return NC_OK;
    if (nc_wg_keypairs(w)) return NC_INVALID;
    w->tx_workers = tx_workers;
    return NC_OK;
}
void nc_wg_free(nc_wg *w) {
    if (!w) return;
    for (size_t i = 0; i < 3; ++i) {
        nc_rx_key_release(w->slots[i].rx_handle);
        nc_tx_key_release(w->slots[i].tx_handle);
        nc_aead_free(w->slots[i].aead);
    }
    nc_wipe(w, sizeof *w);
    free(w);
}
bool nc_wg_ready(const nc_wg *w) { return w && w->current && w->current->aead; }
static void rx_clear(nc_wg *w) {
    nc_wg_rx *r = &w->rx;
    nc_wipe(r->plain,r->len);
    NC_REPLAY_WIPE(&r->update,sizeof r->update);
    r->active = false; r->key = NULL; r->len = 0;
}
static nc_status new_index(nc_wg *w, uint32_t *index) {
    uint8_t bytes[4];
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        nc_status status = nc_random(w->c,bytes,4,false);
        if (status != NC_OK) return status;
        uint32_t n = nc_load_le32(bytes);
        /* Go deletes the old handshake index before generating its replacement;
         * only live transport indices remain reserved. Publication is staged. */
        bool used = false;
        for (size_t i = 0; i < 3; ++i) used |= w->slots[i].aead && w->slots[i].local == n;
        if (!used) { *index = n; return NC_OK; }
    }
    return NC_LIMIT;
}

/* wireguard_create/process_initiation_message: identical Noise/KDF ordering,
 * checked crypto calls, byte offsets instead of packed/lwIP structures. */
nc_status nc_core_init(nc_wg *w, nc_noise *h, uint8_t msg[148], nc_time now, bool consume) {
    uint8_t dh[32] = {0}, key[32] = {0}, identity[32] = {0}, stamp[12] = {0};
    nc_status status;
    memset(h,0,sizeof *h);
    memcpy(h->chain,w->initial_chain,32); memcpy(h->hash,w->initial_hash,32);
    NC_TRY(nc_core_mix(w->c,h->hash,(nc_span){consume ? w->pk : w->remote_pk,32}));
    if (!consume) {
        NC_TRY(nc_random(w->c,h->ephemeral,32,true));
        NC_TRY(nc_x25519_public(w->c,h->ephemeral,msg+8));
    } else memcpy(h->remote_ephemeral,msg+8,32);
    NC_TRY(nc_core_kdf(w->c,h->chain,(nc_span){msg+8,32},h->chain,NULL,NULL));
    NC_TRY(nc_core_mix(w->c,h->hash,(nc_span){msg+8,32}));
    NC_TRY(nc_x25519_shared(w->c,consume ? w->sk : h->ephemeral,consume ? msg+8 : w->remote_pk,dh));
    NC_TRY(nc_core_kdf(w->c,h->chain,NC_BYTES(dh),h->chain,key,NULL));
    if (consume) {
        NC_TRY(nc_core_aead(w->c,key,h->hash,(nc_span){msg+40,48},identity,32,true));
        if (!nc_equal(NC_BYTES(identity),NC_BYTES(w->remote_pk))) { status = NC_AUTH; goto cleanup; }
    } else NC_TRY(nc_core_aead(w->c,key,h->hash,NC_BYTES(w->pk),msg+40,48,false));
    NC_TRY(nc_core_mix(w->c,h->hash,(nc_span){msg+40,48}));
    NC_TRY(nc_core_kdf(w->c,h->chain,NC_BYTES(w->static_dh),h->chain,key,NULL));
    if (consume) {
        NC_TRY(nc_core_aead(w->c,key,h->hash,(nc_span){msg+88,28},stamp,12,true));
        if (memcmp(stamp,w->greatest_timestamp,12) <= 0) { status = NC_REPLAY; goto cleanup; }
        if (w->had_initiation && (now.mono_ms < w->last_initiation || now.mono_ms - w->last_initiation <= 20)) {
            status = NC_DROP; goto cleanup;
        }
        h->remote = nc_load_le32(msg+4);
        h->state = NC_RESPONSE;
    } else {
        NC_TRY(nc_core_timestamp(now,stamp));
        NC_TRY(nc_core_aead(w->c,key,h->hash,NC_BYTES(stamp),msg+88,28,false));
        NC_TRY(new_index(w,&h->local));
        nc_store_le32(msg+4,h->local);
        h->state = NC_INIT;
    }
    NC_TRY(nc_core_mix(w->c,h->hash,(nc_span){msg+88,28}));
    if (consume) {
        memcpy(w->greatest_timestamp,stamp,12);
        w->had_initiation = true; w->last_initiation = now.mono_ms;
    }
cleanup:
    nc_wipe(dh,sizeof dh); nc_wipe(key,sizeof key);
    nc_wipe(identity,sizeof identity); nc_wipe(stamp,sizeof stamp);
    return status;
}

/* wireguard_create/process_handshake_response, including psk2 and final hash. */
nc_status nc_core_response(nc_wg *w, nc_noise *h, uint8_t msg[92], bool consume) {
    uint8_t dh[32] = {0}, tau[32] = {0}, key[32] = {0};
    nc_status status = NC_AUTH;
    if (h->state != (consume ? NC_INIT : NC_RESPONSE)) goto cleanup;
    if (consume) {
        if (nc_load_le32(msg+8) != h->local) goto cleanup;
        h->remote = nc_load_le32(msg+4);
        memcpy(h->remote_ephemeral,msg+12,32);
    } else {
        NC_TRY(new_index(w,&h->local));
        nc_store_le32(msg+4,h->local); nc_store_le32(msg+8,h->remote);
        NC_TRY(nc_random(w->c,h->ephemeral,32,true));
        NC_TRY(nc_x25519_public(w->c,h->ephemeral,msg+12));
    }
    NC_TRY(nc_core_kdf(w->c,h->chain,(nc_span){msg+12,32},h->chain,NULL,NULL));
    NC_TRY(nc_core_mix(w->c,h->hash,(nc_span){msg+12,32}));
    NC_TRY(nc_x25519_shared(w->c,h->ephemeral,consume ? msg+12 : h->remote_ephemeral,dh));
    NC_TRY(nc_core_kdf(w->c,h->chain,NC_BYTES(dh),h->chain,NULL,NULL));
    NC_TRY(nc_x25519_shared(w->c,consume ? w->sk : h->ephemeral,consume ? msg+12 : w->remote_pk,dh));
    NC_TRY(nc_core_kdf(w->c,h->chain,NC_BYTES(dh),h->chain,NULL,NULL));
    NC_TRY(nc_core_kdf(w->c,h->chain,NC_BYTES(w->psk),h->chain,tau,key));
    NC_TRY(nc_core_mix(w->c,h->hash,NC_BYTES(tau)));
    NC_TRY(nc_core_aead(w->c,key,h->hash,consume ? (nc_span){msg+44,16} : (nc_span){NULL,0},
                        consume ? NULL : msg+44,consume ? 0 : 16,consume));
    NC_TRY(nc_core_mix(w->c,h->hash,(nc_span){msg+44,16}));
cleanup:
    nc_wipe(dh,sizeof dh); nc_wipe(tau,sizeof tau); nc_wipe(key,sizeof key);
    return status;
}

static void key_clear(nc_key *key) {
    if (!key) return;
    nc_rx_key_release(key->rx_handle);
    nc_tx_key_release(key->tx_handle);
    nc_aead_free(key->aead); nc_wipe(key,sizeof *key);
}
static nc_status session_stage(nc_wg *w, const nc_noise *h, bool initiator, nc_time now, nc_key **out) {
    uint8_t tx[32] = {0}, rx[32] = {0};
    nc_status status = NC_LIMIT;
    *out = NULL;
    nc_key *key = NULL;
    if (w->key_serial_seq == UINT64_MAX) goto cleanup;
    for (size_t i = 0; i < 3; ++i) if (!w->slots[i].aead) { key = &w->slots[i]; break; }
    if (!key) goto cleanup;
    NC_TRY(nc_core_kdf(w->c,h->chain,(nc_span){NULL,0},initiator ? tx : rx,initiator ? rx : tx,NULL));
    NC_TRY(nc_aead_new_pair(w->c,tx,rx,&key->aead));
    if (w->rx_workers) {
        status = nc_rx_key_new(w->c,rx,w->rx_workers,&key->rx_handle);
        if (status != NC_OK) { key_clear(key); goto cleanup; }
    }
    if (w->tx_workers) {
        status = nc_tx_key_new(w->c,tx,w->tx_workers,&key->tx_handle);
        if (status != NC_OK) { key_clear(key); goto cleanup; }
    }
    key->local = h->local; key->remote = h->remote; key->birth = now.mono_ms;
    key->send_counter = 0; nc_replay_reset(&key->replay);
    key->initiator = initiator;
    *out = key;
#ifdef NC_TESTING
    extern void nc_test_wg_stage_observe(const nc_wg *w);
    nc_test_wg_stage_observe(w);
#endif
cleanup:
    nc_wipe(tx,sizeof tx); nc_wipe(rx,sizeof rx);
    return status;
}
/* Pinned Go BeginSymmetricSession: at most two published pairs, one staging
 * pair. Failures never evict the established pair or change its counter. */
static void session_publish(nc_wg *w, nc_key *key, bool initiator) {
    rx_clear(w);
    key->serial = ++w->key_serial_seq;
    nc_key *old_previous = w->previous;
    if (initiator) {
        if (w->next) { w->previous = w->next; key_clear(w->current); }
        else w->previous = w->current;
        key_clear(old_previous);
        w->current = key; w->next = NULL;
    } else {
        key_clear(w->next); key_clear(old_previous);
        w->next = key; w->previous = NULL;
    }
    nc_wipe(&w->hs,sizeof w->hs);
}

nc_status nc_wg_handshake(nc_wg *w, nc_kind k, uint32_t type, nc_time now, nc_buf *out) {
    if (!out) return NC_INVALID;
    out->len = 0;
    size_t len = k == NC_INIT ? 148 : k == NC_RESPONSE ? 92 : k == NC_COOKIE ? 64 : 0;
    if (!w || !len || !out->data) return NC_INVALID;
    if (out->cap < len) return NC_LIMIT;
    if (w->tx.active) return NC_AGAIN;
    if (k==NC_RESPONSE) {
        nc_wg_tx_ticket ticket;
        nc_status status=nc_wg_prepare_response(w,type,now,out,&ticket);
        if (status==NC_OK) status=nc_wg_commit_response(w,ticket);
        /* Legacy direct API keeps its original immediate Go role semantics. */
        if (status==NC_OK) { key_clear(w->previous); w->previous=NULL; }
        if (status!=NC_OK) { nc_wg_discard_response(w,ticket); out->len=0; }
        return status;
    }
    uint8_t msg[148] = {0}; nc_noise h = w->hs;
    nc_key *staged = NULL;
    nc_status status;
    nc_store_le32(msg,type);
    if (k == NC_COOKIE) NC_TRY(nc_wg_cookie_reply(w,type,now,msg));
    else {
        if (k == NC_INIT) NC_TRY(nc_core_init(w,&h,msg,now,false));
        else {
            NC_TRY(nc_core_response(w,&h,msg,false));
            NC_TRY(session_stage(w,&h,false,now,&staged));
        }
        NC_TRY(nc_wg_macs(w,msg,len,now));
        if (staged) { session_publish(w,staged,false); staged = NULL; }
        else { nc_wipe(&w->hs,sizeof w->hs); w->hs = h; }
    }
    memcpy(out->data,msg,len); out->len = len;
cleanup:
    key_clear(staged); nc_wipe(msg,sizeof msg); nc_wipe(&h,sizeof h);
    return status;
}
nc_status nc_wg_receive_handshake(nc_wg *w, nc_kind k, nc_span msg, nc_endpoint src,
                                nc_time now, bool disable, bool load) {
    if (!w) return NC_INVALID;
    if (w->tx.active) return NC_AGAIN;
    rx_clear(w);
    size_t len = k == NC_INIT ? 148 : k == NC_RESPONSE ? 92 : k == NC_COOKIE ? 64 : 0;
    if (!msg.data || !len || msg.len != len) return NC_INVALID;
    if (k == NC_COOKIE) return nc_wg_cookie_consume(w,msg,now);
    nc_status status = nc_wg_check_macs(w,msg,src,now,disable,load);
    if (status != NC_OK) return status;
    nc_noise h = w->hs; nc_key *staged = NULL;
    uint8_t bytes[148]; memcpy(bytes,msg.data,len);
    if (k == NC_INIT) {
        NC_TRY(nc_core_init(w,&h,bytes,now,true));
        nc_wipe(&w->hs,sizeof w->hs); w->hs = h;
    } else {
        NC_TRY(nc_core_response(w,&h,bytes,true));
        NC_TRY(session_stage(w,&h,true,now,&staged));
        session_publish(w,staged,true); staged = NULL;
    }
cleanup:
    key_clear(staged); nc_wipe(&h,sizeof h); nc_wipe(bytes,sizeof bytes);
    return status;
}
nc_status nc_wg_seal(nc_wg *w, uint32_t type, nc_span in, nc_time now, uint64_t reject, nc_buf *out) {
    if (!out) return NC_INVALID;
    out->len = 0;
    if (!w || (!in.data && in.len) || !out->data) return NC_INVALID;
    if (!nc_wg_ready(w)) return NC_AGAIN;
    nc_key *key = w->current;
    if (now.mono_ms < key->birth || now.mono_ms-key->birth >= reject || key->send_counter >= NC_WG_LIMIT) return NC_LIMIT;
    size_t needed;
    if (in.len > NC_WG_PLAIN_MAX || !nc_add_size(in.len,32,&needed) || out->cap < needed) return NC_LIMIT;
    uint64_t counter = key->send_counter++;
    uint8_t nonce[12] = {0}; nc_store_le64(nonce+4,counter);
    nc_buf cipher = {out->data+16,out->cap-16,0};
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_TRANSPORT_ENCRYPT);
#endif
    nc_status status = nc_aead_seal(key->aead,nonce,(nc_span){NULL,0},in,&cipher);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    if (status == NC_OK) {
        nc_store_le32(out->data,type); nc_store_le32(out->data+4,key->remote);
        nc_store_le64(out->data+8,counter); out->len = cipher.len+16;
    }
    return status;
}
nc_status nc_wg_tx_prepare(nc_wg *w, uint32_t type, size_t plain_len,
                           nc_time now, uint64_t reject, uint8_t header_out[16],
                           nc_tx_key_handle **key_out, uint64_t *counter_out) {
    if (key_out) *key_out = NULL;
    if (counter_out) *counter_out = 0;
    if (!w || !header_out || !key_out || !counter_out) return NC_INVALID;
    if (!nc_wg_ready(w) || !w->current->tx_handle) return NC_AGAIN;
    nc_key *key = w->current;
    if (now.mono_ms < key->birth || now.mono_ms - key->birth >= reject ||
        key->send_counter >= NC_WG_LIMIT) return NC_LIMIT;
    if (plain_len > NC_WG_PLAIN_MAX) return NC_LIMIT;
    uint64_t counter = key->send_counter++;
    nc_store_le32(header_out, type);
    nc_store_le32(header_out + 4, key->remote);
    nc_store_le64(header_out + 8, counter);
    nc_tx_key_retain(key->tx_handle);
    *key_out = key->tx_handle;
    *counter_out = counter;
    return NC_OK;
}
static bool open_addressable(nc_span span) {
    return span.len <= UINTPTR_MAX-(uintptr_t)span.data;
}
static bool open_overlaps(nc_span a,nc_span b) {
    uintptr_t x=(uintptr_t)a.data,y=(uintptr_t)b.data;
    return a.len && b.len && (x<=y ? y-x<a.len : x-y<b.len);
}
static nc_status open_common(nc_wg *w,nc_span header,nc_span cipher_tag,nc_time now,
                              uint64_t reject,nc_buf *out,nc_wg_ticket *t,nc_status status) {
    /* Validate addresses/aliases before rx_clear or output reset can destroy
     * an input span. Do not read any packet bytes until all checks pass, but
     * every attempted open still invalidates the previous receive. */
    if (!w || !out || !t) status=NC_INVALID;
    if (status==NC_OK) {
        if (!header.data || !cipher_tag.data) status=NC_INVALID;
        else if (!open_addressable(header) || !open_addressable(cipher_tag)) status=NC_LIMIT;
        else if (header.len!=16 || cipher_tag.len<16) status=NC_INVALID;
    }
    if (status==NC_OK) {
        const nc_span mutable[]={{(const uint8_t *)w,sizeof *w},
            {(const uint8_t *)out,sizeof *out},{(const uint8_t *)t,sizeof *t}};
        for (size_t i=0;i<sizeof mutable/sizeof *mutable;++i)
            if (open_overlaps(header,mutable[i]) || open_overlaps(cipher_tag,mutable[i])) status=NC_INVALID;
    }
    if (w) rx_clear(w);
    if (out) *out=(nc_buf){0};
    if (t) *t=(nc_wg_ticket){0};
    if (status!=NC_OK) return status;
    if (w->rx.generation == UINT64_MAX) return NC_LIMIT;
    if (cipher_tag.len-16 > NC_WG_PLAIN_MAX) return NC_LIMIT;
    uint32_t index = nc_load_le32(header.data+4);
    nc_key *key = NULL;
    nc_key *roles[]={w->current,w->previous,w->next};
    for (size_t i = 0; i < 3; ++i)
        if (roles[i] && roles[i]->aead && roles[i]->local == index) { key = roles[i]; break; }
    if (!key) return NC_AUTH;
    if (now.mono_ms < key->birth || now.mono_ms-key->birth >= reject) return NC_LIMIT;
    uint64_t counter = nc_load_le64(header.data+8);
    if (counter >= NC_WG_LIMIT) return NC_LIMIT;
    uint8_t nonce[12] = {0}; nc_store_le64(nonce+4,counter);
    nc_buf plain = {w->rx.plain,sizeof w->rx.plain,0};
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_profile *profile=nc_pipeline_current();
    nc_pipeline_token token=nc_pipeline_enter(profile,NC_PIPELINE_TRANSPORT_DECRYPT);
#endif
    status = nc_aead_open(key->aead,nonce,(nc_span){NULL,0},cipher_tag,&plain);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(profile,token);
#endif
    if (status != NC_OK) return status;
    w->rx.len = plain.len;
    if (!nc_replay_prepare(&key->replay,counter,NC_WG_LIMIT,&w->rx.update)) { rx_clear(w); return NC_REPLAY; }
    ++w->rx.generation;
    w->rx.key = key; w->rx.active = true;
    *out = plain; *t = (nc_wg_ticket){&w->rx,w->rx.generation};
    return NC_OK;
}
nc_status nc_wg_open_split(nc_wg *w,nc_span header,nc_span cipher_tag,nc_time now,
                            uint64_t reject,nc_buf *out,nc_wg_ticket *t) {
    return open_common(w,header,cipher_tag,now,reject,out,t,NC_OK);
}
nc_status nc_wg_open(nc_wg *w,nc_span msg,nc_time now,uint64_t reject,nc_buf *out,nc_wg_ticket *t) {
    nc_span header={0},cipher_tag={0}; nc_status status=NC_OK;
    /* Preserve the public length-only LIMIT refusal before reading bytes or
     * forming a suffix. Invalid input must still replace previous RX once. */
    if (!msg.data || msg.len<32) status=NC_INVALID;
    else if (msg.len-32>NC_WG_PLAIN_MAX || !open_addressable(msg)) status=NC_LIMIT;
    else {
        header=(nc_span){msg.data,16};
        cipher_tag=(nc_span){msg.data+16,msg.len-16};
    }
    return open_common(w,header,cipher_tag,now,reject,out,t,status);
}
static bool ticket_valid(nc_wg *w, nc_wg_ticket t) {
    return w && t.state == &w->rx && w->rx.owner == w && w->rx.active &&
           t.generation == w->rx.generation && w->rx.key && w->rx.key->aead;
}
static nc_status accept_common(nc_wg *w,nc_wg_ticket t,nc_buf *out,size_t n,bool copy) {
    if (copy) {
        if (!out) return NC_INVALID;
        nc_span descriptor={(const uint8_t *)out,sizeof *out};
        nc_span owner={(const uint8_t *)w,w ? sizeof *w : 0};
        /* Do not reset an output descriptor inside the owner: even len=0
         * could corrupt key/replay state or this live receive transaction. */
        if (!open_addressable(descriptor)) return NC_LIMIT;
        if (open_overlaps(descriptor,owner)) return NC_INVALID;
        out->len=0;
    }
    if (!ticket_valid(w,t)) return NC_INVALID;
    if (copy) {
        if ((!out->data && out->cap) || n>w->rx.len) return NC_INVALID;
        if (n>out->cap) return NC_LIMIT;
        nc_span destination={out->data,out->cap};
        if (!open_addressable(destination)) return NC_LIMIT;
        if (open_overlaps(destination,(nc_span){(const uint8_t *)w,sizeof *w}) ||
            open_overlaps(destination,(nc_span){(const uint8_t *)out,sizeof *out})) return NC_INVALID;
    }
#ifdef NC_TESTING
    extern bool nc_test_wg_accept_refuse(void);
    if (nc_test_wg_accept_refuse()) return NC_INVALID;
#endif
    nc_key *key = w->rx.key;
    /* Ticket validation above guarantees prepare's unchanged single-owner state;
     * replay commit is infallible and precedes any key-role publication. */
    nc_replay_commit(&key->replay,&w->rx.update);
    if (key == w->next) {
        key_clear(w->previous); w->previous = w->current;
        w->current = w->next; w->next = NULL;
    }
    if (copy && n) memcpy(out->data,w->rx.plain,n);
    rx_clear(w);
    if (copy) out->len=n;
    return NC_OK;
}
nc_status nc_wg_accept(nc_wg *w,nc_wg_ticket t) {
    return accept_common(w,t,NULL,0,false);
}
nc_status nc_wg_accept_copy(nc_wg *w,nc_wg_ticket t,nc_buf *out,size_t n) {
    return accept_common(w,t,out,n,true);
}
void nc_wg_discard(nc_wg *w, nc_wg_ticket t) { if (ticket_valid(w,t)) rx_clear(w); }
uint64_t nc_wg_key_birth(const nc_wg *w) { return nc_wg_ready(w) ? w->current->birth : 0; }
uint64_t nc_wg_tx_counter(const nc_wg *w) { return nc_wg_ready(w) ? w->current->send_counter : 0; }
bool nc_wg_sendable(const nc_wg *w,nc_time now,uint64_t reject) {
    return nc_wg_ready(w) && now.mono_ms>=w->current->birth && now.mono_ms-w->current->birth<reject && w->current->send_counter<NC_WG_LIMIT;
}
uint64_t nc_wg_deadline(const nc_wg *w,uint64_t reject) {
    uint64_t next=UINT64_MAX;
    if (w) for (size_t i=0;i<3;++i) if (w->slots[i].aead) {
        uint64_t birth=w->slots[i].birth;
        uint64_t deadline=birth>=UINT64_MAX-1 || reject>=UINT64_MAX-1-birth ? UINT64_MAX-1 : birth+reject;
        if (deadline<next) next=deadline;
    }
    return next;
}
void nc_wg_expire(nc_wg *w, nc_time now, uint64_t reject) {
    if (!w) return;
    rx_clear(w);
    if (w->tx.active && (now.mono_ms<w->tx.key->birth || now.mono_ms-w->tx.key->birth>=reject)) tx_clear(w);
    nc_key **roles[] = {&w->current,&w->previous,&w->next};
    for (size_t i = 0; i < 3; ++i) {
        nc_key *key = *roles[i];
        if (key && (now.mono_ms < key->birth || now.mono_ms-key->birth >= reject)) {
            key_clear(key); *roles[i] = NULL;
        }
    }
}
nc_status nc_wg_prepare_response(nc_wg *w,uint32_t type,nc_time now,nc_buf *out,nc_wg_tx_ticket *ticket) {
    if (out) out->len=0;
    if (ticket) *ticket=(nc_wg_tx_ticket){0};
    if (!w || !out || !ticket || !out->data) return NC_INVALID;
    if (out->cap<92) return NC_LIMIT;
    if (w->tx.active) return NC_AGAIN;
    if (w->tx.generation==UINT64_MAX) return NC_LIMIT;
    uint8_t msg[92]={0},old_mac[16];
    memcpy(old_mac,w->last_mac1,16); uint32_t old_index=w->last_mac_index; bool old_has=w->has_mac;
    nc_noise hs=w->hs; nc_key *staged=NULL; nc_status status;
    nc_store_le32(msg,type);
    NC_TRY(nc_core_response(w,&hs,msg,false));
    NC_TRY(session_stage(w,&hs,false,now,&staged));
    NC_TRY(nc_wg_macs(w,msg,sizeof msg,now));
    w->tx.key=staged; staged=NULL; w->tx.hs=hs;
    memcpy(w->tx.mac1,w->last_mac1,16); w->tx.index=w->last_mac_index;
    ++w->tx.generation; w->tx.active=true;
    memcpy(out->data,msg,sizeof msg); out->len=sizeof msg;
    *ticket=(nc_wg_tx_ticket){w,w->tx.generation};
cleanup:
    /* MAC binding belongs to the emission transaction too, not its prepare. */
    memcpy(w->last_mac1,old_mac,16); w->last_mac_index=old_index; w->has_mac=old_has;
    key_clear(staged); nc_wipe(msg,sizeof msg); nc_wipe(old_mac,sizeof old_mac); nc_wipe(&hs,sizeof hs);
    return status;
}
static bool tx_valid(const nc_wg *w,nc_wg_tx_ticket t) {
    return w && t.owner==w && w->tx.active && t.generation==w->tx.generation && w->tx.key && w->tx.key->aead;
}
static void tx_clear(nc_wg *w) {
    uint64_t generation=w->tx.generation;
    key_clear(w->tx.key); nc_wipe(&w->tx,sizeof w->tx); w->tx.generation=generation;
}
nc_status nc_wg_commit_response(nc_wg *w,nc_wg_tx_ticket t) {
    if (!tx_valid(w,t)) return NC_INVALID;
    memcpy(w->last_mac1,w->tx.mac1,16); w->last_mac_index=w->tx.index; w->has_mac=true;
    nc_key *key=w->tx.key; w->tx.key=NULL;
    key->serial = ++w->key_serial_seq;
    rx_clear(w); key_clear(w->next); w->next=key;
    nc_wipe(&w->hs,sizeof w->hs); tx_clear(w); return NC_OK;
}
void nc_wg_discard_response(nc_wg *w,nc_wg_tx_ticket t) { if (tx_valid(w,t)) tx_clear(w); }
size_t nc_wg_keypairs(const nc_wg *w) {
    size_t n=0; if (w) for (size_t i=0;i<3;++i) n+=w->slots[i].aead!=NULL; return n;
}
bool nc_wg_initiator(const nc_wg *w) { return nc_wg_ready(w) && w->current->initiator; }
bool nc_wg_confirms(const nc_wg *w,nc_wg_ticket t) {
    return w && t.state==&w->rx && w->rx.owner==w && w->rx.active && t.generation==w->rx.generation && w->rx.key && w->rx.key->aead && w->rx.key==w->next;
}
void nc_wg_abort_handshake(nc_wg *w) {
    if (!w) return;
    tx_clear(w); rx_clear(w); nc_wipe(&w->hs,sizeof w->hs);
    nc_wipe(w->last_mac1,sizeof w->last_mac1); w->has_mac=false; w->last_mac_index=0;
    nc_wg_discard_challenge(w);
}
void nc_wg_discard_challenge(nc_wg *w) {
    if (!w) return;
    nc_wipe(w->challenge_mac1,sizeof w->challenge_mac1); w->has_challenge=false; w->challenge_index=0;
    nc_wipe(&w->challenge_source,sizeof w->challenge_source);
}
