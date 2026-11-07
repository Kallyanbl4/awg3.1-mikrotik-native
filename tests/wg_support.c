#ifndef NC_TESTING
#error "fixture importer is test-only"
#endif
#include "support.h"
#include "crypto_faults.h"
#include "../src/wg/core.h"
#include "fixtures.h"
#include <string.h>
#include <stdlib.h>
static bool replay_observe;
static nc_test_replay_ops replay_ops;
void nc_test_wg_replay_observe(bool enabled) {
    replay_observe=enabled; replay_ops=(nc_test_replay_ops){0};
}
nc_test_replay_ops nc_test_wg_replay_operations(void) { return replay_ops; }
void nc_test_wg_replay_copy(void *dst, const void *src, size_t len) {
    if (replay_observe) {
        ++replay_ops.copies;
        if (len>replay_ops.max_copy) replay_ops.max_copy=len;
    }
    memcpy(dst,src,len);
}
void nc_test_wg_replay_wipe(void *dst, size_t len) {
    if (replay_observe) {
        ++replay_ops.wipes;
        if (len>replay_ops.max_wipe) replay_ops.max_wipe=len;
    }
    nc_wipe(dst,len);
}
static bool owner_fault;
static bool accept_fault;
void nc_test_wg_accept_fault(bool fail) { accept_fault=fail; }
bool nc_test_wg_accept_refuse(void) { bool fail=accept_fault; accept_fault=false; return fail; }
extern bool nc_test_owner_refuse(void);
void nc_test_wg_owner_fault(bool fail) { owner_fault=fail; }
void *nc_test_wg_owner_calloc(size_t count, size_t size) {
    if (owner_fault) { owner_fault=false; return NULL; }
    if (nc_test_owner_refuse()) return NULL;
    return calloc(count,size);
}
const nc_endpoint nc_test_source = {{198,51,100,7},12345};
size_t nc_test_wg_peak_slots;
void nc_test_wg_stage_observe(const nc_wg *w) {
    size_t n = nc_test_wg_keypairs(w);
    NC_ASSERT(n <= 3);
    if (n > nc_test_wg_peak_slots) nc_test_wg_peak_slots = n;
}

void nc_test_wg_fixture(nc_crypto *c, bool zero, bool responder, nc_wg_fixture *f) {
    memset(f, 0, sizeof *f);
    memcpy(f->sk, responder ? nc_fixture_noise_psk_input_sk_b.data : nc_fixture_noise_psk_input_sk_a.data,32);
    NC_ASSERT(nc_x25519_public(c, responder ? nc_fixture_noise_psk_input_sk_a.data : nc_fixture_noise_psk_input_sk_b.data, f->server_pk) == NC_OK);
    if (!zero) memcpy(f->psk,nc_fixture_noise_psk_input_q.data,32);
    memcpy(f->ephemeral, responder ? nc_fixture_noise_psk_input_ephemeral_b.data : nc_fixture_noise_psk_input_ephemeral_a.data,32);
    f->local_index = responder ? nc_fixture_noise_psk_input_index_b : nc_fixture_noise_psk_input_index_a;
    f->remote_index = responder ? nc_fixture_noise_psk_input_index_a : nc_fixture_noise_psk_input_index_b;
    f->now = (nc_time){1000,nc_fixture_noise_psk_input_unix_sec,nc_fixture_noise_psk_input_unix_nsec};
    f->initiation = nc_fixture_noise_psk_expected_initiation;
    f->response = zero ? nc_fixture_noise_zero_psk_expected_response : nc_fixture_noise_psk_expected_response;
    /* Expected keys deliberately NOT imported into the handshake loader. */
}
nc_status nc_test_wg_load(nc_wg *w, const nc_wg_fixture *f) {
    if (!w || !f || !nc_equal((nc_span){w->sk,32},(nc_span){f->sk,32}) ||
        !nc_equal((nc_span){w->remote_pk,32},(nc_span){f->server_pk,32}) ||
        !nc_equal((nc_span){w->psk,32},(nc_span){f->psk,32})) return NC_INVALID;
    /* Borrowed tape persists across the one call; input order matches the oracle. */
    static uint8_t tape[36];
    if (w->hs.state == NC_RESPONSE) {
        nc_store_le32(tape,f->local_index); memcpy(tape+4,f->ephemeral,32);
    } else {
        memcpy(tape,f->ephemeral,32); nc_store_le32(tape+32,f->local_index);
    }
    return nc_test_crypto_random(w->c,(nc_span){tape,sizeof tape});
}
size_t nc_test_wg_keypairs(const nc_wg *w) {
    size_t n = 0;
    for (size_t i = 0; i < 3; ++i) n += w->slots[i].aead != NULL;
    return n;
}
void nc_test_wg_establish(nc_wg *a, nc_wg *b, nc_time now) {
    uint8_t bytes[148]; nc_buf out = {bytes,sizeof bytes,0};
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,0xa1b2c3d4,now,&out) == NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,out.len},nc_test_source,now,false,false) == NC_OK);
    NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,0xf1234567,now,&out) == NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,out.len},nc_test_source,now,false,false) == NC_OK);
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){NULL,0},now,180000,&out) == NC_OK);
    nc_buf plain; nc_wg_ticket ticket;
    NC_ASSERT(nc_wg_open(b,(nc_span){bytes,out.len},now,180000,&plain,&ticket) == NC_OK);
    NC_ASSERT(nc_wg_accept(b,ticket) == NC_OK);
}
