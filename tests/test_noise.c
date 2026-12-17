#include "support.h"
#include "nc/codec.h"
#include "crypto_faults.h"
#include "nc/wg.h"
#include "../src/wg/core.h"
#include "fixtures.h"
#include <stdio.h>
#include <string.h>

static nc_wg *fixture_wg(nc_crypto *c, bool zero, bool responder, nc_wg_fixture *f) {
    nc_test_wg_fixture(c,zero,responder,f);
    nc_wg *w = NULL;
    NC_ASSERT(nc_wg_new(c,f->sk,f->server_pk,f->psk,&w) == NC_OK);
    return w;
}
static void want(nc_span got, nc_span expected) {
    NC_ASSERT(nc_equal(got,expected));
}
static void transcript(const char *name, unsigned zero, nc_span bytes) {
    printf("C_NOISE_%s_%u=",name,zero);
    for (size_t i = 0; i < bytes.len; ++i) printf("%02x",bytes.data[i]);
    puts("");
}

/* Breaks on protocol label/KDF/PSK/direction/H/MAC/timestamp changes. */
static void noise_known_answers(void) {
    for (unsigned zero = 0; zero < 2; ++zero) {
        nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
        nc_wg_fixture fa, fb;
        nc_wg *a = fixture_wg(c,zero,false,&fa), *b = fixture_wg(c,zero,true,&fb);
        uint8_t bytes[148]; nc_buf out = {bytes,sizeof bytes,0};
        NC_ASSERT(nc_test_wg_load(a,&fa) == NC_OK);
        NC_ASSERT(nc_wg_handshake(a,NC_INIT,nc_fixture_noise_psk_input_h_a,fa.now,&out) == NC_OK);
        want((nc_span){bytes,out.len},fa.initiation);
        transcript("INIT",zero,(nc_span){bytes,out.len});
        want(NC_BYTES(a->hs.hash),nc_fixture_noise_psk_expected_init_hash);
        want(NC_BYTES(a->hs.chain),nc_fixture_noise_psk_expected_init_chain);
        NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,out.len},nc_test_source,fa.now,false,false) == NC_OK);
        want(NC_BYTES(b->hs.hash),nc_fixture_noise_psk_expected_init_hash);
        want(NC_BYTES(b->hs.chain),nc_fixture_noise_psk_expected_init_chain);
        want(NC_BYTES(b->greatest_timestamp),nc_fixture_noise_psk_expected_timestamp);
        NC_ASSERT(nc_test_wg_load(b,&fb) == NC_OK);
        NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,nc_fixture_noise_psk_input_h_b,fb.now,&out) == NC_OK);
        want((nc_span){bytes,out.len},fa.response);
        NC_ASSERT(!nc_wg_ready(b));
        nc_noise probe = a->hs;
        NC_ASSERT(nc_core_response(a,&probe,bytes,true) == NC_OK);
        want(NC_BYTES(probe.hash),zero ? nc_fixture_noise_zero_psk_expected_response_hash : nc_fixture_noise_psk_expected_response_hash);
        want(NC_BYTES(probe.chain),zero ? nc_fixture_noise_zero_psk_expected_response_chain : nc_fixture_noise_psk_expected_response_chain);
        uint8_t tx[32],rx[32];
        NC_ASSERT(nc_core_kdf(c,probe.chain,(nc_span){NULL,0},tx,rx,NULL) == NC_OK);
        want(NC_BYTES(tx),zero ? nc_fixture_noise_zero_psk_expected_tx : nc_fixture_noise_psk_expected_tx);
        want(NC_BYTES(rx),zero ? nc_fixture_noise_zero_psk_expected_rx : nc_fixture_noise_psk_expected_rx);
        nc_wipe(&probe,sizeof probe); nc_wipe(tx,sizeof tx); nc_wipe(rx,sizeof rx);
        /* Receive the independent Go wire response, not the C response copy. */
        NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,fa.response,nc_test_source,fa.now,false,false) == NC_OK);
        transcript("RESPONSE",zero,fa.response);
        NC_ASSERT(nc_wg_ready(a) && nc_wg_key_birth(a) == fa.now.mono_ms);
        NC_ASSERT(nc_wg_seal(a,0xdeadbeef,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_OK);
        want((nc_span){bytes+16,out.len-16},zero ? nc_fixture_noise_zero_psk_expected_cipher_tx : nc_fixture_noise_psk_expected_cipher_tx);
        transcript("TX",zero,(nc_span){bytes,out.len});
        nc_buf plain; nc_wg_ticket t;
        NC_ASSERT(nc_wg_open(b,(nc_span){bytes,out.len},fa.now,180000,&plain,&t) == NC_OK);
        want((nc_span){plain.data,plain.len},nc_fixture_noise_psk_input_plain);
        NC_ASSERT(!nc_wg_ready(b));
        NC_ASSERT(nc_wg_accept(b,t) == NC_OK && nc_wg_ready(b));
        NC_ASSERT(nc_wg_seal(b,4,nc_fixture_noise_psk_input_plain,fb.now,180000,&out) == NC_OK);
        want((nc_span){bytes+16,out.len-16},zero ? nc_fixture_noise_zero_psk_expected_cipher_rx : nc_fixture_noise_psk_expected_cipher_rx);
        transcript("RX",zero,(nc_span){bytes,out.len});
        NC_ASSERT(nc_wg_open(a,(nc_span){bytes,out.len},fa.now,180000,&plain,&t) == NC_OK);
        NC_ASSERT(nc_wg_accept(a,t) == NC_OK);
        nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
        NC_ASSERT(nc_test_crypto_live() == 0);
    }
}

static void repair_mac(nc_wg *receiver, uint8_t *msg, size_t len) {
    NC_ASSERT(nc_mac128(receiver->c,NC_BYTES(receiver->own_mac_key),(nc_span){msg,len-32},msg+len-32) == NC_OK);
}
/* Breaks on accepting unauthenticated, misaddressed, replayed Noise. */
static void handshake_rejections(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb;
    nc_wg *a = fixture_wg(c,false,false,&fa), *b = fixture_wg(c,false,true,&fb);
    uint8_t bytes[148], bad[148]; nc_buf out = {bytes,sizeof bytes,0};
    NC_ASSERT(nc_test_wg_load(a,&fa) == NC_OK);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,0xa1b2c3d4,fa.now,&out) == NC_OK);
    memcpy(bad,bytes,148); bad[0] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(bad),nc_test_source,fa.now,true,true) == NC_AUTH);
    memcpy(bad,bytes,148); memset(bad+8,0,32); repair_mac(b,bad,148);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(bad),nc_test_source,fa.now,true,false) == NC_CRYPTO);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(bytes),nc_test_source,fa.now,true,true) == NC_OK);
    nc_time later = fa.now; later.mono_ms += 1000;
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(bytes),nc_test_source,later,false,false) == NC_REPLAY);
    NC_ASSERT(nc_test_wg_load(b,&fb) == NC_OK);
    NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,0xf1234567,fb.now,&out) == NC_OK);
    memcpy(bad,bytes,92); bad[8] ^= 1; repair_mac(a,bad,92);
    NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bad,92},nc_test_source,fa.now,false,false) == NC_AUTH);
    a->psk[0] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,92},nc_test_source,fa.now,false,false) == NC_AUTH);
    a->psk[0] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,92},nc_test_source,fa.now,false,false) == NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,92},nc_test_source,fa.now,false,false) == NC_AUTH);
    uint8_t zero[32] = {0}; nc_wg *invalid = (nc_wg *)1;
    NC_ASSERT(nc_wg_new(c,fa.sk,zero,fa.psk,&invalid) == NC_CRYPTO && !invalid);
    nc_wg_free(a); nc_wg_free(b);
    /* A different synthetic static identity is not the configured peer. */
    fa.sk[0] ^= 16;
    NC_ASSERT(nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&a) == NC_OK);
    b = fixture_wg(c,false,true,&fb);
    NC_ASSERT(nc_test_crypto_random(c,(nc_span){NULL,0}) == NC_OK);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,fa.now,&out) == NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(bytes),nc_test_source,fa.now,false,false) == NC_AUTH);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

/* Breaks on committing replay/promotion before validated IP, stale-ticket ABA. */
static nc_status split_open(nc_wg *w,nc_span msg,nc_time now,uint64_t reject,nc_buf *out,nc_wg_ticket *t) {
    nc_span header={msg.data,msg.len<16 ? msg.len : 16},cipher={0};
    if (msg.data && msg.len>=16) cipher=(nc_span){msg.data+16,msg.len-16};
    return nc_wg_open_split(w,header,cipher,now,reject,out,t);
}
static void receive_transaction(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb;
    nc_wg *a = fixture_wg(c,false,false,&fa), *b = fixture_wg(c,false,true,&fb);
    nc_test_wg_establish(a,b,fa.now);
    uint8_t bytes[148],bad[148]; nc_buf out = {bytes,sizeof bytes,0}, plain;
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_OK);
    nc_span packet = {bytes,out.len};
    memcpy(bad,bytes,out.len); bad[out.len-1] ^= 1;
    nc_wg_ticket t,stale;
    NC_ASSERT(split_open(b,(nc_span){bad,out.len},fa.now,180000,&plain,&t) == NC_AUTH && !plain.len && !t.state);
    NC_ASSERT(split_open(b,packet,fa.now,180000,&plain,&t) == NC_OK);
    stale = t;
    NC_ASSERT(nc_wg_accept(a,t) == NC_INVALID);
    nc_wg_discard(a,t);
    want((nc_span){plain.data,plain.len},nc_fixture_noise_psk_input_plain);
    uint8_t *borrowed = plain.data;
    nc_wg_discard(b,t);
    NC_ASSERT(!memcmp(borrowed,(uint8_t[4]){0},4));
    NC_ASSERT(nc_wg_accept(b,t) == NC_INVALID);
    NC_ASSERT(split_open(b,packet,fa.now,180000,&plain,&t) == NC_OK);
    NC_ASSERT(t.state == stale.state && t.generation != stale.generation);
    NC_ASSERT(nc_wg_accept(b,stale) == NC_INVALID);
    nc_wg_discard(b,stale);
    NC_ASSERT(nc_wg_accept(b,t) == NC_OK);
    NC_ASSERT(nc_wg_accept(b,t) == NC_INVALID);
    NC_ASSERT(split_open(b,packet,fa.now,180000,&plain,&t) == NC_REPLAY && !plain.len);
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_OK);
    packet.len = out.len;
    NC_ASSERT(split_open(b,packet,fa.now,180000,&plain,&stale) == NC_OK);
    NC_ASSERT(split_open(b,(nc_span){NULL,0},fa.now,180000,&plain,&t) == NC_INVALID);
    NC_ASSERT(nc_wg_accept(b,stale) == NC_INVALID);
    b->rx.generation = UINT64_MAX;
    NC_ASSERT(split_open(b,packet,fa.now,180000,&plain,&t) == NC_LIMIT && b->rx.generation == UINT64_MAX);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

static void timestamp_boundaries(void) {
    const nc_span expected[] = {nc_fixture_noise_timestamps_expected_stamps_0,
        nc_fixture_noise_timestamps_expected_stamps_1,nc_fixture_noise_timestamps_expected_stamps_2,nc_fixture_noise_timestamps_expected_stamps_3};
    uint8_t stamp[12];
    for (size_t i = 0; i < 4; ++i) {
        NC_ASSERT(nc_core_timestamp((nc_time){0,1700000000,(uint32_t)nc_fixture_noise_timestamps_input_nsec[i]},stamp) == NC_OK);
        want(NC_BYTES(stamp),expected[i]);
    }
    NC_ASSERT(nc_core_timestamp((nc_time){0,UINT64_MAX,0},stamp) == NC_INVALID);
    NC_ASSERT(nc_core_timestamp((nc_time){0,0,1000000000},stamp) == NC_INVALID);
}

/* Standard WG types/zero PSK; failed or discarded next-key RX must retain the
 * current session, while previous-key traffic remains usable until expiry. */
static void ordinary_wg_and_next_transaction(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb;
    nc_wg *a = fixture_wg(c,true,false,&fa), *b = fixture_wg(c,true,true,&fb);
    uint8_t bytes[148],old[64],bad[64]; nc_buf out = {bytes,sizeof bytes,0},plain;
    nc_wg_ticket t;
    nc_time now = fa.now;
    for (unsigned round = 0; round < 2; ++round) {
        nc_key *old_b = b->current;
        NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&out) == NC_OK && nc_load_le32(bytes) == 1);
        NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,out.len},nc_test_source,now,false,false) == NC_OK);
        NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,2,now,&out) == NC_OK && nc_load_le32(bytes) == 2);
        NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,out.len},nc_test_source,now,false,false) == NC_OK);
        NC_ASSERT(b->current == old_b && b->next && !b->previous);
        NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,now,180000,&out) == NC_OK);
        nc_key pending = *b->next;
        memcpy(bad,bytes,out.len); bad[out.len-1] ^= 1;
        NC_ASSERT(split_open(b,(nc_span){bad,out.len},now,180000,&plain,&t) == NC_AUTH && !plain.len);
        NC_ASSERT(b->current == old_b && !memcmp(&pending,b->next,sizeof pending));
        NC_ASSERT(split_open(b,(nc_span){bytes,out.len},now,180000,&plain,&t) == NC_OK);
        nc_wg_discard(b,t);
        NC_ASSERT(b->current == old_b && !memcmp(&pending,b->next,sizeof pending));
        NC_ASSERT(split_open(b,(nc_span){bytes,out.len},now,180000,&plain,&t) == NC_OK);
        NC_ASSERT(nc_wg_accept(b,t) == NC_OK && b->previous == old_b && !b->next);
        if (!round) {
            NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,now,180000,&out) == NC_OK);
            NC_ASSERT(out.len == 36); memcpy(old,bytes,out.len);
            now.mono_ms += 1000; now.unix_sec++;
        }
    }
    NC_ASSERT(split_open(b,(nc_span){old,36},now,180000,&plain,&t) == NC_OK);
    NC_ASSERT(nc_wg_accept(b,t) == NC_OK);
    NC_ASSERT(split_open(b,(nc_span){old,36},now,180000,&plain,&t) == NC_REPLAY);
    now.mono_ms = fa.now.mono_ms + 180000;
    NC_ASSERT(split_open(b,(nc_span){old,36},now,180000,&plain,&t) == NC_LIMIT);
    NC_ASSERT(nc_wg_ready(b));
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

/* Breaks on returning a counter after AEAD/send failure, narrowing
 * counter/index, or retaining expired current/previous/next keys. */
static void counter_expiry_and_promotion(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb;
    nc_wg *a = fixture_wg(c,false,false,&fa), *b = fixture_wg(c,false,true,&fb);
    nc_test_wg_establish(a,b,fa.now);
    uint8_t bytes[148]; nc_buf out = {bytes,sizeof bytes,0},plain;
    uint64_t start = nc_wg_tx_counter(a);
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_CRYPTO && !out.len);
    nc_test_crypto_fault(c,NC_OK,0);
    NC_ASSERT(nc_wg_tx_counter(a) == start+1);
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_OK);
    /* Simulated send rejection: there is intentionally no rollback API. */
    uint64_t dropped = nc_load_le64(bytes+8);
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_OK);
    NC_ASSERT(nc_load_le64(bytes+8) == dropped+1);
    a->current->send_counter = UINT64_C(0x100000001);
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out) == NC_OK);
    nc_wg_ticket t;
    NC_ASSERT(split_open(b,(nc_span){bytes,out.len},fa.now,180000,&plain,&t) == NC_OK);
    NC_ASSERT(nc_wg_accept(b,t) == NC_OK);
    a->current->send_counter = nc_fixture_noise_psk_expected_limit-1;
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){NULL,0},fa.now,180000,&out) == NC_OK);
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){NULL,0},fa.now,180000,&out) == NC_LIMIT && nc_wg_tx_counter(a) == nc_fixture_noise_psk_expected_limit);
    nc_time rekey = fa.now; rekey.mono_ms += 1000; rekey.unix_sec++;
    nc_test_wg_establish(a,b,rekey);
    NC_ASSERT(a->previous && b->previous && !a->next && !b->next);
    nc_time expire = fa.now; expire.mono_ms += 180000;
    nc_wg_expire(a,expire,180000); nc_wg_expire(b,expire,180000);
    NC_ASSERT(nc_wg_ready(a) && nc_wg_ready(b) && !a->previous && !b->previous);
    expire.mono_ms += 1000;
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){NULL,0},expire,180000,&out) == NC_LIMIT);
    nc_wg_expire(a,expire,180000); nc_wg_expire(b,expire,180000);
    NC_ASSERT(!nc_wg_ready(a) && !nc_wg_ready(b));
    NC_ASSERT(!nc_test_wg_keypairs(a) && !nc_test_wg_keypairs(b));
    /* An unconfirmed next also expires, without promotion. */
    rekey = expire; rekey.mono_ms += 1000; rekey.unix_sec += 1000;
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,rekey,&out) == NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,out.len},nc_test_source,rekey,false,false) == NC_OK);
    NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,2,rekey,&out) == NC_OK);
    expire = rekey; expire.mono_ms += 180000;
    nc_wg_expire(b,expire,180000);
    NC_ASSERT(!b->next && !nc_test_wg_keypairs(b));
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

/* Real fresh-ephemeral Noise exchanges, not established-key injection. */
static void rotations_1000(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb;
    nc_wg *a = fixture_wg(c,false,false,&fa), *b = fixture_wg(c,false,true,&fb);
    nc_time now = fa.now;
    nc_test_wg_establish(a,b,now);
    size_t live_baseline = 0, owned_baseline = 0;
    uint8_t previous_cipher[20] = {0};
    for (unsigned i = 0; i < 1000; ++i) {
        now.mono_ms += 1000; now.unix_sec++;
        nc_test_wg_establish(a,b,now);
        NC_ASSERT(nc_test_wg_keypairs(a) == 2 && nc_test_wg_keypairs(b) == 2);
        uint8_t bytes[64]; nc_buf out = {bytes,sizeof bytes,0},plain; nc_wg_ticket t;
        NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,now,180000,&out) == NC_OK);
        NC_ASSERT(memcmp(previous_cipher,bytes+16,20));
        memcpy(previous_cipher,bytes+16,20);
        NC_ASSERT(nc_wg_open(b,(nc_span){bytes,out.len},now,180000,&plain,&t) == NC_OK);
        NC_ASSERT(nc_wg_accept(b,t) == NC_OK);
        NC_ASSERT(nc_wg_seal(b,4,nc_fixture_noise_psk_input_plain,now,180000,&out) == NC_OK);
        NC_ASSERT(nc_wg_open(a,(nc_span){bytes,out.len},now,180000,&plain,&t) == NC_OK);
        NC_ASSERT(nc_wg_accept(a,t) == NC_OK);
        nc_crypto_counts count = nc_test_crypto_counts();
        if (i == 0) { live_baseline = count.openssl_live; owned_baseline = nc_test_crypto_live(); }
        NC_ASSERT(count.openssl_live == live_baseline && nc_test_crypto_live() == owned_baseline);
    }
    printf("1000 real Noise rotations: peak slots/peer=%zu transport contexts/peer=%zu; scratch Noise contexts=2; OpenSSL live=%zu owned=%zu stable\n",
           nc_test_wg_peak_slots,2*nc_test_wg_peak_slots,live_baseline,owned_baseline);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

/* Every adapter allocation/provider/EVP step of startup and all four real
 * handshake operations; failure must retain the old established session. */
static void handshake_faults(void) {
    const nc_status kinds[] = {NC_NOMEM,NC_CRYPTO};
    for (unsigned op = 0; op < 5; ++op) for (unsigned kind = 0; kind < 2; ++kind) {
        unsigned failed = 0;
        for (unsigned index = 1; index < 600; ++index) {
            nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
            nc_wg_fixture fa,fb; nc_test_wg_fixture(c,false,false,&fa); nc_test_wg_fixture(c,false,true,&fb);
            nc_wg *a = NULL,*b = NULL;
            NC_ASSERT(nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&a) == NC_OK);
            NC_ASSERT(nc_wg_new(c,fb.sk,fb.server_pk,fb.psk,&b) == NC_OK);
            nc_time now = fa.now;
            nc_test_wg_establish(a,b,now);
            now.mono_ms += 1000; now.unix_sec++;
            nc_test_wg_establish(a,b,now);
            uint8_t bytes[148]; nc_buf out = {bytes,sizeof bytes,0};
            now.mono_ms += 1000; now.unix_sec++;
            if (op >= 2) NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&out) == NC_OK);
            if (op >= 3) NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,out.len},nc_test_source,now,false,false) == NC_OK);
            if (op == 4) NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,2,now,&out) == NC_OK);
            nc_wg *target = op == 2 || op == 3 ? b : a;
            nc_key before = *target->current;
            nc_key slots[3]; memcpy(slots,target->slots,sizeof slots);
            nc_key *current = target->current, *previous = target->previous, *next = target->next;
            nc_noise hs = target->hs;
            size_t owned = nc_test_crypto_live(), live = nc_test_crypto_counts().openssl_live;
            nc_test_crypto_fault(c,kinds[kind],index);
            nc_status status;
            nc_wg *made = NULL;
            switch (op) {
            case 0: status = nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&made); break;
            case 1: status = nc_wg_handshake(a,NC_INIT,1,now,&out); break;
            case 2: status = nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,out.len},nc_test_source,now,false,false); break;
            case 3: status = nc_wg_handshake(b,NC_RESPONSE,2,now,&out); break;
            default: status = nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,out.len},nc_test_source,now,false,false); break;
            }
            nc_test_crypto_fault(c,NC_OK,0);
            if (status != NC_OK) {
                NC_ASSERT(status == kinds[kind]);
                NC_ASSERT(nc_wg_ready(target) && !memcmp(&before,target->current,sizeof before));
                NC_ASSERT(!memcmp(slots,target->slots,sizeof slots));
                NC_ASSERT(target->current == current && target->previous == previous && target->next == next);
                NC_ASSERT(!memcmp(&hs,&target->hs,sizeof hs));
                NC_ASSERT(nc_test_crypto_live() == owned && nc_test_crypto_counts().openssl_live == live);
                if (!op) NC_ASSERT(!made);
                ++failed;
            }
            nc_wg_free(made); nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
            NC_ASSERT(nc_test_crypto_live() == 0);
            if (status == NC_OK) break;
            NC_ASSERT(index < 599);
        }
        NC_ASSERT(failed);
        printf("Noise operation %u fault class %u: %u boundaries; old session and live allocator baseline intact\n",op,(unsigned)kinds[kind],failed);
    }
}

static void fixture_and_mac_type(void) {
    nc_crypto *c = NULL;
    nc_wg *w = NULL;
    const uint8_t sk[32] = {1}, server_sk[32] = {9}, psk[32] = {2};
    uint8_t pk[32];
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    NC_ASSERT(nc_x25519_public(c, server_sk, pk) == NC_OK);
    NC_ASSERT(nc_wg_new(c, sk, pk, psk, &w) == NC_OK);
    NC_ASSERT(!nc_wg_ready(w));
    nc_wg_free(w);
    nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}
static void owner_allocation_failure(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture f; nc_test_wg_fixture(c,false,false,&f);
    size_t live=nc_test_crypto_live(); nc_crypto_counts before=nc_test_crypto_counts();
    nc_wg *w=(nc_wg *)1; nc_test_wg_owner_fault(true);
    NC_ASSERT(nc_wg_new(c,f.sk,f.server_pk,f.psk,&w)==NC_NOMEM && !w);
    nc_crypto_counts after=nc_test_crypto_counts();
    NC_ASSERT(nc_test_crypto_live()==live && before.openssl_live==after.openssl_live && before.acquisitions==after.acquisitions);
    /* One-shot recovery, including ordinary destruction of the large RX owner. */
    NC_ASSERT(nc_wg_new(c,f.sk,f.server_pk,f.psk,&w)==NC_OK);
    nc_wg_free(w); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
}
static void final_generation_ticket_resolves_then_exhausts(void) {
    for (unsigned discard=0;discard<2;++discard) {
        nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
        nc_wg_fixture fa,fb; nc_wg *a=fixture_wg(c,false,false,&fa), *b=fixture_wg(c,false,true,&fb);
        nc_test_wg_establish(a,b,fa.now);
        uint8_t bytes[148]; nc_buf out={bytes,sizeof bytes,0},plain; nc_wg_ticket ticket,stale;
        NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&out)==NC_OK);
        b->rx.generation=UINT64_MAX-1;
        NC_ASSERT(split_open(b,(nc_span){bytes,out.len},fa.now,180000,&plain,&ticket)==NC_OK);
        NC_ASSERT(ticket.generation==UINT64_MAX && b->rx.active && plain.len==4);
        uint8_t *borrowed=plain.data; stale=ticket;
        if (discard) nc_wg_discard(b,ticket); else NC_ASSERT(nc_wg_accept(b,ticket)==NC_OK);
        NC_ASSERT(!memcmp(borrowed,(uint8_t[4]){0},4) && !b->rx.active);
        NC_ASSERT(split_open(b,(nc_span){bytes,out.len},fa.now,180000,&plain,&ticket)==NC_LIMIT);
        NC_ASSERT(!plain.len && !ticket.state && b->rx.generation==UINT64_MAX && !b->rx.active);
        NC_ASSERT(nc_wg_accept(b,stale)==NC_INVALID); nc_wg_discard(b,stale);
        NC_ASSERT(b->rx.generation==UINT64_MAX && !memcmp(borrowed,(uint8_t[4]){0},4));
        nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
    }
}
static void response_framing_transaction_preserves_keys_and_tickets(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture fa,fb; nc_wg *a=fixture_wg(c,false,false,&fa), *b=fixture_wg(c,false,true,&fb);
    nc_time now=fa.now; nc_test_wg_establish(a,b,now);
    uint8_t old[148],bytes[148],wirebytes[256]; nc_buf packet={old,sizeof old,0},msg={bytes,sizeof bytes,0},wire={wirebytes,sizeof wirebytes,0},plain;
    nc_wg_ticket rx; nc_wg_tx_ticket tx,stale;
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,now,180000,&packet)==NC_OK);
    now.mono_ms+=10000; ++now.unix_sec; nc_test_wg_establish(a,b,now);
    NC_ASSERT(b->previous && nc_wg_keypairs(b)==2);
    now.mono_ms+=10000; ++now.unix_sec;
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&msg)==NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,msg.len},nc_test_source,now,false,false)==NC_OK);
    NC_ASSERT(nc_wg_open(b,(nc_span){old,packet.len},now,180000,&plain,&rx)==NC_OK);
    nc_key *current=b->current,*previous=b->previous; uint8_t *borrowed=plain.data;
    NC_ASSERT(nc_wg_prepare_response(b,2,now,&msg,&tx)==NC_OK);
    nc_settings s; nc_test_settings(&s); s.s[1]=12; s.header_protection=true; s.hp_key[0]=1;
    nc_test_crypto_fault(c,NC_CRYPTO,1);
    NC_ASSERT(nc_envelope_encode(c,&s,NC_RESPONSE,(nc_span){bytes,msg.len},0,&wire)==NC_CRYPTO && !wire.len);
    nc_test_crypto_fault(c,NC_CRYPTO,0); stale=tx; nc_wg_discard_response(b,tx);
    NC_ASSERT(b->current==current && b->previous==previous && nc_wg_keypairs(b)==2);
    want((nc_span){borrowed,4},nc_fixture_noise_psk_input_plain);
    NC_ASSERT(nc_wg_accept(b,rx)==NC_OK && !memcmp(borrowed,(uint8_t[4]){0},4));
    NC_ASSERT(nc_wg_commit_response(b,stale)==NC_INVALID);
    NC_ASSERT(nc_wg_prepare_response(b,2,now,&msg,&tx)==NC_OK && nc_wg_keypairs(b)==3);
    NC_ASSERT(nc_wg_commit_response(a,tx)==NC_INVALID);
    nc_wg_discard_response(b,stale); NC_ASSERT(nc_wg_keypairs(b)==3);
    NC_ASSERT(nc_envelope_encode(c,&s,NC_RESPONSE,(nc_span){bytes,msg.len},0,&wire)==NC_OK);
    NC_ASSERT(nc_wg_commit_response(b,tx)==NC_OK && b->current==current && b->previous==previous && b->next && nc_wg_keypairs(b)==3);
    NC_ASSERT(nc_wg_open(b,(nc_span){old,packet.len},now,180000,&plain,&rx)==NC_REPLAY);
    NC_ASSERT(nc_wg_commit_response(b,tx)==NC_INVALID);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
}
/* Public length-only refusal must precede packet reads and retain NC_LIMIT
 * even for a non-addressable oversized span, while replacing active RX. */
static void public_open_oversized_length_refusal_keeps_limit_and_invalidates_stale(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture fa,fb; nc_wg *a=fixture_wg(c,false,false,&fa),*b=fixture_wg(c,false,true,&fb);
    nc_test_wg_establish(a,b,fa.now);
    uint8_t bytes[148]; nc_buf packet={bytes,sizeof bytes,0},out; nc_wg_ticket t,stale;
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&packet)==NC_OK);
    const struct { nc_span input; nc_status expected; } cases[]={
        {{bytes,NC_WG_PLAIN_MAX+33u},NC_LIMIT},{{bytes,SIZE_MAX},NC_LIMIT},
        {{(const uint8_t *)(uintptr_t)(UINTPTR_MAX-3),NC_WG_PLAIN_MAX+33u},NC_LIMIT},
        {{bytes,0},NC_INVALID},{{bytes,31},NC_INVALID},{{NULL,SIZE_MAX},NC_INVALID}};
    unsigned wrong=0;
    for (size_t i=0;i<sizeof cases/sizeof *cases;++i) {
        NC_ASSERT(nc_wg_open(b,(nc_span){bytes,packet.len},fa.now,180000,&out,&stale)==NC_OK);
        uint8_t *private=out.data;
        nc_status status=nc_wg_open(b,cases[i].input,fa.now,180000,&out,&t);
        fprintf(stderr,"EVIDENCE public length refusal case=%zu status=%d expected=%d\n",i,(int)status,(int)cases[i].expected);
        if (status!=cases[i].expected) ++wrong;
        NC_ASSERT(!out.data && !out.cap && !out.len && !t.state && !t.generation && !b->rx.active);
        NC_ASSERT(!memcmp(private,(uint8_t[4]){0},4) && nc_wg_accept(b,stale)==NC_INVALID);
    }
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
    NC_ASSERT(wrong==0);
}
/* All malformed attempts replace the previous RX even when a span would
 * be destroyed by rx_clear or output reset. No unsafe bytes may be read. */
static void split_open_invalidates_stale_before_rejecting_unsafe_spans(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture fa,fb; nc_wg *a=fixture_wg(c,false,false,&fa),*b=fixture_wg(c,false,true,&fb);
    nc_test_wg_establish(a,b,fa.now);
    static const uint8_t oversized[NC_WG_PLAIN_MAX+17u]={0};
    uint8_t storage[150]={0},header[17]={0},bad[150]; nc_buf packet={storage+1,sizeof storage-1,0},out;
    NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,fa.now,180000,&packet)==NC_OK);
    memcpy(header+1,packet.data,16); memcpy(bad,packet.data,packet.len);
    nc_span h={header+1,16},cipher={packet.data+16,packet.len-16};
    nc_wg_ticket t,stale; nc_key before=*b->current;
    for (unsigned mode=0;mode<16;++mode) {
        NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,&out,&stale)==NC_OK);
        uint8_t *private=out.data; nc_span x=h,y=cipher; nc_status expected=NC_INVALID;
        switch (mode) {
        case 0: x.len=15; break;
        case 1: x.data=NULL; break;
        case 2: y.len=15; break;
        case 3: y.data=NULL; break;
        case 4: x.data=(const uint8_t *)(uintptr_t)(UINTPTR_MAX-3); expected=NC_LIMIT; break;
        case 5: y.data=(const uint8_t *)(uintptr_t)(UINTPTR_MAX-3); expected=NC_LIMIT; break;
        case 6: x.data=(const uint8_t *)&b->rx; break;
        case 7: y.data=b->rx.plain; break;
        case 8: x.data=(const uint8_t *)&out; break;
        case 9: x.data=(const uint8_t *)&t; break;
        case 10: y.data=(const uint8_t *)&out; break;
        case 11: y.data=(const uint8_t *)&t; break;
        case 12: y=(nc_span){oversized,sizeof oversized}; expected=NC_LIMIT; break;
        case 13: memcpy(bad,header+1,16); bad[4]^=0x80; x.data=bad; expected=NC_AUTH; break;
        case 14: memcpy(bad,packet.data,packet.len); bad[packet.len-1]^=1; y.data=bad+16; expected=NC_AUTH; break;
        default: x.len=0; y.len=0; break;
        }
        nc_status actual=nc_wg_open_split(b,x,y,fa.now,180000,&out,&t);
        if (actual!=expected) fprintf(stderr,"EVIDENCE split invalid mode=%u status=%d expected=%d\n",mode,(int)actual,(int)expected);
        NC_ASSERT(actual==expected);
        NC_ASSERT(!out.data && !out.cap && !out.len && !t.state && !t.generation);
        NC_ASSERT(!b->rx.active && !b->rx.len && !memcmp(private,(uint8_t[4]){0},4));
        NC_ASSERT(nc_wg_accept(b,stale)==NC_INVALID && !memcmp(&before,b->current,sizeof before));
    }
    NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,&out,&stale)==NC_OK);
    NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,NULL,&t)==NC_INVALID && !t.state);
    NC_ASSERT(nc_wg_accept(b,stale)==NC_INVALID);
    NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,&out,&stale)==NC_OK);
    NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,&out,NULL)==NC_INVALID && !out.data && !out.len);
    NC_ASSERT(nc_wg_accept(b,stale)==NC_INVALID);
    NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,&out,&t)==NC_OK);
    want((nc_span){out.data,out.len},nc_fixture_noise_psk_input_plain);
    NC_ASSERT(nc_wg_accept(b,t)==NC_OK);
    NC_ASSERT(nc_wg_open_split(b,h,cipher,fa.now,180000,&out,&t)==NC_REPLAY && !out.data && !t.state);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
}
/* Breaks if the first next-key keepalive consumes replay or promotes on open,
 * bad authentication, refusal, discard, stale ticket, or expired transaction. */
static void next_keepalive_replay_transaction(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture fa,fb;
    nc_wg *a=fixture_wg(c,false,false,&fa),*b=fixture_wg(c,false,true,&fb);
    nc_test_wg_establish(a,b,fa.now); nc_time now=fa.now;
    uint8_t bytes[148],bad[148]; nc_buf packet={bytes,sizeof bytes,0},plain; nc_wg_ticket t,stale;
    for (unsigned round=0;round<3;++round) {
        now.mono_ms+=1000; ++now.unix_sec;
        NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&packet)==NC_OK);
        NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){bytes,packet.len},nc_test_source,now,false,false)==NC_OK);
        NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,2,now,&packet)==NC_OK);
        NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){bytes,packet.len},nc_test_source,now,false,false)==NC_OK);
        nc_key *current=b->current,*previous=b->previous,*next=b->next;
        nc_key before[3]; memcpy(before,b->slots,sizeof before);
        NC_ASSERT(next && nc_wg_seal(a,4,(nc_span){0},now,180000,&packet)==NC_OK && packet.len==32);
        memcpy(bad,bytes,packet.len); bad[packet.len-1]^=1;
        NC_ASSERT(nc_wg_open(b,(nc_span){bad,packet.len},now,180000,&plain,&t)==NC_AUTH && !t.state && !plain.len);
        NC_ASSERT(!memcmp(before,b->slots,sizeof before));
        NC_ASSERT(nc_wg_open(b,(nc_span){bytes,packet.len},now,180000,&plain,&t)==NC_OK && !plain.len);
        NC_ASSERT(nc_wg_confirms(b,t) && !memcmp(before,b->slots,sizeof before)); stale=t;
        NC_ASSERT(nc_wg_accept(a,t)==NC_INVALID);
        nc_test_wg_accept_fault(true); NC_ASSERT(nc_wg_accept(b,t)==NC_INVALID);
        NC_ASSERT(!memcmp(before,b->slots,sizeof before)); nc_wg_discard(b,t);
        NC_ASSERT(nc_wg_accept(b,t)==NC_INVALID);
        NC_ASSERT(nc_wg_open(b,(nc_span){bytes,packet.len},now,180000,&plain,&t)==NC_OK);
        NC_ASSERT(t.generation!=stale.generation && nc_wg_accept(b,stale)==NC_INVALID);
        nc_wg_discard(b,stale);
        NC_ASSERT(b->current==current && b->previous==previous && b->next==next && !memcmp(before,b->slots,sizeof before));
        if (round==2) {
            nc_time expired=now; expired.mono_ms+=180000;
            nc_wg_expire(b,expired,180000);
            NC_ASSERT(nc_wg_accept(b,t)==NC_INVALID && !b->rx.active && !b->next);
            NC_ASSERT(!memcmp(&b->rx.update,(uint8_t[sizeof b->rx.update]){0},sizeof b->rx.update));
        } else {
            NC_ASSERT(nc_wg_open(b,(nc_span){NULL,0},now,180000,&plain,&stale)==NC_INVALID);
            NC_ASSERT(nc_wg_accept(b,t)==NC_INVALID && !memcmp(before,b->slots,sizeof before));
            NC_ASSERT(nc_wg_open(b,(nc_span){bytes,packet.len},now,180000,&plain,&t)==NC_OK);
            NC_ASSERT(nc_wg_accept(b,t)==NC_OK && b->current==next && b->previous==current && !b->next);
            NC_ASSERT(next->replay.last==0 && next->replay.ring[0]==1);
            NC_ASSERT(!memcmp(&current->replay,&before[current-b->slots].replay,sizeof current->replay));
            NC_ASSERT(nc_wg_accept(b,t)==NC_INVALID);
            NC_ASSERT(nc_wg_open(b,(nc_span){bytes,packet.len},now,180000,&plain,&t)==NC_REPLAY && !t.state);
        }
    }
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
}
/* Checked copy is transactional: rejecting a destination or ticket cannot
 * consume replay, promote a key, alter caller bytes, or invalidate live RX. */
static void checked_accept_copy_refusals_preserve_ticket_and_output(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture fa,fb; nc_wg *a=fixture_wg(c,false,false,&fa),*b=fixture_wg(c,false,true,&fb);
    nc_test_wg_establish(a,b,fa.now);
    const uint8_t padded[32]={0x45,0,0,24,0,0,0,0,64,17,0,0,10,10,31,1,10,10,31,3,1,2,3,4};
    uint8_t wire[148],delivered[64]; nc_buf packet={wire,sizeof wire,0},plain;
    nc_wg_ticket t,stale;
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){padded,sizeof padded},fa.now,180000,&packet)==NC_OK);
    NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},fa.now,180000,&plain,&stale)==NC_OK);
    NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},fa.now,180000,&plain,&t)==NC_OK);
    nc_key before[3]; memcpy(before,b->slots,sizeof before);
    nc_key *current=b->current,*previous=b->previous,*next=b->next;
    memset(delivered,0xa5,sizeof delivered);
    for (unsigned which=0;which<11;++which) {
        nc_buf out={delivered,sizeof delivered,7}; nc_status expected=NC_INVALID;
        size_t n=24;
        switch (which) {
        case 0: out.cap=23; expected=NC_LIMIT; break;
        case 1: out.data=NULL; break;
        case 2: out.data=(uint8_t *)(uintptr_t)(UINTPTR_MAX-3); expected=NC_LIMIT; break;
        case 3: out.data=plain.data; break;
        case 4: out.data=(uint8_t *)b->slots; break;
        /* nc_buf is 12 bytes on 32-bit targets: keep n within cap so that the
         * overlap check, not the size check, refuses the descriptor itself. */
        case 5: out.data=(uint8_t *)&out; out.cap=sizeof out; if (n>out.cap) n=out.cap; break;
        case 6: n=33; break;
        default: break;
        }
        nc_status status;
        if (which==7) status=nc_wg_accept_copy(b,t,NULL,n);
        else if (which==8) status=nc_wg_accept_copy(b,t,(nc_buf *)b->slots,n);
        else if (which==9) status=nc_wg_accept_copy(a,t,&out,n);
        else if (which==10) status=nc_wg_accept_copy(b,stale,&out,n);
        else status=nc_wg_accept_copy(b,t,&out,n);
        NC_ASSERT(status==expected);
        if (which!=7 && which!=8) NC_ASSERT(!out.len);
        NC_ASSERT(b->rx.active && b->current==current && b->previous==previous && b->next==next);
        NC_ASSERT(!memcmp(before,b->slots,sizeof before));
        NC_ASSERT(plain.len==sizeof padded && !memcmp(plain.data,padded,sizeof padded));
        for (size_t j=0;j<sizeof delivered;++j) NC_ASSERT(delivered[j]==0xa5);
    }
    nc_buf out={delivered,sizeof delivered,9};
    nc_test_wg_accept_fault(true);
    NC_ASSERT(nc_wg_accept_copy(b,t,&out,24)==NC_INVALID && !out.len);
    NC_ASSERT(b->rx.active && !memcmp(before,b->slots,sizeof before));
    NC_ASSERT(!memcmp(plain.data,padded,sizeof padded));
    for (size_t j=0;j<sizeof delivered;++j) NC_ASSERT(delivered[j]==0xa5);
    NC_ASSERT(nc_wg_accept_copy(b,t,&out,24)==NC_OK && out.len==24);
    NC_ASSERT(!memcmp(delivered,padded,24));
    for (size_t j=24;j<sizeof delivered;++j) NC_ASSERT(delivered[j]==0xa5);
    NC_ASSERT(!b->rx.active);
    for (size_t j=0;j<sizeof padded;++j) NC_ASSERT(!plain.data[j]);
    NC_ASSERT(nc_wg_accept_copy(b,t,&out,24)==NC_INVALID && !out.len && !memcmp(delivered,padded,24));
    NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},fa.now,180000,&plain,&t)==NC_REPLAY);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
}
/* Successful checked copies cover next-key confirmation, current traffic,
 * previous traffic after rekey, and a NULL/zero-capacity keepalive output. */
static void checked_accept_copy_preserves_key_roles_and_zero_length(void) {
    nc_crypto *c=NULL; NC_ASSERT(nc_crypto_new(&c)==NC_OK);
    nc_wg_fixture fa,fb; nc_wg *a=fixture_wg(c,false,false,&fa),*b=fixture_wg(c,false,true,&fb);
    nc_time now=fa.now;
    uint8_t wire[148],old[148],delivered[8]; nc_buf packet={wire,sizeof wire,0},plain,out={delivered,sizeof delivered,0};
    nc_wg_ticket t;
    for (unsigned round=0;round<2;++round) {
        nc_key *previous_current=b->current;
        NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&packet)==NC_OK);
        NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){wire,packet.len},nc_test_source,now,false,false)==NC_OK);
        NC_ASSERT(nc_wg_handshake(b,NC_RESPONSE,2,now,&packet)==NC_OK);
        NC_ASSERT(nc_wg_receive_handshake(a,NC_RESPONSE,(nc_span){wire,packet.len},nc_test_source,now,false,false)==NC_OK);
        nc_key *next=b->next; NC_ASSERT(next);
        NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,now,180000,&packet)==NC_OK);
        NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},now,180000,&plain,&t)==NC_OK);
        NC_ASSERT(nc_wg_confirms(b,t));
        nc_test_wg_accept_fault(true);
        NC_ASSERT(nc_wg_accept_copy(b,t,&out,4)==NC_INVALID);
        NC_ASSERT(b->next==next && b->current==previous_current);
        NC_ASSERT(nc_wg_accept_copy(b,t,&out,4)==NC_OK && out.len==4);
        want((nc_span){out.data,out.len},nc_fixture_noise_psk_input_plain);
        NC_ASSERT(b->current==next && b->previous==previous_current && !b->next);
        NC_ASSERT(nc_wg_seal(a,4,nc_fixture_noise_psk_input_plain,now,180000,&packet)==NC_OK);
        if (!round) { memcpy(old,wire,packet.len); }
        else {
            NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},now,180000,&plain,&t)==NC_OK);
            NC_ASSERT(!nc_wg_confirms(b,t) && nc_wg_accept_copy(b,t,&out,4)==NC_OK);
        }
        now.mono_ms+=1000; ++now.unix_sec;
    }
    nc_key *current=b->current,*previous=b->previous;
    NC_ASSERT(nc_wg_open(b,(nc_span){old,36},now,180000,&plain,&t)==NC_OK);
    NC_ASSERT(nc_wg_accept_copy(b,t,&out,4)==NC_OK && b->current==current && b->previous==previous);
    want((nc_span){out.data,out.len},nc_fixture_noise_psk_input_plain);
    NC_ASSERT(nc_wg_seal(a,4,(nc_span){0},now,180000,&packet)==NC_OK);
    NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},now,180000,&plain,&t)==NC_OK);
    out=(nc_buf){0}; NC_ASSERT(nc_wg_accept_copy(b,t,&out,0)==NC_OK && !out.len);
    NC_ASSERT(nc_wg_open(b,(nc_span){wire,packet.len},now,180000,&plain,&t)==NC_REPLAY);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c); NC_ASSERT(nc_test_crypto_live()==0);
}
const nc_test_case nc_noise_tests[] = {
    {"noise","checked-accept-copy-refusals",checked_accept_copy_refusals_preserve_ticket_and_output},
    {"noise","checked-accept-copy-key-roles",checked_accept_copy_preserves_key_roles_and_zero_length},
    {"noise","next-keepalive-replay-transaction",next_keepalive_replay_transaction},
    {"noise","public-open-oversized-length-refusal",public_open_oversized_length_refusal_keeps_limit_and_invalidates_stale},
    {"noise","split-unsafe-spans-invalidate-stale",split_open_invalidates_stale_before_rejecting_unsafe_spans},
    {"noise", "fixture-and-mac-type", fixture_and_mac_type},
    {"noise", "known-answers", noise_known_answers},
    {"noise", "handshake-rejections", handshake_rejections},
    {"noise", "receive-transaction", receive_transaction},
    {"noise", "timestamp-boundaries", timestamp_boundaries},
    {"noise", "ordinary-wg-next-transaction", ordinary_wg_and_next_transaction},
    {"noise", "counter-expiry-promotion", counter_expiry_and_promotion},
    {"noise", "1000-real-rotations", rotations_1000},
    {"noise", "handshake-faults", handshake_faults},
    {"noise", "owner-allocation-failure", owner_allocation_failure},
    {"noise", "final-generation-ticket", final_generation_ticket_resolves_then_exhausts},
    {"noise", "response-framing-transaction", response_framing_transaction_preserves_keys_and_tickets},
};
const size_t nc_noise_test_count = sizeof nc_noise_tests / sizeof nc_noise_tests[0];
