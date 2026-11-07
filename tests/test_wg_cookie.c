#include "support.h"
#include "crypto_faults.h"
#include "nc/wg.h"
#include "../src/wg/core.h"
#include "fixtures.h"
#include <string.h>
#include <stdio.h>

/* Breaks on MAC1 bypass, cookie/AAD/index acceptance, expiry or MAC2 layout. */
static void cookie_known_answer_and_policy(void) {
    nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    nc_wg_fixture fa,fb; nc_test_wg_fixture(c,false,false,&fa); nc_test_wg_fixture(c,false,true,&fb);
    nc_wg *a = NULL,*b = NULL;
    NC_ASSERT(nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&a) == NC_OK);
    NC_ASSERT(nc_wg_new(c,fb.sk,fb.server_pk,fb.psk,&b) == NC_OK);
    uint8_t msg[148],reply[64],bad[64],tape[56];
    nc_buf out = {msg,sizeof msg,0}, cookie_out = {reply,sizeof reply,0};
    NC_ASSERT(nc_test_wg_load(a,&fa) == NC_OK);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,0xa1b2c3d4,fa.now,&out) == NC_OK);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,(nc_span){msg,out.len},nc_test_source,fa.now,false,true) == NC_AGAIN);
    NC_ASSERT(!nc_wg_ready(b) && !b->hs.state);
    memcpy(tape,nc_fixture_noise_cookie_input_secret.data,32);
    memcpy(tape+32,nc_fixture_noise_cookie_input_nonce.data,24);
    NC_ASSERT(nc_test_crypto_random(c,NC_BYTES(tape)) == NC_OK);
    NC_ASSERT(nc_wg_handshake(b,NC_COOKIE,0x89abcdef,fa.now,&cookie_out) == NC_OK);
    NC_ASSERT(nc_equal((nc_span){reply,cookie_out.len},nc_fixture_noise_cookie_expected_reply));
    memcpy(bad,reply,64); bad[4] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(bad),nc_test_source,fa.now,true,true) == NC_AUTH);
    memcpy(bad,reply,64); bad[63] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(bad),nc_test_source,fa.now,true,true) == NC_AUTH);
    NC_ASSERT(!a->has_cookie);
    a->last_mac1[0] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(reply),nc_test_source,fa.now,true,true) == NC_AUTH);
    a->last_mac1[0] ^= 1;
    NC_ASSERT(!a->has_cookie);
    NC_ASSERT(nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(reply),nc_test_source,fa.now,true,true) == NC_OK);
    NC_ASSERT(!nc_wg_ready(a)); /* Cookie is NOT endpoint/session authentication. */
    uint8_t saved[16]; memcpy(saved,a->cookie,16);
    NC_ASSERT(nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(bad),nc_test_source,fa.now,false,false) == NC_AUTH);
    NC_ASSERT(!memcmp(saved,a->cookie,16));
    NC_ASSERT(nc_test_wg_load(a,&fa) == NC_OK);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,0xa1b2c3d4,fa.now,&out) == NC_OK);
    NC_ASSERT(nc_equal((nc_span){msg,out.len},nc_fixture_noise_cookie_expected_retry));
    nc_endpoint different = nc_test_source; different.port++;
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(msg),different,fa.now,false,true) == NC_AGAIN);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(msg),nc_test_source,fa.now,false,true) == NC_OK);
    nc_time at = fa.now; at.mono_ms += 120000;
    NC_ASSERT(nc_test_wg_load(a,&fa) == NC_OK);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,0xa1b2c3d4,at,&out) == NC_OK);
    NC_ASSERT(memcmp(msg+132,(uint8_t[16]){0},16));
    at.mono_ms++;
    NC_ASSERT(nc_test_wg_load(a,&fa) == NC_OK);
    NC_ASSERT(nc_wg_handshake(a,NC_INIT,0xa1b2c3d4,at,&out) == NC_OK);
    NC_ASSERT(!memcmp(msg+132,(uint8_t[16]){0},16));
    msg[0] ^= 1;
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(msg),nc_test_source,at,true,true) == NC_AUTH);
    msg[0] ^= 1;
    /* With DisableCookies, MAC1 still mandatory; timestamp replay still rejected. */
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(msg),nc_test_source,at,true,true) == NC_REPLAY);
    /* Expired checker secret rejects an otherwise correctly MAC2'ed packet. */
    memcpy(msg,nc_fixture_noise_cookie_expected_retry.data,148);
    NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(msg),nc_test_source,at,false,true) == NC_AGAIN);
    nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}

static void cookie_failure_cleanup(void) {
    const nc_status kinds[] = {NC_NOMEM,NC_CRYPTO};
    for (unsigned op = 0; op < 3; ++op) for (unsigned k = 0; k < 2; ++k) {
        unsigned failed = 0;
        for (unsigned index = 1; index < 40; ++index) {
            nc_crypto *c = NULL; NC_ASSERT(nc_crypto_new(&c) == NC_OK);
            nc_wg_fixture fa,fb;
            nc_test_wg_fixture(c,false,false,&fa); nc_test_wg_fixture(c,false,true,&fb);
            nc_wg *a = NULL,*b = NULL;
            NC_ASSERT(nc_wg_new(c,fa.sk,fa.server_pk,fa.psk,&a) == NC_OK);
            NC_ASSERT(nc_wg_new(c,fb.sk,fb.server_pk,fb.psk,&b) == NC_OK);
            nc_test_wg_establish(a,b,fa.now);
            uint8_t msg[148],reply[64]; nc_buf out = {msg,sizeof msg,0},rout = {reply,sizeof reply,0};
            nc_time now = fa.now; now.mono_ms += 1000; now.unix_sec++;
            NC_ASSERT(nc_wg_handshake(a,NC_INIT,1,now,&out) == NC_OK);
            NC_ASSERT(nc_wg_receive_handshake(b,NC_INIT,NC_BYTES(msg),nc_test_source,now,false,true) == NC_AGAIN);
            /* Warm all real allocator paths before collecting live baseline. */
            NC_ASSERT(nc_wg_handshake(b,NC_COOKIE,3,now,&rout) == NC_OK);
            NC_ASSERT(nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(reply),nc_test_source,now,false,true) == NC_OK);
            b->has_challenge = true; b->challenge_source = nc_test_source;
            b->challenge_index = nc_load_le32(msg+4); memcpy(b->challenge_mac1,msg+116,16);
            now.mono_ms += 120001;
            if (op == 2) now.mono_ms = a->cookie_birth + 1000;
            size_t owned = nc_test_crypto_live(), live = nc_test_crypto_counts().openssl_live;
            uint8_t old_cookie[16],old_secret[32];
            memcpy(old_cookie,a->cookie,16); memcpy(old_secret,b->cookie_secret,32);
            uint64_t old_birth = a->cookie_birth,secret_birth = b->secret_birth;
            nc_key before = *a->current, before_b = *b->current;
            nc_test_crypto_fault(c,kinds[k],index);
            nc_status status;
            if (op == 0) status = nc_wg_handshake(b,NC_COOKIE,3,now,&rout);
            else if (op == 1) status = nc_wg_receive_handshake(a,NC_COOKIE,NC_BYTES(reply),nc_test_source,now,false,true);
            else status = nc_wg_macs(a,msg,148,now);
            nc_test_crypto_fault(c,NC_OK,0);
            if (status != NC_OK) {
                NC_ASSERT(status == kinds[k]); ++failed;
                NC_ASSERT(!memcmp(old_cookie,a->cookie,16) && a->cookie_birth == old_birth);
                NC_ASSERT(!memcmp(old_secret,b->cookie_secret,32) && b->secret_birth == secret_birth);
                NC_ASSERT(!memcmp(&before,a->current,sizeof before) && !memcmp(&before_b,b->current,sizeof before_b));
                NC_ASSERT(nc_test_crypto_live() == owned && nc_test_crypto_counts().openssl_live == live);
            }
            nc_wg_free(a); nc_wg_free(b); nc_crypto_free(c);
            NC_ASSERT(nc_test_crypto_live() == 0);
            if (status == NC_OK) break;
            NC_ASSERT(index < 39);
        }
        /* libsodium cookie-open allocates no EVP object: NOMEM has no boundary. */
        if (!(op == 1 && kinds[k] == NC_NOMEM)) NC_ASSERT(failed);
        printf("Cookie operation %u class %u: %u fault boundaries; old session/cookie/secret and real allocator intact\n",op,(unsigned)kinds[k],failed);
    }
}

static void cookie_state_initialization(void) {
    nc_crypto *c = NULL;
    nc_wg *w = NULL;
    uint8_t sk[32] = {1}, peer_sk[32] = {9}, pk[32], psk[32] = {0};
    NC_ASSERT(nc_crypto_new(&c) == NC_OK);
    NC_ASSERT(nc_x25519_public(c, peer_sk, pk) == NC_OK);
    NC_ASSERT(nc_wg_new(c, sk, pk, psk, &w) == NC_OK);
    NC_ASSERT(!nc_wg_ready(w));
    nc_wg_free(w);
    nc_crypto_free(c);
    NC_ASSERT(nc_test_crypto_live() == 0);
}
const nc_test_case nc_wg_cookie_tests[] = {
    {"wg-cookie", "state-initialization", cookie_state_initialization},
    {"wg-cookie", "known-answer-policy", cookie_known_answer_and_policy},
    {"wg-cookie", "fault-cleanup", cookie_failure_cleanup},
};
const size_t nc_wg_cookie_test_count = sizeof nc_wg_cookie_tests / sizeof nc_wg_cookie_tests[0];
