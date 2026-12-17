#include "support.h"
#include "engine_support.h"
#include "linux_syscalls.h"
#include "../src/engine_internal.h"
#include "../src/wg/core.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#undef read
#undef close
#undef poll
#undef send
#undef sendto
#undef write
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern nc_status nc_test_linux_receive_udp(nc_linux *, nc_engine *, nc_time);
extern nc_status nc_test_linux_receive_udp_multi(nc_linux *, size_t, nc_time);
extern nc_status nc_test_linux_retry_tun(nc_linux *);
extern int nc_test_cli_plan(int argc, char **argv, FILE *err, nc_netplan *out);

static void make_udp_ip(uint8_t ip[40], uint8_t tag) {
    memset(ip, 0, 40);
    ip[0] = 0x45;
    ip[3] = 40;
    ip[8] = 64;
    ip[9] = 17;
    /* Sender -> Receiver (matches nc_test_pair: a has .3, b has .1) */
    memcpy(ip + 12, "\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01", 8);
    ip[20] = 0x12; ip[21] = 0x34;
    ip[22] = 0x56; ip[23] = 0x78;
    ip[24] = 0; ip[25] = 20;
    for (unsigned i = 28; i < 40; ++i) ip[i] = (uint8_t)(tag ^ (uint8_t)i);
}

static size_t seal_one(nc_engine *sender, nc_time now, uint8_t tag, uint8_t wire[1600]) {
    uint8_t ip[40];
    make_udp_ip(ip, tag);
    nc_engine_tick(sender, now);
    NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, sizeof ip}, now) == NC_OK);
    nc_buf out = {wire, 1600, 0};
    nc_kind kind = 0;
    NC_ASSERT(nc_engine_next(sender, now, &out, &kind) == NC_OK && kind == NC_TRANSPORT);
    nc_engine_sent(sender, NC_OK, now);
    return out.len;
}

static void setup_pair_with_workers(nc_crypto **crypto, nc_settings *sa, nc_settings *sb,
                                    nc_engine **sender, nc_engine **receiver,
                                    nc_time now, unsigned workers) {
    NC_ASSERT(nc_crypto_new(crypto) == NC_OK);
    nc_test_pair(*crypto, sa, sb, sender, receiver, now);
    if (workers) NC_ASSERT(nc_engine_set_rx_workers(*receiver, workers) == NC_OK);
    nc_test_exchange(*sender, *receiver, now);
    NC_ASSERT(nc_wg_ready((*receiver)->wg));
    if (workers) NC_ASSERT((*receiver)->wg->current->rx_handle != NULL);
}

static void protect_pair(nc_engine *a, nc_engine *b) {
    for (unsigned i = 0; i < 4; ++i) a->s.s[i] = b->s.s[i] = 12 + i;
    a->s.hp_key[0] = b->s.hp_key[0] = 1;
    a->s.header_protection = b->s.header_protection = true;
}

typedef struct {
    atomic_uint odd_entered;
    atomic_bool allow_even;
} order_hook_state;

static void slow_worker0_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)counter;
    order_hook_state *st = opaque;
    if (worker_id == 1u) {
        atomic_fetch_add_explicit(&st->odd_entered, 1u, memory_order_acq_rel);
        atomic_store_explicit(&st->allow_even, true, memory_order_release);
    } else if (worker_id == 0u) {
        /* Delay worker 0 until worker 1 has started processing at least one
         * packet so worker 1 finishes out-of-order ahead of worker 0. */
        while (!atomic_load_explicit(&st->allow_even, memory_order_acquire)) {
            struct timespec ts = {0, 50000};
            nanosleep(&ts, NULL);
        }
    }
}

static void parallel_decrypt_1_and_2_workers_strict_fifo(void) {
    for (unsigned workers = 1; workers <= 2; ++workers) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, workers);

        nc_rx_decrypt *pool = NULL;
        NC_ASSERT(nc_rx_decrypt_create(workers, sb.mtu, &pool) == 0);
        order_hook_state hook = {0};
        if (workers == 2) nc_rx_decrypt_test_set_hook(pool, slow_worker0_hook, &hook);
        NC_ASSERT(nc_rx_decrypt_start(pool) == 0);

        enum { N = 40 };
        uint8_t wires[N][1600];
        size_t lens[N];
        for (unsigned i = 0; i < N; ++i)
            lens[i] = seal_one(sender, now, (uint8_t)(i + 1), wires[i]);

        for (unsigned i = 0; i < N; ++i) {
            nc_rx_prepared prep = {0};
            NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wires[i], lens[i]},
                nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
            NC_ASSERT(nc_rx_decrypt_submit(pool, &prep, nc_test_source, now) == 0);
            nc_wipe(prep.frame.body, prep.frame.body_len);
        }

        uint8_t expected_ip[40], out_ip[1600];
        for (unsigned i = 0; i < N; ++i) {
            NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
            nc_rx_decrypt_done item = {0};
            NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item));
            NC_ASSERT(item.auth_ok);
            nc_buf ip = {out_ip, sizeof out_ip, 0};
            nc_rx_result res = {0};
            NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
                (nc_span){item.plain, item.plain_len},
                item.key_serial, item.key_birth, item.key_local,
                item.counter, item.wire_len, item.from, now, &ip, &res) == NC_OK);
            nc_rx_decrypt_consume_head(pool);
            make_udp_ip(expected_ip, (uint8_t)(i + 1));
            NC_ASSERT(ip.len == sizeof expected_ip && !memcmp(ip.data, expected_ip, sizeof expected_ip));
            NC_ASSERT(res.accept_endpoint && res.transport && !res.keepalive && res.counter == i + 1);
        }
        NC_ASSERT(!nc_rx_decrypt_in_flight(pool));
        NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
        NC_ASSERT(nc_rx_decrypt_joined(pool));

        nc_rx_decrypt_stats stats = {0};
        NC_ASSERT(nc_rx_decrypt_statistics(pool, &stats) == 0);
        NC_ASSERT(stats.offloaded == N && !stats.fallback && !stats.auth_drops && !stats.replay_drops);
        if (workers == 1) {
            NC_ASSERT(stats.worker_packets[0] == N);
        } else {
            NC_ASSERT(stats.worker_packets[0] == N / 2 && stats.worker_packets[1] == N / 2);
            NC_ASSERT(atomic_load(&hook.odd_entered) == N / 2);
        }
        NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

static void bad_tag_auth_fail_preserves_replay_endpoint_and_wipes(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    nc_rx_decrypt *pool = NULL;
    NC_ASSERT(nc_rx_decrypt_create(2, sb.mtu, &pool) == 0);
    NC_ASSERT(nc_rx_decrypt_start(pool) == 0);

    uint8_t wire_ok[1600], wire_bad[1600];
    size_t len = seal_one(sender, now, 0x42, wire_ok);
    memcpy(wire_bad, wire_ok, len);
    wire_bad[len - 1] ^= 0xff; /* Corrupt Poly1305 tag */

    nc_endpoint attacker = {{198, 51, 100, 99}, 54321};
    nc_rx_prepared prep_bad = {0};
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire_bad, len},
        attacker, now, nc_rx_decrypt_slot_cap(pool), &prep_bad) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &prep_bad, attacker, now) == 0);
    nc_wipe(prep_bad.frame.body, prep_bad.frame.body_len);
    NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);

    nc_rx_decrypt_done item = {0};
    NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item));
    NC_ASSERT(!item.auth_ok && item.plain == NULL && item.plain_len == 0);

    uint8_t out_ip[1600];
    nc_buf ip = {out_ip, sizeof out_ip, 0};
    nc_rx_result res = {0};
    nc_stats before, after;
    nc_engine_stats(receiver, &before);
    NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
        (nc_span){item.plain, item.plain_len},
        item.key_serial, item.key_birth, item.key_local,
        item.counter, item.wire_len, item.from, now, &ip, &res) == NC_AUTH);
    nc_rx_decrypt_consume_head(pool);
    nc_rx_decrypt_count_auth_drop(pool);
    nc_engine_stats(receiver, &after);
    NC_ASSERT(after.drops == before.drops + 1);
    NC_ASSERT(after.rx == before.rx);
    NC_ASSERT(after.endpoint.port == before.endpoint.port &&
              !memcmp(after.endpoint.ipv4, before.endpoint.ipv4, 4));
    NC_ASSERT(!ip.len && !res.accept_endpoint);

    /* Now send the genuine packet with the EXACT SAME counter — must succeed! */
    nc_rx_prepared prep_ok = {0};
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire_ok, len},
        nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep_ok) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &prep_ok, nc_test_source, now) == 0);
    nc_wipe(prep_ok.frame.body, prep_ok.frame.body_len);
    NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item) && item.auth_ok);
    NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
        (nc_span){item.plain, item.plain_len},
        item.key_serial, item.key_birth, item.key_local,
        item.counter, item.wire_len, item.from, now, &ip, &res) == NC_OK);
    nc_rx_decrypt_consume_head(pool);
    uint8_t expected_ip[40];
    make_udp_ip(expected_ip, 0x42);
    NC_ASSERT(ip.len == sizeof expected_ip && !memcmp(ip.data, expected_ip, sizeof expected_ip));

    NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
    nc_rx_decrypt_stats dstats = {0};
    NC_ASSERT(nc_rx_decrypt_statistics(pool, &dstats) == 0);
    NC_ASSERT(dstats.offloaded == 2 && dstats.auth_drops == 1 && !dstats.replay_drops);
    NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

typedef struct {
    pthread_mutex_t m;
    pthread_cond_t cv;
    unsigned arrived;
} two_worker_barrier;

static void concurrent_dup_barrier_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)worker_id; (void)counter;
    two_worker_barrier *b = opaque;
    pthread_mutex_lock(&b->m);
    if (++b->arrived < 2) {
        while (b->arrived < 2) pthread_cond_wait(&b->cv, &b->m);
    } else {
        pthread_cond_broadcast(&b->cv);
    }
    pthread_mutex_unlock(&b->m);
}

static void replay_duplicate_in_flight_and_prefilter(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    nc_rx_decrypt *pool = NULL;
    NC_ASSERT(nc_rx_decrypt_create(2, sb.mtu, &pool) == 0);
    two_worker_barrier barrier = { .m = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER, .arrived = 0 };
    nc_rx_decrypt_test_set_hook(pool, concurrent_dup_barrier_hook, &barrier);
    NC_ASSERT(nc_rx_decrypt_start(pool) == 0);

    uint8_t wire[1600];
    size_t len = seal_one(sender, now, 0x77, wire);

    /* Enqueue two identical packets simultaneously (worker 0 and worker 1). */
    nc_endpoint alt_from = {{203, 0, 113, 5}, 40000};
    nc_rx_prepared p0 = {0}, p1 = {0};
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len},
        nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &p0) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len},
        alt_from, now, nc_rx_decrypt_slot_cap(pool), &p1) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &p0, nc_test_source, now) == 0);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &p1, alt_from, now) == 0);
    nc_wipe(p0.frame.body, p0.frame.body_len);
    nc_wipe(p1.frame.body, p1.frame.body_len);

    /* First copy commits and updates endpoint to nc_test_source. */
    uint8_t out_ip[1600];
    nc_buf ip = {out_ip, sizeof out_ip, 0};
    nc_rx_result res = {0};
    nc_rx_decrypt_done item = {0};
    NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item) && item.auth_ok);
    NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
        (nc_span){item.plain, item.plain_len},
        item.key_serial, item.key_birth, item.key_local,
        item.counter, item.wire_len, item.from, now, &ip, &res) == NC_OK);
    nc_rx_decrypt_consume_head(pool);
    NC_ASSERT(ip.len == 40 && res.accept_endpoint);

    /* Second simultaneous copy MUST be rejected as NC_REPLAY without mutating endpoint! */
    NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item) && item.auth_ok);
    NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
        (nc_span){item.plain, item.plain_len},
        item.key_serial, item.key_birth, item.key_local,
        item.counter, item.wire_len, item.from, now, &ip, &res) == NC_REPLAY);
    nc_rx_decrypt_consume_head(pool);
    nc_rx_decrypt_count_replay_drop(pool);
    NC_ASSERT(!ip.len && !res.accept_endpoint);
    nc_stats st;
    nc_engine_stats(receiver, &st);
    NC_ASSERT(st.endpoint.port == nc_test_source.port &&
              !memcmp(st.endpoint.ipv4, nc_test_source.ipv4, 4));
    NC_ASSERT(st.drops == 1);

    /* Third copy after commit MUST be rejected immediately by pre-filter. */
    nc_rx_prepared p2 = {0};
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len},
        alt_from, now, nc_rx_decrypt_slot_cap(pool), &p2) == NC_RX_PREPARE_REPLAY);
    nc_engine_stats(receiver, &st);
    NC_ASSERT(st.drops == 2);

    NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);
    pthread_cond_destroy(&barrier.cv);
    pthread_mutex_destroy(&barrier.m);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

typedef struct {
    pthread_mutex_t m;
    pthread_cond_t cv;
    bool entered, release;
} rekey_pause_state;

static void rekey_pause_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)worker_id; (void)counter;
    rekey_pause_state *st = opaque;
    pthread_mutex_lock(&st->m);
    st->entered = true;
    pthread_cond_signal(&st->cv);
    while (!st->release) pthread_cond_wait(&st->cv, &st->m);
    pthread_mutex_unlock(&st->m);
}

static void rekey_while_packet_in_flight_safe_refcount(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    nc_rx_decrypt *pool = NULL;
    NC_ASSERT(nc_rx_decrypt_create(2, sb.mtu, &pool) == 0);
    rekey_pause_state pause = { .m = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER };
    nc_rx_decrypt_test_set_hook(pool, rekey_pause_hook, &pause);
    NC_ASSERT(nc_rx_decrypt_start(pool) == 0);

    uint8_t old_wire[1600];
    size_t old_len = seal_one(sender, now, 0x11, old_wire);
    nc_rx_prepared prep = {0};
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){old_wire, old_len},
        nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &prep, nc_test_source, now) == 0);
    nc_wipe(prep.frame.body, prep.frame.body_len);

    /* Wait until worker 0 is actively inside decrypt holding the old key handle. */
    pthread_mutex_lock(&pause.m);
    while (!pause.entered) pthread_cond_wait(&pause.cv, &pause.m);
    pthread_mutex_unlock(&pause.m);

    /* Perform TWO full rekeys so key 1 is completely evicted via key_clear() in nc_wg! */
    now.mono_ms += 5000; now.unix_sec += 5;
    nc_engine_rebind(sender);
    nc_test_exchange(sender, receiver, now);
    now.mono_ms += 5000; now.unix_sec += 5;
    nc_engine_rebind(sender);
    nc_test_exchange(sender, receiver, now);

    /* Now release worker 0 — must finish decrypting with old key_ref with ZERO UAF! */
    pthread_mutex_lock(&pause.m);
    pause.release = true;
    pthread_cond_broadcast(&pause.cv);
    pthread_mutex_unlock(&pause.m);

    NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
    nc_rx_decrypt_done item = {0};
    NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item) && item.auth_ok);

    /* Commit must safely drop stale-key packet without mutating new key! */
    uint8_t out_ip[1600];
    nc_buf ip = {out_ip, sizeof out_ip, 0};
    nc_rx_result res = {0};
    NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
        (nc_span){item.plain, item.plain_len},
        item.key_serial, item.key_birth, item.key_local,
        item.counter, item.wire_len, item.from, now, &ip, &res) == NC_AUTH);
    nc_rx_decrypt_consume_head(pool); /* Releases final refcount on key 1 handle! */
    NC_ASSERT(!ip.len && !res.accept_endpoint);

    /* Disable hook and verify new key traffic offloads & commits cleanly. */
    nc_rx_decrypt_test_set_hook(pool, NULL, NULL);
    uint8_t new_wire[1600];
    size_t new_len = seal_one(sender, now, 0x99, new_wire);
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){new_wire, new_len},
        nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &prep, nc_test_source, now) == 0);
    nc_wipe(prep.frame.body, prep.frame.body_len);
    NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item) && item.auth_ok);
    NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
        (nc_span){item.plain, item.plain_len},
        item.key_serial, item.key_birth, item.key_local,
        item.counter, item.wire_len, item.from, now, &ip, &res) == NC_OK);
    nc_rx_decrypt_consume_head(pool);
    uint8_t expected_ip[40];
    make_udp_ip(expected_ip, 0x99);
    NC_ASSERT(ip.len == sizeof expected_ip && !memcmp(ip.data, expected_ip, sizeof expected_ip));

    NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);
    pthread_cond_destroy(&pause.cv);
    pthread_mutex_destroy(&pause.m);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

typedef struct {
    pthread_mutex_t m;
    pthread_cond_t cv;
    bool hold;
} ring_hold_state;

static void ring_hold_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)worker_id; (void)counter;
    ring_hold_state *st = opaque;
    pthread_mutex_lock(&st->m);
    while (st->hold) pthread_cond_wait(&st->cv, &st->m);
    pthread_mutex_unlock(&st->m);
}

static void keepalive_handshake_ring_full_and_stop_cleanup(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    /* 1. Verify keepalive (0-byte payload) returns FALLBACK. */
    uint8_t ka_wire[1600];
    nc_buf ka_buf = {ka_wire, sizeof ka_wire, 0};
    nc_kind kind = 0;
    sender->want_keepalive = true;
    nc_engine_tick(sender, now);
    NC_ASSERT(nc_engine_next(sender, now, &ka_buf, &kind) == NC_OK && kind == NC_TRANSPORT);
    nc_engine_sent(sender, NC_OK, now);
    nc_rx_prepared prep = {0};
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){ka_wire, ka_buf.len},
        nc_test_source, now, 2048, &prep) == NC_RX_PREPARE_FALLBACK);
    nc_wipe(prep.frame.body, prep.frame.body_len);

    /* 2. Verify handshake INIT returns FALLBACK (advance past REKEY_TIMEOUT). */
    now.mono_ms += 6000; now.unix_sec += 6;
    nc_engine_tick(sender, now);
    nc_engine_rebind(sender);
    nc_engine_tick(sender, now);
    uint8_t init_wire[1600];
    nc_buf init_buf = {init_wire, sizeof init_wire, 0};
    NC_ASSERT(nc_engine_next(sender, now, &init_buf, &kind) == NC_OK && kind == NC_INIT);
    nc_engine_sent(sender, NC_OK, now);
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){init_wire, init_buf.len},
        nc_test_source, now, 2048, &prep) == NC_RX_PREPARE_FALLBACK);
    nc_wipe(prep.frame.body, prep.frame.body_len);

    /* 3. Verify ring-full returns -1/EAGAIN and clean stop with in-flight slots leaks nothing. */
    nc_rx_decrypt *pool = NULL;
    NC_ASSERT(nc_rx_decrypt_create(2, sb.mtu, &pool) == 0);
    ring_hold_state hold = { .m = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER, .hold = true };
    nc_rx_decrypt_test_set_hook(pool, ring_hold_hook, &hold);
    NC_ASSERT(nc_rx_decrypt_start(pool) == 0);

    /* Re-establish a fresh pair for filling all 128 slots. */
    now.mono_ms += 6000; now.unix_sec += 6;
    nc_engine_tick(sender, now);
    nc_engine_rebind(sender);
    nc_test_exchange(sender, receiver, now);

    uint8_t wire[1600];
    for (unsigned i = 0; i < NC_RX_DECRYPT_CAP; ++i) {
        size_t len = seal_one(sender, now, (uint8_t)i, wire);
        NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len},
            nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
        NC_ASSERT(nc_rx_decrypt_submit(pool, &prep, nc_test_source, now) == 0);
        nc_wipe(prep.frame.body, prep.frame.body_len);
    }
    NC_ASSERT(nc_rx_decrypt_full(pool));
    size_t extra_len = seal_one(sender, now, 0xfe, wire);
    NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, extra_len},
        nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
    NC_ASSERT(nc_rx_decrypt_submit(pool, &prep, nc_test_source, now) == -1 && errno == EAGAIN);
    nc_wipe(prep.frame.body, prep.frame.body_len);

    /* Release workers and immediately stop WITHOUT draining: must join cleanly and release all 128 key refs! */
    pthread_mutex_lock(&hold.m);
    hold.hold = false;
    pthread_cond_broadcast(&hold.cv);
    pthread_mutex_unlock(&hold.m);

    NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_joined(pool));
    NC_ASSERT(!nc_rx_decrypt_in_flight(pool));
    NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);
    pthread_cond_destroy(&hold.cv);
    pthread_mutex_destroy(&hold.m);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void stop_after_empty_probe_finishes_published_rx_slots(void) {
    for (unsigned workers = 1; workers <= 2; ++workers) {
        nc_test_linux_reset();
        size_t baseline = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, workers);
        nc_rx_decrypt *pool = NULL;
        atomic_uint waiting = 0;
        NC_ASSERT(!nc_rx_decrypt_create(workers, sb.mtu, &pool));
        nc_rx_decrypt_test_hold_empty_until_stop(pool, &waiting);
        NC_ASSERT(!nc_rx_decrypt_start(pool));
        /* Every worker has already probed its empty next slot. Publish a
         * final odd-sized batch and stop before any worker probes again. */
        for (unsigned i = 0; i < 10000 && atomic_load(&waiting) != workers; ++i) usleep(100);
        NC_ASSERT(atomic_load(&waiting) == workers);
        for (unsigned i = 0; i < 5; ++i) {
            uint8_t wire[1600];
            size_t len = seal_one(sender, now, (uint8_t)i, wire);
            nc_rx_prepared prep = {0};
            NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len}, nc_test_source, now,
                nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
            NC_ASSERT(!nc_rx_decrypt_submit(pool, &prep, nc_test_source, now));
            nc_wipe(prep.frame.body, prep.frame.body_len);
        }
        NC_ASSERT(!nc_rx_decrypt_stop(pool) && !nc_rx_decrypt_in_flight(pool));
        nc_rx_decrypt_stats stats;
        NC_ASSERT(!nc_rx_decrypt_statistics(pool, &stats) && stats.offloaded == 5);
        NC_ASSERT(stats.worker_packets[0] == (workers == 1 ? 5u : 3u));
        NC_ASSERT(stats.worker_packets[1] == (workers == 1 ? 0u : 2u));
        NC_ASSERT(!nc_rx_decrypt_error(pool) && !nc_rx_decrypt_destroy(pool));
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(nc_test_crypto_live() == baseline);
    }
}

static uint8_t loop_delivered[256];
static unsigned loop_delivered_count;
static void loop_record_tun(nc_span ip) {
    NC_ASSERT(ip.len == 40 && loop_delivered_count < 256);
    loop_delivered[loop_delivered_count++] = (uint8_t)(ip.data[28] ^ 28u);
}

static int run_captured(nc_linux *io, nc_engine *e, char *log, size_t cap) {
    FILE *capture = tmpfile(), *saved = fdopen(dup(STDERR_FILENO), "w");
    NC_ASSERT(capture && saved);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture), STDERR_FILENO) >= 0);
    int rc = nc_linux_run(io, e);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(saved), STDERR_FILENO) >= 0 && !fclose(saved));
    rewind(capture);
    size_t n = fread(log, 1, cap - 1, capture);
    log[n] = 0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    return rc;
}

static atomic_uint late_rx_waiting;

static void wait_empty_rx(unsigned turn) {
    if (turn != 1) return;
    for (unsigned i = 0; i < 10000 && !atomic_load(&late_rx_waiting); ++i) usleep(100);
    NC_ASSERT(atomic_load(&late_rx_waiting) == 1);
}

static void late_rx_crypto_failure_at_shutdown(void) {
    for (unsigned fatal = 0; fatal <= 1; ++fatal) {
        nc_test_linux_reset();
        size_t baseline = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);
        nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}}, .rx_decrypt_workers = 1};
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK);
        nc_rx_decrypt *pool = io->tunnel.rx_decrypt;
        uint8_t wire[1600];
        size_t len = seal_one(sender, now, 1, wire);
        if (fatal) NC_ASSERT(nc_test_reset_rx_cipher(receiver->wg->current->rx_handle));
        else wire[len - 1] ^= 1; /* NC_AUTH during shutdown is not fatal. */
        atomic_store(&late_rx_waiting, 0);
        nc_rx_decrypt_test_hold_empty_until_stop(pool, &late_rx_waiting);
        nc_test_clock(now);
        nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
        nc_test_poll_script(1, wait_empty_rx);
        char log[16384];
        int rc = run_captured(io, receiver, log, sizeof log);
        nc_rx_decrypt_stats stats;
        NC_ASSERT(nc_linux_workers_joined(io) && !nc_rx_decrypt_in_flight(pool));
        NC_ASSERT(!nc_rx_decrypt_statistics(pool, &stats) && stats.worker_packets[0] == 1);
        NC_ASSERT(nc_rx_decrypt_error(pool) == (fatal ? EIO : 0));
        NC_ASSERT(rc == (fatal ? 1 : 0));
        NC_ASSERT(!!strstr(log, "error field=RX_decrypt ") == fatal);
        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == baseline);
    }
}

static void loop_integration_and_diag_rows(void) {
    for (unsigned workers = 0; workers <= 2; ++workers) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        loop_delivered_count = 0;
        memset(loop_delivered, 0, sizeof loop_delivered);

        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, workers);

        nc_netplan plan = {
            .route_count = 1,
            .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}},
            .disable_udp_service_diagnostics = true,
            .udp_connect = true,
            .udp_syscall_cheap = true,
            .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
            .rx_decrypt_workers = workers
        };
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io);
        nc_test_tun_write_hook(loop_record_tun);
        nc_test_clock(now);

        /* Feed 6 valid packets, 1 bad-tag packet, 1 duplicate of packet 0, 1 keepalive, 2 more valid packets. */
        uint8_t wire[1600], dup_wire[1600], bad_wire[1600];
        size_t dup_len = 0, bad_len = 0;
        for (unsigned i = 0; i < 6; ++i) {
            size_t len = seal_one(sender, now, (uint8_t)(10 + i), wire);
            if (i == 0) { memcpy(dup_wire, wire, len); dup_len = len; }
            if (i == 1) { memcpy(bad_wire, wire, len); bad_wire[len - 1] ^= 0x55; bad_len = len; }
            nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
        }
        nc_test_rx((nc_span){bad_wire, bad_len}, nc_test_source, 0);
        nc_test_rx((nc_span){dup_wire, dup_len}, nc_test_source, 0);

        /* Keepalive (0-byte transport -> fallback when workers > 0) */
        sender->want_keepalive = true;
        nc_buf ka = {wire, sizeof wire, 0};
        nc_kind kind = 0;
        nc_engine_tick(sender, now);
        NC_ASSERT(nc_engine_next(sender, now, &ka, &kind) == NC_OK && kind == NC_TRANSPORT);
        nc_engine_sent(sender, NC_OK, now);
        nc_test_rx((nc_span){wire, ka.len}, nc_test_source, 0);

        for (unsigned i = 6; i < 8; ++i) {
            size_t len = seal_one(sender, now, (uint8_t)(10 + i), wire);
            nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
        }

        nc_test_poll_script(12, NULL);
        char log[16384];
        NC_ASSERT(run_captured(io, receiver, log, sizeof log) == 0);
        nc_test_tun_write_hook(NULL);

        /* Strict FIFO delivery of all 8 valid IP packets in all modes! */
        NC_ASSERT(loop_delivered_count == 8);
        for (unsigned i = 0; i < 8; ++i) NC_ASSERT(loop_delivered[i] == (uint8_t)(10 + i));

        if (workers == 0) {
            /* Default mode MUST NOT emit rx_decrypt_workers or thread_cpu role=decrypt! */
            NC_ASSERT(!strstr(log, "rx_decrypt_workers="));
            NC_ASSERT(!strstr(log, "thread_cpu role=decrypt"));
        } else {
            char expected_prefix[64];
            snprintf(expected_prefix, sizeof expected_prefix, "io_diag rx_decrypt_workers=%u ", workers);
            NC_ASSERT(strstr(log, expected_prefix) != NULL);
            NC_ASSERT(strstr(log, "rx_decrypt_offloaded=") != NULL);
            NC_ASSERT(strstr(log, "rx_decrypt_fallback=1 ") != NULL);
            NC_ASSERT(strstr(log, "rx_decrypt_auth_drops=1 ") != NULL);
            NC_ASSERT(strstr(log, "rx_decrypt_replay_drops=1 rx_decrypt_spin=0\n") != NULL);
            NC_ASSERT(strstr(log, "thread_cpu role=decrypt ") != NULL);
            if (workers == 2) NC_ASSERT(strstr(log, "thread_cpu role=decrypt2 ") != NULL);
            else NC_ASSERT(!strstr(log, "thread_cpu role=decrypt2 "));
        }

        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

static void check_cli_error(char **argv, int argc, const char *field, const char *reason) {
    char buf[1024] = {0};
    FILE *err = fmemopen(buf, sizeof buf - 1, "w");
    NC_ASSERT(err);
    nc_netplan p = {0};
    NC_ASSERT(nc_test_cli_plan(argc, argv, err, &p) == 2);
    fclose(err);
    char expected_field[128], expected_reason[128];
    snprintf(expected_field, sizeof expected_field, "field=%s ", field);
    snprintf(expected_reason, sizeof expected_reason, "reason=%s\n", reason);
    NC_ASSERT(strstr(buf, expected_field) && strstr(buf, expected_reason));
}

static void cli_flags_and_pinning(void) {
    nc_test_linux_reset();
    nc_netplan p = {0};
    char errbuf[1024] = {0};
    FILE *err = fmemopen(errbuf, sizeof errbuf - 1, "w");
    NC_ASSERT(err);

    /* Valid 0 / 1 / 2 */
    for (unsigned w = 0; w <= 2; ++w) {
        char val[4];
        snprintf(val, sizeof val, "%u", w);
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", val};
        NC_ASSERT(nc_test_cli_plan(5, args, err, &p) == 0 && p.rx_decrypt_workers == w);
    }

    /* Valid --cpu-pin decrypt=1 with workers=1 (order independent) */
    {
        char *args[] = {"nc", "--config", "synthetic", "--cpu-pin", "decrypt=1",
                        "--rx-decrypt-workers", "1", "--cpu-pin", "owner=0"};
        NC_ASSERT(nc_test_cli_plan(9, args, err, &p) == 0);
        NC_ASSERT(p.rx_decrypt_workers == 1 && p.cpu_affinity && p.cpu_owner == 0 &&
                  p.cpu_decrypt_set && p.cpu_decrypt == 1 && !p.cpu_decrypt2_set);
    }

    /* Valid --cpu-pin decrypt=1 and decrypt2=2 with workers=2 */
    {
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "2",
                        "--cpu-pin", "owner=3", "--cpu-pin", "decrypt=0", "--cpu-pin", "decrypt2=2"};
        NC_ASSERT(nc_test_cli_plan(11, args, err, &p) == 0);
        NC_ASSERT(p.rx_decrypt_workers == 2 && p.cpu_owner == 3 &&
                  p.cpu_decrypt_set && p.cpu_decrypt == 0 &&
                  p.cpu_decrypt2_set && p.cpu_decrypt2 == 2);
    }

    /* Valid --cpu-affinity owner=3,decrypt=0,decrypt2=2 */
    {
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "2",
                        "--cpu-affinity", "owner=3,decrypt=0,decrypt2=2"};
        NC_ASSERT(nc_test_cli_plan(7, args, err, &p) == 0);
        NC_ASSERT(p.cpu_decrypt_set && p.cpu_decrypt == 0 &&
                  p.cpu_decrypt2_set && p.cpu_decrypt2 == 2 && p.rx_decrypt_spin == 0);
    }
    /* Valid --rx-decrypt-spin values: 0, 1536, 4096 */
    {
        const unsigned spin_vals[] = {0u, 1536u, NC_RX_DECRYPT_MAX_SPIN};
        for (size_t i = 0; i < sizeof spin_vals / sizeof spin_vals[0]; ++i) {
            char sval[16];
            snprintf(sval, sizeof sval, "%u", spin_vals[i]);
            char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                            "--rx-decrypt-spin", sval};
            NC_ASSERT(nc_test_cli_plan(7, args, err, &p) == 0 &&
                      p.rx_decrypt_workers == 1 && p.rx_decrypt_spin == spin_vals[i]);
        }
    }
    fclose(err);

    /* Invalid --rx-decrypt-spin values and combinations */
    {
        const char *bad_spins[] = {"4097", "999999", "-1", "abc", "", "01"};
        for (size_t i = 0; i < sizeof bad_spins / sizeof bad_spins[0]; ++i) {
            char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                            "--rx-decrypt-spin", (char *)bad_spins[i]};
            check_cli_error(args, 7, "rx_decrypt_spin", "range");
        }
        char *missing[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1", "--rx-decrypt-spin"};
        check_cli_error(missing, 6, "rx_decrypt_spin", "required");
        char *dup[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                       "--rx-decrypt-spin", "16", "--rx-decrypt-spin", "32"};
        check_cli_error(dup, 9, "rx_decrypt_spin", "duplicate");
        char *no_wk[] = {"nc", "--config", "synthetic", "--rx-decrypt-spin", "16"};
        check_cli_error(no_wk, 5, "rx_decrypt_spin", "requires_rx_decrypt_workers");
        char *zero_wk[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "0", "--rx-decrypt-spin", "0"};
        check_cli_error(zero_wk, 7, "rx_decrypt_spin", "requires_rx_decrypt_workers");
        char *multi[] = {"nc", "--config", "a.conf", "--config", "b.conf", "--rx-decrypt-spin", "16"};
        check_cli_error(multi, 7, "rx_decrypt_spin", "requires_rx_decrypt_workers");
    }

    /* Valid and invalid --rx-decrypt-min-bytes values and combinations */
    {
        char buf[1024] = {0};
        FILE *err2 = fmemopen(buf, sizeof buf - 1, "w");
        NC_ASSERT(err2);
        const char *min_strs[] = {"0", "128", "2048"};
        const unsigned min_vals[] = {0u, 128u, 2048u};
        for (size_t i = 0; i < 3; ++i) {
            nc_netplan p = {0};
            char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                            "--rx-decrypt-min-bytes", (char *)min_strs[i]};
            NC_ASSERT(nc_test_cli_plan(7, args, err2, &p) == 0 &&
                      p.rx_decrypt_workers == 1 && p.rx_decrypt_min_bytes == min_vals[i]);
        }
        fclose(err2);

        const char *bad_mins[] = {"2049", "999999", "-1", "abc", "", "01"};
        for (size_t i = 0; i < sizeof bad_mins / sizeof bad_mins[0]; ++i) {
            char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                            "--rx-decrypt-min-bytes", (char *)bad_mins[i]};
            check_cli_error(args, 7, "rx_decrypt_min_bytes", "range");
        }
        char *missing[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1", "--rx-decrypt-min-bytes"};
        check_cli_error(missing, 6, "rx_decrypt_min_bytes", "required");
        char *dup[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                       "--rx-decrypt-min-bytes", "64", "--rx-decrypt-min-bytes", "128"};
        check_cli_error(dup, 9, "rx_decrypt_min_bytes", "duplicate");
        char *no_wk[] = {"nc", "--config", "synthetic", "--rx-decrypt-min-bytes", "128"};
        check_cli_error(no_wk, 5, "rx_decrypt_min_bytes", "requires_rx_decrypt_workers");
        char *zero_wk[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "0", "--rx-decrypt-min-bytes", "0"};
        check_cli_error(zero_wk, 7, "rx_decrypt_min_bytes", "requires_rx_decrypt_workers");
        char *multi[] = {"nc", "--config", "a.conf", "--config", "b.conf", "--rx-decrypt-min-bytes", "128"};
        check_cli_error(multi, 7, "rx_decrypt_min_bytes", "requires_rx_decrypt_workers");
    }

    /* Invalid values */
    const char *bad_vals[] = {"3", "-1", "abc", "", "01"};
    for (size_t i = 0; i < sizeof bad_vals / sizeof bad_vals[0]; ++i) {
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", (char *)bad_vals[i]};
        check_cli_error(args, 5, "rx_decrypt_workers", "range");
    }
    {
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers"};
        check_cli_error(args, 4, "rx_decrypt_workers", "required");
    }
    {
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1", "--rx-decrypt-workers", "2"};
        check_cli_error(args, 7, "rx_decrypt_workers", "duplicate");
    }
    /* A tunnel group accepts per-tunnel decrypt pools; encrypt pools only
     * without the shared sender thread. */
    {
        char buf[512] = {0};
        FILE *err = fmemopen(buf, sizeof buf - 1, "w");
        NC_ASSERT(err);
        nc_netplan p = {0};
        char *args[] = {"nc", "--config", "a.conf", "--config", "b.conf", "--rx-decrypt-workers", "2",
                        "--rx-decrypt-spin", "16", "--rx-decrypt-min-bytes", "128"};
        NC_ASSERT(nc_test_cli_plan(11, args, err, &p) == 0 && p.rx_decrypt_workers == 2 &&
                  p.rx_decrypt_spin == 16 && p.rx_decrypt_min_bytes == 128);
        fclose(err);
        char *sender[] = {"nc", "--config", "a.conf", "--config", "b.conf", "--udp-sender", "thread",
                          "--tx-encrypt-workers", "1"};
        check_cli_error(sender, 9, "tx_encrypt_workers", "multi_unsupported");
    }
    /* decrypt pin without rx-decrypt-workers */
    {
        char *args[] = {"nc", "--config", "synthetic", "--cpu-pin", "owner=0", "--cpu-pin", "decrypt=1"};
        check_cli_error(args, 7, "cpu_affinity", "decrypt_requires_rx_decrypt_workers");
    }
    /* decrypt2 pin with workers=1 */
    {
        char *args[] = {"nc", "--config", "synthetic", "--rx-decrypt-workers", "1",
                        "--cpu-pin", "owner=0", "--cpu-pin", "decrypt=1", "--cpu-pin", "decrypt2=2"};
        check_cli_error(args, 11, "cpu_affinity", "decrypt2_requires_two_rx_decrypt_workers");
    }

    /* Netplan validation: manual affinity requires explicit pins for active decrypt workers */
    nc_settings s;
    nc_test_settings(&s);
    nc_netplan np = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 1}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .rx_decrypt_workers = 1,
        .cpu_affinity = true,
        .cpu_owner = 0
    };
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_INVALID);
    np.cpu_decrypt_set = true; np.cpu_decrypt = 1;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_OK);
    np.rx_decrypt_workers = 2;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_INVALID);
    np.cpu_decrypt2_set = true; np.cpu_decrypt2 = 2;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_OK);
    np.rx_decrypt_spin = 1536;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_OK);
    np.rx_decrypt_spin = NC_RX_DECRYPT_MAX_SPIN + 1u;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_INVALID);
    np.rx_decrypt_spin = 64;
    np.rx_decrypt_workers = 0;
    np.cpu_decrypt_set = np.cpu_decrypt2_set = false;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_INVALID);
    np.rx_decrypt_workers = 2;
    np.cpu_decrypt_set = np.cpu_decrypt2_set = true;
    np.rx_decrypt_min_bytes = 128;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_OK);
    np.rx_decrypt_min_bytes = NC_RX_DECRYPT_MAX_MIN_BYTES + 1u;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_INVALID);
    np.rx_decrypt_min_bytes = 128;
    np.rx_decrypt_workers = 0;
    np.cpu_decrypt_set = np.cpu_decrypt2_set = false;
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_INVALID);
    np.rx_decrypt_workers = 2;
    np.cpu_decrypt_set = np.cpu_decrypt2_set = true;

    /* Pool set_spin validation and EBUSY while running */
    nc_rx_decrypt *pool = NULL;
    NC_ASSERT(nc_rx_decrypt_create(1, 1420, &pool) == 0);
    NC_ASSERT(nc_rx_decrypt_spin(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_set_spin(pool, NC_RX_DECRYPT_MAX_SPIN + 1u) < 0 && errno == EINVAL);
    NC_ASSERT(nc_rx_decrypt_set_spin(pool, 64) == 0 && nc_rx_decrypt_spin(pool) == 64);
    NC_ASSERT(nc_rx_decrypt_start(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_set_spin(pool, 0) < 0 && errno == EBUSY);
    NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
    NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);

    /* A group gives each tunnel its own decrypt pool with the same roles. */
    nc_settings s2 = s;
    s2.sk[1] ^= 1;
    s2.addresses[0].addr[3] = 4;
    const nc_settings *group[] = {&s, &s2};
    NC_ASSERT(nc_netplan_validate(&s, &np) == NC_OK);
    NC_ASSERT(nc_netplan_validate_group(group, 2, &np) == NC_OK);
    /* Encrypt pools in a group only send directly, never via the sender FIFO. */
    nc_netplan tx = np;
    tx.tx_encrypt_workers = 1;
    tx.udp_sender_mode = NC_UDP_SENDER_THREAD;
    tx.cpu_sender_set = true; tx.cpu_sender = 3;
    tx.cpu_encrypt_set = true; tx.cpu_encrypt = 0;
    NC_ASSERT(nc_netplan_validate(&s, &tx) == NC_OK);
    NC_ASSERT(nc_netplan_validate_group(group, 2, &tx) == NC_INVALID);
    tx.udp_sender_mode = NC_UDP_SENDER_INLINE;
    tx.cpu_sender_set = false; tx.cpu_sender = 0;
    NC_ASSERT(nc_netplan_validate(&s, &tx) == NC_OK);
    NC_ASSERT(nc_netplan_validate_group(group, 2, &tx) == NC_OK);
}

static void delay_first_packet_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)opaque;
    if (worker_id == 0u && counter == 1u) {
        struct timespec ts = {0, 25000000}; /* 25ms so owner fills all 128 slots */
        nanosleep(&ts, NULL);
    }
}

static void ring_full_fallback_end_to_end_strict_fifo(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    loop_delivered_count = 0;
    memset(loop_delivered, 0, sizeof loop_delivered);

    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .disable_udp_service_diagnostics = true,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .udp_rx_budget = 32,
        .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
        .rx_decrypt_workers = 2,
        .rx_decrypt_spin = 64
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tunnel.rx_decrypt);
    nc_rx_decrypt_test_set_hook(io->tunnel.rx_decrypt, delay_first_packet_hook, NULL);
    nc_test_tun_write_hook(loop_record_tun);
    nc_test_clock(now);

    enum { TOTAL = 136 };
    uint8_t wire[1600];
    for (unsigned i = 0; i < TOTAL; ++i) {
        size_t len = seal_one(sender, now, (uint8_t)(i + 1), wire);
        nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    }

    nc_test_poll_script(64, NULL);
    char log[16384];
    NC_ASSERT(run_captured(io, receiver, log, sizeof log) == 0);
    nc_test_tun_write_hook(NULL);

    NC_ASSERT(loop_delivered_count == TOTAL);
    for (unsigned i = 0; i < TOTAL; ++i)
        NC_ASSERT(loop_delivered[i] == (uint8_t)(i + 1));

    const char *fb = strstr(log, "rx_decrypt_fallback=");
    NC_ASSERT(fb != NULL);
    unsigned long fallback_count = strtoul(fb + strlen("rx_decrypt_fallback="), NULL, 10);
    NC_ASSERT(fallback_count >= 1);
    NC_ASSERT(strstr(log, "rx_decrypt_auth_drops=0 ") != NULL);
    NC_ASSERT(strstr(log, "rx_decrypt_replay_drops=0 rx_decrypt_spin=64\n") != NULL);

    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void full_ring_and_blocked_tun_count_one_deferred_fallback(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);
    protect_pair(sender, receiver);
    nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .rx_decrypt_workers = 2,
        .disable_udp_service_diagnostics = true};
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK);
    nc_rx_decrypt *d = io->tunnel.rx_decrypt;
    NC_ASSERT(!nc_rx_decrypt_start(d));
    nc_test_clock(now);
    loop_delivered_count = 0;
    nc_test_tun_write_hook(loop_record_tun);
    /* Hold all slots on the owner, with at least the head ready. The
     * extra datagram arrives just as TUN blocks the first completion. */
    uint8_t wire[1600];
    for (unsigned i = 0; i < NC_RX_DECRYPT_CAP; ++i) {
        size_t len = seal_one(sender, now, (uint8_t)i, wire);
        nc_rx_prepared prep;
        NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len}, nc_test_source, now,
            nc_rx_decrypt_slot_cap(d), &prep) == NC_RX_PREPARE_OFFLOAD);
        NC_ASSERT(!nc_rx_decrypt_submit(d, &prep, nc_test_source, now));
        nc_wipe(prep.frame.body, prep.frame.body_len);
    }
    NC_ASSERT(nc_rx_decrypt_full(d) && !nc_rx_decrypt_wait_head(d));
    size_t len = seal_one(sender, now, NC_RX_DECRYPT_CAP, wire);
    size_t starts = nc_test_crypto_counts().stream_inits;
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    nc_test_tun_again_once();
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    NC_ASSERT(nc_rx_decrypt_has_deferred(d) && io->tunnel.tun_pending_len && !loop_delivered_count);
    nc_test_tun_again_once();
    NC_ASSERT(nc_test_linux_retry_tun(io) == NC_OK && io->tunnel.tun_pending_len);
    NC_ASSERT(nc_test_linux_retry_tun(io) == NC_OK && !io->tunnel.tun_pending_len);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    NC_ASSERT(!nc_rx_decrypt_has_deferred(d) && !nc_rx_decrypt_in_flight(d));
    NC_ASSERT(loop_delivered_count == NC_RX_DECRYPT_CAP + 1);
    NC_ASSERT(nc_test_crypto_counts().stream_inits == starts + 1);
    for (unsigned i = 0; i < loop_delivered_count; ++i) NC_ASSERT(loop_delivered[i] == i);
    nc_rx_decrypt_stats stats;
    NC_ASSERT(!nc_rx_decrypt_stop(d) && !nc_rx_decrypt_statistics(d, &stats));
    NC_ASSERT(stats.offloaded == NC_RX_DECRYPT_CAP && stats.fallback == 1);
    nc_test_tun_write_hook(NULL);
    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == crypto_base);
}

static uint8_t tcp_delivered[16];
static unsigned tcp_delivered_count;
static void tcp_record_tun(nc_span ip) {
    NC_ASSERT(ip.len == 52 && tcp_delivered_count < 16);
    tcp_delivered[tcp_delivered_count++] = ip.data[40];
}

static void make_tcp_ip(uint8_t ip[52], uint32_t seq, uint8_t tag) {
    memset(ip, 0, 52);
    ip[0] = 0x45;
    ip[3] = 52;
    ip[8] = 64;
    ip[9] = 6; /* TCP */
    memcpy(ip + 12, "\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01", 8);
    ip[20] = 0x01; ip[21] = 0xbb; /* sport 443 */
    ip[22] = 0xc0; ip[23] = 0x01; /* dport 49153 */
    ip[24] = (uint8_t)(seq >> 24); ip[25] = (uint8_t)(seq >> 16);
    ip[26] = (uint8_t)(seq >> 8); ip[27] = (uint8_t)seq;
    ip[32] = 0x50; /* data offset = 20 bytes */
    ip[33] = 0x10; /* ACK */
    memset(ip + 40, tag, 12);
}

static size_t seal_tcp(nc_engine *sender, nc_time now, uint32_t seq, uint8_t tag, uint8_t wire[1600]) {
    uint8_t ip[52];
    make_tcp_ip(ip, seq, tag);
    nc_engine_tick(sender, now);
    NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, sizeof ip}, now) == NC_OK);
    nc_buf out = {wire, 1600, 0};
    nc_kind kind = 0;
    NC_ASSERT(nc_engine_next(sender, now, &out, &kind) == NC_OK && kind == NC_TRANSPORT);
    nc_engine_sent(sender, NC_OK, now);
    return out.len;
}

static void loop_rx_reorder_service_with_2_workers(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    tcp_delivered_count = 0;
    memset(tcp_delivered, 0, sizeof tcp_delivered);

    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .disable_udp_service_diagnostics = true,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .rx_reorder = NC_RX_REORDER_SERVICE,
        .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
        .rx_decrypt_workers = 2
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tunnel.rx_decrypt && io->tunnel.rx_reorder);
    nc_test_tun_write_hook(tcp_record_tun);
    nc_test_clock(now);

    uint8_t wires[6][1600];
    size_t lens[6];
    for (unsigned i = 0; i < 6; ++i)
        lens[i] = seal_tcp(sender, now, 1000u + i * 12u, (uint8_t)(0x30 + i), wires[i]);

    /* Deliver out-of-order: 0, 2, 1, 4, 3, 5 -> rx_reorder service restores 0..5. */
    const unsigned order[6] = {0, 2, 1, 4, 3, 5};
    for (unsigned i = 0; i < 6; ++i)
        nc_test_rx((nc_span){wires[order[i]], lens[order[i]]}, nc_test_source, 0);

    nc_test_poll_script(12, NULL);
    char log[16384];
    NC_ASSERT(run_captured(io, receiver, log, sizeof log) == 0);
    nc_test_tun_write_hook(NULL);

    NC_ASSERT(tcp_delivered_count == 6);
    for (unsigned i = 0; i < 6; ++i)
        NC_ASSERT(tcp_delivered[i] == (uint8_t)(0x30 + i));
    NC_ASSERT(strstr(log, "io_diag rx_decrypt_workers=2 rx_decrypt_offloaded=6 ") != NULL);
    NC_ASSERT(strstr(log, " rx_decrypt_spin=0\n") != NULL);

    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void make_sized_udp_ip(uint8_t *ip, size_t ip_len, uint8_t tag) {
    NC_ASSERT(ip_len >= 40 && ip_len <= 1280);
    memset(ip, 0, ip_len);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(ip_len >> 8);
    ip[3] = (uint8_t)(ip_len & 0xffu);
    ip[8] = 64;
    ip[9] = 17;
    memcpy(ip + 12, "\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01", 8);
    ip[20] = 0x12; ip[21] = 0x34;
    ip[22] = 0x56; ip[23] = 0x78;
    size_t ulen = ip_len - 20;
    ip[24] = (uint8_t)(ulen >> 8); ip[25] = (uint8_t)(ulen & 0xffu);
    for (size_t i = 28; i < ip_len; ++i) ip[i] = (uint8_t)(tag ^ (uint8_t)i);
}

static size_t seal_sized(nc_engine *sender, nc_time now, uint8_t tag, size_t ip_len, uint8_t wire[1600]) {
    uint8_t ip[1280];
    make_sized_udp_ip(ip, ip_len, tag);
    nc_engine_tick(sender, now);
    NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, ip_len}, now) == NC_OK);
    nc_buf out = {wire, 1600, 0};
    nc_kind kind = 0;
    NC_ASSERT(nc_engine_next(sender, now, &out, &kind) == NC_OK && kind == NC_TRANSPORT);
    nc_engine_sent(sender, NC_OK, now);
    return out.len;
}

static void delay_large_packet_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)opaque;
    if (worker_id == 0u && counter == 3u) {
        struct timespec ts = {0, 5000000}; /* 5ms so subsequent small packet sees in_flight > 0 */
        nanosleep(&ts, NULL);
    }
}

static void sized_record_tun(nc_span ip) {
    NC_ASSERT(ip.len >= 40 && loop_delivered_count < 256);
    loop_delivered[loop_delivered_count++] = (uint8_t)(ip.data[28] ^ 28u);
}

/* A one-shot provider failure must not disappear into an unobserved
 * second decode. Include the full-body transform of an initiation. */
static void header_fault_is_not_sync_fallback(void) {
    for (unsigned init = 0; init < 2; ++init) for (unsigned fault = 1; fault <= (init ? 4u : 2u); ++fault) {
        nc_test_linux_reset();
        size_t baseline = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);
        protect_pair(sender, receiver);
        nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}}, .rx_decrypt_workers = 1, .rx_decrypt_min_bytes = 128};
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&receiver->s, &plan, &io) == NC_OK);
        uint8_t wire[1600];
        nc_buf out = {wire, sizeof wire, 0};
        if (init) {
            now.mono_ms += 6000;
            now.unix_sec += 6;
            nc_engine_rebind(sender);
            nc_engine_tick(sender, now);
            nc_kind kind;
            NC_ASSERT(nc_engine_next(sender, now, &out, &kind) == NC_OK && kind == NC_INIT);
            nc_engine_sent(sender, NC_OK, now);
        } else out.len = seal_one(sender, now, 0x51, wire);
        nc_stats before, after;
        nc_engine_stats(receiver, &before);
        nc_test_clock(now);
        nc_test_rx((nc_span){wire, out.len}, (nc_endpoint){{192, 0, 2, 45}, 2456}, 0);
        nc_test_crypto_fault(crypto, NC_CRYPTO, fault);
        nc_test_poll_script(4, NULL);
        char log[16384];
        NC_ASSERT(run_captured(io, receiver, log, sizeof log) == 1);
        char expected[64];
        snprintf(expected, sizeof expected, "drop field=engine_RX line=0 code=%d\n", (int)NC_CRYPTO);
        NC_ASSERT(strstr(log, expected));
        nc_engine_stats(receiver, &after);
        NC_ASSERT(before.rx == after.rx && before.drops + 1 == after.drops &&
                  before.endpoint.port == after.endpoint.port && !receiver->want_response);
        NC_ASSERT(!nc_test_tun_writes() && !nc_udp_retained(&io->tunnel) && io->tunnel.engine_rx_rejects == 1);
        nc_rx_decrypt_stats stats;
        NC_ASSERT(!nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &stats));
        NC_ASSERT(!stats.fallback && !stats.inline_small && !stats.offloaded);
        NC_ASSERT(nc_linux_close(io) == NC_OK);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == baseline);
    }
}

static void inline_header_budget(bool idle) {
    nc_test_linux_reset();
    size_t baseline = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);
    protect_pair(sender, receiver);
    nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .rx_decrypt_workers = 1, .rx_decrypt_min_bytes = 128,
        .tun_writer_mode = NC_TUN_WRITER_THREAD, .tun_writer_idle_inline = 1500,
        .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP};
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&receiver->s, &plan, &io) == NC_OK);
    sigset_t block, saved;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK, &block, &saved));
    int pair[2];
    NC_ASSERT(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer, pair[1]));
    uint8_t wire[1600];
    size_t len = seal_sized(sender, now, 0x37, idle ? 1228 : 40, wire);
    nc_span packet = {wire, len};
    nc_endpoint other = {{192, 0, 2, 42}, 4242};
    nc_test_clock(now);
    loop_delivered_count = 0;
    nc_test_tun_write_hook(sized_record_tun);
    nc_stats before, after;
    nc_engine_stats(receiver, &before);
    size_t starts = nc_test_crypto_counts().stream_inits;
    for (unsigned i = 0; i < 3; ++i) {
        if (i < 2) wire[len - 1] ^= 1; /* Bad tag, authentic packet, replay. */
        nc_test_rx(packet, i == 1 ? nc_test_source : other, 0);
        NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        nc_engine_stats(receiver, &after);
        NC_ASSERT(after.rx == before.rx + (i != 0) && after.drops == before.drops + 1 + (i == 2));
        NC_ASSERT(after.endpoint.port == nc_test_source.port && loop_delivered_count == (i != 0));
    }
    nc_test_tun_write_hook(NULL);
    NC_ASSERT(!nc_tun_writer_stop(io->tun_writer));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK, &saved, NULL) && !close(pair[0]) && !close(pair[1]));
    NC_ASSERT(loop_delivered[0] == 0x37 && after.rx_bytes - before.rx_bytes == len);
    nc_rx_decrypt_stats stats;
    NC_ASSERT(!nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &stats));
    NC_ASSERT(stats.inline_idle == (idle ? 2u : 0u) && stats.inline_small == (idle ? 0u : 2u));
    NC_ASSERT(!stats.offloaded && !stats.fallback && stats.auth_drops == 1 && stats.replay_drops == 1);
    NC_ASSERT(nc_test_crypto_counts().stream_inits == starts + 3);
    NC_ASSERT(nc_linux_close(io) == NC_OK);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == baseline);
}
static void small_inline_decodes_header_once(void) { inline_header_budget(false); }
static void idle_inline_decodes_header_once(void) { inline_header_budget(true); }

static void deferred_frame_owns_bytes_and_rechecks_replay(void) {
    nc_test_linux_reset();
    size_t baseline = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);
    protect_pair(sender, receiver);
    nc_rx_decrypt *d = NULL;
    NC_ASSERT(!nc_rx_decrypt_create(1, sb.mtu, &d));
    nc_endpoint other = {{192, 0, 2, 47}, 2345};
    uint8_t bytes[1600], delivered[64];
    nc_buf ip = {delivered, sizeof delivered, 0};
    nc_rx_result result;
    for (unsigned i = 0; i < 3; ++i) {
        nc_buf wire = {bytes, sizeof bytes, 0};
        if (!i) wire.len = seal_one(sender, now, 0x31, bytes);
        else {
            if (i == 1) sender->want_keepalive = true;
            else {
                now.mono_ms += 6000;
                now.unix_sec += 6;
                nc_engine_rebind(sender);
            }
            nc_engine_tick(sender, now);
            nc_kind kind;
            NC_ASSERT(nc_engine_next(sender, now, &wire, &kind) == NC_OK && kind == (i == 1 ? NC_TRANSPORT : NC_INIT));
            nc_engine_sent(sender, NC_OK, now);
        }
        nc_rx_prepared prep;
        nc_span packet = {bytes, wire.len};
        NC_ASSERT(nc_engine_rx_prepare(receiver, packet, other, now, nc_rx_decrypt_slot_cap(d), &prep) ==
                  (i ? NC_RX_PREPARE_FALLBACK : NC_RX_PREPARE_OFFLOAD));
        NC_ASSERT(!nc_rx_decrypt_defer(d, &prep.frame, other));
        nc_wipe(&prep, sizeof prep);
        /* An earlier FIFO entry commits the same counter after prepare. */
        if (!i) NC_ASSERT(nc_engine_receive(receiver, packet, nc_test_source, now, &ip, &result) == NC_OK && ip.len == 40);
        nc_wipe(bytes, sizeof bytes);
        memset(delivered, 0xa5, sizeof delivered);
        nc_endpoint from;
        const nc_rx_frame *frame = nc_rx_decrypt_deferred(d, &from);
        NC_ASSERT(frame && frame->wire_len == wire.len && from.port == other.port);
        nc_span cipher = frame->cipher_tag;
        size_t starts = nc_test_crypto_counts().stream_inits;
        nc_stats before, after;
        nc_engine_stats(receiver, &before);
        NC_ASSERT(nc_engine_rx_receive(receiver, frame, from, now, &ip, &result) == (i ? NC_OK : NC_REPLAY));
        NC_ASSERT(nc_test_crypto_counts().stream_inits == starts && !ip.len && result.accept_endpoint == !!i);
        NC_ASSERT(result.keepalive == (i == 1) && receiver->want_response == (i == 2));
        nc_engine_stats(receiver, &after);
        NC_ASSERT(after.rx_bytes == before.rx_bytes + (i ? wire.len : 0) && after.drops == before.drops + !i);
        NC_ASSERT(after.endpoint.port == (i ? other.port : nc_test_source.port));
        for (size_t j = 0; j < sizeof delivered; ++j) NC_ASSERT(delivered[j] == 0xa5);
        NC_ASSERT(!nc_rx_decrypt_flush_drop(d) && !nc_rx_decrypt_has_deferred(d));
        for (size_t j = 0; j < sizeof frame->body; ++j) NC_ASSERT(!frame->body[j]);
        for (size_t j = 0; j < cipher.len; ++j) NC_ASSERT(!cipher.data[j]);
    }
    NC_ASSERT(!nc_rx_decrypt_destroy(d));
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == baseline);
}

static void group_header_fault_and_fallback(void) {
    nc_test_linux_reset();
    size_t baseline = nc_test_crypto_live();
    nc_time now = {1000, 1700000000, 0};
    nc_crypto *crypto[2];
    nc_settings sa[2], sb[2];
    nc_engine *sender[2], *receiver[2];
    for (unsigned id = 0; id < 2; ++id)
        setup_pair_with_workers(&crypto[id], &sa[id], &sb[id], &sender[id], &receiver[id], now, 1);
    protect_pair(sender[1], receiver[1]);
    nc_settings member = receiver[1]->s;
    member.sk[1] ^= 1;
    member.addresses[0].addr[3] = 4;
    const nc_settings *members[] = {&sb[0], &member};
    nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .rx_decrypt_workers = 1, .rx_decrypt_min_bytes = 128};
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open_group(members, 2, &plan, &io) == NC_OK);
    NC_ASSERT(nc_linux_set_engines(io, receiver, 2) == NC_OK);
    nc_linux_tunnel *b = nc_linux_tunnel_at(io, 1);
    nc_endpoint other = {{192, 0, 2, 42}, 4242};
    uint8_t wire[1600];
    size_t len = seal_one(sender[1], now, 0x63, wire);
    nc_test_clock(now);
    nc_stats before, after;
    nc_engine_stats(receiver[1], &before);
    const nc_status expected[] = {NC_CRYPTO, NC_INVALID, NC_OK};
    for (unsigned i = 0; i < 3; ++i) {
        /* Re-offer exactly the same counter after each refusal. Neither
         * a broken header transform nor a failed WG accept can consume it. */
        nc_test_rx((nc_span){wire, len}, other, 0);
        if (!i) nc_test_crypto_fault(crypto[1], NC_CRYPTO, 2);
        if (i == 1) nc_test_wg_accept_fault(true);
        size_t starts = nc_test_crypto_counts().stream_inits;
        NC_ASSERT(nc_test_linux_receive_udp_multi(io, 1, now) == expected[i]);
        NC_ASSERT(nc_test_crypto_counts().stream_inits == starts + 1);
        nc_engine_stats(receiver[1], &after);
        NC_ASSERT(!nc_udp_retained(b) && !b->udp_rx.lease.owner && !nc_rx_decrypt_has_deferred(b->rx_decrypt));
        NC_ASSERT(nc_test_tun_writes() == (i == 2) && after.rx == before.rx + (i == 2));
        NC_ASSERT(after.endpoint.port == (i == 2 ? other.port : before.endpoint.port));
        for (size_t j = 0; j < 40; ++j) NC_ASSERT(!receiver[1]->wg->rx.plain[j]);
    }
    NC_ASSERT(after.drops == before.drops + 2 && b->engine_rx_rejects == 2 && !io->tunnel.engine_rx_rejects);
    for (unsigned init = 0; init < 2; ++init) {
        if (init) {
            now.mono_ms += 6000;
            now.unix_sec += 6;
            nc_engine_rebind(sender[1]);
        } else sender[1]->want_keepalive = true;
        nc_engine_tick(sender[1], now);
        nc_buf out = {wire, sizeof wire, 0};
        nc_kind kind;
        NC_ASSERT(nc_engine_next(sender[1], now, &out, &kind) == NC_OK && kind == (init ? NC_INIT : NC_TRANSPORT));
        nc_engine_sent(sender[1], NC_OK, now);
        nc_test_rx((nc_span){wire, out.len}, nc_test_source, 0);
        nc_test_clock(now);
        size_t starts = nc_test_crypto_counts().stream_inits;
        NC_ASSERT(nc_test_linux_receive_udp_multi(io, 1, now) == NC_OK);
        NC_ASSERT(nc_test_crypto_counts().stream_inits == starts + (init ? 2 : 1));
        nc_engine_stats(receiver[1], &after);
        NC_ASSERT(after.rx == before.rx + 2 + init && after.endpoint.port == nc_test_source.port);
        NC_ASSERT(receiver[1]->want_response == !!init && nc_test_tun_writes() == 1);
    }
    nc_rx_decrypt_stats stats;
    NC_ASSERT(!nc_rx_decrypt_statistics(b->rx_decrypt, &stats));
    NC_ASSERT(stats.inline_small == 2 && stats.fallback == 2 && !stats.offloaded);
    NC_ASSERT(nc_linux_close(io) == NC_OK);
    for (unsigned id = 0; id < 2; ++id) {
        nc_engine_free(sender[id]);
        nc_engine_free(receiver[id]);
        nc_crypto_free(crypto[id]);
    }
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == baseline);
}

static void small_inline_bypass_and_fifo_order(void) {
    /* Part 1: full loop with rx_decrypt_min_bytes=128, rx_reorder OFF and SERVICE */
    for (unsigned mode = 0; mode < 2; ++mode) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);

        nc_netplan plan = {
            .route_count = 1,
            .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}},
            .disable_udp_service_diagnostics = true,
            .udp_connect = true,
            .udp_syscall_cheap = true,
            .rx_reorder = mode ? NC_RX_REORDER_SERVICE : NC_RX_REORDER_OFF,
            .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
            .rx_decrypt_workers = 1,
            .rx_decrypt_min_bytes = 128
        };
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tunnel.rx_decrypt);
        nc_rx_decrypt_test_set_hook(io->tunnel.rx_decrypt, delay_large_packet_hook, NULL);
        loop_delivered_count = 0;
        nc_test_tun_write_hook(sized_record_tun);
        nc_test_clock(now);

        uint8_t wire[1600];
        /* Packets 0, 1: small (40B IP -> 64B cipher_tag < 128) while ring idle -> inline */
        size_t len0 = seal_sized(sender, now, 0x41, 40, wire);
        nc_test_rx((nc_span){wire, len0}, nc_test_source, 0);
        size_t len1 = seal_sized(sender, now, 0x42, 40, wire);
        nc_test_rx((nc_span){wire, len1}, nc_test_source, 0);

        /* Packet 2: tampered small packet while ring idle -> auth_drop, not delivered */
        size_t bad_len = seal_sized(sender, now, 0x99, 40, wire);
        wire[bad_len - 1] ^= 0x55;
        nc_test_rx((nc_span){wire, bad_len}, nc_test_source, 0);

        /* Packet 3: large (284B IP -> 304B cipher_tag >= 128) -> offloaded & delayed */
        size_t len3 = seal_sized(sender, now, 0x43, 284, wire);
        nc_test_rx((nc_span){wire, len3}, nc_test_source, 0);

        /* Packet 4: small arriving right behind large (in_flight > 0) -> MUST offload for FIFO */
        size_t len4 = seal_sized(sender, now, 0x44, 40, wire);
        nc_test_rx((nc_span){wire, len4}, nc_test_source, 0);

        nc_test_poll_script(12, NULL);
        char log[16384];
        NC_ASSERT(run_captured(io, receiver, log, sizeof log) == 0);
        nc_test_tun_write_hook(NULL);

        /* Strict FIFO delivery of the 4 valid packets: 0x41, 0x42, 0x43, 0x44 */
        NC_ASSERT(loop_delivered_count == 4);
        NC_ASSERT(loop_delivered[0] == 0x41 && loop_delivered[1] == 0x42 &&
                  loop_delivered[2] == 0x43 && loop_delivered[3] == 0x44);
        /* First 2 valid + 1 bad small packets took inline bypass; packet 3 + packet 4 offloaded */
        NC_ASSERT(strstr(log, "io_diag rx_decrypt_workers=1 rx_decrypt_offloaded=2 ") != NULL);
        NC_ASSERT(strstr(log, "rx_decrypt_auth_drops=1 ") != NULL);
        NC_ASSERT(strstr(log, "rx_decrypt_min_bytes=128 rx_decrypt_inline_small=3\n") != NULL);

        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }

    /* Part 2: threaded tun_writer bypasses queue directly to owner TUN write for small inline packets */
    for (unsigned mode = 0; mode < 2; ++mode) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);

        nc_netplan plan = {
            .route_count = 1,
            .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}},
            .tun_writer_mode = NC_TUN_WRITER_THREAD,
            .tun_writer_idle_inline = 1500,
            .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP,
            .disable_udp_service_diagnostics = true,
            .udp_connect = true,
            .udp_syscall_cheap = true,
            .rx_reorder = mode ? NC_RX_REORDER_SERVICE : NC_RX_REORDER_OFF,
            .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
            .rx_decrypt_workers = 1,
            .rx_decrypt_min_bytes = 128
        };
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tun_writer && io->tunnel.rx_decrypt);
        int pfd[2] = {-1, -1};
        NC_ASSERT(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0);
        sigset_t block, oldmask;
        sigemptyset(&block);
        sigaddset(&block, SIGTERM);
        sigaddset(&block, SIGINT);
        NC_ASSERT(pthread_sigmask(SIG_BLOCK, &block, &oldmask) == 0);
        NC_ASSERT(nc_tun_writer_start(io->tun_writer, pfd[1]) == 0);
        loop_delivered_count = 0;
        nc_test_tun_write_hook(sized_record_tun);
        nc_test_clock(now);

        uint8_t wire[1600];
        size_t len0 = seal_sized(sender, now, 0x61, 40, wire);
        nc_test_rx((nc_span){wire, len0}, nc_test_source, 0);
        size_t len1 = seal_sized(sender, now, 0x62, 40, wire);
        nc_test_rx((nc_span){wire, len1}, nc_test_source, 0);

        NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        nc_test_tun_write_hook(NULL);

        /* Both small packets decrypted inline and delivered inline without touching tun_writer queue */
        NC_ASSERT(loop_delivered_count == 2 && loop_delivered[0] == 0x61 && loop_delivered[1] == 0x62);
        NC_ASSERT(io->tun_idle_inline_packets == 2);
        NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
        NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
        NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
        NC_ASSERT(close(pfd[0]) == 0 && close(pfd[1]) == 0);
        nc_tun_writer_stats wstats = {0};
        NC_ASSERT(nc_tun_writer_statistics(io->tun_writer, &wstats) == 0);
        NC_ASSERT(wstats.enqueued == 0 && wstats.delivered == 0);
        nc_rx_decrypt_stats dstats = {0};
        NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
        NC_ASSERT(dstats.inline_small == 2 && dstats.offloaded == 0 && dstats.fallback == 0);

        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }

    /* Part 3: small_inline obeys tun_writer_idle_busy gate (owner >= busy routes
     * inline-decrypted small packets zero-copy into tun_writer instead of direct TUN writes). */
    for (unsigned mode = 0; mode < 2; ++mode) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);

        nc_netplan plan = {
            .route_count = 1,
            .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}},
            .tun_writer_mode = NC_TUN_WRITER_THREAD,
            .tun_writer_idle_inline = 1500,
            .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP,
            .tun_writer_idle_busy = 60,
            .clock_counter = true,
            .disable_udp_service_diagnostics = true,
            .udp_connect = true,
            .udp_syscall_cheap = true,
            .rx_reorder = mode ? NC_RX_REORDER_SERVICE : NC_RX_REORDER_OFF,
            .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
            .rx_decrypt_workers = 1,
            .rx_decrypt_min_bytes = 384
        };
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tun_writer && io->tunnel.rx_decrypt);
        int pair[2] = {-1, -1};
        NC_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0);
        sigset_t block, oldmask;
        sigemptyset(&block);
        sigaddset(&block, SIGTERM);
        sigaddset(&block, SIGINT);
        NC_ASSERT(pthread_sigmask(SIG_BLOCK, &block, &oldmask) == 0);
        NC_ASSERT(nc_tun_writer_start(io->tun_writer, pair[1]) == 0);
        loop_delivered_count = 0;
        nc_test_tun_write_hook(sized_record_tun);
        nc_test_clock(now);

        /* Owner busy = 80% (>= 60%): 284B UDP decrypts inline, routes via tun_writer. */
        io->tun_idle_busy.started = true;
        io->tun_idle_busy.estimated = true;
        io->tun_idle_busy.failed = false;
        io->tun_idle_busy.pct_q8 = 80u * 256u;

        uint8_t wire[1600];
        size_t len0 = seal_sized(sender, now, 0x63, 284, wire);
        nc_test_rx((nc_span){wire, len0}, nc_test_source, 0);
        size_t len1 = seal_sized(sender, now, 0x64, 284, wire);
        nc_test_rx((nc_span){wire, len1}, nc_test_source, 0);
        NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        NC_ASSERT(loop_delivered_count == 0 && io->tun_idle_inline_packets == 0);
        for (unsigned i = 0; i < 2; ++i) {
            struct pollfd p = {.fd = pair[0], .events = POLLIN};
            uint8_t ip[512];
            NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
            NC_ASSERT(read(pair[0], ip, sizeof ip) == 284 && (ip[28] ^ 28u) == (uint8_t)(0x63 + i));
        }
        for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(1000);
        NC_ASSERT(nc_tun_writer_idle(io->tun_writer));

        /* Owner busy = 40% (< 60%): small_inline uses direct TUN write again. */
        io->tun_idle_busy.pct_q8 = 40u * 256u;
        size_t len2 = seal_sized(sender, now, 0x65, 284, wire);
        nc_test_rx((nc_span){wire, len2}, nc_test_source, 0);
        NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        nc_test_tun_write_hook(NULL);
        NC_ASSERT(loop_delivered_count == 1 && loop_delivered[0] == 0x65);
        NC_ASSERT(io->tun_idle_inline_packets == 1);

        NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
        NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
        NC_ASSERT(close(pair[0]) == 0 && close(pair[1]) == 0);
        nc_tun_writer_stats wstats = {0};
        NC_ASSERT(nc_tun_writer_statistics(io->tun_writer, &wstats) == 0);
        NC_ASSERT(wstats.enqueued == 2 && wstats.delivered == 2);
        nc_rx_decrypt_stats dstats = {0};
        NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
        NC_ASSERT(dstats.inline_small == 3 && dstats.offloaded == 0 && dstats.fallback == 0);

        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

static size_t seal_sized_tcp(nc_engine *sender, nc_time now, uint8_t tag, size_t ip_len, uint8_t wire[1600]) {
    uint8_t ip[512];
    NC_ASSERT(ip_len >= 52 && ip_len <= sizeof ip);
    memset(ip, 0, ip_len);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(ip_len >> 8);
    ip[3] = (uint8_t)(ip_len & 0xffu);
    ip[8] = 64;
    ip[9] = 6; /* TCP */
    memcpy(ip + 12, "\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01", 8);
    ip[20] = 0x01; ip[21] = 0xbb;
    ip[22] = 0xc0; ip[23] = 0x01;
    ip[32] = 0x50;
    ip[33] = 0x10;
    memset(ip + 40, tag, ip_len - 40);
    nc_engine_tick(sender, now);
    NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, ip_len}, now) == NC_OK);
    nc_buf out = {wire, 1600, 0};
    nc_kind kind = 0;
    NC_ASSERT(nc_engine_next(sender, now, &out, &kind) == NC_OK && kind == NC_TRANSPORT);
    nc_engine_sent(sender, NC_OK, now);
    return out.len;
}

/* One batch on an otherwise idle pair of queues. Owner writes use the
 * syscall journal; the actual writer thread delivers to a datagram socket. */
static void rate_batch(nc_linux *io, nc_engine *sender, unsigned id, nc_time now,
                       int reader, unsigned count) {
    nc_rx_decrypt *d = nc_linux_tunnel_at(io, id)->rx_decrypt;
    nc_test_rx_checkpoint();
    nc_test_clock(now);
    for (unsigned i = 0; i < count; ++i) {
        uint8_t wire[1600];
        size_t len = seal_sized(sender, now, (uint8_t)(id * 16 + i), 1228, wire);
        nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    }
    do {
        NC_ASSERT(nc_test_linux_receive_udp_multi(io, id, now) == NC_OK);
        if (!nc_rx_decrypt_in_flight(d)) break;
        NC_ASSERT(!nc_rx_decrypt_wait_head(d));
    } while (true);
    NC_ASSERT(!nc_test_rx_available() && !nc_udp_retained(nc_linux_tunnel_at(io, id)));
    unsigned direct = nc_test_tun_writes();
    NC_ASSERT(direct <= count);
    for (unsigned i = direct; i < count; ++i) {
        struct pollfd p = {.fd = reader, .events = POLLIN};
        uint8_t ip[1280];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(reader, ip, sizeof ip) == 1228 && (ip[28] ^ 28u) == id * 16 + i);
    }
    for (unsigned i = 0; i < 2000 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(100);
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
}

static void group_idle_inline_respects_shared_owner_rate(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_time now = {1000, 1700000000, 0};
    nc_crypto *crypto[2];
    nc_settings sa[2], sb[2];
    nc_engine *sender[2], *receiver[2];
    for (unsigned id = 0; id < 2; ++id)
        setup_pair_with_workers(&crypto[id], &sa[id], &sb[id], &sender[id], &receiver[id], now, 1);
    /* Separate address and key for the network plan, as in group_case. */
    nc_settings member = sb[1];
    member.sk[1] ^= 1;
    member.addresses[0].addr[3] = 4;
    const nc_settings *members[] = {&sb[0], &member};
    nc_netplan plan = {
        .route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .tun_writer_mode = NC_TUN_WRITER_THREAD,
        .tun_writer_idle_inline = 1500, .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP,
        .udp_rx_budget = 1, .udp_connect = true, .udp_syscall_cheap = true,
        .disable_udp_service_diagnostics = true, .rx_decrypt_workers = 1, .rx_decrypt_min_bytes = 128
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open_group(members, 2, &plan, &io) == NC_OK);
    NC_ASSERT(nc_linux_set_engines(io, receiver, 2) == NC_OK);
    sigset_t block, saved;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK, &block, &saved));
    int pair[2];
    NC_ASSERT(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer, pair[1]));
    for (unsigned id = 0; id < 2; ++id)
        NC_ASSERT(!nc_rx_decrypt_start(nc_linux_tunnel_at(io, id)->rx_decrypt));

    /* Two u100p1200 downloads: each below 13 kpps, together 20.8 kpps (>13 kpps
     * Tier 1 tun_writer gate, <=23 kpps Tier 2 rx_decrypt offload gate).
     * Neither queue contention nor wall clock scheduling can trip either gate. */
    for (unsigned n = 0; n < 2083; n += 10) {
        now.mono_ms = 1000 + n * 200 / 2083;
        for (unsigned id = 0; id < 2; ++id)
            rate_batch(io, sender[id], id, now, pair[0], n < 2080 ? 10 : 3);
    }
    NC_ASSERT(io->rx_decrypt_idle_rate.high && !io->rx_decrypt_idle_rate.decrypt_high);
    NC_ASSERT(io->tun_idle_inline_packets == 2600);
    /* Two consecutive low windows on alternating sockets, no idle gap.
     * The first packet in the next window rearms Tier 1 for both tunnels. */
    now.mono_ms = 1200;
    rate_batch(io, sender[1], 1, now, pair[0], 3);
    now.mono_ms = 1400;
    rate_batch(io, sender[0], 0, now, pair[0], 3);
    NC_ASSERT(io->tun_idle_inline_packets == 2600);
    now.mono_ms = 1600;
    rate_batch(io, sender[1], 1, now, pair[0], 1);
    NC_ASSERT(io->tun_idle_inline_packets == 2601);
    for (unsigned id = 0; id < 2; ++id) {
        rate_batch(io, sender[id], id, now, pair[0], 3);
        nc_rx_decrypt *d = nc_linux_tunnel_at(io, id)->rx_decrypt;
        nc_rx_decrypt_stats stats;
        NC_ASSERT(!nc_rx_decrypt_stop(d) && !nc_rx_decrypt_statistics(d, &stats));
        /* At 20.8 kpps, all packets stay inline-decrypted on owner while
         * Tier 1 routes TUN writes past 2600 through tun_writer. */
        NC_ASSERT(stats.inline_idle == 2083 + 3 + 3 + id && stats.offloaded == 0 &&
                  stats.worker_packets[0] == 0 && !stats.fallback);
    }
    NC_ASSERT(io->tun_idle_inline_packets == 2607 && !io->drops);
    NC_ASSERT(!nc_tun_writer_stop(io->tun_writer));
    nc_tun_writer_stats stats;
    NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer, &stats));
    NC_ASSERT(stats.enqueued == 1572 && stats.delivered == stats.enqueued);
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK, &saved, NULL) && !close(pair[0]) && !close(pair[1]));
    nc_linux_close(io);
    for (unsigned id = 0; id < 2; ++id) {
        nc_engine_free(sender[id]);
        nc_engine_free(receiver[id]);
        nc_crypto_free(crypto[id]);
    }
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == crypto_base);
}

/* Tunnel A under heavy TX offload + small returning RX ACKs alongside a
 * single u100p1200 RX stream on tunnel B must still trip the shared 13 kpps
 * owner rate gate so B offloads to its decrypt worker + tun_writer instead
 * of saturating the owner core (isolation-b). */
static void group_tx_and_small_rx_trip_shared_owner_rate(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_time now = {1000, 1700000000, 0};
    nc_crypto *crypto[2];
    nc_settings sa[2], sb[2];
    nc_engine *sender[2], *receiver[2];
    for (unsigned id = 0; id < 2; ++id) {
        NC_ASSERT(nc_crypto_new(&crypto[id]) == NC_OK);
        nc_test_pair(crypto[id], &sa[id], &sb[id], &sender[id], &receiver[id], now);
        NC_ASSERT(nc_engine_set_rx_workers(receiver[id], 1) == NC_OK);
        NC_ASSERT(nc_engine_set_tx_workers(receiver[id], 1) == NC_OK);
        nc_test_exchange(sender[id], receiver[id], now);
        NC_ASSERT(nc_wg_ready(receiver[id]->wg));
        NC_ASSERT(receiver[id]->wg->current->rx_handle != NULL);
        NC_ASSERT(receiver[id]->wg->current->tx_handle != NULL);
    }
    now = (nc_time){2000, 1700000001, 0};
    sb[0].endpoint = nc_test_source;
    nc_settings member = sb[1];
    member.sk[1] ^= 1;
    member.addresses[0].addr[3] = 4;
    const nc_settings *members[] = {&sb[0], &member};
    nc_netplan plan = {
        .route_count = 1, .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .tun_writer_mode = NC_TUN_WRITER_THREAD,
        .tun_writer_idle_inline = 1500, .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP,
        .udp_rx_budget = 1, .udp_connect = true, .udp_syscall_cheap = true,
        .disable_udp_service_diagnostics = true, .rx_decrypt_workers = 1, .rx_decrypt_min_bytes = 128,
        .tx_encrypt_workers = 1, .tx_encrypt_min_bytes = 128
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open_group(members, 2, &plan, &io) == NC_OK);
    NC_ASSERT(nc_linux_set_engines(io, receiver, 2) == NC_OK);
    sigset_t block, saved;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK, &block, &saved));
    int tun_pair[2], tx_pair[2];
    NC_ASSERT(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tun_pair));
    NC_ASSERT(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tx_pair));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer, tun_pair[1]));
    for (unsigned id = 0; id < 2; ++id)
        NC_ASSERT(!nc_rx_decrypt_start(nc_linux_tunnel_at(io, id)->rx_decrypt));
    NC_ASSERT(!nc_tx_encrypt_start_direct(io->tunnel.tx_encrypt, tx_pair[0], true,
                                          nc_test_source, false, false));

    /* Charge 2300 TX offloads + 700 small RX packets on tunnel A, and 2300
     * large UDP RX packets on tunnel B inside one 200 ms window (5300 > 5200):
     * Tier 1 (tun_writer) trips at 2600, and Tier 2 (rx_decrypt) burst trips
     * at 5200 so B offloads to its decrypt worker + tun_writer (isolation-b). */
    for (unsigned round = 0; round < 100; ++round) {
        now.mono_ms = 2000 + round * 199 / 100;
        nc_test_clock(now);
        /* 23 large TX packets on tunnel A (total 2300). */
        uint8_t tx_ip[284];
        make_sized_udp_ip(tx_ip, sizeof tx_ip, (uint8_t)(0x20 + (round & 0x3fu)));
        tx_ip[15] = 1; tx_ip[19] = 3;
        for (unsigned k = 0; k < 23; ++k)
            NC_ASSERT(nc_engine_enqueue(receiver[0], (nc_span){tx_ip, sizeof tx_ip}, now) == NC_OK);
        bool imm = false;
        NC_ASSERT(nc_test_linux_transmit(io, receiver[0], now, &imm) == NC_OK);
        while (nc_tx_encrypt_in_flight(io->tunnel.tx_encrypt)) {
            NC_ASSERT(!nc_tx_encrypt_wait_head(io->tunnel.tx_encrypt));
            nc_tx_encrypt_consume_head(io->tunnel.tx_encrypt);
        }
        for (unsigned k = 0; k < 23; ++k) {
            uint8_t sink[512];
            NC_ASSERT(recv(tx_pair[1], sink, sizeof sink, 0) > 0);
        }
        /* 7 small TCP ACK RX packets on tunnel A (<128 B inline_small, total 700). */
        nc_test_rx_checkpoint();
        for (unsigned k = 0; k < 7; ++k) {
            uint8_t wire[1600];
            size_t len = seal_sized_tcp(sender[0], now, (uint8_t)k, 52, wire);
            nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
        }
        while (nc_test_rx_available())
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        NC_ASSERT(!nc_test_rx_available() && !nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt));
        unsigned small_direct = nc_test_tun_writes();
        NC_ASSERT(small_direct <= 7);
        for (unsigned k = small_direct; k < 7; ++k) {
            struct pollfd p = {.fd = tun_pair[0], .events = POLLIN};
            uint8_t ip[128];
            NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
            NC_ASSERT(read(tun_pair[0], ip, sizeof ip) == 52);
        }
        for (unsigned i = 0; i < 2000 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(100);
        NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
        /* 23 large UDP RX packets on tunnel B (total 2300; <2600 alone). */
        rate_batch(io, sender[1], 1, now, tun_pair[0], 23);
    }
    /* Round 0..48 = 49*53 = 2597; round 49 adds 23 TX + 7 small RX = 2627 ->
     * Tier 1 trips during A's TX/small-RX in round 49, so B's first 49*23 = 1127
     * packets stayed tun_idle_inline. Round 98 starts at 98*53 = 5194, adds
     * 23 TX + 7 small RX = 5224 -> Tier 2 burst trips before B's round 98, so
     * B's first 98*23 = 2254 packets stayed inline_idle and its last 46 offloaded! */
    NC_ASSERT(io->rx_decrypt_idle_rate.high && io->rx_decrypt_idle_rate.decrypt_high);
    NC_ASSERT(io->tun_idle_inline_packets == 700 + 1127);
    uint64_t inline_before_rearm = io->tun_idle_inline_packets;
    /* Two consecutive low windows re-arm both Tier 1 and Tier 2 once A goes quiet. */
    now.mono_ms = 2200;
    rate_batch(io, sender[1], 1, now, tun_pair[0], 3);
    now.mono_ms = 2400;
    rate_batch(io, sender[1], 1, now, tun_pair[0], 3);
    NC_ASSERT(io->tun_idle_inline_packets == inline_before_rearm);
    now.mono_ms = 2600;
    rate_batch(io, sender[1], 1, now, tun_pair[0], 1);
    NC_ASSERT(io->tun_idle_inline_packets == inline_before_rearm + 1);
    NC_ASSERT(!io->rx_decrypt_idle_rate.high && !io->rx_decrypt_idle_rate.decrypt_high);
    rate_batch(io, sender[1], 1, now, tun_pair[0], 3);
    NC_ASSERT(io->tun_idle_inline_packets == inline_before_rearm + 4);

    nc_rx_decrypt_stats d0, d1;
    nc_tx_encrypt_stats t0;
    NC_ASSERT(!nc_tx_encrypt_stop(io->tunnel.tx_encrypt) && !nc_tx_encrypt_statistics(io->tunnel.tx_encrypt, &t0));
    NC_ASSERT(t0.offloaded == 2300 && t0.direct_packets == 2300);
    NC_ASSERT(!nc_rx_decrypt_stop(io->tunnel.rx_decrypt) && !nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &d0));
    NC_ASSERT(d0.inline_small == 700 && d0.offloaded == 0);
    NC_ASSERT(!nc_rx_decrypt_stop(nc_linux_tunnel_at(io, 1)->rx_decrypt) &&
              !nc_rx_decrypt_statistics(nc_linux_tunnel_at(io, 1)->rx_decrypt, &d1));
    NC_ASSERT(d1.inline_idle == 2254 + 3 && d1.offloaded == 46 + 6 + 1 && !d1.fallback);
    NC_ASSERT(!nc_tun_writer_stop(io->tun_writer));
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK, &saved, NULL));
    NC_ASSERT(!close(tun_pair[0]) && !close(tun_pair[1]) && !close(tx_pair[0]) && !close(tx_pair[1]));
    nc_linux_close(io);
    for (unsigned id = 0; id < 2; ++id) {
        nc_engine_free(sender[id]);
        nc_engine_free(receiver[id]);
        nc_crypto_free(crypto[id]);
    }
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == crypto_base);
}

static void two_tier_decrypt_sustained_jitter_and_partial_rearm(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto[2];
    nc_settings sa[2], sb[2];
    nc_engine *sender[2], *receiver[2];
    nc_time now = {1000, 1700000000, 0};
    for (unsigned id = 0; id < 2; ++id)
        setup_pair_with_workers(&crypto[id], &sa[id], &sb[id], &sender[id], &receiver[id], now, 1);
    nc_settings member = sb[1];
    member.sk[1] ^= 1;
    member.addresses[0].addr[3] = 4;
    const nc_settings *members[] = {&sb[0], &member};

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .tun_writer_mode = NC_TUN_WRITER_THREAD,
        .tun_writer_idle_inline = 1500,
        .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP,
        .disable_udp_service_diagnostics = true,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .loop_wait_mode = NC_LOOP_WAIT_POLL,
        .rx_decrypt_workers = 1,
        .rx_decrypt_min_bytes = 128
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open_group(members, 2, &plan, &io) == NC_OK && io && io->tun_writer && io->tunnel.rx_decrypt);
    NC_ASSERT(nc_linux_set_engines(io, receiver, 2) == NC_OK);
    int pair[2] = {-1, -1};
    NC_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0);
    sigset_t block, oldmask;
    sigemptyset(&block);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK, &block, &oldmask) == 0);
    NC_ASSERT(nc_tun_writer_start(io->tun_writer, pair[1]) == 0);
    for (unsigned id = 0; id < 2; ++id)
        NC_ASSERT(nc_rx_decrypt_start(nc_linux_tunnel_at(io, id)->rx_decrypt) == 0);
    nc_test_clock(now);

    /* 1a. Multi-packet TCP burst at low rate (proto=udp): packet 0 probes inline
     * while rx_last_non_udp=false, sets rx_last_non_udp=true and queues into
     * tun_writer; packets 1..5 deterministically offload to rx_decrypt regardless
     * of writer drain timing so owner promptly services returning TCP ACKs. */
    uint8_t wire[1600];
    for (unsigned i = 0; i < 6; ++i) {
        size_t len = seal_sized_tcp(sender[0], now, (uint8_t)(0x10 + i), 300, wire);
        nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    }
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        else usleep(1000);
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0 && io->tunnel.rx_last_non_udp);
    for (unsigned i = 0; i < 6; ++i) {
        struct pollfd p = {.fd = pair[0], .events = POLLIN};
        uint8_t ip[512];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(pair[0], ip, sizeof ip) == 300 && ip[9] == 6 && ip[40] == (uint8_t)(0x10 + i));
    }
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(1000);
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
    NC_ASSERT(io->tun_idle_inline_packets == 0);

    /* 1a-2. Second low-rate TCP burst while rx_last_non_udp=true and
     * tun_writer is idle (!rate.high): Tier 1 decrypts packet 0 inline
     * (zero-copy into tun_writer, no rx_decrypt wake, matching 69f918b7);
     * packets 1..3 see !tun_writers_idle and offload to rx_decrypt. */
    for (unsigned i = 0; i < 4; ++i) {
        size_t len = seal_sized_tcp(sender[0], now, (uint8_t)(0x40 + i), 300, wire);
        nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    }
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        else usleep(1000);
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0 && io->tunnel.rx_last_non_udp);
    for (unsigned i = 0; i < 4; ++i) {
        struct pollfd p = {.fd = pair[0], .events = POLLIN};
        uint8_t ip[512];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(pair[0], ip, sizeof ip) == 300 && ip[9] == 6 && ip[40] == (uint8_t)(0x40 + i));
    }
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(1000);
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
    NC_ASSERT(io->tun_idle_inline_packets == 0);

    /* 1a-3. Above Tier 1 (high=true) while still below Tier 2 (!decrypt_high),
     * even with an idle writer, TCP (rx_last_non_udp=true) must offload rather
     * than using Tier 2 (Tier 2 is strictly UDP-only). */
    io->rx_decrypt_idle_rate.high = true;
    {
        size_t tlen = seal_sized_tcp(sender[0], now, 0x4f, 300, wire);
        nc_test_rx((nc_span){wire, tlen}, nc_test_source, 0);
        NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
            if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
                NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
            else usleep(1000);
        }
        NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0 && io->tunnel.rx_last_non_udp);
        struct pollfd p = {.fd = pair[0], .events = POLLIN};
        uint8_t ip[512];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(pair[0], ip, sizeof ip) == 300 && ip[9] == 6 && ip[40] == 0x4f);
        for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(1000);
        NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
        NC_ASSERT(io->tun_idle_inline_packets == 0);
    }

    /* 1b. Transition TCP -> UDP under Tier 1 high=true: the first UDP packet
     * offloads once (rx_last_non_udp was true) and clears rx_last_non_udp=false;
     * a subsequent 6-packet UDP burst stays 100% inline-decrypted via Tier 2
     * even while tun_writer is busy draining packet 0. */
    size_t u0_len = seal_sized(sender[0], now, 0x1e, 300, wire);
    nc_test_rx((nc_span){wire, u0_len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        else usleep(1000);
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0 && !io->tunnel.rx_last_non_udp);
    {
        struct pollfd p = {.fd = pair[0], .events = POLLIN};
        uint8_t ip[512];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(pair[0], ip, sizeof ip) == 300 && ip[9] == 17 && (ip[28] ^ 28u) == 0x1e);
    }
    for (unsigned i = 0; i < 6; ++i) {
        size_t ulen = seal_sized(sender[0], now, (uint8_t)(0x16 + i), 300, wire);
        nc_test_rx((nc_span){wire, ulen}, nc_test_source, 0);
    }
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    for (unsigned i = 0; i < 6; ++i) {
        struct pollfd p = {.fd = pair[0], .events = POLLIN};
        uint8_t ip[512];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(pair[0], ip, sizeof ip) == 300 && ip[9] == 17 && (ip[28] ^ 28u) == (uint8_t)(0x16 + i));
    }
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(1000);
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));
    NC_ASSERT(io->tun_idle_inline_packets == 0);

    /* 1c. Bad-tag packet during Tier 2 inline decrypt still counts rx_decrypt_auth_drops. */
    {
        size_t bad_len = seal_sized(sender[0], now, 0x1f, 300, wire);
        wire[bad_len - 1] ^= 0x55;
        nc_test_rx((nc_span){wire, bad_len}, nc_test_source, 0);
        NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    }

    /* 2. Single-window jitter spike (4800 > 4600, <= 5200) followed by normal
     * 20.8 kpps window (4166 <= 4600) must NOT trip decrypt_high. */
    io->rx_decrypt_idle_rate.packets = 4800;
    io->rx_decrypt_idle_rate.high = true;
    now.mono_ms = 1200;
    nc_test_clock(now);
    size_t len = seal_sized(sender[0], now, 0x20, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    NC_ASSERT(!io->rx_decrypt_idle_rate.decrypt_high && io->rx_decrypt_idle_rate.decrypt_high_windows == 1);
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    io->rx_decrypt_idle_rate.packets = 4166;
    now.mono_ms = 1400;
    nc_test_clock(now);
    len = seal_sized(sender[0], now, 0x21, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    NC_ASSERT(!io->rx_decrypt_idle_rate.decrypt_high && io->rx_decrypt_idle_rate.decrypt_high_windows == 0);
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);

    /* 3. Two consecutive sustained windows > 4600 (4700 then 4601) trip decrypt_high. */
    io->rx_decrypt_idle_rate.packets = 4700;
    now.mono_ms = 1600;
    nc_test_clock(now);
    len = seal_sized(sender[0], now, 0x22, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    NC_ASSERT(!io->rx_decrypt_idle_rate.decrypt_high && io->rx_decrypt_idle_rate.decrypt_high_windows == 1);
    io->rx_decrypt_idle_rate.packets = 4600;
    len = seal_sized(sender[0], now, 0x23, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        else usleep(1000);
    }
    NC_ASSERT(io->rx_decrypt_idle_rate.high && io->rx_decrypt_idle_rate.decrypt_high);

    /* 4. Two consecutive 20.8 kpps windows (4166 <= 4300, > 2300) re-arm
     * decrypt_high=false while keeping Tier 1 high=true (tun_writer stays on). */
    io->rx_decrypt_idle_rate.packets = 4166;
    now.mono_ms = 1800;
    nc_test_clock(now);
    len = seal_sized(sender[0], now, 0x24, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        else usleep(1000);
    }
    NC_ASSERT(io->rx_decrypt_idle_rate.high && io->rx_decrypt_idle_rate.decrypt_high &&
              io->rx_decrypt_idle_rate.decrypt_low_windows == 1);
    io->rx_decrypt_idle_rate.packets = 4166;
    now.mono_ms = 2000;
    nc_test_clock(now);
    len = seal_sized(sender[0], now, 0x25, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
        else usleep(1000);
    }
    NC_ASSERT(io->rx_decrypt_idle_rate.high && !io->rx_decrypt_idle_rate.decrypt_high);

    /* Next packet decrypts inline on owner while still going to tun_writer. */
    len = seal_sized(sender[0], now, 0x26, 300, wire);
    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp_multi(io, 0, now) == NC_OK);
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    for (unsigned i = 0; i < 7; ++i) {
        struct pollfd p = {.fd = pair[0], .events = POLLIN};
        uint8_t ip[512];
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        NC_ASSERT(read(pair[0], ip, sizeof ip) == 300 && (ip[28] ^ 28u) == (uint8_t)(0x20 + i));
    }
    NC_ASSERT(io->tun_idle_inline_packets == 0);

    for (unsigned id = 0; id < 2; ++id)
        NC_ASSERT(nc_rx_decrypt_stop(nc_linux_tunnel_at(io, id)->rx_decrypt) == 0);
    NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
    NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
    NC_ASSERT(close(pair[0]) == 0 && close(pair[1]) == 0);
    nc_rx_decrypt_stats dstats = {0};
    NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
    NC_ASSERT(dstats.inline_idle == 13 && dstats.offloaded == 13 && dstats.auth_drops == 1 && !dstats.fallback);

    nc_linux_close(io);
    for (unsigned id = 0; id < 2; ++id) {
        nc_engine_free(sender[id]);
        nc_engine_free(receiver[id]);
        nc_crypto_free(crypto[id]);
    }
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == crypto_base);
}

static void decrypt_drain_tun_idle_inline_udp_and_tcp(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .tun_writer_mode = NC_TUN_WRITER_THREAD,
        .tun_writer_idle_inline = 1500,
        .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_UDP,
        .disable_udp_service_diagnostics = true,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .loop_wait_mode = NC_LOOP_WAIT_POLL,
        .rx_decrypt_workers = 1,
        .rx_decrypt_min_bytes = 128
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tun_writer && io->tunnel.rx_decrypt);
    int pfd[2] = {-1, -1};
    NC_ASSERT(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0);
    sigset_t block, oldmask;
    sigemptyset(&block);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK, &block, &oldmask) == 0);
    NC_ASSERT(nc_tun_writer_start(io->tun_writer, pfd[1]) == 0);
    NC_ASSERT(nc_rx_decrypt_start(io->tunnel.rx_decrypt) == 0);
    loop_delivered_count = 0;
    nc_test_tun_write_hook(sized_record_tun);
    nc_test_clock(now);

    /* 1. Large IPv4 UDP packet (>=128B) is offloaded to worker, then delivered inline via tun_idle_inline. */
    uint8_t wire[1600];
    size_t ulen = seal_sized(sender, now, 0x71, 300, wire);
    nc_test_rx((nc_span){wire, ulen}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        else {
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    NC_ASSERT(loop_delivered_count == 1 && loop_delivered[0] == 0x71);
    NC_ASSERT(io->tun_idle_inline_packets == 1);
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));

    /* 2. Large IPv4 TCP packet (>=128B) is offloaded to worker, NOT inlined (proto=udp) -> queued to tun_writer. */
    size_t tlen = seal_sized_tcp(sender, now, 0x72, 300, wire);
    nc_test_rx((nc_span){wire, tlen}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        else {
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    uint8_t pipe_buf[512];
    ssize_t got = -1;
    for (int i = 0; i < 200; ++i) {
        got = read(pfd[0], pipe_buf, sizeof pipe_buf);
        if (got > 0) break;
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(got == 300 && pipe_buf[9] == 6 && pipe_buf[40] == 0x72);
    NC_ASSERT(io->tun_idle_inline_packets == 1);

    /* 3. Tier 1 (>2600 pkts / 200 ms) trips offload immediately in N=1
     * (matching 69f918b7; Tier 2 is group-only so N=1 u250p1200/u100p256
     * never stall on Tier 2). Single low window stays latched; >=400 ms idle
     * gap rearms Tier 1. */
    io->rx_decrypt_idle_rate.packets = 2600;
    size_t ulen2 = seal_sized(sender, now, 0x73, 300, wire);
    nc_test_rx((nc_span){wire, ulen2}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        else {
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0 && !io->tunnel.rx_last_non_udp);
    NC_ASSERT(io->rx_decrypt_idle_rate.high && !io->rx_decrypt_idle_rate.decrypt_high);
    got = -1;
    for (int i = 0; i < 200; ++i) {
        got = read(pfd[0], pipe_buf, sizeof pipe_buf);
        if (got > 0) break;
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(got == 300 && pipe_buf[9] == 17 && (pipe_buf[28] ^ 28) == 0x73);
    NC_ASSERT(io->tun_idle_inline_packets == 1);
    NC_ASSERT(io->tun_idle_inline_backlog == 1);
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));

    /* Next UDP packet in N=1 also offloads while Tier 1 high=true (no Tier 2 in N=1). */
    size_t ulen2a = seal_sized(sender, now, 0x78, 300, wire);
    nc_test_rx((nc_span){wire, ulen2a}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        else {
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    NC_ASSERT(io->rx_decrypt_idle_rate.high && !io->rx_decrypt_idle_rate.decrypt_high);
    got = -1;
    for (int i = 0; i < 200; ++i) {
        got = read(pfd[0], pipe_buf, sizeof pipe_buf);
        if (got > 0) break;
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(got == 300 && pipe_buf[9] == 17 && (pipe_buf[28] ^ 28) == 0x78);
    NC_ASSERT(io->tun_idle_inline_packets == 1);
    NC_ASSERT(io->tun_idle_inline_backlog == 2);
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));

    /* Advance 200 ms (1 window < 2): latch stays high, UDP still offloads. */
    now.mono_ms += 200;
    nc_test_clock(now);
    size_t ulen2b = seal_sized(sender, now, 0x75, 300, wire);
    nc_test_rx((nc_span){wire, ulen2b}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    for (int i = 0; i < 200 && nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt); ++i) {
        if (nc_rx_decrypt_head_ready(io->tunnel.rx_decrypt))
            NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
        else {
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    got = -1;
    for (int i = 0; i < 200; ++i) {
        got = read(pfd[0], pipe_buf, sizeof pipe_buf);
        if (got > 0) break;
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(got == 300 && pipe_buf[9] == 17 && (pipe_buf[28] ^ 28) == 0x75);
    NC_ASSERT(io->tun_idle_inline_packets == 1);
    NC_ASSERT(io->tun_idle_inline_backlog == 3);
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));

    /* Advance clock by 400 ms (>= 2 windows) -> Tier 1 resets and next UDP goes inline again. */
    now.mono_ms += 400;
    nc_test_clock(now);
    size_t ulen3 = seal_sized(sender, now, 0x74, 300, wire);
    nc_test_rx((nc_span){wire, ulen3}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    NC_ASSERT(nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) == 0);
    NC_ASSERT(loop_delivered_count == 2 && loop_delivered[1] == 0x74);
    NC_ASSERT(io->tun_idle_inline_packets == 2);
    NC_ASSERT(!io->rx_decrypt_idle_rate.high && !io->rx_decrypt_idle_rate.decrypt_high);

    nc_test_tun_write_hook(NULL);
    NC_ASSERT(nc_rx_decrypt_stop(io->tunnel.rx_decrypt) == 0);
    NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
    NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
    NC_ASSERT(close(pfd[0]) == 0 && close(pfd[1]) == 0);
    nc_tun_writer_stats wstats = {0};
    NC_ASSERT(nc_tun_writer_statistics(io->tun_writer, &wstats) == 0);
    NC_ASSERT(wstats.enqueued == 4 && wstats.delivered == 4);
    nc_rx_decrypt_stats dstats = {0};
    NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
    NC_ASSERT(dstats.inline_idle == 3 && dstats.offloaded == 3 && dstats.auth_drops == 0 &&
              dstats.inline_small == 0 && dstats.fallback == 0);

    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

/* The legacy poll fixture needs an explicit override for a worker eventfd.
 * Otherwise the loop must find finished heads by itself (arm/head_ready). */
static nc_linux *group_running;
static unsigned group_counts[2];
static uint8_t group_tags[2][16];
enum group_delay { GROUP_NORMAL, GROUP_HOLD, GROUP_EXPIRE };
static enum group_delay group_delay_mode;
static atomic_bool group_hold_a;
static void group_delay_a(void *ctx, unsigned worker_id, uint64_t counter) {
    (void)ctx; (void)worker_id; (void)counter;
    /* Bound the regression: a blocking owner cannot reach its next poll. */
    for (unsigned i = 0; i < 10000 && atomic_load(&group_hold_a); ++i) usleep(100);
}
static void group_record_tun(nc_span ip) {
    NC_ASSERT(ip.len == 40 || ip.len == 52);
    uint8_t tag = ip.len == 40 ? (uint8_t)(ip.data[28] ^ 28u) : ip.data[40];
    unsigned id = tag >= 0x60u;
    NC_ASSERT(group_counts[id] < 16);
    group_tags[id][group_counts[id]++] = tag;
}
static void group_poll_hook(unsigned turn) {
    bool expire = group_delay_mode == GROUP_EXPIRE;
    if (group_delay_mode != GROUP_NORMAL) {
        /* A's key was born at 1s, B's at 2s in the expiry case. */
        time_t sec = expire ? (turn == 1 ? 2 : 181) : 1;
        nc_test_clock_timespec((struct timespec){sec, 0}, (struct timespec){1699999999 + sec, 0});
    }
    if (atomic_load(&group_hold_a)) {
        if (turn > 1) {
            nc_rx_decrypt *a = group_running->tunnel.rx_decrypt;
            NC_ASSERT(!group_counts[0] && nc_rx_decrypt_in_flight(a) == 1 && nc_rx_decrypt_has_deferred(a));
            if (group_counts[1] == 6 && (!expire || turn > 2)) {
                NC_ASSERT(nc_wg_ready(group_running->tunnel.engine->wg) == !expire);
                NC_ASSERT(nc_wg_ready(nc_linux_tunnel_at(group_running, 1)->engine->wg));
                /* A's buffered tail must not force a zero timeout. Let the
                 * armed completion eventfd wake the otherwise idle owner. */
                const nc_test_call *call = &nc_test_journal[nc_test_journal_count - 1];
                NC_ASSERT(!strcmp(call->name, "poll") && call->arg != 0 && !(call->flags & POLLIN));
                atomic_store(&group_hold_a, false);
                struct pollfd p = {nc_rx_decrypt_done_fd(a), POLLIN, 0};
                NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
                nc_test_poll_override(p.fd, POLLIN);
            }
        }
    } else {
        nc_test_poll_override(-1, 0);
    }
    for (size_t id = 0; id < 2; ++id) {
        if (id == 0 && atomic_load(&group_hold_a)) continue;
        nc_rx_decrypt *d = nc_linux_tunnel_at(group_running, id)->rx_decrypt;
        for (unsigned spins = 0; d && nc_rx_decrypt_in_flight(d) && !nc_rx_decrypt_head_ready(d) && spins < 2000; ++spins)
            usleep(100);
    }
}
static void group_case(unsigned workers, bool tcp_reorder, enum group_delay delay) {
    nc_test_linux_reset();
    group_delay_mode = delay;
    bool delay_a = delay != GROUP_NORMAL;
    bool expire = delay == GROUP_EXPIRE;
    size_t crypto_base = nc_test_crypto_live();
    memset(group_counts, 0, sizeof group_counts);
    memset(group_tags, 0, sizeof group_tags);
    nc_crypto *crypto = NULL;
    NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
    nc_time now = {1000, 1700000000, 0};
    nc_settings sa[2], sb[2];
    nc_engine *sender[2] = {0}, *receiver[2] = {0};
    for (unsigned id = 0; id < 2; ++id) {
        if (id && expire) {
            now.mono_ms += 1000;
            ++now.unix_sec;
        }
        nc_test_pair(crypto, &sa[id], &sb[id], &sender[id], &receiver[id], now);
        NC_ASSERT(nc_engine_set_rx_workers(receiver[id], workers) == NC_OK);
        nc_test_exchange(sender[id], receiver[id], now);
        if (delay == GROUP_HOLD) protect_pair(sender[id], receiver[id]);
    }
    /* The loop routes and validates the group by these copies only. */
    nc_settings member = sb[1];
    member.sk[1] ^= 1;
    member.addresses[0].addr[3] = 4;
    const nc_settings *members[] = {&sb[0], &member};
    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .disable_udp_service_diagnostics = true,
        .rx_reorder = tcp_reorder ? NC_RX_REORDER_SERVICE : 0,
        .rx_decrypt_workers = workers
    };
    NC_ASSERT(nc_linux_open_group(members, 2, &plan, &group_running) == NC_OK && group_running);
    nc_engine *engines[2] = {receiver[0], receiver[1]};
    NC_ASSERT(nc_linux_set_engines(group_running, engines, 2) == NC_OK);
    NC_ASSERT(group_running->tunnel.rx_decrypt && nc_linux_tunnel_at(group_running, 1)->rx_decrypt);
    atomic_store(&group_hold_a, delay_a);
    if (delay_a) nc_rx_decrypt_test_set_hook(group_running->tunnel.rx_decrypt, group_delay_a, NULL);
    nc_test_tun_write_hook(group_record_tun);
    nc_test_clock(now);
    /* Fill each member's own arena so neither socket sees the other's peer.
     * With reorder, TCP arrives as 0,2,1,4,3,5 and must leave in order. */
    const unsigned order[6] = {0, 2, 1, 4, 3, 5};
    for (unsigned id = 0; id < 2; ++id) {
        uint8_t wires[6][1600];
        uint8_t keepalive[1600];
        nc_buf ka = {keepalive, sizeof keepalive, 0};
        size_t lens[6];
        for (unsigned i = 0; i < 6; ++i) {
            uint8_t tag = (uint8_t)((id ? 0x60u : 0x30u) + i);
            lens[i] = tcp_reorder ? seal_tcp(sender[id], now, 1000u + i * 12u, tag, wires[i]) :
                seal_one(sender[id], now, tag, wires[i]);
            if (delay_a && !id && !i) {
                nc_kind kind;
                sender[id]->want_keepalive = true;
                nc_engine_tick(sender[id], now);
                NC_ASSERT(nc_engine_next(sender[id], now, &ka, &kind) == NC_OK && kind == NC_TRANSPORT);
                nc_engine_sent(sender[id], NC_OK, now);
            }
        }
        for (unsigned i = 0; i < 6; ++i) {
            unsigned k = tcp_reorder ? order[i] : i;
            nc_test_rx((nc_span){wires[k], lens[k]}, nc_test_source, 0);
            if (ka.len && !i) nc_test_rx((nc_span){ka.data, ka.len}, nc_test_source, 0);
        }
        nc_udp_refill_group(group_running, nc_linux_tunnel_at(group_running, id));
    }
    nc_test_poll_script(24, group_poll_hook);
    char log[16384];
    nc_stats before;
    nc_engine_stats(receiver[0], &before);
    size_t starts = nc_test_crypto_counts().stream_inits;
    NC_ASSERT(run_captured(group_running, receiver[0], log, sizeof log) == 0);
    NC_ASSERT(!atomic_load(&group_hold_a));
    if (delay == GROUP_HOLD) {
        NC_ASSERT(strstr(log, "rx_decrypt_offloaded=6 rx_decrypt_fallback=1 "));
        NC_ASSERT(nc_test_crypto_counts().stream_inits == starts + 13); /* 6 + 6 and A's deferred keepalive. */
    }
    nc_test_tun_write_hook(NULL);
    for (unsigned id = 0; id < 2; ++id) {
        nc_stats stats;
        nc_engine_stats(receiver[id], &stats);
        if (expire && !id) {
            NC_ASSERT(!group_counts[0] && stats.rx == before.rx && stats.drops == before.drops + 7);
            continue;
        }
        NC_ASSERT(group_counts[id] == 6);
        for (unsigned i = 0; i < 6; ++i)
            NC_ASSERT(group_tags[id][i] == (uint8_t)((id ? 0x60u : 0x30u) + i));
        NC_ASSERT(stats.rx >= 6);
    }
    char row[96];
    snprintf(row, sizeof row, "io_diag rx_decrypt_workers=%u rx_decrypt_offloaded=%u ", workers, expire ? 1 : 6);
    NC_ASSERT(strstr(log, row) != NULL);
    NC_ASSERT(strstr(log, "io_diag tunnel=1 rx_decrypt_offloaded=6 rx_decrypt_fallback=0 "
        "rx_decrypt_auth_drops=0 rx_decrypt_replay_drops=0 ") != NULL);
    NC_ASSERT(!strstr(log, "thread_cpu role=decrypt") && !strstr(log, " role=encrypt"));
    for (unsigned id = 0; id < 2; ++id) {
        for (unsigned i = 0; i < 2; ++i) {
            snprintf(row, sizeof row, "thread_cpu tunnel=%u role=decrypt%s ", id, i ? "2" : "");
            const char *found = strstr(log, row);
            if (i >= workers) { NC_ASSERT(!found); continue; }
            NC_ASSERT(found && !strstr(found + 1, row));
            const char *packets = strstr(found, expire && !id ? " packets=1 " :
                workers == 1 ? " packets=6 " : " packets=3 ");
            NC_ASSERT(packets && packets < strchr(found, '\n'));
        }
    }
    nc_linux_close(group_running);
    group_running = NULL;
    for (unsigned id = 0; id < 2; ++id) {
        nc_engine_free(sender[id]);
        nc_engine_free(receiver[id]);
    }
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}
static void group_decrypt_pools_per_tunnel_fifo(void) {
    group_case(1, false, GROUP_NORMAL);
    group_case(2, false, GROUP_NORMAL);
}
static void group_decrypt_pools_reorder_service_per_tunnel(void) {
    group_case(2, true, GROUP_NORMAL);
}
static void group_deferred_keepalive_allows_b_to_drain(void) {
    group_case(1, false, GROUP_HOLD);
    group_case(2, true, GROUP_HOLD);
}
static void group_key_expiry_discards_stalled_a_without_blocking_b(void) {
    group_case(1, false, GROUP_EXPIRE);
}

static void targeted_wake_only_wakes_assigned_worker(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

    nc_rx_decrypt *pool = NULL;
    NC_ASSERT(nc_rx_decrypt_create(2, sb.mtu, &pool) == 0);
    NC_ASSERT(nc_rx_decrypt_start(pool) == 0);

    /* Calling wake with no pending submissions is a no-op. */
    NC_ASSERT(nc_rx_decrypt_wake(pool) == 0);

    /* Submit one packet (seq 0 -> worker 0), wake, verify worker 0 completes it
     * and worker 1 processed zero packets; then submit seq 1 -> worker 1, then
     * a batch of 2 (seq 2, 3 -> both workers). */
    uint8_t wire[1600], out_ip[1600];
    for (unsigned step = 0; step < 4; ++step) {
        size_t len = seal_one(sender, now, (uint8_t)(0x10 + step), wire);
        nc_rx_prepared prep = {0};
        NC_ASSERT(nc_engine_rx_prepare(receiver, (nc_span){wire, len},
            nc_test_source, now, nc_rx_decrypt_slot_cap(pool), &prep) == NC_RX_PREPARE_OFFLOAD);
        NC_ASSERT(nc_rx_decrypt_submit_nowake(pool, &prep, nc_test_source, now) == 0);
        nc_wipe(prep.frame.body, prep.frame.body_len);
        if (step != 2) {
            NC_ASSERT(nc_rx_decrypt_wake(pool) == 0);
            NC_ASSERT(nc_rx_decrypt_wake(pool) == 0); /* Second wake is a no-op. */
        }
        if (step == 0 || step == 1 || step == 3) {
            unsigned want = step == 3 ? 2 : 1;
            for (unsigned k = 0; k < want; ++k) {
                NC_ASSERT(nc_rx_decrypt_wait_head(pool) == 0);
                nc_rx_decrypt_done item = {0};
                NC_ASSERT(nc_rx_decrypt_peek_done(pool, &item) && item.auth_ok);
                nc_buf ip = {out_ip, sizeof out_ip, 0};
                nc_rx_result res = {0};
                NC_ASSERT(nc_engine_rx_commit(receiver, item.auth_ok,
                    (nc_span){item.plain, item.plain_len},
                    item.key_serial, item.key_birth, item.key_local,
                    item.counter, item.wire_len, item.from, now, &ip, &res) == NC_OK);
                nc_rx_decrypt_consume_head(pool);
            }
        }
    }
    NC_ASSERT(nc_rx_decrypt_stop(pool) == 0);
    nc_rx_decrypt_stats stats = {0};
    NC_ASSERT(nc_rx_decrypt_statistics(pool, &stats) == 0);
    NC_ASSERT(stats.offloaded == 4 && stats.worker_packets[0] == 2 && stats.worker_packets[1] == 2);
    NC_ASSERT(nc_rx_decrypt_destroy(pool) == 0);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void idle_busy_tcp_gates_rx_decrypt_tier1_and_drain(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .tun_writer_mode = NC_TUN_WRITER_THREAD,
        .tun_writer_idle_inline = 1500,
        .tun_writer_idle_inline_proto = NC_TUN_IDLE_INLINE_ANY,
        .tun_writer_idle_busy_tcp = 55,
        .clock_counter = true,
        .disable_udp_service_diagnostics = true,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
        .rx_decrypt_workers = 1,
        .rx_decrypt_min_bytes = 128,
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tun_writer && io->tunnel.rx_decrypt);
    int pair[2] = {-1, -1};
    NC_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0);
    sigset_t block, oldmask;
    sigemptyset(&block);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK, &block, &oldmask) == 0);
    NC_ASSERT(nc_tun_writer_start(io->tun_writer, pair[1]) == 0);
    NC_ASSERT(nc_rx_decrypt_start(io->tunnel.rx_decrypt) == 0);
    loop_delivered_count = 0;
    nc_test_tun_write_hook(sized_record_tun);
    nc_test_clock(now);

    io->tun_idle_busy.started = true;
    io->tun_idle_busy.estimated = true;
    io->tun_idle_busy.failed = false;
    io->tun_idle_busy.pct_q8 = 40u * 256u; /* < 55%: TCP runs inline in Tier 1. */

    uint8_t wire[1600];
    size_t len0 = seal_sized_tcp(sender, now, 0x71, 300, wire);
    nc_test_rx((nc_span){wire, len0}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    NC_ASSERT(loop_delivered_count == 1 && io->tun_idle_inline_packets == 1 && io->tunnel.rx_last_non_udp);

    /* Owner busy = 70% (>= 55%): TCP must offload to rx_decrypt and route via tun_writer. */
    io->tun_idle_busy.pct_q8 = 70u * 256u;
    size_t len1 = seal_sized_tcp(sender, now, 0x72, 300, wire);
    nc_test_rx((nc_span){wire, len1}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    if (nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt)) {
        NC_ASSERT(nc_rx_decrypt_wait_head(io->tunnel.rx_decrypt) == 0);
        NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    }
    struct pollfd p = {.fd = pair[0], .events = POLLIN};
    uint8_t out[512];
    NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
    NC_ASSERT(read(pair[0], out, sizeof out) == 300 && out[40] == 0x72);
    NC_ASSERT(loop_delivered_count == 1 && io->tun_idle_inline_packets == 1);
    NC_ASSERT(io->tun_idle_inline_tcp_busy_refusals == 1);
    for (int i = 0; i < 200 && !nc_tun_writer_idle(io->tun_writer); ++i) usleep(1000);
    NC_ASSERT(nc_tun_writer_idle(io->tun_writer));

    /* UDP still stays inline even at 70% because tun_writer_idle_busy is unset (0). */
    size_t len2 = seal_sized(sender, now, 0x73, 300, wire);
    nc_test_rx((nc_span){wire, len2}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    if (nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt)) {
        NC_ASSERT(nc_rx_decrypt_wait_head(io->tunnel.rx_decrypt) == 0);
        NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    }
    NC_ASSERT(loop_delivered_count == 2 && io->tun_idle_inline_packets == 2 && !io->tunnel.rx_last_non_udp);

    /* Next UDP packet bypasses rx_decrypt completely via Tier 1. */
    size_t len3 = seal_sized(sender, now, 0x74, 300, wire);
    nc_test_rx((nc_span){wire, len3}, nc_test_source, 0);
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    nc_test_tun_write_hook(NULL);
    NC_ASSERT(loop_delivered_count == 3 && io->tun_idle_inline_packets == 3);

    NC_ASSERT(nc_rx_decrypt_stop(io->tunnel.rx_decrypt) == 0);
    NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
    NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
    NC_ASSERT(close(pair[0]) == 0 && close(pair[1]) == 0);
    nc_rx_decrypt_stats dstats = {0};
    NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
    NC_ASSERT(dstats.inline_idle == 2 && dstats.offloaded == 2);
    nc_tun_writer_stats wstats = {0};
    NC_ASSERT(nc_tun_writer_statistics(io->tun_writer, &wstats) == 0);
    NC_ASSERT(wstats.enqueued == 1 && wstats.delivered == 1);

    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void small_inline_zero_copy_when_writers_busy(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 1);

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 3}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .tun_writer_mode = NC_TUN_WRITER_THREAD,
        .tun_writers = 2,
        .tun_spill_depth = 24,
        .disable_udp_service_diagnostics = true,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .rx_reorder = NC_RX_REORDER_SERVICE,
        .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
        .rx_decrypt_workers = 1,
        .rx_decrypt_min_bytes = 384,
    };
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tun_writer && io->tun_writer2);
    int pipes[2][2];
    uint8_t block[4096];
    memset(block, 0xaa, sizeof block);
    for (unsigned i = 0; i < 2; ++i) {
        NC_ASSERT(pipe2(pipes[i], O_NONBLOCK | O_CLOEXEC) == 0);
        while (write(pipes[i][1], block, sizeof block) > 0) {}
        NC_ASSERT(errno == EAGAIN);
    }
    sigset_t sigblock, oldmask;
    sigemptyset(&sigblock);
    sigaddset(&sigblock, SIGTERM);
    sigaddset(&sigblock, SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK, &sigblock, &oldmask) == 0);
    NC_ASSERT(nc_tun_writer_start(io->tun_writer, pipes[0][1]) == 0);
    NC_ASSERT(nc_tun_writer_start(io->tun_writer2, pipes[1][1]) == 0);
    nc_test_clock(now);

    /* Enqueue one seed packet so writer 1 stays busy (head != tail). */
    uint8_t seed[28] = {0};
    nc_test_ip4(seed, true);
    seed[3] = 28;
    seed[9] = 17;
    NC_ASSERT(nc_tun_writer_enqueue(io->tun_writer, seed, sizeof seed) == 0);

    /* Fill io->ip with sentinel: busy small_inline must decrypt zero-copy into tun_writer. */
    memset(io->ip, 0xa5, sizeof io->ip);
    uint8_t wire[1600];
    for (unsigned i = 0; i < 4; ++i) {
        size_t len = seal_sized(sender, now, (uint8_t)(0x80 + i), 284, wire);
        nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
    }
    NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
    for (size_t i = 0; i < sizeof io->ip; ++i) NC_ASSERT(io->ip[i] == 0xa5);
    NC_ASSERT(io->tun_idle_inline_packets == 0);
    NC_ASSERT(nc_tun_writer_depth(io->tun_writer) == 5);

    NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
    NC_ASSERT(nc_tun_writer_stop(io->tun_writer2) == 0);
    NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
    for (unsigned i = 0; i < 2; ++i) {
        NC_ASSERT(close(pipes[i][0]) == 0 && close(pipes[i][1]) == 0);
    }
    nc_tun_writer_stats w1 = {0}, w2 = {0};
    NC_ASSERT(nc_tun_writer_statistics(io->tun_writer, &w1) == 0);
    NC_ASSERT(nc_tun_writer_statistics(io->tun_writer2, &w2) == 0);
    /* 5 high_water advances (1..5) + 1 writers_busy probe + 1 test depth() call = 7 max;
     * zero per-packet tun_writers_idle reloads after packet 0, zero depth_reloads in loop. */
    NC_ASSERT(w1.enqueued == 5 && w2.enqueued == 0 && w1.head_reloads <= 7 && w1.depth_reloads == 1);
    nc_rx_decrypt_stats dstats = {0};
    NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
    NC_ASSERT(dstats.inline_small == 4 && dstats.offloaded == 0);

    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void rx_decrypt_zero_copy_swap_single_and_dual_writer(void) {
    for (unsigned mode = 0; mode < 3; ++mode) {
        unsigned writers = mode == 0 ? 1u : 2u;
        nc_rx_reorder_mode ro = mode == 2 ? NC_RX_REORDER_SERVICE : NC_RX_REORDER_OFF;
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        setup_pair_with_workers(&crypto, &sa, &sb, &sender, &receiver, now, 2);

        nc_netplan plan = {
            .route_count = 1,
            .tun_routes = {{4, {10, 10, 31, 3}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}},
            .tun_writer_mode = NC_TUN_WRITER_THREAD,
            .tun_writers = writers,
            .tun_writer_capacity = 256,
            .tun_writer_kick_coalesce = true,
            .tun_writer_resume = 8,
            .tun_spill_depth = writers == 2 ? 8 : 0,
            .disable_udp_service_diagnostics = true,
            .udp_connect = true,
            .udp_syscall_cheap = true,
            .udp_syscall_mmsg = true,
            .rx_reorder = ro,
            .rx_decrypt_workers = 2,
            .rx_decrypt_zero_copy = true,
        };
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sb, &plan, &io) == NC_OK && io && io->tun_writer);
        NC_ASSERT(nc_rx_decrypt_swap_enabled(io->tunnel.rx_decrypt));
        NC_ASSERT(nc_tun_writer_swap_cap(io->tun_writer) == nc_rx_decrypt_slot_cap(io->tunnel.rx_decrypt));
        if (writers == 2) {
            NC_ASSERT(io->tun_writer2);
            NC_ASSERT(nc_tun_writer_swap_cap(io->tun_writer2) == nc_rx_decrypt_slot_cap(io->tunnel.rx_decrypt));
        }

        int pair1[2], pair2[2] = {-1, -1};
        NC_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair1) == 0);
        if (writers == 2) {
            NC_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair2) == 0);
        }

        sigset_t sigblock, oldmask;
        sigemptyset(&sigblock);
        sigaddset(&sigblock, SIGTERM);
        sigaddset(&sigblock, SIGINT);
        NC_ASSERT(pthread_sigmask(SIG_BLOCK, &sigblock, &oldmask) == 0);
        NC_ASSERT(nc_tun_writer_start(io->tun_writer, pair1[1]) == 0);
        if (writers == 2) NC_ASSERT(nc_tun_writer_start(io->tun_writer2, pair2[1]) == 0);
        NC_ASSERT(nc_rx_decrypt_start(io->tunnel.rx_decrypt) == 0);
        nc_test_clock(now);

        /* Fill io->ip with sentinel: zero-copy swap must never touch io->ip. */
        memset(io->ip, 0x5c, sizeof io->ip);
        const unsigned total = 160; /* Crosses NC_RX_DECRYPT_CAP=128 wraparound. */
        uint8_t seen[160] = {0};
        unsigned received = 0;
        uint8_t wire[1600];
        uint8_t dup_wire[1600];
        uint8_t ooo_wire[1600];
        size_t dup_len = 0, ooo_len = 0;

        for (unsigned batch = 0; batch < total; batch += 16) {
            for (unsigned j = 0; j < 16; ++j) {
                unsigned id = batch + j;
                size_t len = (id & 3u) == 0u
                    ? seal_sized_tcp(sender, now, (uint8_t)id, 300, wire)
                    : seal_sized(sender, now, (uint8_t)id, 300, wire);
                if (ro && id == 48) {
                    /* Delay TCP id=48 past TCP id=52 so rx_reorder holds id=52
                     * without swapping, then gap-closer id=48 swaps & flushes id=52. */
                    memcpy(ooo_wire, wire, len); ooo_len = len;
                    continue;
                }
                nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
                if (ro && id == 52 && ooo_len) {
                    nc_test_rx((nc_span){ooo_wire, ooo_len}, nc_test_source, 0);
                    ooo_len = 0;
                }
                if (id == 10) { memcpy(dup_wire, wire, len); dup_len = len; }
                if (id == 20) {
                    /* Inject one bad-tag packet to ensure swap buffers survive auth fail. */
                    wire[len - 1] ^= 0xff;
                    nc_test_rx((nc_span){wire, len}, nc_test_source, 0);
                }
            }
            if (batch == 32 && dup_len) {
                /* Inject one replay duplicate to ensure swap buffers survive replay drop. */
                nc_test_rx((nc_span){dup_wire, dup_len}, nc_test_source, 0);
            }
            NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
            while (nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt) || nc_udp_buffered(&io->tunnel)) {
                if (nc_rx_decrypt_in_flight(io->tunnel.rx_decrypt))
                    NC_ASSERT(nc_rx_decrypt_wait_head(io->tunnel.rx_decrypt) == 0);
                NC_ASSERT(nc_test_linux_receive_udp(io, receiver, now) == NC_OK);
            }
            /* Drain delivered datagrams from both writer sockets. */
            for (unsigned spins = 0; spins < 500 && received < batch + 16; ++spins) {
                uint8_t out[512];
                bool progress = false;
                for (;;) {
                    ssize_t n = recv(pair1[0], out, sizeof out, 0);
                    if (n < 0) break;
                    NC_ASSERT(n == 300);
                    unsigned id = out[9] == 6 ? out[40] : (uint8_t)(out[28] ^ 28u);
                    NC_ASSERT(id < total && !seen[id]);
                    seen[id] = 1; ++received; progress = true;
                }
                if (writers == 2) {
                    for (;;) {
                        ssize_t n = recv(pair2[0], out, sizeof out, 0);
                        if (n < 0) break;
                        NC_ASSERT(n == 300);
                        unsigned id = out[9] == 6 ? out[40] : (uint8_t)(out[28] ^ 28u);
                        NC_ASSERT(id < total && !seen[id]);
                        seen[id] = 1; ++received; progress = true;
                    }
                }
                if (!progress) usleep(1000);
            }
        }
        NC_ASSERT(received == total);
        for (unsigned id = 0; id < total; ++id) NC_ASSERT(seen[id] == 1);
        for (size_t i = 0; i < sizeof io->ip; ++i) NC_ASSERT(io->ip[i] == 0x5c);
        if (ro) {
            NC_ASSERT(io->tunnel.rx_reorder->stats.held == 1);
            NC_ASSERT(io->rx_decrypt_zero_copy_swaps == total - 1);
        } else {
            NC_ASSERT(io->rx_decrypt_zero_copy_swaps == total);
        }
        NC_ASSERT(io->tunnel.udp_rx_zero_copy_swaps == total + 1);

        NC_ASSERT(nc_rx_decrypt_stop(io->tunnel.rx_decrypt) == 0);
        NC_ASSERT(nc_tun_writer_stop(io->tun_writer) == 0);
        if (writers == 2) NC_ASSERT(nc_tun_writer_stop(io->tun_writer2) == 0);
        NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldmask, NULL) == 0);
        NC_ASSERT(close(pair1[0]) == 0 && close(pair1[1]) == 0);
        if (writers == 2) NC_ASSERT(close(pair2[0]) == 0 && close(pair2[1]) == 0);

        nc_rx_decrypt_stats dstats = {0};
        NC_ASSERT(nc_rx_decrypt_statistics(io->tunnel.rx_decrypt, &dstats) == 0);
        NC_ASSERT(dstats.offloaded == total + 1 && dstats.auth_drops == 1);
        nc_tun_writer_stats w1 = {0}, w2 = {0};
        NC_ASSERT(nc_tun_writer_statistics(io->tun_writer, &w1) == 0);
        if (writers == 2) NC_ASSERT(nc_tun_writer_statistics(io->tun_writer2, &w2) == 0);
        NC_ASSERT(w1.delivered + w2.delivered == total && w1.failed == 0 && w2.failed == 0);

        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

const nc_test_case nc_rx_decrypt_tests[] = {
    {"rx_decrypt", "rx_decrypt_zero_copy_swap_single_and_dual_writer", rx_decrypt_zero_copy_swap_single_and_dual_writer},
    {"rx_decrypt", "idle_busy_tcp_gates_rx_decrypt_tier1_and_drain", idle_busy_tcp_gates_rx_decrypt_tier1_and_drain},
    {"rx_decrypt", "small_inline_zero_copy_when_writers_busy", small_inline_zero_copy_when_writers_busy},
    {"rx_decrypt", "targeted_wake_only_wakes_assigned_worker", targeted_wake_only_wakes_assigned_worker},
    {"rx_decrypt", "deferred_frame_owns_bytes_and_rechecks_replay", deferred_frame_owns_bytes_and_rechecks_replay},
    {"rx_decrypt", "group_header_fault_and_fallback", group_header_fault_and_fallback},
    {"rx_decrypt", "header_fault_is_not_sync_fallback", header_fault_is_not_sync_fallback},
    {"rx_decrypt", "small_inline_decodes_header_once", small_inline_decodes_header_once},
    {"rx_decrypt", "idle_inline_decodes_header_once", idle_inline_decodes_header_once},
    {"rx_decrypt", "late_rx_crypto_failure_at_shutdown", late_rx_crypto_failure_at_shutdown},
    {"rx_decrypt", "group_idle_inline_respects_shared_owner_rate", group_idle_inline_respects_shared_owner_rate},
    {"rx_decrypt", "group_tx_and_small_rx_trip_shared_owner_rate", group_tx_and_small_rx_trip_shared_owner_rate},
    {"rx_decrypt", "two_tier_decrypt_sustained_jitter_and_partial_rearm", two_tier_decrypt_sustained_jitter_and_partial_rearm},
    {"rx_decrypt", "group_key_expiry_discards_stalled_a_without_blocking_b", group_key_expiry_discards_stalled_a_without_blocking_b},
    {"rx_decrypt", "group_deferred_keepalive_allows_b_to_drain", group_deferred_keepalive_allows_b_to_drain},
    {"rx_decrypt", "group_decrypt_pools_per_tunnel_fifo", group_decrypt_pools_per_tunnel_fifo},
    {"rx_decrypt", "group_decrypt_pools_reorder_service_per_tunnel", group_decrypt_pools_reorder_service_per_tunnel},
    {"rx_decrypt", "parallel_decrypt_1_and_2_workers_strict_fifo", parallel_decrypt_1_and_2_workers_strict_fifo},
    {"rx_decrypt", "bad_tag_auth_fail_preserves_replay_endpoint_and_wipes", bad_tag_auth_fail_preserves_replay_endpoint_and_wipes},
    {"rx_decrypt", "replay_duplicate_in_flight_and_prefilter", replay_duplicate_in_flight_and_prefilter},
    {"rx_decrypt", "rekey_while_packet_in_flight_safe_refcount", rekey_while_packet_in_flight_safe_refcount},
    {"rx_decrypt", "keepalive_handshake_ring_full_and_stop_cleanup", keepalive_handshake_ring_full_and_stop_cleanup},
    {"rx_decrypt", "stop_after_empty_probe_finishes_published_rx_slots", stop_after_empty_probe_finishes_published_rx_slots},
    {"rx_decrypt", "loop_integration_and_diag_rows", loop_integration_and_diag_rows},
    {"rx_decrypt", "cli_flags_and_pinning", cli_flags_and_pinning},
    {"rx_decrypt", "ring_full_fallback_end_to_end_strict_fifo", ring_full_fallback_end_to_end_strict_fifo},
    {"rx_decrypt", "full_ring_and_blocked_tun_count_one_deferred_fallback", full_ring_and_blocked_tun_count_one_deferred_fallback},
    {"rx_decrypt", "loop_rx_reorder_service_with_2_workers", loop_rx_reorder_service_with_2_workers},
    {"rx_decrypt", "small_inline_bypass_and_fifo_order", small_inline_bypass_and_fifo_order},
    {"rx_decrypt", "decrypt_drain_tun_idle_inline_udp_and_tcp", decrypt_drain_tun_idle_inline_udp_and_tcp},
};
const size_t nc_rx_decrypt_test_count = sizeof nc_rx_decrypt_tests / sizeof nc_rx_decrypt_tests[0];
