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
#undef socket
#undef bind
#undef connect
#undef setsockopt
#undef getsockname
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern int nc_test_cli_plan(int argc, char **argv, FILE *err, nc_netplan *out);

static void make_sized_ip(uint8_t *ip, size_t len, uint8_t tag) {
    NC_ASSERT(len >= 40 && len <= 1400);
    memset(ip, 0, len);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(len >> 8);
    ip[3] = (uint8_t)(len & 0xff);
    ip[8] = 64;
    ip[9] = 17;
    /* Sender (.3) -> Receiver (.1) matching nc_test_pair */
    memcpy(ip + 12, "\x0a\x0a\x1f\x03\x0a\x0a\x1f\x01", 8);
    ip[20] = 0x12; ip[21] = 0x34;
    ip[22] = 0x56; ip[23] = 0x78;
    size_t udp_len = len - 20;
    ip[24] = (uint8_t)(udp_len >> 8);
    ip[25] = (uint8_t)(udp_len & 0xff);
    for (size_t i = 28; i < len; ++i) ip[i] = (uint8_t)(tag ^ (uint8_t)i);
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
        while (!atomic_load_explicit(&st->allow_even, memory_order_acquire)) {
            struct timespec ts = {0, 50000};
            nanosleep(&ts, NULL);
        }
    }
}

static void tx_key_seal_and_refcount(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
    uint8_t key[32];
    for (unsigned i = 0; i < 32; ++i) key[i] = (uint8_t)(0x40 + i);
    nc_aead *aead = NULL;
    NC_ASSERT(nc_aead_new(crypto, key, &aead) == NC_OK);
    nc_tx_key_handle *h = NULL;
    NC_ASSERT(nc_tx_key_new(crypto, key, 0, &h) == NC_INVALID && h == NULL);
    NC_ASSERT(nc_tx_key_new(crypto, key, NC_TX_ENCRYPT_MAX_WORKERS + 1u, &h) == NC_INVALID && h == NULL);
    NC_ASSERT(nc_tx_key_new(crypto, key, 2, &h) == NC_OK && h != NULL);

    nc_tx_key_retain(h);
    uint8_t nonce[12] = {0};
    nc_store_le64(nonce + 4, 7u);
    uint8_t plain[64], buf[80], opened[64];
    for (unsigned i = 0; i < sizeof plain; ++i) plain[i] = (uint8_t)(i * 3u + 1u);

    /* In-place seal on worker 0 */
    memcpy(buf, plain, sizeof plain);
    nc_buf out = {buf, sizeof buf, 0};
    NC_ASSERT(nc_tx_key_seal(h, 0, nonce, (nc_span){buf, sizeof plain}, &out) == NC_OK);
    NC_ASSERT(out.len == sizeof plain + 16u);
    nc_buf dec = {opened, sizeof opened, 0};
    NC_ASSERT(nc_aead_open(aead, nonce, (nc_span){NULL, 0}, (nc_span){out.data, out.len}, &dec) == NC_OK);
    NC_ASSERT(dec.len == sizeof plain && memcmp(dec.data, plain, sizeof plain) == 0);

    /* Disjoint seal on worker 1 + invalid worker_id rejection */
    nc_store_le64(nonce + 4, 8u);
    nc_buf out2 = {buf, sizeof buf, 0};
    NC_ASSERT(nc_tx_key_seal(h, 2, nonce, (nc_span){plain, sizeof plain}, &out2) == NC_INVALID);
    NC_ASSERT(nc_tx_key_seal(h, 1, nonce, (nc_span){plain, sizeof plain}, &out2) == NC_OK);
    NC_ASSERT(out2.len == sizeof plain + 16u);
    nc_buf dec2 = {opened, sizeof opened, 0};
    NC_ASSERT(nc_aead_open(aead, nonce, (nc_span){NULL, 0}, (nc_span){out2.data, out2.len}, &dec2) == NC_OK);
    NC_ASSERT(dec2.len == sizeof plain && memcmp(dec2.data, plain, sizeof plain) == 0);

    nc_tx_key_release(h);
    nc_tx_key_release(h);
    nc_aead_free(aead);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void parallel_encrypt_1_and_2_workers_strict_fifo(void) {
    for (unsigned workers = 1; workers <= 2; ++workers) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
        nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
        NC_ASSERT(nc_engine_set_tx_workers(sender, workers) == NC_OK);
        nc_test_exchange(sender, receiver, now);
        NC_ASSERT(nc_wg_ready(sender->wg) && sender->wg->current->tx_handle != NULL);

        nc_tx_encrypt *pool = NULL;
        NC_ASSERT(nc_tx_encrypt_create(workers, sa.mtu, &pool) == 0);
        NC_ASSERT(nc_tx_encrypt_set_spin(pool, 64) == 0);
        order_hook_state hook = {0};
        if (workers == 2) nc_tx_encrypt_test_set_hook(pool, slow_worker0_hook, &hook);
        NC_ASSERT(nc_tx_encrypt_start(pool) == 0);

        uint64_t base_counter = nc_wg_tx_counter(sender->wg);
        enum { N = 60 };
        for (unsigned i = 0; i < N; ++i) {
            uint8_t ip[284];
            make_sized_ip(ip, sizeof ip, (uint8_t)(i + 1));
            NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, sizeof ip}, now) == NC_OK);
            size_t cap = 0;
            uint8_t *buf = nc_tx_encrypt_slot_buf(pool, &cap);
            NC_ASSERT(buf != NULL && cap >= sizeof ip + 64u);
            nc_tx_prepared prep = {0};
            NC_ASSERT(nc_engine_tx_prepare(sender, now, buf, cap, &prep) == NC_OK);
            NC_ASSERT(nc_tx_encrypt_commit_nowake(pool, &prep) == 0);
            if ((i & 3u) == 3u) NC_ASSERT(nc_tx_encrypt_wake(pool) == 0);
        }
        NC_ASSERT(nc_tx_encrypt_wake(pool) == 0);
        NC_ASSERT(nc_tx_encrypt_in_flight(pool) == N);

        uint8_t expected_ip[284], recv_ip[1600];
        for (unsigned i = 0; i < N; ++i) {
            NC_ASSERT(nc_tx_encrypt_wait_head(pool) == 0);
            nc_tx_encrypt_done item = {0};
            NC_ASSERT(nc_tx_encrypt_peek_done(pool, &item));
            NC_ASSERT(item.ok && item.wire != NULL && item.wire_len >= sizeof expected_ip + 32u);
            NC_ASSERT(item.counter == base_counter + (uint64_t)i);

            nc_buf out = {recv_ip, sizeof recv_ip, 0};
            nc_rx_result rx = {0};
            NC_ASSERT(nc_engine_receive(receiver, (nc_span){item.wire, item.wire_len},
                nc_test_source, now, &out, &rx) == NC_OK);
            make_sized_ip(expected_ip, sizeof expected_ip, (uint8_t)(i + 1));
            NC_ASSERT(rx.accept_endpoint && rx.transport && !rx.keepalive);
            NC_ASSERT(rx.counter == base_counter + (uint64_t)i);
            NC_ASSERT(out.len == sizeof expected_ip && memcmp(out.data, expected_ip, sizeof expected_ip) == 0);
            nc_tx_encrypt_consume_head(pool);
        }
        NC_ASSERT(!nc_tx_encrypt_in_flight(pool));
        NC_ASSERT(nc_tx_encrypt_stop(pool) == 0);
        NC_ASSERT(nc_tx_encrypt_joined(pool));

        nc_tx_encrypt_stats stats = {0};
        NC_ASSERT(nc_tx_encrypt_statistics(pool, &stats) == 0);
        NC_ASSERT(stats.offloaded == N && stats.errors == 0);
        if (workers == 2) {
            NC_ASSERT(stats.worker_packets[0] == N / 2 && stats.worker_packets[1] == N / 2);
            NC_ASSERT(atomic_load(&hook.odd_entered) > 0);
        } else {
            NC_ASSERT(stats.worker_packets[0] == N);
        }

        NC_ASSERT(nc_tx_encrypt_destroy(pool) == 0);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

static void header_protection_and_padding(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
    nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
    nc_engine_free(sender); sender = NULL;
    nc_engine_free(receiver); receiver = NULL;
    sa.s[0] = sb.s[0] = 97;
    sa.s[1] = sb.s[1] = 71;
    sa.s[2] = sb.s[2] = 41;
    sa.s[3] = sb.s[3] = 16;
    sa.header_protection = sb.header_protection = true;
    memset(sa.hp_key, 0x5a, sizeof sa.hp_key);
    memset(sb.hp_key, 0x5a, sizeof sb.hp_key);
    sa.cpa = sb.cpa = (nc_range){8, 64};
    NC_ASSERT(nc_engine_new(crypto, &sa, now, &sender) == NC_OK);
    NC_ASSERT(nc_engine_new(crypto, &sb, now, &receiver) == NC_OK);
    NC_ASSERT(nc_engine_set_tx_workers(sender, 2) == NC_OK);
    nc_test_exchange(sender, receiver, now);

    nc_tx_encrypt *pool = NULL;
    NC_ASSERT(nc_tx_encrypt_create(2, sa.mtu, &pool) == 0);
    NC_ASSERT(nc_tx_encrypt_start(pool) == 0);

    enum { N = 24 };
    for (unsigned i = 0; i < N; ++i) {
        uint8_t ip[200];
        make_sized_ip(ip, sizeof ip, (uint8_t)(0x80 + i));
        NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, sizeof ip}, now) == NC_OK);
        size_t cap = 0;
        uint8_t *buf = nc_tx_encrypt_slot_buf(pool, &cap);
        nc_tx_prepared prep = {0};
        NC_ASSERT(nc_engine_tx_prepare(sender, now, buf, cap, &prep) == NC_OK);
        NC_ASSERT(prep.plain_offset == 32u); /* s[3]=16 + 16B header */
        NC_ASSERT(prep.plain_len >= sizeof ip + 8u);
        NC_ASSERT(nc_tx_encrypt_commit(pool, &prep) == 0);
    }

    uint8_t expected_ip[200], recv_ip[1600];
    for (unsigned i = 0; i < N; ++i) {
        NC_ASSERT(nc_tx_encrypt_wait_head(pool) == 0);
        nc_tx_encrypt_done item = {0};
        NC_ASSERT(nc_tx_encrypt_peek_done(pool, &item));
        NC_ASSERT(item.ok);
        nc_buf out = {recv_ip, sizeof recv_ip, 0};
        nc_rx_result rx = {0};
        NC_ASSERT(nc_engine_receive(receiver, (nc_span){item.wire, item.wire_len},
            nc_test_source, now, &out, &rx) == NC_OK);
        make_sized_ip(expected_ip, sizeof expected_ip, (uint8_t)(0x80 + i));
        NC_ASSERT(rx.accept_endpoint && rx.transport && !rx.keepalive);
        NC_ASSERT(out.len == sizeof expected_ip && memcmp(out.data, expected_ip, sizeof expected_ip) == 0);
        nc_tx_encrypt_consume_head(pool);
    }

    NC_ASSERT(nc_tx_encrypt_stop(pool) == 0);
    NC_ASSERT(nc_tx_encrypt_destroy(pool) == 0);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

typedef struct {
    atomic_bool hold;
    atomic_uint entered;
} rekey_hook_state;

static void hold_worker_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)worker_id; (void)counter;
    rekey_hook_state *st = opaque;
    atomic_fetch_add_explicit(&st->entered, 1u, memory_order_acq_rel);
    while (atomic_load_explicit(&st->hold, memory_order_acquire)) {
        struct timespec ts = {0, 50000};
        nanosleep(&ts, NULL);
    }
}

static void rekey_in_flight_refcount_safety(void) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
    nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
    NC_ASSERT(nc_engine_set_tx_workers(sender, 2) == NC_OK);
    nc_test_exchange(sender, receiver, now);

    nc_tx_encrypt *pool = NULL;
    NC_ASSERT(nc_tx_encrypt_create(2, sa.mtu, &pool) == 0);
    rekey_hook_state hook = { .hold = true, .entered = 0 };
    nc_tx_encrypt_test_set_hook(pool, hold_worker_hook, &hook);
    NC_ASSERT(nc_tx_encrypt_start(pool) == 0);

    /* Submit two packets under keypair #1 while workers are paused inside hook */
    for (unsigned i = 0; i < 2; ++i) {
        uint8_t ip[200];
        make_sized_ip(ip, sizeof ip, (uint8_t)(10 + i));
        NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, sizeof ip}, now) == NC_OK);
        size_t cap = 0;
        uint8_t *buf = nc_tx_encrypt_slot_buf(pool, &cap);
        nc_tx_prepared prep = {0};
        NC_ASSERT(nc_engine_tx_prepare(sender, now, buf, cap, &prep) == NC_OK);
        NC_ASSERT(nc_tx_encrypt_commit(pool, &prep) == 0);
    }
    while (atomic_load_explicit(&hook.entered, memory_order_acquire) < 2u) {
        struct timespec ts = {0, 50000};
        nanosleep(&ts, NULL);
    }

    /* Rotate to keypair #2 while keypair #1 is still in use on both workers */
    nc_time t2 = {now.mono_ms + 130000, now.unix_sec + 130, 0};
    nc_engine_tick(sender, t2);
    nc_engine_tick(receiver, t2);
    nc_test_exchange(sender, receiver, t2);

    /* Release workers and submit a packet under keypair #2 */
    atomic_store_explicit(&hook.hold, false, memory_order_release);
    uint8_t ip2[200];
    make_sized_ip(ip2, sizeof ip2, 99);
    NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip2, sizeof ip2}, t2) == NC_OK);
    size_t cap = 0;
    uint8_t *buf = nc_tx_encrypt_slot_buf(pool, &cap);
    nc_tx_prepared prep = {0};
    NC_ASSERT(nc_engine_tx_prepare(sender, t2, buf, cap, &prep) == NC_OK);
    NC_ASSERT(nc_tx_encrypt_commit(pool, &prep) == 0);

    uint8_t recv_ip[1600];
    for (unsigned i = 0; i < 3; ++i) {
        NC_ASSERT(nc_tx_encrypt_wait_head(pool) == 0);
        nc_tx_encrypt_done item = {0};
        NC_ASSERT(nc_tx_encrypt_peek_done(pool, &item) && item.ok);
        nc_buf out = {recv_ip, sizeof recv_ip, 0};
        nc_rx_result rx = {0};
        NC_ASSERT(nc_engine_receive(receiver, (nc_span){item.wire, item.wire_len},
            nc_test_source, t2, &out, &rx) == NC_OK);
        NC_ASSERT(rx.accept_endpoint && rx.transport && out.len == 200);
        nc_tx_encrypt_consume_head(pool);
    }

    NC_ASSERT(nc_tx_encrypt_stop(pool) == 0);
    NC_ASSERT(nc_tx_encrypt_destroy(pool) == 0);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}

static void cli_and_netplan_validation(void) {
    nc_test_linux_reset();
    nc_netplan plan = {0};
    FILE *devnull = fopen("/dev/null", "w");
    NC_ASSERT(devnull != NULL);

    /* Valid 2-worker TX encrypt with spin, min-bytes, and explicit CPU pins */
    char *ok_argv[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "thread",
        "--tx-encrypt-workers", "2",
        "--tx-encrypt-spin", "1536",
        "--tx-encrypt-min-bytes", "128",
        "--cpu-pin", "owner=3",
        "--cpu-pin", "sender=1",
        "--cpu-pin", "encrypt=2",
        "--cpu-pin", "encrypt2=0",
        NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof ok_argv / sizeof *ok_argv) - 1, ok_argv, devnull, &plan) == 0);
    NC_ASSERT(plan.tx_encrypt_workers == 2);
    NC_ASSERT(plan.tx_encrypt_spin == 1536);
    NC_ASSERT(plan.tx_encrypt_min_bytes == 128);
    NC_ASSERT(plan.cpu_encrypt_set && plan.cpu_encrypt == 2);
    NC_ASSERT(plan.cpu_encrypt2_set && plan.cpu_encrypt2 == 0);

    /* Direct multi-worker send: --tx-encrypt-workers with --udp-sender inline and --udp-gso on */
    char *direct_argv[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "inline", "--udp-gso", "on",
        "--tx-encrypt-workers", "2", "--tx-encrypt-spin", "512",
        "--tx-encrypt-min-bytes", "128",
        "--cpu-pin", "owner=3", "--cpu-pin", "encrypt=0", "--cpu-pin", "encrypt2=1",
        NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof direct_argv / sizeof *direct_argv) - 1, direct_argv, devnull, &plan) == 0);
    NC_ASSERT(plan.udp_sender_mode == NC_UDP_SENDER_INLINE);
    NC_ASSERT(plan.udp_gso);
    NC_ASSERT(plan.tx_encrypt_workers == 2);

    /* Direct 3-worker send with explicit CPU pins */
    char *direct3_argv[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "inline", "--udp-gso", "on",
        "--tx-encrypt-workers", "3", "--tx-encrypt-spin", "0",
        "--tx-encrypt-min-bytes", "128",
        "--cpu-pin", "owner=3", "--cpu-pin", "encrypt=1", "--cpu-pin", "encrypt2=2", "--cpu-pin", "encrypt3=0",
        NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof direct3_argv / sizeof *direct3_argv) - 1, direct3_argv, devnull, &plan) == 0);
    NC_ASSERT(plan.tx_encrypt_workers == 3 && plan.cpu_encrypt3_set && plan.cpu_encrypt3 == 0);

    /* Reject encrypt3 pin when workers=2 */
    char *bad_pin3[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "inline", "--tx-encrypt-workers", "2",
        "--cpu-pin", "owner=3", "--cpu-pin", "encrypt=1", "--cpu-pin", "encrypt2=2", "--cpu-pin", "encrypt3=0", NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof bad_pin3 / sizeof *bad_pin3) - 1, bad_pin3, devnull, &plan) != 0);

    /* Reject --udp-gso on when neither udp_sender thread nor tx_encrypt_workers is enabled */
    char *bad_gso[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-gso", "on", NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof bad_gso / sizeof *bad_gso) - 1, bad_gso, devnull, &plan) != 0);

    /* Reject --tx-encrypt-spin when workers=0 */
    char *bad_spin[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "thread", "--tx-encrypt-spin", "64", NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof bad_spin / sizeof *bad_spin) - 1, bad_spin, devnull, &plan) != 0);

    /* Reject --tx-encrypt-min-bytes out of range */
    char *bad_min[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "thread", "--tx-encrypt-workers", "1",
        "--tx-encrypt-min-bytes", "2049", NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof bad_min / sizeof *bad_min) - 1, bad_min, devnull, &plan) != 0);

    /* Reject encrypt2 pin when workers=1 */
    char *bad_pin2[] = {
        "awg-native-c", "--config", "/dev/null",
        "--udp-sender", "thread", "--tx-encrypt-workers", "1",
        "--cpu-pin", "owner=3", "--cpu-pin", "sender=1",
        "--cpu-pin", "encrypt=2", "--cpu-pin", "encrypt2=0", NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof bad_pin2 / sizeof *bad_pin2) - 1, bad_pin2, devnull, &plan) != 0);

    /* A group cannot feed per-tunnel encrypt pools into a shared sender. */
    char *bad_multi[] = {
        "awg-native-c", "--config", "/dev/null", "--config", "/dev/null",
        "--udp-sender", "thread", "--tx-encrypt-workers", "1", NULL
    };
    NC_ASSERT(nc_test_cli_plan((int)(sizeof bad_multi / sizeof *bad_multi) - 1, bad_multi, devnull, &plan) != 0);

    fclose(devnull);
}

static int run_captured(nc_linux *io, nc_engine *e, char *buf, size_t cap) {
    /* A group report can exceed pipe capacity before the reader runs. */
    FILE *capture = tmpfile();
    NC_ASSERT(capture);
    sigset_t sset, oldset;
    sigemptyset(&sset); sigaddset(&sset, SIGTERM); sigaddset(&sset, SIGINT);
    NC_ASSERT(pthread_sigmask(SIG_BLOCK, &sset, &oldset) == 0);
    int saved = dup(STDERR_FILENO);
    NC_ASSERT(saved >= 0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture), STDERR_FILENO) >= 0);
    int rc = nc_linux_run(io, e);
    NC_ASSERT(!fflush(stderr) && dup2(saved, STDERR_FILENO) >= 0 && close(saved) == 0);
    NC_ASSERT(pthread_sigmask(SIG_SETMASK, &oldset, NULL) == 0);
    rewind(capture);
    size_t got = fread(buf, 1, cap - 1, capture);
    buf[got] = 0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    return rc;
}

typedef struct {
    pthread_mutex_t m;
    uint8_t wires[64][2048];
    size_t lens[64];
    unsigned count;
    bool burst_queued;
} capture_sender_ctx;

static capture_sender_ctx *g_cap_ctx;

static unsigned cap_count(capture_sender_ctx *ctx) {
    pthread_mutex_lock(&ctx->m);
    unsigned c = ctx->count;
    pthread_mutex_unlock(&ctx->m);
    return c;
}

static void e2e_poll_hook(unsigned turn) {
    capture_sender_ctx *ctx = g_cap_ctx;
    if (!ctx) return;
    nc_test_clock((nc_time){1000 + (uint64_t)turn, 1700000000, 0});
    if (turn == 1u && !ctx->burst_queued) {
        ctx->burst_queued = true;
        uint8_t large[284], small2[48], small[127];
        make_sized_ip(small, sizeof small, 0x12);
        nc_test_tun_rx((nc_span){small, sizeof small});
        for (unsigned i = 0; i < 12u; ++i) {
            size_t len = i ? sizeof large : 128;
            make_sized_ip(large, len, (uint8_t)(0x20 + i));
            nc_test_tun_rx((nc_span){large, len});
        }
        make_sized_ip(small2, sizeof small2, 0x77);
        nc_test_tun_rx((nc_span){small2, sizeof small2});
        return;
    }
    if (turn >= 3u) {
        /* Give background encrypt + sender workers time to finish on each poll turn. */
        for (unsigned wait = 0; wait < 20u && cap_count(ctx) < 15u; ++wait) {
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
}

static ssize_t capture_sender_write(void *opaque, int fd, const void *data, size_t len) {
    (void)fd;
    capture_sender_ctx *ctx = opaque;
    pthread_mutex_lock(&ctx->m);
    if (ctx->count < 64 && len <= sizeof ctx->wires[0]) {
        memcpy(ctx->wires[ctx->count], data, len);
        ctx->lens[ctx->count] = len;
        ++ctx->count;
    }
    pthread_mutex_unlock(&ctx->m);
    return (ssize_t)len;
}

static ssize_t capture_sender_send(void *opaque, int fd, const void *data, size_t len, int flags) {
    (void)flags;
    return capture_sender_write(opaque, fd, data, len);
}

static ssize_t capture_sender_sendto(void *opaque, int fd, const void *data, size_t len,
                                     int flags, const struct sockaddr *to, socklen_t tolen) {
    (void)flags; (void)to; (void)tolen;
    return capture_sender_write(opaque, fd, data, len);
}

static int capture_sender_poll(void *opaque, struct pollfd *fds, nfds_t count, int timeout) {
    (void)opaque;
    if (count == 2) fds[1].revents = 0;
    return poll(fds, 1, timeout < 20 ? timeout : 20);
}

static void loop_e2e_real_run(void) {
    for (unsigned workers = 0; workers <= 3; ++workers) {
        nc_test_linux_reset();
        nc_test_sender_sockets(true);
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
        nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
        if (workers) NC_ASSERT(nc_engine_set_tx_workers(sender, workers) == NC_OK);
        nc_test_exchange(sender, receiver, now);
        uint64_t base_counter = nc_wg_tx_counter(sender->wg);

        nc_netplan plan = {
            .route_count = 1,
            .tun_routes = {{4, {10, 10, 31, 1}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}},
            .disable_udp_service_diagnostics = true,
            .udp_connect = true,
            .udp_syscall_cheap = true,
            .udp_sender_mode = NC_UDP_SENDER_THREAD,
            .loop_wait_mode = NC_LOOP_WAIT_EPOLL,
            .tx_encrypt_workers = workers,
            .tx_encrypt_spin = workers ? 64u : 0u,
            .tx_encrypt_min_bytes = workers ? 128u : 0u
        };
        nc_linux *io = NULL;
        NC_ASSERT(nc_linux_open(&sa, &plan, &io) == NC_OK && io);

        capture_sender_ctx cap_ctx = { .m = PTHREAD_MUTEX_INITIALIZER, .count = 0, .burst_queued = false };
        g_cap_ctx = &cap_ctx;
        nc_udp_sender_test_hooks hooks = {
            .context = &cap_ctx,
            .send = capture_sender_send,
            .sendto = capture_sender_sendto,
            .poll = capture_sender_poll,
            .write = capture_sender_write
        };
        NC_ASSERT(nc_udp_sender_test_configure(io->udp_sender, &hooks) == 0);
        nc_test_clock(now);

        /* One TUN burst: two small heads, then the exact threshold, 11
         * large packets and a trailing short packet behind the workers. */
        uint8_t small1[48], small[127], large[284], small2[48];
        make_sized_ip(small1, sizeof small1, 0x11);
        make_sized_ip(small, sizeof small, 0x12);
        make_sized_ip(small2, sizeof small2, 0x77);
        nc_test_tun_rx((nc_span){small1, sizeof small1});
        enum { BURST = 12 };

        nc_test_poll_script(12, e2e_poll_hook);
        char log[16384];
        int rrc = run_captured(io, sender, log, sizeof log);
        NC_ASSERT(rrc == 0);
        g_cap_ctx = NULL;

        NC_ASSERT(cap_ctx.count == BURST + 3u);
        uint8_t recv_ip[2048];
        for (unsigned i = 0; i < cap_ctx.count; ++i) {
            nc_buf out = {recv_ip, sizeof recv_ip, 0};
            nc_rx_result rx = {0};
            NC_ASSERT(nc_engine_receive(receiver, (nc_span){cap_ctx.wires[i], cap_ctx.lens[i]},
                nc_test_source, now, &out, &rx) == NC_OK);
            NC_ASSERT(rx.accept_endpoint && rx.transport && !rx.keepalive);
            NC_ASSERT(rx.counter == base_counter + (uint64_t)i);
            if (i == 0) {
                NC_ASSERT(out.len == sizeof small1 && memcmp(out.data, small1, sizeof small1) == 0);
            } else if (i == 1) {
                NC_ASSERT(out.len == sizeof small && !memcmp(out.data, small, sizeof small));
            } else if (i <= BURST + 1u) {
                size_t len = i == 2 ? 128 : sizeof large;
                make_sized_ip(large, len, (uint8_t)(0x20 + (i - 2u)));
                NC_ASSERT(out.len == len && !memcmp(out.data, large, len));
            } else {
                NC_ASSERT(out.len == sizeof small2 && memcmp(out.data, small2, sizeof small2) == 0);
            }
        }

        if (workers == 0) {
            NC_ASSERT(!strstr(log, "tx_encrypt_workers="));
            NC_ASSERT(!strstr(log, "thread_cpu role=encrypt"));
        } else {
            char expected[64];
            snprintf(expected, sizeof expected, "io_diag tx_encrypt_workers=%u tx_encrypt_offloaded=13 ", workers);
            NC_ASSERT(strstr(log, expected) != NULL);
            NC_ASSERT(strstr(log, "tx_encrypt_inline_small=2 ") != NULL);
            NC_ASSERT(strstr(log, "tx_encrypt_errors=0 tx_encrypt_spin=64 tx_encrypt_min_bytes=128\n") != NULL);
            NC_ASSERT(strstr(log, "thread_cpu role=encrypt ") != NULL);
            if (workers >= 2) NC_ASSERT(strstr(log, "thread_cpu role=encrypt2 ") != NULL);
            else NC_ASSERT(!strstr(log, "thread_cpu role=encrypt2 "));
            if (workers >= 3) NC_ASSERT(strstr(log, "thread_cpu role=encrypt3 ") != NULL);
            else NC_ASSERT(!strstr(log, "thread_cpu role=encrypt3 "));
        }

        pthread_mutex_destroy(&cap_ctx.m);
        nc_linux_close(io);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(!nc_test_open_fds());
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

enum late_tx_action { LATE_STOP, LATE_REBIND, LATE_RESTART };
static struct {
    nc_linux *io;
    nc_linux_tunnel *t;
    enum late_tx_action action;
    atomic_bool entered;
    nc_status result;
    int error;
} late_tx;

static void hold_seal_until_stop(void *ctx, unsigned worker_id, uint64_t counter) {
    (void)worker_id; (void)counter;
    atomic_store(&late_tx.entered, true);
    while (!nc_tx_encrypt_test_stopping(ctx)) usleep(100);
}

static void late_tx_turn(unsigned turn) {
    if (turn != 2) return;
    /* The last owner probe saw no error. Finish the claimed seal inside
     * join, either on SIGTERM or while replacing the direct worker. */
    for (unsigned i = 0; i < 10000 && !atomic_load(&late_tx.entered); ++i) usleep(100);
    NC_ASSERT(atomic_load(&late_tx.entered) && !nc_tx_encrypt_error(late_tx.t->tx_encrypt));
    if (late_tx.action == LATE_STOP) return;
    late_tx.result = late_tx.action == LATE_REBIND ? nc_udp_rebind(late_tx.io, late_tx.t) :
        nc_udp_restart_handshake(late_tx.io, late_tx.t);
    late_tx.error = errno;
}

static void late_tx_case(enum late_tx_action action, bool group, bool threaded, bool fixed) {
    nc_test_linux_reset();
    nc_test_sender_sockets(true);
    size_t baseline = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL, *other = NULL;
    nc_time now = {1000, 1700000000, 0};
    NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
    nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
    NC_ASSERT(nc_engine_set_tx_workers(sender, 1) == NC_OK);
    nc_test_exchange(sender, receiver, now);
    NC_ASSERT(nc_test_reset_tx_cipher(sender->wg->current->tx_handle));
    sa.listen_port = fixed ? 51821 : 0;
    nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 1}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .tx_encrypt_workers = 1,
        .udp_sender_mode = threaded ? NC_UDP_SENDER_THREAD : NC_UDP_SENDER_INLINE};
    nc_linux *io = NULL;
    nc_settings first; /* Group source lookup borrows both settings until close. */
    if (group) {
        first = sa;
        first.listen_port = 0;
        first.sk[1] ^= 1;
        first.addresses[0].addr[3] = 4;
        const nc_settings *members[] = {&first, &sa};
        NC_ASSERT(nc_engine_new(crypto, &first, now, &other) == NC_OK);
        nc_engine *engines[] = {other, sender};
        NC_ASSERT(nc_linux_open_group(members, 2, &plan, &io) == NC_OK);
        NC_ASSERT(nc_linux_set_engines(io, engines, 2) == NC_OK);
    } else NC_ASSERT(nc_linux_open(&sa, &plan, &io) == NC_OK);
    nc_linux_tunnel *t = nc_linux_tunnel_at(io, group ? 1 : 0);
    int old = t->udp;
    late_tx.io = io;
    late_tx.t = t;
    late_tx.action = action;
    late_tx.result = NC_INVALID;
    atomic_store(&late_tx.entered, false);
    nc_tx_encrypt_test_set_hook(t->tx_encrypt, hold_seal_until_stop, t->tx_encrypt);
    uint8_t ip[284];
    make_sized_ip(ip, sizeof ip, 1);
    nc_test_tun_rx((nc_span){ip, sizeof ip});
    nc_test_clock(now);
    nc_test_poll_script(1, late_tx_turn);
    char log[32768];
    int rc = run_captured(io, group ? other : sender, log, sizeof log);
    NC_ASSERT(atomic_load(&late_tx.entered) && nc_linux_workers_joined(io));
    nc_tx_encrypt_stats stats;
    NC_ASSERT(!nc_tx_encrypt_statistics(t->tx_encrypt, &stats));
    NC_ASSERT(stats.worker_packets[0] == 1 && stats.errors == 1 && !stats.direct_packets);
    if (action != LATE_STOP) {
        NC_ASSERT(late_tx.result == NC_SYS && late_tx.error == EIO);
        NC_ASSERT(!t->udp_rebind_retryable && !t->rebind_successes && t->udp == old && !t->generation);
        NC_ASSERT(nc_wg_ready(sender->wg));
    }
    NC_ASSERT(nc_tx_encrypt_error(t->tx_encrypt) == EIO && !nc_tx_encrypt_socket_error(t->tx_encrypt));
    NC_ASSERT(rc == 1);
    NC_ASSERT(strstr(log, group ? "error field=TX_encrypt line=0 code=SYS tunnel=1 " :
                                  "error field=TX_encrypt line=0 code=SYS tunnel=0 "));
    nc_linux_close(io);
    nc_engine_free(other);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == baseline);
}

static void late_tx_crypto_failure_at_shutdown(void) {
    late_tx_case(LATE_STOP, false, false, false);
    late_tx_case(LATE_STOP, false, true, false);
    late_tx_case(LATE_STOP, true, false, false);
}

static void late_tx_crypto_failure_at_rebind(void) {
    late_tx_case(LATE_REBIND, false, false, false);
    late_tx_case(LATE_REBIND, true, false, true);
}

static void late_tx_crypto_failure_at_restart(void) {
    late_tx_case(LATE_RESTART, false, false, true);
}

static void fixed_tx_clock(unsigned turn) {
    (void)turn;
    nc_test_clock_timespec((struct timespec){1, 0}, (struct timespec){1700000000, 0});
}

static void no_inline_data_while_waiting_for_peer(void) {
    for (unsigned threaded = 0; threaded <= 1; ++threaded) {
        nc_test_linux_reset();
        nc_test_sender_sockets(true);
        nc_settings s;
        nc_test_settings(&s);
        nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 1}, 32}},
            .router_gateway4 = {4, {172, 31, 32, 1}}, .disable_udp_service_diagnostics = true,
            .udp_connect = true, .udp_syscall_cheap = true, .tx_encrypt_workers = 1,
            .tx_encrypt_min_bytes = 128, .udp_sender_mode = threaded ? NC_UDP_SENDER_THREAD : NC_UDP_SENDER_INLINE};
        nc_time now = {1000, 1700000000, 0};
        nc_linux *io = NULL;
        nc_crypto *c = NULL;
        nc_engine *e = NULL;
        NC_ASSERT(nc_crypto_new(&c) == NC_OK && nc_engine_new(c, &s, now, &e) == NC_OK);
        NC_ASSERT(nc_linux_open(&s, &plan, &io) == NC_OK);
        capture_sender_ctx ctx = {.m = PTHREAD_MUTEX_INITIALIZER};
        nc_udp_sender_test_hooks hooks = {.context = &ctx, .write = capture_sender_write};
        if (threaded) NC_ASSERT(!nc_udp_sender_test_configure(io->udp_sender, &hooks));
        uint8_t small[64];
        make_sized_ip(small, sizeof small, 1);
        nc_test_tun_rx((nc_span){small, sizeof small});
        /* One INIT and seven unrelated wakeups before the first retry. */
        fixed_tx_clock(0);
        nc_test_poll_script(8, fixed_tx_clock);
        char log[16384];
        NC_ASSERT(!run_captured(io, e, log, sizeof log));
        nc_tx_encrypt_stats tx;
        NC_ASSERT(!nc_tx_encrypt_statistics(io->tunnel.tx_encrypt, &tx));
        NC_ASSERT(e->count == 1 && e->stats.tx == 1 && e->stats.handshakes == 1 && !e->stats.retries);
        if (tx.inline_small) fprintf(stderr, "waiting for peer: inline_small=%" PRIu64 "\n", tx.inline_small);
        NC_ASSERT(!tx.inline_small && !tx.offloaded && !tx.errors);
        pthread_mutex_destroy(&ctx.m);
        nc_linux_close(io);
        nc_engine_free(e);
        nc_crypto_free(c);
        NC_ASSERT(!nc_test_open_fds());
    }
}

/* A connected datagram socketpair has deterministic backpressure, unlike
 * loopback UDP (which can just drop datagrams at the receiving socket). */
static void direct_send_backpressure(void) {
    enum { RESUME, STOP, DISCONNECT };
    for (unsigned action = RESUME; action <= DISCONNECT; ++action) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_tx_key_handle *key = NULL;
        uint8_t secret[32] = {0};
        NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
        NC_ASSERT(nc_tx_key_new(crypto, secret, 2, &key) == NC_OK);
        int fd[2], capacity = 4096;
        /* SEQPACKET gives POLLHUP on close. A connected DGRAM instead
         * returns ECONNREFUSED, an intentionally nonfatal ICMP-like loss. */
        int type = action == DISCONNECT ? SOCK_SEQPACKET : SOCK_DGRAM;
        NC_ASSERT(socketpair(AF_UNIX, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd) == 0);
        NC_ASSERT(!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof capacity));
        unsigned fill = 0;
        while (send(fd[0], "x", 1, 0) == 1) ++fill;
        NC_ASSERT(fill && errno == EAGAIN);

        nc_tx_encrypt *pool = NULL;
        NC_ASSERT(!nc_tx_encrypt_create(2, 1280, &pool));
        rekey_hook_state hook = {0};
        nc_tx_encrypt_test_set_hook(pool, hold_worker_hook, &hook);
        nc_endpoint ep = {.ipv4 = {127, 0, 0, 1}, .port = 1000};
        NC_ASSERT(!nc_tx_encrypt_start_direct(pool, fd[0], true, ep, false, false));
        for (unsigned i = 0; i < 2; ++i) {
            uint8_t *buf = nc_tx_encrypt_slot_buf(pool, NULL);
            NC_ASSERT(buf);
            memset(buf, (int)(i + 1), 80);
            nc_tx_key_retain(key);
            nc_tx_prepared prep = {.key_ref = key, .counter = i, .plain_offset = 16,
                .plain_len = 64, .wire_len = 96, .endpoint = ep};
            NC_ASSERT(!nc_tx_encrypt_commit(pool, &prep));
            /* Make these two different claims, regardless of worker IDs. */
            for (unsigned n = 0; n < 2000 && atomic_load(&hook.entered) <= i; ++n)
                (void)poll(NULL, 0, 1);
            NC_ASSERT(atomic_load(&hook.entered) == i + 1);
        }
        nc_tx_key_release(key);
        NC_ASSERT(!nc_tx_encrypt_arm(pool));
        struct pollfd done = {.fd = nc_tx_encrypt_done_fd(pool), .events = POLLIN};
        NC_ASSERT(poll(&done, 1, 100) == 0 && !nc_tx_encrypt_head_ready(pool));
        if (action == RESUME) {
            uint8_t buf[128];
            unsigned seen = 0;
            for (unsigned i = 0; i < fill; ++i)
                NC_ASSERT(recv(fd[1], buf, sizeof buf, 0) == 1 && buf[0] == 'x');
            NC_ASSERT(poll(&done, 1, 2000) == 1);
            for (unsigned i = 0; i < 2; ++i) {
                struct pollfd peer = {.fd = fd[1], .events = POLLIN};
                NC_ASSERT(poll(&peer, 1, 2000) == 1);
                NC_ASSERT(recv(fd[1], buf, sizeof buf, 0) == 96);
                NC_ASSERT(buf[0] == 1 || buf[0] == 2);
                NC_ASSERT(!(seen & (1u << (buf[0] - 1u))));
                seen |= 1u << (buf[0] - 1u);
                NC_ASSERT(!nc_tx_encrypt_wait_head(pool));
                nc_tx_encrypt_consume_head(pool);
            }
            NC_ASSERT(seen == 3u);
        } else if (action == DISCONNECT) {
            NC_ASSERT(!close(fd[1]));
            NC_ASSERT(poll(&done, 1, 2000) == 1);
            NC_ASSERT(nc_tx_encrypt_socket_error(pool));
        }
        NC_ASSERT(!nc_tx_encrypt_stop(pool) && nc_tx_encrypt_joined(pool));
        NC_ASSERT(!nc_tx_encrypt_error(pool) && !nc_tx_encrypt_in_flight(pool));
        nc_tx_encrypt_stats stats = {0};
        NC_ASSERT(!nc_tx_encrypt_statistics(pool, &stats));
        NC_ASSERT(stats.worker_packets[0] == 1 && stats.worker_packets[1] == 1);
        NC_ASSERT(stats.direct_poll_waits >= 2u && stats.direct_packets == (action == RESUME ? 2u : 0u));
        NC_ASSERT(!nc_tx_encrypt_destroy(pool));
        NC_ASSERT(!close(fd[0]));
        if (action != DISCONNECT) NC_ASSERT(!close(fd[1]));
        nc_crypto_free(crypto);
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

typedef struct {
    nc_tx_encrypt *pool;
    atomic_bool hold;
    atomic_uint entered;
} turn_wait_hook_state;

static void hold_first_counter_hook(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)worker_id;
    turn_wait_hook_state *st = opaque;
    atomic_fetch_add_explicit(&st->entered, 1u, memory_order_acq_rel);
    if (counter == 0) {
        while (atomic_load_explicit(&st->hold, memory_order_acquire) &&
               !nc_tx_encrypt_test_stopping(st->pool)) {
            struct timespec ts = {0, 50000};
            nanosleep(&ts, NULL);
        }
    }
}

/* When chunk 0 is delayed inside encryption, chunk 1 finishes sealing and
 * must park in direct_wait_turn() instead of burning a core, then wake
 * immediately when chunk 0 hands off send_cursor or the pool stops. */
static void direct_send_turn_wait(void) {
    enum { RESUME, STOP };
    for (unsigned action = RESUME; action <= STOP; ++action) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_tx_key_handle *key = NULL;
        uint8_t secret[32] = {0};
        NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
        NC_ASSERT(nc_tx_key_new(crypto, secret, 2, &key) == NC_OK);
        int fd[2];
        NC_ASSERT(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd) == 0);

        nc_tx_encrypt *pool = NULL;
        NC_ASSERT(!nc_tx_encrypt_create(2, 1280, &pool));
        turn_wait_hook_state hook = {.pool = pool, .hold = true, .entered = 0};
        nc_tx_encrypt_test_set_hook(pool, hold_first_counter_hook, &hook);
        nc_endpoint ep = {.ipv4 = {127, 0, 0, 1}, .port = 1000};
        NC_ASSERT(!nc_tx_encrypt_start_direct(pool, fd[0], true, ep, false, false));
        for (unsigned i = 0; i < 2; ++i) {
            uint8_t *buf = nc_tx_encrypt_slot_buf(pool, NULL);
            NC_ASSERT(buf);
            memset(buf, (int)(i + 1), 80);
            nc_tx_key_retain(key);
            nc_tx_prepared prep = {.key_ref = key, .counter = i, .plain_offset = 16,
                .plain_len = 64, .wire_len = 96, .endpoint = ep};
            NC_ASSERT(!nc_tx_encrypt_commit(pool, &prep));
            for (unsigned n = 0; n < 2000 && atomic_load(&hook.entered) <= i; ++n)
                (void)poll(NULL, 0, 1);
            NC_ASSERT(atomic_load(&hook.entered) == i + 1);
        }
        nc_tx_key_release(key);
        NC_ASSERT(!nc_tx_encrypt_arm(pool));
        struct pollfd done = {.fd = nc_tx_encrypt_done_fd(pool), .events = POLLIN};
        NC_ASSERT(poll(&done, 1, 100) == 0 && !nc_tx_encrypt_head_ready(pool));
        if (action == RESUME) {
            atomic_store_explicit(&hook.hold, false, memory_order_release);
            NC_ASSERT(poll(&done, 1, 2000) == 1);
            uint8_t buf[128];
            unsigned seen = 0;
            for (unsigned i = 0; i < 2; ++i) {
                struct pollfd peer = {.fd = fd[1], .events = POLLIN};
                NC_ASSERT(poll(&peer, 1, 2000) == 1);
                NC_ASSERT(recv(fd[1], buf, sizeof buf, 0) == 96);
                NC_ASSERT(buf[0] == 1 || buf[0] == 2);
                NC_ASSERT(!(seen & (1u << (buf[0] - 1u))));
                seen |= 1u << (buf[0] - 1u);
                NC_ASSERT(!nc_tx_encrypt_wait_head(pool));
                nc_tx_encrypt_consume_head(pool);
            }
            NC_ASSERT(seen == 3u);
        }
        NC_ASSERT(!nc_tx_encrypt_stop(pool) && nc_tx_encrypt_joined(pool));
        NC_ASSERT(!nc_tx_encrypt_error(pool) && !nc_tx_encrypt_in_flight(pool));
        nc_tx_encrypt_stats stats = {0};
        NC_ASSERT(!nc_tx_encrypt_statistics(pool, &stats));
        NC_ASSERT(stats.worker_packets[0] == 1 && stats.worker_packets[1] == 1);
        NC_ASSERT(stats.direct_turn_waits >= 1u);
        NC_ASSERT(!stats.direct_poll_waits && stats.direct_packets == (action == RESUME ? 2u : 0u));
        NC_ASSERT(!nc_tx_encrypt_destroy(pool));
        NC_ASSERT(!close(fd[0]) && !close(fd[1]));
        nc_crypto_free(crypto);
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

static void direct_send_two_workers_strict_order_loopback(void) {
    for (unsigned gso_mode = 0; gso_mode < 2; ++gso_mode) {
        nc_test_linux_reset();
        size_t crypto_base = nc_test_crypto_live();
        nc_crypto *crypto = NULL;
        nc_settings sa, sb;
        nc_engine *sender = NULL, *receiver = NULL;
        nc_time now = {1000, 1700000000, 0};
        NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
        nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
        NC_ASSERT(nc_engine_set_tx_workers(sender, 2) == NC_OK);
        nc_test_exchange(sender, receiver, now);
        uint64_t base_counter = nc_wg_tx_counter(sender->wg);

        /* Real AF_INET loopback UDP pair for direct multi-worker send + GSO */
        int peer_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        int cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        NC_ASSERT(peer_fd >= 0 && cli_fd >= 0);
        int rcvbuf = 2 * 1024 * 1024;
        (void)setsockopt(peer_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
        struct sockaddr_in peer_addr = { .sin_family = AF_INET, .sin_port = 0 };
        peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        NC_ASSERT(bind(peer_fd, (const struct sockaddr *)&peer_addr, sizeof peer_addr) == 0);
        socklen_t alen = sizeof peer_addr;
        NC_ASSERT(getsockname(peer_fd, (struct sockaddr *)&peer_addr, &alen) == 0);
        NC_ASSERT(connect(cli_fd, (const struct sockaddr *)&peer_addr, sizeof peer_addr) == 0);

        nc_endpoint ep = { .ipv4 = {127, 0, 0, 1}, .port = ntohs(peer_addr.sin_port) };
        nc_tx_encrypt *pool = NULL;
        NC_ASSERT(nc_tx_encrypt_create(2, sa.mtu, &pool) == 0);
        NC_ASSERT(nc_tx_encrypt_set_spin(pool, 64) == 0);
        order_hook_state hook_state = {0};
        nc_tx_encrypt_test_set_hook(pool, slow_worker0_hook, &hook_state);
        NC_ASSERT(nc_tx_encrypt_start_direct(pool, cli_fd, true, ep, true, gso_mode != 0) == 0);
        NC_ASSERT(nc_tx_encrypt_direct(pool));

        enum { N = 48 };
        uint8_t ip[240];
        for (unsigned i = 0; i < N; ++i) {
            make_sized_ip(ip, sizeof ip, (uint8_t)(0x40 + i));
            NC_ASSERT(nc_engine_enqueue(sender, (nc_span){ip, sizeof ip}, now) == NC_OK);
            size_t cap = 0;
            uint8_t *buf = nc_tx_encrypt_slot_buf(pool, &cap);
            NC_ASSERT(buf != NULL);
            nc_tx_prepared prep = {0};
            NC_ASSERT(nc_engine_tx_prepare(sender, now, buf, cap, &prep) == NC_OK);
            /* Point slot endpoint to our loopback peer */
            prep.endpoint = ep;
            NC_ASSERT(nc_tx_encrypt_commit_nowake(pool, &prep) == 0);
            if ((i & 7u) == 7u) NC_ASSERT(nc_tx_encrypt_wake(pool) == 0);
        }
        NC_ASSERT(nc_tx_encrypt_wake(pool) == 0);

        /* Wait for all slots to finish sending and drain them */
        for (unsigned i = 0; i < N; ++i) {
            NC_ASSERT(nc_tx_encrypt_wait_head(pool) == 0);
            nc_tx_encrypt_done item = {0};
            NC_ASSERT(nc_tx_encrypt_peek_done(pool, &item) && item.ok);
            nc_tx_encrypt_consume_head(pool);
        }
        NC_ASSERT(nc_tx_encrypt_in_flight(pool) == 0);
        NC_ASSERT(nc_tx_encrypt_error(pool) == 0);
        NC_ASSERT(nc_tx_encrypt_socket_error(pool) == 0);

        /* Receive all N datagrams on loopback peer and verify all unique counters and payloads.
         * Workers enter sendmsg() in FIFO chunk order and execute kernel sends concurrently. */
        uint8_t wire[2048], recv_ip[2048], expected_ip[240];
        uint64_t seen_mask = 0;
        for (unsigned i = 0; i < N; ++i) {
            struct pollfd p = { .fd = peer_fd, .events = POLLIN, .revents = 0 };
            NC_ASSERT(poll(&p, 1, 2000) == 1);
            ssize_t got = recv(peer_fd, wire, sizeof wire, 0);
            NC_ASSERT(got > 0);
            nc_buf out = {recv_ip, sizeof recv_ip, 0};
            nc_rx_result rx = {0};
            NC_ASSERT(nc_engine_receive(receiver, (nc_span){wire, (size_t)got},
                nc_test_source, now, &out, &rx) == NC_OK);
            NC_ASSERT(rx.accept_endpoint && rx.transport && !rx.keepalive);
            NC_ASSERT(rx.counter >= base_counter && rx.counter < base_counter + N);
            unsigned idx = (unsigned)(rx.counter - base_counter);
            NC_ASSERT((seen_mask & ((uint64_t)1u << idx)) == 0);
            seen_mask |= (uint64_t)1u << idx;
            make_sized_ip(expected_ip, sizeof expected_ip, (uint8_t)(0x40 + idx));
            NC_ASSERT(out.len == sizeof expected_ip && memcmp(out.data, expected_ip, sizeof expected_ip) == 0);
        }
        NC_ASSERT(seen_mask == (((uint64_t)1u << N) - 1u));
        NC_ASSERT(nc_tx_encrypt_stop(pool) == 0);
        nc_tx_encrypt_stats st = {0};
        NC_ASSERT(nc_tx_encrypt_statistics(pool, &st) == 0);
        NC_ASSERT(st.direct_send);
        NC_ASSERT(st.offloaded == N && st.direct_packets == N && st.errors == 0);
        NC_ASSERT(nc_tx_encrypt_destroy(pool) == 0);
        close(cli_fd);
        close(peer_fd);
        nc_engine_free(sender);
        nc_engine_free(receiver);
        nc_crypto_free(crypto);
        NC_ASSERT(nc_test_crypto_live() == crypto_base);
    }
}

typedef struct {
    int peer_fd;
    unsigned received;
    uint8_t wires[64][2048];
    size_t lens[64];
    bool burst_queued;
    nc_time now;
} direct_e2e_ctx;

static direct_e2e_ctx *g_direct_ctx;

static void drain_direct_peer(direct_e2e_ctx *ctx) {
    for (;;) {
        uint8_t tmp[2048];
        ssize_t n = recv(ctx->peer_fd, tmp, sizeof tmp, 0);
        if (n <= 0) break;
        if (ctx->received < 64) {
            memcpy(ctx->wires[ctx->received], tmp, (size_t)n);
            ctx->lens[ctx->received] = (size_t)n;
            ++ctx->received;
        }
    }
}

static void direct_e2e_poll_hook(unsigned turn) {
    direct_e2e_ctx *ctx = g_direct_ctx;
    if (!ctx) return;
    nc_test_clock((nc_time){1000 + (uint64_t)turn, 1700000000, 0});
    drain_direct_peer(ctx);
    if (turn == 1u && !ctx->burst_queued) {
        ctx->burst_queued = true;
        uint8_t large[284], small2[48];
        for (unsigned i = 0; i < 12u; ++i) {
            make_sized_ip(large, sizeof large, (uint8_t)(0x30 + i));
            nc_test_tun_rx((nc_span){large, sizeof large});
        }
        make_sized_ip(small2, sizeof small2, 0x88);
        nc_test_tun_rx((nc_span){small2, sizeof small2});
        return;
    }
    if (turn >= 3u) {
        for (unsigned wait = 0; wait < 25u && ctx->received < 13u; ++wait) {
            drain_direct_peer(ctx);
            if (ctx->received >= 13u) break;
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
    }
}

static void direct_send_loop_e2e_workers(unsigned workers) {
    nc_test_linux_reset();
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto = NULL;
    nc_settings sa, sb;
    nc_engine *sender = NULL, *receiver = NULL;
    nc_time now = {1000, 1700000000, 0};
    NC_ASSERT(nc_crypto_new(&crypto) == NC_OK);
    nc_test_pair(crypto, &sa, &sb, &sender, &receiver, now);
    NC_ASSERT(nc_engine_set_tx_workers(sender, workers) == NC_OK);
    nc_test_exchange(sender, receiver, now);
    uint64_t base_counter = nc_wg_tx_counter(sender->wg);
    nc_stats st = {0};
    nc_engine_stats(sender, &st);

    int peer_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    NC_ASSERT(peer_fd >= 0);
    int rcvbuf = 2 * 1024 * 1024;
    (void)setsockopt(peer_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    struct sockaddr_in peer_addr = { .sin_family = AF_INET, .sin_port = 0 };
    peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    NC_ASSERT(bind(peer_fd, (const struct sockaddr *)&peer_addr, sizeof peer_addr) == 0);
    socklen_t alen = sizeof peer_addr;
    NC_ASSERT(getsockname(peer_fd, (struct sockaddr *)&peer_addr, &alen) == 0);

    nc_netplan plan = {
        .route_count = 1,
        .tun_routes = {{4, {10, 10, 31, 1}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}},
        .disable_udp_service_diagnostics = true,
        .tun_writer_mode = NC_TUN_WRITER_INLINE,
        .udp_sender_mode = NC_UDP_SENDER_INLINE,
        .udp_connect = true,
        .udp_syscall_cheap = true,
        .udp_gso = true,
        .tx_encrypt_workers = workers,
        .tx_encrypt_spin = 64,
        .tx_encrypt_min_bytes = 128,
    };
    nc_linux *io = NULL;
    nc_test_sender_sockets(true);
    NC_ASSERT(nc_linux_open(&sa, &plan, &io) == NC_OK);
    /* Replace the test fixture's underlying socket fd with a real connected loopback UDP socket */
    int cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    NC_ASSERT(cli_fd >= 0);
    NC_ASSERT(connect(cli_fd, (const struct sockaddr *)&peer_addr, sizeof peer_addr) == 0);
    NC_ASSERT(dup2(cli_fd, io->tunnel.udp) == io->tunnel.udp);
    close(cli_fd);
    io->tunnel.udp_endpoint = st.endpoint;

    direct_e2e_ctx ctx = { .peer_fd = peer_fd, .now = now };
    g_direct_ctx = &ctx;
    nc_test_clock(now);

    uint8_t small1[48], large[284], small2[48];
    make_sized_ip(small1, sizeof small1, 0x11);
    make_sized_ip(small2, sizeof small2, 0x88);
    nc_test_tun_rx((nc_span){small1, sizeof small1});

    /* The first short packet must retain the same ciphertext across
     * EAGAIN. Once writable, its large successors must use the workers. */
    nc_test_syscall_fail("write", EAGAIN, 1);
    nc_test_poll_script(12, direct_e2e_poll_hook);
    char log[16384];
    int rrc = run_captured(io, sender, log, sizeof log);
    NC_ASSERT(rrc == 0);
    drain_direct_peer(&ctx);
    g_direct_ctx = NULL;

    /* Packet 0 (small1) went through owner inline path (captured in nc_test_journal) */
    const nc_test_call *inline_call = NULL;
    unsigned attempts = 0;
    for (size_t j = 0; j < nc_test_journal_count; ++j) {
        if ((!strcmp(nc_test_journal[j].name, "udp-write") ||
             !strcmp(nc_test_journal[j].name, "send") ||
             !strcmp(nc_test_journal[j].name, "sendto")) &&
            nc_test_journal[j].fd == io->tunnel.udp &&
            nc_test_journal[j].len >= 32u) {
            const nc_test_call *call = &nc_test_journal[j];
            if (inline_call) NC_ASSERT(inline_call->len == call->len && !memcmp(inline_call->data, call->data, call->len));
            inline_call = call;
            ++attempts;
        }
    }
    NC_ASSERT(inline_call && attempts == 2);
    uint8_t recv_ip[2048];
    {
        nc_buf out = {recv_ip, sizeof recv_ip, 0};
        nc_rx_result rx = {0};
        NC_ASSERT(nc_engine_receive(receiver, (nc_span){inline_call->data, inline_call->len},
            nc_test_source, now, &out, &rx) == NC_OK);
        NC_ASSERT(rx.accept_endpoint && rx.transport && !rx.keepalive);
        NC_ASSERT(rx.counter == base_counter);
        NC_ASSERT(out.len == sizeof small1 && memcmp(out.data, small1, sizeof small1) == 0);
    }

    /* Packets 1..13 (12 large + trailing small2) went through parallel direct-send workers */
    NC_ASSERT(ctx.received == 13u);
    uint32_t seen_mask = 0;
    for (unsigned i = 0; i < ctx.received; ++i) {
        nc_buf out = {recv_ip, sizeof recv_ip, 0};
        nc_rx_result rx = {0};
        NC_ASSERT(nc_engine_receive(receiver, (nc_span){ctx.wires[i], ctx.lens[i]},
            nc_test_source, now, &out, &rx) == NC_OK);
        NC_ASSERT(rx.accept_endpoint && rx.transport && !rx.keepalive);
        NC_ASSERT(rx.counter >= base_counter + 1u && rx.counter < base_counter + 14u);
        unsigned idx = (unsigned)(rx.counter - (base_counter + 1u));
        NC_ASSERT((seen_mask & (1u << idx)) == 0);
        seen_mask |= 1u << idx;
        if (idx < 12u) {
            make_sized_ip(large, sizeof large, (uint8_t)(0x30 + idx));
            NC_ASSERT(out.len == sizeof large && memcmp(out.data, large, sizeof large) == 0);
        } else {
            NC_ASSERT(out.len == sizeof small2 && memcmp(out.data, small2, sizeof small2) == 0);
        }
    }
    NC_ASSERT(seen_mask == ((1u << 13) - 1u));
    char expected[64];
    snprintf(expected, sizeof expected, "io_diag tx_encrypt_workers=%u tx_encrypt_offloaded=13 ", workers);
    NC_ASSERT(strstr(log, expected) != NULL);
    NC_ASSERT(strstr(log, "tx_encrypt_inline_small=1 ") != NULL);
    NC_ASSERT(strstr(log, "tx_encrypt_direct_send=1 tx_encrypt_direct_packets=13 ") != NULL);
    NC_ASSERT(strstr(log, "thread_cpu role=encrypt ") != NULL);
    NC_ASSERT(strstr(log, "thread_cpu role=encrypt2 ") != NULL);
    if (workers >= 3) NC_ASSERT(strstr(log, "thread_cpu role=encrypt3 ") != NULL);
    else NC_ASSERT(!strstr(log, "thread_cpu role=encrypt3 "));

    close(peer_fd);
    nc_linux_close(io);
    nc_engine_free(sender);
    nc_engine_free(receiver);
    nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
    NC_ASSERT(nc_test_crypto_live() == crypto_base);
}
static void direct_send_loop_e2e(void) {
    direct_send_loop_e2e_workers(2);
    direct_send_loop_e2e_workers(3);
}

/* The adapter double owns the TUN and poll script. The direct workers use
 * real, distinct loopback sockets; only the matching peer can open a burst. */
typedef struct {
    nc_linux *io;
    nc_engine *client[NC_LINUX_MAX_TUNNELS], *peer[NC_LINUX_MAX_TUNNELS];
    int peer_fd[NC_LINUX_MAX_TUNNELS], healthy_fd;
    unsigned delivered[NC_LINUX_MAX_TUNNELS];
    int control_wait, timer_wait, idle_wait;
    rekey_hook_state hold_a, hold_c;
    bool fail_a;
} group_tx_run;

static group_tx_run *group_tx;

static void group_exchange(group_tx_run *g, unsigned id, nc_time now) {
    uint8_t ip[24];
    nc_test_ip4(ip, true);
    ip[15] = (uint8_t)(3 + id);
    nc_test_exchange_packet(g->client[id], g->peer[id], now, (nc_span){ip, sizeof ip},
                            g->client[id]->s.endpoint);
}

static void group_packet(uint8_t ip[284], unsigned id, unsigned index) {
    make_sized_ip(ip, 284, (uint8_t)(0x20 + 0x40 * id + index));
    ip[15] = (uint8_t)(3 + id);
}

static void group_tun_packet(unsigned id, unsigned index) {
    uint8_t ip[284];
    group_packet(ip, id, index);
    nc_test_tun_rx((nc_span){ip, sizeof ip});
}

static void group_check_burst(group_tx_run *g, unsigned id, unsigned first, unsigned count,
                              uint64_t base_counter, nc_time now) {
    bool seen[512] = {0};
    NC_ASSERT(count > 0 && count <= sizeof seen);
    for (unsigned i = 0; i < count; ++i) {
        uint8_t wire[1600], plain[1600], expected[284];
        struct pollfd p = {g->peer_fd[id], POLLIN, 0};
        NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
        ssize_t n = recv(p.fd, wire, sizeof wire, 0);
        NC_ASSERT(n > 0);
        nc_span packet = {wire, (size_t)n};
        nc_buf out = {plain, sizeof plain, 0};
        nc_rx_result rx = {0};
        NC_ASSERT(nc_engine_receive(g->peer[id], packet, nc_test_source, now, &out, &rx) == NC_OK);
        NC_ASSERT(rx.transport && rx.accept_endpoint);
        NC_ASSERT(rx.counter >= base_counter && rx.counter < base_counter + count);
        unsigned idx = (unsigned)(rx.counter - base_counter);
        NC_ASSERT(!seen[idx]);
        seen[idx] = true;
        group_packet(expected, id, first + idx);
        NC_ASSERT(out.len == sizeof expected && !memcmp(out.data, expected, sizeof expected));
        NC_ASSERT(nc_engine_receive(g->peer[id], packet, nc_test_source, now, &out, &rx) == NC_REPLAY);
    }
    for (unsigned i = 0; i < count; ++i) NC_ASSERT(seen[i]);
}

enum { GROUP_BURST = 12 };

static void group_tx_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_linux_tunnel *a = &g->io->tunnel, *b = nc_linux_tunnel_at(g->io, 1);
    nc_time now = {1000, 1700000000, 0};
    if (!g->fail_a && turn >= 3) {
        now.mono_ms += 130000;
        now.unix_sec += 130;
    } else if (g->fail_a && turn >= 4) {
        now.mono_ms += 1000;
        now.unix_sec += 1;
    }
    nc_test_clock_timespec((struct timespec){(time_t)(now.mono_ms / 1000), 0},
                           (struct timespec){(time_t)now.unix_sec, 0});
    NC_ASSERT(b->udp == g->healthy_fd && !b->generation && !b->rebind_attempts);
    if (turn == 2) {
        /* All of B must arrive while A is still inside its encrypt hook. */
        group_check_burst(g, 1, 0, GROUP_BURST, 1, now);
        NC_ASSERT(nc_tx_encrypt_in_flight(a->tx_encrypt) == GROUP_BURST);
        atomic_store_explicit(&g->hold_a.hold, false, memory_order_release);
        if (g->fail_a) {
            struct pollfd fd = {nc_tx_encrypt_done_fd(a->tx_encrypt), POLLIN, 0};
            NC_ASSERT(poll(&fd, 1, 2000) == 1 && nc_tx_encrypt_socket_error(a->tx_encrypt));
            nc_test_poll_override(fd.fd, POLLIN);
            nc_test_syscall_fail("bind", EADDRINUSE, 1);
        } else {
            group_check_burst(g, 0, 0, GROUP_BURST, 1, now);
        }
    } else if (turn == 3) {
        nc_test_poll_override(-1, 0);
        if (g->fail_a) {
            NC_ASSERT(a->udp < 0 && a->rebind_attempts == 1 && a->udp_restart_tx_direct);
        } else {
            nc_engine_tick(g->client[1], now);
            nc_engine_tick(g->peer[1], now);
            group_exchange(g, 1, now);
            NC_ASSERT(nc_wg_tx_counter(g->client[1]->wg) == 1);
        }
        group_tun_packet(1, GROUP_BURST);
    } else if (turn == 4) {
        group_check_burst(g, 1, GROUP_BURST, 1, g->fail_a ? GROUP_BURST + 1 : 1, now);
        if (g->fail_a) NC_ASSERT(a->udp < 0 && a->rebind_attempts == 1);
    } else if (turn == 5 && g->fail_a) {
        NC_ASSERT(a->udp >= 0 && a->generation == 1 && a->rebind_attempts == 2 &&
                  a->rebind_successes == 1 && !nc_tx_encrypt_joined(a->tx_encrypt) &&
                  !nc_tx_encrypt_socket_error(a->tx_encrypt));
    }
}

static void group_delay_old_reply(void *opaque, unsigned worker_id, uint64_t counter) {
    (void)worker_id; (void)counter;
    rekey_hook_state *hold = opaque;
    for (unsigned i = 0; i < 10000 && atomic_load(&hold->hold); ++i) usleep(100);
}

static void group_reply(unsigned id, unsigned tag, nc_time now) {
    group_tx_run *g = group_tx;
    uint8_t ip[284], bytes[1600];
    make_sized_ip(ip, sizeof ip, (uint8_t)tag);
    ip[15] = 1;
    ip[19] = (uint8_t)(3 + id);
    nc_engine_tick(g->peer[id], now);
    NC_ASSERT(nc_engine_enqueue(g->peer[id], (nc_span){ip, sizeof ip}, now) == NC_OK);
    nc_buf wire = {bytes, sizeof bytes, 0};
    nc_kind kind;
    NC_ASSERT(nc_engine_next(g->peer[id], now, &wire, &kind) == NC_OK && kind == NC_TRANSPORT);
    nc_engine_sent(g->peer[id], NC_OK, now);
    nc_test_rx((nc_span){bytes, wire.len}, g->client[id]->s.endpoint, 0);
    nc_udp_refill_group(g->io, nc_linux_tunnel_at(g->io, id));
}

static void group_reply_delivered(nc_span ip) {
    NC_ASSERT(ip.len == 284 && ip.data[15] == 1 && (ip.data[19] == 3 || ip.data[19] == 4));
    unsigned id = ip.data[19] - 3u;
    /* Never publish the valid but delayed packet from A's retired socket. */
    NC_ASSERT((ip.data[28] ^ 28u) == (id ? group_tx->delivered[1] + 2 : 8));
    ++group_tx->delivered[id];
}

static void group_answer_restart(group_tx_run *g, nc_time now) {
    nc_linux_tunnel *a = &g->io->tunnel;
    const nc_test_call *init = NULL;
    for (size_t i = 0; i < nc_test_journal_count; ++i) {
        const nc_test_call *r = &nc_test_journal[i];
        if (r->fd == a->udp && !strcmp(r->name, "udp-write") && r->len == 148) init = r;
    }
    NC_ASSERT(init);
    uint8_t bytes[1600];
    nc_buf out = {bytes, sizeof bytes, 0};
    nc_rx_result rx;
    nc_kind kind;
    nc_engine_tick(g->peer[0], now);
    NC_ASSERT(nc_engine_receive(g->peer[0], (nc_span){init->data, init->len}, nc_test_source,
                                now, &out, &rx) == NC_OK && rx.accept_endpoint && !rx.transport);
    NC_ASSERT(nc_engine_next(g->peer[0], now, &out, &kind) == NC_OK && kind == NC_RESPONSE);
    nc_engine_sent(g->peer[0], NC_OK, now);
    nc_test_rx((nc_span){out.data, out.len}, a->udp_endpoint, 0);
    nc_udp_refill_group(g->io, a);
}

static void group_silence_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_linux_tunnel *a = &g->io->tunnel, *b = nc_linux_tunnel_at(g->io, 1);
    /* A worker may finish during poll; the owner ticks timers before it
     * commits that reply. Keep two B turns inside its 15s response budget
     * even when the first reply commits before TX and the next one after
     * poll. Jumping straight from 10s to 18s could start a real B rekey. */
    unsigned sec = turn <= 2 ? turn : turn == 3 ? 9 : turn == 4 ? 15 : 13 + turn;
    nc_time now = {1000u * sec, 1699999999 + sec, 0};
    nc_test_clock_timespec((struct timespec){sec, 0}, (struct timespec){(time_t)now.unix_sec, 0});
    NC_ASSERT(b->udp == g->healthy_fd && !b->generation && !b->rebind_attempts);
    if (turn == 1) return;
    if (turn == 2) {
        group_check_burst(g, 0, 0, GROUP_BURST, 1, now);
        group_check_burst(g, 1, 0, GROUP_BURST, 1, now);
    } else if (turn <= 9) {
        group_check_burst(g, 1, GROUP_BURST + turn - 3, 1, GROUP_BURST + turn - 2, now);
    }
    if (turn == 5) {
        NC_ASSERT(g->delivered[1] >= 2 && g->client[1]->stats.handshakes == 1);
        NC_ASSERT(!a->generation && a->udp_recovery.due_ms == 17000);
        /* No authenticated RX since establishment. The last datagram is
         * still inside A's decrypt worker when the 15s silence timer fires. */
        group_reply(0, turn, now);
    } else if (turn == 6) {
        NC_ASSERT(a->generation == 1 && a->rebind_successes == 1 && a->bound_port == a->listen_port);
        NC_ASSERT(nc_rx_decrypt_in_flight(a->rx_decrypt) == 1 && !nc_rx_decrypt_head_ready(a->rx_decrypt));
        NC_ASSERT(!nc_tx_encrypt_joined(a->tx_encrypt));
        group_answer_restart(g, now);
    } else if (turn == 7) {
        NC_ASSERT(nc_rx_decrypt_has_deferred(a->rx_decrypt));
        atomic_store(&g->hold_a.hold, false);
        group_tun_packet(0, GROUP_BURST);
    } else if (turn == 8) {
        group_check_burst(g, 0, GROUP_BURST, 1, 0, now);
        group_reply(0, turn, now);
    }
    if (turn <= 8) {
        group_tun_packet(1, GROUP_BURST + turn - 2);
        group_reply(1, turn, now);
    }
    if (nc_rx_decrypt_in_flight(b->rx_decrypt)) NC_ASSERT(!nc_rx_decrypt_wait_head(b->rx_decrypt));
    if (turn >= 7 && nc_rx_decrypt_in_flight(a->rx_decrypt)) NC_ASSERT(!nc_rx_decrypt_wait_head(a->rx_decrypt));
}

/* Fill every poll slot at N=4. Stall different directions on different
 * members: A still receives, C still sends, B and D continue both ways. */
static void group_wide_delivered(nc_span ip) {
    NC_ASSERT(ip.len == 284 && ip.data[15] == 1 && ip.data[19] >= 3);
    unsigned id = ip.data[19] - 3u;
    NC_ASSERT(id < group_tx->io->tunnel_count);
    NC_ASSERT((ip.data[28] ^ 28u) == 0x10u * id + group_tx->delivered[id]);
    ++group_tx->delivered[id];
}

static void group_wide_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_time now = {1000u * turn, 1699999999 + turn, 0};
    nc_test_clock_timespec((struct timespec){turn, 0}, (struct timespec){(time_t)now.unix_sec, 0});
    nc_rx_decrypt *c = nc_linux_tunnel_at(g->io, 2)->rx_decrypt;
    if (turn == 2) {
        for (unsigned id = 1; id < g->io->tunnel_count; ++id)
            group_check_burst(g, id, 0, GROUP_BURST, 1, now);
        for (unsigned id = 1; id < g->io->tunnel_count; id += 2) group_tun_packet(id, GROUP_BURST);
    } else if (turn == 3) {
        for (unsigned id = 1; id < g->io->tunnel_count; id += 2)
            group_check_burst(g, id, GROUP_BURST, 1, GROUP_BURST + 1, now);
        NC_ASSERT(nc_tx_encrypt_in_flight(g->io->tunnel.tx_encrypt) == GROUP_BURST);
        for (unsigned id = 0; id < g->io->tunnel_count; ++id)
            NC_ASSERT(id == 2 ? !g->delivered[id] : g->delivered[id] >= 1);
        atomic_store(&g->hold_a.hold, false);
    } else if (turn == 4) {
        group_check_burst(g, 0, 0, GROUP_BURST, 1, now);
        NC_ASSERT(nc_rx_decrypt_in_flight(c) == 1 && !nc_rx_decrypt_head_ready(c));
        atomic_store(&g->hold_c.hold, false);
    }
    for (unsigned id = 0; id < g->io->tunnel_count; ++id) {
        nc_linux_tunnel *t = nc_linux_tunnel_at(g->io, id);
        NC_ASSERT(!t->generation && !t->rebind_attempts);
        if ((id != 2 || turn >= 4) && nc_rx_decrypt_in_flight(t->rx_decrypt))
            NC_ASSERT(!nc_rx_decrypt_wait_head(t->rx_decrypt));
        if (id == 2) {
            if (turn == 1 || turn == 5) group_reply(id, 0x10u * id + (turn == 5), now);
        } else if (turn <= 3) group_reply(id, 0x10u * id + turn - 1, now);
    }
}

static void release_full_tx(group_tx_run *g, nc_tx_encrypt *tx) {
    struct pollfd fd = {nc_tx_encrypt_done_fd(tx), POLLIN, 0};
    NC_ASSERT(poll(&fd, 1, 0) == 0);
    atomic_store(&g->hold_a.hold, false);
    NC_ASSERT(poll(&fd, 1, 2000) == 1 && (fd.revents & POLLIN));
    nc_test_poll_override(fd.fd, POLLIN);
}

/* A pending keepalive must wait behind older sends even with half a ring
 * free. New IP data can use that space. Once full, only an armed completion
 * can resume A's sends. In a group, B must remain reachable through the
 * shared TUN. Run the same script through the specialized N=1 loop too. */
static void full_tx_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_engine *a = g->client[0];
    nc_tx_encrypt *tx = g->io->tunnel.tx_encrypt;
    nc_time now = {turn < 7 ? 1000 : 1037, 1700000000, 0};
    nc_test_clock_timespec((struct timespec){1, turn < 7 ? 0 : 37000000}, (struct timespec){1700000000, 0});
    if (turn == 3) {
        NC_ASSERT(nc_tx_encrypt_in_flight(tx) == NC_QUEUE_CAP && !a->count);
        a->keepalive_due = now.mono_ms;
    } else if (turn == 4) {
        NC_ASSERT(nc_tx_encrypt_in_flight(tx) == NC_QUEUE_CAP && a->want_keepalive && !a->count);
        const nc_test_call *p = &nc_test_journal[nc_test_journal_count - 1];
        NC_ASSERT(!strcmp(p->name, "poll"));
        g->control_wait = p->arg;
        for (unsigned i = NC_QUEUE_CAP; i < NC_TX_ENCRYPT_CAP; ++i) group_tun_packet(0, i);
    } else if (turn == 5) {
        NC_ASSERT(!nc_tx_encrypt_full(tx) && a->count && !a->want_keepalive);
        const nc_test_call *p = &nc_test_journal[nc_test_journal_count - 1];
        NC_ASSERT(!strcmp(p->name, "poll") && !p->arg);
    } else if (turn == 6) {
        NC_ASSERT(nc_tx_encrypt_full(tx) && !a->count);
        group_tun_packet(0, NC_TX_ENCRYPT_CAP);
        a->keepalive_due = 1037;
    } else if (turn == 7 || turn == 8) {
        NC_ASSERT(nc_tx_encrypt_full(tx) && !nc_tx_encrypt_head_ready(tx) && a->count == 1);
        const nc_test_call *p = &nc_test_journal[nc_test_journal_count - 1];
        NC_ASSERT(!strcmp(p->name, "poll"));
        if (turn == 7) {
            g->timer_wait = p->arg;
        } else {
            NC_ASSERT(a->want_keepalive && a->keepalive_due == NC_NEVER);
            g->idle_wait = p->arg;
            if (g->io->tunnel_count > 1) group_tun_packet(1, 0);
        }
    } else if (turn == 9) {
        if (g->io->tunnel_count > 1) group_check_burst(g, 1, 0, 1, 1, now);
        NC_ASSERT(nc_tx_encrypt_full(tx) && !nc_tx_encrypt_head_ready(tx));
        release_full_tx(g, tx);
    } else if (turn == 10) {
        nc_test_poll_override(-1, 0);
        NC_ASSERT(!a->count);
        group_check_burst(g, 0, 0, NC_TX_ENCRYPT_CAP + 1, 1, now);
    }
}

static void queue_a_burst(group_tx_run *g, unsigned first, nc_time now) {
    for (unsigned i = 0; i < NC_QUEUE_CAP; ++i) {
        uint8_t ip[284];
        group_packet(ip, 0, first + i);
        NC_ASSERT(nc_engine_enqueue(g->client[0], (nc_span){ip, sizeof ip}, now) == NC_OK);
    }
}

enum { PRESSURE_HELD = NC_TX_ENCRYPT_CAP + NC_QUEUE_CAP, PRESSURE_DROPS = 3 * GROUP_BURST + 2 };

/* Saturate both levels of A's queue. The first packet for B is hidden
 * behind A's overflow, with no recent B activity and no TX completion. */
static void group_pressure_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_linux *io = g->io;
    nc_linux_tunnel *b = nc_linux_tunnel_at(io, 1);
    nc_tx_encrypt *tx = io->tunnel.tx_encrypt;
    nc_time now = {turn < 7 ? 1000 : 1001, 1700000000, 0};
    nc_test_clock_timespec((struct timespec){1, turn < 7 ? 0 : 1000000}, (struct timespec){1700000000, 0});
    NC_ASSERT(b->udp == g->healthy_fd && !b->rebind_attempts && !io->multi_admission_drops[1]);
    if (turn == 3) {
        queue_a_burst(g, NC_QUEUE_CAP, now);
    } else if (turn == 5) {
        NC_ASSERT(nc_tx_encrypt_full(tx) && !g->client[0]->count);
        for (unsigned i = NC_TX_ENCRYPT_CAP; i < PRESSURE_HELD; ++i) group_tun_packet(0, i);
    } else if (turn == 6) {
        NC_ASSERT(g->client[0]->count == NC_QUEUE_CAP);
        group_tun_packet(0, PRESSURE_HELD);
        for (unsigned i = 0; i < GROUP_BURST; ++i) {
            for (unsigned j = 1; j <= 3; ++j) group_tun_packet(0, PRESSURE_HELD + 3 * i + j);
            group_tun_packet(1, i);
        }
    } else if (turn >= 7 && turn <= 10) {
        uint8_t ip[284];
        NC_ASSERT(nc_tx_encrypt_full(tx) && !nc_tx_encrypt_head_ready(tx));
        NC_ASSERT(io->multi_held_mask == 1 && io->multi_pending_len[0] == sizeof ip);
        group_packet(ip, 0, PRESSURE_HELD);
        NC_ASSERT(!memcmp(io->multi_pending_ip, ip, sizeof ip));
        if (turn == 7) {
            const nc_test_call *p = &nc_test_journal[nc_test_journal_count - 1];
            NC_ASSERT(!strcmp(p->name, "poll") && p->arg == 1 && !io->multi_admission_drops[0]);
            group_reply(1, 2, now);
        } else if (turn == 8) {
            NC_ASSERT(io->multi_admission_drops[0] == PRESSURE_DROPS - 2);
            group_check_burst(g, 1, 0, GROUP_BURST, 1, now);
            group_tun_packet(0, PRESSURE_HELD + PRESSURE_DROPS - 1);
            group_tun_packet(0, PRESSURE_HELD + PRESSURE_DROPS);
            group_tun_packet(1, GROUP_BURST);
            group_reply(1, 3, now);
        } else if (turn == 9) {
            group_check_burst(g, 1, GROUP_BURST, 1, GROUP_BURST + 1, now);
        } else {
            NC_ASSERT(g->delivered[1] == 2 && io->multi_admission_drops[0] == PRESSURE_DROPS);
            release_full_tx(g, tx);
            group_check_burst(g, 0, 0, NC_TX_ENCRYPT_CAP, 1, now);
        }
        if (nc_rx_decrypt_in_flight(b->rx_decrypt)) NC_ASSERT(!nc_rx_decrypt_wait_head(b->rx_decrypt));
    } else if (turn == 11) {
        nc_test_poll_override(-1, 0);
        NC_ASSERT(!io->multi_held_mask && !io->multi_pending_len[0]);
        for (size_t i = 0; i < 284; ++i) NC_ASSERT(!io->multi_pending_ip[i]);
        group_tun_packet(0, PRESSURE_HELD + PRESSURE_DROPS + 1);
    } else if (turn == 13) {
        /* Only the retained packet, then fresh input. No nonce consumed
         * by any discarded payload, even across the ring wrap. Two direct
         * workers may deliver the final chunk concurrently with the prior one. */
        enum { TAIL_COUNT = NC_QUEUE_CAP + 2 };
        bool seen[TAIL_COUNT] = {0};
        for (unsigned i = 0; i < TAIL_COUNT; ++i) {
            uint8_t wire[1600], plain[1600], expected[284];
            struct pollfd p = {g->peer_fd[0], POLLIN, 0};
            NC_ASSERT(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
            ssize_t n = recv(p.fd, wire, sizeof wire, 0);
            NC_ASSERT(n > 0);
            nc_span packet = {wire, (size_t)n};
            nc_buf out = {plain, sizeof plain, 0};
            nc_rx_result rx = {0};
            NC_ASSERT(nc_engine_receive(g->peer[0], packet, nc_test_source, now, &out, &rx) == NC_OK);
            NC_ASSERT(rx.transport && rx.accept_endpoint);
            NC_ASSERT(rx.counter >= NC_TX_ENCRYPT_CAP + 1 && rx.counter < NC_TX_ENCRYPT_CAP + 1 + TAIL_COUNT);
            unsigned idx = (unsigned)(rx.counter - (NC_TX_ENCRYPT_CAP + 1));
            NC_ASSERT(!seen[idx]);
            seen[idx] = true;
            unsigned tag = idx < NC_QUEUE_CAP + 1 ? NC_TX_ENCRYPT_CAP + idx : PRESSURE_HELD + PRESSURE_DROPS + 1;
            group_packet(expected, 0, tag);
            NC_ASSERT(out.len == sizeof expected && !memcmp(out.data, expected, sizeof expected));
            NC_ASSERT(nc_engine_receive(g->peer[0], packet, nc_test_source, now, &out, &rx) == NC_REPLAY);
        }
        for (unsigned i = 0; i < TAIL_COUNT; ++i) NC_ASSERT(seen[i]);
    }
}

static void prefix_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_time now = {7000, 1700000006, 0};
    nc_test_clock_timespec((struct timespec){7, 0}, (struct timespec){(time_t)now.unix_sec, 0});
    if (turn == 2) {
        /* A's rekey INIT leaves its old key usable. B can hand off a
         * large tail even after its eighth and last inline action. */
        NC_ASSERT(g->client[0]->stats.handshakes == 2 && g->client[0]->stats.state == NC_REKEYING);
        NC_ASSERT(g->client[0]->count == 1 && g->client[1]->count == 0);
        NC_ASSERT(g->io->tunnel.tx_budget_yields == 1 && nc_linux_tunnel_at(g->io, 1)->tx_budget_yields == 1);
        group_check_burst(g, 0, 0, 31, 1, now);
        group_check_burst(g, 1, 0, 24, 9, now);
    } else if (turn == 3) {
        group_check_burst(g, 0, 31, 1, 32, now);
    }
}

/* Fail preparation of A's second large packet. The first was published but
 * not explicitly woken yet. B must finish while A's next head stays queued. */
static void prepare_failure_turn(unsigned turn) {
    group_tx_run *g = group_tx;
    nc_time now = {turn == 1 ? 1000 : turn == 2 ? 1999 : 2000, 1700000000, 0};
    nc_test_clock_timespec((struct timespec){(time_t)(now.mono_ms / 1000), (long)(now.mono_ms % 1000) * 1000000},
                           (struct timespec){(time_t)now.unix_sec, 0});
    if (turn == 1) nc_test_crypto_fault(g->client[0]->c, NC_CRYPTO, 2);
    if (turn == 2) {
        nc_test_crypto_fault(g->client[0]->c, NC_CRYPTO, 0);
        group_check_burst(g, 0, 0, 1, 1, now);
        group_check_burst(g, 1, 0, GROUP_BURST, 1, now);
        group_tun_packet(1, GROUP_BURST);
    }
    if (turn == 2 || turn == 3) {
        NC_ASSERT(g->client[0]->count == GROUP_BURST - 1 && !g->client[1]->count);
        NC_ASSERT(nc_engine_deadline(g->client[0]) == 2000 && nc_wg_tx_counter(g->client[0]->wg) == 2);
    }
    if (turn == 3) group_check_burst(g, 1, GROUP_BURST, 1, GROUP_BURST + 1, now);
    if (turn == 4) group_check_burst(g, 0, 1, GROUP_BURST - 1, 2, now);
}

enum group_scenario { GROUP_REKEY, GROUP_BIND_RETRY, GROUP_SILENCE, GROUP_THREE, GROUP_FOUR,
                      GROUP_FULL, SINGLE_FULL, GROUP_PRESSURE, GROUP_PREFIX, GROUP_PREPARE_FAILURE };

static void group_tx_case(unsigned workers, enum group_scenario scenario) {
    bool fail_a = scenario == GROUP_BIND_RETRY, silence = scenario == GROUP_SILENCE;
    unsigned count = scenario == GROUP_FOUR ? 4 : scenario == GROUP_THREE ? 3 :
                     scenario == SINGLE_FULL ? 1 : 2;
    bool wide = count > 2, full = scenario == GROUP_FULL || scenario == SINGLE_FULL;
    bool pressure = scenario == GROUP_PRESSURE, prefix = scenario == GROUP_PREFIX;
    bool prepare_failure = scenario == GROUP_PREPARE_FAILURE;
    bool loopback = silence || wide || pressure || prefix || prepare_failure;
    nc_test_linux_reset();
    if (loopback) nc_test_loopback_senders(true);
    else nc_test_sender_sockets(true);
    size_t crypto_base = nc_test_crypto_live();
    nc_crypto *crypto[NC_LINUX_MAX_TUNNELS] = {0};
    nc_settings client[NC_LINUX_MAX_TUNNELS];
    const nc_settings *members[NC_LINUX_MAX_TUNNELS];
    nc_time now = {1000, 1700000000, 0};
    group_tx_run g = {.hold_a = {.hold = true}, .hold_c = {.hold = true}, .fail_a = fail_a};
    for (unsigned id = 0; id < count; ++id) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        NC_ASSERT(fd >= 0 && bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
        socklen_t len = sizeof addr;
        NC_ASSERT(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
        g.peer_fd[id] = fd;
        NC_ASSERT(nc_crypto_new(&crypto[id]) == NC_OK);
        nc_settings peer;
        nc_test_settings(&client[id]);
        nc_test_settings(&peer);
        if (prepare_failure) client[id].s[3] = peer.s[3] = 12;
        client[id].endpoint.port = ntohs(addr.sin_port);
        client[id].addresses[0].addr[3] = (uint8_t)(3 + id);
        if (fail_a && !id) client[id].listen_port = 51821;
        peer.addresses[0] = client[id].allowed[0];
        peer.allowed[0] = client[id].addresses[0];
        client[id].sk[1] = (uint8_t)(1 + id);
        peer.sk[1] = (uint8_t)(1 + count + id);
        NC_ASSERT(nc_x25519_public(crypto[id], client[id].sk, peer.server_pk) == NC_OK);
        NC_ASSERT(nc_x25519_public(crypto[id], peer.sk, client[id].server_pk) == NC_OK);
        NC_ASSERT(nc_engine_new(crypto[id], &client[id], now, &g.client[id]) == NC_OK);
        NC_ASSERT(nc_engine_new(crypto[id], &peer, now, &g.peer[id]) == NC_OK);
        NC_ASSERT(nc_engine_set_tx_workers(g.client[id], workers) == NC_OK);
        NC_ASSERT(nc_engine_set_rx_workers(g.client[id], workers) == NC_OK);
        group_exchange(&g, id, now);
        members[id] = &client[id];
    }
    nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 1}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .udp_connect = true,
        .disable_udp_service_diagnostics = true, .udp_syscall_cheap = true, .udp_gso = true,
        .nice_owner_set = silence || fail_a, .nice_owner = -10,
        .tx_encrypt_workers = workers, .rx_decrypt_workers = workers, .tx_encrypt_min_bytes = prefix ? 128 : 0};
    if (count == 1) {
        NC_ASSERT(nc_linux_open(members[0], &plan, &g.io) == NC_OK);
    } else {
        NC_ASSERT(nc_linux_open_group(members, count, &plan, &g.io) == NC_OK);
        NC_ASSERT(nc_linux_set_engines(g.io, g.client, count) == NC_OK);
    }
    for (unsigned id = 0; !loopback && id < count; ++id) {
        nc_linux_tunnel *t = nc_linux_tunnel_at(g.io, id);
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        NC_ASSERT(fd >= 0);
        /* An unconnected fd deterministically fails the worker's connected
         * send. The owner must respect the failed fixed-port bind's retry. */
        if (id || !fail_a) {
            struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                                       .sin_port = htons(client[id].endpoint.port)};
            NC_ASSERT(connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
        }
        NC_ASSERT(dup2(fd, t->udp) == t->udp && close(fd) == 0);
    }
    if (count > 1) g.healthy_fd = nc_linux_tunnel_at(g.io, 1)->udp;
    if (silence) {
        /* Reuse the kernel-selected loopback port, without a reserve/close race. */
        g.io->tunnel.listen_port = g.io->tunnel.bound_port;
        nc_rx_decrypt_test_set_hook(g.io->tunnel.rx_decrypt, group_delay_old_reply, &g.hold_a);
        nc_test_tun_write_hook(group_reply_delivered);
    } else if (wide) {
        nc_tx_encrypt_test_set_hook(g.io->tunnel.tx_encrypt, group_delay_old_reply, &g.hold_a);
        nc_rx_decrypt_test_set_hook(nc_linux_tunnel_at(g.io, 2)->rx_decrypt, group_delay_old_reply, &g.hold_c);
        nc_test_tun_write_hook(group_wide_delivered);
    } else if (!prefix && !prepare_failure) nc_tx_encrypt_test_set_hook(g.io->tunnel.tx_encrypt, hold_worker_hook, &g.hold_a);
    if (prefix) {
        nc_engine_rebind(g.client[0]);
        for (unsigned i = 0; i < 32; ++i) group_tun_packet(0, i);
        for (unsigned i = 0; i < 8; ++i) {
            uint8_t ip[64];
            make_sized_ip(ip, sizeof ip, (uint8_t)i);
            ip[15] = 4;
            nc_test_tun_rx((nc_span){ip, sizeof ip});
        }
        for (unsigned i = 0; i < 24; ++i) group_tun_packet(1, i);
    } else if (full || pressure) {
        if (pressure) nc_test_tun_write_hook(group_reply_delivered);
        queue_a_burst(&g, 0, now);
    } else for (unsigned i = 0; i < GROUP_BURST; ++i)
        for (unsigned id = 0; id < count; ++id) group_tun_packet(id, i);
    group_tx = &g;
    nc_test_clock(now);
    if (prefix) nc_test_poll_script(3, prefix_turn);
    else if (prepare_failure) nc_test_poll_script(3, prepare_failure_turn);
    else if (silence) nc_test_poll_script(10, group_silence_turn);
    else if (wide) nc_test_poll_script(6, group_wide_turn);
    else if (full) nc_test_poll_script(10, full_tx_turn);
    else if (pressure) nc_test_poll_script(13, group_pressure_turn);
    else nc_test_poll_script(5, group_tx_turn);
    const struct rusage usage = {.ru_utime = {0, 37}, .ru_stime = {0, 19}};
    nc_test_getrusage_config(&usage, 0);
    char log[32768];
    NC_ASSERT(run_captured(g.io, g.client[0], log, sizeof log) == (prepare_failure ? 1 : 0));
    if (prepare_failure) {
        const char *error = strstr(log, "drop field=engine_TX line=0 code=10 tunnel=0\n");
        NC_ASSERT(error && !strstr(error + 1, "drop field=engine_TX ") && nc_test_calls("poll") == 4);
        NC_ASSERT(!g.client[0]->count && !g.io->tunnel.rebind_attempts && !nc_linux_tunnel_at(g.io, 1)->rebind_attempts);
    }
    group_tx = NULL;
    nc_test_tun_write_hook(NULL);
    if (full) {
        if (g.control_wait != 1000 || g.timer_wait != 37 || g.idle_wait != 1000)
            fprintf(stderr, "TX poll timeouts (ms): control=%d timer=%d idle=%d\n",
                    g.control_wait, g.timer_wait, g.idle_wait);
        NC_ASSERT(g.control_wait == 1000 && g.timer_wait == 37 && g.idle_wait == 1000);
        NC_ASSERT(!g.io->multi_admission_drops[0] && !g.io->multi_admission_drops[1]);
    }
    if (pressure) {
        char row[64];
        snprintf(row, sizeof row, "io_diag multi_admission_drops=%u,0\n", (unsigned)PRESSURE_DROPS);
        NC_ASSERT(strstr(log, row) && !g.io->multi_unknown_sources);
        nc_rx_decrypt_stats rx;
        NC_ASSERT(!nc_rx_decrypt_statistics(nc_linux_tunnel_at(g.io, 1)->rx_decrypt, &rx));
        NC_ASSERT(rx.offloaded == 2 && !rx.replay_drops && !rx.auth_drops);
        for (unsigned id = 0; id < count; ++id) {
            nc_stats stats;
            nc_engine_stats(g.client[id], &stats);
            NC_ASSERT(!stats.queued && !stats.queue_drops && !g.io->tunnel_unhandshaked_drops[id]);
        }
    }
    if (silence) {
        NC_ASSERT(g.delivered[0] == 1 && g.delivered[1] == 7);
        NC_ASSERT(strstr(log, "udp_silence_rebind=1 ") && strstr(log, "udp_rebind_next_s=30 tunnel=0\n"));
        NC_ASSERT(g.io->tunnel.rebind_attempts == 1 && !g.io->tunnel.engine_rx_rejects);
        NC_ASSERT(g.io->tunnel.udp_recovery.attempts == 1 && !g.io->tunnel.udp_recovery.due_ms);
        for (unsigned id = 0; id < 2; ++id) {
            nc_stats stats;
            nc_engine_stats(g.client[id], &stats);
            NC_ASSERT(stats.state == NC_ESTABLISHED && stats.rekeys == 1 - id);
            NC_ASSERT(stats.handshakes == 2 - id && stats.rx == (id ? 8 : 3));
        }
    }
    const char *owner = strstr(log, "thread_cpu role=owner ");
    NC_ASSERT(owner && !strstr(owner + 1, "thread_cpu role=owner "));
    if (count == 1) NC_ASSERT(!strstr(log, "thread_cpu tunnel="));
    else NC_ASSERT(!strstr(log, "thread_cpu role=encrypt") && !strstr(log, "thread_cpu role=decrypt"));
    for (unsigned id = 0; id < count; ++id) {
        nc_tx_encrypt_stats stats;
        NC_ASSERT(nc_tx_encrypt_statistics(nc_linux_tunnel_at(g.io, id)->tx_encrypt, &stats) == 0);
        unsigned packets = GROUP_BURST + (silence ? (id ? 7 : 1) : id % 2);
        if (prefix) {
            packets = id ? 24 : 32;
            NC_ASSERT(stats.inline_small == (id ? 8u : 0u) && !g.client[id]->count);
        }
        if (full) packets = id ? 1 : NC_TX_ENCRYPT_CAP + 1;
        if (pressure) packets = id ? GROUP_BURST + 1 : PRESSURE_HELD + 2;
        if (wide) {
            nc_rx_decrypt_stats rx;
            NC_ASSERT(nc_rx_decrypt_statistics(nc_linux_tunnel_at(g.io, id)->rx_decrypt, &rx) == 0);
            NC_ASSERT(g.delivered[id] == (id == 2 ? 2u : 3u) && rx.offloaded == g.delivered[id]);
            NC_ASSERT(!rx.replay_drops && !rx.auth_drops && !g.io->multi_admission_drops[id]);
        }
        NC_ASSERT(stats.direct_send && stats.offloaded == packets && !stats.errors);
        NC_ASSERT(stats.direct_packets == (fail_a && !id ? 0 : packets));
        unsigned runs = (fail_a || silence) && !id ? 2 : 1;
        for (unsigned i = 0; i < workers; ++i) {
            /* A must not inherit the owner's boost on restart and outrank B. */
            NC_ASSERT(stats.cpu[i].nice == 0);
            char row[192], scope[32] = "";
            if (count > 1) snprintf(scope, sizeof scope, "tunnel=%u ", id);
            snprintf(row, sizeof row, "thread_cpu %srole=encrypt%s user_us=%u sys_us=%u "
                     "vcsw=0 ivcsw=0 packets=%" PRIu64 " errors=0 ", scope, i ? "2" : "",
                     37 * runs, 19 * runs, stats.worker_packets[i]);
            const char *found = strstr(log, row);
            NC_ASSERT(found && !strstr(found + 1, row));
        }
        NC_ASSERT(close(g.peer_fd[id]) == 0);
    }
    nc_linux_close(g.io);
    for (unsigned id = 0; id < count; ++id) {
        nc_engine_free(g.client[id]);
        nc_engine_free(g.peer[id]);
        nc_crypto_free(crypto[id]);
    }
    NC_ASSERT(!nc_test_open_fds() && nc_test_crypto_live() == crypto_base);
}

static void group_direct_data_and_independent_rekey(void) {
    group_tx_case(1, GROUP_REKEY);
    group_tx_case(2, GROUP_REKEY);
}

static void group_control_and_short_prefix_respect_tx_budgets(void) {
    group_tx_case(1, GROUP_PREFIX);
    group_tx_case(2, GROUP_PREFIX);
}

static void group_prepare_failure_wakes_prefix_and_recovers_fifo(void) {
    group_tx_case(1, GROUP_PREPARE_FAILURE);
    group_tx_case(2, GROUP_PREPARE_FAILURE);
}

static void group_direct_fixed_port_retry_keeps_b_live(void) {
    group_tx_case(1, GROUP_BIND_RETRY);
}

static void group_full_tx_waits_for_completion_or_timer(void) {
    group_tx_case(1, GROUP_FULL);
    group_tx_case(2, GROUP_FULL);
}

static void group_overflow_only_drops_a_while_b_runs_both_ways(void) {
    group_tx_case(1, GROUP_PRESSURE);
    group_tx_case(2, GROUP_PRESSURE);
}

static void single_full_tx_waits_for_completion_or_timer(void) {
    group_tx_case(1, SINGLE_FULL);
    group_tx_case(2, SINGLE_FULL);
}

static void group_silent_a_restarts_while_b_keeps_both_directions(void) {
    group_tx_case(1, GROUP_SILENCE);
    group_tx_case(2, GROUP_SILENCE);
}

static void group_independent_stalls_with_three_and_four_tunnels(void) {
    group_tx_case(1, GROUP_THREE);
    group_tx_case(2, GROUP_FOUR);
}

static void group_partial_start_retains_borrowed_resources(void) {
    nc_test_linux_reset();
    nc_test_sender_sockets(true);
    nc_settings a, b;
    nc_test_settings(&a);
    b = a;
    b.sk[1] ^= 1;
    b.addresses[0].addr[3] = 4;
    const nc_settings *members[] = {&a, &b};
    nc_netplan plan = {.route_count = 1, .tun_routes = {{4, {10, 10, 31, 1}, 32}},
        .router_gateway4 = {4, {172, 31, 32, 1}}, .tx_encrypt_workers = 1, .rx_decrypt_workers = 1};
    nc_linux *io = NULL;
    NC_ASSERT(nc_linux_open_group(members, 2, &plan, &io) == NC_OK);
    nc_linux_tunnel *second = nc_linux_tunnel_at(io, 1);
    NC_ASSERT(nc_linux_workers_joined(io));
    NC_ASSERT(nc_rx_decrypt_start(second->rx_decrypt) == 0);
    NC_ASSERT(!nc_linux_workers_joined(io));
    NC_ASSERT(nc_rx_decrypt_stop(second->rx_decrypt) == 0);
    NC_ASSERT(nc_tx_encrypt_start_direct(second->tx_encrypt, second->udp, false, b.endpoint, false, false) == 0);
    NC_ASSERT(!nc_linux_workers_joined(io));
    /* A startup rollback can reach close without the normal loop epilogue. */
    NC_ASSERT(nc_tx_encrypt_start_direct(io->tunnel.tx_encrypt, io->tunnel.udp, false, a.endpoint, false, false) == 0);
    nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds());
}

const nc_test_case nc_tx_encrypt_tests[] = {
    {"tx_encrypt", "late_tx_crypto_failure_at_shutdown", late_tx_crypto_failure_at_shutdown},
    {"tx_encrypt", "late_tx_crypto_failure_at_rebind", late_tx_crypto_failure_at_rebind},
    {"tx_encrypt", "late_tx_crypto_failure_at_restart", late_tx_crypto_failure_at_restart},
    {"tx_encrypt", "no_inline_data_while_waiting_for_peer", no_inline_data_while_waiting_for_peer},
    {"tx_encrypt", "group_control_and_short_prefix_respect_tx_budgets", group_control_and_short_prefix_respect_tx_budgets},
    {"tx_encrypt", "group_prepare_failure_wakes_prefix_and_recovers_fifo", group_prepare_failure_wakes_prefix_and_recovers_fifo},
    {"tx_encrypt", "single_full_tx_waits_for_completion_or_timer", single_full_tx_waits_for_completion_or_timer},
    {"tx_encrypt", "group_full_tx_waits_for_completion_or_timer", group_full_tx_waits_for_completion_or_timer},
    {"tx_encrypt", "group_overflow_only_drops_a_while_b_runs_both_ways", group_overflow_only_drops_a_while_b_runs_both_ways},
    {"tx_encrypt", "group_independent_stalls_with_three_and_four_tunnels", group_independent_stalls_with_three_and_four_tunnels},
    {"tx_encrypt", "group_silent_a_restarts_while_b_keeps_both_directions", group_silent_a_restarts_while_b_keeps_both_directions},
    {"tx_encrypt", "group_partial_start_retains_borrowed_resources", group_partial_start_retains_borrowed_resources},
    {"tx_encrypt", "group_direct_data_and_independent_rekey", group_direct_data_and_independent_rekey},
    {"tx_encrypt", "group_direct_fixed_port_retry_keeps_b_live", group_direct_fixed_port_retry_keeps_b_live},
    {"tx_encrypt", "tx_key_seal_and_refcount", tx_key_seal_and_refcount},
    {"tx_encrypt", "parallel_encrypt_1_and_2_workers_strict_fifo", parallel_encrypt_1_and_2_workers_strict_fifo},
    {"tx_encrypt", "header_protection_and_padding", header_protection_and_padding},
    {"tx_encrypt", "rekey_in_flight_refcount_safety", rekey_in_flight_refcount_safety},
    {"tx_encrypt", "cli_and_netplan_validation", cli_and_netplan_validation},
    {"tx_encrypt", "loop_e2e_real_run", loop_e2e_real_run},
    {"tx_encrypt", "direct_send_backpressure", direct_send_backpressure},
    {"tx_encrypt", "direct_send_turn_wait", direct_send_turn_wait},
    {"tx_encrypt", "direct_send_two_workers_strict_order_loopback", direct_send_two_workers_strict_order_loopback},
    {"tx_encrypt", "direct_send_loop_e2e", direct_send_loop_e2e},
};
const size_t nc_tx_encrypt_test_count = sizeof nc_tx_encrypt_tests / sizeof nc_tx_encrypt_tests[0];
