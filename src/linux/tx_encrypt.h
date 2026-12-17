#ifndef NC_LINUX_TX_ENCRYPT_H
#define NC_LINUX_TX_ENCRYPT_H
#include "nc/engine.h"
#include "affinity.h"

#define NC_TX_ENCRYPT_CAP 128u
#define NC_TX_ENCRYPT_MASK (NC_TX_ENCRYPT_CAP - 1u)
#define NC_TX_ENCRYPT_MAX_SPIN 4096u
#define NC_TX_ENCRYPT_MAX_MIN_BYTES 2048u

typedef struct nc_tx_encrypt nc_tx_encrypt;

typedef struct {
    uint64_t offloaded, inline_small, errors;
    uint64_t direct_packets, direct_gso_batches, direct_gso_segments;
    uint64_t direct_gso_fallbacks, direct_icmp_errors, direct_poll_waits;
    uint64_t direct_turn_waits;
    bool direct_send, direct_gso_enabled;
    uint64_t worker_packets[NC_TX_ENCRYPT_MAX_WORKERS];
    nc_thread_cpu cpu[NC_TX_ENCRYPT_MAX_WORKERS];
} nc_tx_encrypt_stats;

typedef struct {
    const uint8_t *wire;
    size_t wire_len;
    uint64_t counter;
    nc_endpoint endpoint;
    bool ok;
} nc_tx_encrypt_done;

/* Lock-free FIFO parallel TX transport encrypt pool (1..2 workers).
 * All API calls belong strictly to the single event-loop owner.
 * Owner prepares AWG prefix, protected 16B WG header, and padded plaintext
 * directly into nc_tx_encrypt_slot_buf(), then commits the owned key_ref.
 * Workers encrypt in-place using per-worker OpenSSL EVP_CIPHER_CTX handles;
 * owner drains finished ciphertext strictly in FIFO order into udp_sender.
 * In direct mode the workers instead enter UDP socket submission in FIFO chunk
 * order and run kernel sendmsg/GSO concurrently while slots stay owned until
 * send completes. UDP itself provides no delivery order guarantee. */
int nc_tx_encrypt_create(unsigned workers, size_t mtu, nc_tx_encrypt **out);
int nc_tx_encrypt_set_spin(nc_tx_encrypt *tx, unsigned spin_iters);
int nc_tx_encrypt_set_nice(nc_tx_encrypt *tx, int nice);
int nc_tx_encrypt_set_cpu(nc_tx_encrypt *tx, unsigned worker_id, unsigned cpu);
int nc_tx_encrypt_enable_auto_cpu(nc_tx_encrypt *tx);
int nc_tx_encrypt_repin(nc_tx_encrypt *tx, unsigned worker_id, int cpu, const nc_cpu_mask *original);
int nc_tx_encrypt_set_mask(nc_tx_encrypt *tx, const nc_cpu_mask *mask);
int nc_tx_encrypt_start(nc_tx_encrypt *tx);
int nc_tx_encrypt_start_direct(nc_tx_encrypt *tx, int udp_fd, bool connected,
    nc_endpoint endpoint, bool cheap, bool gso);
bool nc_tx_encrypt_direct(const nc_tx_encrypt *tx);
int nc_tx_encrypt_socket_error(const nc_tx_encrypt *tx);
void nc_tx_encrypt_clear_socket_error(nc_tx_encrypt *tx);
int nc_tx_encrypt_stop(nc_tx_encrypt *tx);
bool nc_tx_encrypt_joined(const nc_tx_encrypt *tx);
int nc_tx_encrypt_destroy(nc_tx_encrypt *tx);

size_t nc_tx_encrypt_slot_cap(const nc_tx_encrypt *tx);
unsigned nc_tx_encrypt_workers(const nc_tx_encrypt *tx);
unsigned nc_tx_encrypt_spin(const nc_tx_encrypt *tx);
uint32_t nc_tx_encrypt_in_flight(const nc_tx_encrypt *tx);
bool nc_tx_encrypt_full(const nc_tx_encrypt *tx);
bool nc_tx_encrypt_head_ready(const nc_tx_encrypt *tx);

/* Borrow the next tail slot's wire buffer before nc_engine_tx_prepare().
 * Returns NULL (setting errno=EAGAIN if full or latched error) if unavailable. */
uint8_t *nc_tx_encrypt_slot_buf(nc_tx_encrypt *tx, size_t *cap_out);
/* Publish the prepared tail slot, taking ownership of prep->key_ref on success.
 * On failure returns -1 and leaves prep->key_ref owned by the caller. */
int nc_tx_encrypt_commit_nowake(nc_tx_encrypt *tx, const nc_tx_prepared *prep);
int nc_tx_encrypt_commit(nc_tx_encrypt *tx, const nc_tx_prepared *prep);
int nc_tx_encrypt_wake(nc_tx_encrypt *tx);

bool nc_tx_encrypt_peek_done(const nc_tx_encrypt *tx, nc_tx_encrypt_done *out);
void nc_tx_encrypt_consume_head(nc_tx_encrypt *tx);
int nc_tx_encrypt_wait_head(nc_tx_encrypt *tx);
int nc_tx_encrypt_flush_drop(nc_tx_encrypt *tx);

int nc_tx_encrypt_done_fd(const nc_tx_encrypt *tx);
/* Arm done_fd wakeup for current head slot. Returns true if head is already
 * DONE or a worker error is latched (caller should drain without sleeping). */
bool nc_tx_encrypt_arm(nc_tx_encrypt *tx);
void nc_tx_encrypt_disarm(nc_tx_encrypt *tx);
int nc_tx_encrypt_acknowledge(nc_tx_encrypt *tx);
int nc_tx_encrypt_error(const nc_tx_encrypt *tx);

void nc_tx_encrypt_count_inline_small(nc_tx_encrypt *tx);
int nc_tx_encrypt_statistics(const nc_tx_encrypt *tx, nc_tx_encrypt_stats *out);

#ifdef NC_TESTING
bool nc_tx_encrypt_test_stopping(const nc_tx_encrypt *tx);
void nc_tx_encrypt_test_set_hook(nc_tx_encrypt *tx,
    void (*before_encrypt)(void *ctx, unsigned worker_id, uint64_t counter), void *ctx);
#endif
#endif
