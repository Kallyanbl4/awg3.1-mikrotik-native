#ifndef NC_LINUX_RX_DECRYPT_H
#define NC_LINUX_RX_DECRYPT_H
#include "nc/engine.h"
#include "affinity.h"

#define NC_RX_DECRYPT_CAP 128u
#define NC_RX_DECRYPT_MASK (NC_RX_DECRYPT_CAP - 1u)
#define NC_RX_DECRYPT_MAX_SPIN 4096u
#define NC_RX_DECRYPT_MAX_MIN_BYTES 2048u
#define NC_RX_DECRYPT_SWAP_HEADROOM 16u

typedef struct nc_rx_decrypt nc_rx_decrypt;

typedef struct {
    uint64_t offloaded, fallback, inline_small, inline_idle, auth_drops, replay_drops;
    uint64_t worker_packets[NC_RX_DECRYPT_MAX_WORKERS];
    nc_thread_cpu cpu[NC_RX_DECRYPT_MAX_WORKERS];
} nc_rx_decrypt_stats;

typedef struct {
    const uint8_t *plain;
    size_t plain_len, wire_len;
    uint64_t key_serial, key_birth, counter;
    uint32_t key_local;
    nc_endpoint from;
    nc_time now;
    bool auth_ok;
} nc_rx_decrypt_done;

/* Lock-free FIFO parallel RX transport decrypt pool (1..2 workers).
 * All API calls belong strictly to the single event-loop owner.
 * Workers decrypt in-place using per-worker OpenSSL EVP_CIPHER_CTX handles
 * from refcounted nc_rx_key_handle objects; owner retains on submit and
 * releases on consume/flush/stop, preserving strict FIFO commit order. */
int nc_rx_decrypt_create(unsigned workers, size_t mtu, nc_rx_decrypt **out);
/* Main-only opt-in per-slot buffer allocation for zero-copy pointer swap with
 * tun_writer. Must be called while joined before nc_rx_decrypt_start(). */
int nc_rx_decrypt_enable_swap(nc_rx_decrypt *d);
bool nc_rx_decrypt_swap_enabled(const nc_rx_decrypt *d);
uint8_t **nc_rx_decrypt_head_buf_ptr(nc_rx_decrypt *d, uint16_t *offset_out);
int nc_rx_decrypt_set_spin(nc_rx_decrypt *d, unsigned spin_iters);
int nc_rx_decrypt_set_cpu(nc_rx_decrypt *d, unsigned worker_id, unsigned cpu);
int nc_rx_decrypt_enable_auto_cpu(nc_rx_decrypt *d);
int nc_rx_decrypt_repin(nc_rx_decrypt *d, unsigned worker_id, int cpu, const nc_cpu_mask *original);
int nc_rx_decrypt_set_mask(nc_rx_decrypt *d, const nc_cpu_mask *mask);
int nc_rx_decrypt_start(nc_rx_decrypt *d);
/* Normal stop finishes all published decryptions for worker statistics.
 * Unconsumed results are discarded, never committed to the engine. */
int nc_rx_decrypt_stop(nc_rx_decrypt *d);
bool nc_rx_decrypt_joined(const nc_rx_decrypt *d);
int nc_rx_decrypt_destroy(nc_rx_decrypt *d);

size_t nc_rx_decrypt_slot_cap(const nc_rx_decrypt *d);
unsigned nc_rx_decrypt_workers(const nc_rx_decrypt *d);
unsigned nc_rx_decrypt_spin(const nc_rx_decrypt *d);
uint32_t nc_rx_decrypt_in_flight(const nc_rx_decrypt *d);
bool nc_rx_decrypt_full(const nc_rx_decrypt *d);
bool nc_rx_decrypt_head_ready(const nc_rx_decrypt *d);

/* Submit an eligible current-key transport packet into the FIFO ring.
 * submit_nowake defers worker wakeup until nc_rx_decrypt_wake() so a batch
 * pays one barrier/wake instead of one per packet.
 * Returns 0 on success, -1/EAGAIN when ring is full, or -1 on fatal error. */
int nc_rx_decrypt_submit(nc_rx_decrypt *d, const nc_rx_prepared *prep,
                         nc_endpoint from, nc_time now);
int nc_rx_decrypt_submit_nowake(nc_rx_decrypt *d, const nc_rx_prepared *prep,
                                nc_endpoint from, nc_time now);
int nc_rx_decrypt_submit_swap_nowake(nc_rx_decrypt *d, const nc_rx_prepared *prep,
                                     nc_endpoint from, nc_time now,
                                     uint8_t **buf_inout, uint16_t data_off);
int nc_rx_decrypt_wake(nc_rx_decrypt *d);
bool nc_rx_decrypt_peek_done(const nc_rx_decrypt *d, nc_rx_decrypt_done *out);
void nc_rx_decrypt_consume_head(nc_rx_decrypt *d);
int nc_rx_decrypt_wait_head(nc_rx_decrypt *d);
int nc_rx_decrypt_flush_drop(nc_rx_decrypt *d);

int nc_rx_decrypt_done_fd(const nc_rx_decrypt *d);
/* Arm done_fd wakeup for current head slot. Returns true if head is already
 * DONE or a worker error is latched (caller should drain without sleeping). */
bool nc_rx_decrypt_arm(nc_rx_decrypt *d);
void nc_rx_decrypt_disarm(nc_rx_decrypt *d);
int nc_rx_decrypt_acknowledge(nc_rx_decrypt *d);
int nc_rx_decrypt_error(const nc_rx_decrypt *d);

/* One owned frame awaiting earlier slots or TUN capacity. No borrowed
 * key handle, UDP lease or old service time survives the deferral. */
bool nc_rx_decrypt_has_deferred(const nc_rx_decrypt *d);
int nc_rx_decrypt_defer(nc_rx_decrypt *d, const nc_rx_frame *frame, nc_endpoint from);
const nc_rx_frame *nc_rx_decrypt_deferred(const nc_rx_decrypt *d, nc_endpoint *from);
void nc_rx_decrypt_clear_deferred(nc_rx_decrypt *d);

void nc_rx_decrypt_count_fallback(nc_rx_decrypt *d);
void nc_rx_decrypt_count_inline_small(nc_rx_decrypt *d);
void nc_rx_decrypt_count_inline_idle(nc_rx_decrypt *d);
void nc_rx_decrypt_count_auth_drop(nc_rx_decrypt *d);
void nc_rx_decrypt_count_replay_drop(nc_rx_decrypt *d);
int nc_rx_decrypt_statistics(const nc_rx_decrypt *d, nc_rx_decrypt_stats *out);

#ifdef NC_TESTING
#include <stdatomic.h>
void nc_rx_decrypt_test_hold_empty_until_stop(nc_rx_decrypt *d, atomic_uint *waiting);
void nc_rx_decrypt_test_set_hook(nc_rx_decrypt *d,
    void (*before_decrypt)(void *ctx, unsigned worker_id, uint64_t counter), void *ctx);
#endif
#endif
