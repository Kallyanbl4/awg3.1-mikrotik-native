#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "rx_decrypt.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>
#ifdef NC_TESTING
extern int nc_test_pthread_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
#define pthread_create nc_test_pthread_create
#define ring_calloc nc_test_pool_ring_calloc
#else
#define ring_calloc calloc
#endif

enum {
    SLOT_FREE = 0u,
    SLOT_PENDING = 1u,
    SLOT_DONE = 2u,
    STACK_BYTES = 256 * 1024,
    GUARD_BYTES = 4096,
    MIN_SLOT_CAP = 2048u,
    MAX_WIRE_CAP = 65507u,
    MAX_SLOT_CAP = 65536u,
    AUTO_WAIT_MS = 50
};

static inline void cpu_pause(void) {
#if defined(__aarch64__) || defined(__arm__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#else
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

typedef struct {
    uint8_t *buf;
    nc_rx_key_handle *key_ref;
    uint64_t key_serial, key_birth, counter;
    size_t wire_len, cipher_len, plain_len;
    nc_time now;
    nc_endpoint from;
    uint32_t key_local;
    uint16_t data_off;
    bool auth_ok;
    int8_t key_cache_idx;
    atomic_uint state;
} rx_slot_inner;

typedef union {
    rx_slot_inner s;
    uint8_t cache_lines[128];
} rx_slot;
_Static_assert(sizeof(rx_slot_inner) <= 128, "rx_decrypt slot fits two 64B cache lines");
_Static_assert(sizeof(rx_slot) == 128, "rx_decrypt slot stride must be 128B");
_Static_assert((NC_RX_DECRYPT_CAP & (NC_RX_DECRYPT_CAP - 1u)) == 0, "ring capacity must be power of two");

typedef struct {
    uint8_t pad_before[64];
    nc_rx_decrypt *pool;
    pthread_t thread;
    unsigned id;
    int wake_fd;
    atomic_bool sleeping;
    uint32_t next_seq;
    uint64_t packets;
    nc_thread_cpu cpu;
    pthread_mutex_t startup_mutex;
    pthread_cond_t startup_cond;
    bool startup_mutex_ready, startup_cond_ready, startup_done;
    bool cpu_configured, cpu_auto, running;
    unsigned cpu_id;
    long cpu_tid;
    int startup_error;
    uint8_t pad_after[64];
} rx_worker;

struct nc_rx_decrypt {
    unsigned worker_count;
    unsigned spin_iters;
    size_t slot_cap;
    int done_fd;
    uint8_t owner_pad_before[64];
    uint32_t head, tail;
    uint8_t pending_wake_mask;
    struct {
        nc_rx_key_handle *key;
        uint32_t refs;
    } key_cache[4];
    uint64_t offloaded, fallback, inline_small, inline_idle, auth_drops, replay_drops;
    uint8_t *deferred_cipher;
    uint8_t deferred_tag[16];
    nc_rx_frame deferred;
    nc_endpoint deferred_from;
    uint8_t shared_pad_before[64];
    _Atomic uint64_t armed_target; /* UINT64_MAX when disarmed, else head seq. */
    atomic_bool stop;
    atomic_int error;
    uint8_t shared_pad_after[64];
    rx_worker workers[NC_RX_DECRYPT_MAX_WORKERS];
    void *slots_raw;
    rx_slot *slots;
    void *payload_raw;
    uint8_t *payload;
    bool swap_mode;
#ifdef NC_TESTING
    void (*test_before_decrypt)(void *ctx, unsigned worker_id, uint64_t counter);
    void *test_hook_ctx;
    atomic_uint *test_empty_waiting;
#endif
};

static int failed(int error) { errno = error; return -1; }
static void increment(uint64_t *value) { if (*value != UINT64_MAX) ++*value; }

static int token_write(int fd) {
    const uint64_t one = 1;
    for (;;) {
        ssize_t n = write(fd, &one, sizeof one);
        if (n == (ssize_t)sizeof one) return 0;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return 0;
        return failed(n < 0 ? errno : EIO);
    }
}

static int token_drain(int fd) {
    uint64_t count = 0;
    for (;;) {
        ssize_t n = read(fd, &count, sizeof count);
        if (n == (ssize_t)sizeof count) return 0;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return 0;
        return failed(n < 0 ? errno : EIO);
    }
}

static void record_error(nc_rx_decrypt *d, int error) {
    int expected = 0;
    int code = error ? error : EIO;
    (void)atomic_compare_exchange_strong_explicit(&d->error, &expected, code,
        memory_order_acq_rel, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    (void)token_write(d->done_fd);
}

static int ensure_startup_sync(rx_worker *wk) {
    if (!wk->startup_mutex_ready) {
        int error = pthread_mutex_init(&wk->startup_mutex, NULL);
        if (error) return failed(error);
        wk->startup_mutex_ready = true;
    }
    if (!wk->startup_cond_ready) {
        int error = pthread_cond_init(&wk->startup_cond, NULL);
        if (error) return failed(error);
        wk->startup_cond_ready = true;
    }
    return 0;
}

static void worker_finished(rx_worker *wk) {
    nc_rx_decrypt *d = wk->pool;
    if (wk->cpu_auto) {
        while (!atomic_load_explicit(&d->stop, memory_order_acquire)) {
            struct pollfd p = { .fd = wk->wake_fd, .events = POLLIN, .revents = 0 };
            int n = poll(&p, 1, AUTO_WAIT_MS);
            if (n > 0 && (p.revents & POLLIN)) (void)token_drain(wk->wake_fd);
            if ((n < 0 && errno != EINTR) || (p.revents & (POLLERR | POLLHUP | POLLNVAL)))
                (void)poll(NULL, 0, AUTO_WAIT_MS);
        }
    }
    nc_thread_cpu_capture(&wk->cpu);
}

static void *decrypt_worker_fn(void *argument) {
    rx_worker *wk = argument;
    nc_rx_decrypt *d = wk->pool;
    if (wk->cpu_configured || wk->cpu_auto) {
        int result = 0;
        if (wk->cpu_auto) {
            wk->cpu_tid = syscall(SYS_gettid);
            if (wk->cpu_tid <= 0) result = -1;
        } else if (wk->cpu_configured) {
            result = nc_cpu_affinity_set(wk->cpu_id);
        }
        int error = result == 0 ? 0 : (errno ? errno : EIO);
        (void)pthread_mutex_lock(&wk->startup_mutex);
        wk->startup_error = error;
        wk->startup_done = true;
        if (error) record_error(d, error);
        (void)pthread_cond_signal(&wk->startup_cond);
        (void)pthread_mutex_unlock(&wk->startup_mutex);
        if (error) {
            nc_thread_cpu_capture(&wk->cpu);
            return NULL;
        }
    }
    const unsigned stride = d->worker_count;
    const unsigned spin_iters = d->spin_iters;
    for (;;) {
        bool did_work = false;
        uint32_t burst_first = 0;
        unsigned burst = 0;
        for (;;) {
            uint32_t seq = wk->next_seq;
            rx_slot *slot = &d->slots[seq & NC_RX_DECRYPT_MASK];
            if (atomic_load_explicit(&slot->s.state, memory_order_acquire) != SLOT_PENDING)
                break;
            if (!burst) burst_first = seq;
            did_work = true;
#ifdef NC_TESTING
            if (d->test_before_decrypt)
                d->test_before_decrypt(d->test_hook_ctx, wk->id, slot->s.counter);
#endif
            uint8_t nonce[12] = {0};
            nc_store_le64(nonce + 4, slot->s.counter);
            uint8_t *slot_data = slot->s.buf + slot->s.data_off;
            nc_buf out = { slot_data, slot->s.cipher_len, 0 };
            nc_status status = nc_rx_key_open(slot->s.key_ref, wk->id, nonce,
                (nc_span){ slot_data, slot->s.cipher_len }, &out);
            if (status == NC_OK) {
                slot->s.plain_len = out.len;
                slot->s.auth_ok = true;
            } else {
                nc_wipe(slot_data, slot->s.cipher_len);
                slot->s.plain_len = 0;
                slot->s.auth_ok = false;
                if (status != NC_AUTH) record_error(d, EIO);
            }
            increment(&wk->packets);
            atomic_store_explicit(&slot->s.state, SLOT_DONE, memory_order_release);
            wk->next_seq = seq + stride;
            ++burst;
            bool more_pending = (burst < 8u) &&
                atomic_load_explicit(&d->slots[wk->next_seq & NC_RX_DECRYPT_MASK].s.state,
                                     memory_order_acquire) == SLOT_PENDING;
            if (!more_pending) {
                atomic_thread_fence(memory_order_seq_cst);
                uint64_t expected = atomic_load_explicit(&d->armed_target, memory_order_relaxed);
                if (expected != UINT64_MAX) {
                    uint32_t delta = (uint32_t)expected - burst_first;
                    bool hit = (stride == 1u) ? (delta < burst)
                        : (((delta & 1u) == 0u) && (delta < (burst << 1)));
                    if (hit && atomic_compare_exchange_strong_explicit(&d->armed_target, &expected, UINT64_MAX,
                                memory_order_acq_rel, memory_order_relaxed)) {
                        if (token_write(d->done_fd) < 0) record_error(d, errno);
                    }
                }
                burst = 0;
            }
        }
#ifdef NC_TESTING
        if (d->test_empty_waiting && !did_work) {
            atomic_fetch_add_explicit(d->test_empty_waiting, 1, memory_order_release);
            while (!atomic_load_explicit(&d->stop, memory_order_acquire)) cpu_pause();
        }
#endif
        if (atomic_load_explicit(&d->stop, memory_order_acquire)) {
            /* The empty probe above can precede the owner's last publish.
             * Only the acquire of stop orders it after all submissions.
             * Finish the bounded stripe before reporting this worker's CPU. */
            if (atomic_load_explicit(&d->slots[wk->next_seq & NC_RX_DECRYPT_MASK].s.state,
                                     memory_order_acquire) == SLOT_PENDING)
                continue;
            break;
        }
        if (did_work && spin_iters) {
            bool ready = false;
            for (unsigned spin = 0; spin < spin_iters; ++spin) {
                if (atomic_load_explicit(&d->slots[wk->next_seq & NC_RX_DECRYPT_MASK].s.state,
                                         memory_order_acquire) == SLOT_PENDING ||
                    atomic_load_explicit(&d->stop, memory_order_acquire)) {
                    ready = true;
                    break;
                }
                cpu_pause();
            }
            if (ready) continue;
        }
        atomic_store_explicit(&wk->sleeping, true, memory_order_release);
        atomic_thread_fence(memory_order_seq_cst);
        if (atomic_load_explicit(&d->slots[wk->next_seq & NC_RX_DECRYPT_MASK].s.state,
                                 memory_order_acquire) == SLOT_PENDING ||
            atomic_load_explicit(&d->stop, memory_order_acquire)) {
            atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
            continue;
        }
        struct pollfd p = { .fd = wk->wake_fd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, -1);
        atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
        if (r < 0) {
            if (errno == EINTR) continue;
            record_error(d, errno);
            break;
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            record_error(d, EIO);
            break;
        }
        if (p.revents & POLLIN) {
            if (token_drain(wk->wake_fd) < 0) {
                record_error(d, errno);
                break;
            }
        }
    }
    worker_finished(wk);
    return NULL;
}

static int8_t owner_key_acquire(nc_rx_decrypt *d, nc_rx_key_handle *key) {
    int8_t free_idx = -1;
    for (int8_t i = 0; i < 4; ++i) {
        if (d->key_cache[i].key == key) {
            ++d->key_cache[i].refs;
            return i;
        }
        if (free_idx < 0 && !d->key_cache[i].refs) free_idx = i;
    }
    nc_rx_key_retain(key);
    if (free_idx >= 0) {
        d->key_cache[free_idx].key = key;
        d->key_cache[free_idx].refs = 1u;
        return free_idx;
    }
    return -1;
}

static void owner_key_release(nc_rx_decrypt *d, nc_rx_key_handle *key, int8_t idx) {
    if (idx >= 0 && idx < 4 && d->key_cache[idx].key == key && d->key_cache[idx].refs) {
        if (--d->key_cache[idx].refs == 0u) {
            d->key_cache[idx].key = NULL;
            nc_rx_key_release(key);
        }
        return;
    }
    nc_rx_key_release(key);
}

static void release_remaining_slots(nc_rx_decrypt *d) {
    while (d->head != d->tail) {
        rx_slot *slot = &d->slots[d->head & NC_RX_DECRYPT_MASK];
        if (slot->s.cipher_len) nc_wipe(slot->s.buf + slot->s.data_off, slot->s.cipher_len);
        owner_key_release(d, slot->s.key_ref, slot->s.key_cache_idx);
        slot->s.key_ref = NULL;
        slot->s.key_cache_idx = -1;
        slot->s.wire_len = slot->s.cipher_len = slot->s.plain_len = 0;
        slot->s.auth_ok = false;
        atomic_store_explicit(&slot->s.state, SLOT_FREE, memory_order_relaxed);
        ++d->head;
    }
    d->head = d->tail = 0;
    d->pending_wake_mask = 0;
    nc_rx_decrypt_clear_deferred(d);
}

int nc_rx_decrypt_create(unsigned workers, size_t mtu, nc_rx_decrypt **out) {
    if (!out) return failed(EINVAL);
    *out = NULL;
    if (!workers || workers > NC_RX_DECRYPT_MAX_WORKERS || mtu < 68 || mtu > MAX_WIRE_CAP)
        return failed(EINVAL);
    size_t slot_cap = mtu + 256u;
    if (slot_cap < MIN_SLOT_CAP) slot_cap = MIN_SLOT_CAP;
    slot_cap = (slot_cap + 63u) & ~(size_t)63u;
    if (slot_cap > MAX_SLOT_CAP) slot_cap = MAX_SLOT_CAP;

    nc_rx_decrypt *d = calloc(1, sizeof *d);
    if (!d) return failed(ENOMEM);
    d->worker_count = workers;
    d->slot_cap = slot_cap;
    d->done_fd = -1;
    for (unsigned i = 0; i < NC_RX_DECRYPT_MAX_WORKERS; ++i) {
        d->workers[i].pool = d;
        d->workers[i].id = i;
        d->workers[i].wake_fd = -1;
        d->workers[i].cpu_tid = -1;
    }

    d->done_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (d->done_fd < 0) goto fail;
    for (unsigned i = 0; i < workers; ++i) {
        d->workers[i].wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (d->workers[i].wake_fd < 0) goto fail;
    }
    /* Destroy wipes through the aligned pointer even on partial setup. */
    d->slots_raw = ring_calloc(1, NC_RX_DECRYPT_CAP * sizeof(rx_slot) + 64u);
    if (!d->slots_raw) { errno = ENOMEM; goto fail; }
    d->slots = (rx_slot *)(((uintptr_t)d->slots_raw + 63u) & ~(uintptr_t)63u);
    d->payload_raw = ring_calloc(1, NC_RX_DECRYPT_CAP * slot_cap + 64u);
    if (!d->payload_raw) { errno = ENOMEM; goto fail; }
    d->payload = (uint8_t *)(((uintptr_t)d->payload_raw + 63u) & ~(uintptr_t)63u);
    for (unsigned i = 0; i < NC_RX_DECRYPT_CAP; ++i) {
        d->slots[i].s.buf = d->payload + (size_t)i * slot_cap;
        atomic_init(&d->slots[i].s.state, SLOT_FREE);
    }
    atomic_init(&d->armed_target, UINT64_MAX);
    atomic_init(&d->stop, false);
    atomic_init(&d->error, 0);
    *out = d;
    return 0;
fail:
    {
        int saved = errno ? errno : ENOMEM;
        (void)nc_rx_decrypt_destroy(d);
        return failed(saved);
    }
}

int nc_rx_decrypt_set_spin(nc_rx_decrypt *d, unsigned spin_iters) {
    if (!d || spin_iters > NC_RX_DECRYPT_MAX_SPIN) return failed(EINVAL);
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    d->spin_iters = spin_iters;
    return 0;
}

int nc_rx_decrypt_set_cpu(nc_rx_decrypt *d, unsigned worker_id, unsigned cpu) {
    if (!d || worker_id >= d->worker_count || cpu > 63u) return failed(EINVAL);
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    rx_worker *wk = &d->workers[worker_id];
    if (wk->cpu_auto) return failed(EINVAL);
    if (ensure_startup_sync(wk) < 0) return -1;
    wk->cpu_id = cpu;
    wk->cpu_configured = true;
    return 0;
}

int nc_rx_decrypt_enable_auto_cpu(nc_rx_decrypt *d) {
    if (!d) return failed(EINVAL);
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    for (unsigned i = 0; i < d->worker_count; ++i) {
        if (d->workers[i].cpu_configured) return failed(EINVAL);
        if (ensure_startup_sync(&d->workers[i]) < 0) return -1;
        d->workers[i].cpu_auto = true;
    }
    return 0;
}

int nc_rx_decrypt_repin(nc_rx_decrypt *d, unsigned worker_id, int cpu, const nc_cpu_mask *original) {
    if (!d || worker_id >= d->worker_count || !original) return failed(EINVAL);
    rx_worker *wk = &d->workers[worker_id];
    if (!wk->running || !wk->cpu_auto || wk->cpu_tid <= 0) return failed(EINVAL);
    if (cpu < 0) return nc_cpu_affinity_restore_tid(wk->cpu_tid, original);
    return nc_cpu_affinity_set_tid(wk->cpu_tid, (unsigned)cpu);
}

int nc_rx_decrypt_set_mask(nc_rx_decrypt *d, const nc_cpu_mask *mask) {
    if (!d || !mask) return failed(EINVAL);
    for (unsigned i = 0; i < d->worker_count; ++i) {
        rx_worker *wk = &d->workers[i];
        if (!wk->running || !wk->cpu_auto || wk->cpu_tid <= 0) return failed(EINVAL);
        if (nc_cpu_affinity_mask_tid(wk->cpu_tid, mask) < 0) return -1;
    }
    return 0;
}

int nc_rx_decrypt_start(nc_rx_decrypt *d) {
    if (!d) return failed(EINVAL);
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    d->head = d->tail = 0;
    atomic_store_explicit(&d->armed_target, UINT64_MAX, memory_order_relaxed);
    atomic_store_explicit(&d->stop, false, memory_order_relaxed);
    atomic_store_explicit(&d->error, 0, memory_order_relaxed);
    (void)token_drain(d->done_fd);

    pthread_attr_t attr;
    int err = pthread_attr_init(&attr);
    if (err) return failed(err);
    err = pthread_attr_setstacksize(&attr, STACK_BYTES);
    if (!err) err = pthread_attr_setguardsize(&attr, GUARD_BYTES);
    if (err) {
        (void)pthread_attr_destroy(&attr);
        return failed(err);
    }

    int start_err = 0;
    for (unsigned i = 0; i < d->worker_count; ++i) {
        rx_worker *wk = &d->workers[i];
        wk->next_seq = i;
        wk->cpu_tid = -1;
        wk->startup_done = false;
        wk->startup_error = 0;
        atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
        (void)token_drain(wk->wake_fd);
        err = pthread_create(&wk->thread, &attr, decrypt_worker_fn, wk);
        if (err) {
            start_err = err;
            break;
        }
        wk->running = true;
        if (wk->cpu_configured || wk->cpu_auto) {
            (void)pthread_mutex_lock(&wk->startup_mutex);
            while (!wk->startup_done)
                (void)pthread_cond_wait(&wk->startup_cond, &wk->startup_mutex);
            int worker_err = wk->startup_error;
            (void)pthread_mutex_unlock(&wk->startup_mutex);
            if (worker_err) {
                start_err = worker_err;
                break;
            }
        }
    }
    (void)pthread_attr_destroy(&attr);
    if (start_err) {
        (void)nc_rx_decrypt_stop(d);
        return failed(start_err);
    }
    return 0;
}

int nc_rx_decrypt_stop(nc_rx_decrypt *d) {
    if (!d) return 0;
    atomic_store_explicit(&d->stop, true, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    for (unsigned i = 0; i < d->worker_count; ++i) {
        if (d->workers[i].running) (void)token_write(d->workers[i].wake_fd);
    }
    int join_err = 0;
    for (unsigned i = 0; i < d->worker_count; ++i) {
        rx_worker *wk = &d->workers[i];
        if (!wk->running) continue;
        int err = pthread_join(wk->thread, NULL);
        if (err) {
            if (!join_err) join_err = err;
        } else {
            wk->running = false;
            wk->cpu_tid = -1;
        }
    }
    if (join_err) return failed(join_err);
    release_remaining_slots(d);
    atomic_store_explicit(&d->armed_target, UINT64_MAX, memory_order_relaxed);
    (void)token_drain(d->done_fd);
    return 0;
}

bool nc_rx_decrypt_joined(const nc_rx_decrypt *d) {
    if (!d) return true;
    for (unsigned i = 0; i < d->worker_count; ++i)
        if (d->workers[i].running) return false;
    return true;
}

int nc_rx_decrypt_destroy(nc_rx_decrypt *d) {
    if (!d) return 0;
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    release_remaining_slots(d);
    if (d->done_fd >= 0) { close(d->done_fd); d->done_fd = -1; }
    for (unsigned i = 0; i < NC_RX_DECRYPT_MAX_WORKERS; ++i) {
        rx_worker *wk = &d->workers[i];
        if (wk->wake_fd >= 0) { close(wk->wake_fd); wk->wake_fd = -1; }
        if (wk->startup_cond_ready) { (void)pthread_cond_destroy(&wk->startup_cond); wk->startup_cond_ready = false; }
        if (wk->startup_mutex_ready) { (void)pthread_mutex_destroy(&wk->startup_mutex); wk->startup_mutex_ready = false; }
    }
    if (d->deferred_cipher) {
        nc_wipe(d->deferred_cipher, MAX_WIRE_CAP);
        free(d->deferred_cipher);
    }
    if (d->swap_mode && d->slots) {
        size_t alloc_size = NC_RX_DECRYPT_SWAP_HEADROOM + d->slot_cap;
        for (unsigned i = 0; i < NC_RX_DECRYPT_CAP; ++i) {
            if (d->slots[i].s.buf) {
                nc_wipe(d->slots[i].s.buf, alloc_size);
                free(d->slots[i].s.buf);
                d->slots[i].s.buf = NULL;
            }
        }
    } else if (d->payload_raw) {
        nc_wipe(d->payload, NC_RX_DECRYPT_CAP * d->slot_cap);
        free(d->payload_raw);
    }
    if (d->slots_raw) {
        nc_wipe(d->slots, NC_RX_DECRYPT_CAP * sizeof(rx_slot));
        free(d->slots_raw);
    }
    nc_wipe(d, sizeof *d);
    free(d);
    return 0;
}

size_t nc_rx_decrypt_slot_cap(const nc_rx_decrypt *d) { return d ? d->slot_cap : 0; }
bool nc_rx_decrypt_swap_enabled(const nc_rx_decrypt *d) { return d && d->swap_mode; }

int nc_rx_decrypt_enable_swap(nc_rx_decrypt *d) {
    if (!d) return failed(EINVAL);
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    if (d->swap_mode) return 0;
    uint8_t *bufs[NC_RX_DECRYPT_CAP];
    memset(bufs, 0, sizeof bufs);
    size_t alloc_size = NC_RX_DECRYPT_SWAP_HEADROOM + d->slot_cap;
    for (unsigned i = 0; i < NC_RX_DECRYPT_CAP; ++i) {
        bufs[i] = calloc(1, alloc_size);
        if (!bufs[i]) {
            for (unsigned j = 0; j < i; ++j) free(bufs[j]);
            return failed(ENOMEM);
        }
    }
    if (d->payload_raw) {
        nc_wipe(d->payload, NC_RX_DECRYPT_CAP * d->slot_cap);
        free(d->payload_raw);
        d->payload_raw = NULL;
        d->payload = NULL;
    }
    for (unsigned i = 0; i < NC_RX_DECRYPT_CAP; ++i) {
        d->slots[i].s.buf = bufs[i];
        d->slots[i].s.data_off = NC_RX_DECRYPT_SWAP_HEADROOM;
    }
    d->swap_mode = true;
    return 0;
}

uint8_t **nc_rx_decrypt_head_buf_ptr(nc_rx_decrypt *d, uint16_t *offset_out) {
    if (!d || !d->swap_mode || d->head == d->tail) return NULL;
    rx_slot *slot = &d->slots[d->head & NC_RX_DECRYPT_MASK];
    if (atomic_load_explicit(&slot->s.state, memory_order_acquire) != SLOT_DONE)
        return NULL;
    if (offset_out) *offset_out = slot->s.data_off;
    return &slot->s.buf;
}
unsigned nc_rx_decrypt_workers(const nc_rx_decrypt *d) { return d ? d->worker_count : 0; }
unsigned nc_rx_decrypt_spin(const nc_rx_decrypt *d) { return d ? d->spin_iters : 0; }
uint32_t nc_rx_decrypt_in_flight(const nc_rx_decrypt *d) { return d ? (uint32_t)(d->tail - d->head) : 0; }
bool nc_rx_decrypt_full(const nc_rx_decrypt *d) { return d && (uint32_t)(d->tail - d->head) >= NC_RX_DECRYPT_CAP; }

bool nc_rx_decrypt_head_ready(const nc_rx_decrypt *d) {
    if (!d || d->head == d->tail) return false;
    return atomic_load_explicit(&d->slots[d->head & NC_RX_DECRYPT_MASK].s.state,
                                memory_order_acquire) == SLOT_DONE;
}

int nc_rx_decrypt_submit_nowake(nc_rx_decrypt *d, const nc_rx_prepared *prep,
                                nc_endpoint from, nc_time now) {
    if (!d || !prep || !prep->key_ref || !prep->frame.cipher_tag.data ||
        prep->frame.cipher_tag.len <= 16 || prep->frame.cipher_tag.len > d->slot_cap)
        return failed(EINVAL);
    int err = atomic_load_explicit(&d->error, memory_order_acquire);
    if (err) return failed(err);
    if ((uint32_t)(d->tail - d->head) >= NC_RX_DECRYPT_CAP) return failed(EAGAIN);

    uint32_t seq = d->tail;
    rx_slot *slot = &d->slots[seq & NC_RX_DECRYPT_MASK];
    uint16_t off = d->swap_mode ? (uint16_t)NC_RX_DECRYPT_SWAP_HEADROOM : 0u;
    slot->s.data_off = off;
    memcpy(slot->s.buf + off, prep->frame.cipher_tag.data, prep->frame.cipher_tag.len);
    slot->s.key_cache_idx = owner_key_acquire(d, prep->key_ref);
    slot->s.key_ref = prep->key_ref;
    slot->s.key_serial = prep->key_serial;
    slot->s.key_birth = prep->key_birth;
    slot->s.key_local = prep->key_local;
    slot->s.counter = prep->counter;
    slot->s.from = from;
    slot->s.now = now;
    slot->s.wire_len = prep->frame.wire_len;
    slot->s.cipher_len = prep->frame.cipher_tag.len;
    slot->s.plain_len = 0;
    slot->s.auth_ok = false;

    d->tail = seq + 1u;
    d->pending_wake_mask |= (uint8_t)(1u << (d->worker_count == 1u ? 0u : (seq & 1u)));
    increment(&d->offloaded);
    atomic_store_explicit(&slot->s.state, SLOT_PENDING, memory_order_release);
    return 0;
}

int nc_rx_decrypt_submit_swap_nowake(nc_rx_decrypt *d, const nc_rx_prepared *prep,
                                     nc_endpoint from, nc_time now,
                                     uint8_t **buf_inout, uint16_t data_off) {
    if (!d || !d->swap_mode || !prep || !prep->key_ref || !buf_inout || !*buf_inout ||
        data_off < 14u || prep->frame.cipher_tag.len <= 16u ||
        (size_t)data_off + prep->frame.cipher_tag.len > NC_RX_DECRYPT_SWAP_HEADROOM + d->slot_cap)
        return failed(EINVAL);
    int err = atomic_load_explicit(&d->error, memory_order_acquire);
    if (err) return failed(err);
    if ((uint32_t)(d->tail - d->head) >= NC_RX_DECRYPT_CAP) return failed(EAGAIN);

    uint32_t seq = d->tail;
    rx_slot *slot = &d->slots[seq & NC_RX_DECRYPT_MASK];
    uint8_t *old = slot->s.buf;
    slot->s.buf = *buf_inout;
    *buf_inout = old;
    slot->s.data_off = data_off;
    slot->s.key_cache_idx = owner_key_acquire(d, prep->key_ref);
    slot->s.key_ref = prep->key_ref;
    slot->s.key_serial = prep->key_serial;
    slot->s.key_birth = prep->key_birth;
    slot->s.key_local = prep->key_local;
    slot->s.counter = prep->counter;
    slot->s.from = from;
    slot->s.now = now;
    slot->s.wire_len = prep->frame.wire_len;
    slot->s.cipher_len = prep->frame.cipher_tag.len;
    slot->s.plain_len = 0;
    slot->s.auth_ok = false;

    d->tail = seq + 1u;
    d->pending_wake_mask |= (uint8_t)(1u << (d->worker_count == 1u ? 0u : (seq & 1u)));
    increment(&d->offloaded);
    atomic_store_explicit(&slot->s.state, SLOT_PENDING, memory_order_release);
    return 0;
}

int nc_rx_decrypt_wake(nc_rx_decrypt *d) {
    if (!d) return failed(EINVAL);
    uint8_t mask = d->pending_wake_mask;
    if (!mask) return 0;
    d->pending_wake_mask = 0;
    atomic_thread_fence(memory_order_seq_cst);
    for (unsigned i = 0; i < d->worker_count; ++i) {
        if (!(mask & (1u << i))) continue;
        rx_worker *wk = &d->workers[i];
        if (atomic_load_explicit(&wk->sleeping, memory_order_relaxed)) {
            if (atomic_exchange_explicit(&wk->sleeping, false, memory_order_acq_rel)) {
                if (token_write(wk->wake_fd) < 0) {
                    record_error(d, errno);
                    return -1;
                }
            }
        }
    }
    return 0;
}

int nc_rx_decrypt_submit(nc_rx_decrypt *d, const nc_rx_prepared *prep,
                         nc_endpoint from, nc_time now) {
    int rc = nc_rx_decrypt_submit_nowake(d, prep, from, now);
    if (rc < 0) return rc;
    return nc_rx_decrypt_wake(d);
}

bool nc_rx_decrypt_peek_done(const nc_rx_decrypt *d, nc_rx_decrypt_done *out) {
    if (!d || !out || d->head == d->tail) return false;
    const rx_slot *slot = &d->slots[d->head & NC_RX_DECRYPT_MASK];
    if (atomic_load_explicit(&slot->s.state, memory_order_acquire) != SLOT_DONE)
        return false;
    *out = (nc_rx_decrypt_done){
        .plain = slot->s.auth_ok ? (slot->s.buf + slot->s.data_off) : NULL,
        .plain_len = slot->s.auth_ok ? slot->s.plain_len : 0,
        .wire_len = slot->s.wire_len,
        .key_serial = slot->s.key_serial,
        .key_birth = slot->s.key_birth,
        .counter = slot->s.counter,
        .key_local = slot->s.key_local,
        .from = slot->s.from,
        .now = slot->s.now,
        .auth_ok = slot->s.auth_ok
    };
    return true;
}

void nc_rx_decrypt_consume_head(nc_rx_decrypt *d) {
    if (!d || d->head == d->tail) return;
    rx_slot *slot = &d->slots[d->head & NC_RX_DECRYPT_MASK];
    /* Auth failures were already wiped by the worker; pool teardown wipes the
     * full payload ring. Avoid a byte-wise volatile wipe on every valid IP packet. */
    owner_key_release(d, slot->s.key_ref, slot->s.key_cache_idx);
    slot->s.key_ref = NULL;
    slot->s.key_cache_idx = -1;
    slot->s.wire_len = slot->s.cipher_len = slot->s.plain_len = 0;
    slot->s.auth_ok = false;
    atomic_store_explicit(&slot->s.state, SLOT_FREE, memory_order_release);
    ++d->head;
}

int nc_rx_decrypt_done_fd(const nc_rx_decrypt *d) { return d ? d->done_fd : -1; }

bool nc_rx_decrypt_arm(nc_rx_decrypt *d) {
    if (!d || d->head == d->tail) return false;
    atomic_store_explicit(&d->armed_target, (uint64_t)d->head, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&d->slots[d->head & NC_RX_DECRYPT_MASK].s.state,
                             memory_order_acquire) == SLOT_DONE ||
        atomic_load_explicit(&d->error, memory_order_acquire) != 0) {
        atomic_store_explicit(&d->armed_target, UINT64_MAX, memory_order_relaxed);
        return true;
    }
    return false;
}

void nc_rx_decrypt_disarm(nc_rx_decrypt *d) {
    if (!d) return;
    atomic_store_explicit(&d->armed_target, UINT64_MAX, memory_order_relaxed);
}

int nc_rx_decrypt_acknowledge(nc_rx_decrypt *d) {
    if (!d) return failed(EINVAL);
    return token_drain(d->done_fd);
}

int nc_rx_decrypt_error(const nc_rx_decrypt *d) {
    return d ? atomic_load_explicit(&d->error, memory_order_acquire) : 0;
}

int nc_rx_decrypt_wait_head(nc_rx_decrypt *d) {
    if (!d) return failed(EINVAL);
    if (d->head == d->tail) return 0;
    for (;;) {
        if (atomic_load_explicit(&d->slots[d->head & NC_RX_DECRYPT_MASK].s.state,
                                 memory_order_acquire) == SLOT_DONE) {
            atomic_store_explicit(&d->armed_target, UINT64_MAX, memory_order_relaxed);
            return 0;
        }
        int err = atomic_load_explicit(&d->error, memory_order_acquire);
        if (err) {
            atomic_store_explicit(&d->armed_target, UINT64_MAX, memory_order_relaxed);
            return failed(err);
        }
        if (nc_rx_decrypt_arm(d)) continue;
        struct pollfd p = { .fd = d->done_fd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, -1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return failed(errno);
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return failed(EIO);
        if (p.revents & POLLIN) {
            if (token_drain(d->done_fd) < 0) return failed(errno);
        }
    }
}

int nc_rx_decrypt_flush_drop(nc_rx_decrypt *d) {
    if (!d) return 0;
    nc_rx_decrypt_clear_deferred(d);
    if (nc_rx_decrypt_joined(d)) {
        release_remaining_slots(d);
        return 0;
    }
    while (d->head != d->tail) {
        if (nc_rx_decrypt_wait_head(d) < 0) return -1;
        nc_rx_decrypt_consume_head(d);
    }
    return 0;
}

bool nc_rx_decrypt_has_deferred(const nc_rx_decrypt *d) { return d && d->deferred.body_len; }

int nc_rx_decrypt_defer(nc_rx_decrypt *d, const nc_rx_frame *frame, nc_endpoint from) {
    if (!d || d->deferred.body_len || !frame || !frame->body_len || frame->body_len > sizeof frame->body ||
        frame->wire_len > MAX_WIRE_CAP || frame->body_len > frame->wire_len ||
        frame->cipher_tag.len > frame->wire_len - frame->body_len ||
        (frame->cipher_tag.len && !frame->cipher_tag.data))
        return failed(EINVAL);
    /* Control messages and keepalives need no large allocation. Transport
     * data retains only ciphertext and tag in addition to its header. */
    size_t len = frame->cipher_tag.len;
    uint8_t *cipher = len ? d->deferred_tag : NULL;
    if (len > sizeof d->deferred_tag) {
        if (!d->deferred_cipher) d->deferred_cipher = calloc(1, MAX_WIRE_CAP);
        if (!d->deferred_cipher) return failed(ENOMEM);
        cipher = d->deferred_cipher;
    }
    if (len) memcpy(cipher, frame->cipher_tag.data, len);
    d->deferred.cipher_tag = (nc_span){cipher, len};
    d->deferred.kind = frame->kind;
    d->deferred.wire_len = frame->wire_len;
    memcpy(d->deferred.body, frame->body, frame->body_len);
    d->deferred.body_len = frame->body_len;
    d->deferred_from = from;
    return 0;
}

const nc_rx_frame *nc_rx_decrypt_deferred(const nc_rx_decrypt *d, nc_endpoint *from) {
    if (!nc_rx_decrypt_has_deferred(d)) return NULL;
    if (from) *from = d->deferred_from;
    return &d->deferred;
}

void nc_rx_decrypt_clear_deferred(nc_rx_decrypt *d) {
    if (!nc_rx_decrypt_has_deferred(d)) return;
    size_t len = d->deferred.cipher_tag.len;
    if (len) nc_wipe(len > sizeof d->deferred_tag ? d->deferred_cipher : d->deferred_tag, len);
    nc_wipe(&d->deferred, sizeof d->deferred);
    d->deferred_from = (nc_endpoint){0};
}

void nc_rx_decrypt_count_fallback(nc_rx_decrypt *d) { if (d) increment(&d->fallback); }
void nc_rx_decrypt_count_inline_small(nc_rx_decrypt *d) { if (d) increment(&d->inline_small); }
void nc_rx_decrypt_count_inline_idle(nc_rx_decrypt *d) { if (d) increment(&d->inline_idle); }
void nc_rx_decrypt_count_auth_drop(nc_rx_decrypt *d) { if (d) increment(&d->auth_drops); }
void nc_rx_decrypt_count_replay_drop(nc_rx_decrypt *d) { if (d) increment(&d->replay_drops); }

int nc_rx_decrypt_statistics(const nc_rx_decrypt *d, nc_rx_decrypt_stats *out) {
    if (!d || !out) return failed(EINVAL);
    if (!nc_rx_decrypt_joined(d)) return failed(EBUSY);
    memset(out, 0, sizeof *out);
    out->offloaded = d->offloaded;
    out->fallback = d->fallback;
    out->inline_small = d->inline_small;
    out->inline_idle = d->inline_idle;
    out->auth_drops = d->auth_drops;
    out->replay_drops = d->replay_drops;
    for (unsigned i = 0; i < d->worker_count; ++i) {
        out->worker_packets[i] = d->workers[i].packets;
        out->cpu[i] = d->workers[i].cpu;
    }
    return 0;
}

#ifdef NC_TESTING
void nc_rx_decrypt_test_hold_empty_until_stop(nc_rx_decrypt *d, atomic_uint *waiting) {
    d->test_empty_waiting = waiting;
}

void nc_rx_decrypt_test_set_hook(nc_rx_decrypt *d,
    void (*before_decrypt)(void *ctx, unsigned worker_id, uint64_t counter), void *ctx) {
    if (!d) return;
    d->test_before_decrypt = before_decrypt;
    d->test_hook_ctx = ctx;
}
#endif
