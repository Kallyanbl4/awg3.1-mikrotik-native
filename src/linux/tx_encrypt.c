#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tx_encrypt.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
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
    DIRECT_CHUNK = 42u,
    DIRECT_TURN_SPINS = 4096u,
    DIRECT_TURN_YIELDS = 32u,
    DIRECT_WAIT_MS = 250,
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
    nc_tx_key_handle *key_ref;
    uint64_t counter;
    size_t plain_offset, plain_len, wire_len;
    nc_endpoint endpoint;
    bool ok;
    atomic_uint state;
} tx_slot_inner;

typedef union {
    tx_slot_inner s;
    uint8_t cache_lines[128];
} tx_slot;
_Static_assert(sizeof(tx_slot_inner) <= 128, "tx_encrypt slot fits two 64B cache lines");
_Static_assert(sizeof(tx_slot) == 128, "tx_encrypt slot stride must be 128B");
_Static_assert((NC_TX_ENCRYPT_CAP & (NC_TX_ENCRYPT_CAP - 1u)) == 0, "ring capacity must be power of two");

typedef struct {
    uint8_t pad_before[64];
    nc_tx_encrypt *pool;
    pthread_t thread;
    unsigned id;
    int wake_fd;
    atomic_bool sleeping;
    atomic_bool waiting_turn;
    uint32_t next_seq;
    uint64_t packets;
    uint64_t errors;
    uint64_t direct_packets, direct_gso_batches, direct_gso_segments;
    uint64_t direct_gso_fallbacks, direct_icmp_errors, direct_poll_waits;
    uint64_t direct_turn_waits;
    nc_thread_cpu cpu;
    pthread_mutex_t startup_mutex;
    pthread_cond_t startup_cond;
    bool startup_mutex_ready, startup_cond_ready, startup_done;
    bool cpu_configured, cpu_auto, running;
    unsigned cpu_id;
    long cpu_tid;
    int startup_error;
    uint8_t pad_after[64];
} tx_worker;

struct nc_tx_encrypt {
    unsigned worker_count;
    unsigned spin_iters;
    size_t slot_cap;
    int done_fd;
    uint8_t owner_pad_before[64];
    uint32_t head, tail;
    uint64_t offloaded, inline_small;
    uint8_t shared_pad_before[64];
    _Atomic uint64_t armed_target; /* UINT64_MAX when disarmed, else head seq. */
    atomic_bool stop;
    atomic_int error;
    atomic_int socket_error;
    bool direct_send, udp_connected, udp_cheap;
    int udp_fd;
    nc_endpoint udp_endpoint;
    atomic_bool gso_enabled;
    int8_t nice; /* Original process nice; INT8_MIN means inherit. */
    _Alignas(64) _Atomic uint32_t published_tail;
    _Alignas(64) _Atomic uint32_t claim;
    _Alignas(64) _Atomic uint32_t send_cursor;
    uint8_t shared_pad_after[64];
    tx_worker workers[NC_TX_ENCRYPT_MAX_WORKERS];
    void *slots_raw;
    tx_slot *slots;
    void *payload_raw;
    uint8_t *payload;
#ifdef NC_TESTING
    void (*test_before_encrypt)(void *ctx, unsigned worker_id, uint64_t counter);
    void *test_hook_ctx;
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

static void wake_all_workers(nc_tx_encrypt *tx) {
    for (unsigned i = 0; i < tx->worker_count; ++i)
        if (tx->workers[i].wake_fd >= 0) (void)token_write(tx->workers[i].wake_fd);
}

static void record_error(nc_tx_encrypt *tx, int error) {
    int expected = 0;
    int code = error ? error : EIO;
    (void)atomic_compare_exchange_strong_explicit(&tx->error, &expected, code,
        memory_order_acq_rel, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    (void)token_write(tx->done_fd);
    wake_all_workers(tx);
}

static void worker_finished(tx_worker *wk);

static void record_socket_error(nc_tx_encrypt *tx, int error) {
    int expected = 0;
    int code = error ? error : EIO;
    (void)atomic_compare_exchange_strong_explicit(&tx->socket_error, &expected, code,
        memory_order_acq_rel, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    (void)token_write(tx->done_fd);
    wake_all_workers(tx);
}

static bool same_endpoint(nc_endpoint a, nc_endpoint b) {
    return a.port == b.port && !memcmp(a.ipv4, b.ipv4, 4);
}

static bool gso_unsupported(int error) {
    return error == EINVAL || error == EIO || error == EOPNOTSUPP || error == ENOPROTOOPT;
}

static bool network_loss(const nc_tx_encrypt *tx, int error) {
    return tx->udp_connected &&
        (error == ECONNREFUSED || error == EHOSTUNREACH || error == ENETUNREACH);
}

static bool direct_stopping(const nc_tx_encrypt *tx) {
    return atomic_load_explicit(&tx->stop, memory_order_acquire) ||
        atomic_load_explicit(&tx->error, memory_order_acquire) ||
        atomic_load_explicit(&tx->socket_error, memory_order_acquire);
}

/* At most one other chunk can be in front of us. Keep short handoffs
 * syscall-free, but don't occupy a core while the preceding worker is still
 * sealing or preempted. The owner only wakes sleeping workers for new jobs,
 * not turn waiters. */
static bool direct_wait_turn(tx_worker *wk, uint32_t start) {
    nc_tx_encrypt *tx = wk->pool;
    for (unsigned round = 0; round < DIRECT_TURN_YIELDS; ++round) {
        for (unsigned spin = 0; spin < DIRECT_TURN_SPINS; ++spin) {
            if (atomic_load_explicit(&tx->send_cursor, memory_order_acquire) == start) return true;
            if (direct_stopping(tx)) return false;
            cpu_pause();
        }
        sched_yield();
    }
    atomic_store_explicit(&wk->waiting_turn, true, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    while (!direct_stopping(tx) &&
           atomic_load_explicit(&tx->send_cursor, memory_order_acquire) != start) {
        struct pollfd p = {.fd = wk->wake_fd, .events = POLLIN};
        increment(&wk->direct_turn_waits);
        if (poll(&p, 1, DIRECT_WAIT_MS) < 0) {
            if (errno == EINTR) continue;
            record_error(tx, errno);
            break;
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            record_error(tx, EIO);
            break;
        }
        if ((p.revents & POLLIN) && token_drain(wk->wake_fd) < 0) {
            record_error(tx, errno);
            break;
        }
    }
    atomic_store_explicit(&wk->waiting_turn, false, memory_order_relaxed);
    return !direct_stopping(tx);
}

static int direct_wait_writable(tx_worker *wk, nc_tx_encrypt *tx) {
    struct pollfd fds[2] = {
        { .fd = wk->wake_fd, .events = POLLIN, .revents = 0 },
        { .fd = tx->udp_fd, .events = POLLOUT, .revents = 0 }
    };
    increment(&wk->direct_poll_waits);
    int n = poll(fds, 2, DIRECT_WAIT_MS);
    int saved = errno;
    if (direct_stopping(tx)) return 0;
    if (n < 0) {
        if (saved != EINTR) record_error(tx, saved);
        return 0;
    }
    if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
        record_error(tx, EIO);
        return 0;
    }
    if (fds[0].revents & POLLIN) {
        if (token_drain(wk->wake_fd) < 0) {
            record_error(tx, errno);
            return 0;
        }
    }
    if (fds[1].revents & (POLLHUP | POLLNVAL)) {
        record_socket_error(tx, (fds[1].revents & POLLNVAL) ? EBADF : EIO);
        return 0;
    }
    if ((fds[1].revents & POLLERR) && !tx->udp_connected) {
        record_socket_error(tx, EIO);
        return 0;
    }
    return n > 0 && (fds[1].revents & (POLLOUT | (tx->udp_connected ? POLLERR : 0))) && !direct_stopping(tx);
}

static ssize_t direct_send_single(const nc_tx_encrypt *tx, const tx_slot *slot) {
    const void *data = slot->s.buf;
    size_t len = slot->s.wire_len;
    if (tx->udp_connected && same_endpoint(slot->s.endpoint, tx->udp_endpoint)) {
        if (tx->udp_cheap) return write(tx->udp_fd, data, len);
        return send(tx->udp_fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(slot->s.endpoint.port) };
    memcpy(&to.sin_addr, slot->s.endpoint.ipv4, 4);
    return sendto(tx->udp_fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL,
        (const struct sockaddr *)&to, sizeof to);
}

static ssize_t direct_send_batch(const nc_tx_encrypt *tx, const tx_slot *first,
        struct iovec *vectors, size_t count) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(first->s.endpoint.port) };
    memcpy(&to.sin_addr, first->s.endpoint.ipv4, 4);
    union { struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(uint16_t))]; } control = {0};
    struct msghdr msg = {
        .msg_iov = vectors,
        .msg_iovlen = count,
        .msg_control = control.bytes,
        .msg_controllen = sizeof control.bytes
    };
    if (!tx->udp_connected || !same_endpoint(first->s.endpoint, tx->udp_endpoint)) {
        msg.msg_name = &to;
        msg.msg_namelen = sizeof to;
    }
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    uint16_t segment = (uint16_t)first->s.wire_len;
    c->cmsg_level = IPPROTO_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof segment);
    memcpy(CMSG_DATA(c), &segment, sizeof segment);
    return sendmsg(tx->udp_fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
}

static bool needs_startup(const tx_worker *wk) {
    return wk->cpu_configured || wk->cpu_auto || wk->pool->nice != INT8_MIN;
}

static __attribute__((noinline, cold)) bool worker_startup(tx_worker *wk) {
    nc_tx_encrypt *tx = wk->pool;
    int err = 0;
    if (wk->cpu_auto) {
        wk->cpu_tid = syscall(SYS_gettid);
        if (wk->cpu_tid <= 0) err = errno ? errno : EIO;
    } else if (wk->cpu_configured && nc_cpu_affinity_set(wk->cpu_id) < 0) {
        err = errno ? errno : EIO;
    }
    if (!err && tx->nice != INT8_MIN && nc_thread_nice_set(tx->nice) < 0) {
        err = errno ? errno : EIO;
        fprintf(stderr, "error field=thread_nice_encrypt%s line=0 code=%d errno=%d\n",
                wk->id == 0 ? "" : wk->id == 1 ? "2" : "3", (int)NC_SYS, err);
    }
    (void)pthread_mutex_lock(&wk->startup_mutex);
    wk->startup_error = err;
    wk->startup_done = true;
    if (err) record_error(tx, err);
    (void)pthread_cond_signal(&wk->startup_cond);
    (void)pthread_mutex_unlock(&wk->startup_mutex);
    if (err) nc_thread_cpu_capture(&wk->cpu);
    return !err;
}

static void *encrypt_direct_worker_fn(void *arg) {
    tx_worker *wk = (tx_worker *)arg;
    nc_tx_encrypt *tx = wk->pool;
    if (needs_startup(wk) && !worker_startup(wk)) return NULL;

    const unsigned spin_iters = tx->spin_iters;
    for (;;) {
        bool did_work = false;
        for (;;) {
            if (direct_stopping(tx)) break;
            uint32_t cur = atomic_load_explicit(&tx->claim, memory_order_acquire);
            uint32_t pub = atomic_load_explicit(&tx->published_tail, memory_order_acquire);
            if (cur == pub) break;
            uint32_t avail = pub - cur;
            uint32_t n = avail > DIRECT_CHUNK ? DIRECT_CHUNK : avail;
            if (!atomic_compare_exchange_weak_explicit(&tx->claim, &cur, cur + n,
                    memory_order_acq_rel, memory_order_acquire))
                continue;
            did_work = true;
            uint32_t start = cur;

            bool all_ok = true;
            for (uint32_t k = 0; k < n; ++k) {
                tx_slot *slot = &tx->slots[(start + k) & NC_TX_ENCRYPT_MASK];
                while (atomic_load_explicit(&slot->s.state, memory_order_acquire) != SLOT_PENDING) {
                    if (atomic_load_explicit(&tx->stop, memory_order_acquire)) break;
                    cpu_pause();
                }
                if (atomic_load_explicit(&tx->stop, memory_order_acquire)) {
                    all_ok = false;
                    break;
                }
#ifdef NC_TESTING
                if (tx->test_before_encrypt)
                    tx->test_before_encrypt(tx->test_hook_ctx, wk->id, slot->s.counter);
#endif
                uint8_t nonce[12] = {0};
                nc_store_le64(nonce + 4, slot->s.counter);
                uint8_t *plain_ptr = slot->s.buf + slot->s.plain_offset;
                size_t out_cap = tx->slot_cap - slot->s.plain_offset;
                nc_buf out = { plain_ptr, out_cap, 0 };
                nc_status status = nc_tx_key_seal(slot->s.key_ref, wk->id, nonce,
                    (nc_span){ plain_ptr, slot->s.plain_len }, &out);
                if (status == NC_OK && out.len == slot->s.plain_len + 16u) {
                    slot->s.ok = true;
                } else {
                    nc_wipe(slot->s.buf, slot->s.wire_len);
                    slot->s.ok = false;
                    all_ok = false;
                    increment(&wk->errors);
                    record_error(tx, EIO);
                }
                increment(&wk->packets);
            }

            /* Encrypt chunks in parallel and enter kernel sendmsg() in FIFO
             * chunk order, then release send_cursor before the syscall so both
             * workers can execute kernel UDP_SEGMENT/NAT/veth TX concurrently
             * on separate cores. Slots stay owned until send completes. */
            bool got_turn = direct_wait_turn(wk, start);
            if (got_turn) {
                atomic_store_explicit(&tx->send_cursor, start + n, memory_order_release);
                if (tx->worker_count > 1) {
                    atomic_thread_fence(memory_order_seq_cst);
                    for (unsigned j = 0; j < tx->worker_count; ++j) {
                        if (j == wk->id) continue;
                        tx_worker *other = &tx->workers[j];
                        if (atomic_load_explicit(&other->waiting_turn, memory_order_relaxed) &&
                            token_write(other->wake_fd) < 0)
                            record_error(tx, errno);
                    }
                }
            }

            if (got_turn && all_ok && !direct_stopping(tx)) {
                uint32_t off = 0;
                while (off < n && !direct_stopping(tx)) {
                    tx_slot *first = &tx->slots[(start + off) & NC_TX_ENCRYPT_MASK];
                    struct iovec vectors[DIRECT_CHUNK];
                    size_t seg_len = first->s.wire_len;
                    size_t total_len = seg_len;
                    size_t count = 1;
                    vectors[0] = (struct iovec){ first->s.buf, seg_len };
                    if (atomic_load_explicit(&tx->gso_enabled, memory_order_relaxed) && seg_len > 0) {
                        while (off + count < n && count < DIRECT_CHUNK) {
                            tx_slot *next = &tx->slots[(start + off + (uint32_t)count) & NC_TX_ENCRYPT_MASK];
                            if (next->s.wire_len != seg_len ||
                                !same_endpoint(first->s.endpoint, next->s.endpoint) ||
                                seg_len > MAX_WIRE_CAP - total_len)
                                break;
                            vectors[count] = (struct iovec){ next->s.buf, seg_len };
                            total_len += seg_len;
                            ++count;
                        }
                    }
                    for (;;) {
                        if (direct_stopping(tx)) break;
                        ssize_t sent = count == 1 ? direct_send_single(tx, first) :
                            direct_send_batch(tx, first, vectors, count);
                        int saved = errno;
                        if (sent == (ssize_t)total_len) {
                            for (size_t j = 0; j < count; ++j) increment(&wk->direct_packets);
                            if (count > 1) {
                                increment(&wk->direct_gso_batches);
                                for (size_t j = 0; j < count; ++j) increment(&wk->direct_gso_segments);
                            }
                            off += (uint32_t)count;
                            break;
                        }
                        if (sent < 0 && saved == EINTR) continue;
                        if (sent < 0 && (saved == EAGAIN || saved == EWOULDBLOCK)) {
                            while (!direct_stopping(tx) && !direct_wait_writable(wk, tx)) { }
                            continue;
                        }
                        if (sent < 0 && count > 1 && gso_unsupported(saved)) {
                            atomic_store_explicit(&tx->gso_enabled, false, memory_order_relaxed);
                            increment(&wk->direct_gso_fallbacks);
                            fprintf(stderr, "warning field=tx_encrypt_udp_gso disabled=1 errno=%d\n", saved);
                            count = 1;
                            total_len = seg_len;
                            continue;
                        }
                        if (sent < 0 && network_loss(tx, saved)) {
                            for (size_t j = 0; j < count; ++j) increment(&wk->direct_icmp_errors);
                            off += (uint32_t)count;
                            break;
                        }
                        record_socket_error(tx, sent < 0 ? saved : EIO);
                        break;
                    }
                }
            }

            for (uint32_t k = 0; k < n; ++k) {
                tx_slot *slot = &tx->slots[(start + k) & NC_TX_ENCRYPT_MASK];
                atomic_store_explicit(&slot->s.state, SLOT_DONE, memory_order_release);
            }
            atomic_thread_fence(memory_order_seq_cst);
            uint64_t armed = atomic_load_explicit(&tx->armed_target, memory_order_relaxed);
            if (armed != UINT64_MAX && (uint32_t)(armed - start) < n) {
                if (atomic_compare_exchange_strong_explicit(&tx->armed_target, &armed, UINT64_MAX,
                        memory_order_acq_rel, memory_order_relaxed)) {
                    if (token_write(tx->done_fd) < 0) record_error(tx, errno);
                }
            }
        }
        if (direct_stopping(tx)) break;
        if (did_work && spin_iters) {
            bool ready = false;
            for (unsigned spin = 0; spin < spin_iters; ++spin) {
                if (atomic_load_explicit(&tx->claim, memory_order_acquire) !=
                        atomic_load_explicit(&tx->published_tail, memory_order_acquire) ||
                    direct_stopping(tx)) {
                    ready = true;
                    break;
                }
                cpu_pause();
            }
            if (ready) continue;
        }
        atomic_store_explicit(&wk->sleeping, true, memory_order_release);
        atomic_thread_fence(memory_order_seq_cst);
        if (atomic_load_explicit(&tx->claim, memory_order_acquire) !=
                atomic_load_explicit(&tx->published_tail, memory_order_acquire) ||
            direct_stopping(tx)) {
            atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
            continue;
        }
        struct pollfd p = { .fd = wk->wake_fd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, -1);
        atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
        if (r < 0) {
            if (errno == EINTR) continue;
            record_error(tx, errno);
            break;
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            record_error(tx, EIO);
            break;
        }
        if (p.revents & POLLIN) {
            if (token_drain(wk->wake_fd) < 0) {
                record_error(tx, errno);
                break;
            }
        }
    }
    worker_finished(wk);
    return NULL;
}

static int ensure_startup_sync(tx_worker *wk) {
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

static void worker_finished(tx_worker *wk) {
    nc_tx_encrypt *tx = wk->pool;
    if (wk->cpu_auto) {
        while (!atomic_load_explicit(&tx->stop, memory_order_acquire)) {
            struct pollfd p = { .fd = wk->wake_fd, .events = POLLIN, .revents = 0 };
            int r = poll(&p, 1, AUTO_WAIT_MS);
            if (r > 0 && (p.revents & POLLIN)) (void)token_drain(wk->wake_fd);
            if ((r < 0 && errno != EINTR) || (p.revents & (POLLERR | POLLHUP | POLLNVAL)))
                (void)poll(NULL, 0, AUTO_WAIT_MS);
        }
    }
    nc_thread_cpu_capture(&wk->cpu);
}

static void *encrypt_worker_fn(void *arg) {
    tx_worker *wk = (tx_worker *)arg;
    nc_tx_encrypt *tx = wk->pool;
    if (needs_startup(wk) && !worker_startup(wk)) return NULL;

    const uint32_t stride = tx->worker_count;
    const unsigned spin_iters = tx->spin_iters;
    for (;;) {
        bool did_work = false;
        for (;;) {
            if (atomic_load_explicit(&tx->stop, memory_order_acquire))
                break;
            uint32_t seq = wk->next_seq;
            tx_slot *slot = &tx->slots[seq & NC_TX_ENCRYPT_MASK];
            if (atomic_load_explicit(&slot->s.state, memory_order_acquire) != SLOT_PENDING)
                break;
            did_work = true;
#ifdef NC_TESTING
            if (tx->test_before_encrypt)
                tx->test_before_encrypt(tx->test_hook_ctx, wk->id, slot->s.counter);
#endif
            uint8_t nonce[12] = {0};
            nc_store_le64(nonce + 4, slot->s.counter);
            uint8_t *plain_ptr = slot->s.buf + slot->s.plain_offset;
            size_t out_cap = tx->slot_cap - slot->s.plain_offset;
            nc_buf out = { plain_ptr, out_cap, 0 };
            nc_status status = nc_tx_key_seal(slot->s.key_ref, wk->id, nonce,
                (nc_span){ plain_ptr, slot->s.plain_len }, &out);
            if (status == NC_OK && out.len == slot->s.plain_len + 16u) {
                slot->s.ok = true;
            } else {
                nc_wipe(slot->s.buf, slot->s.wire_len);
                slot->s.ok = false;
                increment(&wk->errors);
                record_error(tx, EIO);
            }
            increment(&wk->packets);
            atomic_store_explicit(&slot->s.state, SLOT_DONE, memory_order_release);
            wk->next_seq = seq + stride;
            atomic_thread_fence(memory_order_seq_cst);
            uint64_t expected = (uint64_t)seq;
            if (atomic_load_explicit(&tx->armed_target, memory_order_relaxed) == expected &&
                atomic_compare_exchange_strong_explicit(&tx->armed_target, &expected, UINT64_MAX,
                    memory_order_acq_rel, memory_order_relaxed)) {
                if (token_write(tx->done_fd) < 0) record_error(tx, errno);
            }
        }
        if (atomic_load_explicit(&tx->stop, memory_order_acquire))
            break;
        if (did_work && spin_iters) {
            bool ready = false;
            for (unsigned spin = 0; spin < spin_iters; ++spin) {
                if (atomic_load_explicit(&tx->slots[wk->next_seq & NC_TX_ENCRYPT_MASK].s.state,
                                         memory_order_acquire) == SLOT_PENDING ||
                    atomic_load_explicit(&tx->stop, memory_order_acquire)) {
                    ready = true;
                    break;
                }
                cpu_pause();
            }
            if (ready) continue;
        }
        atomic_store_explicit(&wk->sleeping, true, memory_order_release);
        atomic_thread_fence(memory_order_seq_cst);
        if (atomic_load_explicit(&tx->slots[wk->next_seq & NC_TX_ENCRYPT_MASK].s.state,
                                 memory_order_acquire) == SLOT_PENDING ||
            atomic_load_explicit(&tx->stop, memory_order_acquire)) {
            atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
            continue;
        }
        struct pollfd p = { .fd = wk->wake_fd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, -1);
        atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
        if (r < 0) {
            if (errno == EINTR) continue;
            record_error(tx, errno);
            break;
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            record_error(tx, EIO);
            break;
        }
        if (p.revents & POLLIN) {
            if (token_drain(wk->wake_fd) < 0) {
                record_error(tx, errno);
                break;
            }
        }
    }
    worker_finished(wk);
    return NULL;
}

static void release_remaining_slots(nc_tx_encrypt *tx) {
    while (tx->head != tx->tail) {
        tx_slot *slot = &tx->slots[tx->head & NC_TX_ENCRYPT_MASK];
        if (slot->s.wire_len) nc_wipe(slot->s.buf, slot->s.wire_len);
        nc_tx_key_release(slot->s.key_ref);
        slot->s.key_ref = NULL;
        slot->s.plain_offset = slot->s.plain_len = slot->s.wire_len = 0;
        slot->s.ok = false;
        atomic_store_explicit(&slot->s.state, SLOT_FREE, memory_order_relaxed);
        ++tx->head;
    }
    tx->head = tx->tail = 0;
}

int nc_tx_encrypt_create(unsigned workers, size_t mtu, nc_tx_encrypt **out) {
    if (!out) return failed(EINVAL);
    *out = NULL;
    if (!workers || workers > NC_TX_ENCRYPT_MAX_WORKERS || mtu < 68 || mtu > MAX_WIRE_CAP)
        return failed(EINVAL);
    size_t slot_cap = mtu + 256u;
    if (slot_cap < MIN_SLOT_CAP) slot_cap = MIN_SLOT_CAP;
    slot_cap = (slot_cap + 63u) & ~(size_t)63u;
    if (slot_cap > MAX_SLOT_CAP) slot_cap = MAX_SLOT_CAP;

    /* The shared cursors require stricter alignment than calloc guarantees. */
    nc_tx_encrypt *tx = aligned_alloc(_Alignof(nc_tx_encrypt), sizeof *tx);
    if (!tx) return failed(ENOMEM);
    memset(tx, 0, sizeof *tx);
    tx->worker_count = workers;
    tx->nice = INT8_MIN;
    tx->slot_cap = slot_cap;
    tx->done_fd = -1;
    for (unsigned i = 0; i < NC_TX_ENCRYPT_MAX_WORKERS; ++i) {
        tx->workers[i].pool = tx;
        tx->workers[i].id = i;
        tx->workers[i].wake_fd = -1;
        tx->workers[i].cpu_tid = -1;
    }

    tx->done_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (tx->done_fd < 0) goto fail;
    for (unsigned i = 0; i < workers; ++i) {
        tx->workers[i].wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (tx->workers[i].wake_fd < 0) goto fail;
    }
    /* Destroy wipes through the aligned pointer even on partial setup. */
    tx->slots_raw = ring_calloc(1, NC_TX_ENCRYPT_CAP * sizeof(tx_slot) + 64u);
    if (!tx->slots_raw) { errno = ENOMEM; goto fail; }
    tx->slots = (tx_slot *)(((uintptr_t)tx->slots_raw + 63u) & ~(uintptr_t)63u);
    tx->payload_raw = ring_calloc(1, NC_TX_ENCRYPT_CAP * slot_cap + 64u);
    if (!tx->payload_raw) { errno = ENOMEM; goto fail; }
    tx->payload = (uint8_t *)(((uintptr_t)tx->payload_raw + 63u) & ~(uintptr_t)63u);
    for (unsigned i = 0; i < NC_TX_ENCRYPT_CAP; ++i) {
        tx->slots[i].s.buf = tx->payload + (size_t)i * slot_cap;
        atomic_init(&tx->slots[i].s.state, SLOT_FREE);
    }
    atomic_init(&tx->armed_target, UINT64_MAX);
    atomic_init(&tx->stop, false);
    atomic_init(&tx->error, 0);
    atomic_init(&tx->socket_error, 0);
    atomic_init(&tx->gso_enabled, false);
    atomic_init(&tx->published_tail, 0);
    atomic_init(&tx->claim, 0);
    atomic_init(&tx->send_cursor, 0);
    tx->udp_fd = -1;
    *out = tx;
    return 0;
fail:
    {
        int saved = errno ? errno : ENOMEM;
        (void)nc_tx_encrypt_destroy(tx);
        return failed(saved);
    }
}

int nc_tx_encrypt_set_spin(nc_tx_encrypt *tx, unsigned spin_iters) {
    if (!tx || spin_iters > NC_TX_ENCRYPT_MAX_SPIN) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    tx->spin_iters = spin_iters;
    return 0;
}

int nc_tx_encrypt_set_nice(nc_tx_encrypt *tx, int nice) {
    if (!tx || nice < -20 || nice > 19) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    for (unsigned i = 0; i < tx->worker_count; ++i)
        if (ensure_startup_sync(&tx->workers[i]) < 0) return -1;
    tx->nice = (int8_t)nice;
    return 0;
}

int nc_tx_encrypt_set_cpu(nc_tx_encrypt *tx, unsigned worker_id, unsigned cpu) {
    if (!tx || worker_id >= tx->worker_count || cpu > 63u) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    tx_worker *wk = &tx->workers[worker_id];
    if (wk->cpu_auto) return failed(EINVAL);
    if (ensure_startup_sync(wk) < 0) return -1;
    wk->cpu_id = cpu;
    wk->cpu_configured = true;
    return 0;
}

int nc_tx_encrypt_enable_auto_cpu(nc_tx_encrypt *tx) {
    if (!tx) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        if (tx->workers[i].cpu_configured) return failed(EINVAL);
        if (ensure_startup_sync(&tx->workers[i]) < 0) return -1;
        tx->workers[i].cpu_auto = true;
    }
    return 0;
}

int nc_tx_encrypt_repin(nc_tx_encrypt *tx, unsigned worker_id, int cpu, const nc_cpu_mask *original) {
    if (!tx || worker_id >= tx->worker_count || !original) return failed(EINVAL);
    tx_worker *wk = &tx->workers[worker_id];
    if (!wk->running || !wk->cpu_auto || wk->cpu_tid <= 0) return failed(EINVAL);
    if (cpu < 0) return nc_cpu_affinity_restore_tid(wk->cpu_tid, original);
    return nc_cpu_affinity_set_tid(wk->cpu_tid, (unsigned)cpu);
}

int nc_tx_encrypt_set_mask(nc_tx_encrypt *tx, const nc_cpu_mask *mask) {
    if (!tx || !mask) return failed(EINVAL);
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        tx_worker *wk = &tx->workers[i];
        if (!wk->running || !wk->cpu_auto || wk->cpu_tid <= 0) return failed(EINVAL);
        if (nc_cpu_affinity_mask_tid(wk->cpu_tid, mask) < 0) return -1;
    }
    return 0;
}

static int start_workers(nc_tx_encrypt *tx, void *(*fn)(void *)) {
    tx->head = tx->tail = 0;
    atomic_store_explicit(&tx->published_tail, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->claim, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->send_cursor, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->armed_target, UINT64_MAX, memory_order_relaxed);
    atomic_store_explicit(&tx->stop, false, memory_order_relaxed);
    atomic_store_explicit(&tx->error, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->socket_error, 0, memory_order_relaxed);
    (void)token_drain(tx->done_fd);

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
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        tx_worker *wk = &tx->workers[i];
        wk->next_seq = i;
        wk->cpu_tid = -1;
        wk->startup_done = false;
        wk->startup_error = 0;
        atomic_store_explicit(&wk->sleeping, false, memory_order_relaxed);
        atomic_store_explicit(&wk->waiting_turn, false, memory_order_relaxed);
        (void)token_drain(wk->wake_fd);
        err = pthread_create(&wk->thread, &attr, fn, wk);
        if (err) {
            start_err = err;
            break;
        }
        wk->running = true;
        if (needs_startup(wk)) {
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
        (void)nc_tx_encrypt_stop(tx);
        return failed(start_err);
    }
    return 0;
}

int nc_tx_encrypt_start(nc_tx_encrypt *tx) {
    if (!tx) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    tx->direct_send = false;
    tx->udp_fd = -1;
    tx->udp_connected = false;
    tx->udp_cheap = false;
    tx->udp_endpoint = (nc_endpoint){0};
    atomic_store_explicit(&tx->gso_enabled, false, memory_order_relaxed);
    return start_workers(tx, encrypt_worker_fn);
}

int nc_tx_encrypt_start_direct(nc_tx_encrypt *tx, int udp_fd, bool connected,
        nc_endpoint endpoint, bool cheap, bool gso) {
    if (!tx || udp_fd < 0) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    tx->direct_send = true;
    tx->udp_fd = udp_fd;
    tx->udp_connected = connected;
    tx->udp_endpoint = endpoint;
    tx->udp_cheap = cheap;
    atomic_store_explicit(&tx->gso_enabled, gso, memory_order_relaxed);
    return start_workers(tx, encrypt_direct_worker_fn);
}

bool nc_tx_encrypt_direct(const nc_tx_encrypt *tx) {
    return tx && tx->direct_send;
}

int nc_tx_encrypt_socket_error(const nc_tx_encrypt *tx) {
    return tx ? atomic_load_explicit(&tx->socket_error, memory_order_acquire) : 0;
}

void nc_tx_encrypt_clear_socket_error(nc_tx_encrypt *tx) {
    if (tx) atomic_store_explicit(&tx->socket_error, 0, memory_order_release);
}

int nc_tx_encrypt_stop(nc_tx_encrypt *tx) {
    if (!tx) return 0;
    atomic_store_explicit(&tx->stop, true, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        if (tx->workers[i].running) (void)token_write(tx->workers[i].wake_fd);
    }
    int join_err = 0;
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        tx_worker *wk = &tx->workers[i];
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
    release_remaining_slots(tx);
    atomic_store_explicit(&tx->published_tail, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->claim, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->send_cursor, 0, memory_order_relaxed);
    atomic_store_explicit(&tx->armed_target, UINT64_MAX, memory_order_relaxed);
    tx->udp_fd = -1;
    (void)token_drain(tx->done_fd);
    return 0;
}

bool nc_tx_encrypt_joined(const nc_tx_encrypt *tx) {
    if (!tx) return true;
    for (unsigned i = 0; i < tx->worker_count; ++i)
        if (tx->workers[i].running) return false;
    return true;
}

int nc_tx_encrypt_destroy(nc_tx_encrypt *tx) {
    if (!tx) return 0;
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    release_remaining_slots(tx);
    if (tx->done_fd >= 0) { close(tx->done_fd); tx->done_fd = -1; }
    for (unsigned i = 0; i < NC_TX_ENCRYPT_MAX_WORKERS; ++i) {
        tx_worker *wk = &tx->workers[i];
        if (wk->wake_fd >= 0) { close(wk->wake_fd); wk->wake_fd = -1; }
        if (wk->startup_cond_ready) { (void)pthread_cond_destroy(&wk->startup_cond); wk->startup_cond_ready = false; }
        if (wk->startup_mutex_ready) { (void)pthread_mutex_destroy(&wk->startup_mutex); wk->startup_mutex_ready = false; }
    }
    if (tx->payload_raw) {
        nc_wipe(tx->payload, NC_TX_ENCRYPT_CAP * tx->slot_cap);
        free(tx->payload_raw);
    }
    if (tx->slots_raw) {
        nc_wipe(tx->slots, NC_TX_ENCRYPT_CAP * sizeof(tx_slot));
        free(tx->slots_raw);
    }
    nc_wipe(tx, sizeof *tx);
    free(tx);
    return 0;
}

size_t nc_tx_encrypt_slot_cap(const nc_tx_encrypt *tx) { return tx ? tx->slot_cap : 0; }
unsigned nc_tx_encrypt_workers(const nc_tx_encrypt *tx) { return tx ? tx->worker_count : 0; }
unsigned nc_tx_encrypt_spin(const nc_tx_encrypt *tx) { return tx ? tx->spin_iters : 0; }
uint32_t nc_tx_encrypt_in_flight(const nc_tx_encrypt *tx) { return tx ? (uint32_t)(tx->tail - tx->head) : 0; }
bool nc_tx_encrypt_full(const nc_tx_encrypt *tx) { return tx && (uint32_t)(tx->tail - tx->head) >= NC_TX_ENCRYPT_CAP; }

bool nc_tx_encrypt_head_ready(const nc_tx_encrypt *tx) {
    if (!tx || tx->head == tx->tail) return false;
    return atomic_load_explicit(&tx->slots[tx->head & NC_TX_ENCRYPT_MASK].s.state,
                                memory_order_acquire) == SLOT_DONE;
}

uint8_t *nc_tx_encrypt_slot_buf(nc_tx_encrypt *tx, size_t *cap_out) {
    if (cap_out) *cap_out = 0;
    if (!tx) { errno = EINVAL; return NULL; }
    int err = atomic_load_explicit(&tx->error, memory_order_acquire);
    if (err) { errno = err; return NULL; }
    if ((uint32_t)(tx->tail - tx->head) >= NC_TX_ENCRYPT_CAP) { errno = EAGAIN; return NULL; }
    if (cap_out) *cap_out = tx->slot_cap;
    return tx->slots[tx->tail & NC_TX_ENCRYPT_MASK].s.buf;
}

int nc_tx_encrypt_commit_nowake(nc_tx_encrypt *tx, const nc_tx_prepared *prep) {
    if (!tx || !prep || !prep->key_ref || prep->plain_offset < 16u ||
        prep->wire_len != prep->plain_offset + prep->plain_len + 16u ||
        prep->wire_len > tx->slot_cap)
        return failed(EINVAL);
    int err = atomic_load_explicit(&tx->error, memory_order_acquire);
    if (err) return failed(err);
    if ((uint32_t)(tx->tail - tx->head) >= NC_TX_ENCRYPT_CAP) return failed(EAGAIN);

    uint32_t seq = tx->tail;
    tx_slot *slot = &tx->slots[seq & NC_TX_ENCRYPT_MASK];
    slot->s.key_ref = prep->key_ref;
    slot->s.counter = prep->counter;
    slot->s.plain_offset = prep->plain_offset;
    slot->s.plain_len = prep->plain_len;
    slot->s.wire_len = prep->wire_len;
    slot->s.endpoint = prep->endpoint;
    slot->s.ok = false;

    tx->tail = seq + 1u;
    increment(&tx->offloaded);
    atomic_store_explicit(&slot->s.state, SLOT_PENDING, memory_order_release);
    atomic_store_explicit(&tx->published_tail, tx->tail, memory_order_release);
    return 0;
}

int nc_tx_encrypt_wake(nc_tx_encrypt *tx) {
    if (!tx) return failed(EINVAL);
    atomic_thread_fence(memory_order_seq_cst);
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        tx_worker *wk = &tx->workers[i];
        if (atomic_load_explicit(&wk->sleeping, memory_order_relaxed)) {
            if (atomic_exchange_explicit(&wk->sleeping, false, memory_order_acq_rel)) {
                if (token_write(wk->wake_fd) < 0) {
                    record_error(tx, errno);
                    return -1;
                }
            }
        }
    }
    return 0;
}

int nc_tx_encrypt_commit(nc_tx_encrypt *tx, const nc_tx_prepared *prep) {
    int rc = nc_tx_encrypt_commit_nowake(tx, prep);
    if (rc < 0) return rc;
    return nc_tx_encrypt_wake(tx);
}

bool nc_tx_encrypt_peek_done(const nc_tx_encrypt *tx, nc_tx_encrypt_done *out) {
    if (!tx || !out || tx->head == tx->tail) return false;
    const tx_slot *slot = &tx->slots[tx->head & NC_TX_ENCRYPT_MASK];
    if (atomic_load_explicit(&slot->s.state, memory_order_acquire) != SLOT_DONE)
        return false;
    *out = (nc_tx_encrypt_done){
        .wire = slot->s.ok ? slot->s.buf : NULL,
        .wire_len = slot->s.ok ? slot->s.wire_len : 0,
        .counter = slot->s.counter,
        .endpoint = slot->s.endpoint,
        .ok = slot->s.ok
    };
    return true;
}

void nc_tx_encrypt_consume_head(nc_tx_encrypt *tx) {
    if (!tx || tx->head == tx->tail) return;
    tx_slot *slot = &tx->slots[tx->head & NC_TX_ENCRYPT_MASK];
    nc_tx_key_release(slot->s.key_ref);
    slot->s.key_ref = NULL;
    slot->s.plain_offset = slot->s.plain_len = slot->s.wire_len = 0;
    slot->s.ok = false;
    atomic_store_explicit(&slot->s.state, SLOT_FREE, memory_order_release);
    ++tx->head;
}

int nc_tx_encrypt_done_fd(const nc_tx_encrypt *tx) { return tx ? tx->done_fd : -1; }

bool nc_tx_encrypt_arm(nc_tx_encrypt *tx) {
    if (!tx || tx->head == tx->tail) return false;
    atomic_store_explicit(&tx->armed_target, (uint64_t)tx->head, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&tx->slots[tx->head & NC_TX_ENCRYPT_MASK].s.state,
                             memory_order_acquire) == SLOT_DONE ||
        atomic_load_explicit(&tx->error, memory_order_acquire) != 0 ||
        atomic_load_explicit(&tx->socket_error, memory_order_acquire) != 0) {
        atomic_store_explicit(&tx->armed_target, UINT64_MAX, memory_order_relaxed);
        return true;
    }
    return false;
}

void nc_tx_encrypt_disarm(nc_tx_encrypt *tx) {
    if (!tx) return;
    atomic_store_explicit(&tx->armed_target, UINT64_MAX, memory_order_relaxed);
}

int nc_tx_encrypt_acknowledge(nc_tx_encrypt *tx) {
    if (!tx) return failed(EINVAL);
    return token_drain(tx->done_fd);
}

int nc_tx_encrypt_error(const nc_tx_encrypt *tx) {
    return tx ? atomic_load_explicit(&tx->error, memory_order_acquire) : 0;
}

int nc_tx_encrypt_wait_head(nc_tx_encrypt *tx) {
    if (!tx) return failed(EINVAL);
    if (tx->head == tx->tail) return 0;
    for (;;) {
        if (atomic_load_explicit(&tx->slots[tx->head & NC_TX_ENCRYPT_MASK].s.state,
                                 memory_order_acquire) == SLOT_DONE) {
            atomic_store_explicit(&tx->armed_target, UINT64_MAX, memory_order_relaxed);
            return 0;
        }
        int err = atomic_load_explicit(&tx->error, memory_order_acquire);
        if (!err) err = atomic_load_explicit(&tx->socket_error, memory_order_acquire);
        if (err) {
            atomic_store_explicit(&tx->armed_target, UINT64_MAX, memory_order_relaxed);
            return failed(err);
        }
        if (nc_tx_encrypt_arm(tx)) continue;
        struct pollfd p = { .fd = tx->done_fd, .events = POLLIN, .revents = 0 };
        int r = poll(&p, 1, -1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return failed(errno);
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return failed(EIO);
        if (p.revents & POLLIN) {
            if (token_drain(tx->done_fd) < 0) return failed(errno);
        }
    }
}

int nc_tx_encrypt_flush_drop(nc_tx_encrypt *tx) {
    if (!tx) return 0;
    if (nc_tx_encrypt_joined(tx)) {
        release_remaining_slots(tx);
        return 0;
    }
    while (tx->head != tx->tail) {
        if (nc_tx_encrypt_wait_head(tx) < 0) return -1;
        nc_tx_encrypt_consume_head(tx);
    }
    return 0;
}

void nc_tx_encrypt_count_inline_small(nc_tx_encrypt *tx) { if (tx) increment(&tx->inline_small); }

int nc_tx_encrypt_statistics(const nc_tx_encrypt *tx, nc_tx_encrypt_stats *out) {
    if (!tx || !out) return failed(EINVAL);
    if (!nc_tx_encrypt_joined(tx)) return failed(EBUSY);
    memset(out, 0, sizeof *out);
    out->offloaded = tx->offloaded;
    out->inline_small = tx->inline_small;
    out->direct_send = tx->direct_send;
    out->direct_gso_enabled = atomic_load_explicit(&tx->gso_enabled, memory_order_relaxed);
    for (unsigned i = 0; i < tx->worker_count; ++i) {
        out->worker_packets[i] = tx->workers[i].packets;
        out->errors += tx->workers[i].errors;
        out->direct_packets += tx->workers[i].direct_packets;
        out->direct_gso_batches += tx->workers[i].direct_gso_batches;
        out->direct_gso_segments += tx->workers[i].direct_gso_segments;
        out->direct_gso_fallbacks += tx->workers[i].direct_gso_fallbacks;
        out->direct_icmp_errors += tx->workers[i].direct_icmp_errors;
        out->direct_poll_waits += tx->workers[i].direct_poll_waits;
        out->direct_turn_waits += tx->workers[i].direct_turn_waits;
        out->cpu[i] = tx->workers[i].cpu;
    }
    return 0;
}

#ifdef NC_TESTING
bool nc_tx_encrypt_test_stopping(const nc_tx_encrypt *tx) {
    return atomic_load_explicit(&tx->stop, memory_order_acquire);
}

void nc_tx_encrypt_test_set_hook(nc_tx_encrypt *tx,
    void (*before_encrypt)(void *ctx, unsigned worker_id, uint64_t counter), void *ctx) {
    if (!tx) return;
    tx->test_before_encrypt = before_encrypt;
    tx->test_hook_ctx = ctx;
}
#endif
