#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { MTU = 256, SWAP_CAP = 320, SETUP_EXIT = 2 };

static int fail(const char *what) {
    fprintf(stderr, "FAIL tun_writer_wave2_%s errno=%d\n", what, errno);
    return 1;
}
static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) < 0) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t now = now_ms();
        if (now < 0 || now >= deadline) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = {fd, events, 0};
        int n = poll(&p, 1, (int)(deadline - now));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = ETIMEDOUT; return -1; }
        if (p.revents & events) return 0;
        errno = EIO;
        return -1;
    }
}
static int make_pair(int fds[2], int buf) {
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) < 0) return -1;
    (void)setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
    (void)setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
    return 0;
}
static void fill_pattern(uint8_t *buf, unsigned id, size_t len) {
    for (size_t i = 0; i < len; ++i) buf[i] = (uint8_t)(id * 17u + i * 7u);
    buf[0] = 0x55; buf[1] = (uint8_t)id; buf[2] = (uint8_t)(id >> 8);
}

static int test_capacity_and_kick_coalesce(unsigned cap, unsigned resume) {
    int fds[2];
    if (make_pair(fds, 512 * 1024) < 0) return SETUP_EXIT;
    nc_tun_writer *w = NULL;
    if (nc_tun_writer_create(MTU, &w) < 0) return fail("create");
    if (nc_tun_writer_set_capacity(w, 0) != -1 || errno != EINVAL) return fail("cap_zero");
    if (nc_tun_writer_set_capacity(w, 96) != -1 || errno != EINVAL) return fail("cap_96");
    if (nc_tun_writer_set_capacity(w, 512) != -1 || errno != EINVAL) return fail("cap_512");
    if (nc_tun_writer_set_capacity(w, cap) < 0) return fail("set_cap");
    if (nc_tun_writer_set_kick_coalesce(w, true) < 0) return fail("set_kick_coalesce");
    if (nc_tun_writer_set_resume(w, resume) < 0) return fail("set_resume");
    if (nc_tun_writer_start(w, fds[0]) < 0) return fail("start");
    if (nc_tun_writer_set_capacity(w, 64) != -1 || errno != EBUSY) return fail("cap_live");
    if (nc_tun_writer_set_kick_coalesce(w, false) != -1 || errno != EBUSY) return fail("kc_live");

    /* Send 3 full rings (crossing cap wraparound) in bursts with pauses so
     * kick_coalesce exercises both awake-suppress and idle-sleep wakeups. */
    unsigned total = cap * 3u;
    uint8_t pkt[MTU], got[MTU + 1], expected[MTU];
    unsigned rx = 0;
    int64_t end = now_ms() + 4000;
    for (unsigned i = 0; i < total; ++i) {
        size_t len = 32u + (i * 29u) % (MTU - 32u);
        fill_pattern(pkt, i, len);
        while (nc_tun_writer_enqueue(w, pkt, len) < 0) {
            if (errno != EAGAIN) return fail("enq");
            if (nc_tun_writer_kick(w) < 0) return fail("kick_full");
            while (rx < i) {
                ssize_t n = recv(fds[1], got, sizeof got, 0);
                if (n < 0) break;
                size_t elen = 32u + (rx * 29u) % (MTU - 32u);
                fill_pattern(expected, rx, elen);
                if (n != (ssize_t)elen || memcmp(got, expected, elen)) return fail("verify_mid");
                ++rx;
            }
            if (wait_fd(nc_tun_writer_ready_fd(w), POLLIN, end) < 0 ||
                nc_tun_writer_acknowledge(w) < 0) return fail("wait_ready");
        }
        if ((i & 7u) == 7u || i + 1u == total) {
            if (nc_tun_writer_kick(w) < 0) return fail("kick");
        }
        if ((i % 64u) == 63u) {
            /* Drain and let worker reach idle_sleep=1 to verify wakeup reliability. */
            while (rx <= i) {
                ssize_t n = recv(fds[1], got, sizeof got, 0);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        if (wait_fd(fds[1], POLLIN, end) < 0) return fail("wait_idle_drain");
                        continue;
                    }
                    return fail("recv_idle");
                }
                size_t elen = 32u + (rx * 29u) % (MTU - 32u);
                fill_pattern(expected, rx, elen);
                if (n != (ssize_t)elen || memcmp(got, expected, elen)) return fail("verify_idle");
                ++rx;
            }
            usleep(1000);
        }
    }
    while (rx < total) {
        ssize_t n = recv(fds[1], got, sizeof got, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (wait_fd(fds[1], POLLIN, end) < 0) return fail("wait_tail");
                continue;
            }
            return fail("recv_tail");
        }
        size_t elen = 32u + (rx * 29u) % (MTU - 32u);
        fill_pattern(expected, rx, elen);
        if (n != (ssize_t)elen || memcmp(got, expected, elen)) return fail("verify_tail");
        ++rx;
    }
    if (nc_tun_writer_stop(w) < 0) return fail("stop");
    nc_tun_writer_stats st = {0};
    if (nc_tun_writer_statistics(w, &st) < 0 || st.delivered != total || st.failed != 0)
        return fail("stats");
    if (nc_tun_writer_destroy(w) < 0) return fail("destroy");
    close(fds[0]); close(fds[1]);
    return 0;
}

static int test_swap_mode(unsigned cap) {
    int fds[2];
    if (make_pair(fds, 512 * 1024) < 0) return SETUP_EXIT;
    nc_tun_writer *w = NULL;
    if (nc_tun_writer_create(MTU, &w) < 0) return fail("swap_create");
    if (nc_tun_writer_set_capacity(w, cap) < 0) return fail("swap_cap");
    if (nc_tun_writer_set_swap_cap(w, MTU - 1) != -1 || errno != EINVAL) return fail("swap_small");
    if (nc_tun_writer_set_swap_cap(w, SWAP_CAP) < 0) return fail("swap_set");
    if (nc_tun_writer_swap_cap(w) != SWAP_CAP) return fail("swap_get");
    if (nc_tun_writer_set_kick_coalesce(w, true) < 0) return fail("swap_kc");
    if (nc_tun_writer_start(w, fds[0]) < 0) return fail("swap_start");

    uint8_t *holder = calloc(1, NC_TUN_WRITER_SWAP_HEADROOM + SWAP_CAP);
    if (!holder) return SETUP_EXIT;
    unsigned total = cap * 2u + 37u;
    unsigned rx = 0;
    uint8_t got[MTU + 1], expected[MTU];
    int64_t end = now_ms() + 4000;
    for (unsigned i = 0; i < total; ++i) {
        size_t len = 40u + (i * 19u) % (MTU - 40u);
        uint16_t off = (i % 3u == 0u) ? 32u : (uint16_t)NC_TUN_WRITER_SWAP_HEADROOM;
        fill_pattern(holder + off, i, len);
        uint8_t *before = holder;
        int rc = (off != NC_TUN_WRITER_SWAP_HEADROOM)
            ? ((i & 1u) ? nc_tun_writer_try_enqueue_swap_at(w, &holder, off, len)
                        : nc_tun_writer_enqueue_swap_at(w, &holder, off, len))
            : ((i & 1u) ? nc_tun_writer_try_enqueue_swap(w, &holder, len)
                        : nc_tun_writer_enqueue_swap(w, &holder, len));
        while (rc < 0) {
            if (errno != EAGAIN || holder != before) return fail("swap_enq_err");
            if (nc_tun_writer_kick(w) < 0) return fail("swap_kick_full");
            while (rx < i) {
                ssize_t n = recv(fds[1], got, sizeof got, 0);
                if (n < 0) break;
                size_t elen = 40u + (rx * 19u) % (MTU - 40u);
                fill_pattern(expected, rx, elen);
                if (n != (ssize_t)elen || memcmp(got, expected, elen)) return fail("swap_verify_mid");
                ++rx;
            }
            rc = nc_tun_writer_enqueue_swap_at(w, &holder, off, len);
            if (rc < 0 && errno == EAGAIN) {
                if (wait_fd(nc_tun_writer_ready_fd(w), POLLIN, end) < 0 ||
                    nc_tun_writer_acknowledge(w) < 0) return fail("swap_wait_ready");
                rc = nc_tun_writer_enqueue_swap_at(w, &holder, off, len);
            }
        }
        if (!holder || holder == before) return fail("swap_ptr_unchanged");
        /* Returned buffer from writer must have zeroed payload region (wiped after delivery). */
        for (size_t k = NC_TUN_WRITER_SWAP_HEADROOM; k < NC_TUN_WRITER_SWAP_HEADROOM + MTU; ++k) {
            if (holder[k] != 0) return fail("swap_returned_unwiped");
        }
        if ((i & 15u) == 15u || i + 1u == total) {
            if (nc_tun_writer_kick(w) < 0) return fail("swap_kick");
        }
    }
    while (rx < total) {
        ssize_t n = recv(fds[1], got, sizeof got, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (wait_fd(fds[1], POLLIN, end) < 0) return fail("swap_wait_tail");
                continue;
            }
            return fail("swap_recv_tail");
        }
        size_t elen = 40u + (rx * 19u) % (MTU - 40u);
        fill_pattern(expected, rx, elen);
        if (n != (ssize_t)elen || memcmp(got, expected, elen)) return fail("swap_verify_tail");
        ++rx;
    }
    if (nc_tun_writer_stop(w) < 0) return fail("swap_stop");
    nc_tun_writer_stats st = {0};
    if (nc_tun_writer_statistics(w, &st) < 0 || st.delivered != total || st.failed != 0)
        return fail("swap_stats");
    if (nc_tun_writer_destroy(w) < 0) return fail("swap_destroy");
    free(holder);
    close(fds[0]); close(fds[1]);
    return 0;
}

int main(void) {
    sigset_t set, old;
    sigemptyset(&set); sigaddset(&set, SIGTERM); sigaddset(&set, SIGINT);
    if (pthread_sigmask(SIG_BLOCK, &set, &old) != 0) return SETUP_EXIT;
    alarm(15);
    const unsigned caps[] = {64, 128, 256};
    const unsigned resumes[] = {1, 8, 32};
    for (unsigned c = 0; c < 3; ++c) {
        for (unsigned r = 0; r < 3; ++r) {
            int rc = test_capacity_and_kick_coalesce(caps[c], resumes[r]);
            if (rc) return rc;
        }
        int rc = test_swap_mode(caps[c]);
        if (rc) return rc;
    }
    (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
    alarm(0);
    printf("PASS tun_writer_wave2 capacity64_128_256 kick_coalesce_resume1_8_32 swap_wiped\n");
    return 0;
}
