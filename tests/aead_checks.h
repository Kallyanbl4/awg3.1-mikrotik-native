#ifndef NC_TEST_AEAD_CHECKS_H
#define NC_TEST_AEAD_CHECKS_H

#include "nc/crypto.h"
#include "support.h"
#include <limits.h>
#include <string.h>

typedef nc_status (*nc_test_packet_op)(void *, const uint8_t *, nc_span, nc_span, nc_buf *);
typedef struct { void *ctx; nc_test_packet_op seal, open; } nc_test_packet_ops;
typedef struct { nc_span key, nonce, aad, plain, wire; } nc_test_packet_vector;

static void bytes_are(const uint8_t *p, size_t n, uint8_t value) {
    for (size_t i = 0; i < n; ++i) NC_ASSERT(p[i] == value);
}

static void packet_kat(nc_test_packet_ops ops, nc_test_packet_vector v) {
    uint8_t buf[256];
    NC_ASSERT(v.wire.len == v.plain.len + 16 && v.wire.len < sizeof buf - 2);
    for (unsigned inplace = 0; inplace < 2; ++inplace) {
        memset(buf, 0xa5, sizeof buf);
        if (inplace && v.plain.len) memcpy(buf + 1, v.plain.data, v.plain.len);
        nc_span input = inplace ? (nc_span){buf + 1, v.plain.len} : v.plain;
        nc_buf out = {buf + 1, v.wire.len, SIZE_MAX};
        NC_ASSERT(ops.seal(ops.ctx, v.nonce.data, v.aad, input, &out) == NC_OK);
        NC_ASSERT(out.len == v.wire.len && !memcmp(out.data, v.wire.data, out.len));
        NC_ASSERT(buf[0] == 0xa5 && buf[v.wire.len + 1] == 0xa5);
        memset(buf, 0xa5, sizeof buf);
        if (inplace) memcpy(buf + 1, v.wire.data, v.wire.len);
        input = inplace ? (nc_span){buf + 1, v.wire.len} : v.wire;
        out = (nc_buf){buf + 1, v.plain.len, SIZE_MAX};
        NC_ASSERT(ops.open(ops.ctx, v.nonce.data, v.aad, input, &out) == NC_OK);
        NC_ASSERT(out.len == v.plain.len && (!out.len || !memcmp(out.data, v.plain.data, out.len)));
        NC_ASSERT(buf[0] == 0xa5);
        NC_ASSERT(buf[v.plain.len + 1] == (inplace ? v.wire.data[v.plain.len] : 0xa5));
    }
    if (!v.plain.len) {
        nc_buf out = {NULL, 0, 99};
        NC_ASSERT(ops.open(ops.ctx, v.nonce.data, v.aad, v.wire, &out) == NC_OK && !out.len);
    }
}

/* Each corruption must authenticate unsuccessfully even when decrypt update
 * already wrote nonempty plaintext; next valid packet uses the same owner. */
static void packet_bad_auth(nc_test_packet_ops ops, nc_test_packet_vector v) {
    uint8_t wire[256], aad[32], nonce[24], buf[256];
    NC_ASSERT(v.aad.len <= sizeof aad && v.nonce.len <= sizeof nonce);
    for (unsigned mutation = 0; mutation < 4; ++mutation) {
        if (mutation == 0 && !v.aad.len) continue;
        if (mutation == 2 && !v.plain.len) continue;
        memcpy(wire, v.wire.data, v.wire.len);
        if (v.aad.len) memcpy(aad, v.aad.data, v.aad.len);
        memcpy(nonce, v.nonce.data, v.nonce.len);
        if (mutation == 0) aad[0] ^= 1;
        if (mutation == 1) nonce[v.nonce.len - 1] ^= 1;
        if (mutation == 2) wire[0] ^= 1;
        if (mutation == 3) wire[v.wire.len - 1] ^= 1;
        for (unsigned inplace = 0; inplace < 2; ++inplace) {
            memset(buf, 0xa5, sizeof buf);
            if (inplace) memcpy(buf + 1, wire, v.wire.len);
            nc_span input = {inplace ? buf + 1 : wire, v.wire.len};
            nc_buf out = {buf + 1, v.plain.len + 1, 99};
            NC_ASSERT(ops.open(ops.ctx, nonce, (nc_span){aad, v.aad.len}, input, &out) == NC_AUTH);
            NC_ASSERT(out.len == 0);
            bytes_are(buf + 1, v.plain.len, 0);
            NC_ASSERT(buf[0] == 0xa5);
            NC_ASSERT(buf[v.plain.len + 1] == (inplace ? wire[v.plain.len] : 0xa5));
            NC_ASSERT(ops.open(ops.ctx, v.nonce.data, v.aad, v.wire, &out) == NC_OK);
            NC_ASSERT(out.len == v.plain.len && (!out.len || !memcmp(buf + 1, v.plain.data, out.len)));
        }
    }
}

static void packet_limits(nc_test_packet_ops ops, nc_test_packet_vector v) {
    uint8_t buf[256];
    const nc_test_packet_op functions[] = {ops.seal, ops.open};
    for (size_t f = 0; f < 2; ++f) {
        size_t needed = f ? v.plain.len : v.wire.len;
        nc_span input = f ? v.wire : v.plain;
        const size_t caps[] = {0, needed - 1, needed};
        for (size_t i = 0; i < 3; ++i) {
            memset(buf, 0xa5, sizeof buf);
            nc_buf out = {buf + 1, caps[i], 99};
            NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, input, &out) == (i == 2 ? NC_OK : NC_LIMIT));
            NC_ASSERT(out.len == (i == 2 ? needed : 0));
            if (i != 2) bytes_are(buf, sizeof buf, 0xa5);
        }
        nc_buf out = {buf + 1, sizeof buf - 2, 99};
        memset(buf, 0xa5, sizeof buf);
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, (nc_span){buf, (size_t)INT_MAX + 1}, input, &out) == NC_LIMIT);
        NC_ASSERT(!out.len);
        bytes_are(buf, sizeof buf, 0xa5);
        const size_t huge[] = {(size_t)INT_MAX + 17, SIZE_MAX - 15, SIZE_MAX};
        for (size_t i = 0; i < 3; ++i) {
            out.len = 99;
            NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, (nc_span){input.data, huge[i]}, &out) == NC_LIMIT);
            NC_ASSERT(!out.len);
            bytes_are(buf, sizeof buf, 0xa5);
        }
        NC_ASSERT(functions[f](ops.ctx, NULL, v.aad, input, &out) == NC_INVALID);
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, (nc_span){NULL, 1}, input, &out) == NC_INVALID);
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, (nc_span){NULL, 1}, &out) == NC_INVALID);
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, input, NULL) == NC_INVALID);
        out = (nc_buf){(uint8_t *)(UINTPTR_MAX - 1), 256, 99};
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, input, &out) == NC_LIMIT && !out.len);
        out = (nc_buf){NULL, 1, 99};
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, input, &out) == NC_INVALID && !out.len);
    }
    for (size_t len = 0; len < 16; ++len) {
        memset(buf, 0xa5, sizeof buf);
        nc_buf out = {buf, sizeof buf, 99};
        NC_ASSERT(ops.open(ops.ctx, v.nonce.data, v.aad, (nc_span){v.wire.data, len}, &out) == NC_INVALID);
        NC_ASSERT(!out.len);
        bytes_are(buf, sizeof buf, 0xa5);
    }
}

static void packet_overlap(nc_test_packet_ops ops, nc_test_packet_vector v) {
    uint8_t buf[512];
    const nc_test_packet_op functions[] = {ops.seal, ops.open};
    for (size_t f = 0; f < 2; ++f) {
        nc_span input = f ? v.wire : v.plain;
        size_t needed = f ? v.plain.len : v.wire.len;
        const size_t shifts[] = {1, (input.len < needed ? input.len : needed) - 1};
        for (size_t i = 0; i < 2; ++i) {
            for (unsigned reverse = 0; reverse < 2; ++reverse) {
                memset(buf, 0xa5, sizeof buf);
                uint8_t *src = buf + 128 + (reverse ? shifts[i] : 0);
                uint8_t *dst = buf + 128 + (reverse ? 0 : shifts[i]);
                nc_buf out = {dst, needed, 99};
                NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, (nc_span){src, input.len}, &out) == NC_INVALID);
                NC_ASSERT(!out.len);
                bytes_are(buf, sizeof buf, 0xa5);
            }
        }
        /* Adjacent spans are disjoint, not a partial overlap. */
        memcpy(buf, input.data, input.len);
        nc_buf out = {buf + input.len, needed, 99};
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, v.aad, (nc_span){buf, input.len}, &out) == NC_OK);
        nc_span expected = f ? v.plain : v.wire;
        NC_ASSERT(out.len == expected.len && !memcmp(out.data, expected.data, out.len));
        memset(buf, 0xa5, sizeof buf);
        out = (nc_buf){buf + 64, needed, 99};
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, (nc_span){buf + 63, 2}, input, &out) == NC_INVALID);
        NC_ASSERT(!out.len);
        NC_ASSERT(functions[f](ops.ctx, buf + 63, v.aad, input, &out) == NC_INVALID);
        bytes_are(buf, sizeof buf, 0xa5);
        /* Unused capacity is not the written range. AAD may sit just after it. */
        memcpy(buf + 64 + needed, v.aad.data, v.aad.len);
        out = (nc_buf){buf + 64, sizeof buf - 64, 99};
        NC_ASSERT(functions[f](ops.ctx, v.nonce.data, (nc_span){buf + 64 + needed, v.aad.len}, input, &out) == NC_OK);
        expected = f ? v.plain : v.wire;
        NC_ASSERT(out.len == expected.len && !memcmp(out.data, expected.data, out.len));
    }
}

#endif
