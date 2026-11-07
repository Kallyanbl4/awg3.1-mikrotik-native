#include "nc/base.h"
#include <string.h>

bool nc_add_size(size_t a, size_t b, size_t *out) {
    if (!out || a > SIZE_MAX - b) return false;
    *out = a + b;
    return true;
}

nc_status nc_buf_append(nc_buf *out, nc_span in) {
    if (!out) return NC_INVALID;
    if ((!in.data && in.len) || (!out->data && out->cap)) {
        out->len = 0;
        return NC_INVALID;
    }
    size_t end;
    if (out->len > out->cap || !nc_add_size(out->len, in.len, &end) || end > out->cap) {
        out->len = 0;
        return NC_LIMIT;
    }
    if (in.len) memmove(out->data + out->len, in.data, in.len);
    out->len = end;
    return NC_OK;
}

uint32_t nc_load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

uint64_t nc_load_le64(const uint8_t *p) {
    return (uint64_t)nc_load_le32(p) | (uint64_t)nc_load_le32(p + 4) << 32;
}

void nc_store_le32(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

void nc_store_le64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}
