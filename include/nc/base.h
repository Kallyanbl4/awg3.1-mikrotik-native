#ifndef NC_BASE_H
#define NC_BASE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    NC_OK, NC_DROP, NC_AGAIN, NC_EMPTY, NC_INVALID, NC_AUTH,
    NC_REPLAY, NC_LIMIT, NC_SYS, NC_NOMEM, NC_CRYPTO
} nc_status;
typedef struct { const uint8_t *data; size_t len; } nc_span;
typedef struct { uint8_t *data; size_t cap, len; } nc_buf;
typedef struct { uint32_t lo, hi; } nc_range;
typedef struct { uint64_t mono_ms, unix_sec; uint32_t unix_nsec; } nc_time;
typedef struct { uint8_t ipv4[4]; uint16_t port; } nc_endpoint;
typedef struct { uint8_t family, addr[16]; } nc_ipaddr;
typedef struct { uint8_t family, addr[16], prefix; } nc_cidr;
typedef enum { NC_INIT = 1, NC_RESPONSE, NC_COOKIE, NC_TRANSPORT } nc_kind;

bool nc_add_size(size_t a, size_t b, size_t *out);
/* On failure len is zero; existing bytes are never modified. Overlap is allowed. */
nc_status nc_buf_append(nc_buf *out, nc_span in);
uint32_t nc_load_le32(const uint8_t *p);
uint64_t nc_load_le64(const uint8_t *p);
void nc_store_le32(uint8_t *p, uint32_t v);
void nc_store_le64(uint8_t *p, uint64_t v);

#endif
