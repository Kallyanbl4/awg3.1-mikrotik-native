#include "support.h"
#include "fixtures.h"
#include "../src/codec/cps_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *skipped_reason;
void nc_test_skip(const char *reason) { skipped_reason=reason; }
const char *nc_test_skip_reason(void) { return skipped_reason; }

_Noreturn void nc_test_fail(const char *file, int line) {
    fprintf(stderr, "assertion failed at %s:%d\n", file, line);
    abort();
}

static unsigned hex_digit(char c) {
    if (c >= '0' && c <= '9') return (unsigned)(c - '0');
    if (c >= 'a' && c <= 'f') return (unsigned)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (unsigned)(c - 'A') + 10;
    NC_ASSERT(0);
    return 0;
}

void nc_test_hex(const char *hex, uint8_t *out, size_t len) {
    NC_ASSERT(hex && (out || !len) && len <= SIZE_MAX / 2);
    NC_ASSERT(strlen(hex) == len * 2);
    for (size_t i = 0; i < len; ++i)
        out[i] = (uint8_t)((hex_digit(hex[2 * i]) << 4) | hex_digit(hex[2 * i + 1]));
}

void nc_test_settings(nc_settings *out) {
    NC_ASSERT(out);
    memset(out, 0, sizeof *out);
    out->sk[0] = 1;
    memcpy(out->server_pk, nc_fixture_x25519_rfc7748_expected_public_b.data, 32);
    out->addresses[0] = (nc_cidr){4, {10,10,31,3}, 32};
    out->allowed[0] = (nc_cidr){4, {10,10,31,1}, 32};
    out->address_count = out->allowed_count = 1;
    out->endpoint = (nc_endpoint){{127,0,0,1}, 51820};
    out->mtu = 1280;
    for (size_t i = 0; i < 4; ++i) out->h[i] = (nc_range){i + 1, i + 1};
}

typedef union { max_align_t alignment; size_t size; } parser_allocation;
static size_t parser_fault, parser_calls, parser_live;
void nc_test_parser_fault(size_t nth) { parser_fault = nth; parser_calls = 0; }
size_t nc_test_parser_live(void) { return parser_live; }
void *nc_test_parser_malloc(size_t size) {
    if (++parser_calls == parser_fault) return NULL;
    NC_ASSERT(size <= SIZE_MAX-sizeof(parser_allocation));
    parser_allocation *p = malloc(sizeof *p+size);
    if (!p) return NULL;
    p->size = size; ++parser_live;
    /* Nonzero bytes make missing plaintext wipes deterministic. */
    memset(p+1,0xa5,size);
    return p+1;
}
void *nc_test_parser_calloc(size_t count, size_t size) {
    NC_ASSERT(!count || size <= SIZE_MAX/count);
    void *p = nc_test_parser_malloc(count*size);
    if (p) memset(p,0,count*size);
    return p;
}
void nc_test_parser_free(void *p) {
    if (!p) return;
    parser_allocation *allocation = (parser_allocation *)p-1;
    for (size_t i = 0; i < allocation->size; ++i) NC_ASSERT(((uint8_t *)p)[i] == 0);
    NC_ASSERT(parser_live); --parser_live;
    free(allocation);
}

nc_span nc_test_cps_literals(const nc_cps *p) {
    return p ? (nc_span){(const uint8_t *)(p->nodes+p->count),p->literals} : (nc_span){0};
}
