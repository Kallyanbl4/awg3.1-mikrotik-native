#include "nc/base.h"
#include "support.h"
#include <string.h>

static void test_size_overflow(void) {
    size_t n = 17;
    NC_ASSERT(!nc_add_size(SIZE_MAX, 1, &n));
    NC_ASSERT(n == 17);
    NC_ASSERT(nc_add_size(SIZE_MAX - 1, 1, &n) && n == SIZE_MAX);
    NC_ASSERT(nc_add_size(0, 0, &n) && n == 0);
    uint8_t b[1] = {0xa5};
    const uint8_t two[2] = {1, 2};
    nc_buf out = {b, sizeof b, 0};
    NC_ASSERT(nc_buf_append(&out, (nc_span){two, 2}) == NC_LIMIT);
    NC_ASSERT(out.len == 0 && b[0] == 0xa5);
}

static void test_append(void) {
    uint8_t b[4] = {0xa5, 0xa5, 0xa5, 0xa5};
    const uint8_t two[2] = {1, 2};
    nc_buf out = {b, sizeof b, 0};
    NC_ASSERT(nc_buf_append(&out, (nc_span){NULL, 0}) == NC_OK);
    NC_ASSERT(nc_buf_append(&out, (nc_span){two, 2}) == NC_OK);
    NC_ASSERT(out.len == 2 && b[0] == 1 && b[1] == 2 && b[2] == 0xa5);
    NC_ASSERT(nc_buf_append(&out, (nc_span){b, 2}) == NC_OK);
    NC_ASSERT(out.len == 4 && memcmp(b, "\x01\x02\x01\x02", 4) == 0);
    NC_ASSERT(nc_buf_append(&out, (nc_span){two, 1}) == NC_LIMIT);
    NC_ASSERT(out.len == 0 && memcmp(b, "\x01\x02\x01\x02", 4) == 0);
}

static void test_invalid_buffers(void) {
    uint8_t byte = 0xa5;
    nc_buf out = {&byte, 1, SIZE_MAX};
    NC_ASSERT(nc_buf_append(&out, (nc_span){&byte, 1}) == NC_LIMIT);
    NC_ASSERT(out.len == 0 && byte == 0xa5);
    NC_ASSERT(nc_buf_append(&out, (nc_span){NULL, 1}) == NC_INVALID);
    NC_ASSERT(out.len == 0 && byte == 0xa5);
    out = (nc_buf){NULL, 1, 0};
    NC_ASSERT(nc_buf_append(&out, (nc_span){&byte, 1}) == NC_INVALID);
    NC_ASSERT(nc_buf_append(NULL, (nc_span){NULL, 0}) == NC_INVALID);
    NC_ASSERT(!nc_add_size(1, 2, NULL));
}

static void test_endian_unaligned(void) {
    uint8_t b[10] = {0xa5};
    uint8_t expected[8];
    nc_test_hex("efcdab8967452301", expected, sizeof expected);
    nc_store_le64(b + 1, UINT64_C(0x0123456789abcdef));
    NC_ASSERT(b[0] == 0xa5 && b[9] == 0);
    NC_ASSERT(memcmp(b + 1, expected, 8) == 0);
    NC_ASSERT(nc_load_le64(expected) == UINT64_C(0x0123456789abcdef));
    nc_store_le32(b + 1, UINT32_C(0x89abcdef));
    NC_ASSERT(memcmp(b + 1, expected, 4) == 0);
    NC_ASSERT(nc_load_le32(expected) == UINT32_C(0x89abcdef));
}

const nc_test_case nc_base_tests[] = {
    {"base", "size_overflow", test_size_overflow},
    {"base", "append", test_append},
    {"base", "invalid_buffers", test_invalid_buffers},
    {"base", "endian_unaligned", test_endian_unaligned},
};
const size_t nc_base_test_count = sizeof nc_base_tests / sizeof nc_base_tests[0];
