#include "nc/crypto.h"
#include "support.h"
#include <string.h>

enum { GUARD = 16, MAX_LENGTH = 1420, MAX_OFFSET = 7 };
/* A volatile pointer forces the test to call the linked memset symbol even
 * when the compiler could otherwise inline the operation as a builtin. */
static void *(*volatile call_memset)(void *, int, size_t) = memset;

static void prepare(unsigned char *storage, size_t capacity, size_t start,
                    size_t length, unsigned char value) {
    volatile unsigned char *bytes = storage;
    for (size_t i = 0; i < capacity; ++i) bytes[i] = 0xa5;
    for (size_t i = 0; i < length; ++i) bytes[start + i] = value;
}

static void verify(const unsigned char *storage, size_t capacity, size_t start,
                   size_t length, unsigned char value) {
    const volatile unsigned char *bytes = storage;
    for (size_t i = 0; i < start; ++i) NC_ASSERT(bytes[i] == 0xa5);
    for (size_t i = 0; i < length; ++i) NC_ASSERT(bytes[start + i] == value);
    for (size_t i = start + length; i < capacity; ++i)
        NC_ASSERT(bytes[i] == 0xa5);
}

static void wipe_sizes_alignments_and_canaries(void) {
    _Alignas(8) unsigned char storage[GUARD + MAX_OFFSET + MAX_LENGTH + GUARD];
    static const unsigned char values[] = {0x00, 0xff, 0x5a};
    nc_wipe(NULL, 0);
    for (size_t index = 0; index <= 301; ++index) {
        size_t length = index <= 300 ? index : MAX_LENGTH;
        for (size_t offset = 0; offset <= MAX_OFFSET; ++offset) {
            size_t start = GUARD + offset;
            for (size_t v = 0; v < sizeof values; ++v) {
                prepare(storage, sizeof storage, start, length, values[v]);
                nc_wipe(storage + start, length);
                verify(storage, sizeof storage, start, length, 0);
            }
        }
    }
}

static void memset_sizes_alignments_canaries_and_return(void) {
    _Alignas(8) unsigned char storage[GUARD + MAX_OFFSET + MAX_LENGTH + GUARD];
    static const int values[] = {0x00, 0xff, 0x5a, 0x100, -1, 0x15a};
    for (size_t index = 0; index <= 301; ++index) {
        size_t length = index <= 300 ? index : MAX_LENGTH;
        for (size_t offset = 0; offset <= MAX_OFFSET; ++offset) {
            size_t start = GUARD + offset;
            for (size_t v = 0; v < sizeof values / sizeof values[0]; ++v) {
                unsigned char expected = (unsigned char)values[v];
                prepare(storage, sizeof storage, start, length,
                        (unsigned char)~expected);
                NC_ASSERT(call_memset(storage + start, values[v], length) == storage + start);
                verify(storage, sizeof storage, start, length, expected);
            }
        }
    }
}

const nc_test_case nc_wipe_tests[] = {
    {"wipe", "sizes_alignments_and_canaries", wipe_sizes_alignments_and_canaries},
    {"wipe", "memset_sizes_alignments_canaries_and_return", memset_sizes_alignments_canaries_and_return},
};
const size_t nc_wipe_test_count = sizeof nc_wipe_tests / sizeof nc_wipe_tests[0];
