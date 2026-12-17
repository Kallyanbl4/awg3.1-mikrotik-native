#include <stddef.h>
#include <stdint.h>

/* memset may access objects of any effective type. All word stores below
 * are aligned; no vector intrinsics or extra ISA requirements are used. */
typedef uint32_t nc_memset_word __attribute__((__may_alias__));

#if defined(__clang__)
__attribute__((no_builtin("memset")))
#elif defined(__GNUC__)
__attribute__((optimize("no-tree-loop-distribute-patterns")))
#endif
void *memset(void *dest, int c, size_t len) {
    unsigned char *bytes = dest;
    const unsigned char byte = (unsigned char)c;
    while (len && ((uintptr_t)bytes & 3u)) {
        *bytes++ = byte;
        --len;
    }
    const uint32_t word = (uint32_t)byte * UINT32_C(0x01010101);
    while (len >= 32) {
        nc_memset_word *words = (nc_memset_word *)bytes;
        words[0] = word; words[1] = word; words[2] = word; words[3] = word;
        words[4] = word; words[5] = word; words[6] = word; words[7] = word;
        bytes += 32;
        len -= 32;
    }
    while (len >= 4) {
        *(nc_memset_word *)bytes = word;
        bytes += 4;
        len -= 4;
    }
    while (len) {
        *bytes++ = byte;
        --len;
    }
    return dest;
}
