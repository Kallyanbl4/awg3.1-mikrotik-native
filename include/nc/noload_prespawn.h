#ifndef NC_NOLOAD_PRESPAWN_H
#define NC_NOLOAD_PRESPAWN_H

#include <stdint.h>

/* Closed test-only ABI. This call verifies two already pinned ELF FDs and
 * never launches a process, loads a profile, or touches AppArmor. */
#define NC31_NOLOAD_PRESPAWN_ABI_VERSION 1u

enum nc31_noload_prespawn_status {
    NC31_NOLOAD_PRESPAWN_OK = 0,
    NC31_NOLOAD_PRESPAWN_ABI = 1,
    NC31_NOLOAD_PRESPAWN_INPUT = 2,
    NC31_NOLOAD_PRESPAWN_FD = 3,
    NC31_NOLOAD_PRESPAWN_METADATA = 4,
    NC31_NOLOAD_PRESPAWN_DIGEST = 5,
    NC31_NOLOAD_PRESPAWN_CRYPTO = 6,
    NC31_NOLOAD_PRESPAWN_IO = 7,
};

typedef struct nc31_noload_pin_v1 {
    uint64_t dev, ino, nlink, size;
    uint32_t uid, gid, mode, reserved;
    uint8_t sha256[32];
} nc31_noload_pin_v1;

typedef struct nc31_noload_prespawn_input_v1 {
    uint32_t abi_version, struct_size;
    int32_t guard_fd, parser_fd;
    nc31_noload_pin_v1 guard, parser;
    uint64_t reserved[4];
} nc31_noload_prespawn_input_v1;

typedef struct nc31_noload_prespawn_receipt_v1 {
    uint32_t abi_version, struct_size;
    uint32_t status, checked_fds;
    uint8_t guard_sha256[32], parser_sha256[32];
    uint64_t reserved[2];
} nc31_noload_prespawn_receipt_v1;

#if defined(__GNUC__)
#define NC31_NOLOAD_EXPORT __attribute__((visibility("default")))
#else
#define NC31_NOLOAD_EXPORT
#endif

NC31_NOLOAD_EXPORT int nc31_noload_prespawn_v1(
    const nc31_noload_prespawn_input_v1 *input,
    nc31_noload_prespawn_receipt_v1 *receipt);

#endif
