#define _GNU_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif
#include "nc/noload_prespawn.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#if OPENSSL_VERSION_MAJOR != 4 || OPENSSL_VERSION_MINOR != 0 || OPENSSL_VERSION_PATCH != 3
#error "the pinned OpenSSL 4.0.3 headers are required"
#endif

#define HASH_CHUNK 65536u
#define MAX_ELF_BYTES UINT64_C(16777216)

static int pins_match(const struct stat *st, const nc31_noload_pin_v1 *pin)
{
    return st->st_size >= 64 && st->st_nlink != 0 &&
           (uint64_t)st->st_dev == pin->dev &&
           (uint64_t)st->st_ino == pin->ino &&
           (uint64_t)st->st_nlink == pin->nlink &&
           (uint64_t)st->st_size == pin->size &&
           (uint32_t)st->st_uid == pin->uid &&
           (uint32_t)st->st_gid == pin->gid &&
           (uint32_t)st->st_mode == pin->mode;
}

static int stat_stable(const struct stat *before, const struct stat *after)
{
#if defined(__APPLE__)
    const struct timespec *bm = &before->st_mtimespec, *am = &after->st_mtimespec;
    const struct timespec *bc = &before->st_ctimespec, *ac = &after->st_ctimespec;
#else
    const struct timespec *bm = &before->st_mtim, *am = &after->st_mtim;
    const struct timespec *bc = &before->st_ctim, *ac = &after->st_ctim;
#endif
    return before->st_dev == after->st_dev &&
           before->st_ino == after->st_ino &&
           before->st_uid == after->st_uid &&
           before->st_gid == after->st_gid &&
           before->st_mode == after->st_mode &&
           before->st_nlink == after->st_nlink &&
           before->st_size == after->st_size &&
           bm->tv_sec == am->tv_sec && bm->tv_nsec == am->tv_nsec &&
           bc->tv_sec == ac->tv_sec && bc->tv_nsec == ac->tv_nsec;
}

static int elf64_x86_64(const uint8_t header[64])
{
    const int executable = (header[16] == 2 || header[16] == 3) && header[17] == 0;
    return memcmp(header, "\177ELF", 4) == 0 &&
           header[4] == 2 && header[5] == 1 && header[6] == 1 &&
           executable && header[18] == 62 && header[19] == 0 &&
           header[20] == 1 && header[21] == 0 &&
           header[22] == 0 && header[23] == 0 &&
           header[52] == 64 && header[53] == 0;
}

static int check_fd(int fd, const nc31_noload_pin_v1 *pin,
                    const EVP_MD *sha256, uint8_t digest[32])
{
    struct stat before, after;
    uint8_t buffer[HASH_CHUNK];
    uint8_t header[64];
    uint64_t offset = 0;
    unsigned int written = 0;
    int flags, descriptor_flags, result = NC31_NOLOAD_PRESPAWN_IO;
    EVP_MD_CTX *context = NULL;

    flags = fcntl(fd, F_GETFL);
    descriptor_flags = fcntl(fd, F_GETFD);
    if (flags < 0 || descriptor_flags < 0 ||
        (flags & O_ACCMODE) != O_RDONLY || !(descriptor_flags & FD_CLOEXEC))
        return NC31_NOLOAD_PRESPAWN_FD;
#if defined(O_PATH)
    if (flags & O_PATH)
        return NC31_NOLOAD_PRESPAWN_FD;
#endif
    if (fstat(fd, &before) != 0)
        return NC31_NOLOAD_PRESPAWN_FD;
    if (!S_ISREG(before.st_mode) || (before.st_mode & (S_ISUID | S_ISGID)) != 0)
        return NC31_NOLOAD_PRESPAWN_INPUT;
    if (!pins_match(&before, pin))
        return NC31_NOLOAD_PRESPAWN_METADATA;

    context = EVP_MD_CTX_new();
    if (!context || EVP_DigestInit_ex2(context, sha256, NULL) != 1) {
        result = NC31_NOLOAD_PRESPAWN_CRYPTO;
        goto done;
    }
    while (offset < pin->size) {
        size_t length = (pin->size - offset > HASH_CHUNK) ? HASH_CHUNK : (size_t)(pin->size - offset);
        ssize_t count = pread(fd, buffer, length, (off_t)offset);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            goto done;
        if (offset < sizeof(header)) {
            size_t header_count = sizeof(header) - (size_t)offset;
            if (header_count > (size_t)count)
                header_count = (size_t)count;
            memcpy(header + offset, buffer, header_count);
            if (offset + header_count == sizeof(header) && !elf64_x86_64(header)) {
                result = NC31_NOLOAD_PRESPAWN_INPUT;
                goto done;
            }
        }
        if (EVP_DigestUpdate(context, buffer, (size_t)count) != 1) {
            result = NC31_NOLOAD_PRESPAWN_CRYPTO;
            goto done;
        }
        offset += (uint64_t)count;
    }
    if (fstat(fd, &after) != 0)
        goto done;
    if (!pins_match(&after, pin) || !stat_stable(&before, &after)) {
        result = NC31_NOLOAD_PRESPAWN_METADATA;
        goto done;
    }
    if (EVP_DigestFinal_ex(context, digest, &written) != 1 || written != 32) {
        result = NC31_NOLOAD_PRESPAWN_CRYPTO;
        goto done;
    }
    result = CRYPTO_memcmp(digest, pin->sha256, 32) == 0 ?
             NC31_NOLOAD_PRESPAWN_OK : NC31_NOLOAD_PRESPAWN_DIGEST;
done:
    EVP_MD_CTX_free(context);
    return result;
}

static int abi_input_valid(const nc31_noload_prespawn_input_v1 *input)
{
    size_t index;
    if (input->abi_version != NC31_NOLOAD_PRESPAWN_ABI_VERSION ||
        input->struct_size != sizeof(*input) ||
        input->guard.reserved != 0 || input->parser.reserved != 0)
        return 0;
    for (index = 0; index < sizeof(input->reserved) / sizeof(input->reserved[0]); ++index)
        if (input->reserved[index] != 0)
            return 0;
    return 1;
}

static int abi_receipt_valid(const nc31_noload_prespawn_receipt_v1 *receipt)
{
    size_t index;
    if (receipt->abi_version != NC31_NOLOAD_PRESPAWN_ABI_VERSION ||
        receipt->struct_size != sizeof(*receipt))
        return 0;
    for (index = 0; index < sizeof(receipt->reserved) / sizeof(receipt->reserved[0]); ++index)
        if (receipt->reserved[index] != 0)
            return 0;
    return 1;
}

int nc31_noload_prespawn_v1(const nc31_noload_prespawn_input_v1 *input,
                            nc31_noload_prespawn_receipt_v1 *receipt)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *provider = NULL;
    EVP_MD *sha256 = NULL;
    const char *provider_name;
    int result = NC31_NOLOAD_PRESPAWN_CRYPTO;

    if (!receipt || !abi_receipt_valid(receipt))
        return NC31_NOLOAD_PRESPAWN_ABI;
    receipt->status = NC31_NOLOAD_PRESPAWN_ABI;
    receipt->checked_fds = 0;
    memset(receipt->guard_sha256, 0, sizeof(receipt->guard_sha256));
    memset(receipt->parser_sha256, 0, sizeof(receipt->parser_sha256));
    if (!input || !abi_input_valid(input))
        return NC31_NOLOAD_PRESPAWN_ABI;
    if (input->guard_fd < 0 || input->parser_fd < 0 ||
        input->guard_fd == input->parser_fd) {
        receipt->status = NC31_NOLOAD_PRESPAWN_INPUT;
        return NC31_NOLOAD_PRESPAWN_INPUT;
    }
    if (input->guard.size > MAX_ELF_BYTES ||
        input->parser.size > MAX_ELF_BYTES) {
        receipt->status = NC31_NOLOAD_PRESPAWN_INPUT;
        return NC31_NOLOAD_PRESPAWN_INPUT;
    }

    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1)
        goto done;
    libctx = OSSL_LIB_CTX_new();
    if (!libctx)
        goto done;
    provider = OSSL_PROVIDER_load(libctx, "default");
    provider_name = provider ? OSSL_PROVIDER_get0_name(provider) : NULL;
    if (!provider_name || strcmp(provider_name, "default") != 0)
        goto done;
    sha256 = EVP_MD_fetch(libctx, "SHA2-256", "provider=default");
    if (!sha256 || EVP_MD_get_size(sha256) != 32 ||
        EVP_MD_get0_provider(sha256) != provider ||
        !EVP_MD_is_a(sha256, "SHA2-256"))
        goto done;

    result = check_fd(input->guard_fd, &input->guard, sha256,
                      receipt->guard_sha256);
    if (result != NC31_NOLOAD_PRESPAWN_OK)
        goto done;
    receipt->checked_fds = 1;
    result = check_fd(input->parser_fd, &input->parser, sha256,
                      receipt->parser_sha256);
    if (result == NC31_NOLOAD_PRESPAWN_OK)
        receipt->checked_fds = 2;
done:
    if (sha256)
        EVP_MD_free(sha256);
    if (provider)
        OSSL_PROVIDER_unload(provider);
    if (libctx)
        OSSL_LIB_CTX_free(libctx);
    receipt->status = (uint32_t)result;
    return result;
}
