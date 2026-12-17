#include "crypto_faults.h"
#include "../src/crypto/internal.h"
#include "support.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <openssl/crypto.h>

static nc_crypto_fault_state startup;
static size_t owned, wiped_owners;
static nc_crypto_counts counts;
static const char *provider_name, *aead_name, *stream_name;
static bool memory_audit_active;
static nc_crypto_memory_audit memory_audit;
static struct { const char *file; int line; unsigned kind; size_t calls; } memory_sites[64];
static size_t memory_site_count, memory_site_overflow;

static void memory_observe(unsigned kind, const char *file, int line) {
    if (!memory_audit_active) return;
    if (kind == 0) ++memory_audit.allocations;
    else if (kind == 1) ++memory_audit.reallocations;
    else ++memory_audit.frees;
    for (size_t i = 0; i < memory_site_count; ++i) {
        if (memory_sites[i].kind == kind && memory_sites[i].line == line &&
            (memory_sites[i].file == file || (file && memory_sites[i].file &&
                !strcmp(memory_sites[i].file, file)))) {
            ++memory_sites[i].calls;
            return;
        }
    }
    if (memory_site_count == sizeof memory_sites / sizeof memory_sites[0]) {
        ++memory_site_overflow;
        return;
    }
    memory_sites[memory_site_count].file = file;
    memory_sites[memory_site_count].line = line;
    memory_sites[memory_site_count].kind = kind;
    memory_sites[memory_site_count++].calls = 1;
}

void nc_test_crypto_memory_audit_begin(void) {
    NC_ASSERT(!memory_audit_active);
    memory_audit = (nc_crypto_memory_audit){0};
    memory_site_count = memory_site_overflow = 0;
    memory_audit_active = true;
}

nc_crypto_memory_audit nc_test_crypto_memory_audit_end(const char *label) {
    NC_ASSERT(memory_audit_active);
    memory_audit_active = false;
    const char *kinds[] = {"malloc", "realloc", "free"};
    printf("OpenSSL %s: malloc=%zu realloc=%zu free=%zu\n", label,
        memory_audit.allocations, memory_audit.reallocations, memory_audit.frees);
    for (size_t i = 0; i < memory_site_count; ++i)
        printf("  %s %s:%d calls=%zu\n", kinds[memory_sites[i].kind],
            memory_sites[i].file ? memory_sites[i].file : "(no file)",
            memory_sites[i].line, memory_sites[i].calls);
    if (memory_site_overflow) printf("  other sites: calls=%zu\n", memory_site_overflow);
    return memory_audit;
}
nc_status nc_test_crypto_random(nc_crypto *c, nc_span tape) {
    if (!c || (!tape.data && tape.len)) return NC_INVALID;
    nc_wipe(c->public_pool, sizeof c->public_pool);
    c->public_remaining = 0;
    c->public_pid = 0;
    c->public_fork_gen = 0;
    c->entropy_tape = tape;
    c->entropy_offset = 0;
    c->entropy_enabled = tape.data != NULL;
    return NC_OK;
}

void nc_test_crypto_rng_failure(nc_crypto *c, unsigned call_index, bool expect_empty_pool) {
    c->rng_failure_index = call_index;
    c->rng_failure_seen = 0;
    c->rng_expect_empty_pool = expect_empty_pool;
}

nc_rng_counts nc_test_crypto_rng_counts(const nc_crypto *c) {
    return (nc_rng_counts){c->rng_public_calls, c->rng_private_calls,
                           c->rng_last_public, c->rng_last_private};
}

int nc_crypto_test_rand(nc_crypto *c, uint8_t *out, size_t len, bool secret) {
    if (secret) { ++c->rng_private_calls; c->rng_last_private = len; }
    else { ++c->rng_public_calls; c->rng_last_public = len; }
    if (c->rng_expect_empty_pool) {
        NC_ASSERT(!c->public_remaining && !c->public_pid);
        for (size_t i = 0; i < sizeof c->public_pool; ++i) NC_ASSERT(!c->public_pool[i]);
        c->rng_expect_empty_pool = false;
    }
    if (c->rng_failure_index && ++c->rng_failure_seen == c->rng_failure_index) {
        c->rng_failure_index = 0;
        /* A failed backend may have already written part of its destination. */
        memset(out, 0xa5, len / 2);
        return 0;
    }
    return 1; /* Continue into the same real RAND call as the release build. */
}

void nc_crypto_test_free(nc_crypto *c) {
    const uint8_t *bytes = (const uint8_t *)c;
    for (size_t i = 0; i < sizeof *c; ++i) NC_ASSERT(!bytes[i]);
    ++wiped_owners;
}
size_t nc_test_crypto_wiped_owners(void) { return wiped_owners; }

static void *observed_malloc(size_t size, const char *file, int line) {
    memory_observe(0, file, line);
    void *p = malloc(size);
    if (p) { ++counts.openssl_allocations; ++counts.openssl_live; }
    return p;
}
static void observed_free(void *p, const char *file, int line) {
    memory_observe(2, file, line);
    if (p) { NC_ASSERT(counts.openssl_live); --counts.openssl_live; }
    free(p);
}
static void *observed_realloc(void *p, size_t size, const char *file, int line) {
    memory_observe(1, file, line);
    /* Record the OpenSSL realloc call once, even if libc handles it as malloc
     * or free; preserve the existing successful-allocation/live counters. */
    if (!p) {
        void *next = malloc(size);
        if (next) { ++counts.openssl_allocations; ++counts.openssl_live; }
        return next;
    }
    if (!size) {
        NC_ASSERT(counts.openssl_live); --counts.openssl_live;
        free(p); return NULL;
    }
    void *next = realloc(p, size);
    if (next) ++counts.openssl_reallocations;
    return next;
}
void nc_test_crypto_memory_start(void) {
    NC_ASSERT(CRYPTO_set_mem_functions(observed_malloc, observed_realloc, observed_free) == 1);
}

void nc_test_crypto_fault(nc_crypto *c, nc_status failure, unsigned call_index) {
    nc_crypto_fault_state *state = c ? &c->fault : &startup;
    NC_ASSERT(!call_index || failure == NC_NOMEM || failure == NC_CRYPTO);
    *state = (nc_crypto_fault_state){failure, call_index, 0};
}

nc_status nc_crypto_test_boundary(nc_crypto *c, nc_status kind) {
    nc_crypto_fault_state *state = c ? &c->fault : &startup;
    if (!state->index || state->failure != kind) return NC_OK;
    if (++state->seen != state->index) return NC_OK;
    state->index = 0;
    return state->failure;
}

void nc_crypto_test_owned(bool present, bool acquire) {
    if (!present) return;
    if (acquire) { ++owned; ++counts.acquisitions; }
    else {
        NC_ASSERT(owned > 0);
        --owned;
    }
}

size_t nc_test_crypto_live(void) { return owned; }
nc_crypto_counts nc_test_crypto_counts(void) { return counts; }

void nc_crypto_test_event(enum nc_crypto_event kind) {
    switch (kind) {
    case NC_EVENT_FETCH: ++counts.fetches; break;
    case NC_EVENT_CIPHER_CTX: ++counts.cipher_contexts; break;
    case NC_EVENT_KEY: ++counts.key_installs; break;
    case NC_EVENT_SODIUM_INIT: ++counts.sodium_inits; break;
    case NC_EVENT_STREAM_INIT: ++counts.stream_inits; break;
    }
}
void nc_test_crypto_backend_names(const char *provider, const char *aead, const char *stream) {
    provider_name = provider; aead_name = aead; stream_name = stream;
}
const char *nc_crypto_test_name(const char *normal) {
    if (provider_name && !strcmp(normal, "default")) return provider_name;
    if (aead_name && !strcmp(normal, "CHACHA20-POLY1305")) return aead_name;
    if (stream_name && !strcmp(normal, "CHACHA20")) return stream_name;
    return normal;
}
