#ifndef NC_TEST_SUPPORT_H
#define NC_TEST_SUPPORT_H

#include <stddef.h>
#include <stdint.h>
#include "nc/wg.h"
#include "nc/config.h"
void nc_test_settings(nc_settings *out);
/* Test-only parser allocation boundaries, including wipe-before-free checks. */
void nc_test_parser_fault(size_t nth);
size_t nc_test_parser_live(void);
void *nc_test_parser_malloc(size_t size);
void *nc_test_parser_calloc(size_t count, size_t size);
void nc_test_parser_free(void *p);
nc_span nc_test_cps_literals(const nc_cps *p);
typedef struct {
    uint8_t sk[32], server_pk[32], psk[32], ephemeral[32], key_tx[32], key_rx[32];
    uint32_t local_index, remote_index;
    nc_time now;
    nc_span initiation, response;
} nc_wg_fixture;
nc_status nc_test_wg_load(nc_wg *w, const nc_wg_fixture *fixture);
size_t nc_test_wg_keypairs(const nc_wg *w);
/* M1: one-shot owner calloc failure, distinct from backend allocations. */
void nc_test_wg_owner_fault(bool fail);
void nc_test_wg_accept_fault(bool fail);
/* Observe real RX replay temporary copies/wipes, excluding owned plaintext. */
typedef struct { size_t copies, wipes, max_copy, max_wipe; } nc_test_replay_ops;
void nc_test_wg_replay_observe(bool enabled);
nc_test_replay_ops nc_test_wg_replay_operations(void);
void *nc_test_wg_owner_calloc(size_t count, size_t size);
void nc_test_wg_fixture(nc_crypto *c, bool zero_psk, bool responder, nc_wg_fixture *f);
void nc_test_wg_establish(nc_wg *a, nc_wg *b, nc_time now);
extern const nc_endpoint nc_test_source;
extern size_t nc_test_wg_peak_slots;
void nc_test_wg_stage_observe(const nc_wg *w);

typedef struct { const char *suite, *name; void (*run)(void); } nc_test_case;
_Noreturn void nc_test_fail(const char *file, int line);
#define NC_ASSERT(expr) do { if (!(expr)) nc_test_fail(__FILE__, __LINE__); } while (0)
/* A fixture may return early only for an unavailable host capability. The
 * runner reports this separately and never counts it as a passed test. */
void nc_test_skip(const char *reason);
const char *nc_test_skip_reason(void);
void nc_test_hex(const char *hex, uint8_t *out, size_t len);

extern const nc_test_case nc_base_tests[];
extern const size_t nc_base_test_count;

#endif
