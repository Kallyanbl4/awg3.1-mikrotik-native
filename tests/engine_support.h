#ifndef NC_ENGINE_SUPPORT_H
#define NC_ENGINE_SUPPORT_H
#include "support.h"
#include "nc/engine.h"
#include <string.h>
#include "crypto_faults.h"
nc_status nc_test_engine_load(nc_engine *e, const nc_wg_fixture *fixture);
void nc_test_engine_counter(nc_engine *e, uint64_t next);
bool nc_test_engine_same_state(const nc_engine *a, const nc_engine *b);
void nc_test_owner_fault(size_t nth);
size_t nc_test_owner_live(void);
void *nc_test_owner_calloc(size_t count, size_t size);
void nc_test_owner_free(void *p);
nc_engine *nc_test_established(nc_crypto *c, nc_settings *s, nc_wg_fixture *f);
void nc_test_pair(nc_crypto *c, nc_settings *sa, nc_settings *sb, nc_engine **a, nc_engine **b, nc_time now);
void nc_test_exchange(nc_engine *a, nc_engine *b, nc_time now);
void nc_test_exchange_packet(nc_engine *a, nc_engine *b, nc_time now, nc_span packet, nc_endpoint responder);
static inline void nc_test_ip4(uint8_t p[24], bool outbound) {
    memset(p,0,24); p[0]=0x45; p[3]=24; p[8]=64; p[9]=17;
    memcpy(p+12,outbound ? "\x0a\x0a\x1f\x03" : "\x0a\x0a\x1f\x01",4);
    memcpy(p+16,outbound ? "\x0a\x0a\x1f\x01" : "\x0a\x0a\x1f\x03",4);
}
static inline nc_engine *nc_test_empty(nc_crypto *c, nc_settings *s, nc_time now) {
    nc_engine *e=NULL; nc_test_settings(s);
    NC_ASSERT(nc_engine_new(c,s,now,&e)==NC_OK); return e;
}
#endif
