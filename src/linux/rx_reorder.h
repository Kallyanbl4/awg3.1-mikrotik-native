#ifndef NC_LINUX_RX_REORDER_H
#define NC_LINUX_RX_REORDER_H
#include "nc/engine.h"
#include <stdio.h>

typedef enum {
    NC_RX_REORDER_OFF=0, NC_RX_REORDER_SERVICE=1, NC_RX_REORDER_HOLD=2
} nc_rx_reorder_mode;
#define NC_RX_REORDER_MAX_DEPTH 64u
#define NC_RX_REORDER_PACKET_MAX 65507u
typedef enum {
    NC_RO_GAP=0, NC_RO_SERVICE, NC_RO_DEADLINE, NC_RO_DISTANCE, NC_RO_DEPTH,
    NC_RO_EPOCH, NC_RO_REASONS
} nc_rx_reorder_reason;
typedef struct {
    uint64_t held,released[NC_RO_REASONS],late,non_tcp,keepalive,max_depth;
    uint64_t hold_us[6];
} nc_rx_reorder_stats;
typedef struct {
    uint64_t counter,arrival_us;
    size_t len;
} nc_rx_reorder_slot;
/* One loop owner, allocated only when enabled. A zero len marks a free slot;
 * only TCP plaintext is retained. Counters/epochs never wrap. */
typedef struct {
    nc_rx_reorder_mode mode;
    unsigned hold_ms,depth,distance,count;
    uint64_t epoch,next_expected,seen;
    bool started,exhausted,blocked;
    nc_rx_reorder_reason reason;
    /* A non-TCP beyond the 64-bit seen window is delivered immediately, then
     * imposes distance pressure: flush TCP before skipping to this boundary.
     * This bounded rule avoids inventing a later hole for forgotten non-TCP. */
    bool skip_pending;
    uint64_t skip_counter;
    nc_rx_reorder_stats stats;
    /* Dense metadata is all a release scan reads; plaintext rows live apart
     * so the scan never walks 64 KiB strides (row i belongs to slots[i]). */
    nc_rx_reorder_slot slots[NC_RX_REORDER_MAX_DEPTH];
    uint8_t data[NC_RX_REORDER_MAX_DEPTH][NC_RX_REORDER_PACKET_MAX];
} nc_rx_reorder;
typedef nc_status (*nc_rx_reorder_deliver)(void *context,nc_span ip);
/* Zero sizes select 1 ms / 32 slots / distance 8. Caller validates ranges. */
void nc_rx_reorder_init(nc_rx_reorder *r,nc_rx_reorder_mode mode,
    unsigned hold_ms,unsigned depth,unsigned distance);
/* Erase all retained plaintext and per-epoch state; keep config and totals. */
void nc_rx_reorder_reset(nc_rx_reorder *r);
/* NC_AGAIN means this input was not accepted; caller retains it and retries
 * with the same metadata. After NC_OK input is accepted exactly once, even
 * if a following drain is blocked: inspect blocked before reading more UDP.
 * The delivery callback accepts ownership only on statuses other than AGAIN. */
nc_status nc_rx_reorder_offer(nc_rx_reorder *r,const nc_rx_result *result,
    nc_span ip,uint64_t now_us,nc_rx_reorder_deliver deliver,void *context);
nc_status nc_rx_reorder_resume(nc_rx_reorder *r,uint64_t now_us,
    nc_rx_reorder_deliver deliver,void *context);
nc_status nc_rx_reorder_service_end(nc_rx_reorder *r,bool exhausted,uint64_t now_us,
    nc_rx_reorder_deliver deliver,void *context);
nc_status nc_rx_reorder_expire(nc_rx_reorder *r,uint64_t now_us,
    nc_rx_reorder_deliver deliver,void *context);
uint64_t nc_rx_reorder_deadline_ms(const nc_rx_reorder *r);
bool nc_rx_reorder_inline_allowed(const nc_rx_reorder *r);
void nc_rx_reorder_row(FILE *stream,const nc_rx_reorder *r,bool tick,uint64_t mono_ms);
#endif
