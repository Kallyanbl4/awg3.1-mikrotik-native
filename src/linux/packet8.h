#ifndef NC_PACKET8_H
#define NC_PACKET8_H
#include "packet8_path.h"

#define NC_PACKET8_CAPACITY 8
#define NC_PACKET8_IP_MAX 512
#define NC_PACKET8_FRAME_MAX 526

typedef struct nc_packet8 nc_packet8;
typedef struct {
    /* Saturating owner-thread counters. offered counts owned copies;
     * accepted is the positive kernel-reported prefix, not delivery.
     * partial counts proper positive prefixes; again counts flush AGAIN;
     * cancelled counts owned frames cancelled before kernel admission. */
    uint64_t offered,accepted,send_calls,partial,again,cancelled;
    /* Reserved steady userspace bytes, including owned path; not RSS. */
    size_t memory_bytes;
} nc_packet8_stats;

/* One owner thread. open retains neither settings nor secret material.
 * READY is established by arm after an authenticated handshake. */
nc_status nc_packet8_open(const nc_settings *,const nc_netplan *,
    unsigned tun_index,unsigned eth_index,const char *tun_name,nc_packet8 **out);
nc_status nc_packet8_arm(nc_packet8 *);
nc_status nc_packet8_check(nc_packet8 *);
bool nc_packet8_ready(const nc_packet8 *);
bool nc_packet8_eligible(const nc_packet8 *,nc_span ip);
unsigned nc_packet8_count(const nc_packet8 *);
bool nc_packet8_blocked(const nc_packet8 *);
/* NC_OK transfers a whole owned copy, without I/O. Invalid/unready,
 * full, blocked return INVALID/LIMIT/AGAIN without admitting bytes. */
nc_status nc_packet8_offer(nc_packet8 *,nc_span ip);
/* At most one sendmmsg. AGAIN retains only the immutable unaccepted suffix.
 * Flush at8, before legacy fallback, and at RX callback end. */
nc_status nc_packet8_flush(nc_packet8 *,uint64_t now_ms);
nc_status nc_packet8_tick(nc_packet8 *,uint64_t now_ms);
uint64_t nc_packet8_deadline(const nc_packet8 *);
int nc_packet8_write_fd(const nc_packet8 *);
int nc_packet8_monitor_fd(const nc_packet8 *);
void nc_packet8_cancel(nc_packet8 *);
void nc_packet8_close(nc_packet8 *);
nc_status nc_packet8_statistics(const nc_packet8 *,nc_packet8_stats *out);

#ifdef NC_TESTING
struct mmsghdr;
/* Dependency boundaries only. Copied at open, including fixture userdata;
 * resetting defaults never changes a live context or its cleanup. */
typedef struct {
    void *userdata;
    nc_status (*open)(void *,const nc_settings *,const nc_netplan *,unsigned,unsigned,const char *,nc_packet8_path **);
    nc_status (*arm)(void *,nc_packet8_path *);
    nc_status (*check)(void *,nc_packet8_path *);
    bool (*ready)(void *,const nc_packet8_path *);
    const nc_packet8_link *(*link)(void *,const nc_packet8_path *);
    size_t (*memory_bytes)(void *,const nc_packet8_path *);
    void (*close)(void *,nc_packet8_path *);
    int (*sendmmsg)(void *,int,struct mmsghdr *,unsigned,int);
} nc_packet8_test_ops;
void nc_packet8_test_set_ops(const nc_packet8_test_ops *);
/* Physical slot inspection includes all526 bytes so incomplete wiping fails. */
nc_status nc_packet8_test_slot(const nc_packet8 *,unsigned slot,nc_span *out);
#endif
#endif
