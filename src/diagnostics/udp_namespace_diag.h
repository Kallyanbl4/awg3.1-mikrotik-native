#ifndef NC_UDP_NAMESPACE_DIAG_H
#define NC_UDP_NAMESPACE_DIAG_H
#include <stddef.h>
#include <stdint.h>

/* Wire order is shared by the native and derived receiver cold reports. */
enum nc_udpns_counter {
    NC_UDPNS_RCVBUF_ERRORS=0,
    NC_UDPNS_IN_ERRORS,
    NC_UDPNS_IN_CSUM_ERRORS,
    NC_UDPNS_MEM_ERRORS,
    NC_UDPNS_IN_DATAGRAMS,
    NC_UDPNS_NO_PORTS,
    NC_UDPNS_COUNT
};
enum {
    NC_UDPNS_TEXT_MAX=16384,
    NC_UDPNS_COLUMN_MAX=128,
    NC_UDPNS_READ_ATTEMPTS=16,
    NC_UDPNS_ALL_MASK=(1u<<NC_UDPNS_COUNT)-1u
};
enum nc_udpns_error {
    NC_UDPNS_ERR_READ=1u,
    NC_UDPNS_ERR_PARSE=2u,
    NC_UDPNS_ERR_TRUNC=4u,
    NC_UDPNS_ERR_CLOCK=8u,
    NC_UDPNS_ERR_NAMESPACE=16u
};
typedef struct {
    uint64_t values[NC_UDPNS_COUNT],namespace_inode,monotonic_ns;
    uint32_t present_mask,error_mask;
} nc_udpns_snapshot;

/* Both functions clear their output and preserve the caller's errno. Missing
 * columns are successful partial observations: an absent bit means unknown,
 * even though its storage is zero. Parse failure publishes no counter values.
 * parse() observes only text; namespace/time remain zero. read() supplies them.
 * READ/PARSE/TRUNC errors invalidate counters; CLOCK/NAMESPACE errors need not.
 * Return 0 iff error_mask is zero; NULL output returns -1, preserving errno.
 * This diagnostic status must never replace a VPN/measurement exit status. */
int nc_udpns_parse(const char *text,size_t length,nc_udpns_snapshot *out);
int nc_udpns_read(nc_udpns_snapshot *out);

/* Raw per-network-namespace counters, not a flow/socket loss partition. No
 * subtraction or delta is performed here. An analyst must reject unknown
 * identity/time, counter decrease (wrap/reset), or mismatched snapshot windows.
 * InErrors minus other counters must not be labelled filter/policy loss. */
#endif
