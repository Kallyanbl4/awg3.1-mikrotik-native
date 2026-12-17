#ifndef NC_PACKET8_PATH_H
#define NC_PACKET8_PATH_H
#include "io.h"
#define NC_PACKET8_PREFIX_MAX 16
#define NC_PACKET8_DESTINATION_MAX 8
#define NC_PACKET8_IPV6_SNAPSHOT_MAX (64u*192u)
typedef struct nc_packet8_path nc_packet8_path;
typedef struct { uint8_t address[4]; uint8_t prefix; } nc_packet8_ipv4_prefix;
typedef struct {
    int packet_fd, monitor_fd;
    unsigned ifindex;
    uint16_t mtu;
    uint8_t source_mac[6], gateway_mac[6];
    nc_packet8_ipv4_prefix prefixes[NC_PACKET8_PREFIX_MAX];
    unsigned prefix_count;
    uint8_t destinations[NC_PACKET8_DESTINATION_MAX][4];
    unsigned destination_count;
} nc_packet8_link;
/* Dedicated private LAB image/netns only: no external firewall/NAT/XFRM/tc/BPF
 * or privileged mutations. Owns packet/monitor/query fds, no borrowed TUN/UDP
 * fd. Does not retain whole settings or key material. */
nc_status nc_packet8_path_open(const nc_settings *,const nc_netplan *,unsigned tun_index,
    unsigned eth_index,const char *tun_name,nc_packet8_path **out);
/* Router container path: no LAB topology, identity, sysctl or RPDB shape
 * requirements. Failures leave *out NULL and a nonsensitive literal stage. */
nc_status nc_packet8_path_open_router(const nc_settings *,const nc_netplan *,
    unsigned eth_index,nc_packet8_path **out,const char **stage);
/* One certificate and destination set for the union of group Addresses.
 * The existing eight-Address bound includes both IP families. Copies only
 * Addresses, never key material or the complete settings objects. */
nc_status nc_packet8_path_open_router_group(const nc_settings *const *,size_t,
    const nc_netplan *,unsigned eth_index,nc_packet8_path **out,const char **stage);
const char *nc_packet8_path_stage(const nc_packet8_path *);
/* Arm after first authenticated handshake; never refresh READY on rekey. */
nc_status nc_packet8_path_arm(nc_packet8_path *);
nc_status nc_packet8_path_check(nc_packet8_path *);
bool nc_packet8_path_ready(const nc_packet8_path *);
const nc_packet8_link *nc_packet8_path_link(const nc_packet8_path *);
/* Reserved userspace allocation bytes, excluding kernel buffers and RSS. */
size_t nc_packet8_path_memory_bytes(const nc_packet8_path *);
void nc_packet8_path_close(nc_packet8_path *);
#ifdef NC_TESTING
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
/* Per-owner syscall hooks only: production snapshots/decoders/state remain real. */
typedef struct {
    int (*socket)(void *,int,int,int);
    int (*bind)(void *,int,const struct sockaddr *,socklen_t);
    int (*getsockname)(void *,int,struct sockaddr *,socklen_t *);
    ssize_t (*sendto)(void *,int,const void *,size_t,int,const struct sockaddr *,socklen_t);
    ssize_t (*recvmsg)(void *,int,struct msghdr *,int);
    int (*poll)(void *,struct pollfd *,nfds_t,int);
    int (*close)(void *,int);
    int (*read_proc)(void *,const char *,unsigned *);
    pid_t (*getpid)(void *);
    uid_t (*geteuid)(void *);
    int (*wait_ipv6)(void *,unsigned eth_index);
    int (*setsockopt)(void *,int,int,int,const void *,socklen_t);
} nc_packet8_path_test_ops;
/* Read-only cold-start algorithm boundaries. snapshot returns complete file
 * bytes, or -1/errno; ENOENT means IPv6 unavailable. No network mutations. */
typedef struct {
    ssize_t (*snapshot)(void *,uint8_t *,size_t);
    int (*clock_ms)(void *,uint64_t *);
    int (*sleep_ms)(void *,unsigned);
} nc_packet8_ipv6_wait_ops;
int nc_packet8_path_test_ipv6_parse(nc_span,unsigned eth_index,bool *tentative,size_t *matching_rows);
int nc_packet8_path_test_wait_ipv6(unsigned eth_index,const nc_packet8_ipv6_wait_ops *,void *);
nc_status nc_packet8_path_test_open(const nc_settings *,const nc_netplan *,unsigned,
    unsigned,const char *,const nc_packet8_path_test_ops *,void *,nc_packet8_path **);
/* Defaults are copied into each newly opened router path, including userdata.
 * Resetting them never changes a live path or its cleanup. */
void nc_packet8_path_test_router_ops(const nc_packet8_path_test_ops *,void *);
nc_status nc_packet8_path_test_open_router(const nc_settings *,const nc_netplan *,unsigned,
    const nc_packet8_path_test_ops *,void *,nc_packet8_path **,const char **stage);
#endif
#endif
