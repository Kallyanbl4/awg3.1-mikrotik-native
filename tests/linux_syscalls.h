#ifndef NC_TEST_LINUX_SYSCALLS_H
#define NC_TEST_LINUX_SYSCALLS_H
#ifndef NC_TESTING
#error "Linux syscall doubles are test-only"
#endif
#include "nc/base.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <pthread.h>
#include <sched.h>
#include <sys/resource.h>
#include <linux/capability.h>
#include <stdio.h>
#include <dirent.h>
/* call_index=0 fails every matching call; positive indexes fail exactly once.
 * name=NULL disables injection in both modes. */
void nc_test_syscall_fail(const char *name, int errno_value, unsigned call_index);
size_t nc_test_open_fds(void);
unsigned nc_test_tun_writes(void);
void nc_test_linux_reset(void);
typedef struct {
    uint64_t effective,permitted,inheritable,bounding,ambient;
    unsigned last,dumpable;
    bool no_new_privs;
} nc_test_caps_state;
void nc_test_caps_config(nc_test_caps_state state,bool enforce_network);
nc_test_caps_state nc_test_caps_snapshot(void);
int nc_test_capget(struct __user_cap_header_struct *header,struct __user_cap_data_struct *data);
int nc_test_capset(struct __user_cap_header_struct *header,const struct __user_cap_data_struct *data);
int nc_test_caps_prctl(int option,unsigned long arg2,unsigned long arg3,unsigned long arg4,unsigned long arg5);
/* Real fd lifetime with owner network doubles; no IP network permission. */
void nc_test_sender_sockets(bool enabled);
/* Real loopback bind/connect across rebind, scripted owner reads and time. */
void nc_test_loopback_senders(bool enabled);
/* RX payload still uses the sequential read fixture; a real eventfd supplies
 * only poll readiness, including fresh empty descriptors after rebind. Enable
 * with no owned descriptors and inspect the syscall journal only when quiescent. */
void nc_test_rx_reader_events(bool enabled);
/* Opt-in real loopback UDP/clock/poll/signals with the same syscall journal.
 * Must be toggled only with no owned fixture descriptors. */
void nc_test_real_udp(bool enabled);
void *nc_test_pool_ring_calloc(size_t count,size_t size);
int nc_test_pthread_create(pthread_t *thread,const pthread_attr_t *attributes,
                          void *(*entry)(void *),void *argument);
/* Cold thread-exit fixture; synchronized independently from the I/O journal. */
void nc_test_getrusage_config(const struct rusage *usage,int error);
unsigned nc_test_getrusage_calls(void);
int nc_test_getrusage(int who,struct rusage *usage);
/* Independent synchronized startup/exit priority fixture, no real nice changes. */
typedef struct { pthread_t thread; long tid; int which,who,value,error,previous; } nc_test_priority_call;
void nc_test_priority_config(int value,int set_error,int get_error);
void nc_test_priority_fail_value(int value,int error);
size_t nc_test_priority_snapshot(nc_test_priority_call *out,size_t capacity);
int nc_test_setpriority(int which,id_t who,int value);
int nc_test_getpriority(int which,id_t who);
/* Scheduler state is per thread and inherited only by its own children. */
typedef struct {
    pthread_t thread;long tid;pid_t pid;int policy,priority,error,previous;
    size_t affinity_calls;
} nc_test_sched_call;
void nc_test_sched_config(int initial,int set_error,int get_error);
void nc_test_sched_fail_call(unsigned call,int error);
size_t nc_test_sched_snapshot(nc_test_sched_call *out,size_t capacity);
unsigned nc_test_sched_get_calls(void);
int nc_test_sched_setscheduler(pid_t pid,int policy,const struct sched_param *parameter);
int nc_test_sched_getscheduler(pid_t pid);
/* Cold formatter only; emits the same row used by the final runtime report. */
void nc_test_thread_cpu_row(FILE *stream,const char *role,uint64_t user_us,uint64_t sys_us,
                           uint64_t vcsw,uint64_t ivcsw,uint64_t packets,uint64_t errors,int nice);
/* Observe actual Linux adapter erasures while retaining the real crypto wipe. */
void nc_test_linux_wipe(void *data, size_t len);
void nc_test_wipe_hook(void (*hook)(void *, size_t));
int nc_test_preexisting_tun(void);
unsigned nc_test_calls(const char *name);
/* Separate synchronized journal: affinity is called by actual worker threads.
 * The legacy syscall journal remains owner-only. Snapshot after start/join. */
typedef struct {
    char name[32]; pthread_t thread; unsigned cpu;
    size_t prior_syscalls, mask_bytes; int error; long tid;
    unsigned char mask[128];
} nc_test_affinity_call;
void nc_test_affinity_config(uint64_t allowed, int get_error, unsigned fail_cpu,
                             int set_error, int restore_error);
/* Override the complete original mask, including high bits, for mask policy tests. */
void nc_test_affinity_mask_config(const void *mask, size_t bytes);
/* Fail the selected mask-set call, counting from this configuration. */
void nc_test_affinity_mask_fail(unsigned call, int error);
size_t nc_test_affinity_snapshot(nc_test_affinity_call *out, size_t capacity);
int nc_test_affinity_get(void *mask, size_t bytes);
int nc_test_affinity_set(unsigned cpu);
int nc_test_affinity_set_tid(long tid, unsigned cpu);
int nc_test_affinity_mask_tid(long tid, const void *mask, size_t bytes);
int nc_test_affinity_restore_tid(long tid, const void *mask, size_t bytes);
int nc_test_affinity_restore(const void *mask, size_t bytes);
/* Journal records syscall arguments/effects produced by real runtime code. */
typedef struct {
    char name[24]; int fd, arg; unsigned flags;
    nc_endpoint endpoint; nc_cidr route; nc_ipaddr gateway; unsigned oif;
    const void *buffer; /* Actual syscall buffer, for placement/alias checks. */
    size_t len; uint8_t data[2048];
} nc_test_call;
extern nc_test_call nc_test_journal[2048];
extern size_t nc_test_journal_count;
void nc_test_config_input(nc_span text);
void nc_test_second_config_input(nc_span text);
void nc_test_third_config_input(nc_span text);
int nc_test_fstat(int fd,struct stat *info);
void nc_test_forwarding(const char *path, const char *value);
void nc_test_send_short(bool tun);
void nc_test_signal_short_read(void);
void nc_test_tun_again_once(void);
void nc_test_ack_mode(unsigned mode);
void nc_test_ack_at(unsigned mode, unsigned request_index);
enum nc_test_nl_create { NC_TEST_NL_EXACT, NC_TEST_NL_NEIGHBOR, NC_TEST_NL_DUMP_INTERRUPTED };
void nc_test_lose_create_ack(unsigned request, int error, enum nc_test_nl_create result);
bool nc_test_nl_create_present(void);
void nc_test_egress_preflight(bool custom_rule, bool used_table);
void nc_test_egress_rule_priorities(uint32_t local, uint32_t main, uint32_t fallback);
/* Kernel-boundary fixtures for the optional final own-TUN link snapshot. */
enum nc_test_link_mode {
    NC_TEST_LINK_OK, NC_TEST_LINK_NO_STATS, NC_TEST_LINK_SHORT_STATS, NC_TEST_LINK_DUP_STATS,
    NC_TEST_LINK_NO_TXQLEN, NC_TEST_LINK_SHORT_TXQLEN, NC_TEST_LINK_DUP_TXQLEN,
    NC_TEST_LINK_WRONG_SENDER, NC_TEST_LINK_WRONG_SEQ, NC_TEST_LINK_WRONG_PORT,
    NC_TEST_LINK_WRONG_INDEX, NC_TEST_LINK_WRONG_NAME, NC_TEST_LINK_TRUNCATED,
    NC_TEST_LINK_OVERSIZED, NC_TEST_LINK_BAD_LENGTH, NC_TEST_LINK_BAD_ATTR,
    NC_TEST_LINK_TIMEOUT, NC_TEST_LINK_ERROR, NC_TEST_LINK_WRONG_FAMILY,
    NC_TEST_LINK_TRAILING, NC_TEST_LINK_WRONG_TYPE, NC_TEST_LINK_DUP_NAME,
    NC_TEST_LINK_SHORT_INFO, NC_TEST_LINK_NO_NAME, NC_TEST_LINK_CTRUNC, NC_TEST_LINK_MULTICAST
};
void nc_test_link_reply(unsigned mode, const uint64_t stats[8], uint32_t txqlen);
void nc_test_txqlen_readback(int value, int error);
void nc_test_tun_gso_features(unsigned features);
/* Cold sysfs fixtures only; no real /sys access or directory descriptors. */
void nc_test_net_interfaces(const char *const *names, size_t count);
void nc_test_rps_readback(bool tun, const char *value);
void nc_test_rps_short_write(bool tun);
size_t nc_test_open_dirs(void);
DIR *nc_test_opendir(const char *path);
struct dirent *nc_test_readdir(DIR *dir);
int nc_test_closedir(DIR *dir);
void nc_test_rx(nc_span data, nc_endpoint from, unsigned flags);
/* Repeat this datagram after finite fixtures drain; poll remains readable. */
void nc_test_rx_continuous(nc_span data, nc_endpoint from, unsigned flags);
void nc_test_rx_metadata(unsigned family, socklen_t name_len, unsigned reported_len);
void nc_test_rx_control(nc_span bytes, size_t returned_len);
void nc_test_batch_result(int result);
void nc_test_batch_result_at(int result, unsigned call_index);
void nc_test_batch_limit(unsigned count);
size_t nc_test_rx_available(void);
/* Recycle a consumed RX script and owner journal, keeping live descriptors. */
void nc_test_rx_checkpoint(void);
void nc_test_receive_hook(void (*hook)(void));
/* Sequential resource-failure injection: never starts a real reader over the
 * global syscall fixture. Successful concurrency belongs to production stress. */
enum {
    NC_TEST_RX_ALLOC=1, NC_TEST_RX_MUTEX, NC_TEST_RX_READY, NC_TEST_RX_CONTROL,
    NC_TEST_RX_ATTR, NC_TEST_RX_STACK_SET, NC_TEST_RX_GUARD_SET,
    NC_TEST_RX_STACK_GET, NC_TEST_RX_GUARD_GET, NC_TEST_RX_CREATE,
    NC_TEST_RX_CPU_COND
};
void nc_test_rx_worker_fail(unsigned step,int error);
int nc_test_rx_worker_fault(unsigned step);
unsigned nc_test_rx_worker_fault_hits(void);
void nc_test_tun_rx(nc_span ip);
/* Callback runs only after a complete successful mock TUN write. */
void nc_test_tun_write_hook(void (*hook)(nc_span));
/* Runs before every TUN attempt, including injected AGAIN and short writes. */
void nc_test_tun_attempt_hook(void (*hook)(nc_span));
void nc_test_poll_script(unsigned count, void (*hook)(unsigned));
struct nc_tun_writer;
/* Opt-in only: poll the single actual ready fd returned by this captured
 * writer. All other descriptors retain the legacy synthetic semantics. */
void nc_test_writer_ready_poll(const struct nc_tun_writer *writer);
void nc_test_clock(nc_time now);
/* Exact/invalid raw samples for clock-cache precision and range tests. */
void nc_test_clock_timespec(struct timespec mono, struct timespec real);
void nc_test_diag_clock(uint64_t ns, uint64_t step);
int nc_test_diag_clock_gettime(clockid_t clock, struct timespec *time);
void nc_test_poll_ready(short udp, short tun);
void nc_test_poll_fault(short events);
/* Override one fd's returned revents after ordinary fixture readiness. Up to
 * eight descriptors; fd=-1 clears all overrides. Owner-only, no real poll. */
void nc_test_poll_override(int fd,short events);
/* PACKET_RX_RING kernel boundary: no actual packet socket or network access. */
void *nc_test_rx_ring_frame(unsigned index,nc_span ethernet,unsigned status);
unsigned nc_test_rx_ring_status(unsigned index);
unsigned nc_test_rx_ring_filter(nc_span ethernet);
bool nc_test_rx_ring_udp_drop(void);
void nc_test_rx_ring_drops(unsigned drops);
void nc_test_rx_ring_monitor(unsigned type);
void nc_test_rx_ring_stale(bool enabled);
size_t nc_test_rx_ring_mappings(void);
void *nc_test_mmap(void *address,size_t length,int protection,int flags,int fd,off_t offset);
int nc_test_munmap(void *address,size_t length);
long nc_test_sysconf(int name);
int nc_test_socket(int domain, int type, int protocol);
int nc_test_setsockopt(int fd, int level, int name, const void *value, socklen_t size);
/* Optional accounting readback; injected payload/error stays at syscall boundary. */
void nc_test_socket_option(int name, const void *value, socklen_t len, int error);
void nc_test_rcvbuf_limits(int normal, int forced, int force_error);
void nc_test_gro_option(int set_error, int get_error, int value, socklen_t len);
int nc_test_getsockopt(int fd, int level, int name, void *value, socklen_t *len);
int nc_test_connect(int fd, const struct sockaddr *addr, socklen_t len);
int nc_test_bind(int fd, const struct sockaddr *addr, socklen_t len);
int nc_test_getsockname(int fd, struct sockaddr *addr, socklen_t *len);
int nc_test_open(const char *path, int flags);
int nc_test_close(int fd);
int nc_test_ioctl(int fd, unsigned long request, void *arg);
ssize_t nc_test_send(int fd, const void *data, size_t len, int flags);
ssize_t nc_test_sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *to, socklen_t size);
ssize_t nc_test_recvmsg(int fd, struct msghdr *msg, int flags);
int nc_test_recvmmsg(int fd, struct mmsghdr *msgs, unsigned count, int flags, struct timespec *timeout);
ssize_t nc_test_read(int fd, void *data, size_t len);
ssize_t nc_test_write(int fd, const void *data, size_t len);
int nc_test_clock_gettime(clockid_t clock, struct timespec *time);
int nc_test_poll(struct pollfd *fds, nfds_t count, int timeout);
int nc_test_epoll_create1(int flags);
int nc_test_epoll_ctl(int epfd, int operation, int fd, struct epoll_event *event);
int nc_test_epoll_wait(int epfd, struct epoll_event *events, int capacity, int timeout);
/* Override one wait, including a zero-event timeout. The normal path shares
 * fixture readiness and hooks with poll, without calling the poll double. */
void nc_test_epoll_events(const struct epoll_event *events, unsigned count);
int nc_test_sigprocmask(int how, const sigset_t *set, sigset_t *old);
int nc_test_signalfd(int fd, const sigset_t *set, int flags);
#endif
