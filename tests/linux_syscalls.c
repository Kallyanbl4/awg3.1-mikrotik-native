#include "linux_syscalls.h"
#include "../src/linux/loop_wait.h"
#include "support.h"
#include "../src/linux/tun_writer.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/udp.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>

enum { UDP=1, TUN, NETLINK, CONFIG, SYSCTL, SIGNAL, RPS, EPOLL, PACKET, MONITOR };
static struct { int kind, rcvbuf, gro, flags; unsigned rps_index; bool native; nc_endpoint connected; uint16_t port; size_t offset; const char *value; nc_span file;
    bool drop_filter,vnet_hdr; unsigned packet_protocol;
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
    unsigned tun_flags;
#endif
} fds[256];
static struct { bool used; int fd; struct epoll_event event; } epoll_set[256][NC_LOOP_WAIT_MAX];
static struct epoll_event epoll_override[NC_LOOP_WAIT_MAX];
static unsigned epoll_override_count;
static bool epoll_override_set;
static const char *failure; static int failure_errno; static unsigned failure_n, failure_calls;
static nc_test_caps_state capabilities;
static bool enforce_network_caps;
static nc_span config, second_config, third_config;
static int normal_rcvbuf_limit, forced_rcvbuf_limit, force_rcvbuf_error;
static int gro_set_error, gro_get_error, gro_value;
static socklen_t gro_len;
static struct { int name,error; socklen_t len; uint8_t value[128]; } socket_options[4];
static size_t stdin_offset;
static struct {
    struct tpacket_req request;
    struct sock_filter filter[128]; unsigned filter_length;
    uint8_t *mapping; size_t length; int fd; unsigned drops,monitor_type;
    bool stale;
} rx_ring;
static const char *forward_path, *forward_value;
static bool short_udp, short_tun, short_signal, tun_collision, tun_again;
static unsigned ack_mode, ack_at, netlink_n, poll_n, poll_max;
static struct {
    unsigned at;
    int error;
    enum nc_test_nl_create result;
    bool present;
    _Alignas(struct nlmsghdr) uint8_t bytes[512];
} lost_create;
static bool egress_custom_rule,egress_used_table,egress_routeros_rules;
static uint32_t egress_rule_priorities[4];
static void (*poll_hook)(unsigned);
static int native_writer_ready=-1;
static bool sender_sockets,loopback_senders;
static bool rx_reader_events;
static bool real_udp;
static unsigned native_ready_queries;
static nc_time clock_now;
static bool clock_raw;
static struct timespec clock_mono,clock_real;
static uint64_t diag_ns, diag_step;
static short udp_ready, tun_ready, poll_fault;
static struct { int fd;short events; } poll_overrides[8];
static size_t poll_override_count;
static sigset_t signal_mask;
typedef struct { uint8_t data[65536], control[128]; size_t len, control_len, returned_control; nc_endpoint from; unsigned flags, family, reported_len; socklen_t name_len; bool reported; } packet;
static packet continuous_rx; static bool continuous_ready;
static packet rx[544], tun_rx[128]; static size_t rx_n, rx_pos, tun_n, tun_pos;
static int batch_result; static unsigned batch_result_index, batch_calls, batch_limit;
static void (*receive_hook)(void);
static unsigned worker_fault_step,worker_fault_hits; static int worker_fault_error;
static void (*tun_write_hook)(nc_span);
static void (*tun_attempt_hook)(nc_span);
static void (*wipe_hook)(void *,size_t);
static uint8_t nl_request[2048]; static size_t nl_len;
static unsigned link_mode;
static uint64_t link_stats[8]; static uint32_t link_txqlen;
static bool txqlen_override; static int txqlen_value,txqlen_error;
static unsigned tun_gso_features;
static struct { bool opened; size_t count,position; char names[32][256]; struct dirent entry; } net_dir;
static char rps_written[2][10];
static const char *rps_readback[2];
static bool rps_short[2];
nc_test_call nc_test_journal[2048]; size_t nc_test_journal_count;
static pthread_mutex_t affinity_mutex=PTHREAD_MUTEX_INITIALIZER;
static nc_test_affinity_call affinity_journal[64];
static size_t affinity_count;
static uint64_t affinity_allowed=UINT64_MAX;
static int affinity_get_error,affinity_set_error,affinity_restore_error;
static unsigned affinity_fail_cpu=UINT_MAX;
static bool affinity_mask_override;
static unsigned char affinity_original[128];
static unsigned affinity_mask_calls,affinity_mask_fail_call;
static int affinity_mask_error;
static pthread_mutex_t usage_mutex=PTHREAD_MUTEX_INITIALIZER;
static struct rusage usage_fixture;
static int usage_error;
static unsigned usage_calls;
static pthread_mutex_t priority_mutex=PTHREAD_MUTEX_INITIALIZER;
static nc_test_priority_call priority_journal[128];
static size_t priority_count;
static int priority_value,priority_set_error,priority_get_error,priority_value_error;
static int priority_fail_value;
static bool priority_fail_value_set;
static unsigned priority_generation;
static _Thread_local unsigned priority_thread_generation;
static _Thread_local int priority_thread_value;
/* Linux pthread creation inherits the creator's per-thread nice. Keep this
 * separate from the setpriority journal so an omitted reset is observable. */
static int priority_current_locked(void) {
    if (priority_thread_generation!=priority_generation) {
        priority_thread_generation=priority_generation;priority_thread_value=priority_value;
    }
    return priority_thread_value;
}
void nc_test_priority_config(int value,int set_error,int get_error) {
    NC_ASSERT(!pthread_mutex_lock(&priority_mutex));
    priority_value=value;priority_set_error=set_error;priority_get_error=get_error;
    priority_fail_value_set=false;priority_value_error=0;priority_count=0;++priority_generation;
    memset(priority_journal,0,sizeof priority_journal);
    NC_ASSERT(!pthread_mutex_unlock(&priority_mutex));
}
void nc_test_priority_fail_value(int value,int error) {
    NC_ASSERT(!pthread_mutex_lock(&priority_mutex));
    priority_fail_value=value;priority_value_error=error;priority_fail_value_set=true;
    NC_ASSERT(!pthread_mutex_unlock(&priority_mutex));
}
size_t nc_test_priority_snapshot(nc_test_priority_call *out,size_t capacity) {
    NC_ASSERT(!pthread_mutex_lock(&priority_mutex));
    size_t count=priority_count;
    if (out) memcpy(out,priority_journal,(count<capacity ? count : capacity)*sizeof *out);
    NC_ASSERT(!pthread_mutex_unlock(&priority_mutex));return count;
}
int nc_test_setpriority(int which,id_t who,int value) {
    NC_ASSERT(!pthread_mutex_lock(&priority_mutex));
    NC_ASSERT(priority_count<sizeof priority_journal/sizeof priority_journal[0]);
    int error=priority_set_error ? priority_set_error :
        (priority_fail_value_set && value==priority_fail_value ? priority_value_error : 0);
    priority_journal[priority_count++]=(nc_test_priority_call){
        .thread=pthread_self(),.tid=syscall(SYS_gettid),.which=which,.who=(int)who,.value=value,.error=error,
        .previous=priority_current_locked()};
    if (!error) priority_thread_value=value;
    NC_ASSERT(!pthread_mutex_unlock(&priority_mutex));
    if (error) {errno=error;return -1;}return 0;
}
int nc_test_getpriority(int which,id_t who) {
    NC_ASSERT(which==PRIO_PROCESS && who==(id_t)syscall(SYS_gettid));
    NC_ASSERT(!pthread_mutex_lock(&priority_mutex));
    int value=priority_current_locked(),error=priority_get_error;
    NC_ASSERT(!pthread_mutex_unlock(&priority_mutex));
    if (error) {errno=error;return -1;}return value;
}
static pthread_mutex_t sched_mutex=PTHREAD_MUTEX_INITIALIZER;
static nc_test_sched_call sched_journal[128];
static size_t sched_count;
static int sched_initial,sched_set_error,sched_get_error,sched_call_error;
static unsigned sched_generation,sched_get_calls,sched_fail_call;
static _Thread_local unsigned sched_thread_generation;
static _Thread_local int sched_thread_policy;
static int sched_current_locked(void) {
    if (sched_thread_generation!=sched_generation) {
        sched_thread_generation=sched_generation;sched_thread_policy=sched_initial;
    }
    return sched_thread_policy;
}
void nc_test_sched_config(int initial,int set_error,int get_error) {
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));
    sched_initial=initial;sched_set_error=set_error;sched_get_error=get_error;
    sched_count=0;sched_get_calls=sched_fail_call=0;sched_call_error=0;++sched_generation;
    memset(sched_journal,0,sizeof sched_journal);
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));
}
void nc_test_sched_fail_call(unsigned call,int error) {
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));
    sched_fail_call=call;sched_call_error=error;
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));
}
size_t nc_test_sched_snapshot(nc_test_sched_call *out,size_t capacity) {
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));size_t count=sched_count;
    if (out) memcpy(out,sched_journal,(count<capacity ? count : capacity)*sizeof *out);
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));return count;
}
unsigned nc_test_sched_get_calls(void) {
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));unsigned count=sched_get_calls;
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));return count;
}
int nc_test_sched_setscheduler(pid_t pid,int policy,const struct sched_param *parameter) {
    NC_ASSERT(pid==0 && parameter);
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));
    NC_ASSERT(sched_count<sizeof sched_journal/sizeof sched_journal[0]);
    int error=sched_set_error ? sched_set_error :
        (sched_fail_call==sched_count+1 ? sched_call_error : 0);
    sched_journal[sched_count++]=(nc_test_sched_call){
        .thread=pthread_self(),.tid=syscall(SYS_gettid),.pid=pid,.policy=policy,
        .priority=parameter->sched_priority,.error=error,.previous=sched_current_locked(),
        .affinity_calls=nc_test_affinity_snapshot(NULL,0)};
    if (!error) sched_thread_policy=policy;
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));
    if (error) {errno=error;return -1;}return 0;
}
int nc_test_sched_getscheduler(pid_t pid) {
    NC_ASSERT(pid==0);
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));++sched_get_calls;
    int value=sched_current_locked(),error=sched_get_error;
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));
    if (error) {errno=error;return -1;}return value;
}
void nc_test_getrusage_config(const struct rusage *usage,int error) {
    NC_ASSERT(!pthread_mutex_lock(&usage_mutex));
    usage_fixture=usage ? *usage : (struct rusage){0};usage_error=error;usage_calls=0;
    NC_ASSERT(!pthread_mutex_unlock(&usage_mutex));
}
unsigned nc_test_getrusage_calls(void) {
    NC_ASSERT(!pthread_mutex_lock(&usage_mutex));unsigned count=usage_calls;
    NC_ASSERT(!pthread_mutex_unlock(&usage_mutex));return count;
}
int nc_test_getrusage(int who,struct rusage *usage) {
    NC_ASSERT(who==RUSAGE_THREAD && usage);
    NC_ASSERT(!pthread_mutex_lock(&usage_mutex));++usage_calls;
    *usage=usage_fixture;int error=usage_error;
    NC_ASSERT(!pthread_mutex_unlock(&usage_mutex));
    if (error) { errno=error;return -1; }
    return 0;
}
static void affinity_mask(void *mask,size_t bytes) {
    if (affinity_mask_override) {
        NC_ASSERT(bytes<=sizeof affinity_original);memcpy(mask,affinity_original,bytes);return;
    }
    memset(mask,0,bytes);
    for (unsigned cpu=0;cpu<64 && cpu/8<bytes;++cpu)
        if (affinity_allowed&(UINT64_C(1)<<cpu)) ((unsigned char *)mask)[cpu/8]|=(unsigned char)(1u<<(cpu%8));
    /* Preserve a high CPU bit too: restoring only the requested 0..63 range
     * would silently narrow the caller's original mask. */
    if (bytes>8) ((unsigned char *)mask)[bytes-1]=0x80;
}
static void affinity_record(const char *name,unsigned cpu,size_t bytes,int error) {
    NC_ASSERT(affinity_count<64);
    nc_test_affinity_call *r=&affinity_journal[affinity_count++];memset(r,0,sizeof *r);
    snprintf(r->name,sizeof r->name,"%s",name);r->thread=pthread_self();r->cpu=cpu;
    r->prior_syscalls=nc_test_journal_count;r->mask_bytes=bytes;r->error=error;
}
void nc_test_affinity_config(uint64_t allowed,int get_error,unsigned fail_cpu,int set_error,int restore_error) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    affinity_allowed=allowed;affinity_get_error=get_error;affinity_fail_cpu=fail_cpu;
    affinity_set_error=set_error;affinity_restore_error=restore_error;
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
}
void nc_test_affinity_mask_config(const void *mask,size_t bytes) {
    NC_ASSERT(mask && bytes==sizeof affinity_original);
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    memcpy(affinity_original,mask,bytes);affinity_mask_override=true;
    affinity_allowed=0;
    for (unsigned cpu=0;cpu<64;++cpu)
        if (affinity_original[cpu/8]&(unsigned char)(1u<<(cpu%8))) affinity_allowed|=UINT64_C(1)<<cpu;
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
}
void nc_test_affinity_mask_fail(unsigned call,int error) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    affinity_mask_calls=0;affinity_mask_fail_call=call;affinity_mask_error=error;
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
}
size_t nc_test_affinity_snapshot(nc_test_affinity_call *out,size_t capacity) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    size_t count=affinity_count,n=count<capacity ? count : capacity;
    if (n) { NC_ASSERT(out);memcpy(out,affinity_journal,n*sizeof *out); }
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));return count;
}
int nc_test_affinity_get(void *mask,size_t bytes) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    int error=affinity_get_error;
    if (!mask || bytes!=128) error=EINVAL;
    affinity_record("sched_getaffinity",UINT_MAX,bytes,error);
    if (!error) affinity_mask(mask,bytes);
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    if (error) { errno=error;return -1; } return 0;
}
int nc_test_affinity_set(unsigned cpu) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    int error=cpu==affinity_fail_cpu ? affinity_set_error : 0;
    if (cpu>=64 || !(affinity_allowed&(UINT64_C(1)<<cpu))) error=EINVAL;
    affinity_record("sched_setaffinity",cpu,0,error);
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    if (error) { errno=error;return -1; } return 0;
}
int nc_test_affinity_restore(const void *mask,size_t bytes) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    unsigned char expected[128];affinity_mask(expected,sizeof expected);
    int error=affinity_restore_error;
    if (!mask || bytes!=sizeof expected || memcmp(mask,expected,sizeof expected)) error=EINVAL;
    affinity_record("sched_restoreaffinity",UINT_MAX,bytes,error);
    if (mask && bytes==sizeof affinity_journal[0].mask) memcpy(affinity_journal[affinity_count-1].mask,mask,bytes);
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    if (error) { errno=error;return -1; } return 0;
}
int nc_test_affinity_set_tid(long tid,unsigned cpu) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    int error=cpu==affinity_fail_cpu ? affinity_set_error : 0;
    unsigned char expected[128];affinity_mask(expected,sizeof expected);
    if (tid<0 || cpu>=1024 || !(expected[cpu/8]&(unsigned char)(1u<<(cpu%8)))) error=EINVAL;
    affinity_record("sched_setaffinity_tid",cpu,0,error);affinity_journal[affinity_count-1].tid=tid;
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    if (error) { errno=error;return -1; } return 0;
}
int nc_test_affinity_mask_tid(long tid,const void *mask,size_t bytes) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    unsigned char expected[128];affinity_mask(expected,sizeof expected);
    int error=++affinity_mask_calls==affinity_mask_fail_call ? affinity_mask_error : 0;
    if (tid<0 || !mask || bytes!=sizeof expected) error=EINVAL;
    else {
        bool any=false;
        for (size_t i=0;i<bytes;++i) {
            unsigned char value=((const unsigned char *)mask)[i];
            if (value&~expected[i]) error=EINVAL;
            any=any || value!=0;
        }
        if (!any) error=EINVAL;
    }
    affinity_record("sched_maskaffinity_tid",UINT_MAX,bytes,error);
    nc_test_affinity_call *note=&affinity_journal[affinity_count-1];note->tid=tid;
    if (mask && bytes==sizeof note->mask) memcpy(note->mask,mask,bytes);
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    if (error) { errno=error;return -1; } return 0;
}
int nc_test_affinity_restore_tid(long tid,const void *mask,size_t bytes) {
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    unsigned char expected[128];affinity_mask(expected,sizeof expected);
    int error=affinity_restore_error;
    if (tid<0 || !mask || bytes!=sizeof expected || memcmp(mask,expected,sizeof expected)) error=EINVAL;
    affinity_record("sched_restoreaffinity_tid",UINT_MAX,bytes,error);affinity_journal[affinity_count-1].tid=tid;
    if (mask && bytes==sizeof affinity_journal[0].mask) memcpy(affinity_journal[affinity_count-1].mask,mask,bytes);
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    if (error) { errno=error;return -1; } return 0;
}
static nc_test_call *record(const char *name,int fd) {
    NC_ASSERT(nc_test_journal_count<2048);
    nc_test_call *r=&nc_test_journal[nc_test_journal_count++]; memset(r,0,sizeof *r);
    snprintf(r->name,sizeof r->name,"%s",name); r->fd=fd; return r;
}
static bool fail(const char *name) {
    if (failure && !strcmp(name,failure) && (!failure_n || ++failure_calls==failure_n)) { errno=failure_errno; return true; }
    return false;
}
void *nc_test_pool_ring_calloc(size_t count,size_t size) {
    return fail("pool_ring") ? NULL : calloc(count,size);
}
void nc_test_caps_config(nc_test_caps_state state,bool enforce_network) {
    capabilities=state;
    enforce_network_caps=enforce_network;
}
nc_test_caps_state nc_test_caps_snapshot(void) { return capabilities; }
static bool cap_effective(unsigned cap) { return (capabilities.effective>>cap)&1u; }
int nc_test_capget(struct __user_cap_header_struct *header,struct __user_cap_data_struct *data) {
    record("capget",header->pid);
    NC_ASSERT(header->pid==0 && header->version==_LINUX_CAPABILITY_VERSION_3);
    if (fail("capget")) return -1;
    for (unsigned i=0;i<_LINUX_CAPABILITY_U32S_3;++i)
        data[i]=(struct __user_cap_data_struct){
            (uint32_t)(capabilities.effective>>(32*i)),
            (uint32_t)(capabilities.permitted>>(32*i)),
            (uint32_t)(capabilities.inheritable>>(32*i))
        };
    return 0;
}
int nc_test_capset(struct __user_cap_header_struct *header,const struct __user_cap_data_struct *data) {
    nc_test_call *r=record("capset",header->pid);
    NC_ASSERT(header->pid==0 && header->version==_LINUX_CAPABILITY_VERSION_3);
    r->len=_LINUX_CAPABILITY_U32S_3*sizeof *data;
    memcpy(r->data,data,r->len);
    if (fail("capset")) return -1;
    uint64_t effective=data[0].effective | (uint64_t)data[1].effective<<32;
    uint64_t permitted=data[0].permitted | (uint64_t)data[1].permitted<<32;
    uint64_t inheritable=data[0].inheritable | (uint64_t)data[1].inheritable<<32;
    if ((effective&~permitted) || (permitted&~capabilities.permitted) ||
        (inheritable&~capabilities.inheritable)) { errno=EPERM; return -1; }
    capabilities.effective=effective;
    capabilities.permitted=permitted;
    capabilities.inheritable=inheritable;
    capabilities.ambient&=permitted&inheritable;
    return 0;
}
int nc_test_caps_prctl(int option,unsigned long arg2,unsigned long arg3,unsigned long arg4,unsigned long arg5) {
    nc_test_call *r=record("prctl",-1);
    r->arg=option; r->oif=(unsigned)arg2; r->flags=(unsigned)arg3;
    NC_ASSERT(!arg4 && !arg5);
    switch (option) {
    case PR_CAPBSET_READ:
        NC_ASSERT(!arg3);
        if (fail("capbset_read")) return -1;
        if (arg2>capabilities.last) { errno=EINVAL; return -1; }
        return (capabilities.bounding>>arg2)&1u;
    case PR_CAPBSET_DROP:
        NC_ASSERT(!arg3 && arg2<=capabilities.last);
        if (fail("capbset_drop")) return -1;
        if (!cap_effective(CAP_SETPCAP)) { errno=EPERM; return -1; }
        capabilities.bounding&=~(UINT64_C(1)<<arg2);
        return 0;
    case PR_SET_NO_NEW_PRIVS:
        NC_ASSERT(arg2==1 && !arg3);
        if (fail("no_new_privs")) return -1;
        capabilities.no_new_privs=true;
        return 0;
    case PR_SET_DUMPABLE:
        NC_ASSERT(!arg2 && !arg3);
        if (fail("dumpable")) return -1;
        capabilities.dumpable=0;
        return 0;
    case PR_CAP_AMBIENT:
        NC_ASSERT(arg2==PR_CAP_AMBIENT_CLEAR_ALL && !arg3);
        if (fail("ambient_clear")) return -1;
        capabilities.ambient=0;
        return 0;
    default:
        NC_ASSERT(false);
        errno=EINVAL;
        return -1;
    }
}
static int allocate(int kind) {
    for (int i=10;i<256;++i) if (!fds[i].kind) { fds[i].kind=kind; return i; }
    NC_ASSERT(false); return -1;
}
void nc_test_syscall_fail(const char *name,int error,unsigned index) { failure=name; failure_errno=error; failure_n=index; failure_calls=0; }
size_t nc_test_rx_ring_mappings(void) { return rx_ring.mapping ? 1u : 0u; }
void nc_test_rx_ring_stale(bool enabled) { rx_ring.stale=enabled; }
void *nc_test_rx_ring_frame(unsigned index,nc_span bytes,unsigned status) {
    NC_ASSERT(rx_ring.mapping && index<rx_ring.request.tp_frame_nr);
    size_t offset=(size_t)index*rx_ring.request.tp_frame_size;
    NC_ASSERT(offset+rx_ring.request.tp_frame_size<=rx_ring.length);
    struct tpacket2_hdr *h=(void *)(rx_ring.mapping+offset);
    memset(h,0,rx_ring.request.tp_frame_size);
    h->tp_mac=(unsigned short)TPACKET_ALIGN(TPACKET2_HDRLEN);
    h->tp_net=(unsigned short)(h->tp_mac+ETH_HLEN);
    NC_ASSERT(bytes.len<=rx_ring.request.tp_frame_size-h->tp_mac);
    if (bytes.len) memcpy((uint8_t *)h+h->tp_mac,bytes.data,bytes.len);
    h->tp_len=h->tp_snaplen=(unsigned)bytes.len;
    __atomic_store_n(&h->tp_status,status,__ATOMIC_RELEASE);
    return h;
}
unsigned nc_test_rx_ring_status(unsigned index) {
    NC_ASSERT(rx_ring.mapping && index<rx_ring.request.tp_frame_nr);
    struct tpacket2_hdr *h=(void *)(rx_ring.mapping+(size_t)index*rx_ring.request.tp_frame_size);
    return __atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);
}
void nc_test_rx_ring_drops(unsigned count) { rx_ring.drops=count; }
void nc_test_rx_ring_monitor(unsigned type) { rx_ring.monitor_type=type; }
bool nc_test_rx_ring_udp_drop(void) {
    for (unsigned i=10;i<256;++i) if (fds[i].kind==UDP && fds[i].drop_filter) return true;
    return false;
}
unsigned nc_test_rx_ring_filter(nc_span bytes) {
    uint32_t a=0;
    NC_ASSERT(rx_ring.filter_length);
    for (unsigned pc=0;pc<rx_ring.filter_length;++pc) {
        struct sock_filter f=rx_ring.filter[pc];
        switch (BPF_CLASS(f.code)) {
        case BPF_LD: {
            NC_ASSERT(BPF_MODE(f.code)==BPF_ABS);
            size_t width=BPF_SIZE(f.code)==BPF_B ? 1 : BPF_SIZE(f.code)==BPF_H ? 2 : 4;
            if (f.k>=0xfffff000u) { a=PACKET_HOST;break; }
            if (f.k>bytes.len || width>bytes.len-f.k) return 0;
            a=0;for(size_t j=0;j<width;++j) a=(a<<8)|bytes.data[f.k+j];break;
        }
        case BPF_ALU: NC_ASSERT(BPF_OP(f.code)==BPF_AND && BPF_SRC(f.code)==BPF_K);a&=f.k;break;
        case BPF_JMP: {
            if (BPF_OP(f.code)==BPF_JA) { pc+=f.k;break; }
            NC_ASSERT(BPF_SRC(f.code)==BPF_K);bool yes;
            switch (BPF_OP(f.code)) {
            case BPF_JEQ:yes=a==f.k;break;
            case BPF_JSET:yes=(a&f.k)!=0;break;
            case BPF_JGT:yes=a>f.k;break;
            case BPF_JGE:yes=a>=f.k;break;
            default:NC_ASSERT(false);return 0;
            }
            pc+=yes ? f.jt : f.jf;break;
        }
        case BPF_RET:NC_ASSERT(BPF_RVAL(f.code)==BPF_K);return f.k;
        default:NC_ASSERT(false);return 0;
        }
    }
    NC_ASSERT(false);return 0;
}
void *nc_test_mmap(void *address,size_t length,int protection,int flags,int fd,off_t offset) {
    nc_test_call *r=record("mmap",fd);r->len=length;r->flags=(unsigned)flags;r->arg=protection;
    NC_ASSERT(!address && !offset && fds[fd].kind==PACKET && !rx_ring.mapping &&
        protection==(PROT_READ|PROT_WRITE) && (flags&MAP_SHARED));
    if (fail("mmap")) return MAP_FAILED;
    NC_ASSERT(length==(size_t)rx_ring.request.tp_block_size*rx_ring.request.tp_block_nr);
    rx_ring.mapping=calloc(1,length);NC_ASSERT(rx_ring.mapping);rx_ring.length=length;rx_ring.fd=fd;
    if (rx_ring.stale) { const uint8_t stale[64]={0};nc_test_rx_ring_frame(0,(nc_span){stale,sizeof stale},TP_STATUS_USER); }
    return rx_ring.mapping;
}
int nc_test_munmap(void *address,size_t length) {
    record("munmap",-1)->len=length;
    NC_ASSERT(address==rx_ring.mapping && length==rx_ring.length);
    free(address);rx_ring.mapping=NULL;rx_ring.length=0;return 0;
}
long nc_test_sysconf(int name) {
    record("sysconf",-1)->arg=name;NC_ASSERT(name==_SC_PAGESIZE);
    if(fail("sysconf"))return -1;
    return sysconf(name);
}
size_t nc_test_open_fds(void) { size_t n=0; for (int i=10;i<256;++i) n+=fds[i].kind!=0; return n; }
unsigned nc_test_calls(const char *name) { unsigned n=0; for (size_t i=0;i<nc_test_journal_count;++i) n+=!strcmp(name,nc_test_journal[i].name); return n; }
unsigned nc_test_tun_writes(void) { return nc_test_calls("tun-write"); }
void nc_test_linux_wipe(void *data,size_t len) {
    if (wipe_hook) wipe_hook(data,len);
    nc_wipe(data,len);
}
void nc_test_wipe_hook(void (*hook)(void *,size_t)) { wipe_hook=hook; }
void nc_test_linux_reset(void) {
    nc_test_getrusage_config(NULL,0);
    nc_test_priority_config(0,0,0);
    nc_test_sched_config(SCHED_OTHER,0,0);
    nc_test_caps_config((nc_test_caps_state){.last=CAP_AUDIT_READ,.dumpable=1},false);
    NC_ASSERT(!nc_test_open_fds() && !nc_test_open_dirs() && !nc_test_rx_ring_mappings()); memset(fds,0,sizeof fds); nc_test_journal_count=0;
    memset(&rx_ring,0,sizeof rx_ring);
    memset(epoll_set,0,sizeof epoll_set);epoll_override_set=false;epoll_override_count=0;
    NC_ASSERT(!pthread_mutex_lock(&affinity_mutex));
    memset(affinity_journal,0,sizeof affinity_journal);affinity_count=0;affinity_allowed=UINT64_MAX;
    affinity_get_error=affinity_set_error=affinity_restore_error=0;affinity_fail_cpu=UINT_MAX;
    affinity_mask_override=false;memset(affinity_original,0,sizeof affinity_original);
    affinity_mask_calls=affinity_mask_fail_call=0;affinity_mask_error=0;
    NC_ASSERT(!pthread_mutex_unlock(&affinity_mutex));
    memset(socket_options,0,sizeof socket_options);
    diag_ns=1000000000; diag_step=1000; clock_raw=false;
    udp_ready=tun_ready=POLLIN|POLLOUT;
    poll_fault=0;poll_override_count=0;
    normal_rcvbuf_limit=forced_rcvbuf_limit=2097152; force_rcvbuf_error=0;
    gro_set_error=gro_get_error=0; gro_value=1; gro_len=sizeof(int);
    failure=NULL; config=second_config=third_config=(nc_span){0}; stdin_offset=0; forward_path=forward_value=NULL;
    short_udp=short_tun=short_signal=tun_collision=tun_again=false; ack_mode=ack_at=netlink_n=poll_n=poll_max=0; poll_hook=NULL;
    memset(&lost_create,0,sizeof lost_create);
    egress_custom_rule=egress_used_table=egress_routeros_rules=false;
    native_writer_ready=-1;native_ready_queries=0;sender_sockets=loopback_senders=real_udp=rx_reader_events=false;
    rx_n=rx_pos=tun_n=tun_pos=0; continuous_ready=false; memset(&continuous_rx,0,sizeof continuous_rx); nl_len=0; clock_now=(nc_time){1000,1700000000,0}; sigemptyset(&signal_mask);
    link_mode=NC_TEST_LINK_OK; memset(link_stats,0,sizeof link_stats); link_txqlen=500;
    txqlen_override=false; txqlen_value=txqlen_error=0;tun_gso_features=7;
    memset(&net_dir,0,sizeof net_dir);
    const char *const interfaces[]={".","..","lo","ncawg0","eth0"};
    nc_test_net_interfaces(interfaces,sizeof interfaces/sizeof interfaces[0]);
    memset(rps_written,0,sizeof rps_written); memset(rps_readback,0,sizeof rps_readback); memset(rps_short,0,sizeof rps_short);
    batch_result=-1; batch_result_index=batch_calls=0; batch_limit=32; receive_hook=NULL; tun_write_hook=tun_attempt_hook=NULL; wipe_hook=NULL;
    worker_fault_step=worker_fault_hits=0; worker_fault_error=0;
}
int nc_test_preexisting_tun(void) {
    NC_ASSERT(!tun_collision); tun_collision=true; return allocate(TUN);
}
void nc_test_config_input(nc_span text) { config=text; }
void nc_test_second_config_input(nc_span text) { second_config=text; }
void nc_test_third_config_input(nc_span text) { third_config=text; }
void nc_test_forwarding(const char *path,const char *value) { forward_path=path; forward_value=value; }
void nc_test_tun_again_once(void) { tun_again=true; }
void nc_test_send_short(bool tun) { if (tun) short_tun=true; else short_udp=true; }
void nc_test_signal_short_read(void) { short_signal=true; }
void nc_test_ack_mode(unsigned mode) { ack_mode=mode; }
void nc_test_ack_at(unsigned mode,unsigned index) { ack_mode=mode; ack_at=index; }
void nc_test_lose_create_ack(unsigned request,int error,enum nc_test_nl_create result) {
    lost_create.at=request; lost_create.error=error; lost_create.result=result;
}
bool nc_test_nl_create_present(void) { return lost_create.present; }
void nc_test_egress_preflight(bool custom_rule,bool used_table) {
    egress_custom_rule=custom_rule; egress_used_table=used_table;
}
void nc_test_egress_rule_priorities(uint32_t local,uint32_t main,uint32_t fallback) {
    egress_routeros_rules=true;
    egress_rule_priorities[0]=local; egress_rule_priorities[1]=main;
    egress_rule_priorities[2]=fallback; egress_rule_priorities[3]=40000;
}
void nc_test_link_reply(unsigned mode,const uint64_t stats[8],uint32_t txqlen) {
    NC_ASSERT(mode<=NC_TEST_LINK_MULTICAST); link_mode=mode;
    memcpy(link_stats,stats,sizeof link_stats); link_txqlen=txqlen;
}
void nc_test_txqlen_readback(int value,int error) { txqlen_override=true; txqlen_value=value; txqlen_error=error; }
void nc_test_tun_gso_features(unsigned features) { tun_gso_features=features; }
void nc_test_net_interfaces(const char *const *names,size_t count) {
    NC_ASSERT(!net_dir.opened && count<=sizeof net_dir.names/sizeof net_dir.names[0]);
    net_dir.count=count; net_dir.position=0;
    for (size_t i=0;i<count;++i) {
        size_t length=strlen(names[i]); NC_ASSERT(length<sizeof net_dir.names[i]);
        memcpy(net_dir.names[i],names[i],length+1);
    }
}
void nc_test_rps_readback(bool tun,const char *value) { rps_readback[tun ? 0 : 1]=value; }
void nc_test_rps_short_write(bool tun) { rps_short[tun ? 0 : 1]=true; }
size_t nc_test_open_dirs(void) { return net_dir.opened ? 1 : 0; }
DIR *nc_test_opendir(const char *path) {
    nc_test_call *r=record("dir-open",-1);
    NC_ASSERT(!strcmp(path,"/sys/class/net") && !net_dir.opened);
    memcpy(r->data,path,strlen(path)+1);
    if (fail("dir-open")) return NULL;
    net_dir.opened=true; net_dir.position=0; return (DIR *)&net_dir;
}
struct dirent *nc_test_readdir(DIR *dir) {
    record("dir-read",-1); NC_ASSERT(dir==(DIR *)&net_dir && net_dir.opened);
    if (fail("dir-read")) return NULL;
    if (net_dir.position==net_dir.count) return NULL;
    memset(&net_dir.entry,0,sizeof net_dir.entry);
    memcpy(net_dir.entry.d_name,net_dir.names[net_dir.position],strlen(net_dir.names[net_dir.position])+1);
    ++net_dir.position; return &net_dir.entry;
}
int nc_test_closedir(DIR *dir) {
    record("dir-close",-1); NC_ASSERT(dir==(DIR *)&net_dir && net_dir.opened); net_dir.opened=false;
    return fail("dir-close") ? -1 : 0;
}
void nc_test_rx(nc_span data,nc_endpoint from,unsigned flags) {
    if (nc_test_rx_ring_udp_drop()) return;
    NC_ASSERT(rx_n<sizeof rx/sizeof rx[0] && data.len<=sizeof rx[0].data); packet *p=&rx[rx_n++];
    p->len=data.len; p->from=from; p->flags=flags; if (data.len) memcpy(p->data,data.data,data.len);
    p->family=AF_INET; p->name_len=sizeof(struct sockaddr_in); p->reported=false;
    p->control_len=0; p->returned_control=SIZE_MAX;
}
void nc_test_rx_continuous(nc_span data,nc_endpoint from,unsigned flags) {
    NC_ASSERT(data.len<=sizeof continuous_rx.data);
    continuous_rx=(packet){.len=data.len,.from=from,.flags=flags,.family=AF_INET,
        .name_len=sizeof(struct sockaddr_in),.returned_control=SIZE_MAX};
    if (data.len) memcpy(continuous_rx.data,data.data,data.len);
    continuous_ready=true;
}
void nc_test_rx_control(nc_span bytes,size_t returned_len) {
    NC_ASSERT(rx_n && bytes.len<=sizeof rx[0].control); packet *p=&rx[rx_n-1];
    if (bytes.len) memcpy(p->control,bytes.data,bytes.len);
    p->control_len=bytes.len; p->returned_control=returned_len;
}
void nc_test_rx_metadata(unsigned family,socklen_t name_len,unsigned reported_len) {
    NC_ASSERT(rx_n); packet *p=&rx[rx_n-1]; p->family=family; p->name_len=name_len; p->reported_len=reported_len; p->reported=true;
}
void nc_test_batch_result_at(int result,unsigned index) { NC_ASSERT(result>=0 && index); batch_result=result; batch_result_index=batch_calls+index; }
void nc_test_batch_result(int result) { nc_test_batch_result_at(result,1); }
void nc_test_batch_limit(unsigned count) { NC_ASSERT(count && count<=32); batch_limit=count; }
size_t nc_test_rx_available(void) { return rx_n-rx_pos; }
void nc_test_rx_checkpoint(void) {
    NC_ASSERT(rx_n==rx_pos && !continuous_ready);
    rx_n=rx_pos=nc_test_journal_count=0;
}
void nc_test_receive_hook(void (*hook)(void)) { receive_hook=hook; }
void nc_test_rx_worker_fail(unsigned step,int error) { worker_fault_step=step; worker_fault_error=error; worker_fault_hits=0; }
int nc_test_rx_worker_fault(unsigned step) {
    if (worker_fault_step!=step) return 0;
    ++worker_fault_hits; return worker_fault_error;
}
unsigned nc_test_rx_worker_fault_hits(void) { return worker_fault_hits; }
void nc_test_tun_rx(nc_span ip) {
    NC_ASSERT(tun_n<128 && ip.len<=sizeof tun_rx[0].data); packet *p=&tun_rx[tun_n++];
    p->len=ip.len; if (ip.len) memcpy(p->data,ip.data,ip.len);
}
void nc_test_tun_write_hook(void (*hook)(nc_span)) { tun_write_hook=hook; }
void nc_test_tun_attempt_hook(void (*hook)(nc_span)) { tun_attempt_hook=hook; }
void nc_test_poll_script(unsigned count,void (*hook)(unsigned)) { poll_max=count; poll_hook=hook; }
void nc_test_writer_ready_poll(const nc_tun_writer *writer) {
    NC_ASSERT(native_writer_ready<0 && writer);
    native_writer_ready=nc_tun_writer_ready_fd(writer);NC_ASSERT(native_writer_ready>=0);
}
void nc_test_poll_ready(short udp,short tun) { udp_ready=udp; tun_ready=tun; }
void nc_test_poll_fault(short events) { poll_fault=events; }
void nc_test_poll_override(int fd,short events) {
    if (fd<0) {poll_override_count=0;return;}
    size_t i=0;while (i<poll_override_count && poll_overrides[i].fd!=fd) ++i;
    NC_ASSERT(i<sizeof poll_overrides/sizeof poll_overrides[0]);
    if (i==poll_override_count) ++poll_override_count;
    poll_overrides[i].fd=fd;poll_overrides[i].events=events;
}
void nc_test_clock(nc_time now) { clock_now=now; clock_raw=false; }
void nc_test_clock_timespec(struct timespec mono,struct timespec real) {
    clock_mono=mono; clock_real=real; clock_raw=true;
}
void nc_test_sender_sockets(bool enabled) { sender_sockets=enabled; }
void nc_test_loopback_senders(bool enabled) { NC_ASSERT(!nc_test_open_fds());loopback_senders=enabled; }
void nc_test_rx_reader_events(bool enabled) { NC_ASSERT(!nc_test_open_fds());rx_reader_events=enabled; }
typedef struct {
    void *(*entry)(void *);void *argument;int nice;unsigned generation;
    int sched;unsigned sched_generation;
} nc_test_thread_start;
static void *priority_thread_start(void *opaque) {
    nc_test_thread_start start=*(nc_test_thread_start *)opaque;free(opaque);
    priority_thread_value=start.nice;priority_thread_generation=start.generation;
    sched_thread_policy=start.sched;sched_thread_generation=start.sched_generation;
    return start.entry(start.argument);
}
int nc_test_pthread_create(pthread_t *thread,const pthread_attr_t *attributes,
                          void *(*entry)(void *),void *argument) {
    nc_test_call *call=record("pthread_create",-1);
    if (fail("pthread_create")) return errno;
    nc_test_thread_start *start=malloc(sizeof *start);
    if (!start) {call->arg=ENOMEM;return ENOMEM;}
    NC_ASSERT(!pthread_mutex_lock(&priority_mutex));
    *start=(nc_test_thread_start){.entry=entry,.argument=argument,
        .nice=priority_current_locked(),.generation=priority_generation};
    NC_ASSERT(!pthread_mutex_unlock(&priority_mutex));
    NC_ASSERT(!pthread_mutex_lock(&sched_mutex));
    start->sched=sched_current_locked();start->sched_generation=sched_generation;
    NC_ASSERT(!pthread_mutex_unlock(&sched_mutex));
    int result=pthread_create(thread,attributes,priority_thread_start,start);
    if (result) free(start);
    call->arg=result;return result;
}
void nc_test_real_udp(bool enabled) { NC_ASSERT(!nc_test_open_fds()); real_udp=enabled; }
static int native_descriptor(int original,int kind,int flags) {
    if (original<0) return -1;
    int fd=fcntl(original,F_DUPFD_CLOEXEC,128),saved=errno;
    NC_ASSERT(close(original)==0);
    if (fd<0) { errno=saved; return -1; }
    NC_ASSERT(fd<256 && !fds[fd].kind);
    fds[fd].kind=kind; fds[fd].flags=flags; fds[fd].native=true; return fd;
}
int nc_test_socket(int domain,int type,int protocol) {
    nc_test_call *r=record("socket",-1); r->arg=domain; r->flags=(unsigned)type; r->oif=(unsigned)protocol;
    if (fail("socket")) return -1;
    if (rx_reader_events && domain==AF_INET) {
        r->fd=native_descriptor(eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC),UDP,type);return r->fd;
    }
    if ((real_udp || loopback_senders) && domain==AF_INET) {
        r->fd=native_descriptor(socket(domain,type,protocol),UDP,type); return r->fd;
    }
    if (sender_sockets && domain==AF_INET) {
        /* Production's sender needs a real nonblocking borrowed fd. Network
         * operations stay in immutable sender hooks; this pair exercises
         * real fcntl/poll/close/recycling even in a networkless sandbox. */
        int pair[2];if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)<0) return -1;
        int fd=fcntl(pair[0],F_DUPFD_CLOEXEC,128);int saved=errno;
        NC_ASSERT(close(pair[0])==0 && close(pair[1])==0);
        if (fd<0) {errno=saved;return -1;}
        NC_ASSERT(fd<256 && !fds[fd].kind);fds[fd].kind=UDP;fds[fd].flags=type;fds[fd].native=true;r->fd=fd;return fd;
    }
    int fd=allocate(domain==AF_NETLINK ? NETLINK : domain==AF_PACKET ? PACKET : UDP); fds[fd].flags=type;fds[fd].packet_protocol=(unsigned)protocol; r->fd=fd; return fd;
}
int nc_test_setsockopt(int fd,int level,int name,const void *value,socklen_t size) {
    nc_test_call *r=record("setsockopt",fd); r->arg=name; r->flags=(unsigned)level;
    r->len=size;
    if (size==sizeof(int)) memcpy(&r->oif,value,sizeof(int));
    if (fail("setsockopt")) return -1;
    if (real_udp && fds[fd].native) return setsockopt(fd,level,name,value,size);
    if (level==SOL_PACKET) {
        NC_ASSERT(fds[fd].kind==PACKET);
        if (name==PACKET_VNET_HDR) {
            record("gso-vnet",fd);if(fail("gso-vnet"))return -1;
            NC_ASSERT(size==sizeof(int) && *(const int *)value==1);fds[fd].vnet_hdr=true;return 0;
        }
        const char *stage=name==PACKET_VERSION ? "ring-version" : "ring-setup";
        record(stage,fd);if(fail(stage))return -1;
        if(name==PACKET_VERSION)NC_ASSERT(size==sizeof(int) && *(const int *)value==TPACKET_V2);
        else {NC_ASSERT(name==PACKET_RX_RING && size==sizeof(struct tpacket_req));memcpy(&rx_ring.request,value,size);}
        return 0;
    }
    if (level==SOL_SOCKET && name==SO_ATTACH_FILTER) {
        NC_ASSERT(size==sizeof(struct sock_fprog));const struct sock_fprog *p=value;
        NC_ASSERT(p->len && p->len<=128);
        if(fds[fd].kind==PACKET) {
            record("ring-filter",fd);if(fail("ring-filter"))return -1;
            memcpy(rx_ring.filter,p->filter,p->len*sizeof *p->filter);rx_ring.filter_length=p->len;
        } else {
            NC_ASSERT(fds[fd].kind==UDP && p->len==1 && p->filter[0].code==(BPF_RET|BPF_K));
            record("udp-filter",fd);if(fail("udp-filter"))return -1;
            fds[fd].drop_filter=p->filter[0].k==0;
        }
        return 0;
    }
    if (level==SOL_SOCKET && name==SO_DETACH_FILTER) {
        record("udp-detach",fd);if(fail("udp-detach"))return -1;
        NC_ASSERT(fds[fd].kind==UDP);fds[fd].drop_filter=false;return 0;
    }
    NC_ASSERT(size==sizeof(int));
    if (level==IPPROTO_UDP && name==UDP_GRO) {
        NC_ASSERT(fds[fd].kind==UDP && r->oif==1);
        if (gro_set_error) { errno=gro_set_error; return -1; }
        fds[fd].gro=1;
    }
    if (level==SOL_SOCKET && (name==SO_RCVBUF || name==SO_RCVBUFFORCE)) {
        NC_ASSERT(fds[fd].kind==UDP && r->oif<=1048576);
        if (name==SO_RCVBUFFORCE && force_rcvbuf_error) { errno=force_rcvbuf_error; return -1; }
        if (name==SO_RCVBUFFORCE && enforce_network_caps && !cap_effective(CAP_NET_ADMIN)) {
            errno=EPERM;
            return -1;
        }
        int cap=name==SO_RCVBUF ? normal_rcvbuf_limit : forced_rcvbuf_limit;
        fds[fd].rcvbuf=(int)(2*r->oif)<cap ? (int)(2*r->oif) : cap;
    }
    return 0;
}
void nc_test_rcvbuf_limits(int normal,int forced,int error) {
    normal_rcvbuf_limit=normal; forced_rcvbuf_limit=forced; force_rcvbuf_error=error;
}
void nc_test_gro_option(int set_error,int get_error,int value,socklen_t len) {
    gro_set_error=set_error; gro_get_error=get_error; gro_value=value; gro_len=len;
}
void nc_test_socket_option(int name,const void *value,socklen_t len,int error) {
    unsigned i=name==SO_RCVBUF ? 0 : name==SO_SNDBUF ? 1 : name==SO_INCOMING_CPU ? 3 : 2;
    NC_ASSERT(len<=sizeof socket_options[i].value && (value || !len));
    socket_options[i].name=name; socket_options[i].error=error; socket_options[i].len=len;
    if (len) memcpy(socket_options[i].value,value,len);
}
int nc_test_getsockopt(int fd,int level,int name,void *value,socklen_t *len) {
    nc_test_call *r=record("getsockopt",fd); r->arg=name; r->flags=(unsigned)level;
    if (fail("getsockopt")) return -1;
    if (level==SOL_PACKET) {
        if (name==PACKET_VNET_HDR) {
            record("gso-vnet-readback",fd);if(fail("gso-vnet-readback"))return -1;
            NC_ASSERT(fds[fd].kind==PACKET && *len==sizeof(int));
            *(int *)value=fds[fd].vnet_hdr;*len=sizeof(int);return 0;
        }
        NC_ASSERT(fds[fd].kind==PACKET && name==PACKET_STATISTICS && *len>=sizeof(struct tpacket_stats));
        struct tpacket_stats stats={.tp_drops=rx_ring.drops};memcpy(value,&stats,sizeof stats);*len=sizeof stats;
        rx_ring.drops=0;return 0;
    }
    NC_ASSERT(fds[fd].kind==UDP && (level==SOL_SOCKET || (level==IPPROTO_UDP && name==UDP_GRO)));
    if (real_udp && fds[fd].native) return getsockopt(fd,level,name,value,len);
    if (level==IPPROTO_UDP) {
        if (gro_get_error) { errno=gro_get_error; return -1; }
        size_t n=gro_len<*len ? gro_len : *len;
        if (n>sizeof gro_value) n=sizeof gro_value;
        memcpy(value,&gro_value,n); *len=gro_len; return 0;
    }
    unsigned i=name==SO_RCVBUF ? 0 : name==SO_SNDBUF ? 1 : name==SO_INCOMING_CPU ? 3 : 2;
    if (socket_options[i].name==name) {
        if (socket_options[i].error) { errno=socket_options[i].error; return -1; }
        size_t n=socket_options[i].len<*len ? socket_options[i].len : *len;
        memcpy(value,socket_options[i].value,n); *len=socket_options[i].len; return 0;
    }
    if (name==SO_RCVBUF || name==SO_SNDBUF) {
        int bytes=name==SO_RCVBUF && fds[fd].rcvbuf ? fds[fd].rcvbuf : 212992; NC_ASSERT(*len>=sizeof bytes); memcpy(value,&bytes,sizeof bytes); *len=sizeof bytes; return 0;
    }
    if (name==SO_INCOMING_CPU) {
        int cpu=-1; NC_ASSERT(*len>=sizeof cpu); memcpy(value,&cpu,sizeof cpu); *len=sizeof cpu; return 0;
    }
    NC_ASSERT(name==SO_MEMINFO);
    uint32_t mem[SK_MEMINFO_VARS]={0}; NC_ASSERT(*len>=sizeof mem);
    memcpy(value,mem,sizeof mem); *len=sizeof mem; return 0;
}
int nc_test_connect(int fd,const struct sockaddr *addr,socklen_t len) {
    nc_test_call *r=record("connect",fd);
    NC_ASSERT(fds[fd].kind==UDP && len==sizeof(struct sockaddr_in));
    const struct sockaddr_in *a=(const void *)addr; NC_ASSERT(a->sin_family==AF_INET);
    memcpy(r->endpoint.ipv4,&a->sin_addr,4); r->endpoint.port=ntohs(a->sin_port);
    if (fail("connect")) return -1;
    if (loopback_senders) NC_ASSERT(a->sin_addr.s_addr==htonl(INADDR_LOOPBACK));
    if ((real_udp || loopback_senders) && fds[fd].native && connect(fd,addr,len)<0) return -1;
    fds[fd].connected=r->endpoint; return 0;
}
int nc_test_bind(int fd,const struct sockaddr *addr,socklen_t len) {
    nc_test_call *r=record("bind",fd);
    if (fail("bind")) return -1;
    if (fds[fd].kind==PACKET) {
        if(fds[fd].vnet_hdr) {record("gso-bind",fd);if(fail("gso-bind"))return -1;}
        else {record("ring-bind",fd);if(fail("ring-bind"))return -1;}
        const struct sockaddr_ll *a=(const void *)addr;
        NC_ASSERT(len==sizeof *a && a->sll_family==AF_PACKET && a->sll_protocol==fds[fd].packet_protocol && a->sll_ifindex==2);
        r->oif=(unsigned)a->sll_ifindex;r->arg=a->sll_protocol;return 0;
    }
    if (fds[fd].kind==NETLINK && len==sizeof(struct sockaddr_nl) && ((const struct sockaddr_nl *)addr)->nl_groups) {
        record("ring-monitor-bind",fd);if(fail("ring-monitor-bind"))return -1;
        fds[fd].kind=MONITOR;return 0;
    }
    if (loopback_senders && fds[fd].native) {
        NC_ASSERT(fds[fd].kind==UDP && len==sizeof(struct sockaddr_in));
        struct sockaddr_in local=*(const struct sockaddr_in *)addr;
        local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);r->arg=ntohs(local.sin_port);
        return bind(fd,(const struct sockaddr *)&local,len);
    }
    if (real_udp && fds[fd].native) {
        const struct sockaddr_in *a=(const void *)addr; r->arg=ntohs(a->sin_port);
        return bind(fd,addr,len);
    }
    if (fds[fd].kind==UDP) {
        NC_ASSERT(len==sizeof(struct sockaddr_in)); const struct sockaddr_in *a=(const void *)addr;
        r->arg=ntohs(a->sin_port);
        if (r->arg) for (int i=10;i<256;++i) if (i!=fd && fds[i].kind==UDP && fds[i].port==r->arg) { errno=EADDRINUSE; return -1; }
        static uint16_t next_port=40000; fds[fd].port=r->arg ? (uint16_t)r->arg : ++next_port;
    }
    return 0;
}
int nc_test_getsockname(int fd,struct sockaddr *addr,socklen_t *len) {
    record("getsockname",fd); if (fail("getsockname")) return -1;
    if ((real_udp || loopback_senders) && fds[fd].native) return getsockname(fd,addr,len);
    if (fds[fd].kind==NETLINK) {
        struct sockaddr_nl a={.nl_family=AF_NETLINK,.nl_pid=77};
        NC_ASSERT(*len>=sizeof a); memcpy(addr,&a,sizeof a); *len=sizeof a; return 0;
    }
    NC_ASSERT(*len>=sizeof(struct sockaddr_in));
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(fds[fd].port)};
    const uint8_t local[4]={192,0,2,2};memcpy(&a.sin_addr,local,4);
    memcpy(addr,&a,sizeof a); *len=sizeof a; return 0;
}
int nc_test_open(const char *path,int flags) {
    nc_test_call *r=record("open",-1); r->flags=(unsigned)flags; if (fail("open")) return -1;
    int kind=CONFIG; const char *value=NULL; nc_span file=config;
    if (!strcmp(path,"/dev/net/tun")) { kind=TUN; record("open-tun",-1); }
    else if (!strncmp(path,"/sys/class/net/",15)) {
        kind=RPS; bool tun=!strncmp(path+15,"ncawg0/",7);
        NC_ASSERT(strstr(path+15,"/queues/rx-0/rps_cpus") && strlen(path)<sizeof r->data);
        nc_test_call *sys=record("rps-open",-1); sys->flags=(unsigned)flags; sys->arg=tun ? 0 : 1;
        memcpy(sys->data,path,strlen(path)+1);
        NC_ASSERT((flags&O_CLOEXEC) && ((flags&O_ACCMODE)==O_WRONLY || (flags&O_ACCMODE)==O_RDONLY));
        if (fail((flags&O_ACCMODE)==O_WRONLY ? "rps-open-write" : "rps-open-read")) return -1;
        int fd=allocate(RPS); fds[fd].flags=flags; fds[fd].rps_index=tun ? 0 : 1;
        r->fd=sys->fd=fd; return fd;
    }
    else if (!strncmp(path,"/proc/sys/",10)) {
        kind=SYSCTL; value=strstr(path,"disable_ipv6") || strstr(path,"rp_filter") ? "0\n" : "1\n";
        if (!strcmp(path,"/proc/sys/net/ipv4/ip_unprivileged_port_start")) value="1024\n";
        if (forward_path && strstr(path,forward_path)) value=forward_value;
        if (!value) { errno=ENOENT; return -1; }
    } else {
        if (!strcmp(path,"synthetic-second")) file=second_config;
        else if (!strcmp(path,"synthetic-third")) file=third_config;
        else if (strcmp(path,"synthetic")) file=(nc_span){0};
        if (!file.data) { errno=ENOENT; return -1; }
    }
    int fd=allocate(kind); fds[fd].value=value; fds[fd].file=file; r->fd=fd; return fd;
}
int nc_test_fstat(int fd,struct stat *info) {
    NC_ASSERT(fds[fd].kind==CONFIG);
    if (fail("fstat")) return -1;
    *info=(struct stat){.st_mode=S_IFREG};
    return 0;
}
int nc_test_close(int fd) {
    record("close",fd);NC_ASSERT(fd>=10 && fd<256 && fds[fd].kind);
    int kind=fds[fd].kind;
    if (fds[fd].native) NC_ASSERT(close(fd)==0);
    /* The last close removes the old file description, even if allocate()
     * later hands out the same numerical descriptor to a different socket. */
    for (int epfd=10;epfd<256;++epfd) if (fds[epfd].kind==EPOLL)
        for (unsigned i=0;i<NC_LOOP_WAIT_MAX;++i) if (epoll_set[epfd][i].used && epoll_set[epfd][i].fd==fd)
            epoll_set[epfd][i].used=false;
    if (fds[fd].kind==EPOLL) memset(epoll_set[fd],0,sizeof epoll_set[fd]);
    memset(&fds[fd],0,sizeof fds[fd]);
    return ((kind==RPS && fail("rps-close")) || (kind==UDP && fail("udp-close")) ||
            (kind==TUN && fail("tun-close")) || (kind==SIGNAL && fail("signal-close")) ||
            (kind==NETLINK && fail("netlink-close"))) ? -1 : 0;
}
int nc_test_ioctl(int fd,unsigned long request,void *arg) {
    nc_test_call *r=record("ioctl",fd); r->flags=(unsigned)request; if (fail("ioctl")) return -1;
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
    if (request==TUNGETFEATURES) {
        NC_ASSERT(fds[fd].kind==TUN);
        *(unsigned int *)arg=IFF_TUN|IFF_TAP|IFF_NO_PI|IFF_NAPI|IFF_NAPI_FRAGS|IFF_VNET_HDR|IFF_MULTI_QUEUE;
        return 0;
    }
    if (request==TUNGETIFF) {
        NC_ASSERT(fds[fd].kind==TUN && fds[fd].tun_flags);
        struct ifreq *effective=arg;memset(effective,0,sizeof *effective);
        snprintf(effective->ifr_name,IFNAMSIZ,"ncawg0");effective->ifr_flags=(short)fds[fd].tun_flags;
        r->arg=(int)fds[fd].tun_flags;return 0;
    }
#endif
    struct ifreq *ifr=arg;
    if (request==TUNSETIFF) {
        r->arg=(unsigned short)ifr->ifr_flags;
        /* Linux looks up the literal requested name before allocating a template. */
        if (tun_collision && !strcmp(ifr->ifr_name,"ncawg%d")) {
            if (r->arg&IFF_TUN_EXCL) { errno=EBUSY; return -1; }
            record("tun-attach",fd);
        } else snprintf(ifr->ifr_name,IFNAMSIZ,"ncawg0");
#if defined(NC_TUN_NAPI) && (NC_TUN_NAPI) == 1
        /* EXCL protects creation; upstream tun_get_iff returns stored mode
         * flags, so the successful readback intentionally omits EXCL. */
        fds[fd].tun_flags=(unsigned short)ifr->ifr_flags&~(unsigned)IFF_TUN_EXCL;
#endif
    }
    else if (request==TUNSETVNETHDRSZ) {
        NC_ASSERT(fds[fd].kind==TUN); r->arg=*(const int *)arg;
    }
    else if (request==TUNSETOFFLOAD) {
        NC_ASSERT(fds[fd].kind==TUN); r->arg=(unsigned long)(uintptr_t)arg;
    }
    else if (request==SIOCGIFINDEX) ifr->ifr_ifindex=7;
    else if (request==SIOCGIFNAME) {
        if (fds[fd].kind==PACKET) {record("gso-ifname",fd);if(fail("gso-ifname"))return -1;}
        snprintf(ifr->ifr_name,IFNAMSIZ,"veth%u",(unsigned)ifr->ifr_ifindex==2 ? 4 : 6);
    }
    else if (request==SIOCETHTOOL) {
        NC_ASSERT(fds[fd].kind==PACKET && !strcmp(ifr->ifr_name,"veth4"));
        uint32_t command=*(const uint32_t *)ifr->ifr_data;
        if (command==ETHTOOL_GSSET_INFO) {
            record("gso-sset-info",fd);if(fail("gso-sset-info"))return -1;
            struct ethtool_sset_info *info=(void *)ifr->ifr_data;
            NC_ASSERT(info->sset_mask==(UINT64_C(1)<<ETH_SS_FEATURES));info->data[0]=4;
        } else if (command==ETHTOOL_GSTRINGS) {
            record("gso-strings",fd);if(fail("gso-strings"))return -1;
            struct ethtool_gstrings *names=(void *)ifr->ifr_data;
            NC_ASSERT(names->string_set==ETH_SS_FEATURES && names->len==4);
            const char *keys[]={"tx-tcp-segmentation","tx-scatter-gather","tx-checksum-ip-generic","tx-checksum-ipv4"};
            for(unsigned i=0;i<4;++i)snprintf((char *)names->data+i*ETH_GSTRING_LEN,ETH_GSTRING_LEN,"%s",keys[i]);
        } else {
            NC_ASSERT(command==ETHTOOL_GFEATURES);record("gso-features",fd);if(fail("gso-features"))return -1;
            struct ethtool_gfeatures *features=(void *)ifr->ifr_data;
            NC_ASSERT(features->size==1);features->features[0].active=tun_gso_features;
        }
    }
    else if (request==SIOCSIFTXQLEN) {
        NC_ASSERT(fds[fd].kind==UDP && !strcmp(ifr->ifr_name,"ncawg0") && ifr->ifr_qlen>=0);
        memcpy(r->data,ifr->ifr_name,IFNAMSIZ); r->arg=ifr->ifr_qlen;
        link_txqlen=(uint32_t)ifr->ifr_qlen;
    }
    else if (request==SIOCGIFTXQLEN) {
        NC_ASSERT(fds[fd].kind==UDP); memcpy(r->data,ifr->ifr_name,IFNAMSIZ);
        if (txqlen_override && txqlen_error) { errno=txqlen_error; return -1; }
        ifr->ifr_qlen=txqlen_override ? txqlen_value : (int)link_txqlen; r->arg=ifr->ifr_qlen;
    }
    else NC_ASSERT(false);
    return 0;
}
static void route_record(nc_test_call *r,const struct nlmsghdr *h) {
    const struct rtmsg *m=NLMSG_DATA(h); r->route.family=m->rtm_family==AF_INET ? 4 : 6; r->route.prefix=m->rtm_dst_len;
    int len=RTM_PAYLOAD(h);
    for (struct rtattr *a=RTM_RTA(m); RTA_OK(a,len); a=RTA_NEXT(a,len)) {
        size_t n=r->route.family==4 ? 4 : 16;
        if (a->rta_type==RTA_DST) memcpy(r->route.addr,RTA_DATA(a),n);
        if (a->rta_type==RTA_GATEWAY) { r->gateway.family=r->route.family; memcpy(r->gateway.addr,RTA_DATA(a),n); }
        if (a->rta_type==RTA_OIF) memcpy(&r->oif,RTA_DATA(a),4);
    }
}
static void simulate_create_or_delete(const struct nlmsghdr *h) {
    struct nlmsghdr *saved=(void *)lost_create.bytes;
    if (lost_create.at==netlink_n) {
        NC_ASSERT((h->nlmsg_type==RTM_NEWROUTE || h->nlmsg_type==RTM_NEWRULE) &&
            (h->nlmsg_flags&(NLM_F_CREATE|NLM_F_EXCL))==(NLM_F_CREATE|NLM_F_EXCL));
        NC_ASSERT(h->nlmsg_len<=sizeof lost_create.bytes);
        memcpy(saved,h,h->nlmsg_len); lost_create.present=true;
        if (lost_create.result==NC_TEST_NL_NEIGHBOR) {
            bool rule=h->nlmsg_type==RTM_NEWRULE;
            size_t base=NLMSG_LENGTH(rule ? sizeof(struct fib_rule_hdr) : sizeof(struct rtmsg));
            int left=(int)(h->nlmsg_len-base);
            for (struct rtattr *a=(void *)(lost_create.bytes+base);RTA_OK(a,left);a=RTA_NEXT(a,left)) {
                if (a->rta_type==(rule ? FRA_IIFNAME : RTA_GATEWAY)) {
                    ((uint8_t *)RTA_DATA(a))[0]^=1;
                    break;
                }
            }
        }
    } else if (lost_create.present &&
        h->nlmsg_type==(saved->nlmsg_type==RTM_NEWRULE ? RTM_DELRULE : RTM_DELROUTE) &&
        h->nlmsg_len==saved->nlmsg_len &&
        !memcmp(NLMSG_DATA(h),NLMSG_DATA(saved),h->nlmsg_len-NLMSG_HDRLEN)) {
        lost_create.present=false;
    }
}
ssize_t nc_test_send(int fd,const void *data,size_t len,int flags) {
    NC_ASSERT(fd>=10 && fd<256 && fds[fd].kind==UDP && fds[fd].connected.port);
    nc_test_call *r=record("send",fd); r->len=len; r->flags=(unsigned)flags;
    r->endpoint=fds[fd].connected; r->oif=fds[fd].port;
    if (len) memcpy(r->data,data,len<sizeof r->data ? len : sizeof r->data);
    if (fail("send")) { r->arg=-errno; return -1; }
    if (short_udp) { short_udp=false; return len ? (ssize_t)len-1 : 1; }
    if (real_udp && fds[fd].native) return send(fd,data,len,flags);
    return (ssize_t)len;
}
ssize_t nc_test_sendto(int fd,const void *data,size_t len,int flags,const struct sockaddr *to,socklen_t size) {
    NC_ASSERT(fd>=10 && fd<256 && fds[fd].kind);
    if (fds[fd].kind==NETLINK) {
        nc_test_call *r=record("netlink",fd); const struct nlmsghdr *h=data;
        r->arg=h->nlmsg_type; r->flags=h->nlmsg_flags; r->len=len;
        if (h->nlmsg_type==RTM_GETLINK) {
            const struct ifinfomsg *m=NLMSG_DATA(h); r->oif=(unsigned)m->ifi_index;
            NC_ASSERT(len==NLMSG_LENGTH(sizeof *m) && m->ifi_family==AF_UNSPEC && h->nlmsg_flags==NLM_F_REQUEST);
        }
        NC_ASSERT(len<=sizeof r->data); memcpy(r->data,data,len);
        NC_ASSERT(size==sizeof(struct sockaddr_nl) && len<=sizeof nl_request && len==h->nlmsg_len);
        if (h->nlmsg_type==RTM_NEWROUTE || h->nlmsg_type==RTM_DELROUTE || h->nlmsg_type==RTM_GETROUTE) route_record(r,h);
        if (fail("netlink")) return -1;
        if (enforce_network_caps && !cap_effective(CAP_NET_ADMIN) &&
            (h->nlmsg_type==RTM_DELROUTE || h->nlmsg_type==RTM_DELRULE)) { errno=EPERM; return -1; }
        memcpy(nl_request,data,len); nl_len=len; ++netlink_n;
        simulate_create_or_delete(h);
        return (ssize_t)len;
    }
    NC_ASSERT(fds[fd].kind==UDP); nc_test_call *r=record("sendto",fd); r->len=len; r->flags=(unsigned)flags;
    NC_ASSERT(size==sizeof(struct sockaddr_in)); const struct sockaddr_in *a=(const void *)to;
    memcpy(r->endpoint.ipv4,&a->sin_addr,4); r->endpoint.port=ntohs(a->sin_port);
    if (len) memcpy(r->data,data,len<sizeof r->data ? len : sizeof r->data);
    if (fail("sendto")) return -1;
    if (short_udp) { short_udp=false; return len ? (ssize_t)len-1 : 1; }
    return (ssize_t)len;
}
static void link_attr(struct nlmsghdr *h,unsigned type,const void *data,size_t length) {
    struct rtattr *a=(void *)((uint8_t *)h+NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type=(uint16_t)type; a->rta_len=(uint16_t)RTA_LENGTH(length);
    memcpy(RTA_DATA(a),data,length); h->nlmsg_len=(uint32_t)(NLMSG_ALIGN(h->nlmsg_len)+RTA_ALIGN(a->rta_len));
}
static ssize_t link_reply(struct msghdr *msg,const struct nlmsghdr *request) {
    record("link-recv",-1);
    if (link_mode==NC_TEST_LINK_TIMEOUT) { errno=EAGAIN; return -1; }
    union { struct nlmsghdr align; uint8_t data[1024]; } bytes={0};
    struct nlmsghdr *h=(void *)bytes.data;
    h->nlmsg_seq=request->nlmsg_seq+(link_mode==NC_TEST_LINK_WRONG_SEQ);
    h->nlmsg_pid=link_mode==NC_TEST_LINK_WRONG_PORT ? 78 : 77;
    h->nlmsg_type=link_mode==NC_TEST_LINK_WRONG_TYPE ? RTM_NEWROUTE : RTM_NEWLINK;
    h->nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *m=NLMSG_DATA(h); m->ifi_family=AF_UNSPEC;
    m->ifi_index=link_mode==NC_TEST_LINK_WRONG_INDEX ? 8 : 7;
    const char *name=link_mode==NC_TEST_LINK_WRONG_NAME ? "foreign0" : "ncawg0";
    if (link_mode!=NC_TEST_LINK_NO_NAME) link_attr(h,IFLA_IFNAME,name,strlen(name)+1);
    if (link_mode==NC_TEST_LINK_DUP_NAME) link_attr(h,IFLA_IFNAME,name,strlen(name)+1);
    /* A complete current stats layout, with the hand-set first eight fields. */
    uint64_t stats[26]={0}; memcpy(stats,link_stats,sizeof link_stats);
    /* Force the u64 payload onto four-byte, not eight-byte alignment. UBSan
     * then catches a parser that dereferences it instead of using memcpy. */
    link_attr(h,IFLA_UNSPEC,stats,0);
    if (link_mode!=NC_TEST_LINK_NO_STATS) link_attr(h,IFLA_STATS64,stats,link_mode==NC_TEST_LINK_SHORT_STATS ? 56 : sizeof stats);
    if (link_mode==NC_TEST_LINK_DUP_STATS) link_attr(h,IFLA_STATS64,stats,sizeof stats);
    if (link_mode!=NC_TEST_LINK_NO_TXQLEN) link_attr(h,IFLA_TXQLEN,&link_txqlen,link_mode==NC_TEST_LINK_SHORT_TXQLEN ? 2 : sizeof link_txqlen);
    if (link_mode==NC_TEST_LINK_DUP_TXQLEN) link_attr(h,IFLA_TXQLEN,&link_txqlen,sizeof link_txqlen);
    if (link_mode==NC_TEST_LINK_ERROR) {
        h->nlmsg_type=NLMSG_ERROR; h->nlmsg_len=NLMSG_LENGTH(sizeof(struct nlmsgerr));
        struct nlmsgerr *e=NLMSG_DATA(h); e->error=-ENODEV; e->msg=*request;
    }
    if (link_mode==NC_TEST_LINK_SHORT_INFO) h->nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg))-1;
    size_t length=h->nlmsg_len;
    if (link_mode==NC_TEST_LINK_BAD_LENGTH) ++h->nlmsg_len;
    if (link_mode==NC_TEST_LINK_BAD_ATTR) ((struct rtattr *)(bytes.data+NLMSG_LENGTH(sizeof *m)))->rta_len=3;
    if (link_mode==NC_TEST_LINK_TRAILING) bytes.data[length++]=1;
    NC_ASSERT(length<=msg->msg_iov[0].iov_len); memcpy(msg->msg_iov[0].iov_base,bytes.data,length);
    struct sockaddr_nl from={.nl_family=link_mode==NC_TEST_LINK_WRONG_FAMILY ? AF_INET : AF_NETLINK,
        .nl_pid=link_mode==NC_TEST_LINK_WRONG_SENDER ? 42 : 0,
        .nl_groups=link_mode==NC_TEST_LINK_MULTICAST ? 1u : 0u};
    NC_ASSERT(msg->msg_namelen>=sizeof from); memcpy(msg->msg_name,&from,sizeof from); msg->msg_namelen=sizeof from;
    msg->msg_flags=link_mode==NC_TEST_LINK_TRUNCATED ? MSG_TRUNC : link_mode==NC_TEST_LINK_CTRUNC ? MSG_CTRUNC : 0;
    return link_mode==NC_TEST_LINK_OVERSIZED ? (ssize_t)msg->msg_iov[0].iov_len+1 : (ssize_t)length;
}
/* Mirror the kernel's byte-stream scatter contract, including total capacity.
 * No production parser or layout helper participates in fixture generation. */
static size_t scatter_packet(struct msghdr *msg,const packet *p) {
    NC_ASSERT(msg->msg_iovlen>=1 && msg->msg_iovlen<=2);
    size_t copied=0;
    for (unsigned i=0;i<(unsigned)msg->msg_iovlen;++i) {
        size_t n=p->len-copied;
        if (n>msg->msg_iov[i].iov_len) n=msg->msg_iov[i].iov_len;
        if (n) memcpy(msg->msg_iov[i].iov_base,p->data+copied,n);
        copied+=n;
    }
    return copied;
}
static ssize_t egress_dump_reply(struct msghdr *msg,const struct nlmsghdr *request) {
    union { struct nlmsghdr align; uint8_t bytes[1024]; } reply={0};
    size_t len=0;
    if (request->nlmsg_type==RTM_GETRULE) {
        const uint8_t tables[]={RT_TABLE_LOCAL,RT_TABLE_MAIN,RT_TABLE_DEFAULT,111};
        const uint32_t linux_priorities[]={0,32766,32767,40000};
        const uint32_t *priorities=egress_routeros_rules ? egress_rule_priorities : linux_priorities;
        for (unsigned i=0;i<(egress_custom_rule ? 4u : 3u);++i) {
            struct nlmsghdr *h=(void *)(reply.bytes+len);
            h->nlmsg_type=RTM_NEWRULE; h->nlmsg_seq=request->nlmsg_seq; h->nlmsg_flags=NLM_F_MULTI;
            h->nlmsg_len=NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
            struct fib_rule_hdr *m=NLMSG_DATA(h);
            m->family=AF_INET; m->table=tables[i]; m->action=FR_ACT_TO_TBL;
            struct rtattr *a=(void *)(reply.bytes+len+NLMSG_ALIGN(h->nlmsg_len));
            a->rta_type=FRA_PRIORITY; a->rta_len=RTA_LENGTH(sizeof priorities[i]);
            memcpy(RTA_DATA(a),&priorities[i],sizeof priorities[i]);
            h->nlmsg_len=NLMSG_ALIGN(h->nlmsg_len)+RTA_ALIGN(a->rta_len);
            if (egress_routeros_rules) {
                a=(void *)(reply.bytes+len+NLMSG_ALIGN(h->nlmsg_len));
                const uint32_t unset=UINT32_MAX;
                a->rta_type=FRA_SUPPRESS_IFGROUP; a->rta_len=RTA_LENGTH(sizeof unset);
                memcpy(RTA_DATA(a),&unset,sizeof unset);
                h->nlmsg_len=NLMSG_ALIGN(h->nlmsg_len)+RTA_ALIGN(a->rta_len);
            }
            len+=NLMSG_ALIGN(h->nlmsg_len);
        }
    } else {
        struct nlmsghdr *h=(void *)reply.bytes;
        h->nlmsg_type=RTM_NEWROUTE; h->nlmsg_seq=request->nlmsg_seq; h->nlmsg_flags=NLM_F_MULTI;
        h->nlmsg_len=NLMSG_LENGTH(sizeof(struct rtmsg));
        struct rtmsg *m=NLMSG_DATA(h);
        m->rtm_family=*(const uint8_t *)NLMSG_DATA(request);
        m->rtm_table=egress_used_table ? 240 : RT_TABLE_MAIN;
        len=NLMSG_ALIGN(h->nlmsg_len);
    }
    const struct nlmsghdr *saved=(const void *)lost_create.bytes;
    bool include=lost_create.present && *(const uint8_t *)NLMSG_DATA(saved)==*(const uint8_t *)NLMSG_DATA(request) &&
        saved->nlmsg_type==(request->nlmsg_type==RTM_GETRULE ? RTM_NEWRULE : RTM_NEWROUTE);
    if (include) {
        struct nlmsghdr *h=(void *)(reply.bytes+len);
        memcpy(h,saved,saved->nlmsg_len);
        h->nlmsg_seq=request->nlmsg_seq; h->nlmsg_flags=NLM_F_MULTI;
        if (h->nlmsg_type==RTM_NEWRULE) {
            const struct fib_rule_hdr *m=NLMSG_DATA(h);
            const uint32_t table=m->table,unset=UINT32_MAX;
            link_attr(h,FRA_TABLE,&table,sizeof table);
            link_attr(h,FRA_SUPPRESS_PREFIXLEN,&unset,sizeof unset);
        } else {
            struct rtmsg *m=NLMSG_DATA(h);
            const uint32_t table=m->rtm_table;
            link_attr(h,RTA_TABLE,&table,sizeof table);
        }
        len+=NLMSG_ALIGN(h->nlmsg_len);
    }
    struct nlmsghdr *done=(void *)(reply.bytes+len);
    done->nlmsg_type=NLMSG_DONE; done->nlmsg_seq=request->nlmsg_seq; done->nlmsg_flags=NLM_F_MULTI;
    if (include && lost_create.result==NC_TEST_NL_DUMP_INTERRUPTED) done->nlmsg_flags|=NLM_F_DUMP_INTR;
    done->nlmsg_len=NLMSG_LENGTH(sizeof(int)); len+=NLMSG_ALIGN(done->nlmsg_len);
    struct sockaddr_nl from={.nl_family=AF_NETLINK};
    NC_ASSERT(len<=msg->msg_iov[0].iov_len && msg->msg_namelen>=sizeof from);
    memcpy(msg->msg_iov[0].iov_base,reply.bytes,len);
    memcpy(msg->msg_name,&from,sizeof from); msg->msg_namelen=sizeof from;
    return (ssize_t)len;
}
ssize_t nc_test_recvmsg(int fd,struct msghdr *msg,int flags) {
    (void)flags; record("recvmsg",fd); if (fail("recvmsg")) return -1;
    if (real_udp && fds[fd].native) return recvmsg(fd,msg,flags);
    if (fds[fd].kind==MONITOR) {
        if (!rx_ring.monitor_type) { errno=EAGAIN;return -1; }
        uint8_t bytes[NLMSG_SPACE(sizeof(struct ifinfomsg))]={0};struct nlmsghdr *h=(void *)bytes;
        h->nlmsg_type=(uint16_t)rx_ring.monitor_type;h->nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg));
        if (h->nlmsg_type==RTM_NEWLINK || h->nlmsg_type==RTM_DELLINK) {
            struct ifinfomsg *m=NLMSG_DATA(h);m->ifi_index=2;
        } else if (h->nlmsg_type==RTM_NEWADDR || h->nlmsg_type==RTM_DELADDR) {
            struct ifaddrmsg *m=NLMSG_DATA(h);m->ifa_family=AF_INET;m->ifa_index=2;
        } else ((struct rtmsg *)NLMSG_DATA(h))->rtm_family=AF_INET;
        NC_ASSERT(msg->msg_iovlen==1 && msg->msg_iov[0].iov_len>=h->nlmsg_len);
        memcpy(msg->msg_iov[0].iov_base,bytes,h->nlmsg_len);
        if (msg->msg_name) {
            struct sockaddr_nl from={.nl_family=AF_NETLINK};
            NC_ASSERT(msg->msg_namelen>=sizeof from);memcpy(msg->msg_name,&from,sizeof from);msg->msg_namelen=sizeof from;
        }
        msg->msg_flags=0;rx_ring.monitor_type=0;return h->nlmsg_len;
    }
    if (fds[fd].kind==NETLINK) {
        NC_ASSERT(msg->msg_iovlen==1);
        if (lost_create.at==netlink_n) { errno=lost_create.error; return -1; }
        unsigned mode=!ack_at || ack_at==netlink_n ? ack_mode : 0;
        NC_ASSERT(nl_len); const struct nlmsghdr *request=(const void *)nl_request;
        if (request->nlmsg_type==RTM_GETLINK) return link_reply(msg,request);
        if ((request->nlmsg_flags&NLM_F_DUMP)==NLM_F_DUMP) {
            NC_ASSERT(request->nlmsg_type==RTM_GETRULE || request->nlmsg_type==RTM_GETROUTE);
            return egress_dump_reply(msg,request);
        }
        uint8_t bytes[256]={0}; struct nlmsghdr *h=(void *)bytes;
        h->nlmsg_seq=request->nlmsg_seq+(mode==1); h->nlmsg_type=NLMSG_ERROR; h->nlmsg_len=NLMSG_LENGTH(sizeof(struct nlmsgerr));
        struct nlmsgerr *e=NLMSG_DATA(h); e->msg=*request; e->error=mode==2 ? -EEXIST : 0;
        if (request->nlmsg_type==RTM_GETROUTE) {
            h->nlmsg_type=RTM_NEWROUTE; h->nlmsg_len=NLMSG_LENGTH(sizeof(struct rtmsg));
            struct rtmsg *m=NLMSG_DATA(h); m->rtm_family=((const struct rtmsg *)NLMSG_DATA(request))->rtm_family; m->rtm_type=RTN_UNICAST;
            struct rtattr *a=(void *)(bytes+NLMSG_ALIGN(h->nlmsg_len)); a->rta_type=RTA_OIF; a->rta_len=RTA_LENGTH(4);
            unsigned index=m->rtm_family==AF_INET ? 2 : 3; memcpy(RTA_DATA(a),&index,4); h->nlmsg_len=NLMSG_ALIGN(h->nlmsg_len)+RTA_ALIGN(a->rta_len);
        }
        if (mode==3) h->nlmsg_len=NLMSG_HDRLEN;
        if (mode==4) e->msg.nlmsg_seq++;
        if (request->nlmsg_type==RTM_NEWLINK) {
            record("link-ack",fd)->arg=(int)mode;
            if (!mode) {
                const struct ifinfomsg *m=NLMSG_DATA(request); int left=IFLA_PAYLOAD(request);
                for (const struct rtattr *a=IFLA_RTA(m);RTA_OK(a,left);a=RTA_NEXT(a,left))
                    if (a->rta_type==IFLA_TXQLEN && RTA_PAYLOAD(a)==sizeof link_txqlen) memcpy(&link_txqlen,RTA_DATA(a),sizeof link_txqlen);
            }
        }
        size_t len=h->nlmsg_len; NC_ASSERT(len<=msg->msg_iov[0].iov_len);
        memcpy(msg->msg_iov[0].iov_base,bytes,len); struct sockaddr_nl from={.nl_family=AF_NETLINK,.nl_pid=mode==5 ? 42 : 0};
        NC_ASSERT(msg->msg_namelen>=sizeof from); memcpy(msg->msg_name,&from,sizeof from); msg->msg_namelen=sizeof from;
        msg->msg_flags=mode==6 ? MSG_TRUNC : 0; return (ssize_t)len;
    }
    NC_ASSERT(fds[fd].kind==UDP);
    if (rx_pos==rx_n && !continuous_ready) { errno=EAGAIN; return -1; }
    packet *p=rx_pos<rx_n ? &rx[rx_pos++] : &continuous_rx; size_t n=scatter_packet(msg,p);
    struct sockaddr_in from={.sin_family=AF_INET,.sin_port=htons(p->from.port)}; memcpy(&from.sin_addr,p->from.ipv4,4);
    memcpy(msg->msg_name,&from,sizeof from); msg->msg_namelen=sizeof from;
    msg->msg_flags=(int)p->flags|(n<p->len ? MSG_TRUNC : 0); return (ssize_t)n;
}
int nc_test_recvmmsg(int fd,struct mmsghdr *msgs,unsigned count,int flags,struct timespec *timeout) {
    nc_test_call *r=record("recvmmsg",fd); r->arg=(int)count; r->flags=(unsigned)flags; r->oif=timeout!=NULL;
    NC_ASSERT(fds[fd].kind==UDP && count && count<=32 && flags==MSG_DONTWAIT && !timeout);
    ++batch_calls; if (receive_hook) receive_hook();
    if (fail("recvmmsg")) return -1;
    if (batch_result>=0 && batch_calls==batch_result_index) {
        int result=batch_result; batch_result=-1;
        /* A deliberately broken return contract can have dirtied an unknown
         * slot. Runtime must cancel it rather than expose partial output. */
        struct msghdr *msg=&msgs[count-1].msg_hdr;
        memset(msg->msg_iov[0].iov_base,0x7e,23);
        if (msg->msg_iovlen==2) memset(msg->msg_iov[1].iov_base,0x7d,31);
        return result;
    }
    if (rx_pos==rx_n && !continuous_ready) { errno=EAGAIN; return -1; }
    unsigned done=0;
    for (;done<count && done<batch_limit && (rx_pos<rx_n || continuous_ready);++done) {
        struct msghdr *msg=&msgs[done].msg_hdr;
        bool connected_omit=!msg->msg_name && !msg->msg_namelen && fds[fd].connected.port;
        NC_ASSERT((connected_omit || (msg->msg_name && msg->msg_namelen==sizeof(struct sockaddr_in))) &&
            !msg->msg_flags && !msgs[done].msg_len);
        packet *p=rx_pos<rx_n ? &rx[rx_pos++] : &continuous_rx; size_t n=scatter_packet(msg,p);
        if (!connected_omit) {
            struct sockaddr_in from={.sin_family=(sa_family_t)p->family,.sin_port=htons(p->from.port)};
            memcpy(&from.sin_addr,p->from.ipv4,4);
            memcpy(msg->msg_name,&from,sizeof from); msg->msg_namelen=p->name_len;
        }
        size_t cn=p->control_len<msg->msg_controllen ? p->control_len : msg->msg_controllen;
        if (cn && msg->msg_control) memcpy(msg->msg_control,p->control,cn);
        msg->msg_controllen=p->returned_control==SIZE_MAX ? cn : p->returned_control;
        msg->msg_flags=(int)p->flags|(n<p->len ? MSG_TRUNC : 0)|(cn<p->control_len ? MSG_CTRUNC : 0);
        msgs[done].msg_len=p->reported ? p->reported_len : (unsigned)n;
    }
    return (int)done;
}
ssize_t nc_test_read(int fd,void *data,size_t len) {
    record("read",fd)->len=len;
    if (real_udp && fd>0 && fd<256 && fds[fd].native) {
        if (fail("read")) return -1;
        return read(fd,data,len);
    }
    if (fd>0 && fds[fd].kind==UDP) {
        nc_test_call *r=record("udp-read",fd); r->len=len; r->buffer=data;
        NC_ASSERT(fds[fd].connected.port && (fds[fd].flags&SOCK_NONBLOCK));
        if (receive_hook) receive_hook();
        if (fail("read")) return -1;
        if (rx_pos==rx_n && !continuous_ready) { errno=EAGAIN; return -1; }
        packet *p=rx_pos<rx_n ? &rx[rx_pos++] : &continuous_rx;
        size_t n=p->len<len ? p->len : len;
        if (n) memcpy(data,p->data,n);
        return (ssize_t)n;
    }
    if (fd>0 && fds[fd].kind==RPS) {
        nc_test_call *r=record("rps-read",fd); r->len=len; r->arg=(int)fds[fd].rps_index;
        NC_ASSERT((fds[fd].flags&O_ACCMODE)==O_RDONLY);
        if (fail("rps-read")) return -1;
        const char *value=rps_readback[fds[fd].rps_index];
        if (!value) value=rps_written[fds[fd].rps_index];
        size_t n=strlen(value)-fds[fd].offset; if (n>len) n=len;
        if (n) memcpy(data,value+fds[fd].offset,n);
        fds[fd].offset+=n; return (ssize_t)n;
    }
    if (fd==0) {
        size_t n=config.len-stdin_offset; if (n>len) n=len;
        if (n) memcpy(data,config.data+stdin_offset,n);
        stdin_offset+=n; return (ssize_t)n;
    }
    if (fds[fd].kind==SIGNAL) {
        if (poll_n<=poll_max || fds[fd].offset) { errno=EAGAIN; return -1; }
        if (fail("signal-read")) return -1;
        if (short_signal) return 0;
        fds[fd].offset=1;
        struct signalfd_siginfo si={.ssi_signo=SIGTERM}; NC_ASSERT(len>=sizeof si); memcpy(data,&si,sizeof si); return sizeof si;
    }
    if (fds[fd].kind==TUN) {
        record("tun-read",fd)->len=len;
        if (tun_pos==tun_n) { errno=EAGAIN; return -1; }
        packet *p=&tun_rx[tun_pos++]; size_t n=p->len<len ? p->len : len; memcpy(data,p->data,n); return (ssize_t)n;
    }
    nc_span in=fds[fd].kind==CONFIG ? fds[fd].file : (nc_span){(const uint8_t *)fds[fd].value,strlen(fds[fd].value)};
    size_t n=in.len-fds[fd].offset; if (n>len) n=len;
    if (n) memcpy(data,in.data+fds[fd].offset,n);
    fds[fd].offset+=n; return (ssize_t)n;
}
ssize_t nc_test_write(int fd,const void *data,size_t len) {
    if (fds[fd].kind==UDP) {
        nc_test_call *r=record("udp-write",fd); r->len=len; r->endpoint=fds[fd].connected;
        NC_ASSERT(fds[fd].connected.port && (fds[fd].flags&SOCK_NONBLOCK));
        if (len) memcpy(r->data,data,len<sizeof r->data ? len : sizeof r->data);
        if (fail("write")) return -1;
        if (short_udp) { short_udp=false; return len ? (ssize_t)len-1 : 1; }
        return (ssize_t)len;
    }
    if (fds[fd].kind==RPS) {
        nc_test_call *r=record("rps-write",fd); r->len=len; r->arg=(int)fds[fd].rps_index;
        NC_ASSERT((fds[fd].flags&O_ACCMODE)==O_WRONLY && len<sizeof rps_written[0]);
        if (len) memcpy(r->data,data,len);
        if (fail("rps-write")) return -1;
        unsigned index=fds[fd].rps_index;
        if (rps_short[index]) { rps_short[index]=false; return (ssize_t)len-1; }
        memcpy(rps_written[index],data,len); rps_written[index][len]=0; return (ssize_t)len;
    }
    NC_ASSERT(fds[fd].kind==TUN); nc_test_call *r=record("tun-write",fd); r->len=len;
    if (len) memcpy(r->data,data,len<sizeof r->data ? len : sizeof r->data);
    if (tun_attempt_hook) tun_attempt_hook((nc_span){data,len});
    if (tun_again) { tun_again=false; errno=EAGAIN; return -1; }
    if (fail("write")) return -1;
    if (short_tun) { short_tun=false; return (ssize_t)len-1; }
    if (tun_write_hook) tun_write_hook((nc_span){data,len});
    return (ssize_t)len;
}
void nc_test_diag_clock(uint64_t ns,uint64_t step) { diag_ns=ns; diag_step=step; }
int nc_test_diag_clock_gettime(clockid_t clock,struct timespec *time) {
    NC_ASSERT(clock==CLOCK_MONOTONIC); record("diag_clock_gettime",-1);
    if (fail("diag_clock_gettime")) return -1;
    time->tv_sec=(time_t)(diag_ns/1000000000); time->tv_nsec=(long)(diag_ns%1000000000);
    diag_ns=diag_step>UINT64_MAX-diag_ns ? UINT64_MAX : diag_ns+diag_step; return 0;
}
int nc_test_clock_gettime(clockid_t clock,struct timespec *time) {
    NC_ASSERT(clock==CLOCK_MONOTONIC || clock==CLOCK_REALTIME);
    record("clock_gettime",-1)->arg=clock; if (fail("clock_gettime")) return -1;
    if (real_udp) return clock_gettime(clock,time);
    if (clock_raw) { *time=clock==CLOCK_MONOTONIC ? clock_mono : clock_real; return 0; }
    time->tv_sec=(time_t)(clock==CLOCK_MONOTONIC ? clock_now.mono_ms/1000 : clock_now.unix_sec);
    time->tv_nsec=clock==CLOCK_MONOTONIC ? (long)(clock_now.mono_ms%1000)*1000000 : clock_now.unix_nsec; return 0;
}
static int fixture_ready(struct pollfd *set,nfds_t count,int timeout,bool epoll_mode) {
    int n=0;
    for (nfds_t i=0;i<count;++i) {
        set[i].revents=0;
        /* poll(2) ignores disabled negative descriptors, including the loop's
         * absent RX worker slot. Never index the fixture table with them. */
        if (set[i].fd<0) continue;
        int kind=set[i].fd<256 ? fds[set[i].fd].kind : 0;
        /* Legacy poll fixtures intentionally ignore stale closed snapshots
         * from a rebind hook. Only epoll's validated registrations may infer
         * an actual worker eventfd from an unknown fixture descriptor. */
        if (set[i].fd==native_writer_ready || (epoll_mode && !kind)) {
            NC_ASSERT(++native_ready_queries<=2048);
            struct pollfd actual={set[i].fd,set[i].events,0};
            int ready=poll(&actual,1,1);NC_ASSERT(ready>=0 || errno==EINTR);
            if (ready>0)set[i].revents=actual.revents;
            n+=set[i].revents!=0;continue;
        }
        if (kind==SIGNAL && poll_n>poll_max && !fds[set[i].fd].offset) set[i].revents=POLLIN;
        if (kind==MONITOR && (set[i].events&POLLIN) && rx_ring.monitor_type) set[i].revents|=POLLIN;
        if (kind==PACKET && (set[i].events&POLLIN) && rx_ring.mapping) {
            for (unsigned j=0;j<rx_ring.request.tp_frame_nr;++j)
                if (nc_test_rx_ring_status(j)&TP_STATUS_USER) {set[i].revents|=POLLIN;break;}
        }
        if (kind==UDP && (set[i].events&POLLIN) && (rx_pos<rx_n || continuous_ready)) set[i].revents|=POLLIN;
        if (kind==TUN && (set[i].events&POLLIN) && tun_pos<tun_n) set[i].revents|=POLLIN;
        if (kind==UDP && (set[i].events&POLLOUT)) set[i].revents|=POLLOUT;
        if (kind==TUN && (set[i].events&POLLOUT)) set[i].revents|=POLLOUT;
        if (kind==UDP) set[i].revents&=udp_ready;
        if (kind==UDP) set[i].revents|=poll_fault;
        if (kind==TUN) set[i].revents&=tun_ready;
        if (!epoll_mode) for (size_t j=0;j<poll_override_count;++j)
            if (set[i].fd==poll_overrides[j].fd) set[i].revents=poll_overrides[j].events;
        n+=set[i].revents!=0;
    }
    clock_now.mono_ms+=n ? 1 : timeout>0 ? (unsigned)timeout : 1; return n;
}
int nc_test_poll(struct pollfd *set,nfds_t count,int timeout) {
    nc_test_call *r=record("poll",-1);r->arg=timeout;r->flags=count ? (unsigned)set[0].events : 0;
    if (count) r->fd=set[0].fd;
    r->oif=count>1 ? (unsigned)set[1].events : 0;r->len=count;
    ++poll_n;if (poll_hook) poll_hook(poll_n);
    if (fail("poll")) return -1;
    if (real_udp) return poll(set,count,timeout);
    return fixture_ready(set,count,timeout,false);
}
void nc_test_epoll_events(const struct epoll_event *events,unsigned count) {
    NC_ASSERT(count<=NC_LOOP_WAIT_MAX && (!count || events));
    if (count) memcpy(epoll_override,events,count*sizeof *events);
    epoll_override_count=count;epoll_override_set=true;
}
int nc_test_epoll_create1(int flags) {
    record("epoll_create1",-1)->flags=(unsigned)flags;
    NC_ASSERT(flags==EPOLL_CLOEXEC);
    if (fail("epoll_create1")) return -1;
    return allocate(EPOLL);
}
int nc_test_epoll_ctl(int epfd,int operation,int fd,struct epoll_event *event) {
    nc_test_call *r=record("epoll_ctl",fd);r->arg=operation;r->len=(size_t)epfd;
    if (event) {r->flags=event->events;r->oif=event->data.u32;}
    NC_ASSERT(epfd>=10 && epfd<256 && fds[epfd].kind==EPOLL);
    if (fail("epoll_ctl")) return -1;
    if (fd<0 || ((fd>=256 || !fds[fd].kind) && fcntl(fd,F_GETFD)<0)) {errno=EBADF;return -1;}
    unsigned found=NC_LOOP_WAIT_MAX,empty=NC_LOOP_WAIT_MAX;
    for (unsigned i=0;i<NC_LOOP_WAIT_MAX;++i) {
        if (epoll_set[epfd][i].used && epoll_set[epfd][i].fd==fd) found=i;
        if (!epoll_set[epfd][i].used && empty==NC_LOOP_WAIT_MAX) empty=i;
    }
    if (operation==EPOLL_CTL_DEL) {
        if (found==NC_LOOP_WAIT_MAX) {errno=ENOENT;return -1;}
        epoll_set[epfd][found].used=false;return 0;
    }
    NC_ASSERT(event && (operation==EPOLL_CTL_ADD || operation==EPOLL_CTL_MOD));
    NC_ASSERT(!(event->events&(EPOLLET|EPOLLONESHOT)));
    if (operation==EPOLL_CTL_ADD && found!=NC_LOOP_WAIT_MAX) {errno=EEXIST;return -1;}
    if (operation==EPOLL_CTL_MOD && found==NC_LOOP_WAIT_MAX) {errno=ENOENT;return -1;}
    if (found==NC_LOOP_WAIT_MAX) {NC_ASSERT(empty<NC_LOOP_WAIT_MAX);found=empty;}
    epoll_set[epfd][found].used=true;epoll_set[epfd][found].fd=fd;epoll_set[epfd][found].event=*event;
    return 0;
}
int nc_test_epoll_wait(int epfd,struct epoll_event *events,int capacity,int timeout) {
    nc_test_call *r=record("epoll_wait",epfd);r->arg=timeout;r->flags=(unsigned)capacity;
    NC_ASSERT(epfd>=10 && epfd<256 && fds[epfd].kind==EPOLL && capacity>0 && events);
    ++poll_n;if (poll_hook) poll_hook(poll_n);
    if (fail("epoll_wait")) return -1;
    if (epoll_override_set) {
        NC_ASSERT(epoll_override_count<=(unsigned)capacity);
        unsigned count=epoll_override_count;
        if (count) memcpy(events,epoll_override,count*sizeof *events);
        epoll_override_set=false;return (int)count;
    }
    struct pollfd set[NC_LOOP_WAIT_MAX];unsigned slots[NC_LOOP_WAIT_MAX],count=0;
    for (unsigned i=0;i<NC_LOOP_WAIT_MAX;++i) if (epoll_set[epfd][i].used) {
        slots[count]=i;set[count++]=(struct pollfd){epoll_set[epfd][i].fd,(short)epoll_set[epfd][i].event.events,0};
    }
    (void)fixture_ready(set,count,timeout,true);
    int ready=0;
    for (unsigned i=0;i<count && ready<capacity;++i) if (set[i].revents) {
        events[ready]=epoll_set[epfd][slots[i]].event;
        events[ready++].events=(uint32_t)(unsigned short)set[i].revents;
    }
    return ready;
}
int nc_test_sigprocmask(int how,const sigset_t *set,sigset_t *old) {
    nc_test_call *r=record("sigprocmask",-1); r->arg=how;
    if (fail("sigprocmask")) return -1;
    if (real_udp) return sigprocmask(how,set,old);
    if (old) *old=signal_mask;
    if (set) {
        if (how==SIG_SETMASK) signal_mask=*set;
        else {
            NC_ASSERT(how==SIG_BLOCK);
            if (sigismember(set,SIGTERM)) sigaddset(&signal_mask,SIGTERM);
            if (sigismember(set,SIGINT)) sigaddset(&signal_mask,SIGINT);
        }
    }
    r->flags=(sigismember(&signal_mask,SIGTERM) ? 1u : 0u)|(sigismember(&signal_mask,SIGINT) ? 2u : 0u);
    return 0;
}
int nc_test_signalfd(int fd,const sigset_t *set,int flags) {
    nc_test_call *r=record("signalfd",-1); r->flags=(unsigned)flags;
    if (fail("signalfd")) return -1;
    if (real_udp) { r->fd=native_descriptor(signalfd(fd,set,flags),SIGNAL,flags); return r->fd; }
    return allocate(SIGNAL);
}
