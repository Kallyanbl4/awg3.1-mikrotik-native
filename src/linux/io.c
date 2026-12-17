#ifndef NC_TUN_NAPI
#define NC_TUN_NAPI 0
#endif
#if (NC_TUN_NAPI) != 0 && (NC_TUN_NAPI) != 1
#error "NC_TUN_NAPI must evaluate to 0 or 1"
#endif
#if (NC_TUN_NAPI) == 1 && defined(NC_TUN_WRITER_COALESCING) && (NC_TUN_WRITER_COALESCING) != 0
#error "TUN NAPI requires writer coalescing0"
#endif
#define NC_LINUX_INTERNAL
#include "io.h"
#include "packet8.h"
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <sys/mman.h>
#include <inttypes.h>
#include <dirent.h>
#include <setjmp.h>
#include <sys/uio.h>
#include <stdatomic.h>
#include <pthread.h>

#ifdef NC_TESTING
#define opendir nc_test_opendir
#define readdir nc_test_readdir
#define closedir nc_test_closedir
#define mmap nc_test_mmap
#define munmap nc_test_munmap
#define sysconf nc_test_sysconf
#endif

/* Allocated only for the stand experiment. The hot stop load and iteration
 * store have separate cache lines, away from the cold startup handshake.
 * No owner reads iterations or CPU usage until pthread_join succeeds. */
struct nc_idle_burner {
    pthread_t thread;
    pthread_mutex_t startup_mutex;
    pthread_cond_t startup_cond;
    bool startup_done;
    int startup_error;
    unsigned cpu;
    nc_thread_cpu usage;
    _Alignas(64) _Atomic bool stop;
    _Alignas(64) uint64_t iterations;
};
_Static_assert(sizeof(struct nc_idle_burner)%64==0,"burner aligned allocation size");
_Static_assert(ATOMIC_BOOL_LOCK_FREE==2,"burner stop load must be lock-free");

static int idle_burner_error(const char *operation,int error) {
    fprintf(stderr,"error field=diag_idle_burner operation=%s line=0 code=%d errno=%d\n",
        operation,(int)NC_SYS,error);
    errno=error;return -1;
}
static void *idle_burner_run(void *argument) {
    nc_idle_burner *b=argument;
    int error=0;
    if (nc_cpu_affinity_set(b->cpu)<0) {
        error=errno;idle_burner_error("affinity",error);
    } else if (nc_thread_sched_set_idle()<0) {
        error=errno;idle_burner_error("sched",error);
    }
    (void)pthread_mutex_lock(&b->startup_mutex);
    b->startup_error=error;b->startup_done=true;
    (void)pthread_cond_signal(&b->startup_cond);
    (void)pthread_mutex_unlock(&b->startup_mutex);
    if (!error) {
        /* Volatile keeps the local arithmetic observable to the optimizer.
         * Only this stack state and our isolated iteration line are written;
         * the loop performs no calls, clocks, locks, I/O or kernel entry. */
        volatile uint64_t state=UINT64_C(0x9e3779b97f4a7c15);
        while (!atomic_load_explicit(&b->stop,memory_order_relaxed)) {
            for (unsigned i=0;i<4096;++i) {
                state^=state<<13;state^=state>>7;state^=state<<17;
            }
            b->iterations=nc_thread_cpu_sum(b->iterations,4096);
        }
    }
    nc_thread_cpu_capture(&b->usage);
    return NULL;
}
int nc_diag_idle_burner_start(nc_linux *io) {
    if (!io) {errno=EINVAL;return -1;}
    if (!io->diag_idle_burner || io->idle_burner) return 0;
    nc_idle_burner *b=aligned_alloc(64,sizeof *b);
    if (!b) return idle_burner_error("allocate",ENOMEM);
    memset(b,0,sizeof *b);atomic_init(&b->stop,false);b->cpu=io->diag_idle_burner_cpu;
    int error=pthread_mutex_init(&b->startup_mutex,NULL);
    if (error) {free(b);return idle_burner_error("mutex_init",error);}
    error=pthread_cond_init(&b->startup_cond,NULL);
    if (error) {
        (void)pthread_mutex_destroy(&b->startup_mutex);free(b);
        return idle_burner_error("cond_init",error);
    }
#ifdef NC_TESTING
    error=nc_test_pthread_create(&b->thread,NULL,idle_burner_run,b);
#else
    error=pthread_create(&b->thread,NULL,idle_burner_run,b);
#endif
    if (error) {
        (void)pthread_cond_destroy(&b->startup_cond);
        (void)pthread_mutex_destroy(&b->startup_mutex);free(b);
        return idle_burner_error("create",error);
    }
    io->idle_burner=b;
    (void)pthread_mutex_lock(&b->startup_mutex);
    while (!b->startup_done) (void)pthread_cond_wait(&b->startup_cond,&b->startup_mutex);
    error=b->startup_error;
    (void)pthread_mutex_unlock(&b->startup_mutex);
    if (error) {errno=error;return -1;}
    return 0;
}
int nc_diag_idle_burner_stop(nc_linux *io) {
    if (!io || !io->idle_burner) return 0;
    nc_idle_burner *b=io->idle_burner;
    atomic_store_explicit(&b->stop,true,memory_order_relaxed);
    int error=pthread_join(b->thread,NULL);
    if (error) return idle_burner_error("join",error);
    io->burner_iterations=nc_thread_cpu_sum(io->burner_iterations,b->iterations);
    io->burner_cpu.user_us=nc_thread_cpu_sum(io->burner_cpu.user_us,b->usage.user_us);
    io->burner_cpu.sys_us=nc_thread_cpu_sum(io->burner_cpu.sys_us,b->usage.sys_us);
    io->burner_cpu.vcsw=nc_thread_cpu_sum(io->burner_cpu.vcsw,b->usage.vcsw);
    io->burner_cpu.ivcsw=nc_thread_cpu_sum(io->burner_cpu.ivcsw,b->usage.ivcsw);
    io->burner_cpu.errors=nc_thread_cpu_sum(io->burner_cpu.errors,b->usage.errors);
    io->burner_cpu.nice=b->usage.nice;io->burner_cpu.sched=b->usage.sched;
    (void)pthread_cond_destroy(&b->startup_cond);
    (void)pthread_mutex_destroy(&b->startup_mutex);free(b);io->idle_burner=NULL;
    return 0;
}

static bool same(const nc_cidr *a,const nc_cidr *b) {
    return a->family==b->family && !memcmp(a->addr,b->addr,a->family==4 ? 4 : 16);
}
static bool ipv4_nonzero(const uint8_t ip[4]) {
    return (ip[0]|ip[1]|ip[2]|ip[3])!=0;
}
static bool has_port_range(const nc_settings *s) {
    return s && s->endpoint_ports.lo>=1 && s->endpoint_ports.hi>s->endpoint_ports.lo &&
        s->endpoint_ports.hi<=UINT16_MAX;
}
static bool settings_same_identity(const nc_settings *a,const nc_settings *b) {
    if (!a || !b || a->mtu!=b->mtu || a->address_count!=b->address_count ||
        a->allowed_count!=b->allowed_count) return false;
    for (size_t i=0;i<a->address_count;++i)
        if (a->addresses[i].family!=b->addresses[i].family ||
            a->addresses[i].prefix!=b->addresses[i].prefix ||
            memcmp(a->addresses[i].addr,b->addresses[i].addr,a->addresses[i].family==4 ? 4 : 16)!=0)
            return false;
    for (size_t i=0;i<a->allowed_count;++i)
        if (a->allowed[i].family!=b->allowed[i].family ||
            a->allowed[i].prefix!=b->allowed[i].prefix ||
            memcmp(a->allowed[i].addr,b->allowed[i].addr,a->allowed[i].family==4 ? 4 : 16)!=0)
            return false;
    return nc_equal((nc_span){a->sk,sizeof a->sk},(nc_span){b->sk,sizeof b->sk}) &&
        nc_equal((nc_span){a->server_pk,sizeof a->server_pk},(nc_span){b->server_pk,sizeof b->server_pk}) &&
        nc_equal((nc_span){a->psk,sizeof a->psk},(nc_span){b->psk,sizeof b->psk});
}
#ifdef NC_TESTING
static nc_test_dns_fn test_dns_resolver;
void nc_test_set_dns_resolver(nc_test_dns_fn fn) { test_dns_resolver=fn; }
#endif
nc_status nc_dns_resolve_ipv4(const char *host,uint8_t ipv4_out[4]) {
    if (!host || !*host || !ipv4_out) return NC_INVALID;
#ifdef NC_TESTING
    if (test_dns_resolver) return test_dns_resolver(host,ipv4_out);
#endif
    struct addrinfo hints={0};
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_DGRAM;
    struct addrinfo *res=NULL;
    if (getaddrinfo(host,NULL,&hints,&res)!=0 || !res) return NC_SYS;
    nc_status status=NC_SYS;
    for (const struct addrinfo *it=res;it;it=it->ai_next) {
        if (it->ai_family==AF_INET && it->ai_addr && it->ai_addrlen>=sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *in=(const struct sockaddr_in *)it->ai_addr;
            uint8_t addr[4];
            memcpy(addr,&in->sin_addr,4);
            if (ipv4_nonzero(addr)) {
                memcpy(ipv4_out,addr,4);
                status=NC_OK;
                break;
            }
        }
    }
    freeaddrinfo(res);
    return status;
}
static bool unicast(uint8_t family,const uint8_t *a) {
    static const uint8_t zero[16]={0};
    if (family==4) return a[0]!=0 && a[0]!=127 && a[0]<224;
    return family==6 && a[0]!=0xff && memcmp(a,zero,16)!=0 &&
           !(memcmp(a,zero,15)==0 && a[15]==1);
}
static bool in_cidr(const nc_cidr *host,const nc_cidr *range) {
    if (host->family!=range->family) return false;
    size_t bytes=range->prefix/8; unsigned bits=range->prefix%8;
    return !memcmp(host->addr,range->addr,bytes) &&
           (!bits || ((host->addr[bytes]^range->addr[bytes]) & (0xffu<<(8-bits)))==0);
}
static nc_status netplan_validate(const nc_settings *s,const nc_netplan *p,bool group) {
    if (!s || !p || !s->endpoint.port || !s->address_count || s->address_count>8 ||
        !s->allowed_count || s->allowed_count>64 || !p->route_count || p->route_count>64) return NC_INVALID;
    if (!ipv4_nonzero(s->endpoint.ipv4) && !s->endpoint_host[0]) return NC_INVALID;
    if ((s->endpoint_ports.lo || s->endpoint_ports.hi) &&
        (!s->endpoint_ports.lo || s->endpoint_ports.lo>s->endpoint_ports.hi || s->endpoint_ports.hi>UINT16_MAX ||
         s->endpoint.port<s->endpoint_ports.lo || s->endpoint.port>s->endpoint_ports.hi)) return NC_INVALID;
    if (p->port_rotate_interval_s && (p->port_rotate_interval_s<30 || p->port_rotate_interval_s>86400)) return NC_INVALID;
    if (p->port_rotate_mb && p->port_rotate_mb>1048576u) return NC_INVALID;
    if (p->port_rotate_soft && !p->port_rotate_interval_s && !p->port_rotate_mb) return NC_INVALID;
    if (p->fallback_count==1 || p->fallback_count>NC_FALLBACK_MAX) return NC_INVALID;
    if (group && (p->fallback_count || p->fallback_after_s)) return NC_INVALID;
    if (p->fallback_after_s && (!p->fallback_count || p->fallback_after_s<5 || p->fallback_after_s>600)) return NC_INVALID;
    if (p->status_interval && (p->status_interval<60 || p->status_interval>86400)) return NC_INVALID;
    if (p->diag_interval_ms && (!p->diag_tcp || p->diag_interval_ms<1000 ||
        p->diag_interval_ms>60000)) return NC_INVALID;
    if (p->rx_reorder!=NC_RX_REORDER_OFF && p->rx_reorder!=NC_RX_REORDER_SERVICE &&
        p->rx_reorder!=NC_RX_REORDER_HOLD) return NC_INVALID;
    if (p->rx_reorder==NC_RX_REORDER_OFF &&
        (p->rx_reorder_ms || p->rx_reorder_depth || p->rx_reorder_distance)) return NC_INVALID;
    if (p->rx_reorder_ms && (p->rx_reorder!=NC_RX_REORDER_HOLD || p->rx_reorder_ms>5))
        return NC_INVALID;
    if (p->rx_reorder_depth && (p->rx_reorder_depth<8 || p->rx_reorder_depth>64)) return NC_INVALID;
    if (p->rx_reorder_distance && (p->rx_reorder_distance<2 || p->rx_reorder_distance>32)) return NC_INVALID;
    if (p->udp_rx_budget!=0 && p->udp_rx_budget!=1 && p->udp_rx_budget!=8 &&
        p->udp_rx_budget!=16 && p->udp_rx_budget!=32) return NC_INVALID;
    if (p->udp_rx_extra!=0 && p->udp_rx_extra!=8) return NC_INVALID;
    if (p->udp_rx_extra && ((p->udp_rx_budget!=0 && p->udp_rx_budget!=8) ||
        p->udp_rx_reader!=NC_UDP_RX_INLINE || (p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_HYBRID && p->tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE && p->tun_writer_mode!=NC_TUN_WRITER_UDP_PACKET8))) return NC_INVALID;
    if (p->udp_rx_layout!=NC_UDP_RX_COMPACT && p->udp_rx_layout!=NC_UDP_RX_SPLIT2K) return NC_INVALID;
    if (p->udp_rx_reader!=NC_UDP_RX_INLINE && p->udp_rx_reader!=NC_UDP_RX_THREAD) return NC_INVALID;
    if (p->udp_sender_mode!=NC_UDP_SENDER_INLINE && p->udp_sender_mode!=NC_UDP_SENDER_THREAD) return NC_INVALID;
    if (p->udp_sender_inline>8 || (p->udp_sender_inline &&
        (p->udp_sender_mode!=NC_UDP_SENDER_THREAD || !p->udp_connect || !p->udp_syscall_cheap))) return NC_INVALID;
    if (p->loop_wait_mode!=NC_LOOP_WAIT_POLL && p->loop_wait_mode!=NC_LOOP_WAIT_EPOLL) return NC_INVALID;
    if (p->udp_gso && p->udp_sender_mode!=NC_UDP_SENDER_THREAD && !p->tx_encrypt_workers) return NC_INVALID;
    /* RX owns only its mutex-protected arena; the sender owns its FIFO and
     * counters. Both borrow the same immutable socket until stop/join. */
    if (p->udp_sender_mode==NC_UDP_SENDER_THREAD &&
        (p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ||
         p->udp_flow_audit_source.port)) return NC_INVALID;
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE && p->tun_writer_mode!=NC_TUN_WRITER_THREAD &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD && p->tun_writer_mode!=NC_TUN_WRITER_UDP_HYBRID &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE && p->tun_writer_mode!=NC_TUN_WRITER_UDP_PACKET8) return NC_INVALID;
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE &&
        ((p->udp_rx_reader!=NC_UDP_RX_INLINE && p->tun_writer_mode!=NC_TUN_WRITER_THREAD) ||
         p->udp_flow_audit_source.port)) return NC_INVALID;
    if (p->tun_writer_path!=NC_TUN_WRITER_PATH_TUN && p->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET)
        return NC_INVALID;
    /* Egress mode only adds a source rule for traffic entering from the
     * gateway; TUN output to Address keeps the main-table route the path checks. */
    if (p->tun_writer_path==NC_TUN_WRITER_PATH_PACKET &&
        (p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_offload_tcp)) return NC_INVALID;
    if (p->tun_writer_gso_flows>8 || (p->tun_writer_gso_flows && !p->tun_writer_gso_tcp)) return NC_INVALID;
    if (p->tun_writer_gso_busy>99 || (p->tun_writer_gso_busy &&
        (!p->tun_writer_gso_tcp || !p->clock_counter))) return NC_INVALID;
    if (p->tun_writer_gso_drop_ms && (!p->tun_writer_gso_tcp ||
        p->tun_writer_gso_drop_ms<50 || p->tun_writer_gso_drop_ms>5000)) return NC_INVALID;
    if (p->tun_writer_gso_psh && !p->tun_writer_gso_tcp) return NC_INVALID;
    if (p->tun_packet_nohook && p->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET) return NC_INVALID;
    if (p->tun_writer_tx_ring && p->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET) return NC_INVALID;
    if (p->tun_writer_gso_tcp &&
        ((p->tun_writer_gso_tcp!=4 && p->tun_writer_gso_tcp!=8 && p->tun_writer_gso_tcp!=16) ||
         p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET ||
         p->tun_offload_tcp)) return NC_INVALID;
    if (p->tun_writers>2 || (p->tun_writers==2 &&
        (p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_offload_tcp))) return NC_INVALID;
    if (p->tun_writer_overflow!=NC_TUN_OVERFLOW_WAIT && p->tun_writer_overflow!=NC_TUN_OVERFLOW_INLINE)
        return NC_INVALID;
    if (p->tun_writer_overflow==NC_TUN_OVERFLOW_INLINE &&
        (p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_offload_tcp)) return NC_INVALID;
    if (p->tun_spill_depth>63 || (p->tun_spill_depth && p->tun_writers!=2)) return NC_INVALID;
    if (p->tun_writer_idle_inline>1500 || (p->tun_writer_idle_inline &&
        (p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_offload_tcp))) return NC_INVALID;
    if (p->tun_writer_idle_inline_proto!=NC_TUN_IDLE_INLINE_ANY &&
        p->tun_writer_idle_inline_proto!=NC_TUN_IDLE_INLINE_UDP) return NC_INVALID;
    if (p->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_UDP && !p->tun_writer_idle_inline)
        return NC_INVALID;
    if (p->tun_writer_idle_busy>99 || (p->tun_writer_idle_busy &&
        (!p->tun_writer_idle_inline || !p->clock_counter))) return NC_INVALID;
    if (p->tun_writer_idle_busy_tcp>99 || (p->tun_writer_idle_busy_tcp &&
        (!p->tun_writer_idle_inline || !p->clock_counter ||
         p->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_UDP))) return NC_INVALID;
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (p->tun_writers==2) return NC_INVALID;
#endif
    if (p->tun_writer_resume>32 || (p->tun_writer_resume>1 &&
        (p->tun_writer_mode==NC_TUN_WRITER_INLINE || p->tun_offload_tcp ||
         p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8))) return NC_INVALID;
    if (p->tun_writer_capacity &&
        ((p->tun_writer_capacity!=64 && p->tun_writer_capacity!=128 && p->tun_writer_capacity!=256) ||
         p->tun_writer_mode==NC_TUN_WRITER_INLINE)) return NC_INVALID;
    if (p->tun_writer_kick_coalesce && p->tun_writer_mode==NC_TUN_WRITER_INLINE) return NC_INVALID;
    if (p->rx_decrypt_zero_copy &&
        (!p->rx_decrypt_workers || p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_offload_tcp))
        return NC_INVALID;
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (p->rx_decrypt_zero_copy) return NC_INVALID;
#endif
#if (NC_TUN_NAPI) == 1
    if (p->tun_writer_resume>1) return NC_INVALID;
#endif
    if (p->tun_offload_tcp && p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE) return NC_INVALID;
    if (p->tun_rx_gso && (p->tun_offload_tcp || p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8))
        return NC_INVALID;
    if (p->tun_txqueuelen && (p->tun_txqueuelen<64 || p->tun_txqueuelen>16384)) return NC_INVALID;
    if (p->udp_connect && p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8) return NC_INVALID;
    if (p->udp_syscall_mmsg && !p->udp_syscall_cheap) return NC_INVALID;
    /* Both readers use the same window limits; cheap/mmsg need compact storage,
     * a nonblocking connected socket and GRO disabled by udp_new. */
    if ((p->udp_syscall_cheap || p->udp_syscall_mmsg) && (!p->udp_connect ||
        p->udp_rx_layout!=NC_UDP_RX_COMPACT || p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ||
        p->udp_flow_audit_source.port)) return NC_INVALID;
    if (p->udp_rx_ring_frames && (p->udp_rx_ring_frames<256 || p->udp_rx_ring_frames>4096 ||
        (p->udp_rx_ring_frames&(p->udp_rx_ring_frames-1)) || !p->udp_connect || !p->udp_syscall_cheap ||
        p->udp_syscall_mmsg ||
        p->udp_rx_reader!=NC_UDP_RX_INLINE || p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)) return NC_INVALID;
    if (p->rx_decrypt_workers>NC_RX_DECRYPT_MAX_WORKERS) return NC_INVALID;
    if (p->rx_decrypt_spin>NC_RX_DECRYPT_MAX_SPIN ||
        (p->rx_decrypt_spin && !p->rx_decrypt_workers)) return NC_INVALID;
    if (p->rx_decrypt_min_bytes>NC_RX_DECRYPT_MAX_MIN_BYTES ||
        (p->rx_decrypt_min_bytes && !p->rx_decrypt_workers)) return NC_INVALID;
    if (p->tx_encrypt_workers>NC_TX_ENCRYPT_MAX_WORKERS) return NC_INVALID;
    if (p->tx_encrypt_spin>NC_TX_ENCRYPT_MAX_SPIN ||
        (p->tx_encrypt_spin && !p->tx_encrypt_workers)) return NC_INVALID;
    if (p->tx_encrypt_min_bytes>NC_TX_ENCRYPT_MAX_MIN_BYTES ||
        (p->tx_encrypt_min_bytes && !p->tx_encrypt_workers)) return NC_INVALID;
    if (p->cpu_affinity_auto && (!p->udp_connect || p->cpu_affinity || p->cpu_writer_set || p->cpu_writer2_set || p->cpu_sender_set ||
        p->cpu_rx_set || p->cpu_decrypt_set || p->cpu_decrypt2_set || p->cpu_encrypt_set || p->cpu_encrypt2_set || p->cpu_encrypt3_set || p->udp_rx_reader!=NC_UDP_RX_INLINE)) return NC_INVALID;
    if ((p->cpu_affinity_owner_only && !p->cpu_affinity_auto) ||
        (p->cpu_affinity_others_excl && !p->cpu_affinity_owner_only) ||
        (p->cpu_affinity_pack && (!p->cpu_affinity_auto || p->cpu_affinity_owner_only))) return NC_INVALID;
    if ((p->nice_owner_set && (p->nice_owner < -10 || p->nice_owner>19)) ||
        (p->nice_writer_set && (p->nice_writer < -10 || p->nice_writer>19 || p->tun_writer_mode==NC_TUN_WRITER_INLINE)) ||
        (p->nice_writer2_set && (p->nice_writer2 < -10 || p->nice_writer2>19 || p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_writers!=2)) ||
        (p->nice_sender_set && (p->nice_sender < -10 || p->nice_sender>19 || p->udp_sender_mode!=NC_UDP_SENDER_THREAD))) return NC_INVALID;
    if ((p->sched_writer_idle && (p->tun_writer_mode==NC_TUN_WRITER_INLINE || p->nice_writer_set)) ||
        (p->sched_writer2_idle && (p->tun_writers!=2 || p->nice_writer2_set)) ||
        (p->sched_sender_idle && (p->udp_sender_mode!=NC_UDP_SENDER_THREAD || p->nice_sender_set)) ||
        (p->sched_rx_idle && p->udp_rx_reader!=NC_UDP_RX_THREAD)) return NC_INVALID;
    if (p->diag_idle_burner && (p->diag_idle_burner_cpu>63 ||
        (!p->cpu_affinity && !p->cpu_affinity_auto))) return NC_INVALID;
    if ((!p->cpu_affinity && (p->cpu_writer_set || p->cpu_writer2_set || p->cpu_rx_set || p->cpu_sender_set || p->cpu_decrypt_set || p->cpu_decrypt2_set || p->cpu_encrypt_set || p->cpu_encrypt2_set || p->cpu_encrypt3_set)) ||
        (p->cpu_affinity && (p->cpu_owner>63 ||
        (p->cpu_writer_set && (p->cpu_writer>63 || p->tun_writer_mode==NC_TUN_WRITER_INLINE)) ||
        (p->cpu_writer2_set && (p->cpu_writer2>63 || p->tun_writers!=2)) ||
        (p->cpu_rx_set && (p->cpu_rx>63 || p->udp_rx_reader!=NC_UDP_RX_THREAD)) ||
        (p->cpu_sender_set && (p->cpu_sender>63 || p->udp_sender_mode!=NC_UDP_SENDER_THREAD)) ||
        (p->cpu_decrypt_set && (p->cpu_decrypt>63 || p->rx_decrypt_workers<1)) ||
        (p->cpu_decrypt2_set && (p->cpu_decrypt2>63 || p->rx_decrypt_workers!=2)) ||
        (p->cpu_encrypt_set && (p->cpu_encrypt>63 || p->tx_encrypt_workers<1)) ||
        (p->cpu_encrypt2_set && (p->cpu_encrypt2>63 || p->tx_encrypt_workers<2)) ||
        (p->cpu_encrypt3_set && (p->cpu_encrypt3>63 || p->tx_encrypt_workers<3))))) return NC_INVALID;
    /* A worker started after owner pinning would silently inherit its one-CPU
     * mask, so an active worker must name its own CPU explicitly. */
    if (p->cpu_affinity && ((p->tun_writer_mode!=NC_TUN_WRITER_INLINE && !p->cpu_writer_set) ||
        (p->tun_writers==2 && !p->cpu_writer2_set) ||
        (p->udp_rx_reader==NC_UDP_RX_THREAD && !p->cpu_rx_set) ||
        (p->udp_sender_mode==NC_UDP_SENDER_THREAD && !p->cpu_sender_set) ||
        (p->rx_decrypt_workers>=1 && !p->cpu_decrypt_set) ||
        (p->rx_decrypt_workers==2 && !p->cpu_decrypt2_set) ||
        (p->tx_encrypt_workers>=1 && !p->cpu_encrypt_set) ||
        (p->tx_encrypt_workers>=2 && !p->cpu_encrypt2_set) ||
        (p->tx_encrypt_workers>=3 && !p->cpu_encrypt3_set))) return NC_INVALID;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (p->diag_idle_burner) return NC_INVALID;
    if (p->rx_decrypt_workers || p->tx_encrypt_workers) return NC_INVALID;
    if (p->loop_wait_mode!=NC_LOOP_WAIT_POLL) return NC_INVALID;
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE || p->udp_sender_mode!=NC_UDP_SENDER_INLINE) return NC_INVALID;
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
    if (p->matched_window.enabled) {
        const nc_mw_config *c=&p->matched_window;unsigned token=0;bool local=false;
        for (unsigned i=0;i<16;++i) token|=c->token[i];
        for (size_t i=0;i<s->address_count;++i)
            local|=s->addresses[i].family==4 && !memcmp(c->local,s->addresses[i].addr,4);
        if (p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD || p->udp_rx_reader!=NC_UDP_RX_INLINE ||
            p->udp_sender_mode!=NC_UDP_SENDER_INLINE ||
            p->udp_flow_audit_source.port || !c->server_port || !token || !local ||
            !unicast(4,c->local) || !unicast(4,c->remote) || !memcmp(c->local,c->remote,4)) return NC_INVALID;
    }
#endif
    for (size_t i=0;i<s->allowed_count;++i) {
        const nc_cidr *r=&s->allowed[i];
        if ((r->family!=4 && r->family!=6) || r->prefix>(r->family==4 ? 32 : 128)) return NC_INVALID;
    }
    if (p->router_egress_source_count>32 ||
        (p->router_egress_source_count && !p->router_egress_source.family)) return NC_INVALID;
    if (!group && p->router_egress_source_count &&
        (p->router_egress_source_count!=1 ||
         !same(&p->router_egress_source,&p->router_egress_sources[0]))) return NC_INVALID;
    if (!group && p->router_egress_source.family) {
        const nc_cidr *source=&p->router_egress_source;
        static const uint8_t any_ipv4[4]={0};
        bool any_allowed=false;
        for (size_t i=0;i<s->allowed_count;++i) {
            const nc_cidr *r=&s->allowed[i];
            any_allowed|=r->family==4 && !r->prefix && !memcmp(r->addr,any_ipv4,4);
        }
        /* Address may be written as /24 and the like: the client only ever installs
         * a host route for it and assigns nothing to TUN, so its prefix has no effect. */
        if (source->family!=4 || source->prefix!=32 || s->address_count!=1 ||
            !same(source,&s->addresses[0]) ||
            !memcmp(source->addr,s->endpoint.ipv4,4) || !any_allowed ||
            p->router_gateway6.family || p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8) return NC_INVALID;
    }
    for (size_t i=0;i<s->address_count;++i) {
        const nc_cidr *a=&s->addresses[i];
        const nc_ipaddr *g=a->family==4 ? &p->router_gateway4 : &p->router_gateway6;
        if (!unicast(a->family,a->addr) || a->prefix>(a->family==4 ? 32 : 128) ||
            g->family!=a->family || !unicast(g->family,g->addr) ||
            !memcmp(g->addr,a->addr,a->family==4 ? 4 : 16)) return NC_INVALID;
        for (size_t j=0;j<i;++j) if (same(a,&s->addresses[j])) return NC_INVALID;
    }
    if ((p->router_gateway4.family && p->router_gateway4.family!=4) ||
        (p->router_gateway6.family && p->router_gateway6.family!=6)) return NC_INVALID;
    for (size_t i=0;i<p->route_count;++i) {
        const nc_cidr *r=&p->tun_routes[i]; bool allowed=false,family=false;
        if (!unicast(r->family,r->addr) || r->prefix!=(r->family==4 ? 32 : 128)) return NC_INVALID;
        if (r->family==4 && !memcmp(r->addr,s->endpoint.ipv4,4)) return NC_INVALID;
        const nc_ipaddr *g=r->family==4 ? &p->router_gateway4 : &p->router_gateway6;
        if (g->family!=r->family || !memcmp(g->addr,r->addr,r->family==4 ? 4 : 16)) return NC_INVALID;
        for (size_t j=0;j<s->address_count;++j) {
            if (same(r,&s->addresses[j])) return NC_INVALID;
            family|=r->family==s->addresses[j].family;
        }
        for (size_t j=0;j<s->allowed_count;++j) allowed|=in_cidr(r,&s->allowed[j]);
        if (!group && (!family || !allowed)) return NC_INVALID;
        for (size_t j=0;j<i;++j) if (same(r,&p->tun_routes[j])) return NC_INVALID;
    }
    bool any_port_range=has_port_range(s);
    if (p->fallback_count>=2) {
        for (size_t f=0;f<p->fallback_count;++f) {
            const nc_settings *fp=p->fallback_profiles[f];
            if (!fp || !fp->endpoint.port || (!ipv4_nonzero(fp->endpoint.ipv4) && !fp->endpoint_host[0]))
                return NC_INVALID;
            if ((fp->endpoint_ports.lo || fp->endpoint_ports.hi) &&
                (!fp->endpoint_ports.lo || fp->endpoint_ports.lo>fp->endpoint_ports.hi ||
                 fp->endpoint_ports.hi>UINT16_MAX ||
                 fp->endpoint.port<fp->endpoint_ports.lo || fp->endpoint.port>fp->endpoint_ports.hi))
                return NC_INVALID;
            if (!settings_same_identity(s,fp)) return NC_INVALID;
            if (ipv4_nonzero(fp->endpoint.ipv4)) {
                if (p->router_egress_source.family && !memcmp(p->router_egress_source.addr,fp->endpoint.ipv4,4))
                    return NC_INVALID;
                for (size_t i=0;i<s->address_count;++i)
                    if (s->addresses[i].family==4 && !memcmp(s->addresses[i].addr,fp->endpoint.ipv4,4))
                        return NC_INVALID;
                for (size_t i=0;i<p->route_count;++i)
                    if (p->tun_routes[i].family==4 && !memcmp(p->tun_routes[i].addr,fp->endpoint.ipv4,4))
                        return NC_INVALID;
            }
            any_port_range|=has_port_range(fp);
        }
    }
    if (!group && (p->port_rotate_interval_s || p->port_rotate_mb) && !any_port_range)
        return NC_INVALID;
    return NC_OK;
}
nc_status nc_netplan_validate(const nc_settings *s,const nc_netplan *p) {
    return netplan_validate(s,p,false);
}
nc_status nc_netplan_validate_group(const nc_settings *const *settings,size_t count,const nc_netplan *p) {
    if (!settings || !count || count>NC_LINUX_MAX_TUNNELS || !p) return NC_INVALID;
    if (count==1) return nc_netplan_validate(settings[0],p);
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG) || defined(NC_UDP_NS_DIAG) || defined(NC_STARTUP_TRACE)
    return NC_INVALID;
#endif
    if ((p->tun_writer_mode!=NC_TUN_WRITER_INLINE && p->tun_writer_mode!=NC_TUN_WRITER_THREAD) ||
        p->udp_rx_reader!=NC_UDP_RX_INLINE || p->udp_rx_ring_frames ||
        p->loop_wait_mode!=NC_LOOP_WAIT_POLL || p->rx_reorder==NC_RX_REORDER_HOLD ||
        (p->tx_encrypt_workers && p->udp_sender_mode==NC_UDP_SENDER_THREAD) ||
        p->cpu_affinity_auto || p->diag_tcp || p->diag_interval_ms ||
        p->udp_flow_audit_source.port || p->fallback_count || p->fallback_after_s) return NC_INVALID;
    size_t routes=p->route_count,packet_addresses=0;
    size_t egress_addresses=0;
    bool any_port_range=false;
    for (size_t i=0;i<count;++i) {
        const nc_settings *s=settings[i];
        if (netplan_validate(s,p,true)!=NC_OK || (i && s->mtu!=settings[0]->mtu)) return NC_INVALID;
        any_port_range|=has_port_range(s);
        packet_addresses+=s->address_count;
        if (p->tun_writer_path==NC_TUN_WRITER_PATH_PACKET &&
            packet_addresses>NC_PACKET8_DESTINATION_MAX) return NC_INVALID;
        if (s->address_count>72 || routes>72-s->address_count) return NC_INVALID;
        routes+=s->address_count;
        for (size_t a=0;a<s->address_count;++a) {
            const nc_cidr *address=&s->addresses[a];
            if (address->prefix!=(address->family==4 ? 32 : 128)) return NC_INVALID;
            for (size_t j=0;j<i;++j) for (size_t b=0;b<settings[j]->address_count;++b)
                if (same(address,&settings[j]->addresses[b])) return NC_INVALID;
            /* No Address may alias any outer endpoint of the group. */
            if (address->family==4) for (size_t j=0;j<count;++j) {
                if (!settings[j] || !memcmp(address->addr,settings[j]->endpoint.ipv4,4)) return NC_INVALID;
            }
            if (p->router_egress_source.family && address->family==4) {
                ++egress_addresses;
                size_t matches=0;
                for (size_t j=0;j<p->router_egress_source_count;++j) {
                    const nc_cidr *source=&p->router_egress_sources[j];
                    if (source->family==4 && source->prefix==32 && same(source,address)) ++matches;
                }
                if (matches!=1) return NC_INVALID;
                bool any_allowed=false;
                static const uint8_t zero[4]={0};
                for (size_t j=0;j<s->allowed_count;++j)
                    any_allowed|=s->allowed[j].family==4 && !s->allowed[j].prefix &&
                        !memcmp(s->allowed[j].addr,zero,4);
                if (!any_allowed) return NC_INVALID;
            }
        }
        for (size_t j=0;j<i;++j) {
            if (s->listen_port && s->listen_port==settings[j]->listen_port) return NC_INVALID;
            unsigned difference=0;
            for (size_t b=0;b<32;++b) {
                unsigned x=s->sk[b],y=settings[j]->sk[b];
                if (!b) {x&=248;y&=248;}
                if (b==31) {x=(x&127)|64;y=(y&127)|64;}
                difference|=x^y;
            }
            if (!difference) return NC_INVALID;
        }
    }
    if (p->router_egress_source.family &&
        (p->router_egress_source.family!=4 || p->router_egress_source.prefix!=32 ||
         !egress_addresses || egress_addresses!=p->router_egress_source_count ||
         !same(&p->router_egress_source,&p->router_egress_sources[0]))) return NC_INVALID;
    for (size_t r=0;r<p->route_count;++r) {
        const nc_cidr *route=&p->tun_routes[r];bool eligible=false;
        for (size_t i=0;i<count;++i) {
            bool family=false,allowed=false;
            for (size_t a=0;a<settings[i]->address_count;++a)
                family|=settings[i]->addresses[a].family==route->family;
            for (size_t a=0;a<settings[i]->allowed_count;++a)
                allowed|=in_cidr(route,&settings[i]->allowed[a]);
            eligible|=family && allowed;
        }
        if (!eligible) return NC_INVALID;
    }
    if ((p->port_rotate_interval_s || p->port_rotate_mb) && !any_port_range) return NC_INVALID;
    return NC_OK;
}
static nc_status sysctl_digit(const char *path,char *value_out) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return NC_SYS;
    char value[16]; ssize_t n=read(fd,value,sizeof value); int saved=errno; close(fd); errno=saved;
    if (n<1 || n==(ssize_t)sizeof value || value[0]<'0' || value[0]>'9') return NC_SYS;
    for (ssize_t i=1;i<n;++i) if (value[i]!='\n' && value[i]!=' ' && value[i]!='\t') return NC_SYS;
    *value_out=value[0];
    return NC_OK;
}
static nc_status prerequisite(const char *path,char expected) {
    char value;
    return sysctl_digit(path,&value)==NC_OK && value==expected ? NC_OK : NC_SYS;
}
static bool egress_reverse_path_ready(const char *tun_name) {
    char path[128],all,interface;
    snprintf(path,sizeof path,"/proc/sys/net/ipv4/conf/%s/rp_filter",tun_name);
    if (sysctl_digit("/proc/sys/net/ipv4/conf/all/rp_filter",&all)!=NC_OK ||
        sysctl_digit(path,&interface)!=NC_OK || all>'2' || interface>'2') return false;
    return (all>interface ? all : interface)!='1';
}
static nc_status interface_ready(int udp,const char *name,unsigned index,unsigned family) {
    char path[128]; struct ifreq ifr={0};
    if (index) {
        ifr.ifr_ifindex=(int)index;
        if (ioctl(udp,SIOCGIFNAME,&ifr)<0) return NC_SYS;
        name=ifr.ifr_name;
    }
    snprintf(path,sizeof path,"/proc/sys/net/ipv%u/conf/%s/forwarding",family,name);
    if (prerequisite(path,'1')!=NC_OK) return NC_SYS;
    if (family==6) {
        snprintf(path,sizeof path,"/proc/sys/net/ipv6/conf/%s/disable_ipv6",name);
        if (prerequisite(path,'0')!=NC_OK) return NC_SYS;
    }
    return NC_OK;
}
static bool socket_buffer(int fd,int option,uint32_t *out) {
    int value=0; socklen_t len=sizeof value;
    if (getsockopt(fd,SOL_SOCKET,option,&value,&len)<0) return false;
    if (len!=sizeof value || value<=0) { errno=EINVAL; return false; }
    *out=(uint32_t)value; return true;
}
static void udp_meminfo(int fd,nc_udp_diagnostics *d) {
    uint32_t mem[SK_MEMINFO_VARS]={0}; socklen_t len=sizeof mem;
    if (getsockopt(fd,SOL_SOCKET,SO_MEMINFO,mem,&len)==0 && len==sizeof mem) {
        d->mem_ok=true; d->rmem=mem[SK_MEMINFO_RMEM_ALLOC]; d->wmem=mem[SK_MEMINFO_WMEM_ALLOC];
        d->fwd_alloc=mem[SK_MEMINFO_FWD_ALLOC]; d->wmem_queued=mem[SK_MEMINFO_WMEM_QUEUED];
        d->optmem=mem[SK_MEMINFO_OPTMEM]; d->backlog=mem[SK_MEMINFO_BACKLOG]; d->rx_drops=mem[SK_MEMINFO_DROPS];
    }
}
static uint64_t tun_gso_drop_after(uint64_t now,unsigned ms) {
    return now>UINT64_MAX-ms ? UINT64_MAX : now+ms;
}
static void tun_gso_drop_advance(nc_linux *io,uint64_t now_ms) {
    if (now_ms<io->tun_gso_drop.now_ms) return;
    io->tun_gso_drop.now_ms=now_ms;
    if (!io->tun_gso_drop.closed) return;
    uint64_t end=now_ms<io->tun_gso_drop.until_ms ? now_ms : io->tun_gso_drop.until_ms;
    nc_counter_add(&io->tun_gso_drop.closed_ms,end-io->tun_gso_drop.accounted_ms);
    io->tun_gso_drop.accounted_ms=end;
    if (now_ms>=io->tun_gso_drop.until_ms) {
        io->tun_gso_drop.closed=false;
        atomic_store_explicit(&io->tun_packet.gso_drop_allowed,true,memory_order_release);
    }
}
static __attribute__((noinline, cold)) void tun_gso_drop_record(nc_linux *io,nc_linux_tunnel *t,uint32_t drops) {
    if (!io->tun_writer_gso_drop_ms || drops==t->tun_gso_drop.last_drops) return;
    /* Linux supplies a cumulative uint32_t, including wrap. New sockets start
     * at zero; rebind resets this baseline only after publishing the socket. */
    t->tun_gso_drop.last_drops=drops;
    if (!io->tun_gso_drop.closed) {
        nc_counter_add(&io->tun_gso_drop.closes,1);
        io->tun_gso_drop.accounted_ms=io->tun_gso_drop.now_ms;
        io->tun_gso_drop.closed=true;
        atomic_store_explicit(&io->tun_packet.gso_drop_allowed,false,memory_order_release);
    }
    io->tun_gso_drop.until_ms=tun_gso_drop_after(io->tun_gso_drop.now_ms,io->tun_writer_gso_drop_ms);
}
void nc_tun_gso_drop_observe(nc_linux *io,nc_linux_tunnel *t,uint32_t drops) {
    tun_gso_drop_record(io,t,drops);
}
void nc_tun_gso_drop_tick(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms) {
    if (!io->tun_writer_gso_drop_ms) return;
    tun_gso_drop_advance(io,now_ms);
    if (now_ms<io->tun_gso_drop.now_ms || t->udp<0 || (!t->udp_syscall_cheap && !t->udp_rx_ring.ready)) return;
    if (t->tun_gso_drop.poll_attempted && now_ms-t->tun_gso_drop.last_poll_ms<10) return;
    t->tun_gso_drop.last_poll_ms=now_ms;t->tun_gso_drop.poll_attempted=true;
    int saved=errno;nc_udp_diagnostics d={0};udp_meminfo(t->udp,&d);
    if (d.mem_ok) tun_gso_drop_record(io,t,(uint32_t)d.rx_drops);
    errno=saved;
}
uint64_t nc_tun_gso_drop_deadline(const nc_linux *io,const nc_linux_tunnel *t) {
    if (!io->tun_writer_gso_drop_ms) return UINT64_MAX;
    uint64_t due=io->tun_gso_drop.closed ? io->tun_gso_drop.until_ms : UINT64_MAX;
    if (t->udp>=0 && (t->udp_syscall_cheap || t->udp_rx_ring.ready)) {
        uint64_t poll=t->tun_gso_drop.poll_attempted ?
            tun_gso_drop_after(t->tun_gso_drop.last_poll_ms,10) : io->tun_gso_drop.now_ms;
        if (poll<due) due=poll;
    }
    return due;
}
static nc_udp_diagnostics udp_diagnostics(int fd) {
    nc_udp_diagnostics d={0}; int saved=errno;
    d.rcvbuf_ok=socket_buffer(fd,SO_RCVBUF,&d.rcvbuf);
    d.sndbuf_ok=socket_buffer(fd,SO_SNDBUF,&d.sndbuf);
    udp_meminfo(fd,&d); errno=saved; return d;
}
nc_udp_stamp nc_udp_diag_stamp(nc_linux_tunnel *t) {
    if (t->disable_udp_service_diagnostics) return (nc_udp_stamp){0};
    int saved=errno; struct timespec ts={0}; nc_udp_stamp stamp={0};
#ifdef NC_TESTING
    int result=nc_test_diag_clock_gettime(CLOCK_MONOTONIC,&ts);
#else
    int result=clock_gettime(CLOCK_MONOTONIC,&ts);
#endif
    if (result==0 && ts.tv_sec>=0 && ts.tv_nsec>=0 && ts.tv_nsec<1000000000 &&
        (uint64_t)ts.tv_sec<=(UINT64_MAX-(uint64_t)ts.tv_nsec)/1000000000) {
        stamp.ns=(uint64_t)ts.tv_sec*1000000000+(uint64_t)ts.tv_nsec;
        stamp.ok=!t->udp_diag.clock_valid || stamp.ns>=t->udp_diag.last_clock_ns;
    }
    if (stamp.ok) { t->udp_diag.last_clock_ns=stamp.ns; t->udp_diag.clock_valid=true; }
    else {
        nc_counter_add(&t->udp_diag.clock_errors,1); t->udp_diag.gap_valid=false;
        if (t->udp_diag.kernel_gap_valid) nc_counter_add(&t->udp_diag.kernel_gap_incomplete,1);
        t->udp_diag.kernel_gap_valid=false;
    }
    errno=saved; return stamp;
}
static void udp_timing(nc_udp_timing *t,uint64_t ns) {
    static const uint64_t limits[NC_UDP_TIMING_BINS-1]={1000,10000,100000,1000000,10000000};
    unsigned bin=0; while (bin<NC_UDP_TIMING_BINS-1 && ns>limits[bin]) ++bin;
    nc_counter_add(&t->count,1); nc_counter_add(&t->total_ns,ns); nc_counter_add(&t->bins[bin],1);
    if (ns>t->max_ns) t->max_ns=ns;
}
static void udp_elapsed(nc_udp_timing *timing,nc_udp_stamp start,nc_udp_stamp end) {
    if (start.ok && end.ok && end.ns>=start.ns) udp_timing(timing,end.ns-start.ns);
}
void nc_udp_diag_elapsed(nc_linux_tunnel *t,nc_udp_timing *timing,nc_udp_stamp start) {
    if (t->disable_udp_service_diagnostics) return;
    udp_elapsed(timing,start,nc_udp_diag_stamp(t));
}
/* Deltas describe two observations on one socket, never the packet being
 * serviced. Modulo uint32 differences are a lower bound across multiple wraps.
 * A failed observation breaks the interval instead of manufacturing a zero. */
static void udp_observe(nc_linux_tunnel *t,const nc_udp_diagnostics *d,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&t->udp_diag;
    if (now.ok) { s->last_mem_ns=now.ns; s->mem_attempted=true; }
    if (!d->mem_ok) { nc_counter_add(&s->mem_errors,1); s->drop_baseline=false; return; }
    nc_counter_add(&s->mem_samples,1);
    if (d->rmem>s->rmem_max) s->rmem_max=d->rmem;
    if (d->backlog>s->backlog_max) s->backlog_max=d->backlog;
    if (now.ok && s->drop_baseline && now.ns>=s->last_drop_ns) {
        nc_counter_add(&s->drop_intervals,1);
        nc_counter_add(&s->drop_delta,(uint32_t)((uint32_t)d->rx_drops-s->last_drop));
        nc_counter_add(&s->drop_interval_ns,now.ns-s->last_drop_ns);
    }
    s->drop_baseline=now.ok; s->last_drop=(uint32_t)d->rx_drops; s->last_drop_ns=now.ns;
}
static void udp_sample(nc_linux_tunnel *t,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&t->udp_diag;
    if (!now.ok || (s->mem_attempted && now.ns-s->last_mem_ns<100000000)) return;
    int saved=errno; nc_udp_diagnostics d={0}; udp_meminfo(t->udp,&d); udp_observe(t,&d,now); errno=saved;
}
static enum nc_udp_gap udp_gap(const nc_linux_tunnel *t) {
    return t->tun_pending_len ? NC_UDP_TUN_BLOCKED :
        t->udp_rx.next!=t->udp_rx.count ? NC_UDP_ACTIVE : NC_UDP_IDLE;
}
static void udp_kernel_class_finish(nc_linux_tunnel *t,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&t->udp_diag;
    if (s->kernel_gap_valid && now.ok && now.ns>=s->kernel_class_ns)
        udp_timing(&s->kernel_gaps[s->kernel_class],now.ns-s->kernel_class_ns);
}
static void udp_kernel_class_observe(nc_linux_tunnel *t,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&t->udp_diag; enum nc_udp_gap state=udp_gap(t);
    if (!s->kernel_gap_valid || !now.ok || s->kernel_class==state) return;
    udp_kernel_class_finish(t,now); s->kernel_class=state; s->kernel_class_ns=now.ns;
}
nc_udp_stamp nc_udp_diag_refill_begin(nc_linux_tunnel *t) {
    if (t->disable_udp_service_diagnostics) return (nc_udp_stamp){0};
    nc_udp_stamp now=nc_udp_diag_stamp(t); nc_udp_service_diagnostics *s=&t->udp_diag;
    if (s->kernel_gap_valid && now.ok) {
        udp_timing(&s->kernel_gap,now.ns-s->kernel_gap_ns); udp_kernel_class_finish(t,now);
    }
    s->kernel_gap_valid=false; return now;
}
void nc_udp_diag_refill_end(nc_linux_tunnel *t,nc_udp_stamp start) {
    if (t->disable_udp_service_diagnostics) return;
    nc_udp_stamp now=nc_udp_diag_stamp(t); nc_udp_service_diagnostics *s=&t->udp_diag;
    udp_elapsed(&s->refill,start,now);
    s->kernel_gap_valid=now.ok; s->kernel_gap_ns=s->kernel_class_ns=now.ns; s->kernel_class=udp_gap(t);
}
static void udp_gap_finish(nc_linux_tunnel *t,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&t->udp_diag;
    if (s->gap_valid && now.ok && now.ns>=s->gap_ns) udp_timing(&s->gaps[s->gap],now.ns-s->gap_ns);
    s->gap_valid=false;
}
void nc_udp_diag_wait(nc_linux_tunnel *t) {
    if (t->disable_udp_service_diagnostics) return;
    nc_udp_stamp now=nc_udp_diag_stamp(t); udp_sample(t,now); udp_kernel_class_observe(t,now);
    nc_udp_service_diagnostics *s=&t->udp_diag; enum nc_udp_gap gap=udp_gap(t);
    if (s->gap_valid && s->gap==gap) return;
    udp_gap_finish(t,now); s->gap=gap; s->gap_ns=now.ns; s->gap_valid=now.ok;
}
nc_udp_stamp nc_udp_diag_service_begin(nc_linux_tunnel *t) {
    if (t->disable_udp_service_diagnostics) return (nc_udp_stamp){0};
    nc_udp_stamp now=nc_udp_diag_stamp(t); udp_gap_finish(t,now); udp_kernel_class_observe(t,now); return now;
}
void nc_udp_diag_service_end(nc_linux_tunnel *t,nc_udp_stamp start) {
    if (t->disable_udp_service_diagnostics) return;
    nc_udp_stamp now=nc_udp_diag_stamp(t); udp_elapsed(&t->udp_diag.rx8,start,now);
    udp_kernel_class_observe(t,now);
    t->udp_diag.gap=udp_gap(t); t->udp_diag.gap_ns=now.ns; t->udp_diag.gap_valid=now.ok;
}
void nc_udp_diag_stop(nc_linux_tunnel *t) {
    if (t->disable_udp_service_diagnostics) return;
    udp_gap_finish(t,nc_udp_diag_stamp(t));
    /* No next actual refill exists: do not publish a right-censored tail as
     * a complete receive interval, or let it cross a cancelled generation. */
    if (t->udp_diag.kernel_gap_valid) nc_counter_add(&t->udp_diag.kernel_gap_incomplete,1);
    t->udp_diag.kernel_gap_valid=false;
}
static void udp_timing_log(const char *name,const nc_udp_timing *t) {
    fprintf(stderr,"io_diag udp_%s_count=%" PRIu64 " udp_%s_total_ns=%" PRIu64 " udp_%s_max_ns=%" PRIu64
            " udp_%s_le1us=%" PRIu64 " udp_%s_le10us=%" PRIu64 " udp_%s_le100us=%" PRIu64
            " udp_%s_le1ms=%" PRIu64 " udp_%s_le10ms=%" PRIu64 " udp_%s_gt10ms=%" PRIu64 "\n",
            name,t->count,name,t->total_ns,name,t->max_ns,name,t->bins[0],name,t->bins[1],name,t->bins[2],
            name,t->bins[3],name,t->bins[4],name,t->bins[5]);
}
static __attribute__((noinline, cold)) void udp_recovery_log(const nc_linux_tunnel *t);
void nc_udp_diag_log(const nc_linux_tunnel *t) {
    udp_recovery_log(t);
    const nc_udp_setup *s=&t->udp_setup; const nc_udp_service_diagnostics *d=&t->udp_diag;
    fprintf(stderr,"io_diag udp_service_diag_enabled=%u udp_service_clock_available=%u udp_service_mem_available=%u\n",
            (unsigned)!t->disable_udp_service_diagnostics,(unsigned)(!t->disable_udp_service_diagnostics && d->clock_valid),
            (unsigned)(!t->disable_udp_service_diagnostics && d->mem_samples!=0));
    fprintf(stderr,"io_diag udp_setup_generation=%" PRIu64 " udp_setup_requested=%" PRIu32 " udp_setup_target=%" PRIu32
            " udp_setup_normal_actual=%" PRIu32 " udp_setup_force_attempted=%u udp_setup_force_errno=%u udp_setup_final_actual=%" PRIu32 "\n",
            t->generation,s->requested,s->target,s->normal_actual,(unsigned)s->force_attempted,(unsigned)s->force_errno,s->final_actual);
    fprintf(stderr,"io_diag udp_diag_clock_errors=%" PRIu64 " udp_mem_samples=%" PRIu64 " udp_mem_errors=%" PRIu64
            " udp_drop_intervals=%" PRIu64 " udp_drop_delta=%" PRIu64 " udp_drop_interval_ns=%" PRIu64
            " udp_rmem_max=%" PRIu32 " udp_backlog_max=%" PRIu32 " udp_kernel_gap_incomplete=%" PRIu64 "\n",
            d->clock_errors,d->mem_samples,d->mem_errors,d->drop_intervals,d->drop_delta,d->drop_interval_ns,d->rmem_max,d->backlog_max,d->kernel_gap_incomplete);
    udp_timing_log("gap_active",&d->gaps[NC_UDP_ACTIVE]); udp_timing_log("gap_idle",&d->gaps[NC_UDP_IDLE]);
    udp_timing_log("gap_tun",&d->gaps[NC_UDP_TUN_BLOCKED]); udp_timing_log("refill",&d->refill); udp_timing_log("rx8",&d->rx8);
    udp_timing_log("kernel_gap",&d->kernel_gap); udp_timing_log("kernel_gap_active",&d->kernel_gaps[NC_UDP_ACTIVE]);
    udp_timing_log("kernel_gap_idle",&d->kernel_gaps[NC_UDP_IDLE]); udp_timing_log("kernel_gap_tun",&d->kernel_gaps[NC_UDP_TUN_BLOCKED]);
}
nc_udp_diagnostics nc_linux_udp_diagnostics(nc_linux_tunnel *t) {
    nc_udp_diagnostics d={0};
    if (t->udp>=0) {
        d=udp_diagnostics(t->udp);
        if (!t->disable_udp_service_diagnostics) udp_observe(t,&d,nc_udp_diag_stamp(t));
    }
    /* sk_drops is a kernel uint32 counter: this is a lower bound if it wraps.
     * Missing retired samples remain explicit even when the new socket works. */
    d.drops_ok=d.mem_ok && !t->udp_retired_unavailable;
    nc_counter_add(&d.rx_drops,t->udp_retired_drops); return d;
}
static nc_status udp_receive_buffer(int fd,nc_udp_setup *setup) {
    *setup=(nc_udp_setup){.requested=1048576,.target=2097152};
    /* Linux doubles SO_RCVBUF requests for accounting. This caps one live
     * socket at 2 MiB and the new-first rebind overlap at 4 MiB. */
    const int requested=1048576; const uint32_t target=2097152;
    uint32_t actual=0; int force_error=0;
    if (setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&requested,sizeof requested)<0) return NC_SYS;
    if (!socket_buffer(fd,SO_RCVBUF,&actual)) return NC_SYS;
    setup->normal_actual=setup->final_actual=actual;
    if (actual>target) { errno=EOVERFLOW; return NC_SYS; }
    if (actual<target) {
        setup->force_attempted=true;
        if (setsockopt(fd,SOL_SOCKET,SO_RCVBUFFORCE,&requested,sizeof requested)<0) {
            force_error=errno; setup->force_errno=force_error;
            if (force_error!=EPERM && force_error!=ENOPROTOOPT && force_error!=EOPNOTSUPP) return NC_SYS;
        }
        if (!socket_buffer(fd,SO_RCVBUF,&actual)) return NC_SYS;
        setup->final_actual=actual;
        if (actual>target) { errno=EOVERFLOW; return NC_SYS; }
        if (actual<target || force_error)
            fprintf(stderr,"warning field=UDP_RCVBUF requested=%d target=%u actual=%u force_errno=%d\n",
                    requested,(unsigned)target,(unsigned)actual,force_error);
    }
    return NC_OK;
}
static nc_status udp_gro_setup(int fd,nc_udp_gro *out) {
    *out=(nc_udp_gro){0}; int enabled=1;
    if (setsockopt(fd,IPPROTO_UDP,UDP_GRO,&enabled,sizeof enabled)<0) {
        int error=errno;
        if (error!=ENOPROTOOPT && error!=EOPNOTSUPP && error!=EPERM && error!=EACCES) return NC_SYS;
        fprintf(stderr,"warning field=UDP_GRO configured=0 errno=%d\n",error); return NC_OK;
    }
    out->configured=true; int value=0; socklen_t len=sizeof value;
    int error=0;
    if (getsockopt(fd,IPPROTO_UDP,UDP_GRO,&value,&len)<0) error=errno;
    else if (len!=sizeof value || (value!=0 && value!=1)) error=EPROTO;
    else { out->readback_ok=true; out->readback=value!=0; }
    /* Linux v5.6 supports setting UDP_GRO without its getsockopt case.
     * Optional readback failure cannot undo a successful configuration. */
    if (error) fprintf(stderr,"warning field=UDP_GRO_readback configured=1 errno=%d\n",error);
    return NC_OK;
}
static uint32_t udp_rx_mmsg_stride_for(const nc_settings *s) {
    size_t mtu=s ? s->mtu : 0;
    size_t transport=mtu+32u+16u+16u+(s ? (size_t)s->s[3] : 0u);
    size_t ctrl=0;
    if (s) {
        size_t c1=(size_t)s->s[0]+148u,c2=(size_t)s->s[1]+92u,c3=(size_t)s->s[2]+64u;
        ctrl=c1>c2 ? c1 : c2;
        if (c3>ctrl) ctrl=c3;
        if (s->random_trailers && ctrl<NC_LINUX_RX_SMALL) ctrl=NC_LINUX_RX_SMALL;
    }
    size_t need=transport>ctrl ? transport : ctrl;
    if (need<NC_LINUX_RX_SMALL) need=NC_LINUX_RX_SMALL;
    need=(need+63u)&~(size_t)63u;
    if (need>NC_LINUX_AGGREGATE_MAX) need=NC_LINUX_AGGREGATE_MAX;
    return (uint32_t)need;
}
static inline size_t udp_rx_window_stride(const nc_linux_tunnel *t) {
    return t->udp_syscall_mmsg ? (t->udp_rx_mmsg_stride ? (size_t)t->udp_rx_mmsg_stride : NC_LINUX_RX_SMALL) :
        NC_LINUX_AGGREGATE_MAX;
}
void nc_udp_rx_initialize(nc_linux_tunnel *t) {
    t->udp_rx.drained=t->udp_rx.eagain=false;
    if (t->udp_syscall_mmsg && !t->udp_rx_mmsg_stride) t->udp_rx_mmsg_stride=NC_LINUX_RX_SMALL;
    size_t stride=udp_rx_window_stride(t);
    for (unsigned i=0;i<NC_LINUX_RX_RECORDS;++i) {
        t->udp_rx.large_id[i]=UINT8_MAX;
        struct iovec *vectors;
        bool split=t->udp_rx_layout==NC_UDP_RX_SPLIT2K;
        if (split) {
            vectors=t->udp_rx.split_vectors[i];
            vectors[0]=(struct iovec){t->udp_rx.data+(size_t)i*NC_LINUX_RX_SMALL,NC_LINUX_RX_SMALL};
            vectors[1]=(struct iovec){t->udp_rx.data+NC_LINUX_RX_LARGE_BASE+NC_LINUX_RX_SMALL,
                NC_LINUX_AGGREGATE_MAX-NC_LINUX_RX_SMALL};
        } else {
            vectors=&t->udp_rx.vectors[i];
            vectors[0]=(struct iovec){t->udp_rx.data,stride};
        }
        if (t->udp_syscall_mmsg) {
            t->udp_rx.messages[i].msg_hdr=(struct msghdr){
                .msg_name=NULL,.msg_namelen=0,.msg_iov=vectors,.msg_iovlen=1,
                .msg_control=NULL,.msg_controllen=0};
        } else {
            t->udp_rx.messages[i].msg_hdr=(struct msghdr){
                .msg_name=&t->udp_rx.from[i],.msg_iov=vectors,.msg_iovlen=split ? 2 : 1,
                .msg_control=t->udp_rx.control[i].bytes};
        }
    }
}
static nc_status udp_socket_new(uint16_t listen_port,nc_endpoint endpoint,bool connected,
                                bool enable_gro,bool drop_gate,int previous,uint16_t previous_port,
                                int *out,uint16_t *port,nc_udp_gro *gro,nc_udp_setup *setup,
                                const char **reason) {
    *out=-1;
    *reason="socket";
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);
    if (fd<0) return NC_SYS;
    int df=IP_PMTUDISC_DONT;
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(listen_port)};
    nc_status status=NC_SYS;
    *reason="socket_options";
    if (setsockopt(fd,IPPROTO_IP,IP_MTU_DISCOVER,&df,sizeof df)<0) goto done;
    *gro=(nc_udp_gro){0};
    if (udp_receive_buffer(fd,setup)!=NC_OK || (enable_gro && udp_gro_setup(fd,gro)!=NC_OK)) goto done;
    if (drop_gate) {
        *reason="SO_RXQ_OVFL";
        int enabled=1;
        if (setsockopt(fd,SOL_SOCKET,SO_RXQ_OVFL,&enabled,sizeof enabled)<0) goto done;
    }
    *reason="bind";
    if (bind(fd,(const struct sockaddr *)&local,sizeof local)<0) goto done;
    if (connected) {
        *reason="endpoint";
        struct sockaddr_in remote={.sin_family=AF_INET,.sin_port=htons(endpoint.port)};
        memcpy(&remote.sin_addr,endpoint.ipv4,4);
        if (connect(fd,(const struct sockaddr *)&remote,sizeof remote)<0) goto done;
    }
    *reason="socket_name";
    socklen_t len=sizeof local;
    if (getsockname(fd,(struct sockaddr *)&local,&len)<0 || len!=sizeof local || local.sin_family!=AF_INET || !local.sin_port) goto done;
    *port=ntohs(local.sin_port);
    if ((listen_port && *port!=listen_port) || (!listen_port && previous>=0 && *port==previous_port)) goto done;
    *out=fd; status=NC_OK;
done:
    if (status!=NC_OK) { int saved=errno; close(fd); errno=saved; }
    return status;
}
static nc_status udp_new(nc_linux *io,nc_linux_tunnel *t,int *out,uint16_t *port,nc_udp_gro *gro,nc_udp_setup *setup) {
    const char *reason;
    nc_status status=udp_socket_new(t->listen_port,t->udp_endpoint,t->udp_connect,!t->udp_syscall_cheap,
                          io->tun_writer_gso_drop_ms!=0,
                          t->udp,t->bound_port,out,port,gro,setup,&reason);
    if (status!=NC_OK && !strcmp(reason,"SO_RXQ_OVFL")) {
        int saved=errno;
        fprintf(stderr,"error field=SO_RXQ_OVFL reason=tun_writer_gso_drop_ms_unavailable errno=%d\n",saved);
        errno=saved;
    }
    return status;
}
nc_status nc_udp_check_open(const nc_settings *s,int *out,const char **reason) {
    if (!out || !reason) return NC_INVALID;
    *out=-1; *reason="endpoint";
    if (!s || !s->endpoint.port || !ipv4_nonzero(s->endpoint.ipv4)) return NC_INVALID;
    uint16_t port; nc_udp_gro gro; nc_udp_setup setup;
    return udp_socket_new(s->listen_port,s->endpoint,true,false,false,-1,0,
                          out,&port,&gro,&setup,reason);
}
static nc_status create_route(nc_linux *io,nc_owned_route route) {
    if (io->owned_count>=sizeof io->routes/sizeof io->routes[0]) return NC_INVALID;
    nc_status status=nc_nl_route(io,&route,true);
    if (status==NC_OK) io->routes[io->owned_count++]=route;
    return status;
}
static bool rps_interface_name(const char *name) {
    size_t len=strnlen(name,IFNAMSIZ);
    if (len==IFNAMSIZ) { errno=ENAMETOOLONG; return false; }
    if (!len || !strcmp(name,".") || !strcmp(name,"..") || strchr(name,'/')) {
        errno=EINVAL; return false;
    }
    return true;
}
static bool rps_udp_interface(const char *tun,char name[IFNAMSIZ]) {
    DIR *dir=opendir("/sys/class/net");
    if (!dir) return false;
    unsigned count=0; int error=0;
    for (;;) {
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { error=errno; break; }
        const char *candidate=entry->d_name;
        if (strnlen(candidate,IFNAMSIZ)==IFNAMSIZ) { error=ENAMETOOLONG; break; }
        if (!strcmp(candidate,".") || !strcmp(candidate,"..") ||
            !strcmp(candidate,"lo") || !strcmp(candidate,tun)) continue;
        if (!rps_interface_name(candidate)) { error=errno; break; }
        if (++count>1) { error=ENOTUNIQ; break; }
        memcpy(name,candidate,strlen(candidate)+1);
    }
    if (closedir(dir)<0 && !error) error=errno;
    if (!error && !count) error=ENODEV;
    if (error) { errno=error; return false; }
    return true;
}
static bool rps_parse_readback(const char *text,size_t len,uint32_t *out) {
    if (len && text[len-1]=='\n') --len;
    uint32_t mask=0; unsigned group=0; bool comma=false;
    for (size_t i=0;i<len;++i) {
        unsigned char ch=(unsigned char)text[i];
        if (ch==',') {
            if (!group || (comma && group!=8)) return false;
            comma=true; group=0; continue;
        }
        unsigned digit=ch>='0' && ch<='9' ? (unsigned)(ch-'0') : ch>='a' && ch<='f' ? ch-'a'+10u :
                       ch>='A' && ch<='F' ? ch-'A'+10u : 16u;
        if (digit>15 || ++group>8 || mask>(UINT32_MAX-digit)/16u) return false;
        mask=mask*16u+digit;
    }
    if (!group || (comma && group!=8)) return false;
    *out=mask; return true;
}
static bool rps_set(const char *name,uint32_t requested,uint32_t *actual,const char **stage,
                    const char *set_stage,const char *read_stage) {
    *stage=set_stage;
    if (!rps_interface_name(name)) return false;
    char path[sizeof "/sys/class/net//queues/rx-0/rps_cpus"+IFNAMSIZ];
    int length=snprintf(path,sizeof path,"/sys/class/net/%s/queues/rx-0/rps_cpus",name);
    if (length<0 || (size_t)length>=sizeof path) { errno=ENAMETOOLONG; return false; }
    char value[10];
    int size=snprintf(value,sizeof value,"%" PRIx32 "\n",requested);
    if (size<1 || (size_t)size>=sizeof value) { errno=EOVERFLOW; return false; }
    int fd=open(path,O_WRONLY|O_CLOEXEC);
    if (fd<0) return false;
    ssize_t written=write(fd,value,(size_t)size);
    int error=written<0 ? errno : written!=size ? EIO : 0;
    if (close(fd)<0 && !error) error=errno;
    if (error) { errno=error; return false; }
    *stage=read_stage;
    fd=open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) return false;
    char readback[4097]; size_t used=0;
    while (used<sizeof readback) {
        ssize_t n=read(fd,readback+used,sizeof readback-used);
        if (n<0) { error=errno; break; }
        if (!n) break;
        used+=(size_t)n;
    }
    if (!error && used==sizeof readback) error=EOVERFLOW;
    if (close(fd)<0 && !error) error=errno;
    uint32_t mask=0;
    if (!error && (!rps_parse_readback(readback,used,&mask) || mask!=requested)) error=EPROTO;
    if (error) { errno=error; return false; }
    *actual=mask; return true;
}
#ifdef NC_STARTUP_TRACE
void nc_startup_trace_attach_linux(nc_linux *io,nc_startup_trace *trace) {
    if(io){io->startup_trace=trace;nc_startup_trace_event(trace,NC_STARTUP_ROUTES_READY,NC_OK,0);}
}
#endif
static void tun_packet_failure(nc_linux *io,const char *stage,int error) {
    io->tun_packet_stage=stage;
    nc_tun_packet_path_disable(&io->tun_packet);
    if (!io->tun_packet_failure_reported) {
        fprintf(stderr,"io_diag tun_packet_path_ready=0 tun_packet_path_stage=%s tun_packet_path_errno=%d\n",
            stage,error ? error : EIO);
        io->tun_packet_failure_reported=true;
    }
}
_Static_assert(NC_RX_DECRYPT_SWAP_HEADROOM==NC_TUN_WRITER_SWAP_HEADROOM,
    "rx_decrypt and tun_writer swap headroom must match");
static void tun_packet_secondary_open(nc_linux *io) {
    if (!io->tun_writer2 || !io->tun_packet_path || io->tun_packet_failure_reported ||
        !io->rx_decrypt_zero_copy) return;
    int proto=io->tun_packet_nohook ? 0 : htons(ETH_P_IP);
    int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,proto);
    if (fd<0) return;
    struct sockaddr_ll addr={.sll_family=AF_PACKET,.sll_protocol=(uint16_t)proto,
        .sll_ifindex=(int)io->gateway4_index};
    if (bind(fd,(const struct sockaddr *)&addr,sizeof addr)<0) { (void)close(fd); return; }
#ifdef PACKET_QDISC_BYPASS
    int one=1;
    (void)setsockopt(fd,SOL_PACKET,PACKET_QDISC_BYPASS,&one,sizeof one);
#endif
    io->tun_packet.secondary_packet_fd=fd;
}
static int udp_rx_enable_mmsg_swap(nc_linux_tunnel *t,size_t swap_cap) {
    if (!t || !t->udp_syscall_mmsg || t->udp_rx_reader!=NC_UDP_RX_INLINE ||
        t->udp_rx_layout==NC_UDP_RX_SPLIT2K || !swap_cap || t->udp_rx_mmsg_stride!=swap_cap)
        return 0;
    size_t alloc_size=NC_TUN_WRITER_SWAP_HEADROOM+swap_cap;
    uint8_t **bufs=calloc(NC_LINUX_RX_RECORDS,sizeof *bufs);
    if (!bufs) return -1;
    for (unsigned i=0;i<NC_LINUX_RX_RECORDS;++i) {
        bufs[i]=calloc(1,alloc_size);
        if (!bufs[i]) {
            for (unsigned j=0;j<i;++j) free(bufs[j]);
            free(bufs);
            return -1;
        }
        t->udp_rx.vectors[i].iov_base=bufs[i]+NC_TUN_WRITER_SWAP_HEADROOM;
        t->udp_rx.vectors[i].iov_len=swap_cap;
    }
    t->udp_rx.mmsg_bufs=bufs;
    t->udp_rx.mmsg_buf_alloc=alloc_size;
    return 0;
}
static void udp_rx_free_mmsg_swap(nc_linux_tunnel *t) {
    if (!t || !t->udp_rx.mmsg_bufs) return;
    for (unsigned i=0;i<NC_LINUX_RX_RECORDS;++i) {
        if (t->udp_rx.mmsg_bufs[i]) {
            nc_wipe(t->udp_rx.mmsg_bufs[i],t->udp_rx.mmsg_buf_alloc);
            free(t->udp_rx.mmsg_bufs[i]);
        }
    }
    free(t->udp_rx.mmsg_bufs);
    t->udp_rx.mmsg_bufs=NULL;
    t->udp_rx.mmsg_buf_alloc=0;
}
/* Cold, opt-in capability discovery. Active ethtool feature names avoid kernel
 * private NETIF_F_* bit numbers, which are not a stable userspace ABI. The
 * second socket deliberately keeps qdisc: direct xmit cannot segment GSO. */
static void tun_packet_gso_open(nc_linux *io) {
    if (!io->tun_writer_gso_tcp) return;
    nc_tun_packet_path *path=&io->tun_packet;
    const char *stage="packet_path";unsigned features=0;int error=0,fd=-1;
    struct ethtool_sset_info *info=NULL;
    struct ethtool_gstrings *names=NULL;
    struct ethtool_gfeatures *bits=NULL;
    if (!io->tun_packet_path || io->tun_packet_failure_reported) {error=EOPNOTSUPP;goto done;}
    stage=io->tun_packet_nohook ? "nohook_socket" : "socket";
    fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,io->tun_packet_nohook ? 0 : htons(ETH_P_IP));
    if (fd<0) goto failed;
    stage="ifname";
    struct ifreq ifr={0};ifr.ifr_ifindex=(int)io->gateway4_index;
    if (ioctl(fd,SIOCGIFNAME,&ifr)<0) goto failed;
    stage="sset_info";
    info=calloc(1,sizeof *info+sizeof(uint32_t));
    if (!info) {errno=ENOMEM;goto failed;}
    info->cmd=ETHTOOL_GSSET_INFO;info->sset_mask=UINT64_C(1)<<ETH_SS_FEATURES;
    ifr.ifr_data=(void *)info;
    if (ioctl(fd,SIOCETHTOOL,&ifr)<0) goto failed;
    unsigned count=info->data[0];
    if (!(info->sset_mask&(UINT64_C(1)<<ETH_SS_FEATURES)) || !count || count>8192) {
        errno=EOPNOTSUPP;goto failed;
    }
    unsigned blocks=(count+31)/32;
    stage="strings";
    names=calloc(1,sizeof *names+(size_t)count*ETH_GSTRING_LEN);
    bits=calloc(1,sizeof *bits+(size_t)blocks*sizeof bits->features[0]);
    if (!names || !bits) {errno=ENOMEM;goto failed;}
    names->cmd=ETHTOOL_GSTRINGS;names->string_set=ETH_SS_FEATURES;names->len=count;
    ifr.ifr_data=(void *)names;
    if (ioctl(fd,SIOCETHTOOL,&ifr)<0) goto failed;
    if (names->len!=count) {errno=EPROTO;goto failed;}
    stage="features";bits->cmd=ETHTOOL_GFEATURES;bits->size=blocks;
    ifr.ifr_data=(void *)bits;
    if (ioctl(fd,SIOCETHTOOL,&ifr)<0) goto failed;
    if (bits->size!=blocks) {errno=EPROTO;goto failed;}
    for (unsigned i=0;i<count;++i) {
        if (!(bits->features[i/32].active&(UINT32_C(1)<<(i%32)))) continue;
        const char *name=(const char *)names->data+(size_t)i*ETH_GSTRING_LEN;
        if (!strncmp(name,"tx-tcp-segmentation",ETH_GSTRING_LEN)) features|=1;
        if (!strncmp(name,"tx-scatter-gather",ETH_GSTRING_LEN)) features|=2;
        if (!strncmp(name,"tx-checksum-ipv4",ETH_GSTRING_LEN) ||
            !strncmp(name,"tx-checksum-ip-generic",ETH_GSTRING_LEN)) features|=4;
    }
    stage="requirements";
    if (features!=7) {errno=EOPNOTSUPP;goto failed;}
    stage="vnet_hdr";int enabled=1;
    if (setsockopt(fd,SOL_PACKET,PACKET_VNET_HDR,&enabled,sizeof enabled)<0) goto failed;
    stage="vnet_readback";enabled=0;socklen_t len=sizeof enabled;
    if (getsockopt(fd,SOL_PACKET,PACKET_VNET_HDR,&enabled,&len)<0) goto failed;
    if (len!=sizeof enabled || enabled!=1) {errno=EPROTO;goto failed;}
    stage=io->tun_packet_nohook ? "nohook_bind" : "bind";
    struct sockaddr_ll address={.sll_family=AF_PACKET,.sll_protocol=io->tun_packet_nohook ? 0 : htons(ETH_P_IP),
        .sll_ifindex=(int)io->gateway4_index};
    if (bind(fd,(struct sockaddr *)&address,sizeof address)<0) goto failed;
    path->gso_fd=fd;fd=-1;stage="ready";
    goto done;
failed:
    error=errno;
done:
    free(bits);free(names);free(info);
    if (fd>=0) (void)close(fd);
    if (error) atomic_store_explicit(&path->gso_disabled,1,memory_order_relaxed);
    fprintf(stderr,"io_diag tun_gso_ready=%u tun_gso_stage=%s tun_gso_errno=%d tun_gso_features=%u\n",
        (unsigned)(path->gso_fd>=0),stage,error,features);
}
#ifndef PACKET_HDRLEN
#define PACKET_HDRLEN 21
#endif
static ssize_t tun_tx_ring_send(const nc_tun_tx_ring *r) {
    if (!r->nohook) return send(r->fd,NULL,0,MSG_DONTWAIT);
    struct sockaddr_ll dst={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_IP),
        .sll_ifindex=(int)r->ifindex};
    return sendto(r->fd,NULL,0,MSG_DONTWAIT,(const struct sockaddr *)&dst,sizeof dst);
}
static void tun_tx_ring_close_one(nc_tun_tx_ring *r,nc_status *result) {
    if (!r) return;
    if (r->base) {
        if (r->fd>=0) (void)tun_tx_ring_send(r);
        nc_wipe(r->base,r->map_len);
        if (munmap(r->base,r->map_len)<0 && result) {
            fprintf(stderr,"warning field=TUN_tx_ring_munmap line=0 code=SYS errno=%d\n",errno);
            *result=NC_SYS;
        }
        r->base=NULL;r->map_len=0;
    }
    if (r->fd>=0) {
        if (close(r->fd)<0 && result) {
            fprintf(stderr,"warning field=TUN_tx_ring_close line=0 code=SYS errno=%d\n",errno);
            *result=NC_SYS;
        }
        r->fd=-1;
    }
    r->ready=false;
}
static bool tun_tx_ring_open_one(nc_tun_tx_ring *r,unsigned ifindex,bool nohook,
        size_t mtu,unsigned block_size,unsigned block_nr,const char **stage,unsigned *hdrlen_out) {
    nc_tun_tx_ring_init(r);
    *stage=nohook ? "nohook_socket" : "socket";
    int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,nohook ? 0 : htons(ETH_P_IP));
    if (fd<0) return false;
    *stage="version";int ver=TPACKET_V2;
    if (setsockopt(fd,SOL_PACKET,PACKET_VERSION,&ver,sizeof ver)<0) goto failed;
    /* Query running kernel sizeof(struct tpacket2_hdr): custom kernels such as
     * RouterOS 7.25.1 extend tpacket2_hdr to 36B (TPACKET_ALIGN -> 48B). */
    unsigned hdrlen=(unsigned)sizeof(struct tpacket2_hdr);
    {
        int q=TPACKET_V2;socklen_t qlen=sizeof q;int saved=errno;
        if (getsockopt(fd,SOL_PACKET,PACKET_HDRLEN,&q,&qlen)==0 && qlen==sizeof q &&
            q>=(int)sizeof(struct tpacket2_hdr) && q<=256)
            hdrlen=(unsigned)q;
        errno=saved;
    }
    if (hdrlen_out) *hdrlen_out=hdrlen;
    unsigned data_off=(unsigned)TPACKET_ALIGN((size_t)hdrlen);
    size_t need=(size_t)data_off+14u+mtu;
    unsigned frame_size=need<=2048u ? 2048u : need<=4096u ? 4096u : 0u;
    if (!frame_size) {*stage="mtu";errno=EMSGSIZE;goto failed;}
    unsigned frame_nr=(block_size/frame_size)*block_nr;
    *stage="tx_ring";
    struct tpacket_req req={.tp_block_size=block_size,.tp_block_nr=block_nr,
        .tp_frame_size=frame_size,.tp_frame_nr=frame_nr};
    if (setsockopt(fd,SOL_PACKET,PACKET_TX_RING,&req,sizeof req)<0) goto failed;
#ifdef PACKET_QDISC_BYPASS
    { int one=1,saved=errno; (void)setsockopt(fd,SOL_PACKET,PACKET_QDISC_BYPASS,&one,sizeof one); errno=saved; }
#endif
    *stage=nohook ? "nohook_bind" : "bind";
    struct sockaddr_ll address={.sll_family=AF_PACKET,.sll_protocol=nohook ? 0 : htons(ETH_P_IP),
        .sll_ifindex=(int)ifindex};
    if (bind(fd,(struct sockaddr *)&address,sizeof address)<0) goto failed;
    *stage="mmap";size_t map_len=(size_t)block_size*block_nr;
    void *base=mmap(NULL,map_len,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if (base==MAP_FAILED) goto failed;
    r->fd=fd;r->base=(uint8_t *)base;r->map_len=map_len;
    r->frame_size=frame_size;r->frame_nr=frame_nr;r->cursor=0;r->data_off=data_off;
    r->ifindex=ifindex;r->nohook=nohook;
    r->ready=true;
    return true;
failed:;
    int saved=errno;
    close(fd);
    errno=saved;
    return false;
}
static void tun_packet_tx_ring_open(nc_linux *io) {
    if (!io->tun_writer_tx_ring) return;
    const char *stage="packet_path";int error=0;unsigned opened=0,hdrlen=0;
    if (!io->tun_packet_path || io->tun_packet_failure_reported) {error=EOPNOTSUPP;goto done;}
    unsigned block_size=65536u,writer_blocks=4u,owner_blocks=2u;
    if (!tun_tx_ring_open_one(&io->tun_tx_ring[0],io->gateway4_index,io->tun_packet_nohook,
            io->mtu,block_size,writer_blocks,&stage,&hdrlen)) {error=errno;goto failed;}
    ++opened;
    if (nc_tun_writer_set_tx_ring(io->tun_writer,&io->tun_tx_ring[0])<0) {
        stage="attach";error=errno;goto failed;
    }
    if (io->tun_writer2) {
        if (!tun_tx_ring_open_one(&io->tun_tx_ring[1],io->gateway4_index,io->tun_packet_nohook,
                io->mtu,block_size,writer_blocks,&stage,NULL)) {error=errno;goto failed;}
        ++opened;
        if (nc_tun_writer_set_tx_ring(io->tun_writer2,&io->tun_tx_ring[1])<0) {
            stage="attach2";error=errno;goto failed;
        }
    }
    if (tun_tx_ring_open_one(&io->tun_tx_ring_owner,io->gateway4_index,io->tun_packet_nohook,
            io->mtu,block_size,owner_blocks,&stage,NULL)) ++opened;
    stage="ready";
    goto done;
failed:
    tun_tx_ring_close_one(&io->tun_tx_ring[0],NULL);
    tun_tx_ring_close_one(&io->tun_tx_ring[1],NULL);
    tun_tx_ring_close_one(&io->tun_tx_ring_owner,NULL);
    opened=0;
done:
    fprintf(stderr,"io_diag tun_tx_ring_ready=%u tun_tx_ring_stage=%s tun_tx_ring_errno=%d tun_tx_ring_rings=%u tun_tx_ring_hdrlen=%u tun_tx_ring_data_off=%u\n",
        (unsigned)(io->tun_tx_ring[0].ready),stage,error,opened,hdrlen,io->tun_tx_ring[0].data_off);
}
/* TPACKET_V2 ownership is transferred with acquire/release operations on the
 * 32-bit status word. The engine borrows const wire input synchronously and
 * copies decoded headers/plaintext into its own storage; no mmap pointer is
 * retained after nc_engine_receive returns. */
#define NC_RX_RING_FRAME 2048u
static struct tpacket2_hdr *udp_ring_header(nc_linux_tunnel *t,unsigned index) {
    return (struct tpacket2_hdr *)((uint8_t *)t->udp_rx_ring.memory+(size_t)index*NC_RX_RING_FRAME);
}
static bool udp_ring_available(nc_linux_tunnel *t) {
    return t->udp_rx_ring.ready &&
        (__atomic_load_n(&udp_ring_header(t,t->udp_rx_ring.next)->tp_status,__ATOMIC_ACQUIRE)&TP_STATUS_USER);
}
static void udp_ring_return(nc_linux_tunnel *t) {
    struct tpacket2_hdr *h=udp_ring_header(t,t->udp_rx_ring.next);
    __atomic_store_n(&h->tp_status,TP_STATUS_KERNEL,__ATOMIC_RELEASE);
    t->udp_rx_ring.next=(t->udp_rx_ring.next+1)&(t->udp_rx_ring.frames-1);
}
static void udp_ring_drain(nc_linux_tunnel *t) {
    for (unsigned i=0;i<t->udp_rx_ring.frames;++i) {
        struct tpacket2_hdr *h=udp_ring_header(t,t->udp_rx_ring.next);
        if (!(__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE)&TP_STATUS_USER)) break;
        udp_ring_return(t);
    }
}
static bool udp_ring_statistics(nc_linux_tunnel *t) {
    if (t->udp_rx_ring.fd<0 || !t->udp_rx_ring.configured) return true;
    struct tpacket_stats stats={0}; socklen_t length=sizeof stats;
    if (getsockopt(t->udp_rx_ring.fd,SOL_PACKET,PACKET_STATISTICS,&stats,&length)<0) return false;
    if (length!=sizeof stats) {errno=EPROTO;return false;}
    nc_counter_add(&t->udp_rx_ring.drops,stats.tp_drops); return true;
}
static bool udp_ring_restore_udp(nc_linux_tunnel *t) {
    if (!t->udp_rx_ring.udp_filter) return true;
    int unused=0;
    int result;
    do result=setsockopt(t->udp,SOL_SOCKET,SO_DETACH_FILTER,&unused,sizeof unused);
    while (result<0 && errno==EINTR);
    if (result<0) {
        /* Replacing a filter is also safe when a sandbox forbids detaching.
         * Never claim fallback while a drop filter still blocks all reads. */
        struct sock_filter accept[]={BPF_STMT(BPF_RET|BPF_K,UINT32_MAX)};
        struct sock_fprog program={.len=1,.filter=accept};
        do result=setsockopt(t->udp,SOL_SOCKET,SO_ATTACH_FILTER,&program,sizeof program);
        while (result<0 && errno==EINTR);
        if (result<0) return false;
    }
    t->udp_rx_ring.udp_filter=false; return true;
}
static void udp_ring_destroy(nc_linux_tunnel *t) {
    if (!t->udp_rx_ring.requested) return;
    if (t->udp_rx.lease.owner && t->udp_rx.lease.ring) {
        udp_ring_return(t); t->udp_rx.lease=(nc_udp_lease){0};
    }
    if (t->udp_rx_ring.memory) {
        munmap(t->udp_rx_ring.memory,t->udp_rx_ring.map_len);
        t->udp_rx_ring.memory=NULL; t->udp_rx_ring.map_len=0;
    }
    if (t->udp_rx_ring.fd>=0) close(t->udp_rx_ring.fd);
    if (t->udp_rx_ring.monitor>=0) close(t->udp_rx_ring.monitor);
    t->udp_rx_ring.fd=t->udp_rx_ring.monitor=-1;
    t->udp_rx_ring.ready=t->udp_rx_ring.configured=false;
}
void nc_udp_rx_ring_fail(nc_linux_tunnel *t,const char *stage,int error) {
    if (!t || !t->udp_rx_ring.requested || t->udp_rx_ring.reported) return;
    t->udp_rx.drained=t->udp_rx.eagain=false;
    int failure=error ? error : EPROTO;
    (void)udp_ring_statistics(t);
    if (!udp_ring_restore_udp(t)) {
        stage="udp_restore";failure=errno;
        t->udp_rx_ring.fatal=true;
        t->udp_rx.terminal=NC_SYS;t->udp_rx.terminal_errno=failure;
    }
    t->udp_rx_ring.stage=stage;t->udp_rx_ring.error=failure;
    udp_ring_destroy(t);
    t->udp_rx_ring.reported=true;
    fprintf(stderr,"io_diag udp_rx_ring_ready=0 udp_rx_ring_stage=%s udp_rx_ring_errno=%d\n",stage,failure);
    errno=failure;
}
static uint16_t udp_ring_be16(const uint8_t *p) {return (uint16_t)((unsigned)p[0]*256u+p[1]);}
static uint32_t udp_ring_be32(const uint8_t *p) {
    return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}
static uint32_t udp_ring_checksum(const uint8_t *p,size_t length,uint32_t sum) {
    while (length>=2) {sum+=udp_ring_be16(p);p+=2;length-=2;}
    if (length) sum+=(unsigned)*p<<8;
    while (sum>>16) sum=(sum&0xffffu)+(sum>>16);
    return sum;
}
static bool udp_ring_parse(nc_linux_tunnel *t,struct tpacket2_hdr *h,uint32_t status,nc_span *wire,size_t *offset) {
    size_t mac=h->tp_mac,network=h->tp_net,length=h->tp_snaplen;
    if (mac<TPACKET2_HDRLEN || mac>NC_RX_RING_FRAME || network!=mac+ETH_HLEN ||
        length!=h->tp_len || length<ETH_HLEN+28 || length>NC_RX_RING_FRAME-mac) return false;
    const uint8_t *frame=(const uint8_t *)h+mac,*ip=frame+ETH_HLEN;
    if (udp_ring_be16(frame+12)!=ETH_P_IP || ip[0]!=0x45 || ip[9]!=IPPROTO_UDP ||
        (udp_ring_be16(ip+6)&0xbfffu) || memcmp(ip+12,t->udp_endpoint.ipv4,4) ||
        memcmp(ip+16,t->udp_rx_ring.local,4)) return false;
    size_t total=udp_ring_be16(ip+2);
    if (total<28 || total>length-ETH_HLEN || udp_ring_checksum(ip,20,0)!=0xffffu) return false;
    const uint8_t *udp=ip+20;size_t bytes=udp_ring_be16(udp+4);
    if (bytes<8 || bytes!=total-20 || udp_ring_be16(udp)!=t->udp_endpoint.port ||
        udp_ring_be16(udp+2)!=t->bound_port) return false;
    /* AF_PACKET precedes UDP's normal checksum validation. IPv4 permits zero
     * UDP checksums; otherwise trust a kernel-validated checksum or verify it. */
    if (udp_ring_be16(udp+6) && !(status&TP_STATUS_CSUM_VALID)) {
        uint32_t sum=udp_ring_checksum(ip+12,8,IPPROTO_UDP+(uint32_t)bytes);
        if (udp_ring_checksum(udp,bytes,sum)!=0xffffu) return false;
    }
    *offset=network+28;*wire=(nc_span){(const uint8_t *)h+*offset,bytes-8};return true;
}
static nc_status udp_ring_borrow(nc_linux_tunnel *t,nc_span *wire,nc_endpoint *from,nc_udp_lease *lease) {
    *wire=(nc_span){0};*lease=(nc_udp_lease){0};
    if (t->udp_rx.lease.owner) return NC_INVALID;
    if (t->udp_rx.serial==UINT64_MAX) {errno=EOVERFLOW;return NC_SYS;}
    if (!udp_ring_available(t)) return NC_AGAIN;
    struct tpacket2_hdr *h=udp_ring_header(t,t->udp_rx_ring.next);
    uint32_t status=__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);size_t offset=0;
    if (status&TP_STATUS_LOSING) nc_counter_add(&t->udp_rx_ring.losing,1);
    if (!udp_ring_parse(t,h,status,wire,&offset)) {
        nc_counter_add(&t->udp_rx_ring.rejects,1);udp_ring_return(t);
        nc_udp_rx_ring_fail(t,"frame",EPROTO);return t->udp_rx_ring.fatal ? NC_SYS : NC_AGAIN;
    }
    *from=t->udp_endpoint;
    *lease=(nc_udp_lease){.owner=t,.generation=t->generation,.serial=++t->udp_rx.serial,
        .record=t->udp_rx_ring.next,.offset=offset,.len=wire->len,.ring=true};
    t->udp_rx.lease=*lease;
    nc_counter_add(&t->udp_rx_messages,1);return NC_OK;
}
static nc_status udp_ring_release(nc_linux_tunnel *t,const nc_udp_lease *lease) {
    const nc_udp_lease *active=&t->udp_rx.lease;
    if (!t->udp_rx_ring.ready || !lease->ring || lease->owner!=t || !lease->serial ||
        active->owner!=t || !active->ring || lease->generation!=t->generation ||
        lease->generation!=active->generation || lease->serial!=active->serial ||
        lease->record!=active->record || lease->record!=t->udp_rx_ring.next ||
        lease->offset!=active->offset || lease->len!=active->len) return NC_INVALID;
    udp_ring_return(t);t->udp_rx.lease=(nc_udp_lease){0};return NC_OK;
}
static void udp_ring_open(nc_linux *io,nc_linux_tunnel *t) {
    if (!t->udp_rx_ring.requested) return;
    /* Subscribe before taking any local endpoint/interface assumptions.
     * Events racing the rest of setup are consumed before ready is returned. */
    const char *stage="monitor_socket";
    t->udp_rx_ring.monitor=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if (t->udp_rx_ring.monitor<0) goto failed;
    struct sockaddr_nl monitor={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK|RTMGRP_IPV4_IFADDR|RTMGRP_IPV4_ROUTE};
    stage="monitor_bind";
    if (bind(t->udp_rx_ring.monitor,(struct sockaddr *)&monitor,sizeof monitor)<0) goto failed;
    stage="local";struct sockaddr_in local={0};socklen_t length=sizeof local;
    if (getsockname(t->udp,(struct sockaddr *)&local,&length)<0) goto failed;
    if (length!=sizeof local || local.sin_family!=AF_INET || ntohs(local.sin_port)!=t->bound_port ||
        !local.sin_addr.s_addr || !io->gateway4_index || io->gateway4_index>INT_MAX) {errno=EPROTO;goto failed;}
    memcpy(t->udp_rx_ring.local,&local.sin_addr,4);
    stage="socket";
    t->udp_rx_ring.fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,htons(ETH_P_IP));
    if (t->udp_rx_ring.fd<0) goto failed;
    /* Every accepted comparison skips its rejecting RET. Offsets refer to
     * untagged Ethernet and IPv4 without options. Check local IP as well as port. */
    struct sock_filter filter[]={
        BPF_STMT(BPF_LD|BPF_H|BPF_ABS,12), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,ETH_P_IP,1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_B|BPF_ABS,14), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0x45,1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_B|BPF_ABS,23), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,IPPROTO_UDP,1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_H|BPF_ABS,20), BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0xbfff,0,1), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,26), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,udp_ring_be32(t->udp_endpoint.ipv4),1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,30), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,udp_ring_be32(t->udp_rx_ring.local),1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_H|BPF_ABS,34), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,t->udp_endpoint.port,1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_LD|BPF_H|BPF_ABS,36), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,t->bound_port,1,0), BPF_STMT(BPF_RET|BPF_K,0),
        BPF_STMT(BPF_RET|BPF_K,UINT32_MAX)};
    struct sock_fprog program={.len=(unsigned short)(sizeof filter/sizeof filter[0]),.filter=filter};
    stage="filter";
    if (setsockopt(t->udp_rx_ring.fd,SOL_SOCKET,SO_ATTACH_FILTER,&program,sizeof program)<0) goto failed;
    stage="version";int version=TPACKET_V2;
    if (setsockopt(t->udp_rx_ring.fd,SOL_PACKET,PACKET_VERSION,&version,sizeof version)<0) goto failed;
    stage="geometry";long page=sysconf(_SC_PAGESIZE);
    if (page<0) goto failed;
    size_t bytes=(size_t)t->udp_rx_ring.frames*NC_RX_RING_FRAME;
    if (page<(long)NC_RX_RING_FRAME || (unsigned long)page>UINT_MAX || page%(long)NC_RX_RING_FRAME || bytes%(size_t)page) {errno=EINVAL;goto failed;}
    struct tpacket_req request={.tp_block_size=(unsigned)page,.tp_block_nr=(unsigned)(bytes/(size_t)page),
        .tp_frame_size=NC_RX_RING_FRAME,.tp_frame_nr=t->udp_rx_ring.frames};
    stage="ring";
    if (setsockopt(t->udp_rx_ring.fd,SOL_PACKET,PACKET_RX_RING,&request,sizeof request)<0) goto failed;
    t->udp_rx_ring.configured=true;
    stage="mmap";
    void *mapping=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_SHARED,t->udp_rx_ring.fd,0);
    if (mapping==MAP_FAILED) goto failed;
    t->udp_rx_ring.memory=mapping;t->udp_rx_ring.map_len=bytes;
    struct sockaddr_ll packet={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_IP),.sll_ifindex=(int)io->gateway4_index};
    stage="bind";
    if (bind(t->udp_rx_ring.fd,(struct sockaddr *)&packet,sizeof packet)<0) goto failed;
    /* Filter precedes both RX_RING and bind. Discard all setup-window frames
     * before publishing the new source of ciphertext. */
    udp_ring_drain(t);
    struct sock_filter drop[]={BPF_STMT(BPF_RET|BPF_K,0)};
    program=(struct sock_fprog){.len=1,.filter=drop};stage="udp_filter";
    if (setsockopt(t->udp,SOL_SOCKET,SO_ATTACH_FILTER,&program,sizeof program)<0) goto failed;
    t->udp_rx_ring.udp_filter=true;
    /* Attaching a filter leaves already queued UDP datagrams intact. Drop
     * that finite old queue, then the overlapping ring prefix, to prevent any
     * datagram being presented through both receive paths. */
    stage="udp_drain";
    for (unsigned i=0;;++i) {
        if (i==65536) {errno=EOVERFLOW;goto failed;}
        ssize_t count=read(t->udp,t->rx,sizeof t->rx);
        if (count>=0) continue;
        if (errno==EINTR || errno==ECONNREFUSED || errno==EHOSTUNREACH || errno==ENETUNREACH) continue;
        if (errno!=EAGAIN && errno!=EWOULDBLOCK) goto failed;
        break;
    }
    udp_ring_drain(t);
    t->udp_rx_ring.ready=true;t->udp_rx_ring.stage="ready";
    nc_udp_rx_ring_check(io,t,POLLIN); /* Nonblocking: reject queued setup changes. */
    return;
failed:
    nc_udp_rx_ring_fail(t,stage,errno);
}
int nc_udp_rx_ring_poll_fd(nc_linux_tunnel *t) {return t->udp_rx_ring.ready ? t->udp_rx_ring.fd : t->udp;}
int nc_udp_rx_ring_monitor_fd(nc_linux_tunnel *t) {return t->udp_rx_ring.ready ? t->udp_rx_ring.monitor : -1;}
void nc_udp_rx_ring_polled(nc_linux_tunnel *t) {if (t->udp_rx_ring.ready) nc_counter_add(&t->udp_rx_ring.polls,1);}
void nc_udp_rx_ring_check(nc_linux *io,nc_linux_tunnel *t,short events) {
    if (!t->udp_rx_ring.ready || !events) return;
    if (events&(POLLERR|POLLHUP|POLLNVAL)) {nc_udp_rx_ring_fail(t,"monitor",EIO);return;}
    if (!(events&POLLIN)) return;
    /* A bounded multicast drain. Any lost/malformed observation revokes the
     * cached local endpoint and interface assumptions. */
    for (unsigned calls=0;calls<64;++calls) {
        union {struct nlmsghdr align;uint8_t data[8192];} buffer;
        struct sockaddr_nl from={0};struct iovec vector={buffer.data,sizeof buffer.data};
        struct msghdr message={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&vector,.msg_iovlen=1};
        ssize_t count=recvmsg(t->udp_rx_ring.monitor,&message,MSG_DONTWAIT);
        if (count<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return;
        if (count<0 && errno==EINTR) continue;
        if (count<=0 || (size_t)count>sizeof buffer || (message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) ||
            message.msg_namelen!=sizeof from || from.nl_family!=AF_NETLINK || from.nl_pid) {
            nc_udp_rx_ring_fail(t,"monitor",count<0 ? errno : EPROTO);return;
        }
        size_t offset=0;
        while (offset<(size_t)count) {
            size_t left=(size_t)count-offset;
            struct nlmsghdr header;
            if (left<sizeof header) {nc_udp_rx_ring_fail(t,"monitor",EPROTO);return;}
            memcpy(&header,buffer.data+offset,sizeof header);
            if (header.nlmsg_len<sizeof header || header.nlmsg_len>left || NLMSG_ALIGN(header.nlmsg_len)>left) {
                nc_udp_rx_ring_fail(t,"monitor",EPROTO);return;
            }
            const uint8_t *body=buffer.data+offset+NLMSG_HDRLEN;bool changed=false;
            size_t payload=header.nlmsg_len-NLMSG_HDRLEN;
            if (header.nlmsg_type==RTM_NEWLINK || header.nlmsg_type==RTM_DELLINK) {
                struct ifinfomsg info;
                if (payload<sizeof info) {nc_udp_rx_ring_fail(t,"monitor",EPROTO);return;}
                memcpy(&info,body,sizeof info);changed=info.ifi_index==(int)io->gateway4_index;
            } else if (header.nlmsg_type==RTM_NEWADDR || header.nlmsg_type==RTM_DELADDR) {
                struct ifaddrmsg info;
                if (payload<sizeof info) {nc_udp_rx_ring_fail(t,"monitor",EPROTO);return;}
                memcpy(&info,body,sizeof info);changed=info.ifa_family==AF_INET && info.ifa_index==io->gateway4_index;
            } else if (header.nlmsg_type==RTM_NEWROUTE || header.nlmsg_type==RTM_DELROUTE) {
                struct rtmsg info;
                if (payload<sizeof info) {nc_udp_rx_ring_fail(t,"monitor",EPROTO);return;}
                memcpy(&info,body,sizeof info);changed=info.rtm_family==AF_INET;
            } else if (header.nlmsg_type!=NLMSG_NOOP) changed=true;
            if (changed) {nc_udp_rx_ring_fail(t,"monitor",ESTALE);return;}
            offset+=NLMSG_ALIGN(header.nlmsg_len);
        }
    }
    nc_udp_rx_ring_fail(t,"monitor",EOVERFLOW);
}
void nc_udp_rx_ring_report(nc_linux_tunnel *t) {
    if (!t->udp_rx_ring.requested) return;
    int saved=errno;
    if (t->udp_rx_ring.ready && !udp_ring_statistics(t)) nc_udp_rx_ring_fail(t,"statistics",errno);
    fprintf(stderr,"io_diag udp_rx_ring_ready=%u udp_rx_ring_frames=%u udp_rx_ring_polls=%" PRIu64
        " udp_rx_ring_drops=%" PRIu64 " udp_rx_ring_losing=%" PRIu64 " udp_rx_ring_rejects=%" PRIu64
        " udp_rx_ring_stage=%s\n",(unsigned)t->udp_rx_ring.ready,t->udp_rx_ring.frames,t->udp_rx_ring.polls,
        t->udp_rx_ring.drops,t->udp_rx_ring.losing,t->udp_rx_ring.rejects,t->udp_rx_ring.stage);
    errno=saved;
}

static nc_status linux_open(const nc_settings *const *settings,size_t count,const nc_netplan *p,nc_linux **out) {
    if (!out) return NC_INVALID;
    *out=NULL;
    if (nc_netplan_validate_group(settings,count,p)!=NC_OK) return NC_INVALID;
    for (size_t i=0;i<count;++i)
        if (!ipv4_nonzero(settings[i]->endpoint.ipv4)) return NC_INVALID;
    const nc_settings *s=settings[0];
    int nice_original=0;
    if (p->nice_owner_set && nc_thread_nice_get(&nice_original)<0) {
        fprintf(stderr,"error field=thread_nice_initial line=0 code=%d errno=%d\n",(int)NC_SYS,errno);
        return NC_SYS;
    }
    nc_cpu_mask cpu_original={0};bool cpu_auto_disabled=false;
    if (p->cpu_affinity_auto && nc_cpu_affinity_get(&cpu_original)<0) {
        fprintf(stderr,"warning field=cpu_affinity_auto operation=get_mask errno=%d disabled=1\n",errno);
        cpu_auto_disabled=true;
    }
    if (p->cpu_affinity) {
        if (nc_cpu_affinity_get(&cpu_original)<0) {
            fprintf(stderr,"error field=cpu_affinity_mask line=0 code=SYS\n"); return NC_SYS;
        }
        if (!nc_cpu_affinity_contains(&cpu_original,p->cpu_owner) ||
            (p->cpu_writer_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_writer)) ||
            (p->cpu_writer2_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_writer2)) ||
            (p->cpu_rx_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_rx)) ||
            (p->cpu_sender_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_sender)) ||
            (p->cpu_decrypt_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_decrypt)) ||
            (p->cpu_decrypt2_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_decrypt2)) ||
            (p->cpu_encrypt_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_encrypt)) ||
            (p->cpu_encrypt2_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_encrypt2)) ||
            (p->cpu_encrypt3_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_encrypt3))) {
            errno=EINVAL;
            fprintf(stderr,"error field=cpu_affinity_mask line=0 code=SYS reason=cpu_unavailable\n"); return NC_SYS;
        }
    }
    nc_linux *io=calloc(1,sizeof *io); if (!io) return NC_NOMEM;
    nc_linux_tunnel *t=&io->tunnel;
    io->tunnel_count=count;
    for (size_t i=0;i<count;++i) io->tunnel_settings[i]=settings[i];
    if (count>1) {
        io->extra_tunnels=calloc(count-1,sizeof *io->extra_tunnels);
        io->multi_pending_ip=calloc(count,NC_LINUX_TUN_READ_MAX);
        if (!io->extra_tunnels || !io->multi_pending_ip) {
            free(io->multi_pending_ip);free(io->extra_tunnels);free(io);return NC_NOMEM;
        }
        for (size_t i=1;i<count;++i) {
            nc_linux_tunnel *extra=nc_linux_tunnel_at(io,i);
            extra->udp=-1;extra->listen_port=settings[i]->listen_port;
            extra->tun_writer_secondary=(i&1u)!=0u;
            extra->udp_service_diagnostics_requested=!p->disable_udp_service_diagnostics;
            extra->disable_udp_service_diagnostics=p->disable_udp_service_diagnostics;
            extra->udp_connect=p->udp_connect;extra->udp_endpoint=settings[i]->endpoint;
            extra->udp_syscall_cheap=p->udp_syscall_cheap;
            extra->udp_syscall_mmsg=p->udp_syscall_mmsg;
            extra->udp_rx_mmsg_stride=p->udp_syscall_mmsg ? udp_rx_mmsg_stride_for(settings[i]) : 0u;
            extra->diag_tcp=p->diag_tcp;extra->diag_interval_ms=p->diag_interval_ms;
            extra->udp_rx_ring.fd=extra->udp_rx_ring.monitor=-1;extra->udp_rx_ring.stage="pending";
            extra->udp_rx_budget=p->udp_rx_budget ? p->udp_rx_budget : 8;
            extra->udp_rx_extra=p->udp_rx_extra;extra->udp_rx_layout=p->udp_rx_layout;
            extra->udp_rx_reader=p->udp_rx_reader;
            extra->udp_flow.source=p->udp_flow_audit_source;
            extra->endpoint_ports=settings[i]->endpoint_ports;
            memcpy(extra->endpoint_host,settings[i]->endpoint_host,sizeof extra->endpoint_host);
            extra->port_rotate.interval_s=p->port_rotate_interval_s;
            extra->port_rotate.mb=p->port_rotate_mb;
            extra->port_rotate.soft=p->port_rotate_soft;
            nc_udp_rx_initialize(extra);
        }
    }
    t->udp=io->tun=io->nl=io->signal=io->egress.nl=-1; t->listen_port=s->listen_port; io->mtu=s->mtu;
    nc_tun_packet_path_init(&io->tun_packet);
    t->udp_service_diagnostics_requested=!p->disable_udp_service_diagnostics;
    t->disable_udp_service_diagnostics=p->disable_udp_service_diagnostics || p->udp_rx_reader==NC_UDP_RX_THREAD;
    t->udp_connect=p->udp_connect; t->udp_endpoint=s->endpoint;
    t->udp_syscall_cheap=p->udp_syscall_cheap; io->clock_counter=p->clock_counter;
    t->udp_syscall_mmsg=p->udp_syscall_mmsg;
    t->udp_rx_mmsg_stride=p->udp_syscall_mmsg ? udp_rx_mmsg_stride_for(s) : 0u;
    if (p->udp_syscall_mmsg && p->fallback_count>=2) {
        for (size_t f=0;f<p->fallback_count;++f) {
            uint32_t fstride=udp_rx_mmsg_stride_for(p->fallback_profiles[f]);
            if (fstride>t->udp_rx_mmsg_stride) t->udp_rx_mmsg_stride=fstride;
        }
    }
    t->endpoint_ports=s->endpoint_ports;
    memcpy(t->endpoint_host,s->endpoint_host,sizeof t->endpoint_host);
    t->port_rotate.interval_s=p->port_rotate_interval_s;
    t->port_rotate.mb=p->port_rotate_mb;
    t->port_rotate.soft=p->port_rotate_soft;
    if (p->fallback_count>=2) {
        t->fallback.count=p->fallback_count;
        t->fallback.after_s=p->fallback_after_s ? p->fallback_after_s : 30u;
        for (size_t f=0;f<p->fallback_count;++f) t->fallback.profiles[f]=p->fallback_profiles[f];
    }
    t->diag_tcp=p->diag_tcp;t->diag_interval_ms=p->diag_interval_ms;
    for (size_t i=0;i<count;++i) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,i);
        member->rx_reorder_mode=p->rx_reorder;
        if (!p->rx_reorder) continue;
        member->rx_reorder=calloc(1,sizeof *member->rx_reorder);
        if (!member->rx_reorder) {
            for (size_t j=0;j<i;++j) free(nc_linux_tunnel_at(io,j)->rx_reorder);
            free(io->multi_pending_ip);free(io->extra_tunnels);free(io);return NC_NOMEM;
        }
        nc_rx_reorder_init(member->rx_reorder,p->rx_reorder,p->rx_reorder_ms,
            p->rx_reorder_depth,p->rx_reorder_distance);
    }
    t->udp_rx_ring.requested=t->udp_rx_ring.frames=p->udp_rx_ring_frames;
    t->udp_rx_ring.fd=t->udp_rx_ring.monitor=-1;t->udp_rx_ring.stage="pending";
    t->udp_rx_budget=p->udp_rx_budget ? p->udp_rx_budget : 8;
    t->udp_rx_extra=p->udp_rx_extra;
    t->udp_rx_layout=p->udp_rx_layout;
    t->udp_rx_reader=p->udp_rx_reader;
    io->tun_writer_mode=p->tun_writer_mode;
    io->tun_writer_path=p->tun_writer_path;
    io->tun_writer_gso_tcp=p->tun_writer_gso_tcp;
    io->tun_writer_gso_flows=p->tun_writer_gso_flows;
    io->tun_writer_gso_busy=p->tun_writer_gso_busy;
    io->tun_writer_gso_drop_ms=p->tun_writer_gso_drop_ms;
    io->tun_writer_gso_psh=p->tun_writer_gso_psh;
    io->tun_packet_nohook=p->tun_packet_nohook;
    io->tun_writer_tx_ring=p->tun_writer_tx_ring;
    nc_tun_tx_ring_init(&io->tun_tx_ring[0]);
    nc_tun_tx_ring_init(&io->tun_tx_ring[1]);
    nc_tun_tx_ring_init(&io->tun_tx_ring_owner);
    if (p->tun_writer_path==NC_TUN_WRITER_PATH_PACKET) {
        nc_tun_packet_path_init(&io->tun_packet);
        io->tun_packet.diag_tcp=p->diag_tcp;
        io->tun_packet.gso_tcp=p->tun_writer_gso_tcp;
        io->tun_packet.gso_flows=p->tun_writer_gso_flows ? p->tun_writer_gso_flows : 1;
        io->tun_packet.gso_busy=p->tun_writer_gso_busy;
        io->tun_packet.gso_drop_ms=p->tun_writer_gso_drop_ms;
        io->tun_packet.gso_psh=p->tun_writer_gso_psh;
        io->tun_packet.nohook=p->tun_packet_nohook;
        io->tun_packet_stage="pending";
    }
    io->tun_writers=p->tun_writers ? p->tun_writers : 1;
    io->rx_decrypt_workers=p->rx_decrypt_workers;
    io->rx_decrypt_spin=p->rx_decrypt_spin;
    io->rx_decrypt_min_bytes=p->rx_decrypt_min_bytes;
    io->tx_encrypt_workers=p->tx_encrypt_workers;
    io->tx_encrypt_spin=p->tx_encrypt_spin;
    io->tx_encrypt_min_bytes=p->tx_encrypt_min_bytes;
    io->tun_writer_resume=p->tun_writer_resume ? p->tun_writer_resume : 1;
    io->tun_writer_capacity=p->tun_writer_capacity;
    io->tun_writer_kick_coalesce=p->tun_writer_kick_coalesce;
    io->rx_decrypt_zero_copy=p->rx_decrypt_zero_copy;
    io->tun_writer_idle_inline=p->tun_writer_idle_inline;
    io->tun_writer_idle_inline_proto=p->tun_writer_idle_inline_proto;
    io->tun_writer_idle_busy=p->tun_writer_idle_busy;
    io->tun_writer_idle_busy_tcp=p->tun_writer_idle_busy_tcp;
    if (nc_tun_idle_busy_enabled(io)) io->tun_idle_busy_pct_last=100;
    io->tun_writer_overflow=p->tun_writer_overflow;
    io->tun_spill_depth=p->tun_spill_depth ? p->tun_spill_depth : NC_TUN_SPILL_DEPTH;
    io->tun_queue_options_set=p->tun_writer_overflow!=NC_TUN_OVERFLOW_WAIT || p->tun_spill_depth!=0;
    io->udp_sender_mode=p->udp_sender_mode; io->udp_gso=p->udp_gso;
    io->udp_sender_inline=p->udp_sender_inline;
    io->loop_wait_mode=p->loop_wait_mode;
    io->status_interval=p->status_interval;
    io->tun_offload_tcp=p->tun_offload_tcp;
    io->tun_rx_gso=p->tun_rx_gso;
    io->cpu_affinity=p->cpu_affinity; io->cpu_original=cpu_original; io->cpu_owner=p->cpu_owner;
    io->cpu_affinity_auto=p->cpu_affinity_auto;io->cpu_auto_disabled=cpu_auto_disabled;
    io->cpu_affinity_pack=p->cpu_affinity_pack;
    io->cpu_affinity_owner_only=p->cpu_affinity_owner_only;io->cpu_affinity_others_excl=p->cpu_affinity_others_excl;
    io->affinity_incoming_cpu=io->affinity_owner_cpu=io->affinity_writer_cpu=io->affinity_writer2_cpu=io->affinity_sender_cpu=io->affinity_decrypt_cpu=io->affinity_decrypt2_cpu=io->affinity_encrypt_cpu=io->affinity_encrypt2_cpu=io->affinity_encrypt3_cpu=-1;
    io->cpu_writer_set=p->cpu_writer_set; io->cpu_writer=p->cpu_writer;
    io->cpu_writer2_set=p->cpu_writer2_set; io->cpu_writer2=p->cpu_writer2;
    io->cpu_rx_set=p->cpu_rx_set; io->cpu_rx=p->cpu_rx;
    io->cpu_sender_set=p->cpu_sender_set; io->cpu_sender=p->cpu_sender;
    io->cpu_decrypt_set=p->cpu_decrypt_set; io->cpu_decrypt=p->cpu_decrypt;
    io->cpu_decrypt2_set=p->cpu_decrypt2_set; io->cpu_decrypt2=p->cpu_decrypt2;
    io->cpu_encrypt_set=p->cpu_encrypt_set; io->cpu_encrypt=p->cpu_encrypt;
    io->cpu_encrypt2_set=p->cpu_encrypt2_set; io->cpu_encrypt2=p->cpu_encrypt2;
    io->cpu_encrypt3_set=p->cpu_encrypt3_set; io->cpu_encrypt3=p->cpu_encrypt3;
    io->nice_owner_set=p->nice_owner_set;io->nice_owner=p->nice_owner;
    io->nice_original=nice_original;
    io->sched_rx_idle=p->sched_rx_idle;
    io->diag_idle_burner=p->diag_idle_burner;
    io->diag_idle_burner_cpu=p->diag_idle_burner_cpu;
    t->udp_flow.source=p->udp_flow_audit_source;
#ifdef NC_MATCHED_WINDOW_DIAG
    if (p->matched_window.enabled && !nc_mw_init(&io->mw_shared,&p->matched_window)) {
        /* A diagnostic initialization fault is visible quality, not a new
         * Linux/packet failure. Validation above already checked identity. */
        io->mw_shared.config=p->matched_window;
        io->mw_owner.quality|=NC_MW_Q_CLOCK;
    }
#endif
    nc_udp_rx_initialize(t);
    bool v4=false,v6=false;
    for (size_t j=0;j<count;++j) for (size_t i=0;i<settings[j]->address_count;++i) {
        v4|=settings[j]->addresses[i].family==4; v6|=settings[j]->addresses[i].family==6;
    }
    const char *stage="forwarding";
    if (p->tun_rx_gso) {
        stage="TUN_RX_GSO_buf";
        io->tun_rx_gso_buf=calloc(1,sizeof(struct virtio_net_hdr)+65536u);
        if (!io->tun_rx_gso_buf) goto failed;
        stage="forwarding";
    }
    if (p->udp_sender_mode==NC_UDP_SENDER_THREAD) {
        stage="UDP_sender_reserve";
        if (nc_udp_sender_create(p->udp_gso,&io->udp_sender)<0) goto failed;
        if (nc_udp_sender_set_cheap(io->udp_sender,p->udp_syscall_cheap)<0) goto failed;
        if (p->cpu_sender_set && nc_udp_sender_set_cpu(io->udp_sender,p->cpu_sender)<0) goto failed;
        /* Persist the fallback in the sender object: every start, including
         * rebind after owner nice is applied, must acknowledge this value. */
        /* SCHED_IDLE ignores nice. In particular, a restart must not need
         * permission to undo a positive nice inherited from the owner. */
        if (!p->sched_sender_idle && (p->nice_sender_set || p->nice_owner_set) &&
            nc_udp_sender_set_nice(io->udp_sender,p->nice_sender_set ? p->nice_sender : io->nice_original)<0) goto failed;
        if (p->sched_sender_idle && nc_udp_sender_set_sched_idle(io->udp_sender)<0) goto failed;
        if (p->cpu_affinity_auto && !cpu_auto_disabled && nc_udp_sender_enable_auto_cpu(io->udp_sender)<0) {
            fprintf(stderr,"warning field=cpu_affinity_auto operation=sender_startup errno=%d disabled=1\n",errno);
            io->cpu_auto_disabled=true;
        }
        stage="forwarding";
    }
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE) {
        stage="TUN_writer_reserve";
        if (nc_tun_writer_create(io->mtu,&io->tun_writer)<0) goto failed;
        if (p->tun_writer_capacity && nc_tun_writer_set_capacity(io->tun_writer,p->tun_writer_capacity)<0) goto failed;
        if (p->tun_writer_kick_coalesce && nc_tun_writer_set_kick_coalesce(io->tun_writer,true)<0) goto failed;
        if (nc_tun_writer_set_resume(io->tun_writer,io->tun_writer_resume)<0) goto failed;
        if (p->tun_offload_tcp) {
            stage="TUN_offload_reserve";
            if (nc_tun_writer_set_tcp_offload(io->tun_writer)<0) goto failed;
            stage="TUN_writer_reserve";
        }
        if (p->tun_rx_gso && nc_tun_writer_set_vnet_hdr(io->tun_writer)<0) goto failed;
        if (p->cpu_writer_set && nc_tun_writer_set_cpu(io->tun_writer,p->cpu_writer)<0) goto failed;
        if (!p->sched_writer_idle && (p->nice_writer_set || p->nice_owner_set) &&
            nc_tun_writer_set_nice(io->tun_writer,p->nice_writer_set ? p->nice_writer : io->nice_original,false)<0) goto failed;
        if (p->sched_writer_idle && nc_tun_writer_set_sched_idle(io->tun_writer,false)<0) goto failed;
        if (p->cpu_affinity_auto && !cpu_auto_disabled && nc_tun_writer_enable_auto_cpu(io->tun_writer)<0) {
            fprintf(stderr,"warning field=cpu_affinity_auto operation=writer_startup errno=%d disabled=1\n",errno);
            io->cpu_auto_disabled=true;
        }
        if (io->tun_writers==2) {
            if (nc_tun_writer_create(io->mtu,&io->tun_writer2)<0) goto failed;
            if (nc_tun_writer_set_secondary_packet(io->tun_writer2,true)<0) goto failed;
            if (p->tun_writer_capacity && nc_tun_writer_set_capacity(io->tun_writer2,p->tun_writer_capacity)<0) goto failed;
            if (p->tun_writer_kick_coalesce && nc_tun_writer_set_kick_coalesce(io->tun_writer2,true)<0) goto failed;
            if (nc_tun_writer_set_resume(io->tun_writer2,io->tun_writer_resume)<0) goto failed;
            if (p->tun_rx_gso && nc_tun_writer_set_vnet_hdr(io->tun_writer2)<0) goto failed;
            if (p->cpu_writer2_set && nc_tun_writer_set_cpu(io->tun_writer2,p->cpu_writer2)<0) goto failed;
            if (!p->sched_writer2_idle && (p->nice_writer2_set || p->nice_owner_set) &&
                nc_tun_writer_set_nice(io->tun_writer2,p->nice_writer2_set ? p->nice_writer2 : io->nice_original,true)<0) goto failed;
            if (p->sched_writer2_idle && nc_tun_writer_set_sched_idle(io->tun_writer2,true)<0) goto failed;
            if (p->cpu_affinity_auto && !io->cpu_auto_disabled && nc_tun_writer_enable_auto_cpu(io->tun_writer2)<0) {
                fprintf(stderr,"warning field=cpu_affinity_auto operation=writer2_startup errno=%d disabled=1\n",errno);
                io->cpu_auto_disabled=true;
            }
        }
        stage="forwarding";
    }
    /* A group gives every tunnel its own pools: worker roles and pins are
     * shared, key handles, FIFO order and direct sockets stay per tunnel. */
    for (size_t i=0;i<count && p->rx_decrypt_workers;++i) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,i);
        stage="RX_decrypt_reserve";
        if (nc_rx_decrypt_create(p->rx_decrypt_workers,io->mtu,&member->rx_decrypt)<0) goto failed;
        if (p->rx_decrypt_zero_copy && nc_rx_decrypt_enable_swap(member->rx_decrypt)<0) goto failed;
        if (p->rx_decrypt_spin && nc_rx_decrypt_set_spin(member->rx_decrypt,p->rx_decrypt_spin)<0) goto failed;
        if (p->cpu_decrypt_set && nc_rx_decrypt_set_cpu(member->rx_decrypt,0,p->cpu_decrypt)<0) goto failed;
        if (p->cpu_decrypt2_set && nc_rx_decrypt_set_cpu(member->rx_decrypt,1,p->cpu_decrypt2)<0) goto failed;
        if (p->cpu_affinity_auto && !io->cpu_auto_disabled && nc_rx_decrypt_enable_auto_cpu(member->rx_decrypt)<0) {
            fprintf(stderr,"warning field=cpu_affinity_auto operation=decrypt_startup errno=%d disabled=1\n",errno);
            io->cpu_auto_disabled=true;
        }
        stage="forwarding";
    }
    if (p->rx_decrypt_zero_copy) {
        stage="RX_decrypt_zero_copy";
        size_t swap_cap=nc_rx_decrypt_slot_cap(t->rx_decrypt);
        if (!swap_cap || nc_tun_writer_set_swap_cap(io->tun_writer,swap_cap)<0) goto failed;
        if (io->tun_writer2 && nc_tun_writer_set_swap_cap(io->tun_writer2,swap_cap)<0) goto failed;
        for (size_t i=0;i<count;++i) {
            if (udp_rx_enable_mmsg_swap(nc_linux_tunnel_at(io,i),swap_cap)<0) goto failed;
        }
        stage="forwarding";
    }
    for (size_t i=0;i<count && p->tx_encrypt_workers;++i) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,i);
        stage="TX_encrypt_reserve";
        if (nc_tx_encrypt_create(p->tx_encrypt_workers,io->mtu,&member->tx_encrypt)<0) goto failed;
        /* Only direct TX restarts with the socket, after owner nice changed. */
        if (p->udp_sender_mode==NC_UDP_SENDER_INLINE && p->nice_owner_set && p->nice_owner!=io->nice_original &&
            nc_tx_encrypt_set_nice(member->tx_encrypt,io->nice_original)<0) goto failed;
        if (p->tx_encrypt_spin && nc_tx_encrypt_set_spin(member->tx_encrypt,p->tx_encrypt_spin)<0) goto failed;
        if (p->cpu_encrypt_set && nc_tx_encrypt_set_cpu(member->tx_encrypt,0,p->cpu_encrypt)<0) goto failed;
        if (p->cpu_encrypt2_set && nc_tx_encrypt_set_cpu(member->tx_encrypt,1,p->cpu_encrypt2)<0) goto failed;
        if (p->cpu_encrypt3_set && nc_tx_encrypt_set_cpu(member->tx_encrypt,2,p->cpu_encrypt3)<0) goto failed;
        if (p->cpu_affinity_auto && !io->cpu_auto_disabled && nc_tx_encrypt_enable_auto_cpu(member->tx_encrypt)<0) {
            fprintf(stderr,"warning field=cpu_affinity_auto operation=encrypt_startup errno=%d disabled=1\n",errno);
            io->cpu_auto_disabled=true;
        }
        stage="forwarding";
    }
    if ((v4 && prerequisite("/proc/sys/net/ipv4/ip_forward",'1')!=NC_OK) ||
        (v6 && (prerequisite("/proc/sys/net/ipv6/conf/all/forwarding",'1')!=NC_OK ||
                prerequisite("/proc/sys/net/ipv6/conf/default/forwarding",'1')!=NC_OK))) goto failed;
    stage="UDP_DF_RCVBUF_bind";
    if (udp_new(io,t,&t->udp,&t->bound_port,&t->gro,&t->udp_setup)!=NC_OK) goto failed;
    t->generation_start=t->generation;
    for (size_t i=1;i<count;++i) {
        nc_linux_tunnel *extra=nc_linux_tunnel_at(io,i);
        if (udp_new(io,extra,&extra->udp,&extra->bound_port,&extra->gro,&extra->udp_setup)!=NC_OK) goto failed;
        extra->generation_start=extra->generation;
    }
    stage="TUN_CAP_NET_ADMIN";
    io->tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC);
    if (io->tun<0) goto failed;
    bool tun_vnet=p->tun_offload_tcp || p->tun_rx_gso;
    struct ifreq ifr={0}; ifr.ifr_flags=(short)(IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL);
    if (tun_vnet) ifr.ifr_flags=(short)((unsigned short)ifr.ifr_flags|IFF_VNET_HDR);
#if (NC_TUN_NAPI) == 1
    stage="TUN_NAPI_features";
    unsigned int features=0;
    int feature_result=ioctl(io->tun,TUNGETFEATURES,&features);
    if (feature_result!=0) {if (feature_result>0) errno=EPROTO;goto failed;}
    if (!(features&IFF_NAPI)) {errno=EOPNOTSUPP;goto failed;}
    ifr.ifr_flags=(short)((unsigned short)ifr.ifr_flags|IFF_NAPI);
    stage="TUN_NAPI_set";
#endif
    memcpy(ifr.ifr_name,"ncawg%d",8);
    if (tun_vnet) {
        stage="TUN_VNET_HDR_set";
        int result=ioctl(io->tun,TUNSETIFF,&ifr);
        if (result!=0) { if (result>0) errno=EPROTO; goto failed; }
    } else if (ioctl(io->tun,TUNSETIFF,&ifr)<0) goto failed;
    if (tun_vnet) {
        stage="TUN_VNET_HDR_size";
        int size=(int)sizeof(struct virtio_net_hdr);
        int result=ioctl(io->tun,TUNSETVNETHDRSZ,&size);
        if (result!=0) { if (result>0) errno=EPROTO; goto failed; }
        if (p->tun_rx_gso) {
            stage="TUN_RX_GSO_offload";
            int offload_result=ioctl(io->tun,TUNSETOFFLOAD,(void *)(uintptr_t)(TUN_F_CSUM|TUN_F_TSO4));
            if (offload_result!=0) { if (offload_result>0) errno=EPROTO; goto failed; }
            fprintf(stderr,"io_diag tun_rx_gso_ready=1 tun_rx_gso_vnet_hdr=%zu\n",sizeof(struct virtio_net_hdr));
        }
        stage="TUN_index";
    }
#if (NC_TUN_NAPI) == 1
    /* Do not seed readback flags from the requested mode. A success without
     * actual output must fail closed, and the SET-returned name remains in
     * ifr for the existing exclusive-TUN index/routing sequence below. */
    struct ifreq applied={0};stage="TUN_NAPI_readback";
    int readback_result=ioctl(io->tun,TUNGETIFF,&applied);
    if (readback_result!=0) {if (readback_result>0) errno=EPROTO;goto failed;}
    unsigned int actual=(unsigned short)applied.ifr_flags;
    unsigned int modes=IFF_TUN|IFF_TAP|IFF_NO_PI|IFF_NAPI|IFF_NAPI_FRAGS|IFF_VNET_HDR|IFF_MULTI_QUEUE;
    unsigned int expected=IFF_TUN|IFF_NO_PI|IFF_NAPI|(tun_vnet ? IFF_VNET_HDR : 0);
    if ((actual&modes)!=expected) {errno=EPROTO;goto failed;}
    fprintf(stderr,"tun_mode napi=1 verified=1\n");
    stage="TUN_index";
#endif
    if ((p->tun_rps_mask || p->udp_rps_mask) && !rps_interface_name(ifr.ifr_name)) {
        stage=p->tun_rps_mask ? "tun_rps_set" : "udp_rps_interface";
        goto failed;
    }
    memcpy(io->tun_name,ifr.ifr_name,IFNAMSIZ); io->tun_name[IFNAMSIZ-1]=0;
    if (ioctl(t->udp,SIOCGIFINDEX,&ifr)<0 || ifr.ifr_ifindex<=0) goto failed;
    io->tun_index=(unsigned)ifr.ifr_ifindex;
    stage="rtnetlink";
    io->nl=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if (io->nl<0) goto failed;
    struct sockaddr_nl nl={.nl_family=AF_NETLINK};
    if (bind(io->nl,(const struct sockaddr *)&nl,sizeof nl)<0) goto failed;
    if ((v4 && nc_nl_gateway(io,p->router_gateway4,&io->gateway4_index)!=NC_OK) ||
        (v6 && nc_nl_gateway(io,p->router_gateway6,&io->gateway6_index)!=NC_OK)) goto failed;
    stage="interface_forwarding";
    if ((v4 && (interface_ready(t->udp,io->tun_name,0,4)!=NC_OK || interface_ready(t->udp,NULL,io->gateway4_index,4)!=NC_OK)) ||
        (v6 && (interface_ready(t->udp,io->tun_name,0,6)!=NC_OK || interface_ready(t->udp,NULL,io->gateway6_index,6)!=NC_OK))) goto failed;
    if (p->router_egress_source.family && !egress_reverse_path_ready(io->tun_name)) {
        stage="egress_reverse_path"; errno=EPROTO; goto failed;
    }
    stage="TUN_link_ACK";
    if (nc_nl_link(io)!=NC_OK) goto failed;
    if (p->tun_txqueuelen) {
        /* Link setup already supplies the legacy limit. Apply the override
         * afterwards on the existing IPv4 control socket, before routes. */
        stage="tun_txqueuelen_set";
        struct ifreq requested={0}; memcpy(requested.ifr_name,io->tun_name,IFNAMSIZ);
        requested.ifr_qlen=(int)p->tun_txqueuelen;
        int result=ioctl(t->udp,SIOCSIFTXQLEN,&requested);
        if (result!=0) { if (result>0) errno=EPROTO; goto failed; }
    }
    stage=p->tun_txqueuelen ? "tun_txqueuelen_readback" : "TUN_txqlen_readback";
    struct ifreq queue={0}; memcpy(queue.ifr_name,io->tun_name,IFNAMSIZ);
    int queue_result=ioctl(t->udp,SIOCGIFTXQLEN,&queue);
    if (queue_result<0 || (p->tun_txqueuelen && queue_result!=0)) {
        if (queue_result>0) errno=EPROTO;
        goto failed;
    }
    unsigned expected_queue=p->tun_txqueuelen ? p->tun_txqueuelen : NC_LINUX_TUN_TXQLEN;
    if (queue.ifr_qlen!=(int)expected_queue) { errno=EPROTO; goto failed; }
    io->tun_txqueuelen=expected_queue;
    /* No RPS rollback: TUN goes away at exit and the outer interface lives until the container stops. */
    if (p->tun_rps_mask && !rps_set(io->tun_name,p->tun_rps_mask,&io->tun_rps_mask,&stage,
                                  "tun_rps_set","tun_rps_readback")) goto failed;
    if (p->udp_rps_mask) {
        stage="udp_rps_interface";
        char name[IFNAMSIZ];
        if (!rps_udp_interface(io->tun_name,name) ||
            !rps_set(name,p->udp_rps_mask,&io->udp_rps_mask,&stage,"udp_rps_set","udp_rps_readback")) goto failed;
    }
    stage="route_ACK_exclusive";
    for (size_t j=0;j<count;++j) for (size_t i=0;i<settings[j]->address_count;++i) {
        nc_cidr host=settings[j]->addresses[i]; host.prefix=host.family==4 ? 32 : 128;
        nc_owned_route r={host,host.family==4 ? p->router_gateway4 : p->router_gateway6,
                          host.family==4 ? io->gateway4_index : io->gateway6_index};
        if (create_route(io,r)!=NC_OK) goto failed;
    }
    for (size_t i=0;i<p->route_count;++i) {
        nc_owned_route r={p->tun_routes[i],{0},io->tun_index};
        if (create_route(io,r)!=NC_OK) goto failed;
    }
    if (p->router_egress_source.family) {
        stage="router_egress";
        if (nc_nl_egress_open(io,&p->router_egress_source)!=NC_OK) goto failed;
    }
    if (p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8) {
        stage="packet8_path";
        if (nc_packet8_open(s,p,io->tun_index,io->gateway4_index,io->tun_name,&io->packet8)!=NC_OK) goto failed;
    }
    if (p->tun_writer_path==NC_TUN_WRITER_PATH_PACKET) {
        const char *packet_stage="open";
        nc_status packet_status=count>1 ?
            nc_packet8_path_open_router_group(settings,count,p,io->gateway4_index,&io->tun_packet_path,&packet_stage) :
            nc_packet8_path_open_router(s,p,io->gateway4_index,&io->tun_packet_path,&packet_stage);
        if (packet_status!=NC_OK) {
            tun_packet_failure(io,packet_stage,errno);
        } else {
            io->tun_packet_stage=nc_packet8_path_stage(io->tun_packet_path);
            if (nc_tun_writer_set_packet_path(io->tun_writer,&io->tun_packet)<0 ||
                (io->tun_writer2 && nc_tun_writer_set_packet_path(io->tun_writer2,&io->tun_packet)<0)) {
                tun_packet_failure(io,"writer_attach",errno);
            }
        }
        tun_packet_gso_open(io);
        tun_packet_secondary_open(io);
        tun_packet_tx_ring_open(io);
    }
    udp_ring_open(io,t);
    if (t->udp_rx_ring.fatal) {stage="UDP_rx_ring_restore";goto failed;}
    *out=io; return NC_OK;
failed:
    fprintf(stderr,"error field=%s line=0 code=SYS errno=%d\n",stage,errno);
    nc_linux_close(io); return NC_SYS;
}
nc_status nc_linux_open(const nc_settings *s,const nc_netplan *p,nc_linux **out) {
    const nc_settings *settings[]={s};
    return linux_open(settings,1,p,out);
}
nc_status nc_linux_open_group(const nc_settings *const *settings,size_t count,const nc_netplan *p,nc_linux **out) {
    return linux_open(settings,count,p,out);
}
nc_status nc_linux_set_engines(nc_linux *io,nc_engine *const *engines,size_t count) {
    if (!io || !engines || count!=io->tunnel_count || count<2 || count>NC_LINUX_MAX_TUNNELS) return NC_INVALID;
    for (size_t i=0;i<count;++i) if (!engines[i]) return NC_INVALID;
    for (size_t i=0;i<count;++i) nc_linux_tunnel_at(io,i)->engine=engines[i];
    return NC_OK;
}
void nc_linux_tun_packet_arm(nc_linux *io) {
    if (io->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET || !io->tun_packet_path ||
        atomic_load_explicit(&io->tun_packet.state,memory_order_acquire)!=0) return;
    if (nc_packet8_path_arm(io->tun_packet_path)!=NC_OK) {
        tun_packet_failure(io,nc_packet8_path_stage(io->tun_packet_path),errno);return;
    }
    const nc_packet8_link *l=nc_packet8_path_link(io->tun_packet_path);
    if (!nc_packet8_path_ready(io->tun_packet_path) || !l || l->packet_fd<0 ||
        !l->ifindex || !l->destination_count || l->prefix_count>NC_TUN_PACKET_PREFIX_MAX ||
        l->destination_count>NC_TUN_PACKET_DESTINATION_MAX) {
        tun_packet_failure(io,"publish",EPROTO);return;
    }
    nc_tun_packet_path *p=&io->tun_packet;
    p->packet_fd=l->packet_fd;p->ifindex=l->ifindex;p->mtu=l->mtu;
    memcpy(p->source_mac,l->source_mac,6);memcpy(p->gateway_mac,l->gateway_mac,6);
    p->prefix_count=l->prefix_count;p->destination_count=l->destination_count;
    for (unsigned i=0;i<l->prefix_count;++i) {
        memcpy(p->prefixes[i].address,l->prefixes[i].address,4);
        p->prefixes[i].prefix=l->prefixes[i].prefix;
    }
    memcpy(p->destinations,l->destinations,sizeof p->destinations);
    io->tun_packet_stage="ready";
    (void)nc_tun_packet_path_arm(p);
}
int nc_linux_tun_packet_monitor(const nc_linux *io) {
    if (io->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET || !io->tun_packet_path ||
        atomic_load_explicit(&io->tun_packet.state,memory_order_acquire)==2) return -1;
    const nc_packet8_link *l=nc_packet8_path_link(io->tun_packet_path);
    return l ? l->monitor_fd : -1;
}
void nc_linux_tun_packet_check(nc_linux *io,short events) {
    if (nc_linux_tun_packet_monitor(io)<0 || !events) return;
    const char *stage;int error;
    if (events&(POLLERR|POLLHUP|POLLNVAL)) {
        fprintf(stderr,"io_diag tun_packet_monitor_reject=poll nl_type=0 family=0 ifindex=0 state=0\n");
        stage="monitor_poll";error=EIO;
    } else if ((events&POLLIN) && nc_packet8_path_check(io->tun_packet_path)!=NC_OK) {
        error=errno;stage=nc_packet8_path_stage(io->tun_packet_path);
    } else return;
    if (atomic_load_explicit(&io->tun_packet.state,memory_order_acquire)==0)
        tun_packet_failure(io,stage,error);
    else {
        io->tun_packet_stage=stage;
        nc_tun_packet_path_disable(&io->tun_packet);
    }
}
/* msghdr links into fixed owner storage stay immutable. iovec addresses are
 * derived from bounded arena offsets; returned metadata is reset on release.
 * Payload stays wire-only: HP decoding copies headers out, and transport AEAD
 * opens into the WG private buffer, never back into this receive arena. */
static void udp_rx_empty_metadata(nc_linux_tunnel *t,unsigned i) {
    struct mmsghdr *m=&t->udp_rx.messages[i];
    m->msg_len=0; m->msg_hdr.msg_flags=0;
    m->msg_hdr.msg_namelen=0; m->msg_hdr.msg_controllen=0;
    t->udp_rx.offset[i]=t->udp_rx.start[i]=t->udp_rx.reserved[i]=0; t->udp_rx.segment[i]=0;
    t->udp_rx.large_id[i]=UINT8_MAX;
    if (t->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
        t->udp_rx.split_vectors[i][0].iov_base=t->udp_rx.data+(size_t)i*NC_LINUX_RX_SMALL;
        t->udp_rx.split_vectors[i][1].iov_base=t->udp_rx.data+NC_LINUX_RX_LARGE_BASE+NC_LINUX_RX_SMALL;
    } else if (t->udp_rx.mmsg_bufs && t->udp_rx.mmsg_bufs[i]) {
        t->udp_rx.vectors[i].iov_base=t->udp_rx.mmsg_bufs[i]+NC_TUN_WRITER_SWAP_HEADROOM;
    } else t->udp_rx.vectors[i].iov_base=t->udp_rx.data;
}
static void udp_rx_slot_clear(nc_linux_tunnel *t,unsigned i) {
    /* Only FIFO release reaches here. The reservation includes alignment and
     * any preceding wrap gap; none of these bytes belongs to a neighbour. */
    size_t span=t->udp_rx.reserved[i],head=t->udp_rx.head;
    /* Release byte ownership without cleansing public wire data. A zero-length
     * record owns no bytes, even if head was reset meanwhile. */
    if (t->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
        unsigned id=t->udp_rx.large_id[i];
        if (id!=UINT8_MAX) {
            t->udp_rx.large_used_mask&=(uint16_t)~(1u<<id);
            t->udp_rx.used-=NC_LINUX_AGGREGATE_MAX;
        } else t->udp_rx.used-=NC_LINUX_RX_SMALL;
    } else {
        t->udp_rx.head=(head+span)%sizeof t->udp_rx.data; t->udp_rx.used-=span;
        if (!t->udp_rx.used) t->udp_rx.head=t->udp_rx.tail=0;
    }
    if (!t->udp_syscall_mmsg) nc_wipe(&t->udp_rx.from[i],sizeof t->udp_rx.from[i]);
    size_t control=t->udp_rx.messages[i].msg_hdr.msg_controllen;
    if (control>sizeof t->udp_rx.control[i].bytes) control=sizeof t->udp_rx.control[i].bytes;
    if (control) nc_wipe(t->udp_rx.control[i].bytes,control);
    udp_rx_empty_metadata(t,i);
}
static void udp_rx_clear(nc_linux_tunnel *t) {
    t->udp_rx.lease=(nc_udp_lease){0};
    for (unsigned left=t->udp_rx.count-t->udp_rx.next;left;--left,++t->udp_rx.next)
        udp_rx_slot_clear(t,t->udp_rx.next%NC_LINUX_RX_RECORDS);
    t->udp_rx.next=t->udp_rx.count=0;
    t->udp_rx.used=t->udp_rx.head=t->udp_rx.tail=0;
    t->udp_rx.large_used_mask=0;
    t->udp_rx.terminal=NC_OK; t->udp_rx.terminal_errno=0;
    t->udp_rx.drained=t->udp_rx.eagain=false;
}
static void udp_flow_add(nc_udp_flow_audit *a,nc_udp_flow_count *count,uint64_t bytes) {
    if (count->datagrams==UINT64_MAX || bytes>UINT64_MAX-count->payload_bytes) a->overflow=a->incomplete=true;
    nc_counter_add(&count->datagrams,1); nc_counter_add(&count->payload_bytes,bytes);
}
static void udp_flow_finish(nc_linux_tunnel *t,nc_udp_flow_count *count) {
    nc_udp_flow_audit *a=&t->udp_flow;
    if (!a->active) return;
    udp_flow_add(a,count,a->active_bytes); a->active=false; a->active_bytes=0;
}
static void udp_flow_cancel(nc_linux_tunnel *t) { udp_flow_finish(t,&t->udp_flow.cancelled); }
static unsigned udp_flow_be16(const uint8_t *p) { return (unsigned)p[0]*256u+p[1]; }
void nc_udp_flow_audit_accept(nc_linux_tunnel *t,nc_span ip) {
    nc_udp_flow_audit *a=&t->udp_flow;
    if (!a->source.port) return;
    const uint8_t *p=ip.data;
    /* An authenticated IPv4 packet with this source but missing UDP identity
     * cannot be confidently excluded. No packet state or routing is changed. */
    if (!p || ip.len<20 || p[0]>>4!=4 || p[9]!=17 || memcmp(p+12,a->source.ipv4,4)) return;
    size_t ihl=(size_t)(p[0]&15u)*4u,total=udp_flow_be16(p+2);
    if ((udp_flow_be16(p+6)&0x3fffu) || ihl<20 || total<ihl || total>ip.len || total-ihl<8) {
        a->incomplete=true; return;
    }
    const uint8_t *udp=p+ihl;
    if (udp_flow_be16(udp)!=a->source.port) return;
    unsigned length=udp_flow_be16(udp+4);
    if (length<8 || length!=total-ihl) { a->incomplete=true; return; }
    unsigned destination_port=udp_flow_be16(udp+2);
    if (a->pinned && (memcmp(p+16,a->destination,4) || destination_port!=a->destination_port)) {
        a->incomplete=true; return;
    }
    if (!a->pinned) { memcpy(a->destination,p+16,4); a->destination_port=(uint16_t)destination_port; a->pinned=true; }
    /* One synchronous receive can own at most one retained TUN datagram. */
    if (a->active) { a->incomplete=true; udp_flow_cancel(t); }
    a->active=true; a->active_bytes=length-8u; udp_flow_add(a,&a->accepted,a->active_bytes);
}
void nc_udp_flow_audit_tun(nc_linux_tunnel *t,nc_span ip,nc_status status) {
    (void)ip;
    if (status==NC_AGAIN) return;
    udp_flow_finish(t,status==NC_OK ? &t->udp_flow.delivered : &t->udp_flow.failed);
}
/* Revoke this UDP generation's wire-only output without cleansing it.
 * Writer queues and the ordinary pending slot belong to the unchanged TUN
 * and survive rebind. Reorder-held slots and its pending input are erased:
 * with the default distance this can lose up to nine segments; TCP recovers
 * the lost segments by retransmission. */
static void udp_pending_clear(nc_linux_tunnel *t) {
    if (t->rx_reorder) nc_rx_reorder_reset(t->rx_reorder);
    t->rx_reorder_retry_data=NULL;t->rx_reorder_retry_target=NC_TUN_PENDING_NONE;
    if (t->tun_pending_reorder) {
        nc_wipe(t->tun_pending,t->tun_pending_len);t->tun_pending_len=0;
        t->tun_pending_reorder=false;t->tun_pending_rx=(nc_rx_result){0};
        t->tun_pending_target=NC_TUN_PENDING_NONE;
    }
    t->pending=t->writable=t->cookie_associated=false; t->pending_len=0; t->pending_kind=0;
    t->pending_to=t->cookie_to=(nc_endpoint){0};
    udp_rx_clear(t);
}
/* No shared delivery resource is cancelled here. The N=1 wrapper checks all
 * joins and cancels packet8 before releasing this tunnel's retained state. */
static void tunnel_pending_clear(nc_linux_tunnel *t) {
    nc_wipe(t->tun_pending,t->tun_pending_len); t->tun_pending_len=0;
    t->tun_pending_target=NC_TUN_PENDING_NONE;
    t->tun_pending_reorder=false;t->tun_pending_rx=(nc_rx_result){0};
    udp_pending_clear(t);
}
void nc_linux_pending_clear(nc_linux *io) {
    nc_linux_tunnel *t=&io->tunnel;
    if ((t->rx_worker && !nc_rx_worker_joined(t->rx_worker)) || !nc_tun_writer_joined(io->tun_writer) ||
        !nc_tun_writer_joined(io->tun_writer2) ||
        !nc_udp_sender_joined(io->udp_sender)) {
        errno=EBUSY; fprintf(stderr,"error field=UDP_reader_clear line=0 code=SYS reason=not_joined\n"); return;
    }
    udp_flow_cancel(t);
    /* Each length owns its retained output across AGAIN and rebind. */
#ifdef NC_MATCHED_WINDOW_DIAG
    if (t->tun_pending_len) nc_mw_count(&io->mw_owner,NC_MW_CANCELLED,t->mw_pending_tag,1);
    t->mw_pending_tag=(nc_mw_tag){0};
#endif
    nc_packet8_cancel(io->packet8);
    tunnel_pending_clear(t);
    for (size_t i=1;i<io->tunnel_count;++i) {
        nc_linux_tunnel *extra=nc_linux_tunnel_at(io,i);
        udp_flow_cancel(extra);tunnel_pending_clear(extra);
    }
    for (size_t i=0;i<io->tunnel_count && io->multi_pending_ip;++i) {
        if (io->multi_pending_len[i]) nc_wipe(io->multi_pending_ip+i*NC_LINUX_TUN_READ_MAX,io->multi_pending_len[i]);
        io->multi_pending_len[i]=0;
    }
    io->multi_held_mask=0;
}
/* Socket cleanup stays separate from the owner's packet paths and routes.
 * Invoke only after the reader and every worker borrowing its fd have joined. */
static void tunnel_ring_close(nc_linux_tunnel *t) {
    if (t->udp_rx_ring.requested) {
        int saved=errno;(void)udp_ring_statistics(t);(void)udp_ring_restore_udp(t);udp_ring_destroy(t);errno=saved;
    }
}
static void cleanup_error(nc_status *result,const char *field) {
    *result=NC_SYS;
    fprintf(stderr,"error field=%s line=0 code=SYS\n",field);
}
static void tunnel_socket_close(nc_linux_tunnel *t,nc_status *result) {
    if (t->udp>=0 && close(t->udp)<0) cleanup_error(result,"UDP_close");
    if (nc_rx_worker_destroy(t->rx_worker)<0) cleanup_error(result,"UDP_reader_destroy");
    t->rx_worker=NULL;
}
static void tunnel_reorder_close(nc_linux_tunnel *t) {
    if (t->rx_reorder) {
        nc_rx_reorder_reset(t->rx_reorder);
        nc_wipe(t->rx_reorder,sizeof *t->rx_reorder);free(t->rx_reorder);
    }
}
bool nc_linux_workers_joined(nc_linux *io) {
    if (!io) return true;
    if (io->idle_burner || !nc_tun_writer_joined(io->tun_writer) ||
        !nc_tun_writer_joined(io->tun_writer2) || !nc_udp_sender_joined(io->udp_sender)) return false;
    for (size_t id=0;id<io->tunnel_count;++id) {
        const nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        if (!nc_rx_decrypt_joined(t->rx_decrypt) || !nc_tx_encrypt_joined(t->tx_encrypt) ||
            (t->rx_worker && !nc_rx_worker_joined(t->rx_worker))) return false;
    }
    return true;
}
nc_status nc_linux_close(nc_linux *io) {
    if (!io) return NC_OK;
    nc_status result=NC_OK;
    nc_linux_tunnel *t=&io->tunnel;
    if (io->diag_idle_burner && nc_diag_idle_burner_stop(io)<0) result=NC_SYS;
    if (io->cpu_affinity_owner_only && nc_linux_affinity_restore(io)<0 && !io->cpu_auto_disabled)
        nc_linux_affinity_auto_disable(io,errno);
    /* The sender borrows the numeric descriptor. Join before any UDP close,
     * including startup rollback; a failed join retains this entire owner. */
    for (size_t i=0;i<io->tunnel_count;++i) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,i);
        /* Direct encrypt workers borrow this tunnel's descriptor. */
        if (nc_rx_decrypt_stop(member->rx_decrypt)<0) cleanup_error(&result,"RX_decrypt_stop");
        if (nc_tx_encrypt_stop(member->tx_encrypt)<0) cleanup_error(&result,"TX_encrypt_stop");
    }
    if (nc_udp_sender_stop(io->udp_sender)<0) cleanup_error(&result,"UDP_sender_stop");
    if (nc_tun_writer_stop(io->tun_writer)<0) cleanup_error(&result,"TUN_writer_stop");
    if (nc_tun_writer_stop(io->tun_writer2)<0) cleanup_error(&result,"TUN_writer_stop");
    for (size_t i=0;i<io->tunnel_count;++i)
        if (nc_udp_reader_stop(nc_linux_tunnel_at(io,i))!=NC_OK) cleanup_error(&result,"UDP_reader_stop");
    if (!nc_linux_workers_joined(io)) {
        fprintf(stderr,"error field=UDP_reader_join line=0 code=SYS reason=owner_retained\n"); return NC_SYS;
    }
    tunnel_ring_close(t);
    for (size_t i=1;i<io->tunnel_count;++i) tunnel_ring_close(nc_linux_tunnel_at(io,i));
    nc_packet8_close(io->packet8); io->packet8=NULL;
    if (io->tun_writer_gso_tcp && io->tun_packet.gso_fd>=0) {
        if (close(io->tun_packet.gso_fd)<0) cleanup_error(&result,"TUN_gso_close");
        io->tun_packet.gso_fd=-1;
    }
    if (io->tun_writer_path==NC_TUN_WRITER_PATH_PACKET && io->tun_packet.secondary_packet_fd>=0) {
        if (close(io->tun_packet.secondary_packet_fd)<0) cleanup_error(&result,"TUN_packet2_close");
        io->tun_packet.secondary_packet_fd=-1;
    }
    if (io->tun_writer_tx_ring) {
        nc_tun_owner_flush(io);
        tun_tx_ring_close_one(&io->tun_tx_ring[0],&result);
        tun_tx_ring_close_one(&io->tun_tx_ring[1],&result);
        tun_tx_ring_close_one(&io->tun_tx_ring_owner,&result);
    }
    nc_packet8_path_close(io->tun_packet_path); io->tun_packet_path=NULL;
    if (io->egress.nl>=0) nc_nl_egress_close(io);
    while (io->owned_count) {
        const nc_owned_route *r=&io->routes[--io->owned_count];
        if (nc_nl_route(io,r,false)!=NC_OK) fprintf(stderr,"warning field=route_cleanup line=0 code=SYS\n");
    }
    if (io->tun>=0 && io->tun_index && io->tun_name[0]) {
        /* Lifetime of our exclusive TUN, including the short route-cleanup
         * tail. TX is kernel -> read(), RX is write() -> kernel. txqlen is
         * the configured limit, not occupancy or a queue high-water mark.
         * This last optional transaction cannot poison route cleanup with a
         * late reply. Its failure must not replace a primary cleanup errno. */
        int saved_errno=errno; nc_tun_diagnostics d=nc_nl_tun_diagnostics(io);
        fprintf(stderr,"io_diag tun_stats_ok=%u tun_rx_packets=%" PRIu64 " tun_tx_packets=%" PRIu64
                " tun_rx_bytes=%" PRIu64 " tun_tx_bytes=%" PRIu64 " tun_rx_errors=%" PRIu64 " tun_tx_errors=%" PRIu64
                " tun_rx_dropped=%" PRIu64 " tun_tx_dropped=%" PRIu64 " tun_txqlen_ok=%u tun_txqlen=%" PRIu32 "\n",
                (unsigned)d.stats_ok,d.rx_packets,d.tx_packets,d.rx_bytes,d.tx_bytes,d.rx_errors,d.tx_errors,
                d.rx_dropped,d.tx_dropped,(unsigned)d.txqlen_ok,d.txqlen);
        errno=saved_errno;
    }
    if (io->signal>=0 && close(io->signal)<0) cleanup_error(&result,"signal_close");
    if (io->nl>=0 && close(io->nl)<0) cleanup_error(&result,"netlink_close");
    if (io->tun>=0 && close(io->tun)<0) cleanup_error(&result,"TUN_close");
    tunnel_socket_close(t,&result);
    for (size_t i=io->tunnel_count;i>1;--i) tunnel_socket_close(nc_linux_tunnel_at(io,i-1),&result);
    if (nc_tun_writer_destroy(io->tun_writer)<0) cleanup_error(&result,"TUN_writer_destroy");
    io->tun_writer=NULL;
    if (nc_tun_writer_destroy(io->tun_writer2)<0) cleanup_error(&result,"TUN_writer_destroy");
    io->tun_writer2=NULL;
    if (nc_udp_sender_destroy(io->udp_sender)<0) cleanup_error(&result,"UDP_sender_destroy");
    io->udp_sender=NULL;
    for (size_t i=0;i<io->tunnel_count;++i) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,i);
        if (nc_rx_decrypt_destroy(member->rx_decrypt)<0) cleanup_error(&result,"RX_decrypt_destroy");
        member->rx_decrypt=NULL;
        if (nc_tx_encrypt_destroy(member->tx_encrypt)<0) cleanup_error(&result,"TX_encrypt_destroy");
        member->tx_encrypt=NULL;
        udp_rx_free_mmsg_swap(member);
    }
    if (nc_linux_affinity_restore(io)<0) {
        if (!io->cpu_affinity_auto) cleanup_error(&result,"cpu_affinity_restore");
        else if (!io->cpu_auto_disabled)
            fprintf(stderr,"warning field=cpu_affinity_auto operation=restore errno=%d disabled=1\n",errno);
    }
    tunnel_reorder_close(t);
    for (size_t i=1;i<io->tunnel_count;++i) tunnel_reorder_close(nc_linux_tunnel_at(io,i));
    if (io->extra_tunnels) {
        nc_wipe(io->extra_tunnels,(io->tunnel_count-1)*sizeof *io->extra_tunnels);
        free(io->extra_tunnels);
    }
    if (io->multi_pending_ip) {
        nc_wipe(io->multi_pending_ip,io->tunnel_count*NC_LINUX_TUN_READ_MAX);free(io->multi_pending_ip);
    }
    if (io->tun_rx_gso_buf) {
        nc_wipe(io->tun_rx_gso_buf,sizeof(struct virtio_net_hdr)+65536u);free(io->tun_rx_gso_buf);
    }
    nc_wipe(io,sizeof *io); free(io);
    return result;
}
int nc_linux_affinity_restore(nc_linux *io) {
    int error=0;
    /* Restore live TIDs before STOP/join; a failed restoration remains active
     * for rollback/exit retry. Joined threads no longer carry a live mask. */
    if (io->cpu_affinity_owner_only) {
        if (io->cpu_sender_mask_active) {
            if (nc_udp_sender_joined(io->udp_sender) ||
                nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original)==0) io->cpu_sender_mask_active=false;
            else error=errno;
        }
        if (io->cpu_writer2_mask_active) {
            if (nc_tun_writer_joined(io->tun_writer2) ||
                nc_tun_writer_repin(io->tun_writer2,-1,&io->cpu_original)==0) io->cpu_writer2_mask_active=false;
            else if (!error) error=errno;
        }
        if (io->cpu_writer_mask_active) {
            if (nc_tun_writer_joined(io->tun_writer) ||
                nc_tun_writer_repin(io->tun_writer,-1,&io->cpu_original)==0) io->cpu_writer_mask_active=false;
            else if (!error) error=errno;
        }
    }
    if (io->cpu_decrypt_mask_active) {
        if (nc_rx_decrypt_joined(io->tunnel.rx_decrypt) ||
            nc_rx_decrypt_set_mask(io->tunnel.rx_decrypt,&io->cpu_original)==0) io->cpu_decrypt_mask_active=false;
        else if (!error) error=errno;
    }
    if (io->cpu_encrypt_mask_active) {
        if (nc_tx_encrypt_joined(io->tunnel.tx_encrypt) ||
            nc_tx_encrypt_set_mask(io->tunnel.tx_encrypt,&io->cpu_original)==0) io->cpu_encrypt_mask_active=false;
        else if (!error) error=errno;
    }
    if (io->cpu_owner_active) {
        if (nc_cpu_affinity_restore(&io->cpu_original)==0) io->cpu_owner_active=false;
        else if (!error) error=errno;
    }
    if (error) { errno=error;return -1; }
    return 0;
}
static nc_status io_error(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ? NC_AGAIN : NC_SYS; }
/* Send is owner-only; receive belongs exclusively to its configured reader.
 * Keep their counters disjoint until the reader has joined.
 * A failed send counts as a datagram lost on the network: a missing route fails
 * on every attempt, so holding it as AGAIN would spin on an always-ready POLLOUT. */
static nc_status udp_error(nc_linux_tunnel *t,bool receive) {
    if (t->udp_connect && (errno==ECONNREFUSED || errno==EHOSTUNREACH || errno==ENETUNREACH)) {
        nc_counter_add(receive ? &t->udp_rx_icmp_errors : &t->udp_icmp_errors,1);
        return receive ? NC_AGAIN : NC_OK;
    }
    return io_error();
}
nc_status nc_udp_send(nc_linux *io,nc_linux_tunnel *t,nc_endpoint to,nc_span data) {
    if (!io || t->udp<0 || !to.port || (!data.data && data.len) || data.len>NC_LINUX_WIRE_MAX) return NC_INVALID;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(to.port)}; memcpy(&a.sin_addr,to.ipv4,4);
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_before=errno;
    nc_syscall_token nc_diag_token=nc_syscall_diag_enter(NC_SYSCALL_UDP_SEND);
    errno=nc_diag_errno_before;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token pipeline_token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_SEND);
#endif
    bool connected=t->udp_connect && to.port==t->udp_endpoint.port &&
        !memcmp(to.ipv4,t->udp_endpoint.ipv4,4);
    ssize_t n=connected ? (t->udp_syscall_cheap ? write(t->udp,data.data,data.len) : send(t->udp,data.data,data.len,MSG_DONTWAIT)) :
        sendto(t->udp,data.data,data.len,MSG_DONTWAIT,(const struct sockaddr *)&a,sizeof a);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(&io->pipeline_profile,pipeline_token);
    if (n>=0 && (size_t)n==data.len)
        nc_pipeline_count(&io->pipeline_profile,NC_PIPELINE_UDP_SENT_PACKETS,1);
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_after=errno;
    nc_syscall_diag_leave(nc_diag_token,(int64_t)n,nc_diag_errno_after);
    errno=nc_diag_errno_after;
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
    if (n<0) { int error=errno; nc_cpu_returned_eintr(io,t,3,error); }
#endif
    return n<0 ? udp_error(t,false) : (size_t)n==data.len ? NC_OK : NC_SYS;
}
static bool udp_receive_control(const nc_udp_control *control,size_t len,size_t total,unsigned *segment,
        uint32_t *drops,bool *have_drops) {
    *segment=0;
    if (have_drops) *have_drops=false;
    if (len>sizeof control->bytes) return false;
    size_t offset=0;
    while (offset<len) {
        size_t remaining=len-offset;
        if (remaining<sizeof(struct cmsghdr)) return false;
        struct cmsghdr header; memcpy(&header,control->bytes+offset,sizeof header);
        if (header.cmsg_len<CMSG_LEN(0) || header.cmsg_len>remaining) return false;
        if (header.cmsg_level==IPPROTO_UDP && header.cmsg_type==UDP_GRO) {
            int value=0;
            if (*segment || header.cmsg_len!=CMSG_LEN(sizeof value)) return false;
            memcpy(&value,control->bytes+offset+CMSG_LEN(0),sizeof value);
            if (value<=0 || value>NC_LINUX_WIRE_MAX || (size_t)value>total) return false;
            *segment=(unsigned)value;
        } else if (have_drops && header.cmsg_level==SOL_SOCKET && header.cmsg_type==SO_RXQ_OVFL) {
            if (*have_drops || header.cmsg_len!=CMSG_LEN(sizeof *drops)) return false;
            memcpy(drops,control->bytes+offset+CMSG_LEN(0),sizeof *drops);
            *have_drops=true;
        }
        size_t step=CMSG_ALIGN(header.cmsg_len);
        if (step<header.cmsg_len) return false;
        /* Last cmsg may omit some/all alignment padding. Never interpret
         * those at-most alignment-1 bytes as another partial header. */
        if (step>=remaining) return true;
        offset+=step;
    }
    return true;
}
static nc_status udp_rx_drop(nc_linux_tunnel *t,unsigned i) {
    udp_rx_slot_clear(t,i); ++t->udp_rx.next; return NC_DROP;
}
/* At most two free contiguous regions exist in the byte ring. A syscall
 * needs full 64 KiB windows, even if the next returned object will be tiny.
 * A short suffix becomes padding only if a receive actually wraps into the
 * free prefix; the first new record owns it until FIFO release. */
static unsigned udp_rx_windows(nc_linux_tunnel *t,size_t *base,size_t *padding) {
    unsigned live=t->udp_rx.count-t->udp_rx.next;
    if (live==NC_LINUX_RX_RECORDS) return 0;
    if (t->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
        unsigned windows=0,first=t->udp_rx.count%NC_LINUX_RX_RECORDS;
        for (unsigned id=0;id<NC_LINUX_RX_LARGE;++id) windows+=!(t->udp_rx.large_used_mask&(1u<<id));
        if (windows>NC_LINUX_RX_RECORDS-live) windows=NC_LINUX_RX_RECORDS-live;
        if (windows>NC_LINUX_RX_RECORDS-first) windows=NC_LINUX_RX_RECORDS-first;
        *base=*padding=0; return windows;
    }
    size_t stride=udp_rx_window_stride(t);
    size_t free_bytes=sizeof t->udp_rx.data-t->udp_rx.used;
    size_t tail=t->udp_rx.tail,head=t->udp_rx.head;
    size_t contiguous=tail<head ? head-tail : sizeof t->udp_rx.data-tail;
    if (contiguous>free_bytes) contiguous=free_bytes;
    *base=tail; *padding=0;
    if (contiguous<stride && tail>head && head>=stride) {
        *base=0; *padding=sizeof t->udp_rx.data-tail; contiguous=head;
    }
    unsigned windows=(stride==NC_LINUX_RX_SMALL) ? (unsigned)(contiguous/NC_LINUX_RX_SMALL)
        : (stride==NC_LINUX_AGGREGATE_MAX) ? (unsigned)(contiguous/NC_LINUX_AGGREGATE_MAX)
        : (unsigned)(contiguous/stride);
    unsigned first=t->udp_rx.count%NC_LINUX_RX_RECORDS;
    if (windows>NC_LINUX_RX_BATCH) windows=NC_LINUX_RX_BATCH;
    if (windows>NC_LINUX_RX_RECORDS-live) windows=NC_LINUX_RX_RECORDS-live;
    /* The syscall's metadata array, like its byte windows, is contiguous. */
    if (windows>NC_LINUX_RX_RECORDS-first) windows=NC_LINUX_RX_RECORDS-first;
    return windows;
}
/* Only free records reach staging. Provisional large ownership is disjoint
 * from every queued record; it is rolled back even after a short syscall. */
static void udp_rx_split_prepare(nc_linux_tunnel *t,unsigned i) {
    unsigned id=0;
    while (t->udp_rx.large_used_mask&(1u<<id)) ++id;
    t->udp_rx.large_used_mask|=(uint16_t)(1u<<id); t->udp_rx.large_id[i]=(uint8_t)id;
    t->udp_rx.split_vectors[i][1].iov_base=t->udp_rx.data+NC_LINUX_RX_LARGE_BASE+
        (size_t)id*NC_LINUX_AGGREGATE_MAX+NC_LINUX_RX_SMALL;
}
static void udp_rx_split_cancel(nc_linux_tunnel *t,unsigned i,bool dirty) {
    unsigned id=t->udp_rx.large_id[i];
    if (dirty) {
        nc_wipe(t->udp_rx.split_vectors[i][0].iov_base,NC_LINUX_RX_SMALL);
        nc_wipe(t->udp_rx.split_vectors[i][1].iov_base,NC_LINUX_AGGREGATE_MAX-NC_LINUX_RX_SMALL);
        nc_wipe(&t->udp_rx.from[i],sizeof t->udp_rx.from[i]);
        nc_wipe(&t->udp_rx.control[i],sizeof t->udp_rx.control[i]);
    }
    t->udp_rx.large_used_mask&=(uint16_t)~(1u<<id); udp_rx_empty_metadata(t,i);
}
static void udp_rx_split_publish(nc_linux_tunnel *t,unsigned i,size_t len) {
    unsigned id=t->udp_rx.large_id[i]; size_t start=(size_t)i*NC_LINUX_RX_SMALL;
    if (len>NC_LINUX_RX_SMALL) {
        size_t large=NC_LINUX_RX_LARGE_BASE+(size_t)id*NC_LINUX_AGGREGATE_MAX;
        memcpy(t->udp_rx.data+large,t->udp_rx.data+start,NC_LINUX_RX_SMALL);
        start=large; /* Both copies are public wire data. */
        t->udp_rx.used+=NC_LINUX_AGGREGATE_MAX;
    } else {
        t->udp_rx.large_used_mask&=(uint16_t)~(1u<<id); t->udp_rx.large_id[i]=UINT8_MAX;
        t->udp_rx.used+=NC_LINUX_RX_SMALL;
    }
    t->udp_rx.start[i]=start; t->udp_rx.reserved[i]=(len+63)&~(size_t)63;
}
static bool udp_rx_has_records_locked(void *owner) {
    nc_linux_tunnel *t=owner; return t->udp_rx.next!=t->udp_rx.count;
}
static bool udp_rx_can_fill_locked(void *owner) {
    nc_linux_tunnel *t=owner; size_t base=0,padding=0;
    return !t->udp_rx.reader_reserve.windows && t->udp_rx.terminal!=NC_SYS && udp_rx_windows(t,&base,&padding)!=0;
}
/* The cheap path calls this once per window. Attribution and call counts still
 * describe actual syscalls, while batch/message counters describe publication. */
static ssize_t udp_rx_syscall_raw(nc_linux *io,nc_linux_tunnel *t,unsigned first,unsigned windows) {
    (void)io; /* Used only by optional owner pipeline diagnostics. */
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_before=errno;
    nc_syscall_token nc_diag_token=nc_syscall_diag_enter(NC_SYSCALL_UDP_RECV);
    errno=nc_diag_errno_before;
#endif
#ifdef NC_PIPELINE_PROFILE
    /* This refill also runs in RX-thread mode. That separate worker has
     * no owner profile: never touch main-owned observer state there. */
    nc_pipeline_profile *pipeline=t->udp_rx_reader==NC_UDP_RX_INLINE ? &io->pipeline_profile : NULL;
    nc_pipeline_token pipeline_token=nc_pipeline_enter(pipeline,NC_PIPELINE_RECEIVE);
#endif
    ssize_t n=(t->udp_syscall_cheap && !t->udp_syscall_mmsg) ?
        read(t->udp,t->udp_rx.vectors[first].iov_base,NC_LINUX_AGGREGATE_MAX) :
        recvmmsg(t->udp,t->udp_rx.messages+first,windows,MSG_DONTWAIT,NULL);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(pipeline,pipeline_token);
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_after=errno;
    nc_syscall_diag_leave(nc_diag_token,(int64_t)n,nc_diag_errno_after);
    errno=nc_diag_errno_after;
#endif
    return n;
}
static ssize_t udp_rx_syscall(nc_linux *io,nc_linux_tunnel *t,unsigned first,unsigned windows) {
    nc_counter_add(&t->udp_rx_calls,1);
    return udp_rx_syscall_raw(io,t,first,windows);
}
/* The synchronous path retains its original allocation and syscalls. */
static int udp_rx_one_batch(nc_linux *io,nc_linux_tunnel *t,bool *short_batch) {
    if (short_batch) *short_batch=false;
    t->udp_rx.drained=t->udp_rx.eagain=false;
    size_t base=0,padding=0; unsigned windows=udp_rx_windows(t,&base,&padding);
    if (!windows) { errno=EAGAIN; return 0; }
    bool split=t->udp_rx_layout==NC_UDP_RX_SPLIT2K;
    size_t stride=udp_rx_window_stride(t);
    nc_status terminal=NC_AGAIN; int error=EAGAIN; unsigned added=0;
    do {
        unsigned first=t->udp_rx.count%NC_LINUX_RX_RECORDS;
        for (unsigned j=0;j<windows;++j) {
            unsigned i=first+j; struct mmsghdr *m=&t->udp_rx.messages[i];
            if (split) udp_rx_split_prepare(t,i);
            else if (t->udp_rx.mmsg_bufs) {
                t->udp_rx.vectors[i].iov_base=t->udp_rx.mmsg_bufs[i]+NC_TUN_WRITER_SWAP_HEADROOM;
                t->udp_rx.vectors[i].iov_len=stride;
            } else {
                t->udp_rx.vectors[i].iov_base=t->udp_rx.data+base+(size_t)j*stride;
                t->udp_rx.vectors[i].iov_len=stride;
            }
            if (t->udp_syscall_mmsg) {
                m->msg_hdr.msg_name=NULL; m->msg_hdr.msg_namelen=0;
                m->msg_hdr.msg_control=NULL; m->msg_hdr.msg_controllen=0;
            } else {
                m->msg_hdr.msg_namelen=sizeof t->udp_rx.from[i];
                m->msg_hdr.msg_controllen=sizeof t->udp_rx.control[i].bytes;
            }
            m->msg_hdr.msg_flags=0; m->msg_len=0;
        }
        int n;
        if (!t->udp_syscall_cheap || t->udp_syscall_mmsg) n=(int)udp_rx_syscall(io,t,first,windows);
        else {
            n=0; size_t packed=0;
            for (unsigned j=0;j<windows;++j) {
                unsigned i=first+j;
                /* Each admitted read still owns a full aggregate-sized free
                 * window. Earlier reads can only shrink their reservations,
                 * so the packed position cannot reach the live ring prefix. */
                t->udp_rx.vectors[i].iov_base=t->udp_rx.data+base+packed;
                ssize_t bytes=udp_rx_syscall(io,t,i,1);
                if (bytes<0) {
                    t->udp_rx.drained=t->udp_rx.eagain=errno==EAGAIN || errno==EWOULDBLOCK;
                    if (!n) n=-1;
                    else {
                        /* Publish successful reads before exposing the first
                         * trailing error, including fatal errors and ICMP. */
                        error=errno; terminal=udp_error(t,true);
#ifdef NC_CPU_ATTRIBUTION_DIAG
                        nc_cpu_returned_eintr(io,t,2,error);
#endif
                    }
                    break;
                }
                struct mmsghdr *m=&t->udp_rx.messages[i];
                m->msg_len=(unsigned)bytes; m->msg_hdr.msg_controllen=0;
                packed+=((size_t)bytes+63)&~(size_t)63;
                t->udp_rx.from[i]=(struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(t->udp_endpoint.port)};
                memcpy(&t->udp_rx.from[i].sin_addr,t->udp_endpoint.ipv4,4);
                ++n; /* A zero-length UDP datagram occupies its own record. */
            }
        }
        if (n<0) {
            error=errno; terminal=udp_error(t,true);
            t->udp_rx.drained=t->udp_rx.eagain=error==EAGAIN || error==EWOULDBLOCK;
#ifdef NC_CPU_ATTRIBUTION_DIAG
            nc_cpu_returned_eintr(io,t,2,error);
#endif
            for (unsigned j=0;j<windows;++j) {
                if (split) udp_rx_split_cancel(t,first+j,false);
                else udp_rx_empty_metadata(t,first+j);
            }
            break;
        }
        if (!n || (unsigned)n>windows) {
            /* Unknown dirty count belongs only to these free staging windows.
             * Never erase the occupied prefix or a live wrapped aggregate. */
            if (!split) {
                if (t->udp_rx.mmsg_bufs) {
                    for (unsigned j=0;j<windows;++j)
                        nc_wipe(t->udp_rx.mmsg_bufs[first+j],t->udp_rx.mmsg_buf_alloc);
                } else nc_wipe(t->udp_rx.data+base,(size_t)windows*stride);
            }
            for (unsigned j=0;j<windows;++j) {
                unsigned i=first+j;
                if (split) { udp_rx_split_cancel(t,i,true); continue; }
                if (!t->udp_syscall_mmsg) {
                    nc_wipe(&t->udp_rx.from[i],sizeof t->udp_rx.from[i]);
                    nc_wipe(&t->udp_rx.control[i],sizeof t->udp_rx.control[i]);
                }
                udp_rx_empty_metadata(t,i);
            }
            terminal=NC_SYS; error=EPROTO; break;
        }
        nc_counter_add(&t->udp_rx_batches,1); nc_counter_add(&t->udp_rx_messages,(unsigned)n);
        if ((uint64_t)n>t->udp_rx_max_batch) t->udp_rx_max_batch=(unsigned)n;
        size_t packed=0;
        for (unsigned j=0;j<(unsigned)n;++j) {
            unsigned i=first+j; size_t len=t->udp_rx.messages[i].msg_len;
            if (len>stride) len=stride;
            if (split) { udp_rx_split_publish(t,i,len); continue; }
            if (t->udp_syscall_mmsg) {
                size_t dst=base+(size_t)j*stride;
                t->udp_rx.start[i]=dst; t->udp_rx.reserved[i]=stride+(j ? 0 : padding);
                packed+=stride;
                continue;
            }
            size_t src=base+(size_t)j*NC_LINUX_AGGREGATE_MAX,dst=base+packed;
            uint8_t *arena=t->udp_rx.data;
            /* Cheap reads already land at dst. Legacy batch results alone
             * need packing; stale copies contain only public wire data. */
            if (!t->udp_syscall_cheap && src!=dst) memmove(arena+dst,arena+src,len);
            size_t reserved=(len+63)&~(size_t)63;
            t->udp_rx.start[i]=dst; t->udp_rx.reserved[i]=reserved+(j ? 0 : padding);
            t->udp_rx.vectors[i].iov_base=arena+dst; packed+=reserved;
        }
        if (!split) {
            t->udp_rx.tail=(base+packed)%sizeof t->udp_rx.data;
            t->udp_rx.used+=padding+packed;
        }
        t->udp_rx.count+=(unsigned)n; added+=(unsigned)n;
        if (short_batch) *short_batch=(unsigned)n<windows;
        if (!t->udp_syscall_cheap || t->udp_syscall_mmsg) t->udp_rx.drained=(unsigned)n<windows;
        for (unsigned j=(unsigned)n;j<windows;++j) {
            if (split) udp_rx_split_cancel(t,first+j,false);
            else udp_rx_empty_metadata(t,first+j);
        }
        if (t->udp_rx.used>t->udp_rx_arena_high_water) t->udp_rx_arena_high_water=t->udp_rx.used;
    } while (false);
    t->udp_rx.terminal=terminal; t->udp_rx.terminal_errno=error;
    if (added && t->udp_rx_reader==NC_UDP_RX_THREAD) {
        nc_counter_add(&t->udp_rx_prefills,1);
        if (added>t->udp_rx_max_prefill) t->udp_rx_max_prefill=added;
    }
    errno=error; return added ? (int)added : terminal==NC_SYS ? -1 : 0;
}
/* Reserve metadata and full syscall windows, but leave count unchanged. The
 * sole consumer may release the entire published prefix during receive. */
static bool udp_rx_reader_reserve_locked(void *owner) {
    nc_linux_tunnel *t=owner;
    if (!udp_rx_can_fill_locked(t)) return false;
    size_t base=0,padding=0;
    unsigned windows=udp_rx_windows(t,&base,&padding);
    unsigned first=t->udp_rx.count%NC_LINUX_RX_RECORDS;
    memset(&t->udp_rx.reader_reserve,0,sizeof t->udp_rx.reader_reserve);
    t->udp_rx.reader_reserve.first=first;
    t->udp_rx.reader_reserve.windows=windows;
    t->udp_rx.reader_reserve.base=base;
    t->udp_rx.reader_reserve.padding=padding;
    t->udp_rx.reader_reserve.generation=t->generation;
    t->udp_rx.drained=t->udp_rx.eagain=false;
    bool split=t->udp_rx_layout==NC_UDP_RX_SPLIT2K;
    size_t stride=udp_rx_window_stride(t);
    for (unsigned j=0;j<windows;++j) {
        unsigned i=first+j; struct mmsghdr *m=&t->udp_rx.messages[i];
        if (split) udp_rx_split_prepare(t,i);
        else {
            t->udp_rx.vectors[i].iov_base=t->udp_rx.data+base+(size_t)j*stride;
            t->udp_rx.vectors[i].iov_len=stride;
        }
        if (t->udp_syscall_mmsg) {
            m->msg_hdr.msg_name=NULL; m->msg_hdr.msg_namelen=0;
            m->msg_hdr.msg_control=NULL; m->msg_hdr.msg_controllen=0;
        } else {
            m->msg_hdr.msg_namelen=sizeof t->udp_rx.from[i];
            m->msg_hdr.msg_controllen=sizeof t->udp_rx.control[i].bytes;
        }
        m->msg_hdr.msg_flags=0; m->msg_len=0;
    }
    if (!split) {
        size_t bytes=padding+(size_t)windows*stride;
        t->udp_rx.reader_reserve.bytes=bytes;
        t->udp_rx.used+=bytes;
        t->udp_rx.tail=(base+(size_t)windows*stride)%sizeof t->udp_rx.data;
    }
    nc_counter_add(&t->udp_rx_reader_batches,1);
    nc_counter_add(&t->udp_rx_reader_reserved,windows);
    return true;
}
/* No shared counters/cursors/ownership are touched here. Prepared metadata
 * and bytes belong exclusively to this unpublished reservation. */
static void udp_rx_reader_receive(void *owner) {
    nc_linux_tunnel *t=owner; nc_linux *io=t->rx_context.io;
    unsigned first=t->udp_rx.reader_reserve.first,windows=t->udp_rx.reader_reserve.windows;
    if (!t->udp_syscall_cheap || t->udp_syscall_mmsg) {
        ++t->udp_rx.reader_reserve.calls;
        int n=(int)udp_rx_syscall_raw(io,t,first,windows);
        if (n<0) t->udp_rx.reader_reserve.error=errno;
        else if (!n || (unsigned)n>windows) {
            t->udp_rx.reader_reserve.error=EPROTO;
            t->udp_rx.reader_reserve.malformed=true;
        } else {
            t->udp_rx.reader_reserve.received=(unsigned)n;
            t->udp_rx.reader_reserve.drained=(unsigned)n<windows;
        }
    } else {
        size_t packed=0,base=t->udp_rx.reader_reserve.base;
        for (unsigned j=0;j<windows;++j) {
            unsigned i=first+j;
            t->udp_rx.vectors[i].iov_base=t->udp_rx.data+base+packed;
            ++t->udp_rx.reader_reserve.calls;
            ssize_t bytes=udp_rx_syscall_raw(io,t,i,1);
            if (bytes<0) { t->udp_rx.reader_reserve.error=errno; break; }
            struct mmsghdr *m=&t->udp_rx.messages[i];
            m->msg_len=(unsigned)bytes; m->msg_hdr.msg_controllen=0;
            t->udp_rx.from[i]=(struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(t->udp_endpoint.port)};
            memcpy(&t->udp_rx.from[i].sin_addr,t->udp_endpoint.ipv4,4);
            packed+=((size_t)bytes+63)&~(size_t)63;
            ++t->udp_rx.reader_reserve.received;
        }
    }
    int error=t->udp_rx.reader_reserve.error;
    if (error) t->udp_rx.reader_reserve.drained=t->udp_rx.reader_reserve.eagain=error==EAGAIN || error==EWOULDBLOCK;
}
static int udp_rx_reader_publish_locked(void *owner,bool cancel) {
    nc_linux_tunnel *t=owner;
#ifdef NC_CPU_ATTRIBUTION_DIAG
    nc_linux *io=t->rx_context.io;
#endif
    unsigned first=t->udp_rx.reader_reserve.first,windows=t->udp_rx.reader_reserve.windows;
    unsigned received=t->udp_rx.reader_reserve.received;
    size_t base=t->udp_rx.reader_reserve.base,padding=t->udp_rx.reader_reserve.padding;
    int error=t->udp_rx.reader_reserve.error;
    bool split=t->udp_rx_layout==NC_UDP_RX_SPLIT2K;
    size_t stride=udp_rx_window_stride(t);
    bool malformed=t->udp_rx.reader_reserve.malformed;
    nc_counter_add(&t->udp_rx_calls,t->udp_rx.reader_reserve.calls);
    /* Lifecycle joins before changing generation/socket. Defensively discard
     * every unpublished record if that invariant is ever violated. */
    if (t->udp_rx.reader_reserve.generation!=t->generation) { cancel=true; error=ESTALE; }
    if (cancel) received=0;
    if (!split) {
        t->udp_rx.used-=t->udp_rx.reader_reserve.bytes;
        t->udp_rx.tail=(base+sizeof t->udp_rx.data-padding)%sizeof t->udp_rx.data;
        if (malformed) nc_wipe(t->udp_rx.data+base,(size_t)windows*stride);
    }
    size_t packed=0;
    for (unsigned j=0;j<received;++j) {
        unsigned i=first+j; size_t len=t->udp_rx.messages[i].msg_len;
        if (len>stride) len=stride;
        if (split) { udp_rx_split_publish(t,i,len); continue; }
        if (t->udp_syscall_mmsg) {
            size_t dst=base+(size_t)j*stride;
            t->udp_rx.start[i]=dst; t->udp_rx.reserved[i]=stride+(j ? 0 : padding);
            packed+=stride;
            continue;
        }
        size_t src=base+(size_t)j*NC_LINUX_AGGREGATE_MAX,dst=base+packed;
        if (!t->udp_syscall_cheap && src!=dst) memmove(t->udp_rx.data+dst,t->udp_rx.data+src,len);
        size_t reserved=(len+63)&~(size_t)63;
        t->udp_rx.start[i]=dst; t->udp_rx.reserved[i]=reserved+(j ? 0 : padding);
        t->udp_rx.vectors[i].iov_base=t->udp_rx.data+dst; packed+=reserved;
    }
    if (received) {
        if (!split) {
            t->udp_rx.used+=padding+packed;
            t->udp_rx.tail=(base+packed)%sizeof t->udp_rx.data;
        }
        t->udp_rx.count+=received;
        nc_counter_add(&t->udp_rx_batches,1); nc_counter_add(&t->udp_rx_messages,received);
        nc_counter_add(&t->udp_rx_prefills,1); nc_counter_add(&t->udp_rx_reader_published,received);
        if (received>t->udp_rx_max_batch) t->udp_rx_max_batch=received;
        if (received>t->udp_rx_max_prefill) t->udp_rx_max_prefill=received;
        if (t->udp_rx.used>t->udp_rx_arena_high_water) t->udp_rx_arena_high_water=t->udp_rx.used;
    }
    for (unsigned j=received;j<windows;++j) {
        unsigned i=first+j;
        if (split) udp_rx_split_cancel(t,i,malformed);
        if (!t->udp_syscall_mmsg) {
            nc_wipe(&t->udp_rx.from[i],sizeof t->udp_rx.from[i]);
            nc_wipe(&t->udp_rx.control[i],sizeof t->udp_rx.control[i]);
        }
        udp_rx_empty_metadata(t,i);
    }
    if (!split && !t->udp_rx.used) t->udp_rx.head=t->udp_rx.tail=0;
    t->udp_rx.drained=!cancel && t->udp_rx.reader_reserve.drained;
    t->udp_rx.eagain=!cancel && t->udp_rx.reader_reserve.eagain;
    memset(&t->udp_rx.reader_reserve,0,sizeof t->udp_rx.reader_reserve);
    nc_status terminal=NC_AGAIN;
    if (error) {
        errno=error; terminal=malformed ? NC_SYS : udp_error(t,true);
#ifdef NC_CPU_ATTRIBUTION_DIAG
        nc_cpu_returned_eintr(io,t,2,error);
#endif
    } else error=EAGAIN;
    /* A consumer-side fatal is sticky even if it arose during receive. */
    if (t->udp_rx.terminal!=NC_SYS) {
        t->udp_rx.terminal=terminal; t->udp_rx.terminal_errno=error;
    }
    errno=error;
    return terminal==NC_SYS ? -1 : (int)received;
}
static inline __attribute__((always_inline)) void udp_refill_impl(nc_linux *io,nc_linux_tunnel *t,unsigned max_calls) {
    if (!io || t->udp_rx_ring.ready || t->udp_rx_reader==NC_UDP_RX_THREAD || t->tun_pending_len || t->udp_rx.lease.owner || t->udp_rx.terminal==NC_SYS) return;
    if (!udp_rx_can_fill_locked(t)) return;
    nc_udp_stamp started=nc_udp_diag_refill_begin(t); unsigned added=0;
    for (unsigned calls=0;calls<max_calls && udp_rx_can_fill_locked(t);++calls) {
        bool short_batch=false;
        int n=udp_rx_one_batch(io,t,&short_batch); if (n<=0) break; added+=(unsigned)n;
        /* Level-triggered poll will observe a later datagram or POLLERR.
         * A full batch still needs another syscall to drain the socket. */
        if (short_batch) break;
    }
    nc_udp_diag_refill_end(t,started);
    if (added) {
        nc_counter_add(&t->udp_rx_prefills,1);
        if (added>t->udp_rx_max_prefill) t->udp_rx_max_prefill=added;
    }
}
void nc_udp_refill(nc_linux *io,nc_linux_tunnel *t) {
    udp_refill_impl(io,t,NC_LINUX_RX_RECORDS);
}
void nc_udp_refill_group(nc_linux *io,nc_linux_tunnel *t) {
    udp_refill_impl(io,t,1);
}
nc_status nc_udp_reader_start(nc_linux *io,nc_linux_tunnel *t) {
    if (!io) return NC_INVALID;
    if (t->udp_rx_reader==NC_UDP_RX_INLINE) return NC_OK;
    if (!t->rx_worker) {
        nc_rx_worker_ops ops={.has_records=udp_rx_has_records_locked,.has_capacity=udp_rx_can_fill_locked,
            .reserve=udp_rx_reader_reserve_locked,.receive=udp_rx_reader_receive,
            .publish=udp_rx_reader_publish_locked,.lock_waits=&t->udp_rx_reader_lock_waits};
        t->rx_context.io=io;t->rx_context.t=t;
        if (nc_rx_worker_create(t,ops,&t->rx_worker)<0) return errno==ENOMEM ? NC_NOMEM : NC_SYS;
    }
    /* A failed lazy startup setup retains the created worker. Reapply the
     * requested role on retry instead of silently starting it unconfigured. */
    if (io->cpu_rx_set && nc_rx_worker_set_cpu(t->rx_worker,io->cpu_rx)<0) return NC_SYS;
    if (!io->sched_rx_idle && io->nice_owner_set && nc_rx_worker_set_nice(t->rx_worker,io->nice_original)<0) return NC_SYS;
    if (io->sched_rx_idle && nc_rx_worker_set_sched_idle(t->rx_worker)<0) return NC_SYS;
    if (nc_rx_worker_start(t->rx_worker,t->udp,t->generation)<0) return errno==ENOMEM ? NC_NOMEM : NC_SYS;
    return NC_OK;
}
nc_status nc_udp_reader_stop(nc_linux_tunnel *t) {
    if (!t) return NC_INVALID;
    if (!t->rx_worker) return NC_OK;
    return nc_rx_worker_stop(t->rx_worker)<0 ? NC_SYS : NC_OK;
}
int nc_udp_reader_error(nc_linux_tunnel *t) {
    if (!t->rx_worker) return 0;
    nc_rx_worker_lock(t->rx_worker); int error=nc_rx_worker_error_locked(t->rx_worker);
    nc_rx_worker_unlock(t->rx_worker); return error;
}
static bool udp_rx_buffered_locked(nc_linux_tunnel *t) {
    if (udp_rx_has_records_locked(t)) return true;
    if (t->udp_rx_reader==NC_UDP_RX_THREAD)
        return t->udp_rx.terminal==NC_SYS || (t->rx_worker && nc_rx_worker_error_locked(t->rx_worker));
    return t->udp_rx.terminal!=NC_OK;
}
bool nc_udp_buffered(nc_linux_tunnel *t) {
    if (t->udp_rx_ring.ready) return udp_ring_available(t);
    if (t->rx_worker) nc_rx_worker_lock(t->rx_worker);
    bool yes=udp_rx_buffered_locked(t);
    if (t->rx_worker) nc_rx_worker_unlock(t->rx_worker);
    return yes;
}
bool nc_udp_retained(nc_linux_tunnel *t) {
    if (t->udp_rx_ring.ready) return udp_ring_available(t);
    if (t->rx_worker) nc_rx_worker_lock(t->rx_worker);
    bool yes=udp_rx_has_records_locked(t);
    if (t->rx_worker) nc_rx_worker_unlock(t->rx_worker);
    return yes;
}
static bool udp_rx_idle_locked(nc_linux_tunnel *t) {
    const nc_udp_lease *lease=&t->udp_rx.lease;
    if (lease->owner && (lease->owner!=t || lease->generation!=t->generation)) return false;
    if (t->udp_rx_ring.ready) {
        unsigned next=t->udp_rx_ring.next;
        if (lease->owner) {
            if (!lease->ring || lease->record!=next) return false;
            next=(next+1)&(t->udp_rx_ring.frames-1);
        }
        return !(__atomic_load_n(&udp_ring_header(t,next)->tp_status,__ATOMIC_ACQUIRE)&TP_STATUS_USER);
    }
    if (t->udp_rx.reader_reserve.windows || !t->udp_rx.drained || t->udp_rx.terminal==NC_SYS) return false;
    if (!lease->owner) return t->udp_rx.next==t->udp_rx.count;
    if (lease->ring || lease->record!=t->udp_rx.next || t->udp_rx.count-t->udp_rx.next!=1) return false;
    unsigned i=t->udp_rx.next%NC_LINUX_RX_RECORDS;
    size_t total=t->udp_rx.messages[i].msg_len;
    return lease->offset<=total && lease->len==total-lease->offset;
}
bool nc_udp_rx_idle(nc_linux_tunnel *t) {
    if (!t || t->udp_rx_ring.fatal) return false;
    /* Keep inline's observation and syscall path exactly as before. */
    if (t->udp_rx_reader==NC_UDP_RX_INLINE) return udp_rx_idle_locked(t);
    if (t->udp_rx_reader!=NC_UDP_RX_THREAD || !t->rx_worker || t->udp<0) return false;
    int saved=errno;
    /* The owner alone can replace/close UDP. Probe before taking the arena
     * mutex: an in-flight reservation vetoes idle until publication. The
     * producer cannot remove a published record, so any work
     * present at the probe is caught either here or by the locked snapshot.
     * Arrivals after this observation are new work, as with inline RX. */
    struct pollfd fd={t->udp,POLLIN,0};
    bool empty=poll(&fd,1,0)==0 && !fd.revents;
    nc_rx_worker_lock(t->rx_worker);
    /* A stale drain, socket/worker error and zero-length datagram all veto
     * inline. Never hold the arena mutex across poll, even with timeout 0. */
    bool idle=empty && !nc_rx_worker_error_locked(t->rx_worker) && udp_rx_idle_locked(t);
    nc_rx_worker_unlock(t->rx_worker);
    errno=saved;
    return idle;
}
/* A service must know its whole short batch before its first delivery.
 * Count GRO datagrams without consuming control data or publishing a lease.
 * Stop at budget so saturated input never scans an entire retained arena. */
static bool udp_rx_short_batch_locked(nc_linux *io,nc_linux_tunnel *t,unsigned budget,unsigned *count) {
    if (t->udp_rx.lease.owner || t->udp_rx.reader_reserve.windows || !t->udp_rx.drained || !t->udp_rx.eagain ||
        t->udp_rx.terminal==NC_SYS) return false;
    unsigned records=t->udp_rx.count-t->udp_rx.next,datagrams=0;
    if (records>NC_LINUX_RX_RECORDS) return false;
    size_t stride=udp_rx_window_stride(t);
    for (unsigned j=0;j<records;++j) {
        unsigned i=(t->udp_rx.next+j)%NC_LINUX_RX_RECORDS;
        const struct mmsghdr *m=&t->udp_rx.messages[i];
        size_t total=m->msg_len,offset=t->udp_rx.offset[i];
        if (!total || total>stride || offset>=total ||
            m->msg_hdr.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) return false;
        if (t->udp_syscall_mmsg) {
            if (offset || total>NC_LINUX_WIRE_MAX) return false;
            if (1u>=budget-datagrams) return false;
            ++datagrams;
            continue;
        }
        const struct sockaddr_in *from=&t->udp_rx.from[i];
        if (m->msg_hdr.msg_namelen!=sizeof *from || from->sin_family!=AF_INET || !from->sin_port) return false;
        unsigned segment=t->udp_rx.segment[i];
        uint32_t drops=0;bool have_drops=false;
        if (!offset && !udp_receive_control(&t->udp_rx.control[i],m->msg_hdr.msg_controllen,total,&segment,
                &drops,io->tun_writer_gso_drop_ms ? &have_drops : NULL)) return false;
        if ((!segment && (offset || total>NC_LINUX_WIRE_MAX)) ||
            (segment && (segment>NC_LINUX_WIRE_MAX || segment>total || offset%segment))) return false;
        size_t remaining=total-offset;
        size_t attempts=segment ? (remaining+segment-1)/segment : 1;
        if (attempts>=budget-datagrams) return false;
        datagrams+=(unsigned)attempts;
    }
    *count=datagrams;return true;
}
bool nc_udp_rx_short_batch(nc_linux *io,nc_linux_tunnel *t,unsigned budget,unsigned *count) {
    if (count) *count=0;
    if (!t || !count || !budget || t->udp_rx_ring.fatal) return false;
    if (t->udp_rx_ring.requested) {
        if (!t->udp_rx_ring.ready || t->udp_rx.lease.owner || !t->udp_rx_ring.memory ||
            !t->udp_rx_ring.frames) return false;
        unsigned next=t->udp_rx_ring.next;
        for (unsigned n=0;n<budget && n<t->udp_rx_ring.frames;++n) {
            if (!(__atomic_load_n(&udp_ring_header(t,next)->tp_status,__ATOMIC_ACQUIRE)&TP_STATUS_USER)) {
                *count=n;return true;
            }
            next=(next+1)&(t->udp_rx_ring.frames-1);
        }
        return false;
    }
    if (t->udp_rx_reader==NC_UDP_RX_INLINE) return udp_rx_short_batch_locked(io,t,budget,count);
    if (t->udp_rx_reader!=NC_UDP_RX_THREAD || !t->rx_worker || t->udp<0) return false;
    nc_rx_worker_lock(t->rx_worker);
    bool short_batch=!nc_rx_worker_error_locked(t->rx_worker) && udp_rx_short_batch_locked(io,t,budget,count);
    nc_rx_worker_unlock(t->rx_worker);
    return short_batch;
}
/* One decoder serves both paths, including whole-aggregate refusal. dirty is
 * the legacy public rejected-read prefix; only the copying wrapper owns it. */
static inline __attribute__((always_inline)) nc_status udp_rx_acquire_impl(nc_linux *io,nc_linux_tunnel *t,nc_span *data,nc_endpoint *from,nc_udp_lease *lease,size_t *dirty,bool refill) {
    if (t->udp_rx.lease.owner) return NC_INVALID;
    *data=(nc_span){0}; *lease=(nc_udp_lease){0}; *dirty=0;
    if (t->udp_rx.serial==UINT64_MAX) { errno=EOVERFLOW; return NC_SYS; }
    if (refill && t->udp_rx_reader==NC_UDP_RX_INLINE && !udp_rx_buffered_locked(t)) nc_udp_refill(io,t);
    if (t->udp_rx.next==t->udp_rx.count) {
        nc_status status=t->udp_rx.terminal==NC_OK ? NC_AGAIN : t->udp_rx.terminal; int error=t->udp_rx.terminal_errno;
        if (t->udp_rx_reader==NC_UDP_RX_THREAD) {
            int worker_error=t->rx_worker ? nc_rx_worker_error_locked(t->rx_worker) : 0;
            if (worker_error) { status=NC_SYS; error=worker_error; }
        } else {
            /* Consuming a trailing observation resets the arena, not the
             * socket generation. Preserve its last real drain observation. */
            bool drained=t->udp_rx.drained,eagain=t->udp_rx.eagain;
            udp_rx_clear(t); t->udp_rx.drained=drained;t->udp_rx.eagain=eagain;
        }
        errno=error; return status;
    }
    unsigned i=t->udp_rx.next%NC_LINUX_RX_RECORDS; struct mmsghdr *m=&t->udp_rx.messages[i];
    size_t total=m->msg_len,offset=t->udp_rx.offset[i];
    size_t stride=udp_rx_window_stride(t);
    *dirty=total<stride ? total : stride;
    if (t->udp_syscall_mmsg) {
        if (m->msg_hdr.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) {
            nc_counter_add(&t->udp_gro_truncated,1); return udp_rx_drop(t,i);
        }
        if (!total || total>stride || total>NC_LINUX_WIRE_MAX || offset)
            return udp_rx_drop(t,i);
        *data=(nc_span){t->udp_rx.mmsg_bufs ? (t->udp_rx.mmsg_bufs[i]+NC_TUN_WRITER_SWAP_HEADROOM) :
            (t->udp_rx.data+t->udp_rx.start[i]),total};
        *from=t->udp_endpoint;
        *lease=(nc_udp_lease){.owner=t,.generation=t->generation,.serial=++t->udp_rx.serial,
            .record=t->udp_rx.next,.offset=0,.len=total};
        t->udp_rx.lease=*lease; return NC_OK;
    }
    const struct sockaddr_in *a=&t->udp_rx.from[i];
    if (!offset) {
        if (m->msg_hdr.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) {
            nc_counter_add(&t->udp_gro_truncated,1); return udp_rx_drop(t,i);
        }
        if (!total || total>NC_LINUX_AGGREGATE_MAX || m->msg_hdr.msg_namelen!=sizeof *a || a->sin_family!=AF_INET || !a->sin_port)
            return udp_rx_drop(t,i);
        unsigned segment=0;
        uint32_t drops=0;bool have_drops=false;
        if (!udp_receive_control(&t->udp_rx.control[i],m->msg_hdr.msg_controllen,total,&segment,
                &drops,io->tun_writer_gso_drop_ms ? &have_drops : NULL)) {
            nc_counter_add(&t->udp_gro_bad_control,1); return udp_rx_drop(t,i);
        }
        if (__builtin_expect(have_drops,0)) tun_gso_drop_record(io,t,drops);
        nc_wipe(t->udp_rx.control[i].bytes,m->msg_hdr.msg_controllen); m->msg_hdr.msg_controllen=0;
        if (!segment && total>NC_LINUX_WIRE_MAX) return udp_rx_drop(t,i);
        t->udp_rx.segment[i]=segment;
        if (segment) {
            nc_counter_add(&t->udp_gro_aggregates,1);
            if (total>t->udp_gro_max_aggregate) t->udp_gro_max_aggregate=total;
        }
    }
    size_t n=total-offset;
    if (t->udp_rx.segment[i]) {
        if (n>t->udp_rx.segment[i]) n=t->udp_rx.segment[i];
        nc_counter_add(&t->udp_gro_segments,1);
    }
    *data=(nc_span){t->udp_rx.data+t->udp_rx.start[i]+offset,n};
    nc_endpoint source={.port=ntohs(a->sin_port)}; memcpy(source.ipv4,&a->sin_addr,4);
    *from=source;
    *lease=(nc_udp_lease){.owner=t,.generation=t->generation,.serial=++t->udp_rx.serial,
        .record=t->udp_rx.next,.offset=offset,.len=n};
    t->udp_rx.lease=*lease; return NC_OK;
}
static nc_status udp_rx_borrow_common(nc_linux *io,nc_linux_tunnel *t,nc_span *data,nc_endpoint *from,nc_udp_lease *lease,size_t *dirty) {
    if (t->udp_rx_ring.ready) {
        *dirty=0;return udp_ring_borrow(t,data,from,lease);
    }
    if (t->udp_rx_ring.fatal) {errno=t->udp_rx_ring.error;return NC_SYS;}
    if (t->rx_worker) nc_rx_worker_lock(t->rx_worker);
    bool capacity=t->rx_worker && nc_rx_worker_capacity_locked(t->rx_worker);
    nc_status status=udp_rx_acquire_impl(io,t,data,from,lease,dirty,true);
    if (t->rx_worker) {
        if (status==NC_SYS) nc_rx_worker_fail_locked(t->rx_worker,errno);
        nc_rx_worker_changed_locked(t->rx_worker,capacity); nc_rx_worker_unlock(t->rx_worker);
    }
    return status;
}
nc_status nc_udp_borrow(nc_linux *io,nc_linux_tunnel *t,nc_span *data,nc_endpoint *from,nc_udp_lease *lease) {
    if (!io || !data || !from || !lease) return NC_INVALID;
    size_t dirty=0; return udp_rx_borrow_common(io,t,data,from,lease,&dirty);
}
nc_status nc_udp_borrow_prefilled(nc_linux *io,nc_linux_tunnel *t,nc_span *data,nc_endpoint *from,nc_udp_lease *lease) {
    if (!io || !t || !data || !from || !lease || t->udp_rx_reader!=NC_UDP_RX_INLINE ||
        t->rx_worker || t->udp_rx_ring.requested) return NC_INVALID;
    size_t dirty=0;return udp_rx_acquire_impl(io,t,data,from,lease,&dirty,false);
}
uint8_t **nc_udp_lease_buf_ptr(nc_linux_tunnel *t,const nc_udp_lease *lease) {
    if (!t || !lease || !t->udp_rx.mmsg_bufs) return NULL;
    const nc_udp_lease *active=&t->udp_rx.lease;
    if (lease->owner!=t || !lease->serial || active->owner!=t ||
        lease->generation!=t->generation || lease->generation!=active->generation ||
        lease->serial!=active->serial || lease->record!=active->record ||
        lease->offset!=0 || lease->record!=t->udp_rx.next) return NULL;
    return &t->udp_rx.mmsg_bufs[t->udp_rx.next%NC_LINUX_RX_RECORDS];
}
static nc_status udp_rx_release_locked(nc_linux_tunnel *t,const nc_udp_lease *lease) {
    if (!t || !lease) return NC_INVALID;
    const nc_udp_lease *active=&t->udp_rx.lease;
    if (lease->owner!=t || !lease->serial || active->owner!=t ||
        lease->generation!=t->generation || lease->generation!=active->generation ||
        lease->serial!=active->serial || lease->record!=active->record ||
        lease->offset!=active->offset || lease->len!=active->len ||
        lease->record!=t->udp_rx.next) return NC_INVALID;
    unsigned i=t->udp_rx.next%NC_LINUX_RX_RECORDS;
    if (lease->offset!=t->udp_rx.offset[i]) return NC_INVALID;
    if (lease->len==t->udp_rx.messages[i].msg_len-lease->offset) {
        udp_rx_slot_clear(t,i); ++t->udp_rx.next;
    } else {
        t->udp_rx.offset[i]+=lease->len;
    }
    t->udp_rx.lease=(nc_udp_lease){0}; return NC_OK;
}
nc_status nc_udp_release(nc_linux_tunnel *t,const nc_udp_lease *lease) {
    if (!t || !lease) return NC_INVALID;
    if (lease->ring || t->udp_rx.lease.ring) return udp_ring_release(t,lease);
    if (t->rx_worker) nc_rx_worker_lock(t->rx_worker);
    bool capacity=t->rx_worker && nc_rx_worker_capacity_locked(t->rx_worker);
    nc_status status=udp_rx_release_locked(t,lease);
    if (t->rx_worker) {
        nc_rx_worker_changed_locked(t->rx_worker,capacity); nc_rx_worker_unlock(t->rx_worker);
    }
    return status;
}
nc_status nc_udp_receive(nc_linux *io,nc_linux_tunnel *t,nc_buf *data,nc_endpoint *from) {
    if (data) data->len=0;
    if (!io || !data || !from || !data->data || !data->cap) return NC_INVALID;
    nc_span wire={0}; nc_endpoint source; nc_udp_lease lease={0}; size_t dirty=0;
    nc_status status=udp_rx_borrow_common(io,t,&wire,&source,&lease,&dirty);
    if (status!=NC_OK) {
        if (status==NC_DROP) nc_wipe(data->data,dirty<data->cap ? dirty : data->cap);
        return status;
    }
    size_t copied=wire.len<data->cap ? wire.len : data->cap;
    memcpy(data->data,wire.data,copied);
    status=nc_udp_release(t,&lease); if (status!=NC_OK) { nc_wipe(data->data,copied); return status; }
    if (wire.len>data->cap) { nc_wipe(data->data,copied); return NC_DROP; }
    *from=source; data->len=wire.len; return NC_OK;
}
static uint32_t rx_csum_fold_le64(uint64_t acc) {
    acc=(acc&0xffffffffu)+(acc>>32);
    acc=(acc&0xffffffffu)+(acc>>32);
    acc=(acc&0xffffu)+(acc>>16);
    acc=(acc&0xffffu)+(acc>>16);
    uint16_t swapped=(uint16_t)acc;
    return (uint32_t)(((swapped&0xffu)<<8)|(swapped>>8));
}
static uint32_t rx_csum_add(uint32_t sum,const uint8_t *data,size_t len) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#ifdef __SIZEOF_INT128__
    unsigned __int128 acc0=0,acc1=0;
    size_t i=0;
    for (;i+32<=len;i+=32) {
        uint64_t w0,w1,w2,w3;
        memcpy(&w0,data+i,8); memcpy(&w1,data+i+8,8);
        memcpy(&w2,data+i+16,8); memcpy(&w3,data+i+24,8);
        acc0+=w0; acc1+=w1; acc0+=w2; acc1+=w3;
    }
    for (;i+8<=len;i+=8) {
        uint64_t w; memcpy(&w,data+i,8); acc0+=w;
    }
    if (i+4<=len) { uint32_t w; memcpy(&w,data+i,4); acc0+=w; i+=4; }
    if (i+2<=len) { uint16_t h; memcpy(&h,data+i,2); acc0+=h; i+=2; }
    if (i<len) acc0+=data[i];
    acc0+=acc1;
    uint64_t lo=(uint64_t)acc0,hi=(uint64_t)(acc0>>64);
    uint64_t folded=lo+hi;
    folded+=folded<lo;
    return sum+rx_csum_fold_le64(folded);
#else
    uint64_t acc=0;
    size_t i=0;
    for (;i+16<=len;i+=16) {
        uint32_t w0,w1,w2,w3;
        memcpy(&w0,data+i,4); memcpy(&w1,data+i+4,4);
        memcpy(&w2,data+i+8,4); memcpy(&w3,data+i+12,4);
        acc+=(uint64_t)w0+w1+w2+w3;
    }
    for (;i+4<=len;i+=4) { uint32_t w; memcpy(&w,data+i,4); acc+=w; }
    if (i+2<=len) { uint16_t h; memcpy(&h,data+i,2); acc+=h; i+=2; }
    if (i<len) acc+=data[i];
    return sum+rx_csum_fold_le64(acc);
#endif
#else
    for (size_t i=0;i+1<len;i+=2) sum+=((uint32_t)data[i]<<8)|data[i+1];
    if (len&1u) sum+=(uint32_t)data[len-1]<<8;
    return sum;
#endif
}
static uint32_t rx_copy_and_csum(uint8_t *dst,const uint8_t *src,size_t len) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#ifdef __SIZEOF_INT128__
    unsigned __int128 acc0=0,acc1=0;
    size_t i=0;
    for (;i+32<=len;i+=32) {
        uint64_t w0,w1,w2,w3;
        memcpy(&w0,src+i,8); memcpy(&w1,src+i+8,8);
        memcpy(&w2,src+i+16,8); memcpy(&w3,src+i+24,8);
        memcpy(dst+i,&w0,8); memcpy(dst+i+8,&w1,8);
        memcpy(dst+i+16,&w2,8); memcpy(dst+i+24,&w3,8);
        acc0+=w0; acc1+=w1; acc0+=w2; acc1+=w3;
    }
    for (;i+8<=len;i+=8) {
        uint64_t w; memcpy(&w,src+i,8); memcpy(dst+i,&w,8); acc0+=w;
    }
    if (i+4<=len) { uint32_t w; memcpy(&w,src+i,4); memcpy(dst+i,&w,4); acc0+=w; i+=4; }
    if (i+2<=len) { uint16_t h; memcpy(&h,src+i,2); memcpy(dst+i,&h,2); acc0+=h; i+=2; }
    if (i<len) { dst[i]=src[i]; acc0+=src[i]; }
    acc0+=acc1;
    uint64_t lo=(uint64_t)acc0,hi=(uint64_t)(acc0>>64);
    uint64_t folded=lo+hi;
    folded+=folded<lo;
    return rx_csum_fold_le64(folded);
#else
    uint64_t acc=0;
    size_t i=0;
    for (;i+16<=len;i+=16) {
        uint32_t w0,w1,w2,w3;
        memcpy(&w0,src+i,4); memcpy(&w1,src+i+4,4);
        memcpy(&w2,src+i+8,4); memcpy(&w3,src+i+12,4);
        memcpy(dst+i,&w0,4); memcpy(dst+i+4,&w1,4);
        memcpy(dst+i+8,&w2,4); memcpy(dst+i+12,&w3,4);
        acc+=(uint64_t)w0+w1+w2+w3;
    }
    for (;i+4<=len;i+=4) { uint32_t w; memcpy(&w,src+i,4); memcpy(dst+i,&w,4); acc+=w; }
    if (i+2<=len) { uint16_t h; memcpy(&h,src+i,2); memcpy(dst+i,&h,2); acc+=h; i+=2; }
    if (i<len) { dst[i]=src[i]; acc+=src[i]; }
    return rx_csum_fold_le64(acc);
#endif
#else
    if (len) memcpy(dst,src,len);
    return rx_csum_add(0,src,len);
#endif
}
static uint16_t rx_csum_fold(uint32_t sum) {
    while (sum>>16) sum=(sum&0xffffu)+(sum>>16);
    return (uint16_t)~sum;
}
static bool rx_csum_complete(uint8_t *pkt,size_t pkt_len,uint16_t start,uint16_t offset) {
    if ((offset&1u) || (size_t)start>=pkt_len || (size_t)offset+2u>pkt_len-(size_t)start) return false;
    uint32_t sum=rx_csum_add(0,pkt+start,pkt_len-start);
    uint16_t csum=rx_csum_fold(sum);
    if (!csum && offset==6u) {
        bool is_udp=((pkt[0]>>4)==4 && pkt_len>=20 && pkt[9]==17) || ((pkt[0]>>4)==6 && pkt_len>=40);
        if (is_udp) csum=0xffffu;
    }
    pkt[(size_t)start+offset]=(uint8_t)(csum>>8);
    pkt[(size_t)start+offset+1u]=(uint8_t)csum;
    return true;
}
static void rx_tcp4_finish_segment(uint8_t *out,size_t ihl,size_t thl,size_t seg_data,
        uint32_t payload_sum,uint16_t ip_id,uint32_t seq,bool first,bool last) {
    size_t tot=ihl+thl+seg_data;
    out[2]=(uint8_t)(tot>>8); out[3]=(uint8_t)tot;
    out[4]=(uint8_t)(ip_id>>8); out[5]=(uint8_t)ip_id;
    out[10]=0; out[11]=0;
    uint16_t ip_csum=rx_csum_fold(rx_csum_add(0,out,ihl));
    out[10]=(uint8_t)(ip_csum>>8); out[11]=(uint8_t)ip_csum;
    uint8_t *tcp=out+ihl;
    tcp[4]=(uint8_t)(seq>>24); tcp[5]=(uint8_t)(seq>>16);
    tcp[6]=(uint8_t)(seq>>8); tcp[7]=(uint8_t)seq;
    if (!first) tcp[13]=(uint8_t)(tcp[13]&~0x80u); /* Clear CWR after first segment. */
    if (!last) tcp[13]=(uint8_t)(tcp[13]&~(0x01u|0x08u)); /* Keep FIN/PSH on final segment only. */
    tcp[16]=0; tcp[17]=0;
    size_t tcp_len=thl+seg_data;
    uint32_t sum=rx_csum_add(payload_sum,out+12,8);
    sum+=6u+(uint32_t)tcp_len;
    sum=rx_csum_add(sum,tcp,thl);
    uint16_t tcp_csum=rx_csum_fold(sum);
    tcp[16]=(uint8_t)(tcp_csum>>8); tcp[17]=(uint8_t)tcp_csum;
}
static void tun_rx_gso_emit(nc_linux *io,nc_buf *ip) {
    const uint8_t *base=io->tun_rx_gso_buf+sizeof(struct virtio_net_hdr);
    size_t ihl=io->tun_rx_gso_ihl,thl=io->tun_rx_gso_thl,hdr=ihl+thl;
    size_t payload_total=io->tun_rx_gso_len-hdr;
    size_t rem=payload_total-io->tun_rx_gso_off;
    size_t seg_data=rem>io->tun_rx_gso_mss ? io->tun_rx_gso_mss : rem;
    bool first=io->tun_rx_gso_seg_idx==0;
    bool last=io->tun_rx_gso_off+seg_data==payload_total;
    memcpy(ip->data,base,hdr);
    uint32_t payload_sum=rx_copy_and_csum(ip->data+hdr,base+hdr+io->tun_rx_gso_off,seg_data);
    uint16_t base_id=(uint16_t)(((uint16_t)base[4]<<8)|base[5]);
    const uint8_t *btcp=base+ihl;
    uint32_t base_seq=((uint32_t)btcp[4]<<24)|((uint32_t)btcp[5]<<16)|((uint32_t)btcp[6]<<8)|btcp[7];
    rx_tcp4_finish_segment(ip->data,ihl,thl,seg_data,payload_sum,(uint16_t)(base_id+io->tun_rx_gso_seg_idx),
        base_seq+(uint32_t)io->tun_rx_gso_off,first,last);
    ip->len=hdr+seg_data;
    io->tun_rx_gso_off+=seg_data;
    ++io->tun_rx_gso_seg_idx;
    if (last) {
        nc_wipe(io->tun_rx_gso_buf,sizeof(struct virtio_net_hdr)+io->tun_rx_gso_len);
        io->tun_rx_gso_len=0;
        io->tun_rx_gso_off=0;
        io->tun_rx_gso_seg_idx=0;
    }
}
static nc_status tun_read_gso(nc_linux *io,nc_buf *ip) {
    if (!io->tun_rx_gso_buf || ip->cap<(size_t)io->mtu+1u) return NC_INVALID;
    if (io->tun_rx_gso_len) {
        tun_rx_gso_emit(io,ip);
        return NC_OK;
    }
    const size_t header=sizeof(struct virtio_net_hdr);
    const size_t limit=header+65535u;
    ssize_t n=read(io->tun,io->tun_rx_gso_buf,limit);
    if (n<0) {
        nc_status status=io_error(); if (status==NC_AGAIN) nc_counter_add(&io->tun_read_again,1);
        return status;
    }
    if (!n) return NC_SYS;
    if ((size_t)n<=header) {
        nc_counter_add(&io->tun_vnet_unexpected,1);
        nc_wipe(io->tun_rx_gso_buf,(size_t)n);
        return NC_DROP;
    }
    struct virtio_net_hdr vnet={0};
    memcpy(&vnet,io->tun_rx_gso_buf,header);
    uint8_t *pkt=io->tun_rx_gso_buf+header;
    size_t pkt_len=(size_t)n-header;
    if (vnet.gso_type==VIRTIO_NET_HDR_GSO_NONE) {
        if (pkt_len>io->mtu) { nc_wipe(io->tun_rx_gso_buf,(size_t)n); return NC_DROP; }
        if (vnet.flags&VIRTIO_NET_HDR_F_NEEDS_CSUM) {
            if (!rx_csum_complete(pkt,pkt_len,vnet.csum_start,vnet.csum_offset)) {
                nc_counter_add(&io->tun_vnet_unexpected,1);
                nc_wipe(io->tun_rx_gso_buf,(size_t)n);
                return NC_DROP;
            }
            nc_counter_add(&io->tun_rx_csum_partial,1);
        }
        memcpy(ip->data,pkt,pkt_len);
        ip->len=pkt_len;
        nc_wipe(io->tun_rx_gso_buf,(size_t)n);
        return NC_OK;
    }
    if ((vnet.gso_type&~VIRTIO_NET_HDR_GSO_ECN)==VIRTIO_NET_HDR_GSO_TCPV4) {
        if (pkt_len<40 || (pkt[0]>>4)!=4 || pkt[9]!=6) goto bad_vnet;
        size_t ihl=(size_t)(pkt[0]&0x0fu)*4u;
        size_t tot=((size_t)pkt[2]<<8)|pkt[3];
        uint16_t frag=(uint16_t)((((uint16_t)pkt[6]&0x3fu)<<8)|pkt[7]);
        if (ihl<20 || frag!=0 || tot<ihl+20u || tot>pkt_len) goto bad_vnet;
        const uint8_t *tcp=pkt+ihl;
        size_t thl=(size_t)(tcp[12]>>4)*4u;
        if (thl<20 || ihl+thl>tot) goto bad_vnet;
        size_t payload=tot-ihl-thl;
        uint16_t mss=vnet.gso_size;
        if (payload==0 || (mss && payload<=mss && tot<=io->mtu)) {
            if (tot>io->mtu) goto bad_vnet;
            memcpy(ip->data,pkt,ihl+thl);
            uint32_t payload_sum=rx_copy_and_csum(ip->data+ihl+thl,pkt+ihl+thl,payload);
            uint16_t base_id=(uint16_t)(((uint16_t)pkt[4]<<8)|pkt[5]);
            uint32_t base_seq=((uint32_t)tcp[4]<<24)|((uint32_t)tcp[5]<<16)|((uint32_t)tcp[6]<<8)|tcp[7];
            rx_tcp4_finish_segment(ip->data,ihl,thl,payload,payload_sum,base_id,base_seq,true,true);
            ip->len=tot;
            nc_wipe(io->tun_rx_gso_buf,(size_t)n);
            return NC_OK;
        }
        if (!mss || ihl+thl+(size_t)mss>io->mtu) goto bad_vnet;
        uint64_t segs=(payload+mss-1u)/mss;
        nc_counter_add(&io->tun_rx_gso_frames,1);
        nc_counter_add(&io->tun_rx_gso_segments,segs);
        if (segs>io->tun_rx_gso_max_segments) io->tun_rx_gso_max_segments=segs;
        io->tun_rx_gso_len=tot;
        io->tun_rx_gso_off=0;
        io->tun_rx_gso_ihl=(uint16_t)ihl;
        io->tun_rx_gso_thl=(uint16_t)thl;
        io->tun_rx_gso_mss=mss;
        io->tun_rx_gso_seg_idx=0;
        tun_rx_gso_emit(io,ip);
        return NC_OK;
    }
bad_vnet:
    nc_counter_add(&io->tun_vnet_unexpected,1);
    nc_wipe(io->tun_rx_gso_buf,(size_t)n);
    return NC_DROP;
}
bool nc_tun_rx_pending(const nc_linux *io) {
    return io && io->tun_rx_gso && io->tun_rx_gso_len!=0;
}
nc_status nc_tun_read(nc_linux *io,nc_buf *ip) {
    if (ip) ip->len=0;
    if (!io || !ip || !ip->data) return NC_INVALID;
    if (io->tun_rx_gso) return tun_read_gso(io,ip);
    size_t header=io->tun_offload_tcp ? sizeof(struct virtio_net_hdr) : 0;
    size_t limit=(size_t)io->mtu+1+header;
    if (ip->cap<limit) return NC_INVALID;
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_before=errno;
    nc_syscall_token nc_diag_token=nc_syscall_diag_enter(NC_SYSCALL_TUN_READ);
    errno=nc_diag_errno_before;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token pipeline_token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_TUN_READ);
#endif
    ssize_t n=read(io->tun,ip->data,limit);
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(&io->pipeline_profile,pipeline_token);
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_after=errno;
    nc_syscall_diag_leave(nc_diag_token,(int64_t)n,nc_diag_errno_after);
    errno=nc_diag_errno_after;
#endif
    if (n<0) {
#ifdef NC_CPU_ATTRIBUTION_DIAG
        int error=errno; nc_cpu_returned_eintr(io,&io->tunnel,4,error);
#endif
        nc_status status=io_error(); if (status==NC_AGAIN) nc_counter_add(&io->tun_read_again,1);
        return status;
    }
    if (!n) return NC_SYS;
    if (header) {
        struct virtio_net_hdr vnet={0};
        if ((size_t)n>=header) memcpy(&vnet,ip->data,header);
        if ((size_t)n<=header || vnet.gso_type!=VIRTIO_NET_HDR_GSO_NONE ||
            (vnet.flags&VIRTIO_NET_HDR_F_NEEDS_CSUM)) {
            nc_counter_add(&io->tun_vnet_unexpected,1);
            nc_wipe(ip->data,(size_t)n<limit ? (size_t)n : limit);
            return NC_DROP;
        }
    }
    if ((size_t)n>(size_t)io->mtu+header) {
        nc_wipe(ip->data,(size_t)n<limit ? (size_t)n : limit);
        return NC_DROP;
    }
    if (header) {
        n-=(ssize_t)header;
        memmove(ip->data,ip->data+header,(size_t)n);
        nc_wipe(ip->data+(size_t)n,header);
    }
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_count(&io->pipeline_profile,NC_PIPELINE_TUN_READ_PACKETS,1);
#endif
#ifdef NC_STARTUP_TRACE
    ip->len=(size_t)n;
    nc_startup_trace_packet(io->startup_trace,NC_STARTUP_TUN_READ,(nc_span){ip->data,ip->len},NC_OK,0);
    return NC_OK;
#else
    ip->len=(size_t)n; return NC_OK;
#endif
}
nc_status nc_tun_write(nc_linux *io,nc_span ip) {
    if (!io || !ip.data || !ip.len || ip.len>io->mtu) return NC_INVALID;
    const uint8_t *bytes=ip.data; size_t len=ip.len;
    bool vnet=io->tun_offload_tcp || io->tun_rx_gso;
    if (vnet) {
        memset(io->tun_vnet_write,0,sizeof(struct virtio_net_hdr));
        memcpy(io->tun_vnet_write+sizeof(struct virtio_net_hdr),ip.data,ip.len);
        bytes=io->tun_vnet_write; len+=sizeof(struct virtio_net_hdr);
    }
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_before=errno;
    nc_syscall_token nc_diag_token=nc_syscall_diag_enter(NC_SYSCALL_TUN_WRITE);
    errno=nc_diag_errno_before;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token pipeline_token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_TUN_WRITE);
#endif
    ssize_t n=write(io->tun,bytes,len);
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_packet(io->startup_trace,NC_STARTUP_TUN_WRITE,ip,n<0 ? -errno : (size_t)n==len ? NC_OK : NC_SYS,0);
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_leave(&io->pipeline_profile,pipeline_token);
    if (n>=0 && (size_t)n==len)
        nc_pipeline_count(&io->pipeline_profile,NC_PIPELINE_TUN_WRITTEN_PACKETS,1);
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_after=errno;
    nc_syscall_diag_leave(nc_diag_token,(int64_t)n,nc_diag_errno_after);
    errno=nc_diag_errno_after;
#endif
    if (vnet) nc_wipe(io->tun_vnet_write,len);
    if (n<0) {
#ifdef NC_CPU_ATTRIBUTION_DIAG
        int error=errno; nc_cpu_returned_eintr(io,&io->tunnel,5,error);
#endif
        nc_status status=io_error(); if (status==NC_AGAIN) nc_counter_add(&io->tun_write_again,1);
        return status;
    }
    return (size_t)n==len ? NC_OK : NC_SYS;
}
#ifdef NC_TESTING
static ssize_t (*tun_packet_writev_hook)(int,const struct iovec *,int);
void nc_test_tun_packet_writev_hook(ssize_t (*hook)(int,const struct iovec *,int)) {
    tun_packet_writev_hook=hook;
}
#endif
static nc_status tun_tx_ring_owner_kick(nc_linux *io) {
    nc_tun_tx_ring *r=&io->tun_tx_ring_owner;
    unsigned pending=r->pending;
    if (!pending) return NC_OK;
    r->pending=0;
    if (!r->ready || r->fd<0) return NC_DROP;
    ssize_t sent;int saved;
    do { sent=tun_tx_ring_send(r); saved=errno; }
    while (sent<0 && saved==EINTR);
    if (sent>=0 || saved==EAGAIN || saved==EWOULDBLOCK) {
        nc_counter_add(&io->tun_packet_frames,pending);
        nc_counter_add(&io->tun_packet_owner_frames,pending);
        return NC_OK;
    }
    if (saved==ENOBUFS || saved==ENOMEM) {
        nc_counter_add(&io->tun_packet_dropped,pending);
        return NC_DROP;
    }
    r->ready=false;
    return NC_SYS;
}
void nc_tun_owner_flush(nc_linux *io) {
    if (!io || !io->tun_tx_ring_owner.pending) return;
    (void)tun_tx_ring_owner_kick(io);
}
nc_status nc_tun_owner_write(nc_linux *io,nc_span ip) {
    if (!io || !ip.data || !ip.len || ip.len>io->mtu) return NC_INVALID;
    if (io->tun_writer_path!=NC_TUN_WRITER_PATH_PACKET) return nc_tun_write(io,ip);
    nc_tun_packet_path *p=&io->tun_packet;
    if (nc_tun_packet_path_ready(p) && nc_tun_packet_eligible(p,ip.data,ip.len)) {
        if (io->tun_tx_ring_owner.ready && io->tun_tx_ring_owner.fd>=0 && io->tun_tx_ring_owner.base) {
            nc_tun_tx_ring *r=&io->tun_tx_ring_owner;
            if (r->data_off+14u+ip.len<=r->frame_size) {
                struct tpacket2_hdr *h=(struct tpacket2_hdr *)(r->base+(size_t)r->cursor*r->frame_size);
                uint32_t st=__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);
                if (st!=TP_STATUS_AVAILABLE) {
                    if (r->pending) (void)tun_tx_ring_owner_kick(io);
                    else (void)tun_tx_ring_send(r);
                    st=__atomic_load_n(&h->tp_status,__ATOMIC_ACQUIRE);
                }
                if (r->ready && st==TP_STATUS_AVAILABLE) {
                    uint8_t *dst=(uint8_t *)h+r->data_off;
                    memcpy(dst,p->gateway_mac,6);memcpy(dst+6,p->source_mac,6);
                    dst[12]=8;dst[13]=0;
                    memcpy(dst+14,ip.data,ip.len);
                    nc_tun_packet_ttl(dst+14,true);
                    h->tp_len=(uint32_t)(14u+ip.len);
                    __atomic_store_n(&h->tp_status,TP_STATUS_SEND_REQUEST,__ATOMIC_RELEASE);
                    if (++r->cursor==r->frame_nr) r->cursor=0;
                    ++r->pending;
                    if (io->tun_tx_ring_owner_batching && r->pending<32u) return NC_OK;
                    nc_status kst=tun_tx_ring_owner_kick(io);
                    if (kst==NC_OK || kst==NC_DROP) return kst;
                    /* Permanent send error disabled r->ready; avoid resending
                     * a multi-frame batch, but single unbatched calls may fall
                     * through to writev below. */
                    if (io->tun_tx_ring_owner_batching) return NC_DROP;
                } else if (st==TP_STATUS_WRONG_FORMAT) {
                    r->ready=false;
                }
            } else {
                r->ready=false;
            }
        }
        if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
        /* Only receive/pending buffers reach this entry point. They remain
         * exclusively owned here until the loop copies, publishes or wipes. */
        uint8_t *bytes=(uint8_t *)ip.data;
        uint8_t checksum[2]={bytes[10],bytes[11]},ethernet[14];
        memcpy(ethernet,p->gateway_mac,6);memcpy(ethernet+6,p->source_mac,6);
        ethernet[12]=8;ethernet[13]=0;
        struct iovec vectors[2]={{ethernet,sizeof ethernet},{bytes,ip.len}};
        nc_tun_packet_ttl(bytes,true);
        ssize_t n=-1;int saved=0;
        while (nc_tun_packet_path_ready(p)) {
#ifdef NC_TESTING
            if (tun_packet_writev_hook) n=tun_packet_writev_hook(p->packet_fd,vectors,2);
            else
#endif
            n=writev(p->packet_fd,vectors,2);
            saved=errno;
            if (n<0 && saved==EINTR) continue;
            break;
        }
        if (n>=0 && (size_t)n==sizeof ethernet+ip.len) {
            nc_counter_add(&io->tun_packet_frames,1);
            nc_counter_add(&io->tun_packet_owner_frames,1);
            return NC_OK;
        }
        /* Preserve even the valid noncanonical checksum 0xffff exactly. */
        ++bytes[8];bytes[10]=checksum[0];bytes[11]=checksum[1];
        errno=saved;
        if (n<0 && (saved==EAGAIN || saved==EWOULDBLOCK)) {
            nc_counter_add(&io->tun_write_again,1);
            return NC_AGAIN;
        }
        if (n<0 && (saved==ENOBUFS || saved==ENOMEM)) {
            nc_counter_add(&io->tun_packet_dropped,1);
            return NC_DROP;
        }
        io->tun_packet_stage="writev";
        nc_tun_packet_path_disable(p);
    }
    if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    nc_status status=nc_tun_write(io,ip);
    if (status==NC_OK) nc_counter_add(&io->tun_packet_owner_fallback,1);
    return status;
}
static void udp_retire(nc_linux *io,nc_linux_tunnel *t,bool rebind_engine) {
    if (t->udp_rx_ring.ready) nc_udp_rx_ring_fail(t,"rebind",ESTALE);
    nc_udp_diag_stop(t);
    nc_udp_diagnostics retired=udp_diagnostics(t->udp);
    if (!t->disable_udp_service_diagnostics) udp_observe(t,&retired,nc_udp_diag_stamp(t));
    if (retired.mem_ok) nc_counter_add(&t->udp_retired_drops,retired.rx_drops);
    else t->udp_retired_unavailable=true;
    if (rebind_engine && t->engine) nc_engine_rebind(t->engine);
    if (io->tun_writer_mode!=NC_TUN_WRITER_INLINE) udp_pending_clear(t);
    else if (io->tunnel_count>1) {udp_flow_cancel(t);tunnel_pending_clear(t);}
    else nc_linux_pending_clear(io);
}
static __attribute__((noinline, cold)) nc_status udp_sender_restart(nc_linux *io,nc_linux_tunnel *t,
        bool group_sender) {
    if ((group_sender ? nc_udp_sender_resume(io->udp_sender) :
        nc_udp_sender_start(io->udp_sender,t->udp,t->udp_connect,t->udp_endpoint))<0) return NC_SYS;
    t->udp_restart_sender=false;
    if (io->cpu_affinity_owner_only) {
        if (io->cpu_owner_active) {
            /* The new TID inherited the owner's current mask. Apply its
             * intended full mask before returning to service this socket. */
            io->cpu_sender_mask_active=true;
            if (io->cpu_affinity_others_excl && !io->cpu_auto_disabled && io->affinity_owner_cpu>=0) {
                nc_cpu_mask mask=nc_cpu_affinity_others(&io->cpu_original,(unsigned)io->affinity_owner_cpu);
                if (nc_udp_sender_set_mask(io->udp_sender,&mask)<0) nc_linux_affinity_auto_disable(io,errno);
                else io->affinity_sender_cpu=nc_cpu_mask_single(&mask);
            } else if (nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original)<0) {
                if (!io->cpu_auto_disabled) nc_linux_affinity_auto_disable(io,errno);
            } else io->cpu_sender_mask_active=false;
        }
    } else if (io->cpu_affinity_auto && !io->cpu_auto_disabled &&
        nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original)<0) {
        /* The owner will disable/restore auto on its next check. A failed
         * restoration is explicit rather than silently inheriting owner. */
        fprintf(stderr,"warning field=cpu_affinity_auto operation=sender_restart errno=%d\n",errno);
        return NC_SYS;
    }
    return NC_OK;
}
static int udp_direct_tx_stop(nc_linux_tunnel *t) {
    if (nc_tx_encrypt_stop(t->tx_encrypt)<0) return -1;
    /* A claimed seal can fail during join. Only the socket error belongs
     * to the retired fd; never reset a fatal pool error by restarting it. */
    int error=nc_tx_encrypt_error(t->tx_encrypt);
    if (error) { errno=error;return -1; }
    return 0;
}
static __attribute__((noinline, cold)) nc_status udp_direct_tx_restart(nc_linux *io,nc_linux_tunnel *t) {
    if (nc_tx_encrypt_start_direct(t->tx_encrypt,t->udp,t->udp_connect,t->udp_endpoint,
        t->udp_syscall_cheap,io->udp_gso)<0) return NC_SYS;
    if (!io->cpu_affinity_auto || !io->cpu_owner_active) return NC_OK;
    /* New TIDs inherit the pinned owner, not the previous workers' masks.
     * A stable incoming CPU need never trigger another auto relocation. */
    bool exclude=!io->cpu_auto_disabled && io->affinity_owner_cpu>=0 &&
        (!io->cpu_affinity_owner_only || io->cpu_affinity_others_excl);
    nc_cpu_mask mask=exclude ? nc_cpu_affinity_others(&io->cpu_original,(unsigned)io->affinity_owner_cpu)
                             : io->cpu_original;
    io->cpu_encrypt_mask_active=true; /* Roll back both TIDs on a partial failure. */
    if (nc_tx_encrypt_set_mask(t->tx_encrypt,&mask)==0) io->cpu_encrypt_mask_active=exclude;
    else if (!io->cpu_auto_disabled) nc_linux_affinity_auto_disable(io,errno);
    else (void)nc_linux_affinity_restore(io);
    return NC_OK;
}
static __attribute__((noinline, cold)) nc_status udp_rebind_impl(nc_linux *io,nc_linux_tunnel *t,
        const nc_settings *next_profile) {
    if (!io || !t) return NC_INVALID;
    t->udp_rebind_retryable=false;
    nc_endpoint old_ep=t->udp_endpoint;
    uint16_t old_listen=t->listen_port;
    if (next_profile) {
        t->udp_endpoint=next_profile->endpoint;
        t->listen_port=next_profile->listen_port;
    }
    bool fixed_port=t->listen_port!=0;
    int old=t->udp;
    if (old<0 && !fixed_port) {
        t->udp_endpoint=old_ep; t->listen_port=old_listen;
        return NC_INVALID;
    }
    nc_counter_add(&t->rebind_attempts,1);
    if (t->generation==UINT64_MAX) {
        t->udp_endpoint=old_ep; t->listen_port=old_listen;
        errno=EOVERFLOW; return NC_SYS;
    }
    int replacement=-1; uint16_t port=0; nc_udp_gro gro={0}; nc_udp_setup setup={0};
    bool close_first=fixed_port && (!next_profile || old_listen==t->listen_port) && old>=0;
    if (!close_first) {
        nc_status status=udp_new(io,t,&replacement,&port,&gro,&setup);
        if (status!=NC_OK) {
            t->udp_endpoint=old_ep; t->listen_port=old_listen;
            t->udp_rebind_retryable=!fixed_port;
            return fixed_port ? NC_AGAIN : status;
        }
    }
    bool sender_running=!nc_udp_sender_joined(io->udp_sender);
    bool group_sender=sender_running && io->tunnel_count>1;
    bool restart_sender=sender_running || t->udp_restart_sender;
    bool tx_direct_running=t->tx_encrypt && nc_tx_encrypt_direct(t->tx_encrypt) && !nc_tx_encrypt_joined(t->tx_encrypt);
    bool restart_tx_direct=tx_direct_running || t->udp_restart_tx_direct;
    size_t sender_id=0;
    if (group_sender) {
        while (sender_id<io->tunnel_count && nc_linux_tunnel_at(io,sender_id)!=t) ++sender_id;
        if (sender_id==io->tunnel_count) {
            if (replacement>=0) close(replacement);
            t->udp_endpoint=old_ep; t->listen_port=old_listen;
            return NC_INVALID;
        }
    }
    /* Join before any fd publication/close: an immutable descriptor borrow
     * must not be recycled under send/poll. A group retains the other tunnels'
     * slots; the ordinary stop keeps its previous whole-queue cancellation.
     * A failed join only closes the unused replacement. */
    if ((group_sender ? nc_udp_sender_pause(io->udp_sender) : nc_udp_sender_stop(io->udp_sender))<0) {
        int saved=errno; if (replacement>=0) close(replacement);
        t->udp_endpoint=old_ep; t->listen_port=old_listen; errno=saved; return NC_SYS;
    }
    if (tx_direct_running) {
        if (udp_direct_tx_stop(t)<0) {
            int saved=errno; if (replacement>=0) close(replacement);
            t->udp_endpoint=old_ep; t->listen_port=old_listen; errno=saved; return NC_SYS;
        }
        /* The error belongs to the retired socket. A failed fixed-port bind
         * must now wait for udp_retry_due, even while other members are busy. */
        nc_tx_encrypt_clear_socket_error(t->tx_encrypt);
    }
    nc_status status=nc_udp_reader_stop(t);
    if (status!=NC_OK) {
        int saved=errno; if (replacement>=0) close(replacement);
        t->udp_endpoint=old_ep; t->listen_port=old_listen; errno=saved; return status;
    }
    if (t->rx_decrypt && io->tunnel_count>1) {
        /* RX slots own their ciphertext and a key reference, never the fd.
         * Cancel the entire current FIFO prefix, including any still pending
         * from an earlier rebind. Waiting here would stall unrelated peers. */
        nc_rx_decrypt_clear_deferred(t->rx_decrypt);
        t->rx_retired=nc_rx_decrypt_in_flight(t->rx_decrypt);
    } else if (t->rx_decrypt && nc_rx_decrypt_flush_drop(t->rx_decrypt)<0) {
        int saved=errno; if (replacement>=0) close(replacement);
        t->udp_endpoint=old_ep; t->listen_port=old_listen; errno=saved; return NC_SYS;
    }
    if (t->tx_encrypt && !tx_direct_running && nc_tx_encrypt_flush_drop(t->tx_encrypt)<0) {
        int saved=errno; if (replacement>=0) close(replacement);
        t->udp_endpoint=old_ep; t->listen_port=old_listen; errno=saved; return NC_SYS;
    }
    int socket_error=0;
    if (close_first) {
        /* The fixed port is still held until every borrower has joined. */
        udp_retire(io,t,next_profile==NULL);
        if (next_profile) {
            nc_status ps=nc_engine_set_profile(t->engine,next_profile);
            if (ps!=NC_OK) { t->udp_endpoint=old_ep; t->listen_port=old_listen; return ps; }
            t->endpoint_ports=next_profile->endpoint_ports;
            memcpy(t->endpoint_host,next_profile->endpoint_host,sizeof t->endpoint_host);
            if (t->rx_reorder) nc_rx_reorder_reset(t->rx_reorder);
        }
        close(old);t->udp=-1;t->bound_port=0;
        status=udp_new(io,t,&replacement,&port,&gro,&setup);
        if (status!=NC_OK) socket_error=errno;
    }
    if (group_sender) {
        nc_udp_sender_socket socket={.fd=replacement,.connected=t->udp_connect,
            .cheap=t->udp_syscall_cheap,.endpoint=t->udp_endpoint,.generation=t->generation+(status==NC_OK)};
        if (nc_udp_sender_replace_socket(io->udp_sender,(unsigned)sender_id,&socket)<0) {
            int saved=errno;if (replacement>=0) close(replacement);errno=saved;return NC_SYS;
        }
    }
    if (status!=NC_OK) {
        if (group_sender && nc_udp_sender_resume(io->udp_sender)<0) return NC_SYS;
        t->udp_restart_sender=restart_sender && !group_sender;
        t->udp_restart_tx_direct=restart_tx_direct;
        errno=socket_error;return NC_AGAIN;
    }
    if (!close_first) {
        if (old>=0) udp_retire(io,t,next_profile==NULL);
        else if (!next_profile && t->engine) nc_engine_rebind(t->engine);
        if (next_profile) {
            nc_status ps=nc_engine_set_profile(t->engine,next_profile);
            if (ps!=NC_OK) {
                close(replacement); t->udp_endpoint=old_ep; t->listen_port=old_listen;
                return ps;
            }
            t->endpoint_ports=next_profile->endpoint_ports;
            memcpy(t->endpoint_host,next_profile->endpoint_host,sizeof t->endpoint_host);
            if (t->rx_reorder) nc_rx_reorder_reset(t->rx_reorder);
        }
    }
    t->udp=replacement; t->bound_port=port; t->gro=gro; t->udp_setup=setup; ++t->generation;
    if (io->tun_writer_gso_drop_ms) {
        memset(&t->tun_gso_drop,0,sizeof t->tun_gso_drop);
    }
    /* The replacement never inherited the old socket's drop filter. */
    t->udp_rx_ring.udp_filter=t->udp_rx_ring.fatal=false;
    if (io->cpu_affinity_auto) {
        /* A fresh port may select a different receive CPU. Never carry a
         * collision observation across socket generations. */
        io->cpu_auto_checked=io->cpu_auto_collision=false;
        io->cpu_auto_rx_seen=t->udp_rx_messages;
        io->affinity_incoming_cpu=-1;
        /* A restarted sender has a new TID. Legacy auto re-pins it on the
         * first receive; owner modes set its full mask immediately below. */
        if (restart_sender) { io->affinity_sender_cpu=-1;io->cpu_sender_mask_active=false; }
    }
    t->udp_diag.mem_attempted=t->udp_diag.drop_baseline=false;
    if (old>=0 && !close_first) close(old);
    status=nc_udp_reader_start(io,t);
    if (status!=NC_OK) return status;
    if (restart_sender) {
        status=udp_sender_restart(io,t,group_sender);
        if (status!=NC_OK) return status;
    }
    if (restart_tx_direct) {
        t->udp_restart_tx_direct=false;
        if (udp_direct_tx_restart(io,t)!=NC_OK) return NC_SYS;
    }
    nc_counter_add(&t->rebind_successes,1);
    return NC_OK;
}
__attribute__((noinline, cold)) nc_status nc_udp_rebind(nc_linux *io,nc_linux_tunnel *t) {
    return udp_rebind_impl(io,t,NULL);
}
__attribute__((noinline, cold)) nc_status nc_udp_rebind_profile(nc_linux *io,nc_linux_tunnel *t,
        const nc_settings *profile,nc_endpoint endpoint) {
    if (!io || !t || io->tunnel_count!=1 || t!=&io->tunnel || !t->engine ||
        !profile || !endpoint.port || !ipv4_nonzero(endpoint.ipv4)) return NC_INVALID;
    nc_settings resolved=*profile;
    resolved.endpoint=endpoint;
    nc_status status=udp_rebind_impl(io,t,&resolved);
    nc_wipe(&resolved,sizeof resolved);
    return status;
}
__attribute__((noinline, cold)) nc_status nc_udp_restart_handshake(nc_linux *io,nc_linux_tunnel *t) {
    if (!io || t!=&io->tunnel || io->tunnel_count!=1 || !t->engine) return NC_INVALID;
    bool sender_running=!nc_udp_sender_joined(io->udp_sender);
    bool tx_direct_running=t->tx_encrypt && nc_tx_encrypt_direct(t->tx_encrypt) && !nc_tx_encrypt_joined(t->tx_encrypt);
    if (sender_running && nc_udp_sender_stop(io->udp_sender)<0) return NC_SYS;
    if (tx_direct_running && udp_direct_tx_stop(t)<0) return NC_SYS;
    if (t->rx_decrypt && nc_rx_decrypt_flush_drop(t->rx_decrypt)<0) return NC_SYS;
    if (t->tx_encrypt && !tx_direct_running && nc_tx_encrypt_flush_drop(t->tx_encrypt)<0) return NC_SYS;
    nc_engine_rebind(t->engine);
    /* The socket still owns its buffered input and accepted TUN delivery. */
    t->pending=t->writable=t->cookie_associated=false; t->pending_len=0; t->pending_kind=0;
    t->pending_to=t->cookie_to=(nc_endpoint){0};
    if (tx_direct_running) {
        nc_tx_encrypt_clear_socket_error(t->tx_encrypt);
        if (udp_direct_tx_restart(io,t)!=NC_OK) return NC_SYS;
    }
    if (!sender_running) return NC_OK;
    if (io->cpu_affinity_auto) {
        io->cpu_auto_checked=false;
        io->affinity_sender_cpu=-1;io->cpu_sender_mask_active=false;
    }
    return udp_sender_restart(io,t,false);
}
nc_status nc_clock_read(nc_time *now) {
    if (!now) return NC_INVALID;
    struct timespec mono,real;
    if (clock_gettime(CLOCK_MONOTONIC,&mono)<0 || clock_gettime(CLOCK_REALTIME,&real)<0 ||
        mono.tv_sec<0 || real.tv_sec<0 || mono.tv_nsec<0 || mono.tv_nsec>=1000000000 ||
        real.tv_nsec<0 || real.tv_nsec>=1000000000 || (uint64_t)mono.tv_sec>(UINT64_MAX-1000)/1000) return NC_SYS;
    *now=(nc_time){(uint64_t)mono.tv_sec*1000+(uint64_t)mono.tv_nsec/1000000,(uint64_t)real.tv_sec,(uint32_t)real.tv_nsec};
    return NC_OK;
}
static nc_status clock_syscall_tick(nc_clock_cache *cache,nc_time *now) {
    if (!cache || !now) return NC_INVALID;
    struct timespec mono;
    if (clock_gettime(CLOCK_MONOTONIC,&mono)<0) return NC_SYS;
    if (mono.tv_sec<0 || mono.tv_nsec<0 || mono.tv_nsec>=1000000000 ||
        (uint64_t)mono.tv_sec>(UINT64_MAX-1000)/1000) { errno=EPROTO; return NC_SYS; }
    uint64_t sec=(uint64_t)mono.tv_sec,elapsed_sec=0;
    uint32_t nsec=(uint32_t)mono.tv_nsec,elapsed_nsec=0;
    if (cache->valid) {
        if (sec<cache->mono_sec || (sec==cache->mono_sec && nsec<cache->mono_nsec)) { errno=ERANGE; return NC_SYS; }
        elapsed_sec=sec-cache->mono_sec;
        if (nsec<cache->mono_nsec) {
            --elapsed_sec; elapsed_nsec=1000000000u-cache->mono_nsec+nsec;
        } else elapsed_nsec=nsec-cache->mono_nsec;
    }
    nc_clock_cache next=*cache;
    uint64_t unix_sec;
    uint32_t unix_nsec;
    if (!cache->valid || elapsed_sec>=1) {
        struct timespec real;
        if (clock_gettime(CLOCK_REALTIME,&real)<0) return NC_SYS;
        if (real.tv_sec<0 || real.tv_nsec<0 || real.tv_nsec>=1000000000) { errno=EPROTO; return NC_SYS; }
        unix_sec=(uint64_t)real.tv_sec; unix_nsec=(uint32_t)real.tv_nsec;
        next.valid=true; next.mono_sec=sec; next.unix_sec=unix_sec;
        next.mono_nsec=nsec; next.unix_nsec=unix_nsec;
    } else {
        unix_sec=cache->unix_sec; unix_nsec=cache->unix_nsec+elapsed_nsec;
        if (unix_nsec>=1000000000) {
            if (unix_sec==UINT64_MAX) { errno=EOVERFLOW; return NC_SYS; }
            ++unix_sec; unix_nsec-=1000000000;
        }
    }
    *now=(nc_time){sec*1000+nsec/1000000,unix_sec,unix_nsec};
    *cache=next;
    return NC_OK;
}

#ifdef NC_TESTING
static uint64_t (*clock_counter_reader)(void);
void nc_test_clock_counter_reader(uint64_t (*reader)(void)) { clock_counter_reader=reader; }
#endif
static uint64_t clock_counter_read(void) {
#ifdef NC_TESTING
    if (clock_counter_reader) return clock_counter_reader();
#endif
#ifdef __arm__
    uint32_t lo,hi;
    __asm__ volatile("isb\n\tmrrc p15, 1, %0, %1, c14" : "=r"(lo),"=r"(hi) : : "memory");
    return (uint64_t)hi<<32|lo;
#elif defined(__aarch64__)
    /* Same virtual counter on arm64 (RB5009). Linux sets CNTKCTL_EL1.EL0VCTEN;
     * if a kernel does not, the startup probe below catches SIGILL. */
    uint64_t value;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(value) : : "memory");
    return value;
#else
    return 0;
#endif
}
/* Diagnostic-only sample. Never updates the protocol clock or its calibration;
 * a service uses this one timestamp for all accepted transport records. */
bool nc_clock_diag_us(const nc_clock_cache *cache,uint64_t *microseconds) {
    if (!microseconds) return false;
    int saved=errno;
    uint64_t sec,us;
    if (cache && cache->counter_enabled && cache->counter_hz) {
        uint64_t counter=clock_counter_read();
        if (counter<cache->counter_previous || counter<cache->counter_anchor ||
            cache->mono_nsec>=1000000000u) { errno=saved;return false; }
        uint64_t cycles=counter-cache->counter_anchor;
        uint64_t elapsed_sec=cycles/cache->counter_hz;
        /* Calibrated frequencies are bounded at 1 GHz. */
        if (cache->counter_hz>1000000000u || elapsed_sec>UINT64_MAX-cache->mono_sec) {
            errno=saved;return false;
        }
        sec=cache->mono_sec+elapsed_sec;
        us=(cache->mono_nsec+(cycles%cache->counter_hz)*1000000000u/cache->counter_hz)/1000u;
    } else {
        struct timespec mono;
#ifdef NC_TESTING
        int status=nc_test_diag_clock_gettime(CLOCK_MONOTONIC,&mono);
#else
        int status=clock_gettime(CLOCK_MONOTONIC,&mono);
#endif
        if (status<0 || mono.tv_sec<0 || mono.tv_nsec<0 || mono.tv_nsec>=1000000000) {
            errno=saved;return false;
        }
        sec=(uint64_t)mono.tv_sec;us=(uint64_t)mono.tv_nsec/1000u;
    }
    bool valid=sec<=(UINT64_MAX-us)/1000000u;
    if (valid) *microseconds=sec*1000000u+us;
    errno=saved;return valid;
}
static void tun_idle_busy_sample(nc_linux *io,const nc_clock_cache *cache,uint64_t counter) {
    if (!cache->counter_enabled || io->tun_idle_busy.failed ||
        (io->tun_idle_busy.started && counter<io->tun_idle_busy.previous)) {
        io->tun_idle_busy.failed=true;
        io->tun_idle_busy_pct_last=100;
        return;
    }
    if (!cache->counter_hz || !io->tun_idle_busy.started) {
        io->tun_idle_busy.started=cache->counter_hz!=0;
        io->tun_idle_busy.previous=counter;
        io->tun_idle_busy_pct_last=100;
        return;
    }
    uint64_t elapsed=counter-io->tun_idle_busy.previous;
    io->tun_idle_busy.previous=counter;
    io->tun_idle_busy.total+=elapsed;
    if (!io->tun_idle_busy.waiting) io->tun_idle_busy.busy+=elapsed;
    /* One observation closes a window after at least 10 ms. A long poll
     * belongs to that window in full; no loop or reads for empty windows. */
    uint64_t window=cache->counter_hz/100+(cache->counter_hz%100!=0);
    if (io->tun_idle_busy.total<window) return;
    uint64_t total=io->tun_idle_busy.total,busy=io->tun_idle_busy.busy;
    /* Only very long sleeps need scaling. The quotient stays bounded by
     * 100*256; ordinary 10 ms windows retain every raw counter tick. */
    while (total>UINT64_MAX/25600u) { total>>=1; busy>>=1; }
    unsigned sample=(unsigned)(busy*25600u/total);
    io->tun_idle_busy.pct_q8=io->tun_idle_busy.estimated ?
        (io->tun_idle_busy.pct_q8+sample)/2 : sample;
    io->tun_idle_busy.estimated=true;
    io->tun_idle_busy_pct_last=io->tun_idle_busy.pct_q8/256u;
    io->tun_idle_busy.total=io->tun_idle_busy.busy=0;
}
/* Owner publishes only the gate decision; workers never read the mutable
 * counter estimator. Missing calibration and counter faults close the gate. */
static void tun_gso_busy_publish(nc_linux *io) {
    if (io->tun_writer_gso_busy)
        atomic_store_explicit(&io->tun_packet.gso_busy_allowed,
            io->tun_idle_busy.started && io->tun_idle_busy.estimated && !io->tun_idle_busy.failed &&
            io->tun_idle_busy.pct_q8<io->tun_writer_gso_busy*256u,memory_order_release);
}
void nc_tun_idle_busy_tick(nc_linux *io,const nc_clock_cache *cache) {
    if (!nc_tun_idle_busy_enabled(io)) return;
    tun_idle_busy_sample(io,cache,cache->counter_previous);
    tun_gso_busy_publish(io);
    io->tun_idle_busy.waiting=false;
}
void nc_tun_idle_busy_poll(nc_linux *io,nc_clock_cache *cache) {
    if (!nc_tun_idle_busy_enabled(io)) return;
    if (cache->counter_enabled && !io->tun_idle_busy.failed) {
        uint64_t counter=clock_counter_read();
        /* Include this boundary in the protocol clock's rollback check.
         * The protocol anchor and last issued time remain unchanged. */
        if (counter<cache->counter_previous) io->tun_idle_busy.failed=true;
        else cache->counter_previous=counter;
        tun_idle_busy_sample(io,cache,counter);
    } else {
        io->tun_idle_busy.failed=true;
        io->tun_idle_busy_pct_last=100;
    }
    tun_gso_busy_publish(io);
    io->tun_idle_busy.waiting=true;
}
/* Only installed around one startup read, before any worker can exist. */
static sigjmp_buf clock_counter_probe;
static void clock_counter_sigill(int signal_number) {
    (void)signal_number; siglongjmp(clock_counter_probe,1);
}
nc_status nc_clock_counter_enable(nc_clock_cache *cache) {
    if (!cache || cache->counter_requested) return NC_INVALID;
#if !defined(__arm__) && !defined(__aarch64__)
#ifdef NC_TESTING
    if (!clock_counter_reader) { errno=ENOTSUP; return NC_SYS; }
#else
    errno=ENOTSUP; return NC_SYS;
#endif
#endif
    struct sigaction action={0},previous;
    action.sa_handler=clock_counter_sigill; sigemptyset(&action.sa_mask);
    if (sigaction(SIGILL,NULL,&previous)<0) return NC_SYS;
    volatile sig_atomic_t available=0;
    volatile uint64_t sample=0;
    if (!sigsetjmp(clock_counter_probe,1)) {
        if (sigaction(SIGILL,&action,NULL)<0) return NC_SYS;
        sample=clock_counter_read(); available=1;
    }
    if (sigaction(SIGILL,&previous,NULL)<0) return NC_SYS;
    if (!available) { errno=ENOTSUP; return NC_SYS; }
    cache->counter_requested=cache->counter_enabled=true;
    cache->counter_previous=sample;
    return NC_OK;
}
static bool clock_counter_elapsed(const nc_clock_cache *cache,const struct timespec *mono,uint64_t *ns) {
    uint64_t sec=(uint64_t)mono->tv_sec;
    uint32_t nsec=(uint32_t)mono->tv_nsec;
    if (sec<cache->mono_sec || (sec==cache->mono_sec && nsec<cache->mono_nsec)) { errno=ERANGE; return false; }
    sec-=cache->mono_sec;
    if (nsec<cache->mono_nsec) { --sec; nsec+=1000000000u-cache->mono_nsec; }
    else nsec-=cache->mono_nsec;
    if (sec>(UINT64_MAX-nsec)/1000000000u) { errno=EOVERFLOW; return false; }
    *ns=sec*1000000000u+nsec; return true;
}
/* Cold calibration only. Q32 of cycles/ns avoids a potentially overflowing
 * cycles*1e9 product even after a long sleep. Q32 contributes below 0.233 Hz;
 * rounding to integer Hz bounds the total error below 0.733 Hz. */
static uint64_t clock_counter_frequency(uint64_t cycles,uint64_t ns) {
    if (cycles>ns || cycles<ns/1000+(ns%1000!=0)) return 0;
    uint64_t ratio=cycles==ns ? 1 : 0,remainder=cycles==ns ? 0 : cycles;
    for (unsigned i=0;i<32;++i) {
        ratio<<=1;
        if (remainder>=ns-remainder) { remainder-=ns-remainder; ratio|=1; }
        else remainder*=2;
    }
    return (ratio*1000000000u+(UINT64_C(1)<<31))>>32;
}
static nc_status clock_counter_fallback(nc_clock_cache *cache,nc_time *now) {
    cache->counter_enabled=false;
    nc_counter_add(&cache->counter_fallbacks,1);
    /* A fallback is a new reference pair, where REALTIME may step. */
    cache->valid=false;
    nc_status status=clock_syscall_tick(cache,now);
    if (status==NC_OK) {
        if (now->mono_ms<cache->counter_last_mono_ms) now->mono_ms=cache->counter_last_mono_ms;
        cache->counter_last_mono_ms=now->mono_ms;
    }
    return status;
}
nc_status nc_clock_tick(nc_clock_cache *cache,nc_time *now) {
    if (!cache || !now) return NC_INVALID;
    if (!cache->counter_enabled) {
        nc_status status=clock_syscall_tick(cache,now);
        if (status==NC_OK && cache->counter_requested) {
            if (now->mono_ms<cache->counter_last_mono_ms) now->mono_ms=cache->counter_last_mono_ms;
            cache->counter_last_mono_ms=now->mono_ms;
        }
        return status;
    }
    uint64_t counter=clock_counter_read();
    if (counter<cache->counter_previous) return clock_counter_fallback(cache,now);
    nc_clock_cache next=*cache;
    next.counter_previous=counter;
    uint64_t cycles=counter-cache->counter_anchor;
    nc_time fresh;
    if (cache->counter_hz && cycles<cache->counter_hz) {
        /* cycles<hz<=1e9 bounds this Q32 product below 1e9*2^32. */
        uint32_t ns=(uint32_t)((cycles*cache->counter_scale)>>32);
        uint32_t mono_ns=cache->mono_nsec+ns,unix_ns=cache->unix_nsec+ns;
        uint64_t carry=unix_ns/1000000000u;
        if (carry && cache->unix_sec==UINT64_MAX) { errno=EOVERFLOW; return NC_SYS; }
        uint64_t mono_ms=cache->mono_sec*1000;
        if (mono_ns/1000000u>UINT64_MAX-mono_ms) { errno=EOVERFLOW; return NC_SYS; }
        fresh=(nc_time){mono_ms+mono_ns/1000000u,
            cache->unix_sec+carry,unix_ns%1000000000u};
    } else {
        struct timespec mono,real;
        if (clock_gettime(CLOCK_MONOTONIC,&mono)<0 || clock_gettime(CLOCK_REALTIME,&real)<0) return NC_SYS;
        if (mono.tv_sec<0 || real.tv_sec<0 || mono.tv_nsec<0 || mono.tv_nsec>=1000000000 ||
            real.tv_nsec<0 || real.tv_nsec>=1000000000 ||
            (uint64_t)mono.tv_sec>(UINT64_MAX-1000)/1000) { errno=EPROTO; return NC_SYS; }
        uint64_t elapsed=0;
        if (cache->counter_started) {
            if (!clock_counter_elapsed(cache,&mono,&elapsed)) return NC_SYS;
            if (elapsed>=500000000u) {
                uint64_t hz=clock_counter_frequency(cycles,elapsed);
                if (hz<1000000u || hz>1000000000u) return clock_counter_fallback(cache,now);
                next.counter_hz=hz;
                next.counter_scale=(UINT64_C(1000000000)<<32)/(uint32_t)hz;
            }
        }
        fresh=(nc_time){(uint64_t)mono.tv_sec*1000+(uint32_t)mono.tv_nsec/1000000u,
            (uint64_t)real.tv_sec,(uint32_t)real.tv_nsec};
        /* Keep the first pair until calibration spans at least 500 ms. */
        if (!cache->counter_started || next.counter_hz) {
            next.valid=next.counter_started=true;
            next.mono_sec=(uint64_t)mono.tv_sec; next.mono_nsec=(uint32_t)mono.tv_nsec;
            next.unix_sec=(uint64_t)real.tv_sec; next.unix_nsec=(uint32_t)real.tv_nsec;
            next.counter_anchor=counter;
        }
    }
    /* The sampled MONOTONIC can lag the extrapolation slightly at refresh. */
    if (fresh.mono_ms<cache->counter_last_mono_ms) fresh.mono_ms=cache->counter_last_mono_ms;
    next.counter_last_mono_ms=fresh.mono_ms;
    *cache=next; *now=fresh; return NC_OK;
}

static __attribute__((noinline, cold)) void udp_recovery_log(const nc_linux_tunnel *t) {
    if (t->udp_recovery.attempts)
        fprintf(stderr,t->listen_port ? "io_diag udp_silence_restarts=%" PRIu64 "\n" :
                "io_diag udp_silence_rebinds=%" PRIu64 "\n",t->udp_recovery.attempts);
    if (t->port_rotate.rotations || t->port_rotate.dns_rebinds ||
        t->port_rotate.dns_failures || t->fallback.switches)
        fprintf(stderr,"io_diag port_rotations=%" PRIu64 " dns_rebinds=%" PRIu64
                " dns_failures=%" PRIu64 " fallback_switches=%" PRIu64 "\n",
                t->port_rotate.rotations,t->port_rotate.dns_rebinds,
                t->port_rotate.dns_failures,t->fallback.switches);
}
