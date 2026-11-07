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
#include <inttypes.h>
#include <dirent.h>
#include <setjmp.h>

#ifdef NC_TESTING
#define opendir nc_test_opendir
#define readdir nc_test_readdir
#define closedir nc_test_closedir
#endif

static bool same(const nc_cidr *a,const nc_cidr *b) {
    return a->family==b->family && !memcmp(a->addr,b->addr,a->family==4 ? 4 : 16);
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
nc_status nc_netplan_validate(const nc_settings *s,const nc_netplan *p) {
    if (!s || !p || !s->endpoint.port || !s->address_count || s->address_count>8 ||
        !s->allowed_count || s->allowed_count>64 || !p->route_count || p->route_count>64) return NC_INVALID;
    if (p->status_interval && (p->status_interval<60 || p->status_interval>86400)) return NC_INVALID;
    if (p->udp_rx_budget!=0 && p->udp_rx_budget!=1 && p->udp_rx_budget!=8 &&
        p->udp_rx_budget!=16 && p->udp_rx_budget!=32) return NC_INVALID;
    if (p->udp_rx_extra!=0 && p->udp_rx_extra!=8) return NC_INVALID;
    if (p->udp_rx_extra && ((p->udp_rx_budget!=0 && p->udp_rx_budget!=8) ||
        p->udp_rx_reader!=NC_UDP_RX_INLINE || (p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_HYBRID && p->tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE && p->tun_writer_mode!=NC_TUN_WRITER_UDP_PACKET8))) return NC_INVALID;
    if (p->udp_rx_layout!=NC_UDP_RX_COMPACT && p->udp_rx_layout!=NC_UDP_RX_SPLIT2K) return NC_INVALID;
    if (p->udp_rx_reader!=NC_UDP_RX_INLINE && p->udp_rx_reader!=NC_UDP_RX_THREAD) return NC_INVALID;
    if (p->udp_sender_mode!=NC_UDP_SENDER_INLINE && p->udp_sender_mode!=NC_UDP_SENDER_THREAD) return NC_INVALID;
    if (p->loop_wait_mode!=NC_LOOP_WAIT_POLL && p->loop_wait_mode!=NC_LOOP_WAIT_EPOLL) return NC_INVALID;
    if (p->udp_gso && p->udp_sender_mode!=NC_UDP_SENDER_THREAD) return NC_INVALID;
    if (p->udp_sender_mode==NC_UDP_SENDER_THREAD &&
        (p->udp_rx_reader!=NC_UDP_RX_INLINE || p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ||
         p->udp_flow_audit_source.port)) return NC_INVALID;
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE && p->tun_writer_mode!=NC_TUN_WRITER_THREAD &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD && p->tun_writer_mode!=NC_TUN_WRITER_UDP_HYBRID &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE && p->tun_writer_mode!=NC_TUN_WRITER_UDP_PACKET8) return NC_INVALID;
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE &&
        (p->udp_rx_reader!=NC_UDP_RX_INLINE || p->udp_flow_audit_source.port)) return NC_INVALID;
    if (p->tun_writers>2 || (p->tun_writers==2 &&
        (p->tun_writer_mode!=NC_TUN_WRITER_THREAD || p->tun_offload_tcp))) return NC_INVALID;
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (p->tun_writers==2) return NC_INVALID;
#endif
    if (p->tun_writer_resume>32 || (p->tun_writer_resume>1 &&
        (p->tun_writer_mode==NC_TUN_WRITER_INLINE || p->tun_offload_tcp ||
         p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8))) return NC_INVALID;
#if (NC_TUN_NAPI) == 1
    if (p->tun_writer_resume>1) return NC_INVALID;
#endif
    if (p->tun_offload_tcp && p->tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        p->tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE) return NC_INVALID;
    if (p->tun_txqueuelen && (p->tun_txqueuelen<64 || p->tun_txqueuelen>16384)) return NC_INVALID;
    if (p->udp_connect && p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8) return NC_INVALID;
    if (p->udp_syscall_cheap && (!p->udp_connect || p->udp_rx_reader!=NC_UDP_RX_INLINE ||
        p->udp_rx_layout!=NC_UDP_RX_COMPACT || p->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ||
        p->udp_flow_audit_source.port)) return NC_INVALID;
    if (p->cpu_affinity_auto && (!p->udp_connect || p->cpu_affinity || p->cpu_writer_set || p->cpu_writer2_set || p->cpu_sender_set ||
        p->cpu_rx_set || p->udp_rx_reader!=NC_UDP_RX_INLINE)) return NC_INVALID;
    if ((!p->cpu_affinity && (p->cpu_writer_set || p->cpu_writer2_set || p->cpu_rx_set || p->cpu_sender_set)) ||
        (p->cpu_affinity && (p->cpu_owner>63 ||
        (p->cpu_writer_set && (p->cpu_writer>63 || p->tun_writer_mode==NC_TUN_WRITER_INLINE)) ||
        (p->cpu_writer2_set && (p->cpu_writer2>63 || p->tun_writers!=2)) ||
        (p->cpu_rx_set && (p->cpu_rx>63 || p->udp_rx_reader!=NC_UDP_RX_THREAD)) ||
        (p->cpu_sender_set && (p->cpu_sender>63 || p->udp_sender_mode!=NC_UDP_SENDER_THREAD))))) return NC_INVALID;
    /* A worker started after owner pinning would silently inherit its one-CPU
     * mask, so an active worker must name its own CPU explicitly. */
    if (p->cpu_affinity && ((p->tun_writer_mode!=NC_TUN_WRITER_INLINE && !p->cpu_writer_set) ||
        (p->tun_writers==2 && !p->cpu_writer2_set) ||
        (p->udp_rx_reader==NC_UDP_RX_THREAD && !p->cpu_rx_set) ||
        (p->udp_sender_mode==NC_UDP_SENDER_THREAD && !p->cpu_sender_set))) return NC_INVALID;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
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
    if (p->router_egress_source.family) {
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
        if (!family || !allowed) return NC_INVALID;
        for (size_t j=0;j<i;++j) if (same(r,&p->tun_routes[j])) return NC_INVALID;
    }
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
static nc_udp_diagnostics udp_diagnostics(int fd) {
    nc_udp_diagnostics d={0}; int saved=errno;
    d.rcvbuf_ok=socket_buffer(fd,SO_RCVBUF,&d.rcvbuf);
    d.sndbuf_ok=socket_buffer(fd,SO_SNDBUF,&d.sndbuf);
    udp_meminfo(fd,&d); errno=saved; return d;
}
nc_udp_stamp nc_udp_diag_stamp(nc_linux *io) {
    if (io->disable_udp_service_diagnostics) return (nc_udp_stamp){0};
    int saved=errno; struct timespec ts={0}; nc_udp_stamp t={0};
#ifdef NC_TESTING
    int result=nc_test_diag_clock_gettime(CLOCK_MONOTONIC,&ts);
#else
    int result=clock_gettime(CLOCK_MONOTONIC,&ts);
#endif
    if (result==0 && ts.tv_sec>=0 && ts.tv_nsec>=0 && ts.tv_nsec<1000000000 &&
        (uint64_t)ts.tv_sec<=(UINT64_MAX-(uint64_t)ts.tv_nsec)/1000000000) {
        t.ns=(uint64_t)ts.tv_sec*1000000000+(uint64_t)ts.tv_nsec;
        t.ok=!io->udp_diag.clock_valid || t.ns>=io->udp_diag.last_clock_ns;
    }
    if (t.ok) { io->udp_diag.last_clock_ns=t.ns; io->udp_diag.clock_valid=true; }
    else {
        nc_counter_add(&io->udp_diag.clock_errors,1); io->udp_diag.gap_valid=false;
        if (io->udp_diag.kernel_gap_valid) nc_counter_add(&io->udp_diag.kernel_gap_incomplete,1);
        io->udp_diag.kernel_gap_valid=false;
    }
    errno=saved; return t;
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
void nc_udp_diag_elapsed(nc_linux *io,nc_udp_timing *timing,nc_udp_stamp start) {
    if (io->disable_udp_service_diagnostics) return;
    udp_elapsed(timing,start,nc_udp_diag_stamp(io));
}
/* Deltas describe two observations on one socket, never the packet being
 * serviced. Modulo uint32 differences are a lower bound across multiple wraps.
 * A failed observation breaks the interval instead of manufacturing a zero. */
static void udp_observe(nc_linux *io,const nc_udp_diagnostics *d,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&io->udp_diag;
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
static void udp_sample(nc_linux *io,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&io->udp_diag;
    if (!now.ok || (s->mem_attempted && now.ns-s->last_mem_ns<100000000)) return;
    int saved=errno; nc_udp_diagnostics d={0}; udp_meminfo(io->udp,&d); udp_observe(io,&d,now); errno=saved;
}
static enum nc_udp_gap udp_gap(const nc_linux *io) {
    return io->tun_pending_len ? NC_UDP_TUN_BLOCKED :
        io->udp_rx.next!=io->udp_rx.count ? NC_UDP_ACTIVE : NC_UDP_IDLE;
}
static void udp_kernel_class_finish(nc_linux *io,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&io->udp_diag;
    if (s->kernel_gap_valid && now.ok && now.ns>=s->kernel_class_ns)
        udp_timing(&s->kernel_gaps[s->kernel_class],now.ns-s->kernel_class_ns);
}
static void udp_kernel_class_observe(nc_linux *io,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&io->udp_diag; enum nc_udp_gap state=udp_gap(io);
    if (!s->kernel_gap_valid || !now.ok || s->kernel_class==state) return;
    udp_kernel_class_finish(io,now); s->kernel_class=state; s->kernel_class_ns=now.ns;
}
nc_udp_stamp nc_udp_diag_refill_begin(nc_linux *io) {
    if (io->disable_udp_service_diagnostics) return (nc_udp_stamp){0};
    nc_udp_stamp now=nc_udp_diag_stamp(io); nc_udp_service_diagnostics *s=&io->udp_diag;
    if (s->kernel_gap_valid && now.ok) {
        udp_timing(&s->kernel_gap,now.ns-s->kernel_gap_ns); udp_kernel_class_finish(io,now);
    }
    s->kernel_gap_valid=false; return now;
}
void nc_udp_diag_refill_end(nc_linux *io,nc_udp_stamp start) {
    if (io->disable_udp_service_diagnostics) return;
    nc_udp_stamp now=nc_udp_diag_stamp(io); nc_udp_service_diagnostics *s=&io->udp_diag;
    udp_elapsed(&s->refill,start,now);
    s->kernel_gap_valid=now.ok; s->kernel_gap_ns=s->kernel_class_ns=now.ns; s->kernel_class=udp_gap(io);
}
static void udp_gap_finish(nc_linux *io,nc_udp_stamp now) {
    nc_udp_service_diagnostics *s=&io->udp_diag;
    if (s->gap_valid && now.ok && now.ns>=s->gap_ns) udp_timing(&s->gaps[s->gap],now.ns-s->gap_ns);
    s->gap_valid=false;
}
void nc_udp_diag_wait(nc_linux *io) {
    if (io->disable_udp_service_diagnostics) return;
    nc_udp_stamp now=nc_udp_diag_stamp(io); udp_sample(io,now); udp_kernel_class_observe(io,now);
    nc_udp_service_diagnostics *s=&io->udp_diag; enum nc_udp_gap gap=udp_gap(io);
    if (s->gap_valid && s->gap==gap) return;
    udp_gap_finish(io,now); s->gap=gap; s->gap_ns=now.ns; s->gap_valid=now.ok;
}
nc_udp_stamp nc_udp_diag_service_begin(nc_linux *io) {
    if (io->disable_udp_service_diagnostics) return (nc_udp_stamp){0};
    nc_udp_stamp now=nc_udp_diag_stamp(io); udp_gap_finish(io,now); udp_kernel_class_observe(io,now); return now;
}
void nc_udp_diag_service_end(nc_linux *io,nc_udp_stamp start) {
    if (io->disable_udp_service_diagnostics) return;
    nc_udp_stamp now=nc_udp_diag_stamp(io); udp_elapsed(&io->udp_diag.rx8,start,now);
    udp_kernel_class_observe(io,now);
    io->udp_diag.gap=udp_gap(io); io->udp_diag.gap_ns=now.ns; io->udp_diag.gap_valid=now.ok;
}
void nc_udp_diag_stop(nc_linux *io) {
    if (io->disable_udp_service_diagnostics) return;
    udp_gap_finish(io,nc_udp_diag_stamp(io));
    /* No next actual refill exists: do not publish a right-censored tail as
     * a complete receive interval, or let it cross a cancelled generation. */
    if (io->udp_diag.kernel_gap_valid) nc_counter_add(&io->udp_diag.kernel_gap_incomplete,1);
    io->udp_diag.kernel_gap_valid=false;
}
static void udp_timing_log(const char *name,const nc_udp_timing *t) {
    fprintf(stderr,"io_diag udp_%s_count=%" PRIu64 " udp_%s_total_ns=%" PRIu64 " udp_%s_max_ns=%" PRIu64
            " udp_%s_le1us=%" PRIu64 " udp_%s_le10us=%" PRIu64 " udp_%s_le100us=%" PRIu64
            " udp_%s_le1ms=%" PRIu64 " udp_%s_le10ms=%" PRIu64 " udp_%s_gt10ms=%" PRIu64 "\n",
            name,t->count,name,t->total_ns,name,t->max_ns,name,t->bins[0],name,t->bins[1],name,t->bins[2],
            name,t->bins[3],name,t->bins[4],name,t->bins[5]);
}
void nc_udp_diag_log(const nc_linux *io) {
    const nc_udp_setup *s=&io->udp_setup; const nc_udp_service_diagnostics *d=&io->udp_diag;
    fprintf(stderr,"io_diag udp_service_diag_enabled=%u udp_service_clock_available=%u udp_service_mem_available=%u\n",
            (unsigned)!io->disable_udp_service_diagnostics,(unsigned)(!io->disable_udp_service_diagnostics && d->clock_valid),
            (unsigned)(!io->disable_udp_service_diagnostics && d->mem_samples!=0));
    fprintf(stderr,"io_diag udp_setup_generation=%" PRIu64 " udp_setup_requested=%" PRIu32 " udp_setup_target=%" PRIu32
            " udp_setup_normal_actual=%" PRIu32 " udp_setup_force_attempted=%u udp_setup_force_errno=%u udp_setup_final_actual=%" PRIu32 "\n",
            io->generation,s->requested,s->target,s->normal_actual,(unsigned)s->force_attempted,(unsigned)s->force_errno,s->final_actual);
    fprintf(stderr,"io_diag udp_diag_clock_errors=%" PRIu64 " udp_mem_samples=%" PRIu64 " udp_mem_errors=%" PRIu64
            " udp_drop_intervals=%" PRIu64 " udp_drop_delta=%" PRIu64 " udp_drop_interval_ns=%" PRIu64
            " udp_rmem_max=%" PRIu32 " udp_backlog_max=%" PRIu32 " udp_kernel_gap_incomplete=%" PRIu64 "\n",
            d->clock_errors,d->mem_samples,d->mem_errors,d->drop_intervals,d->drop_delta,d->drop_interval_ns,d->rmem_max,d->backlog_max,d->kernel_gap_incomplete);
    udp_timing_log("gap_active",&d->gaps[NC_UDP_ACTIVE]); udp_timing_log("gap_idle",&d->gaps[NC_UDP_IDLE]);
    udp_timing_log("gap_tun",&d->gaps[NC_UDP_TUN_BLOCKED]); udp_timing_log("refill",&d->refill); udp_timing_log("rx8",&d->rx8);
    udp_timing_log("kernel_gap",&d->kernel_gap); udp_timing_log("kernel_gap_active",&d->kernel_gaps[NC_UDP_ACTIVE]);
    udp_timing_log("kernel_gap_idle",&d->kernel_gaps[NC_UDP_IDLE]); udp_timing_log("kernel_gap_tun",&d->kernel_gaps[NC_UDP_TUN_BLOCKED]);
}
nc_udp_diagnostics nc_linux_udp_diagnostics(nc_linux *io) {
    nc_udp_diagnostics d=udp_diagnostics(io->udp);
    if (!io->disable_udp_service_diagnostics) udp_observe(io,&d,nc_udp_diag_stamp(io));
    /* sk_drops is a kernel uint32 counter: this is a lower bound if it wraps.
     * Missing retired samples remain explicit even when the new socket works. */
    d.drops_ok=d.mem_ok && !io->udp_retired_unavailable;
    nc_counter_add(&d.rx_drops,io->udp_retired_drops); return d;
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
void nc_udp_rx_initialize(nc_linux *io) {
    for (unsigned i=0;i<NC_LINUX_RX_RECORDS;++i) {
        io->udp_rx.large_id[i]=UINT8_MAX;
        struct iovec *vectors;
        bool split=io->udp_rx_layout==NC_UDP_RX_SPLIT2K;
        if (split) {
            vectors=io->udp_rx.split_vectors[i];
            vectors[0]=(struct iovec){io->udp_rx.data+(size_t)i*NC_LINUX_RX_SMALL,NC_LINUX_RX_SMALL};
            vectors[1]=(struct iovec){io->udp_rx.data+NC_LINUX_RX_LARGE_BASE+NC_LINUX_RX_SMALL,
                NC_LINUX_AGGREGATE_MAX-NC_LINUX_RX_SMALL};
        } else {
            vectors=&io->udp_rx.vectors[i];
            vectors[0]=(struct iovec){io->udp_rx.data,NC_LINUX_AGGREGATE_MAX};
        }
        io->udp_rx.messages[i].msg_hdr=(struct msghdr){
            .msg_name=&io->udp_rx.from[i],.msg_iov=vectors,.msg_iovlen=split ? 2 : 1,
            .msg_control=io->udp_rx.control[i].bytes};
    }
}
static nc_status udp_socket_new(uint16_t listen_port,nc_endpoint endpoint,bool connected,
                                bool enable_gro,int previous,uint16_t previous_port,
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
static nc_status udp_new(nc_linux *io,int *out,uint16_t *port,nc_udp_gro *gro,nc_udp_setup *setup) {
    const char *reason;
    return udp_socket_new(io->listen_port,io->udp_endpoint,io->udp_connect,!io->udp_syscall_cheap,
                          io->udp,io->bound_port,out,port,gro,setup,&reason);
}
nc_status nc_udp_check_open(const nc_settings *s,int *out,const char **reason) {
    if (!out || !reason) return NC_INVALID;
    *out=-1; *reason="endpoint";
    if (!s || !s->endpoint.port) return NC_INVALID;
    uint16_t port; nc_udp_gro gro; nc_udp_setup setup;
    return udp_socket_new(s->listen_port,s->endpoint,true,false,-1,0,
                          out,&port,&gro,&setup,reason);
}
static nc_status create_route(nc_linux *io,nc_owned_route route) {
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
        unsigned digit=ch>='0' && ch<='9' ? ch-'0' : ch>='a' && ch<='f' ? ch-'a'+10u :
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
nc_status nc_linux_open(const nc_settings *s,const nc_netplan *p,nc_linux **out) {
    if (!out) return NC_INVALID;
    *out=NULL;
    if (nc_netplan_validate(s,p)!=NC_OK) return NC_INVALID;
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
            (p->cpu_sender_set && !nc_cpu_affinity_contains(&cpu_original,p->cpu_sender))) {
            errno=EINVAL;
            fprintf(stderr,"error field=cpu_affinity_mask line=0 code=SYS reason=cpu_unavailable\n"); return NC_SYS;
        }
    }
    nc_linux *io=calloc(1,sizeof *io); if (!io) return NC_NOMEM;
    io->udp=io->tun=io->nl=io->signal=io->egress.nl=-1; io->listen_port=s->listen_port; io->mtu=s->mtu;
    io->udp_service_diagnostics_requested=!p->disable_udp_service_diagnostics;
    io->disable_udp_service_diagnostics=p->disable_udp_service_diagnostics || p->udp_rx_reader==NC_UDP_RX_THREAD;
    io->udp_connect=p->udp_connect; io->udp_endpoint=s->endpoint;
    io->udp_syscall_cheap=p->udp_syscall_cheap; io->clock_counter=p->clock_counter;
    io->udp_rx_budget=p->udp_rx_budget ? p->udp_rx_budget : 8;
    io->udp_rx_extra=p->udp_rx_extra;
    io->udp_rx_layout=p->udp_rx_layout;
    io->udp_rx_reader=p->udp_rx_reader;
    io->tun_writer_mode=p->tun_writer_mode;
    io->tun_writers=p->tun_writers ? p->tun_writers : 1;
    io->tun_writer_resume=p->tun_writer_resume ? p->tun_writer_resume : 1;
    io->udp_sender_mode=p->udp_sender_mode; io->udp_gso=p->udp_gso;
    io->loop_wait_mode=p->loop_wait_mode;
    io->status_interval=p->status_interval;
    io->tun_offload_tcp=p->tun_offload_tcp;
    io->cpu_affinity=p->cpu_affinity; io->cpu_original=cpu_original; io->cpu_owner=p->cpu_owner;
    io->cpu_affinity_auto=p->cpu_affinity_auto;io->cpu_auto_disabled=cpu_auto_disabled;
    io->affinity_incoming_cpu=io->affinity_owner_cpu=io->affinity_writer_cpu=io->affinity_writer2_cpu=io->affinity_sender_cpu=-1;
    io->cpu_writer_set=p->cpu_writer_set; io->cpu_writer=p->cpu_writer;
    io->cpu_writer2_set=p->cpu_writer2_set; io->cpu_writer2=p->cpu_writer2;
    io->cpu_rx_set=p->cpu_rx_set; io->cpu_rx=p->cpu_rx;
    io->cpu_sender_set=p->cpu_sender_set; io->cpu_sender=p->cpu_sender;
    io->udp_flow.source=p->udp_flow_audit_source;
#ifdef NC_MATCHED_WINDOW_DIAG
    if (p->matched_window.enabled && !nc_mw_init(&io->mw_shared,&p->matched_window)) {
        /* A diagnostic initialization fault is visible quality, not a new
         * Linux/packet failure. Validation above already checked identity. */
        io->mw_shared.config=p->matched_window;
        io->mw_owner.quality|=NC_MW_Q_CLOCK;
    }
#endif
    nc_udp_rx_initialize(io);
    bool v4=false,v6=false;
    for (size_t i=0;i<s->address_count;++i) { v4|=s->addresses[i].family==4; v6|=s->addresses[i].family==6; }
    const char *stage="forwarding";
    if (p->udp_sender_mode==NC_UDP_SENDER_THREAD) {
        stage="UDP_sender_reserve";
        if (nc_udp_sender_create(p->udp_gso,&io->udp_sender)<0) goto failed;
        if (nc_udp_sender_set_cheap(io->udp_sender,p->udp_syscall_cheap)<0) goto failed;
        if (p->cpu_sender_set && nc_udp_sender_set_cpu(io->udp_sender,p->cpu_sender)<0) goto failed;
        if (p->cpu_affinity_auto && !cpu_auto_disabled && nc_udp_sender_enable_auto_cpu(io->udp_sender)<0) {
            fprintf(stderr,"warning field=cpu_affinity_auto operation=sender_startup errno=%d disabled=1\n",errno);
            io->cpu_auto_disabled=true;
        }
        stage="forwarding";
    }
    if (p->tun_writer_mode!=NC_TUN_WRITER_INLINE) {
        stage="TUN_writer_reserve";
        if (nc_tun_writer_create(io->mtu,&io->tun_writer)<0) goto failed;
        if (nc_tun_writer_set_resume(io->tun_writer,io->tun_writer_resume)<0) goto failed;
        if (p->tun_offload_tcp) {
            stage="TUN_offload_reserve";
            if (nc_tun_writer_set_tcp_offload(io->tun_writer)<0) goto failed;
            stage="TUN_writer_reserve";
        }
        if (p->cpu_writer_set && nc_tun_writer_set_cpu(io->tun_writer,p->cpu_writer)<0) goto failed;
        if (p->cpu_affinity_auto && !cpu_auto_disabled && nc_tun_writer_enable_auto_cpu(io->tun_writer)<0) {
            fprintf(stderr,"warning field=cpu_affinity_auto operation=writer_startup errno=%d disabled=1\n",errno);
            io->cpu_auto_disabled=true;
        }
        if (io->tun_writers==2) {
            if (nc_tun_writer_create(io->mtu,&io->tun_writer2)<0) goto failed;
            if (nc_tun_writer_set_resume(io->tun_writer2,io->tun_writer_resume)<0) goto failed;
            if (p->cpu_writer2_set && nc_tun_writer_set_cpu(io->tun_writer2,p->cpu_writer2)<0) goto failed;
            if (p->cpu_affinity_auto && !io->cpu_auto_disabled && nc_tun_writer_enable_auto_cpu(io->tun_writer2)<0) {
                fprintf(stderr,"warning field=cpu_affinity_auto operation=writer2_startup errno=%d disabled=1\n",errno);
                io->cpu_auto_disabled=true;
            }
        }
        stage="forwarding";
    }
    if ((v4 && prerequisite("/proc/sys/net/ipv4/ip_forward",'1')!=NC_OK) ||
        (v6 && (prerequisite("/proc/sys/net/ipv6/conf/all/forwarding",'1')!=NC_OK ||
                prerequisite("/proc/sys/net/ipv6/conf/default/forwarding",'1')!=NC_OK))) goto failed;
    stage="UDP_DF_RCVBUF_bind";
    if (udp_new(io,&io->udp,&io->bound_port,&io->gro,&io->udp_setup)!=NC_OK) goto failed;
    stage="TUN_CAP_NET_ADMIN";
    io->tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC);
    if (io->tun<0) goto failed;
    struct ifreq ifr={0}; ifr.ifr_flags=(short)(IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL);
    if (p->tun_offload_tcp) ifr.ifr_flags=(short)((unsigned short)ifr.ifr_flags|IFF_VNET_HDR);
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
    if (p->tun_offload_tcp) {
        stage="TUN_VNET_HDR_set";
        int result=ioctl(io->tun,TUNSETIFF,&ifr);
        if (result!=0) { if (result>0) errno=EPROTO; goto failed; }
    } else if (ioctl(io->tun,TUNSETIFF,&ifr)<0) goto failed;
    if (p->tun_offload_tcp) {
        /* Deliberately no TUNSETOFFLOAD: the kernel must not hand GSO or
         * CHECKSUM_PARTIAL packets to the uplink engine on read. */
        stage="TUN_VNET_HDR_size";
        int size=(int)sizeof(struct virtio_net_hdr);
        int result=ioctl(io->tun,TUNSETVNETHDRSZ,&size);
        if (result!=0) { if (result>0) errno=EPROTO; goto failed; }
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
    unsigned int expected=IFF_TUN|IFF_NO_PI|IFF_NAPI|(p->tun_offload_tcp ? IFF_VNET_HDR : 0);
    if ((actual&modes)!=expected) {errno=EPROTO;goto failed;}
    fprintf(stderr,"tun_mode napi=1 verified=1\n");
    stage="TUN_index";
#endif
    if ((p->tun_rps_mask || p->udp_rps_mask) && !rps_interface_name(ifr.ifr_name)) {
        stage=p->tun_rps_mask ? "tun_rps_set" : "udp_rps_interface";
        goto failed;
    }
    memcpy(io->tun_name,ifr.ifr_name,IFNAMSIZ); io->tun_name[IFNAMSIZ-1]=0;
    if (ioctl(io->udp,SIOCGIFINDEX,&ifr)<0 || ifr.ifr_ifindex<=0) goto failed;
    io->tun_index=(unsigned)ifr.ifr_ifindex;
    stage="rtnetlink";
    io->nl=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if (io->nl<0) goto failed;
    struct sockaddr_nl nl={.nl_family=AF_NETLINK};
    if (bind(io->nl,(const struct sockaddr *)&nl,sizeof nl)<0) goto failed;
    if ((v4 && nc_nl_gateway(io,p->router_gateway4,&io->gateway4_index)!=NC_OK) ||
        (v6 && nc_nl_gateway(io,p->router_gateway6,&io->gateway6_index)!=NC_OK)) goto failed;
    stage="interface_forwarding";
    if ((v4 && (interface_ready(io->udp,io->tun_name,0,4)!=NC_OK || interface_ready(io->udp,NULL,io->gateway4_index,4)!=NC_OK)) ||
        (v6 && (interface_ready(io->udp,io->tun_name,0,6)!=NC_OK || interface_ready(io->udp,NULL,io->gateway6_index,6)!=NC_OK))) goto failed;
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
        int result=ioctl(io->udp,SIOCSIFTXQLEN,&requested);
        if (result!=0) { if (result>0) errno=EPROTO; goto failed; }
    }
    stage=p->tun_txqueuelen ? "tun_txqueuelen_readback" : "TUN_txqlen_readback";
    struct ifreq queue={0}; memcpy(queue.ifr_name,io->tun_name,IFNAMSIZ);
    int queue_result=ioctl(io->udp,SIOCGIFTXQLEN,&queue);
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
    for (size_t i=0;i<s->address_count;++i) {
        nc_cidr host=s->addresses[i]; host.prefix=host.family==4 ? 32 : 128;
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
    *out=io; return NC_OK;
failed:
    fprintf(stderr,"error field=%s line=0 code=SYS errno=%d\n",stage,errno);
    nc_linux_close(io); return NC_SYS;
}
/* msghdr links into fixed owner storage stay immutable. iovec addresses are
 * derived from bounded arena offsets; returned metadata and packet spans are
 * the mutable state erased on consumption or cancellation. */
static void udp_rx_empty_metadata(nc_linux *io,unsigned i) {
    struct mmsghdr *m=&io->udp_rx.messages[i];
    m->msg_len=0; m->msg_hdr.msg_flags=0;
    m->msg_hdr.msg_namelen=0; m->msg_hdr.msg_controllen=0;
    io->udp_rx.offset[i]=io->udp_rx.start[i]=io->udp_rx.reserved[i]=0; io->udp_rx.segment[i]=0;
    io->udp_rx.large_id[i]=UINT8_MAX;
    if (io->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
        io->udp_rx.split_vectors[i][0].iov_base=io->udp_rx.data+(size_t)i*NC_LINUX_RX_SMALL;
        io->udp_rx.split_vectors[i][1].iov_base=io->udp_rx.data+NC_LINUX_RX_LARGE_BASE+NC_LINUX_RX_SMALL;
    } else io->udp_rx.vectors[i].iov_base=io->udp_rx.data;
}
static void udp_rx_slot_clear(nc_linux *io,unsigned i) {
    /* Only FIFO release reaches here. The reservation includes alignment and
     * any preceding wrap gap; none of these bytes belongs to a neighbour. */
    size_t span=io->udp_rx.reserved[i],head=io->udp_rx.head;
    size_t start=io->udp_rx.start[i],offset=io->udp_rx.offset[i];
    /* Earlier logical GRO segments have already been erased. The final
     * release/cancellation erases only the remaining suffix and padding.
     * A zero-length record owns no bytes, even if head was reset meanwhile. */
    if (io->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
        if (span>offset) nc_wipe(io->udp_rx.data+start+offset,span-offset);
        unsigned id=io->udp_rx.large_id[i];
        if (id!=UINT8_MAX) {
            io->udp_rx.large_used_mask&=(uint16_t)~(1u<<id);
            io->udp_rx.used-=NC_LINUX_AGGREGATE_MAX;
        } else io->udp_rx.used-=NC_LINUX_RX_SMALL;
    } else {
        size_t gap=span && head!=start ? sizeof io->udp_rx.data-head : 0;
        if (gap) nc_wipe(io->udp_rx.data+head,gap);
        if (span>gap+offset) nc_wipe(io->udp_rx.data+start+offset,span-gap-offset);
        io->udp_rx.head=(head+span)%sizeof io->udp_rx.data; io->udp_rx.used-=span;
        if (!io->udp_rx.used) io->udp_rx.head=io->udp_rx.tail=0;
    }
    nc_wipe(&io->udp_rx.from[i],sizeof io->udp_rx.from[i]);
    size_t control=io->udp_rx.messages[i].msg_hdr.msg_controllen;
    if (control>sizeof io->udp_rx.control[i].bytes) control=sizeof io->udp_rx.control[i].bytes;
    nc_wipe(io->udp_rx.control[i].bytes,control); udp_rx_empty_metadata(io,i);
}
static void udp_rx_clear(nc_linux *io) {
    io->udp_rx.lease=(nc_udp_lease){0};
    for (unsigned left=io->udp_rx.count-io->udp_rx.next;left;--left,++io->udp_rx.next)
        udp_rx_slot_clear(io,io->udp_rx.next%NC_LINUX_RX_RECORDS);
    io->udp_rx.next=io->udp_rx.count=0;
    io->udp_rx.used=io->udp_rx.head=io->udp_rx.tail=0;
    io->udp_rx.large_used_mask=0;
    io->udp_rx.terminal=NC_OK; io->udp_rx.terminal_errno=0;
}
static void udp_flow_add(nc_udp_flow_audit *a,nc_udp_flow_count *count,uint64_t bytes) {
    if (count->datagrams==UINT64_MAX || bytes>UINT64_MAX-count->payload_bytes) a->overflow=a->incomplete=true;
    nc_counter_add(&count->datagrams,1); nc_counter_add(&count->payload_bytes,bytes);
}
static void udp_flow_finish(nc_linux *io,nc_udp_flow_count *count) {
    nc_udp_flow_audit *a=&io->udp_flow;
    if (!a->active) return;
    udp_flow_add(a,count,a->active_bytes); a->active=false; a->active_bytes=0;
}
static void udp_flow_cancel(nc_linux *io) { udp_flow_finish(io,&io->udp_flow.cancelled); }
static unsigned udp_flow_be16(const uint8_t *p) { return (unsigned)p[0]*256u+p[1]; }
void nc_udp_flow_audit_accept(nc_linux *io,nc_span ip) {
    nc_udp_flow_audit *a=&io->udp_flow;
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
    if (a->active) { a->incomplete=true; udp_flow_cancel(io); }
    a->active=true; a->active_bytes=length-8u; udp_flow_add(a,&a->accepted,a->active_bytes);
}
void nc_udp_flow_audit_tun(nc_linux *io,nc_span ip,nc_status status) {
    (void)ip;
    if (status==NC_AGAIN) return;
    udp_flow_finish(io,status==NC_OK ? &io->udp_flow.delivered : &io->udp_flow.failed);
}
/* Ciphertext belongs to the UDP generation. Authenticated plaintext in the
 * writer queue/pending slot belongs to the unchanged TUN, including rebind. */
static void udp_pending_clear(nc_linux *io) {
    nc_wipe(io->tx,io->pending_len);
    io->pending=io->writable=io->cookie_associated=false; io->pending_len=0; io->pending_kind=0;
    io->pending_to=io->cookie_to=(nc_endpoint){0};
    udp_rx_clear(io);
}
void nc_linux_pending_clear(nc_linux *io) {
    if ((io->rx_worker && !nc_rx_worker_joined(io->rx_worker)) || !nc_tun_writer_joined(io->tun_writer) ||
        !nc_tun_writer_joined(io->tun_writer2) ||
        !nc_udp_sender_joined(io->udp_sender)) {
        errno=EBUSY; fprintf(stderr,"error field=UDP_reader_clear line=0 code=SYS reason=not_joined\n"); return;
    }
    udp_flow_cancel(io);
    /* Each length owns its retained output across AGAIN and rebind. */
#ifdef NC_MATCHED_WINDOW_DIAG
    if (io->tun_pending_len) nc_mw_count(&io->mw_owner,NC_MW_CANCELLED,io->mw_pending_tag,1);
    io->mw_pending_tag=(nc_mw_tag){0};
#endif
    nc_packet8_cancel(io->packet8);
    nc_wipe(io->tun_pending,io->tun_pending_len); io->tun_pending_len=0;
    io->tun_pending_target=NC_TUN_PENDING_NONE;
    udp_pending_clear(io);
}
void nc_linux_close(nc_linux *io) {
    if (!io) return;
    /* The sender borrows the numeric descriptor. Join before any UDP close,
     * including startup rollback; a failed join retains this entire owner. */
    if (nc_udp_sender_stop(io->udp_sender)<0) fprintf(stderr,"error field=UDP_sender_stop line=0 code=SYS\n");
    if (nc_tun_writer_stop(io->tun_writer)<0) fprintf(stderr,"error field=TUN_writer_stop line=0 code=SYS\n");
    if (nc_tun_writer_stop(io->tun_writer2)<0) fprintf(stderr,"error field=TUN_writer_stop line=0 code=SYS\n");
    if (nc_udp_reader_stop(io)!=NC_OK) fprintf(stderr,"error field=UDP_reader_stop line=0 code=SYS\n");
    if ((io->rx_worker && !nc_rx_worker_joined(io->rx_worker)) || !nc_tun_writer_joined(io->tun_writer) ||
        !nc_tun_writer_joined(io->tun_writer2) ||
        !nc_udp_sender_joined(io->udp_sender)) {
        fprintf(stderr,"error field=UDP_reader_join line=0 code=SYS reason=owner_retained\n"); return;
    }
    nc_packet8_close(io->packet8); io->packet8=NULL;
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
    if (io->signal>=0) close(io->signal);
    if (io->nl>=0) close(io->nl);
    if (io->tun>=0) close(io->tun);
    if (io->udp>=0) close(io->udp);
    if (nc_rx_worker_destroy(io->rx_worker)<0) fprintf(stderr,"error field=UDP_reader_destroy line=0 code=SYS\n");
    io->rx_worker=NULL;
    if (nc_tun_writer_destroy(io->tun_writer)<0) fprintf(stderr,"error field=TUN_writer_destroy line=0 code=SYS\n");
    io->tun_writer=NULL;
    if (nc_tun_writer_destroy(io->tun_writer2)<0) fprintf(stderr,"error field=TUN_writer_destroy line=0 code=SYS\n");
    io->tun_writer2=NULL;
    if (nc_udp_sender_destroy(io->udp_sender)<0) fprintf(stderr,"error field=UDP_sender_destroy line=0 code=SYS\n");
    io->udp_sender=NULL;
    if (nc_linux_affinity_restore(io)<0) {
        if (!io->cpu_affinity_auto) fprintf(stderr,"error field=cpu_affinity_restore line=0 code=SYS\n");
        else if (!io->cpu_auto_disabled)
            fprintf(stderr,"warning field=cpu_affinity_auto operation=restore errno=%d disabled=1\n",errno);
    }
    nc_wipe(io,sizeof *io); free(io);
}
int nc_linux_affinity_restore(nc_linux *io) {
    if (!io->cpu_owner_active) return 0;
    if (nc_cpu_affinity_restore(&io->cpu_original)<0) return -1;
    io->cpu_owner_active=false;
    return 0;
}
static nc_status io_error(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ? NC_AGAIN : NC_SYS; }
/* Send is owner-only; receive belongs exclusively to its configured reader.
 * Keep their counters disjoint until the reader has joined.
 * A failed send counts as a datagram lost on the network: a missing route fails
 * on every attempt, so holding it as AGAIN would spin on an always-ready POLLOUT. */
static nc_status udp_error(nc_linux *io,bool receive) {
    if (io->udp_connect && (errno==ECONNREFUSED || errno==EHOSTUNREACH || errno==ENETUNREACH)) {
        nc_counter_add(receive ? &io->udp_rx_icmp_errors : &io->udp_icmp_errors,1);
        return receive ? NC_AGAIN : NC_OK;
    }
    return io_error();
}
nc_status nc_udp_send(nc_linux *io,nc_endpoint to,nc_span data) {
    if (!io || io->udp<0 || !to.port || (!data.data && data.len) || data.len>NC_LINUX_WIRE_MAX) return NC_INVALID;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(to.port)}; memcpy(&a.sin_addr,to.ipv4,4);
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_before=errno;
    nc_syscall_token nc_diag_token=nc_syscall_diag_enter(NC_SYSCALL_UDP_SEND);
    errno=nc_diag_errno_before;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token pipeline_token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_SEND);
#endif
    bool connected=io->udp_connect && to.port==io->udp_endpoint.port &&
        !memcmp(to.ipv4,io->udp_endpoint.ipv4,4);
    ssize_t n=connected ? (io->udp_syscall_cheap ? write(io->udp,data.data,data.len) : send(io->udp,data.data,data.len,MSG_DONTWAIT)) :
        sendto(io->udp,data.data,data.len,MSG_DONTWAIT,(const struct sockaddr *)&a,sizeof a);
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
    if (n<0) { int error=errno; nc_cpu_returned_eintr(io,3,error); }
#endif
    return n<0 ? udp_error(io,false) : (size_t)n==data.len ? NC_OK : NC_SYS;
}
static bool udp_gro_segment(const nc_udp_control *control,size_t len,size_t total,unsigned *segment) {
    *segment=0;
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
static nc_status udp_rx_drop(nc_linux *io,unsigned i) {
    udp_rx_slot_clear(io,i); ++io->udp_rx.next; return NC_DROP;
}
/* At most two free contiguous regions exist in the byte ring. A syscall
 * needs full 64 KiB windows, even if the next returned object will be tiny.
 * A short suffix becomes padding only if a receive actually wraps into the
 * free prefix; the first new record owns it until FIFO release. */
static unsigned udp_rx_windows(nc_linux *io,size_t *base,size_t *padding) {
    unsigned live=io->udp_rx.count-io->udp_rx.next;
    if (live==NC_LINUX_RX_RECORDS) return 0;
    if (io->udp_rx_layout==NC_UDP_RX_SPLIT2K) {
        unsigned windows=0,first=io->udp_rx.count%NC_LINUX_RX_RECORDS;
        for (unsigned id=0;id<NC_LINUX_RX_LARGE;++id) windows+=!(io->udp_rx.large_used_mask&(1u<<id));
        if (windows>NC_LINUX_RX_RECORDS-live) windows=NC_LINUX_RX_RECORDS-live;
        if (windows>NC_LINUX_RX_RECORDS-first) windows=NC_LINUX_RX_RECORDS-first;
        *base=*padding=0; return windows;
    }
    size_t free_bytes=sizeof io->udp_rx.data-io->udp_rx.used;
    size_t tail=io->udp_rx.tail,head=io->udp_rx.head;
    size_t contiguous=tail<head ? head-tail : sizeof io->udp_rx.data-tail;
    if (contiguous>free_bytes) contiguous=free_bytes;
    *base=tail; *padding=0;
    if (contiguous<NC_LINUX_AGGREGATE_MAX && tail>head && head>=NC_LINUX_AGGREGATE_MAX) {
        *base=0; *padding=sizeof io->udp_rx.data-tail; contiguous=head;
    }
    unsigned windows=(unsigned)(contiguous/NC_LINUX_AGGREGATE_MAX);
    unsigned first=io->udp_rx.count%NC_LINUX_RX_RECORDS;
    if (windows>NC_LINUX_RX_BATCH) windows=NC_LINUX_RX_BATCH;
    if (windows>NC_LINUX_RX_RECORDS-live) windows=NC_LINUX_RX_RECORDS-live;
    /* The syscall's metadata array, like its byte windows, is contiguous. */
    if (windows>NC_LINUX_RX_RECORDS-first) windows=NC_LINUX_RX_RECORDS-first;
    return windows;
}
/* Only free records reach staging. Provisional large ownership is disjoint
 * from every queued record; it is rolled back even after a short syscall. */
static void udp_rx_split_prepare(nc_linux *io,unsigned i) {
    unsigned id=0;
    while (io->udp_rx.large_used_mask&(1u<<id)) ++id;
    io->udp_rx.large_used_mask|=(uint16_t)(1u<<id); io->udp_rx.large_id[i]=(uint8_t)id;
    io->udp_rx.split_vectors[i][1].iov_base=io->udp_rx.data+NC_LINUX_RX_LARGE_BASE+
        (size_t)id*NC_LINUX_AGGREGATE_MAX+NC_LINUX_RX_SMALL;
}
static void udp_rx_split_cancel(nc_linux *io,unsigned i,bool dirty) {
    unsigned id=io->udp_rx.large_id[i];
    if (dirty) {
        nc_wipe(io->udp_rx.split_vectors[i][0].iov_base,NC_LINUX_RX_SMALL);
        nc_wipe(io->udp_rx.split_vectors[i][1].iov_base,NC_LINUX_AGGREGATE_MAX-NC_LINUX_RX_SMALL);
        nc_wipe(&io->udp_rx.from[i],sizeof io->udp_rx.from[i]);
        nc_wipe(&io->udp_rx.control[i],sizeof io->udp_rx.control[i]);
    }
    io->udp_rx.large_used_mask&=(uint16_t)~(1u<<id); udp_rx_empty_metadata(io,i);
}
static void udp_rx_split_publish(nc_linux *io,unsigned i,size_t len) {
    unsigned id=io->udp_rx.large_id[i]; size_t start=(size_t)i*NC_LINUX_RX_SMALL;
    if (len>NC_LINUX_RX_SMALL) {
        size_t large=NC_LINUX_RX_LARGE_BASE+(size_t)id*NC_LINUX_AGGREGATE_MAX;
        memcpy(io->udp_rx.data+large,io->udp_rx.data+start,NC_LINUX_RX_SMALL);
        nc_wipe(io->udp_rx.data+start,NC_LINUX_RX_SMALL); start=large;
        io->udp_rx.used+=NC_LINUX_AGGREGATE_MAX;
    } else {
        io->udp_rx.large_used_mask&=(uint16_t)~(1u<<id); io->udp_rx.large_id[i]=UINT8_MAX;
        io->udp_rx.used+=NC_LINUX_RX_SMALL;
    }
    io->udp_rx.start[i]=start; io->udp_rx.reserved[i]=(len+63)&~(size_t)63;
}
static bool udp_rx_has_records_locked(void *owner) {
    nc_linux *io=owner; return io->udp_rx.next!=io->udp_rx.count;
}
static bool udp_rx_can_fill_locked(void *owner) {
    nc_linux *io=owner; size_t base=0,padding=0;
    return io->udp_rx.terminal!=NC_SYS && udp_rx_windows(io,&base,&padding)!=0;
}
/* The cheap path calls this once per window. Attribution and call counts still
 * describe actual syscalls, while batch/message counters describe publication. */
static ssize_t udp_rx_syscall(nc_linux *io,unsigned first,unsigned windows) {
    nc_counter_add(&io->udp_rx_calls,1);
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    int nc_diag_errno_before=errno;
    nc_syscall_token nc_diag_token=nc_syscall_diag_enter(NC_SYSCALL_UDP_RECV);
    errno=nc_diag_errno_before;
#endif
#ifdef NC_PIPELINE_PROFILE
    /* This refill also runs in RX-thread mode. That separate worker has
     * no owner profile: never touch main-owned observer state there. */
    nc_pipeline_profile *pipeline=io->udp_rx_reader==NC_UDP_RX_INLINE ? &io->pipeline_profile : NULL;
    nc_pipeline_token pipeline_token=nc_pipeline_enter(pipeline,NC_PIPELINE_RECEIVE);
#endif
    ssize_t n=io->udp_syscall_cheap ? read(io->udp,io->udp_rx.vectors[first].iov_base,NC_LINUX_AGGREGATE_MAX) :
        recvmmsg(io->udp,io->udp_rx.messages+first,windows,MSG_DONTWAIT,NULL);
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
/* This exact allocator/publication path serves inline and the producer. It
 * never inspects main-owned TUN/engine state. Cheap reads are bounded by the
 * same staging windows as the single legacy recvmmsg. */
static int udp_rx_one_batch(nc_linux *io,bool *short_batch) {
    if (short_batch) *short_batch=false;
    size_t base=0,padding=0; unsigned windows=udp_rx_windows(io,&base,&padding);
    if (!windows) { errno=EAGAIN; return 0; }
    bool split=io->udp_rx_layout==NC_UDP_RX_SPLIT2K;
    nc_status terminal=NC_AGAIN; int error=EAGAIN; unsigned added=0;
    do {
        unsigned first=io->udp_rx.count%NC_LINUX_RX_RECORDS;
        for (unsigned j=0;j<windows;++j) {
            unsigned i=first+j; struct mmsghdr *m=&io->udp_rx.messages[i];
            if (split) udp_rx_split_prepare(io,i);
            else io->udp_rx.vectors[i].iov_base=io->udp_rx.data+base+(size_t)j*NC_LINUX_AGGREGATE_MAX;
            m->msg_hdr.msg_namelen=sizeof io->udp_rx.from[i];
            m->msg_hdr.msg_controllen=sizeof io->udp_rx.control[i].bytes;
            m->msg_hdr.msg_flags=0; m->msg_len=0;
        }
        int n;
        if (!io->udp_syscall_cheap) n=(int)udp_rx_syscall(io,first,windows);
        else {
            n=0;
            for (unsigned j=0;j<windows;++j) {
                unsigned i=first+j;
                ssize_t bytes=udp_rx_syscall(io,i,1);
                if (bytes<0) {
                    if (!n) n=-1;
                    else {
                        /* Publish successful reads before exposing the first
                         * trailing error, including fatal errors and ICMP. */
                        error=errno; terminal=udp_error(io,true);
#ifdef NC_CPU_ATTRIBUTION_DIAG
                        nc_cpu_returned_eintr(io,2,error);
#endif
                    }
                    break;
                }
                struct mmsghdr *m=&io->udp_rx.messages[i];
                m->msg_len=(unsigned)bytes; m->msg_hdr.msg_controllen=0;
                io->udp_rx.from[i]=(struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons(io->udp_endpoint.port)};
                memcpy(&io->udp_rx.from[i].sin_addr,io->udp_endpoint.ipv4,4);
                ++n; /* A zero-length UDP datagram occupies its own record. */
            }
        }
        if (n<0) {
            error=errno; terminal=udp_error(io,true);
#ifdef NC_CPU_ATTRIBUTION_DIAG
            nc_cpu_returned_eintr(io,2,error);
#endif
            for (unsigned j=0;j<windows;++j) {
                if (split) udp_rx_split_cancel(io,first+j,false);
                else udp_rx_empty_metadata(io,first+j);
            }
            break;
        }
        if (!n || (unsigned)n>windows) {
            /* Unknown dirty count belongs only to these free staging windows.
             * Never erase the occupied prefix or a live wrapped aggregate. */
            if (!split) nc_wipe(io->udp_rx.data+base,(size_t)windows*NC_LINUX_AGGREGATE_MAX);
            for (unsigned j=0;j<windows;++j) {
                unsigned i=first+j;
                if (split) { udp_rx_split_cancel(io,i,true); continue; }
                nc_wipe(&io->udp_rx.from[i],sizeof io->udp_rx.from[i]);
                nc_wipe(&io->udp_rx.control[i],sizeof io->udp_rx.control[i]); udp_rx_empty_metadata(io,i);
            }
            terminal=NC_SYS; error=EPROTO; break;
        }
        nc_counter_add(&io->udp_rx_batches,1); nc_counter_add(&io->udp_rx_messages,(unsigned)n);
        if ((uint64_t)n>io->udp_rx_max_batch) io->udp_rx_max_batch=(unsigned)n;
        size_t packed=0;
        for (unsigned j=0;j<(unsigned)n;++j) {
            unsigned i=first+j; size_t len=io->udp_rx.messages[i].msg_len;
            if (len>NC_LINUX_AGGREGATE_MAX) len=NC_LINUX_AGGREGATE_MAX;
            if (split) { udp_rx_split_publish(io,i,len); continue; }
            size_t src=base+(size_t)j*NC_LINUX_AGGREGATE_MAX,dst=base+packed;
            uint8_t *arena=io->udp_rx.data;
            memmove(arena+dst,arena+src,len);
            /* Only fresh results move. Their packed destinations cannot reach
             * a following source window; overlapping destination stays live. */
            size_t vacated=dst+len>src ? dst+len : src;
            if (vacated<src+len) nc_wipe(arena+vacated,src+len-vacated);
            size_t reserved=(len+63)&~(size_t)63;
            io->udp_rx.start[i]=dst; io->udp_rx.reserved[i]=reserved+(j ? 0 : padding);
            io->udp_rx.vectors[i].iov_base=arena+dst; packed+=reserved;
        }
        if (!split) {
            io->udp_rx.tail=(base+packed)%sizeof io->udp_rx.data;
            io->udp_rx.used+=padding+packed;
        }
        io->udp_rx.count+=(unsigned)n; added+=(unsigned)n;
        if (short_batch) *short_batch=(unsigned)n<windows;
        for (unsigned j=(unsigned)n;j<windows;++j) {
            if (split) udp_rx_split_cancel(io,first+j,false);
            else udp_rx_empty_metadata(io,first+j);
        }
        if (io->udp_rx.used>io->udp_rx_arena_high_water) io->udp_rx_arena_high_water=io->udp_rx.used;
    } while (false);
    io->udp_rx.terminal=terminal; io->udp_rx.terminal_errno=error;
    if (added && io->udp_rx_reader==NC_UDP_RX_THREAD) {
        nc_counter_add(&io->udp_rx_prefills,1);
        if (added>io->udp_rx_max_prefill) io->udp_rx_max_prefill=added;
    }
    errno=error; return added ? (int)added : terminal==NC_SYS ? -1 : 0;
}
static int udp_rx_one_batch_locked(void *owner) {
    return udp_rx_one_batch(owner,NULL);
}
void nc_udp_refill(nc_linux *io) {
    if (!io || io->udp_rx_reader==NC_UDP_RX_THREAD || io->tun_pending_len || io->udp_rx.lease.owner || io->udp_rx.terminal==NC_SYS) return;
    if (!udp_rx_can_fill_locked(io)) return;
    nc_udp_stamp started=nc_udp_diag_refill_begin(io); unsigned added=0;
    for (unsigned calls=0;calls<NC_LINUX_RX_RECORDS && udp_rx_can_fill_locked(io);++calls) {
        bool short_batch=false;
        int n=udp_rx_one_batch(io,&short_batch); if (n<=0) break; added+=(unsigned)n;
        /* Level-triggered poll will observe a later datagram or POLLERR.
         * A full batch still needs another syscall to drain the socket. */
        if (short_batch) break;
    }
    nc_udp_diag_refill_end(io,started);
    if (added) {
        nc_counter_add(&io->udp_rx_prefills,1);
        if (added>io->udp_rx_max_prefill) io->udp_rx_max_prefill=added;
    }
}
nc_status nc_udp_reader_start(nc_linux *io) {
    if (!io) return NC_INVALID;
    if (io->udp_rx_reader==NC_UDP_RX_INLINE) return NC_OK;
    if (!io->rx_worker) {
        nc_rx_worker_ops ops={udp_rx_has_records_locked,udp_rx_can_fill_locked,udp_rx_one_batch_locked};
        if (nc_rx_worker_create(io,ops,&io->rx_worker)<0) return errno==ENOMEM ? NC_NOMEM : NC_SYS;
    }
    /* A failed lazy startup setup retains the created worker. Reapply the
     * requested role on retry instead of silently starting it unconfigured. */
    if (io->cpu_rx_set && nc_rx_worker_set_cpu(io->rx_worker,io->cpu_rx)<0) return NC_SYS;
    if (nc_rx_worker_start(io->rx_worker,io->udp,io->generation)<0) return errno==ENOMEM ? NC_NOMEM : NC_SYS;
    return NC_OK;
}
nc_status nc_udp_reader_stop(nc_linux *io) {
    if (!io) return NC_INVALID;
    if (!io->rx_worker) return NC_OK;
    return nc_rx_worker_stop(io->rx_worker)<0 ? NC_SYS : NC_OK;
}
int nc_udp_reader_error(nc_linux *io) {
    if (!io->rx_worker) return 0;
    nc_rx_worker_lock(io->rx_worker); int error=nc_rx_worker_error_locked(io->rx_worker);
    nc_rx_worker_unlock(io->rx_worker); return error;
}
static bool udp_rx_buffered_locked(nc_linux *io) {
    if (udp_rx_has_records_locked(io)) return true;
    if (io->udp_rx_reader==NC_UDP_RX_THREAD)
        return io->udp_rx.terminal==NC_SYS || (io->rx_worker && nc_rx_worker_error_locked(io->rx_worker));
    return io->udp_rx.terminal!=NC_OK;
}
bool nc_udp_buffered(nc_linux *io) {
    if (io->rx_worker) nc_rx_worker_lock(io->rx_worker);
    bool yes=udp_rx_buffered_locked(io);
    if (io->rx_worker) nc_rx_worker_unlock(io->rx_worker);
    return yes;
}
bool nc_udp_retained(nc_linux *io) {
    if (io->rx_worker) nc_rx_worker_lock(io->rx_worker);
    bool yes=udp_rx_has_records_locked(io);
    if (io->rx_worker) nc_rx_worker_unlock(io->rx_worker);
    return yes;
}
/* One decoder serves both paths, including whole-aggregate refusal. dirty is
 * the legacy public rejected-read prefix; only the copying wrapper owns it. */
static nc_status udp_rx_acquire(nc_linux *io,nc_span *data,nc_endpoint *from,nc_udp_lease *lease,size_t *dirty) {
    if (io->udp_rx.lease.owner) return NC_INVALID;
    *data=(nc_span){0}; *lease=(nc_udp_lease){0}; *dirty=0;
    if (io->udp_rx.serial==UINT64_MAX) { errno=EOVERFLOW; return NC_SYS; }
    if (io->udp_rx_reader==NC_UDP_RX_INLINE && !udp_rx_buffered_locked(io)) nc_udp_refill(io);
    if (io->udp_rx.next==io->udp_rx.count) {
        nc_status status=io->udp_rx.terminal==NC_OK ? NC_AGAIN : io->udp_rx.terminal; int error=io->udp_rx.terminal_errno;
        if (io->udp_rx_reader==NC_UDP_RX_THREAD) {
            int worker_error=io->rx_worker ? nc_rx_worker_error_locked(io->rx_worker) : 0;
            if (worker_error) { status=NC_SYS; error=worker_error; }
        } else udp_rx_clear(io);
        errno=error; return status;
    }
    unsigned i=io->udp_rx.next%NC_LINUX_RX_RECORDS; struct mmsghdr *m=&io->udp_rx.messages[i];
    size_t total=m->msg_len,offset=io->udp_rx.offset[i];
    *dirty=total<NC_LINUX_AGGREGATE_MAX ? total : NC_LINUX_AGGREGATE_MAX;
    const struct sockaddr_in *a=&io->udp_rx.from[i];
    if (!offset) {
        if (m->msg_hdr.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) {
            nc_counter_add(&io->udp_gro_truncated,1); return udp_rx_drop(io,i);
        }
        if (!total || total>NC_LINUX_AGGREGATE_MAX || m->msg_hdr.msg_namelen!=sizeof *a || a->sin_family!=AF_INET || !a->sin_port)
            return udp_rx_drop(io,i);
        unsigned segment=0;
        if (!udp_gro_segment(&io->udp_rx.control[i],m->msg_hdr.msg_controllen,total,&segment)) {
            nc_counter_add(&io->udp_gro_bad_control,1); return udp_rx_drop(io,i);
        }
        nc_wipe(io->udp_rx.control[i].bytes,m->msg_hdr.msg_controllen); m->msg_hdr.msg_controllen=0;
        if (!segment && total>NC_LINUX_WIRE_MAX) return udp_rx_drop(io,i);
        io->udp_rx.segment[i]=segment;
        if (segment) {
            nc_counter_add(&io->udp_gro_aggregates,1);
            if (total>io->udp_gro_max_aggregate) io->udp_gro_max_aggregate=total;
        }
    }
    size_t n=total-offset;
    if (io->udp_rx.segment[i]) {
        if (n>io->udp_rx.segment[i]) n=io->udp_rx.segment[i];
        nc_counter_add(&io->udp_gro_segments,1);
    }
    *data=(nc_span){io->udp_rx.data+io->udp_rx.start[i]+offset,n};
    nc_endpoint source={.port=ntohs(a->sin_port)}; memcpy(source.ipv4,&a->sin_addr,4);
    *from=source;
    *lease=(nc_udp_lease){.owner=io,.generation=io->generation,.serial=++io->udp_rx.serial,
        .record=io->udp_rx.next,.offset=offset,.len=n};
    io->udp_rx.lease=*lease; return NC_OK;
}
static nc_status udp_rx_borrow_common(nc_linux *io,nc_span *data,nc_endpoint *from,nc_udp_lease *lease,size_t *dirty) {
    if (io->rx_worker) nc_rx_worker_lock(io->rx_worker);
    bool capacity=io->rx_worker && nc_rx_worker_capacity_locked(io->rx_worker);
    nc_status status=udp_rx_acquire(io,data,from,lease,dirty);
    if (io->rx_worker) {
        if (status==NC_SYS) nc_rx_worker_fail_locked(io->rx_worker,errno);
        nc_rx_worker_changed_locked(io->rx_worker,capacity); nc_rx_worker_unlock(io->rx_worker);
    }
    return status;
}
nc_status nc_udp_borrow(nc_linux *io,nc_span *data,nc_endpoint *from,nc_udp_lease *lease) {
    if (!io || !data || !from || !lease) return NC_INVALID;
    size_t dirty=0; return udp_rx_borrow_common(io,data,from,lease,&dirty);
}
static nc_status udp_rx_release_locked(nc_linux *io,const nc_udp_lease *lease) {
    if (!io || !lease) return NC_INVALID;
    const nc_udp_lease *active=&io->udp_rx.lease;
    if (lease->owner!=io || !lease->serial || active->owner!=io ||
        lease->generation!=io->generation || lease->generation!=active->generation ||
        lease->serial!=active->serial || lease->record!=active->record ||
        lease->offset!=active->offset || lease->len!=active->len ||
        lease->record!=io->udp_rx.next) return NC_INVALID;
    unsigned i=io->udp_rx.next%NC_LINUX_RX_RECORDS;
    if (lease->offset!=io->udp_rx.offset[i]) return NC_INVALID;
    if (lease->len==io->udp_rx.messages[i].msg_len-lease->offset) {
        udp_rx_slot_clear(io,i); ++io->udp_rx.next;
    } else {
        nc_wipe(io->udp_rx.data+io->udp_rx.start[i]+lease->offset,lease->len);
        io->udp_rx.offset[i]+=lease->len;
    }
    io->udp_rx.lease=(nc_udp_lease){0}; return NC_OK;
}
nc_status nc_udp_release(nc_linux *io,const nc_udp_lease *lease) {
    if (!io || !lease) return NC_INVALID;
    if (io->rx_worker) nc_rx_worker_lock(io->rx_worker);
    bool capacity=io->rx_worker && nc_rx_worker_capacity_locked(io->rx_worker);
    nc_status status=udp_rx_release_locked(io,lease);
    if (io->rx_worker) {
        nc_rx_worker_changed_locked(io->rx_worker,capacity); nc_rx_worker_unlock(io->rx_worker);
    }
    return status;
}
nc_status nc_udp_receive(nc_linux *io,nc_buf *data,nc_endpoint *from) {
    if (data) data->len=0;
    if (!io || !data || !from || !data->data || !data->cap) return NC_INVALID;
    nc_span wire={0}; nc_endpoint source; nc_udp_lease lease={0}; size_t dirty=0;
    nc_status status=udp_rx_borrow_common(io,&wire,&source,&lease,&dirty);
    if (status!=NC_OK) {
        if (status==NC_DROP) nc_wipe(data->data,dirty<data->cap ? dirty : data->cap);
        return status;
    }
    size_t copied=wire.len<data->cap ? wire.len : data->cap;
    memcpy(data->data,wire.data,copied);
    status=nc_udp_release(io,&lease); if (status!=NC_OK) { nc_wipe(data->data,copied); return status; }
    if (wire.len>data->cap) { nc_wipe(data->data,copied); return NC_DROP; }
    *from=source; data->len=wire.len; return NC_OK;
}
nc_status nc_tun_read(nc_linux *io,nc_buf *ip) {
    if (ip) ip->len=0;
    if (!io || !ip || !ip->data) return NC_INVALID;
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
        int error=errno; nc_cpu_returned_eintr(io,4,error);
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
    if (io->tun_offload_tcp) {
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
    if (io->tun_offload_tcp) nc_wipe(io->tun_vnet_write,len);
    if (n<0) {
#ifdef NC_CPU_ATTRIBUTION_DIAG
        int error=errno; nc_cpu_returned_eintr(io,5,error);
#endif
        nc_status status=io_error(); if (status==NC_AGAIN) nc_counter_add(&io->tun_write_again,1);
        return status;
    }
    return (size_t)n==len ? NC_OK : NC_SYS;
}
nc_status nc_udp_rebind(nc_linux *io) {
    if (!io || io->udp<0) return NC_INVALID;
    if (io->generation==UINT64_MAX) { errno=EOVERFLOW; return NC_SYS; }
    int replacement=-1; uint16_t port=0; nc_udp_gro gro={0}; nc_udp_setup setup={0};
    nc_status status=udp_new(io,&replacement,&port,&gro,&setup); if (status!=NC_OK) return status;
    bool sender_running=!nc_udp_sender_joined(io->udp_sender);
    /* No fd publication or close until the sender has joined and wiped all
     * old-generation slots. Its immutable borrowed fd can never be recycled
     * underneath a send/poll. A failed join only closes the unused replacement. */
    if (nc_udp_sender_stop(io->udp_sender)<0) {
        int saved=errno; close(replacement); errno=saved; return NC_SYS;
    }
    status=nc_udp_reader_stop(io);
    if (status!=NC_OK) { int saved=errno; close(replacement); errno=saved; return status; }
    int old=io->udp;
    nc_udp_diag_stop(io);
    nc_udp_diagnostics retired=udp_diagnostics(old);
    if (!io->disable_udp_service_diagnostics) udp_observe(io,&retired,nc_udp_diag_stamp(io));
    if (retired.mem_ok) nc_counter_add(&io->udp_retired_drops,retired.rx_drops);
    else io->udp_retired_unavailable=true;
    if (io->engine) nc_engine_rebind(io->engine);
    if (io->tun_writer_mode!=NC_TUN_WRITER_INLINE) udp_pending_clear(io);
    else nc_linux_pending_clear(io);
    io->udp=replacement; io->bound_port=port; io->gro=gro; io->udp_setup=setup; ++io->generation;
    if (io->cpu_affinity_auto) {
        /* A fresh port may select a different receive CPU. Never carry a
         * collision observation across socket generations. */
        io->cpu_auto_checked=io->cpu_auto_collision=false;
        io->cpu_auto_rx_seen=io->udp_rx_messages;
        io->affinity_incoming_cpu=-1;
        /* A restarted sender has a new TID and the original auto mask. The
         * first receive re-pins it even when owner/writer did not collide. */
        if (sender_running) io->affinity_sender_cpu=-1;
    }
    io->udp_diag.mem_attempted=io->udp_diag.drop_baseline=false;
    close(old);
    status=nc_udp_reader_start(io);
    if (status!=NC_OK) return status;
    if (sender_running) {
        if (nc_udp_sender_start(io->udp_sender,replacement,io->udp_connect,io->udp_endpoint)<0) return NC_SYS;
        if (io->cpu_affinity_auto && !io->cpu_auto_disabled &&
            nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original)<0) {
            /* The owner will disable/restore auto on its next check. A failed
             * restoration is explicit rather than silently inheriting owner. */
            fprintf(stderr,"warning field=cpu_affinity_auto operation=sender_restart errno=%d\n",errno);
            return NC_SYS;
        }
    }
    return NC_OK;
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
    if (clock_gettime(CLOCK_MONOTONIC,&mono)<0 || mono.tv_sec<0 ||
        mono.tv_nsec<0 || mono.tv_nsec>=1000000000 ||
        (uint64_t)mono.tv_sec>(UINT64_MAX-1000)/1000) return NC_SYS;
    uint64_t sec=(uint64_t)mono.tv_sec,elapsed_sec=0;
    uint32_t nsec=(uint32_t)mono.tv_nsec,elapsed_nsec=0;
    if (cache->valid) {
        if (sec<cache->mono_sec || (sec==cache->mono_sec && nsec<cache->mono_nsec)) return NC_SYS;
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
        if (clock_gettime(CLOCK_REALTIME,&real)<0 || real.tv_sec<0 ||
            real.tv_nsec<0 || real.tv_nsec>=1000000000) return NC_SYS;
        unix_sec=(uint64_t)real.tv_sec; unix_nsec=(uint32_t)real.tv_nsec;
        next.valid=true; next.mono_sec=sec; next.unix_sec=unix_sec;
        next.mono_nsec=nsec; next.unix_nsec=unix_nsec;
    } else {
        unix_sec=cache->unix_sec; unix_nsec=cache->unix_nsec+elapsed_nsec;
        if (unix_nsec>=1000000000) {
            if (unix_sec==UINT64_MAX) return NC_SYS;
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
#else
    return 0;
#endif
}
/* Only installed around one startup read, before any worker can exist. */
static sigjmp_buf clock_counter_probe;
static void clock_counter_sigill(int signal_number) {
    (void)signal_number; siglongjmp(clock_counter_probe,1);
}
nc_status nc_clock_counter_enable(nc_clock_cache *cache) {
    if (!cache || cache->counter_requested) return NC_INVALID;
#ifndef __arm__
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
    if (sec<cache->mono_sec || (sec==cache->mono_sec && nsec<cache->mono_nsec)) return false;
    sec-=cache->mono_sec;
    if (nsec<cache->mono_nsec) { --sec; nsec+=1000000000u-cache->mono_nsec; }
    else nsec-=cache->mono_nsec;
    if (sec>(UINT64_MAX-nsec)/1000000000u) return false;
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
        if (carry && cache->unix_sec==UINT64_MAX) return NC_SYS;
        uint64_t mono_ms=cache->mono_sec*1000;
        if (mono_ns/1000000u>UINT64_MAX-mono_ms) return NC_SYS;
        fresh=(nc_time){mono_ms+mono_ns/1000000u,
            cache->unix_sec+carry,unix_ns%1000000000u};
    } else {
        struct timespec mono,real;
        if (clock_gettime(CLOCK_MONOTONIC,&mono)<0 || clock_gettime(CLOCK_REALTIME,&real)<0 ||
            mono.tv_sec<0 || real.tv_sec<0 || mono.tv_nsec<0 || mono.tv_nsec>=1000000000 ||
            real.tv_nsec<0 || real.tv_nsec>=1000000000 ||
            (uint64_t)mono.tv_sec>(UINT64_MAX-1000)/1000) return NC_SYS;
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
