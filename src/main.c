#define NC_LINUX_INTERNAL
#include "linux/io.h"
#include "linux/supervisor.h"
#include "config_line.h"
#include <sys/stat.h>

#ifdef NC_TESTING
#define fstat nc_test_fstat
#endif

#ifndef NC_BUILD_TARGET
#define NC_BUILD_TARGET "amd64-linux-musl"
#endif

static int diagnostic(FILE *err,const char *field,size_t line,nc_status code,const char *reason) {
    fprintf(err,"error field=%s line=%zu code=%d reason=%s\n",field,line,(int)code,reason); return 2;
}
static bool ipaddr(const char *value,unsigned family,nc_ipaddr *out) {
    nc_ipaddr a={.family=(uint8_t)family};
    if (inet_pton(family==4 ? AF_INET : AF_INET6,value,a.addr)!=1) return false;
    *out=a; return true;
}
static bool host_route(const char *value,nc_cidr *out) {
    size_t len=strlen(value); if (len>=64) return false;
    char text[64]; memcpy(text,value,len+1); char *slash=strchr(text,'/'); if (!slash) return false;
    *slash++=0; unsigned family=strchr(text,':') ? 6 : 4;
    if (strcmp(slash,family==4 ? "32" : "128")) return false;
    nc_ipaddr a; if (!ipaddr(text,family,&a)) return false;
    *out=(nc_cidr){.family=(uint8_t)family,.prefix=family==4 ? 32 : 128}; memcpy(out->addr,a.addr,16); return true;
}
static bool audit_source(const char *value,nc_endpoint *out) {
    char address[INET_ADDRSTRLEN]; const char *colon=strchr(value,':');
    if (!colon || colon==value || (size_t)(colon-value)>=sizeof address) return false;
    size_t len=(size_t)(colon-value); memcpy(address,value,len); address[len]=0;
    nc_endpoint source={0}; if (inet_pton(AF_INET,address,source.ipv4)!=1) return false;
    unsigned port=0; const char *p=colon+1; if (!*p) return false;
    for (;*p;++p) {
        if (*p<'0' || *p>'9' || port>(65535u-(unsigned)(*p-'0'))/10u) return false;
        port=port*10u+(unsigned)(*p-'0');
    }
    if (!port) return false;
    source.port=(uint16_t)port; *out=source; return true;
}
#ifdef NC_MATCHED_WINDOW_DIAG
static bool matched_selector(const char *value,nc_mw_config *out) {
    /* Nonsensitive custody token: exact lower-case hex, never a VPN key. */
    if (strlen(value)>=128) return false;
    char text[128];strcpy(text,value);
    char *local=strchr(text,',');if (!local) return false;*local++=0;
    char *token=strchr(local,',');if (!token) return false;*token++=0;
    if (strlen(token)!=32 || strchr(token,',')) return false;
    nc_endpoint remote={0};nc_mw_config c={.enabled=true};
    if (!audit_source(text,&remote) || inet_pton(AF_INET,local,c.local)!=1) return false;
    memcpy(c.remote,remote.ipv4,4);c.server_port=remote.port;
    unsigned present=0;
    for (unsigned i=0;i<16;++i) {
        unsigned byte=0;
        for (unsigned j=0;j<2;++j) {
            unsigned char ch=(unsigned char)token[i*2+j];
            unsigned digit=ch>='0' && ch<='9' ? ch-'0' : ch>='a' && ch<='f' ? ch-'a'+10u : 16u;
            if (digit>15) return false;
            byte=byte*16+digit;
        }
        c.token[i]=(uint8_t)byte;present|=byte;
    }
    if (!present || !c.remote[0] || c.remote[0]==127 || c.remote[0]>=224 ||
        !c.local[0] || c.local[0]==127 || c.local[0]>=224 || !memcmp(c.remote,c.local,4)) return false;
    *out=c;return true;
}
#endif
static bool cpu_selector(const char *value,nc_netplan *plan) {
    if (!strcmp(value,"auto")) { plan->cpu_affinity_auto=true; return true; }
    bool owner=false,writer=false,writer2=false,rx=false,sender=plan->cpu_sender_set;
    if (!*value) return false;
    for (const char *part=value;*part;) {
        const char *end=strchr(part,','); if (!end) end=part+strlen(part);
        const char *number=NULL;unsigned *target=NULL;
        if ((size_t)(end-part)>6 && !memcmp(part,"owner=",6) && !owner) {
            number=part+6;target=&plan->cpu_owner;owner=true;
        } else if ((size_t)(end-part)>7 && !memcmp(part,"writer=",7) && !writer) {
            number=part+7;target=&plan->cpu_writer;writer=true;
        } else if ((size_t)(end-part)>8 && !memcmp(part,"writer2=",8) && !writer2) {
            number=part+8;target=&plan->cpu_writer2;writer2=true;
        } else if ((size_t)(end-part)>7 && !memcmp(part,"sender=",7) && !sender) {
            number=part+7;target=&plan->cpu_sender;sender=true;
        } else if ((size_t)(end-part)>3 && !memcmp(part,"rx=",3) && !rx) {
            number=part+3;target=&plan->cpu_rx;rx=true;
        } else return false;
        if (end-number>2 || (*number=='0' && end-number!=1)) return false;
        unsigned cpu=0;
        for (const char *p=number;p<end;++p) {
            if (*p<'0' || *p>'9') return false;
            cpu=cpu*10u+(unsigned)(*p-'0');
        }
        if (cpu>63) return false;
        *target=cpu;
        if (!*end) break;
        part=end+1;if (!*part) return false;
    }
    if (!owner) return false;
    plan->cpu_affinity=true;plan->cpu_writer_set=writer;plan->cpu_writer2_set=writer2;
    plan->cpu_rx_set=rx;plan->cpu_sender_set=sender;
    return true;
}
static bool cpu_number(const char *value,unsigned *out) {
    size_t length=strlen(value);
    if (!length || length>2 || (value[0]=='0' && length!=1)) return false;
    unsigned cpu=0;
    for (size_t i=0;i<length;++i) {
        if (value[i]<'0' || value[i]>'9') return false;
        cpu=cpu*10u+(unsigned)(value[i]-'0');
    }
    if (cpu>63) return false;
    *out=cpu;return true;
}
static bool tun_queue_length(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(16384u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (n<64) return false;
    *out=n; return true;
}
static bool tun_writer_resume_slots(const char *value,unsigned *out) {
    unsigned n=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || n>(32u-(unsigned)(*p-'0'))/10u) return false;
        n=n*10u+(unsigned)(*p-'0');
    }
    if (!n) return false;
    *out=n;return true;
}
static bool rps_mask(const char *value,uint32_t *out) {
    uint32_t mask=0;size_t digits=0;
    for (const char *p=value;*p;++p) {
        unsigned char ch=(unsigned char)*p;
        unsigned digit=ch>='0' && ch<='9' ? ch-'0' :
            ch>='a' && ch<='f' ? ch-'a'+10u : ch>='A' && ch<='F' ? ch-'A'+10u : 16u;
        if (digits==8 || digit>15) return false;
        mask=(mask<<4)|digit;++digits;
    }
    if (!digits || !mask) return false;
    *out=mask;return true;
}
typedef struct {
    nc_netplan plan;
    const char *path;
    const char *env_name;
    nc_config *config;
    bool check, print_plan, check_connect, version;
    unsigned check_connect_timeout;
} nc_launch;

static bool check_timeout(const char *value,unsigned *out) {
    unsigned timeout=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || timeout>(120u-(unsigned)(*p-'0'))/10u) return false;
        timeout=timeout*10u+(unsigned)(*p-'0');
    }
    if (!timeout) return false;
    *out=timeout;return true;
}

static bool status_interval_seconds(const char *value,unsigned *out) {
    unsigned seconds=0;
    if (!*value) return false;
    for (const char *p=value;*p;++p) {
        if (*p<'0' || *p>'9' || seconds>(86400u-(unsigned)(*p-'0'))/10u) return false;
        seconds=seconds*10u+(unsigned)(*p-'0');
    }
    if (seconds && seconds<60) return false;
    *out=seconds; return true;
}

static bool config_env_name(const char *name) {
    size_t len=0;
    for (const unsigned char *p=(const unsigned char *)name;*p;++p) {
        if (len==64 || !((*p>='A' && *p<='Z') || *p=='_' ||
            (len && *p>='0' && *p<='9'))) return false;
        ++len;
    }
    return len!=0;
}

static int parse_cli(int argc,char **argv,FILE *err,bool profile,nc_launch *launch) {
    nc_netplan plan={.tun_writers=1,.tun_writer_resume=1}; const char *path=NULL,*env_name=NULL; bool check=false,version=false,service_diag=false,flow_audit=false,rx_budget=false,rx_extra=false,rx_layout=false,rx_reader=false,tun_writer=false,tun_writers=false,tun_writer_resume=false,udp_sender=false,udp_gso=false,loop_wait=false,udp_syscall=false,clock_source=false;
    bool print_plan=false,check_connect=false,timeout_set=false,runtime_option=false,status_interval=false;unsigned timeout=20;
    for (int i=1;i<argc;++i) {
        const char *a=argv[i];
        /* Track explicit options, including zero/default performance values:
         * a connection probe must never silently ignore a runtime selector. */
        if (strcmp(a,"--config") && strcmp(a,"--config-env") && strcmp(a,"--version") &&
            strcmp(a,"--check-config") && strcmp(a,"--check-connect") &&
            strcmp(a,"--check-connect-timeout")) runtime_option=true;
        if (!profile && !strcmp(a,"--version") && !version) version=true;
        else if (!profile && !strcmp(a,"--check-config") && !check) check=true;
        else if (!profile && !strcmp(a,"--print-plan")) {
            if (print_plan) return diagnostic(err,"print_plan",0,NC_INVALID,"duplicate");
            print_plan=true;
        }
        else if (!profile && !strcmp(a,"--check-connect")) {
            if (check_connect) return diagnostic(err,"check_connect",0,NC_INVALID,"duplicate");
            check_connect=true;
        } else if (!profile && !strcmp(a,"--check-connect-timeout")) {
            if (timeout_set) return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"required");
            if (!check_timeout(argv[++i],&timeout)) return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"range");
            timeout_set=true;
        }
        else if (!strcmp(a,profile ? "--profile" : "--config")) {
            if (path || env_name) return diagnostic(err,"config",0,NC_INVALID,"source_conflict");
            if (i+1>=argc) return diagnostic(err,"config",0,NC_INVALID,"required");
            path=argv[++i];
        } else if (!profile && !strcmp(a,"--config-env")) {
            if (path || env_name) return diagnostic(err,"config_env",0,NC_INVALID,"source_conflict");
            if (i+1>=argc) return diagnostic(err,"config_env",0,NC_INVALID,"required");
            env_name=argv[++i];
            if (!config_env_name(env_name)) return diagnostic(err,"config_env",0,NC_INVALID,"name");
        } else if (!strcmp(a,"--status-interval")) {
            if (status_interval) return diagnostic(err,"status_interval",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"status_interval",0,NC_INVALID,"required");
            if (!status_interval_seconds(argv[++i],&plan.status_interval))
                return diagnostic(err,"status_interval",0,NC_INVALID,"range");
            status_interval=true;
        }
        else if (!strcmp(a,"--route") && i+1<argc && plan.route_count<64) {
            if (!host_route(argv[++i],&plan.tun_routes[plan.route_count])) return diagnostic(err,"route",0,NC_INVALID,"host_route_required");
            ++plan.route_count;
        } else if (!strcmp(a,"--router-gateway") && i+1<argc && !plan.router_gateway4.family) {
            if (!ipaddr(argv[++i],4,&plan.router_gateway4)) return diagnostic(err,"router_gateway4",0,NC_INVALID,"address");
        } else if (!strcmp(a,"--router-gateway6") && i+1<argc && !plan.router_gateway6.family) {
            if (!ipaddr(argv[++i],6,&plan.router_gateway6)) return diagnostic(err,"router_gateway6",0,NC_INVALID,"address");
        } else if (!profile && !strcmp(a,"--router-egress-source") && i+1<argc && !plan.router_egress_source.family) {
            if (!host_route(argv[++i],&plan.router_egress_source) || plan.router_egress_source.family!=4)
                return diagnostic(err,"router_egress_source",0,NC_INVALID,"ipv4_host_required");
        } else if (!strcmp(a,"--loop-wait")) {
            if (loop_wait) return diagnostic(err,"loop_wait",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"loop_wait",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"poll")) plan.loop_wait_mode=NC_LOOP_WAIT_POLL;
            else if (!strcmp(mode,"epoll")) plan.loop_wait_mode=NC_LOOP_WAIT_EPOLL;
            else return diagnostic(err,"loop_wait",0,NC_INVALID,"mode");
            loop_wait=true;
        } else if (!strcmp(a,"--udp-syscall")) {
            if (udp_syscall) return diagnostic(err,"udp_syscall",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"udp_syscall",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"cheap")) plan.udp_syscall_cheap=true;
            else if (strcmp(mode,"default")) return diagnostic(err,"udp_syscall",0,NC_INVALID,"mode");
            udp_syscall=true;
        } else if (!strcmp(a,"--clock-source")) {
            if (clock_source) return diagnostic(err,"clock_source",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"clock_source",0,NC_INVALID,"required");
            const char *mode=argv[++i];
            if (!strcmp(mode,"counter")) {
#ifdef __arm__
                plan.clock_counter=true;
#else
                return diagnostic(err,"clock_source",0,NC_INVALID,"unsupported");
#endif
            } else if (strcmp(mode,"syscall")) return diagnostic(err,"clock_source",0,NC_INVALID,"mode");
            clock_source=true;
        } else if (!strcmp(a,"--udp-connect") && !plan.udp_connect) {
            plan.udp_connect=true;
        } else if (!strcmp(a,"--cpu-sender")) {
            if (plan.cpu_sender_set) return diagnostic(err,"cpu_sender",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"cpu_sender",0,NC_INVALID,"required");
            if (!cpu_number(argv[++i],&plan.cpu_sender)) return diagnostic(err,"cpu_sender",0,NC_INVALID,"range");
            plan.cpu_sender_set=true;
        } else if (!strcmp(a,"--udp-sender") && !udp_sender && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) plan.udp_sender_mode=NC_UDP_SENDER_INLINE;
            else if (!strcmp(mode,"thread")) plan.udp_sender_mode=NC_UDP_SENDER_THREAD;
            else return diagnostic(err,"udp_sender",0,NC_INVALID,"mode");
            udp_sender=true;
        } else if (!strcmp(a,"--udp-gso") && !udp_gso && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"on")) plan.udp_gso=true;
            else if (strcmp(mode,"off")) return diagnostic(err,"udp_gso",0,NC_INVALID,"mode");
            udp_gso=true;
        } else if (!strcmp(a,"--cpu-affinity")) {
            if (plan.cpu_affinity || plan.cpu_affinity_auto) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"required");
            if (!cpu_selector(argv[++i],&plan)) return diagnostic(err,"cpu_affinity",0,NC_INVALID,"selector");
        } else if (!strcmp(a,"--udp-service-diag") && !service_diag && i+1<argc) {
            const char *mode=argv[++i];
            if (strcmp(mode,"full") && strcmp(mode,"off")) return diagnostic(err,"udp_service_diag",0,NC_INVALID,"mode");
            plan.disable_udp_service_diagnostics=!strcmp(mode,"off"); service_diag=true;
        } else if (!strcmp(a,"--tun-writer") && !tun_writer && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) plan.tun_writer_mode=NC_TUN_WRITER_INLINE;
            else if (!strcmp(mode,"thread")) plan.tun_writer_mode=NC_TUN_WRITER_THREAD;
            else if (!strcmp(mode,"udp-thread")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;
            else if (!strcmp(mode,"udp-hybrid")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_HYBRID;
            else if (!strcmp(mode,"udp-adaptive")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_ADAPTIVE;
            else if (!strcmp(mode,"udp-packet8")) plan.tun_writer_mode=NC_TUN_WRITER_UDP_PACKET8;
            else return diagnostic(err,"tun_writer",0,NC_INVALID,"mode");
            tun_writer=true;
        } else if (!strcmp(a,"--tun-writers")) {
            if (tun_writers) return diagnostic(err,"tun_writers",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writers",0,NC_INVALID,"required");
            const char *count=argv[++i];
            if (!strcmp(count,"1")) plan.tun_writers=1;
            else if (!strcmp(count,"2")) plan.tun_writers=2;
            else return diagnostic(err,"tun_writers",0,NC_INVALID,"range");
            tun_writers=true;
        } else if (!strcmp(a,"--tun-writer-resume")) {
            if (tun_writer_resume) return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"required");
            if (!tun_writer_resume_slots(argv[++i],&plan.tun_writer_resume))
                return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"range");
            tun_writer_resume=true;
        } else if (!strcmp(a,"--tun-offload")) {
            if (plan.tun_offload_tcp) return diagnostic(err,"tun_offload",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_offload",0,NC_INVALID,"required");
            if (strcmp(argv[++i],"tcp")) return diagnostic(err,"tun_offload",0,NC_INVALID,"mode");
            plan.tun_offload_tcp=true;
        } else if (!strcmp(a,"--tun-txqueuelen")) {
            if (plan.tun_txqueuelen) return diagnostic(err,"tun_txqueuelen",0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,"tun_txqueuelen",0,NC_INVALID,"required");
            if (!tun_queue_length(argv[++i],&plan.tun_txqueuelen))
                return diagnostic(err,"tun_txqueuelen",0,NC_INVALID,"range");
        } else if (!strcmp(a,"--tun-rps") || !strcmp(a,"--udp-rps")) {
            bool tun=!strcmp(a,"--tun-rps");
            uint32_t *mask=tun ? &plan.tun_rps_mask : &plan.udp_rps_mask;
            const char *field=tun ? "tun_rps" : "udp_rps";
            if (*mask) return diagnostic(err,field,0,NC_INVALID,"duplicate");
            if (i+1>=argc) return diagnostic(err,field,0,NC_INVALID,"required");
            if (!rps_mask(argv[++i],mask)) return diagnostic(err,field,0,NC_INVALID,"range");
        } else if (!strcmp(a,"--udp-rx-reader") && !rx_reader && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) plan.udp_rx_reader=NC_UDP_RX_INLINE;
            else if (!strcmp(mode,"thread")) plan.udp_rx_reader=NC_UDP_RX_THREAD;
            else return diagnostic(err,"udp_rx_reader",0,NC_INVALID,"mode");
            rx_reader=true;
        } else if (!strcmp(a,"--udp-rx-layout") && !rx_layout && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"compact")) plan.udp_rx_layout=NC_UDP_RX_COMPACT;
            else if (!strcmp(mode,"split2k")) plan.udp_rx_layout=NC_UDP_RX_SPLIT2K;
            else return diagnostic(err,"udp_rx_layout",0,NC_INVALID,"mode");
            rx_layout=true;
        } else if (!strcmp(a,"--udp-rx-budget") && !rx_budget && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"adaptive")) plan.udp_rx_budget=1;
            else if (!strcmp(mode,"8")) plan.udp_rx_budget=8;
            else if (!strcmp(mode,"16")) plan.udp_rx_budget=16;
            else if (!strcmp(mode,"32")) plan.udp_rx_budget=32;
            else return diagnostic(err,"udp_rx_budget",0,NC_INVALID,"mode");
            rx_budget=true;
        } else if (!strcmp(a,"--udp-rx-extra") && !rx_extra && i+1<argc) {
            const char *mode=argv[++i];
            if (!strcmp(mode,"0")) plan.udp_rx_extra=0;
            else if (!strcmp(mode,"8")) plan.udp_rx_extra=8;
            else return diagnostic(err,"udp_rx_extra",0,NC_INVALID,"mode");
            rx_extra=true;
#ifdef NC_MATCHED_WINDOW_DIAG
        } else if (!strcmp(a,"--matched-window") && !plan.matched_window.enabled && i+1<argc) {
            if (!matched_selector(argv[++i],&plan.matched_window)) return diagnostic(err,"matched_window",0,NC_INVALID,"selector");
#endif
        } else if (!strcmp(a,"--udp-flow-audit") && !flow_audit && i+1<argc) {
            if (!audit_source(argv[++i],&plan.udp_flow_audit_source)) return diagnostic(err,"udp_flow_audit",0,NC_INVALID,"source");
            flow_audit=true;
        } else return diagnostic(err,"argv",0,NC_INVALID,"option");
    }
    if (version) {
        if (argc!=2) return diagnostic(err,"argv",0,NC_INVALID,"version_only");
        launch->version=true;
        return 0;
    }
    if (timeout_set && !check_connect)
        return diagnostic(err,"check_connect_timeout",0,NC_INVALID,"check_connect_required");
    if (print_plan && !check)
        return diagnostic(err,"print_plan",0,NC_INVALID,"check_config_required");
    if (check_connect && (check || runtime_option))
        return diagnostic(err,"check_connect",0,NC_INVALID,"incompatible_option");
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (plan.loop_wait_mode==NC_LOOP_WAIT_EPOLL)
        return diagnostic(err,"loop_wait",0,NC_INVALID,"diagnostic_poll_required");
#endif
    if (plan.tun_writers==2) {
        if (plan.tun_writer_mode!=NC_TUN_WRITER_THREAD)
            return diagnostic(err,"tun_writers",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp)
            return diagnostic(err,"tun_writers",0,NC_INVALID,"incompatible_offload");
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"tun_writers",0,NC_INVALID,"diagnostic_single_writer_required");
#endif
    }
    if (plan.cpu_writer2_set && (!plan.cpu_affinity || plan.cpu_affinity_auto || plan.tun_writers!=2))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"writer2_requires_two_writers");
    if (tun_writer_resume) {
        if (plan.tun_writer_mode==NC_TUN_WRITER_INLINE)
            return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"thread_required");
        if (plan.tun_offload_tcp || plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
            return diagnostic(err,"tun_writer_resume",0,NC_INVALID,"incompatible_offload_or_packet8");
    }
    if (plan.udp_syscall_cheap && (!plan.udp_connect || plan.udp_rx_reader!=NC_UDP_RX_INLINE ||
        plan.udp_rx_layout!=NC_UDP_RX_COMPACT || plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ||
        plan.udp_flow_audit_source.port))
        return diagnostic(err,"udp_syscall",0,NC_INVALID,"requires_connected_inline_compact_without_audit_or_packet8");
    if (udp_gso && plan.udp_sender_mode!=NC_UDP_SENDER_THREAD)
        return diagnostic(err,"udp_gso",0,NC_INVALID,"sender_thread_required");
    if (plan.cpu_sender_set && (!plan.cpu_affinity || plan.cpu_affinity_auto ||
        plan.udp_sender_mode!=NC_UDP_SENDER_THREAD))
        return diagnostic(err,"cpu_sender",0,NC_INVALID,"manual_sender_thread_required");
    if (plan.udp_sender_mode==NC_UDP_SENDER_THREAD) {
        if (plan.udp_rx_reader!=NC_UDP_RX_INLINE || plan.udp_flow_audit_source.port ||
            plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
            return diagnostic(err,"udp_sender",0,NC_INVALID,"incompatible_reader_audit_or_packet8");
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"udp_sender",0,NC_INVALID,"diagnostic_inline_required");
#endif
    }
    if (plan.tun_offload_tcp && plan.tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        plan.tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE)
        return diagnostic(err,"tun_offload",0,NC_INVALID,"incompatible_writer");
    if (plan.udp_connect && plan.tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)
        return diagnostic(err,"udp_connect",0,NC_INVALID,"incompatible_packet8");
    if (plan.cpu_affinity_auto && (!plan.udp_connect || plan.udp_rx_reader!=NC_UDP_RX_INLINE))
        return diagnostic(err,"cpu_affinity",0,NC_INVALID,"auto_requires_connected_inline_reader");
    if (plan.udp_rx_extra && ((plan.udp_rx_budget!=0 && plan.udp_rx_budget!=8) ||
        plan.udp_rx_reader!=NC_UDP_RX_INLINE || (plan.tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD &&
        plan.tun_writer_mode!=NC_TUN_WRITER_UDP_HYBRID && plan.tun_writer_mode!=NC_TUN_WRITER_UDP_ADAPTIVE && plan.tun_writer_mode!=NC_TUN_WRITER_UDP_PACKET8)))
        return diagnostic(err,"udp_rx_extra",0,NC_INVALID,"incompatible_budget_reader_or_writer");
    if (plan.tun_writer_mode!=NC_TUN_WRITER_INLINE) {
        if (plan.udp_rx_reader!=NC_UDP_RX_INLINE || plan.udp_flow_audit_source.port)
            return diagnostic(err,"tun_writer",0,NC_INVALID,"incompatible_observer_or_reader");
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        return diagnostic(err,"tun_writer",0,NC_INVALID,"diagnostic_inline_required");
#endif
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (plan.matched_window.enabled && (plan.udp_sender_mode!=NC_UDP_SENDER_INLINE ||
        plan.tun_writer_mode!=NC_TUN_WRITER_UDP_THREAD ||
        plan.udp_rx_reader!=NC_UDP_RX_INLINE || plan.udp_flow_audit_source.port))
        return diagnostic(err,"matched_window",0,NC_INVALID,"incompatible_reader_writer_or_audit");
#endif
    if (!path && !env_name) return diagnostic(err,"config",0,NC_INVALID,"required");
    if (profile && !strcmp(path,"-")) return diagnostic(err,"profile",0,NC_INVALID,"file_required");
    *launch=(nc_launch){.plan=plan,.path=path,.env_name=env_name,.check=check,.print_plan=print_plan,
        .check_connect=check_connect,.check_connect_timeout=timeout};
    return 0;
}

static int show_version(FILE *out) {
    fprintf(out,"amneziawg-native-c experimental target=%s backend=OpenSSL-4.0.3/libcrypto libsodium-1.0.22/cookies\n"
                    "openssl=af1775b60dfa141a4ad762585052cabeb9f37e9e\nlibsodium=77e1ce5d6dee871c49ef211222ba18ef0c486bda\n"
                    "wireguard-lwip=c54f20dbe76ac8b3411ad21e0ed7deea6f0cfd4d\nawg-go=b5928efb6ca19f0153958460c3d141f04abc5c2e\n",NC_BUILD_TARGET); return 0;
}

static int load_config(nc_launch *launch,FILE *err,bool profile) {
    const char *path=launch->path;
    nc_config *config=NULL; nc_config_error error={0,"file","read"};
    /* The extra bytes admit a maximum line plus CRLF and detect overflow.
     * The plaintext parser retains its independent 65536-byte limit. */
    const size_t capacity=NC_CONFIG_LINE_MAX+3u;
    uint8_t *bytes=malloc(capacity);
    nc_status status=NC_OK; size_t len=0;
    if (launch->env_name) {
        error=(nc_config_error){0,"config_env","missing"};
        char *value=getenv(launch->env_name);
        if (!value) status=NC_INVALID;
        else {
            len=strlen(value);
            if (bytes && len<=NC_CONFIG_LINE_MAX) memcpy(bytes,value,len);
            /* getenv may point into the original kernel-visible environment.
             * unsetenv alone only removes a pointer; wipe the value first. */
            nc_wipe(value,len);
            if (unsetenv(launch->env_name)<0) { status=NC_SYS; error.reason="remove"; }
            else if (!bytes) { status=NC_NOMEM; error.reason="allocation"; }
            else if (!len) { status=NC_INVALID; error.reason="empty"; }
            else if (len>NC_CONFIG_LINE_MAX) { status=NC_LIMIT; error.reason="line_limit"; }
        }
    } else if (!bytes) { status=NC_NOMEM; error=(nc_config_error){0,"config","allocation"}; }
    else {
        bool stdin_config=!strcmp(path,"-");
        int fd=stdin_config ? STDIN_FILENO : open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|(profile ? O_NONBLOCK : 0));
        if (fd<0) status=NC_SYS;
        if (status==NC_OK && profile) {
            struct stat file;
            if (fstat(fd,&file)<0) status=NC_SYS;
            else if (!S_ISREG(file.st_mode)) status=NC_INVALID;
        }
        while (status==NC_OK && len<capacity) {
            ssize_t n=read(fd,bytes+len,capacity-len);
            if (n<0) { if (errno==EINTR) continue; status=NC_SYS; break; }
            if (!n) break;
            len+=(size_t)n;
        }
        if (fd>=0 && !stdin_config) close(fd);
    }
    if (status==NC_OK && ((launch->env_name && !launch->print_plan) || (len>=5 && !memcmp(bytes,"awg1:",5)) ||
        (len>=6 && !memcmp(bytes,"vpn://",6)))) {
        /* Only file/stdin transport permits one final line ending. */
        if (!launch->env_name && len && bytes[len-1]=='\n') {
            --len; if (len && bytes[len-1]=='\r') --len;
        }
        uint8_t *text=malloc(NC_CONFIG_TEXT_MAX);
        if (!text) { status=NC_NOMEM; error.reason="allocation"; }
        else {
            nc_buf decoded={.data=text,.cap=NC_CONFIG_TEXT_MAX}; nc_config_line_error line_error={0};
            status=nc_config_line_decode((nc_span){bytes,len},&decoded,&line_error);
            if (status==NC_OK) status=nc_config_parse((nc_span){decoded.data,decoded.len},&config,&error);
            else error=(nc_config_error){0,launch->env_name ? "config_env" : "config_line",line_error.reason};
            nc_wipe(text,NC_CONFIG_TEXT_MAX); free(text);
        }
    } else if (status==NC_OK) status=nc_config_parse((nc_span){bytes,len},&config,&error);
    if (bytes) { nc_wipe(bytes,capacity); free(bytes); }
    if (status!=NC_OK) return diagnostic(err,error.field,error.line,status,error.reason);
    /* The plan reporter is used before RouterOS knows the addresses needed
     * for a routed netplan. It still uses the complete strict config parser. */
    if (!launch->check_connect && !launch->print_plan)
        status=nc_netplan_validate(nc_config_view(config),&launch->plan);
    if (status!=NC_OK) { nc_config_free(config); return diagnostic(err,"netplan",0,status,"routed_plan"); }
    launch->config=config;
    return 0;
}

static int show_config_plan(const nc_settings *s,FILE *out) {
    if (s->address_count!=1 || s->addresses[0].family!=4) {
        fprintf(out,"config_plan error=unsupported_address\n");
        return 3;
    }
    bool allowed_default=false;
    static const uint8_t zero4[4]={0};
    for (size_t i=0;i<s->allowed_count;++i)
        if (s->allowed[i].family==4 && s->allowed[i].prefix==0 &&
            !memcmp(s->allowed[i].addr,zero4,sizeof zero4))
            allowed_default=true;
    const uint8_t *a=s->addresses[0].addr,*e=s->endpoint.ipv4;
    /* Only these public routing fields leave the process. The settings MTU
     * includes the parser's default and is the value used by Linux I/O. */
    fprintf(out,"config_plan address=%u.%u.%u.%u/%u endpoint=%u.%u.%u.%u:%u mtu=%u allowed_default=%u\n",
        (unsigned)a[0],(unsigned)a[1],(unsigned)a[2],(unsigned)a[3],(unsigned)s->addresses[0].prefix,
        (unsigned)e[0],(unsigned)e[1],(unsigned)e[2],(unsigned)e[3],(unsigned)s->endpoint.port,
        (unsigned)s->mtu,(unsigned)allowed_default);
    return 0;
}

static int run_profile(nc_launch *launch,FILE *err,int ready_fd) {
    nc_config *config=launch->config;
    const nc_settings *s=nc_config_view(config);
    nc_status status;
#ifdef NC_STARTUP_TRACE
    nc_startup_trace startup_trace;nc_startup_trace_begin(&startup_trace);
#endif
    nc_crypto *crypto=NULL; nc_engine *engine=NULL; nc_linux *io=NULL; nc_time now={0}; const char *stage="crypto";
    status=nc_crypto_new(&crypto);
    if (status==NC_OK) { stage="clock"; status=nc_clock_read(&now); }
    if (status==NC_OK) { stage="engine"; status=nc_engine_new(crypto,s,now,&engine); }
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_attach(engine,&startup_trace);
#endif
    sigset_t shutdown,oldmask; bool blocked=false;
    if (status==NC_OK) {
        /* Keep termination pending until the loop can consume it, including
         * the startup transaction; restore only after routes/keys are gone. */
        sigemptyset(&shutdown); sigaddset(&shutdown,SIGTERM); sigaddset(&shutdown,SIGINT); stage="signal";
        if (sigprocmask(SIG_BLOCK,&shutdown,&oldmask)<0) status=NC_SYS;
        else blocked=true;
    }
    if (status==NC_OK) { stage="LinuxIO"; status=nc_linux_open(s,&launch->plan,&io); }
#ifdef NC_STARTUP_TRACE
    if(status==NC_OK)nc_startup_trace_attach_linux(io,&startup_trace);
#endif
    if (status==NC_OK && ready_fd>=0 && nc_profile_ready(ready_fd)<0) {
        stage="profile_readiness";
        status=NC_SYS;
    }
    int code=status==NC_OK ? nc_linux_run(io,engine) : diagnostic(err,stage,0,status,"startup");
    if (status==NC_OK && code) diagnostic(err,"loop",0,NC_SYS,"runtime");
    /* A failed join leaves the worker's owner/fds and the inherited shutdown
     * mask alive until process exit. Never report ordinary cleanup for it. */
    bool joined=!io || ((!io->rx_worker || nc_rx_worker_joined(io->rx_worker)) && nc_tun_writer_joined(io->tun_writer) &&
        nc_udp_sender_joined(io->udp_sender));
#ifdef NC_STARTUP_TRACE
    if(joined)(void)nc_startup_trace_report(err,&startup_trace);
#endif
    nc_linux_close(io); nc_engine_free(engine); nc_crypto_free(crypto); nc_config_free(config);
    if (!joined) return diagnostic(err,"IO_worker_join",0,NC_SYS,"owner_retained");
    if (blocked && sigprocmask(SIG_SETMASK,&oldmask,NULL)<0) code=diagnostic(err,"signal",0,NC_SYS,"restore_mask");
    return code;
}
static bool same_address(const nc_cidr *a,const nc_cidr *b) {
    return a->family==b->family && !memcmp(a->addr,b->addr,a->family==4 ? 4 : 16);
}

static const nc_cidr *owned_address(const nc_launch *profile,size_t index) {
    const nc_settings *settings=nc_config_view(profile->config);
    return index<settings->address_count ? &settings->addresses[index]
        : &profile->plan.tun_routes[index-settings->address_count];
}

static bool underlay_address(const nc_launch *profile,const nc_cidr *address) {
    const nc_settings *settings=nc_config_view(profile->config);
    const nc_ipaddr *gateway=address->family==4 ? &profile->plan.router_gateway4 : &profile->plan.router_gateway6;
    return (address->family==gateway->family &&
            !memcmp(address->addr,gateway->addr,address->family==4 ? 4 : 16)) ||
        (address->family==4 && !memcmp(address->addr,settings->endpoint.ipv4,4));
}

static bool same_identity(const nc_settings *a,const nc_settings *b) {
    /* X25519 ignores the low three and high two scalar bits. */
    unsigned scalar_difference=(a->sk[0]^b->sk[0])&0xf8u;
    scalar_difference|=(a->sk[31]^b->sk[31])&0x3fu;
    return !scalar_difference && nc_equal((nc_span){a->sk+1,30},(nc_span){b->sk+1,30}) &&
        !memcmp(a->server_pk,b->server_pk,sizeof a->server_pk);
}

static int validate_profiles(const nc_launch *profiles,size_t count,FILE *err) {
    for (size_t i=0;i<count;++i) {
        const nc_settings *settings=nc_config_view(profiles[i].config);
        size_t owned=settings->address_count+profiles[i].plan.route_count;
        for (size_t j=0;j<count;++j) {
            const nc_settings *other=nc_config_view(profiles[j].config);
            if (i>j && settings->listen_port && settings->listen_port==other->listen_port)
                return diagnostic(err,"ListenPort",0,NC_INVALID,"profile_collision");
            if (i>j && same_identity(settings,other))
                return diagnostic(err,"PublicKey",0,NC_INVALID,"profile_identity_collision");
            for (size_t a=0;a<owned;++a) {
                const nc_cidr *address=owned_address(&profiles[i],a);
                if (i==j && address->prefix!=(address->family==4 ? 32 : 128))
                    return diagnostic(err,"Address",0,NC_INVALID,"profile_host_required");
                if (underlay_address(&profiles[j],address))
                    return diagnostic(err,"route",0,NC_INVALID,"profile_underlay_collision");
                if (i<=j) continue;
                for (size_t b=0;b<other->address_count+profiles[j].plan.route_count;++b)
                    if (same_address(address,owned_address(&profiles[j],b)))
                        return diagnostic(err,"route",0,NC_INVALID,"profile_collision");
            }
        }
    }
    return 0;
}

typedef struct {
    nc_launch *profiles;
    size_t count;
    FILE *err;
} nc_profile_group;

static int profile_worker(size_t index,int ready_fd,void *context) {
    nc_profile_group *group=context;
    /* Children inherit the prevalidated snapshot, then discard all other
     * profiles before opening crypto and network resources. */
    for (size_t i=0;i<group->count;++i)
        if (i!=index) nc_config_free(group->profiles[i].config);
    return run_profile(&group->profiles[index],group->err,ready_fd);
}

static int execute_profiles(int argc,char **argv,FILE *out,FILE *err) {
    nc_launch profiles[NC_PROFILE_LIMIT]={0};
    bool check=!strcmp(argv[1],"--check-config");
    int start=check ? 2 : 1;
    size_t count=0;
    for (int i=start;i<argc;) {
        if (strcmp(argv[i],"--profile") || count==NC_PROFILE_LIMIT)
            return diagnostic(err,"profiles",0,NC_INVALID,"profile_count_or_option");
        int end=i+1;
        while (end<argc && strcmp(argv[end],"--profile")) ++end;
        /* parse_cli starts at argv[1], so the preceding argument is unused. */
        int code=parse_cli(end-i+1,argv+i-1,err,true,&profiles[count]);
        if (code) return code;
        ++count;
        i=end;
    }
    if (count<2) return diagnostic(err,"profiles",0,NC_INVALID,"at_least_two");
    int code=0;
    for (size_t i=0;i<count && !code;++i)
        code=load_config(&profiles[i],err,true);
    if (!code) code=validate_profiles(profiles,count,err);
    if (!code && check) fprintf(out,"profiles valid (no Linux I/O)\n");
    else if (!code) {
        nc_profile_group group={profiles,count,err};
        code=nc_supervise_profiles(count,profile_worker,&group,err);
    }
    for (size_t i=0;i<count;++i) nc_config_free(profiles[i].config);
    return code;
}

int nc_cli_execute(int argc,char **argv,FILE *out,FILE *err) {
    if (!out || !err) return 2;
    if (argc>1 && (!strcmp(argv[1],"--profile") ||
        (argc>2 && !strcmp(argv[1],"--check-config") && !strcmp(argv[2],"--profile"))))
        return execute_profiles(argc,argv,out,err);
    nc_launch launch={0};
    int code=parse_cli(argc,argv,err,false,&launch);
    if (code) return code;
    if (launch.version) return show_version(out);
    code=load_config(&launch,err,false);
    if (code) return code;
    if (launch.check) {
        if (launch.print_plan) {
            code=show_config_plan(nc_config_view(launch.config),out);
            nc_config_free(launch.config);
            return code;
        }
        nc_config_free(launch.config);
        fprintf(out,"configuration valid (no Linux I/O)\n");
        return 0;
    }
    if (launch.check_connect) {
        code=nc_check_connect(nc_config_view(launch.config),launch.check_connect_timeout,out);
        nc_config_free(launch.config);
        return code;
    }
    return run_profile(&launch,err,-1);
}
#ifndef NC_TESTING
int main(int argc,char **argv) { return nc_cli_execute(argc,argv,stdout,stderr); }
#endif
