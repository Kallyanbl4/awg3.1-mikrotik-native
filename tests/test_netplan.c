#include "support.h"
#include "../src/linux/io.h"
#include <string.h>
#include <limits.h>
static void defaults(nc_settings *s,nc_netplan *p) {
    nc_test_settings(s); memset(p,0,sizeof *p);
    p->tun_routes[0]=(nc_cidr){4,{10,10,31,1},32}; p->route_count=1;
    p->router_gateway4=(nc_ipaddr){4,{172,31,32,1}};
}
void test_netplan_rejects_self_tunnel_default(void) {
    nc_settings s={0}; nc_netplan p={0};
    p.route_count=1; p.tun_routes[0].family=4; p.tun_routes[0].prefix=0;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void host_routes_only_and_endpoint_excluded(void) {
    nc_settings s; nc_netplan p; defaults(&s,&p);
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.tun_routes[0].prefix=24; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_routes[0].prefix=32; memcpy(p.tun_routes[0].addr,s.endpoint.ipv4,4);
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    defaults(&s,&p); p.tun_routes[0]=s.addresses[0]; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    defaults(&s,&p); p.tun_routes[0].addr[0]=172; p.tun_routes[0].addr[1]=31; p.tun_routes[0].addr[2]=32;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    defaults(&s,&p); p.tun_routes[1]=p.tun_routes[0]; p.route_count=2; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    defaults(&s,&p); p.router_gateway4.family=0; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void ipv6_requires_own_gateway_and_host_route(void) {
    nc_settings s; nc_netplan p; defaults(&s,&p); s.mtu=1280;
    s.addresses[1]=(nc_cidr){6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3},64}; s.address_count=2;
    s.allowed[1]=s.addresses[1]; s.allowed[1].addr[15]=1; s.allowed[1].prefix=128; s.allowed_count=2;
    p.tun_routes[1]=s.allowed[1]; p.route_count=2;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.router_gateway6=(nc_ipaddr){6,{0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.tun_routes[1].prefix=64; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.route_count=65; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void tun_writer_mode_is_bounded_and_zero_preserves_inline(void) {
    _Static_assert(NC_TUN_WRITER_INLINE==0,"zero-initialized plans keep inline TUN writes");
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(p.tun_writer_mode==NC_TUN_WRITER_INLINE && nc_netplan_validate(&s,&p)==NC_OK);
    const nc_tun_writer_mode invalid[]={(nc_tun_writer_mode)-1,(nc_tun_writer_mode)6,(nc_tun_writer_mode)UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        defaults(&s,&p);p.tun_writer_mode=invalid[i];
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
}
static void inline_tun_writer_preserves_rx_and_flow_audit_compatibility(void) {
    for (unsigned reader=0;reader<2;++reader) for (unsigned audit=0;audit<2;++audit) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.tun_writer_mode=NC_TUN_WRITER_INLINE;p.udp_rx_reader=reader ? NC_UDP_RX_THREAD : NC_UDP_RX_INLINE;
        if (audit) p.udp_flow_audit_source=(nc_endpoint){{10,22,33,44},5060};
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    }
}
static void threaded_tun_writer_requires_inline_rx_without_flow_or_compiled_diagnostic(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);p.tun_writer_mode=NC_TUN_WRITER_THREAD;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    /* A zero port keeps the pre-existing audit selector disabled. */
    memcpy(p.udp_flow_audit_source.ipv4,(uint8_t[]){10,22,33,44},4);
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
    p.udp_flow_audit_source.port=1;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.udp_flow_audit_source.port=65535;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.udp_flow_audit_source=(nc_endpoint){0};p.udp_rx_reader=NC_UDP_RX_THREAD;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.udp_flow_audit_source=(nc_endpoint){{10,22,33,44},5060};
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void udp_thread_tun_writer_requires_inline_rx_without_audit(void) {
    _Static_assert(NC_TUN_WRITER_UDP_THREAD==2,"explicit udp-thread mode keeps the existing enum values");
    _Static_assert(NC_TUN_WRITER_UDP_HYBRID==3,"hybrid is a separate opt-in mode");
    for (unsigned mode = 2; mode <= 4; ++mode) for (unsigned reader = 0; reader < 2; ++reader) {
        for (unsigned audit = 0; audit < 2; ++audit) {
            nc_settings s; nc_netplan p; defaults(&s,&p);
            p.tun_writer_mode = (nc_tun_writer_mode)mode;
            p.udp_rx_reader = reader ? NC_UDP_RX_THREAD : NC_UDP_RX_INLINE;
            if (audit) p.udp_flow_audit_source = (nc_endpoint){{10,22,33,44},5060};
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
            NC_ASSERT(nc_netplan_validate(&s,&p) == NC_INVALID);
#else
            NC_ASSERT(nc_netplan_validate(&s,&p) == (!reader && !audit ? NC_OK : NC_INVALID));
            if (!reader && !audit) {
                /* A nonzero address with zero port still disables audit. */
                memcpy(p.udp_flow_audit_source.ipv4,(uint8_t[]){10,22,33,44},4);
                NC_ASSERT(nc_netplan_validate(&s,&p) == NC_OK);
            }
#endif
        }
    }
}
/* Wrong scalar values or an unsupported RX/writer/budget must be rejected
 * while absent/explicit0 preserve every legacy budget. */
static void udp_rx_extra_requires_exact_bounded_inline_udp_writer(void) {
    nc_settings s; nc_netplan p;
    const unsigned budgets[]={0,1,8,16,32};
    for (unsigned extra=0;extra<2;++extra) for (unsigned b=0;b<5;++b)
        for (unsigned reader=0;reader<2;++reader) for (unsigned writer=0;writer<5;++writer) {
            defaults(&s,&p); p.udp_rx_extra=extra ? 8 : 0; p.udp_rx_budget=budgets[b];
            p.udp_rx_reader=(nc_udp_rx_reader)reader; p.tun_writer_mode=(nc_tun_writer_mode)writer;
            bool valid=(!writer || !reader) && (!extra || ((!budgets[b] || budgets[b]==8) && !reader && (writer>=2 && writer<=4)));
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
            valid=valid && !writer;
#endif
            NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
        }
    const unsigned invalid[]={1,7,9,16,UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        defaults(&s,&p); p.udp_rx_extra=invalid[i]; p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
}
#ifdef NC_MATCHED_WINDOW_DIAG
static nc_mw_config matched_config(void) {
    return (nc_mw_config){.enabled=true,.remote={10,10,31,1},.local={10,10,31,3},.server_port=45209,.token={1}};
}
static void matched_window_netplan_is_opt_in_and_requires_udp_writer(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(!p.matched_window.enabled && nc_netplan_validate(&s,&p)==NC_OK);
    p.matched_window=matched_config();p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.tun_writer_mode=NC_TUN_WRITER_INLINE;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_mode=NC_TUN_WRITER_THREAD;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_mode=NC_TUN_WRITER_UDP_HYBRID;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_mode=(nc_tun_writer_mode)4;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;p.udp_rx_reader=NC_UDP_RX_THREAD;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.udp_rx_reader=NC_UDP_RX_INLINE;p.udp_flow_audit_source=(nc_endpoint){{10,10,31,1},45209};
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void matched_window_netplan_rejects_missing_identity_before_open(void) {
    for (unsigned variant=0;variant<5;++variant) {
        nc_settings s;nc_netplan p;defaults(&s,&p);p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;p.matched_window=matched_config();
        if (variant==0)p.matched_window.server_port=0;
        if (variant==1)memset(p.matched_window.token,0,16);
        if (variant==2)memset(p.matched_window.remote,0,4);
        if (variant==3)memcpy(p.matched_window.local,p.matched_window.remote,4);
        if (variant==4)p.matched_window.local[3]=4; /* not this configured TUN address */
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
}
#endif
/* Validation checks syntax and supported modes; it cannot certify a network
 * namespace or require cold packet-path readiness during --check-config. */
static void packet8_netplan_accepts_syntax_and_rejects_unsupported_observers(void) {
    _Static_assert(NC_TUN_WRITER_UDP_PACKET8==5,"packet8 is an explicit separate mode");
    for(unsigned extra=0;extra<2;++extra)for(unsigned reader=0;reader<2;++reader)for(unsigned audit=0;audit<2;++audit) {
        nc_settings s;nc_netplan p;defaults(&s,&p);p.tun_writer_mode=NC_TUN_WRITER_UDP_PACKET8;
        p.udp_rx_extra=extra ? 8 : 0;p.udp_rx_budget=8;p.udp_rx_layout=NC_UDP_RX_SPLIT2K;
        p.udp_rx_reader=reader ? NC_UDP_RX_THREAD : NC_UDP_RX_INLINE;
        if(audit)p.udp_flow_audit_source=(nc_endpoint){{10,22,33,44},5060};
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
        NC_ASSERT(nc_netplan_validate(&s,&p)==(!reader && !audit ? NC_OK : NC_INVALID));
        if(!reader && !audit) {
            memcpy(p.udp_flow_audit_source.ipv4,(uint8_t[]){10,22,33,44},4);
            NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK); /* port0 disables audit */
            if(extra){p.udp_rx_budget=16;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);}
#ifdef NC_MATCHED_WINDOW_DIAG
            p.udp_rx_budget=8;p.matched_window=matched_config();NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#endif
        }
#endif
    }
}

static void cpu_affinity_netplan_is_disabled_by_default_and_bounded(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(!p.cpu_affinity && !p.cpu_writer_set && !p.cpu_rx_set);
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.cpu_affinity=true;
    for(unsigned cpu=0;cpu<64;++cpu) {
        p.cpu_owner=cpu;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    }
    p.cpu_owner=64;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_owner=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void cpu_affinity_netplan_rejects_missing_worker_and_worker_overflow(void) {
    nc_settings s;nc_netplan p;
    defaults(&s,&p);p.cpu_affinity=true;p.cpu_writer_set=true;p.cpu_writer=1;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_writer_set=false;p.cpu_rx_set=true;p.cpu_rx=1;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.udp_rx_reader=NC_UDP_RX_THREAD;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    /* An active reader must not silently inherit the owner's one-CPU mask. */
    p.cpu_rx_set=false;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_rx_set=true;
    p.cpu_rx=64;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_rx=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    for(unsigned mode=1;mode<=5;++mode) {
        defaults(&s,&p);p.cpu_affinity=true;p.cpu_owner=63;p.cpu_writer_set=true;
        p.cpu_writer=0;p.tun_writer_mode=(nc_tun_writer_mode)mode;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
        /* An active writer must not silently inherit the owner's one-CPU mask. */
        p.cpu_writer_set=false;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        p.cpu_writer_set=true;
        p.cpu_writer=64;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        p.cpu_writer=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        p.cpu_writer=0;p.cpu_rx_set=true;p.cpu_rx=0;p.udp_rx_reader=NC_UDP_RX_THREAD;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
#endif
}
static void udp_connect_and_auto_affinity_netplan_combinations(void) {
    for (unsigned connected=0;connected<2;++connected)
        for (unsigned automatic=0;automatic<2;++automatic)
            for (unsigned reader=0;reader<2;++reader)
                for (unsigned writer=0;writer<=5;++writer) {
                    nc_settings s;nc_netplan p;defaults(&s,&p);
                    p.udp_connect=connected;p.cpu_affinity_auto=automatic;
                    p.udp_rx_reader=(nc_udp_rx_reader)reader;p.tun_writer_mode=(nc_tun_writer_mode)writer;
                    bool valid=(!writer || !reader) && (!connected || writer!=5) &&
                        (!automatic || (connected && !reader));
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
                    valid=valid && !writer;
#endif
                    NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
                }
    nc_settings s;nc_netplan p;defaults(&s,&p);
    p.udp_connect=true;p.cpu_affinity_auto=true;
    p.cpu_affinity=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity=false;p.cpu_writer_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_writer_set=false;p.cpu_rx_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void udp_sender_netplan_bounds_modes_and_rejects_incompatible_paths(void) {
    _Static_assert(NC_UDP_SENDER_INLINE==0,"zero-initialized plans keep inline UDP sends");
    for (unsigned sender=0;sender<2;++sender) for (unsigned gso=0;gso<2;++gso)
        for (unsigned writer=0;writer<=5;++writer) for (unsigned reader=0;reader<2;++reader)
            for (unsigned audit=0;audit<2;++audit) {
                nc_settings s;nc_netplan p;defaults(&s,&p);
                p.udp_sender_mode=(nc_udp_sender_mode)sender;p.udp_gso=gso;
                p.tun_writer_mode=(nc_tun_writer_mode)writer;p.udp_rx_reader=(nc_udp_rx_reader)reader;
                if (audit)p.udp_flow_audit_source=(nc_endpoint){{10,22,33,44},5060};
                bool valid=(!writer || (!reader && !audit)) && (!sender || (!reader && !audit && writer!=5)) && (!gso || sender);
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
                valid=valid && !writer && !sender;
#endif
                NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
            }
    const nc_udp_sender_mode invalid[]={(nc_udp_sender_mode)-1,(nc_udp_sender_mode)2,(nc_udp_sender_mode)UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        nc_settings s;nc_netplan p;defaults(&s,&p);p.udp_sender_mode=invalid[i];
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    nc_settings s;nc_netplan p;defaults(&s,&p);p.matched_window=matched_config();
    p.udp_sender_mode=NC_UDP_SENDER_THREAD;p.tun_writer_mode=NC_TUN_WRITER_UDP_THREAD;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#endif
}
static void udp_sender_manual_affinity_bounds_and_requires_active_sender(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);
    p.cpu_sender_set=true;p.cpu_sender=1;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.udp_sender_mode=NC_UDP_SENDER_THREAD;
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    for (unsigned cpu=0;cpu<64;++cpu) {
        p.cpu_sender=cpu;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    }
#endif
    p.cpu_sender=64;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_sender=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_sender=1;p.cpu_sender_set=false;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity=false;p.cpu_affinity_auto=true;p.udp_connect=true;p.cpu_sender_set=true;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_sender_set=false;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
}
static void tun_writers_netplan_defaults_and_pair_compatibility(void) {
    for (unsigned count=0;count<=2;++count) for (unsigned mode=0;mode<=5;++mode) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.tun_writers=count;p.tun_writer_mode=(nc_tun_writer_mode)mode;
        bool accepted=count<2 || mode==NC_TUN_WRITER_THREAD;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=accepted && mode==NC_TUN_WRITER_INLINE;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        accepted=accepted && count<2;
#endif
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
    }
    const unsigned bad[]={3,UINT_MAX};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_settings s;nc_netplan p;defaults(&s,&p);p.tun_writers=bad[i];p.tun_writer_mode=NC_TUN_WRITER_THREAD;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
    nc_settings s;nc_netplan p;defaults(&s,&p);p.tun_writers=2;p.tun_writer_mode=NC_TUN_WRITER_THREAD;
    p.tun_offload_tcp=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void writer2_affinity_netplan_requires_pair_and_explicit_manual_cpu(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);
    p.cpu_writer2_set=true;p.cpu_writer2=2;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity=true;p.cpu_writer_set=true;p.cpu_writer=1;p.tun_writer_mode=NC_TUN_WRITER_THREAD;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writers=2;
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    for (unsigned cpu=0;cpu<64;++cpu) {
        p.cpu_writer2=cpu;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    }
#endif
    p.cpu_writer2=64;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_writer2=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_writer2=2;p.cpu_writer2_set=false;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity=false;p.cpu_writer_set=false;p.cpu_affinity_auto=true;p.udp_connect=true;
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
    p.cpu_writer2_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
const nc_test_case nc_netplan_tests[]={
    {"netplan","tun_writers_netplan_defaults_and_pair_compatibility",tun_writers_netplan_defaults_and_pair_compatibility},
    {"netplan","writer2_affinity_netplan_requires_pair_and_explicit_manual_cpu",writer2_affinity_netplan_requires_pair_and_explicit_manual_cpu},
    {"netplan","udp_sender_netplan_bounds_modes_and_rejects_incompatible_paths",udp_sender_netplan_bounds_modes_and_rejects_incompatible_paths},
    {"netplan","udp_sender_manual_affinity_bounds_and_requires_active_sender",udp_sender_manual_affinity_bounds_and_requires_active_sender},
    {"netplan","udp_connect_and_auto_affinity_netplan_combinations",udp_connect_and_auto_affinity_netplan_combinations},
    {"netplan","cpu_affinity_netplan_is_disabled_by_default_and_bounded",cpu_affinity_netplan_is_disabled_by_default_and_bounded},
    {"netplan","cpu_affinity_netplan_rejects_missing_worker_and_worker_overflow",cpu_affinity_netplan_rejects_missing_worker_and_worker_overflow},
    {"netplan","packet8_netplan_accepts_syntax_and_rejects_unsupported_observers",packet8_netplan_accepts_syntax_and_rejects_unsupported_observers},
#ifdef NC_MATCHED_WINDOW_DIAG
    {"netplan","matched_window_netplan_is_opt_in_and_requires_udp_writer",matched_window_netplan_is_opt_in_and_requires_udp_writer},
    {"netplan","matched_window_netplan_rejects_missing_identity_before_open",matched_window_netplan_rejects_missing_identity_before_open},
#endif
    {"netplan","udp_rx_extra_requires_exact_bounded_inline_udp_writer",udp_rx_extra_requires_exact_bounded_inline_udp_writer},
    {"netplan","udp_thread_tun_writer_requires_inline_rx_without_audit",udp_thread_tun_writer_requires_inline_rx_without_audit},
    {"netplan","tun_writer_mode_is_bounded_and_zero_preserves_inline",tun_writer_mode_is_bounded_and_zero_preserves_inline},
    {"netplan","inline_tun_writer_preserves_rx_and_flow_audit_compatibility",inline_tun_writer_preserves_rx_and_flow_audit_compatibility},
    {"netplan","threaded_tun_writer_requires_inline_rx_without_flow_or_compiled_diagnostic",threaded_tun_writer_requires_inline_rx_without_flow_or_compiled_diagnostic},
    {"netplan","rejects_self_tunnel_default",test_netplan_rejects_self_tunnel_default},
    {"netplan","host_routes_only_and_endpoint_excluded",host_routes_only_and_endpoint_excluded},
    {"netplan","ipv6_requires_own_gateway_and_host_route",ipv6_requires_own_gateway_and_host_route},
};
const size_t nc_netplan_test_count=sizeof nc_netplan_tests/sizeof nc_netplan_tests[0];
