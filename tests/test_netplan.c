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
static void tun_writer_path_netplan_defaults_bounds_and_dependencies(void) {
    _Static_assert(NC_TUN_WRITER_PATH_TUN==0,"zero plans retain the TUN path");
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(p.tun_writer_path==NC_TUN_WRITER_PATH_TUN && nc_netplan_validate(&s,&p)==NC_OK);
    const nc_tun_writer_path invalid[]={(nc_tun_writer_path)-1,(nc_tun_writer_path)2,(nc_tun_writer_path)UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        defaults(&s,&p);p.tun_writer_path=invalid[i];
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
    for (unsigned writer=0;writer<=5;++writer) {
        defaults(&s,&p);p.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;p.tun_writer_mode=(nc_tun_writer_mode)writer;
        bool accepted=writer==NC_TUN_WRITER_THREAD;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=false;
#endif
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
    }
    defaults(&s,&p);p.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;p.tun_writer_mode=NC_TUN_WRITER_THREAD;
    p.tun_offload_tcp=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    /* Egress mode does not change the packet path verdict: an egress-valid
     * profile (one IPv4 Address, AllowedIPs 0.0.0.0/0) accepts it like TUN. */
    nc_settings e;nc_netplan q;defaults(&e,&q);
    e.address_count=1;e.allowed_count=1;e.allowed[0]=(nc_cidr){4,{0},0};
    q.router_egress_source=e.addresses[0];q.router_egress_source.prefix=32;
    q.tun_writer_mode=NC_TUN_WRITER_THREAD;
    nc_status base=nc_netplan_validate(&e,&q);
    q.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;
    NC_ASSERT(nc_netplan_validate(&e,&q)==base);
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(base==NC_OK);
#endif
}
static void tun_writer_gso_options_netplan_bounds_and_dependencies(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(!p.tun_writer_gso_flows && !p.tun_writer_gso_busy && !p.tun_packet_nohook);
    p.tun_writer_gso_flows=1;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_gso_flows=0;p.tun_writer_gso_busy=1;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_gso_busy=0;p.tun_packet_nohook=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.tun_writer_gso_tcp=8;
    for (unsigned flows=1;flows<=8;++flows) {
        p.tun_writer_gso_flows=flows;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    }
    p.tun_writer_gso_flows=9;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_gso_flows=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_gso_flows=4;p.tun_writer_gso_busy=1;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.clock_counter=true;
    for (unsigned threshold=1;threshold<=99;++threshold) {
        p.tun_writer_gso_busy=threshold;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    }
    p.tun_writer_gso_busy=100;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.tun_writer_gso_busy=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#endif
}
static void tun_writer_packet_path_accepts_queue_and_sender_combinations(void) {
    for (unsigned pair=0;pair<2;++pair) for (unsigned inline_mode=0;inline_mode<2;++inline_mode)
        for (unsigned reader=0;reader<2;++reader) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.udp_rx_reader=reader ? NC_UDP_RX_THREAD : NC_UDP_RX_INLINE;
        p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;
        p.tun_writers=pair ? 2 : 1;p.tun_writer_resume=8;
        p.tun_writer_overflow=inline_mode ? NC_TUN_OVERFLOW_INLINE : NC_TUN_OVERFLOW_WAIT;
        p.tun_writer_idle_inline=1500;if (pair) p.tun_spill_depth=16;
        p.udp_sender_mode=NC_UDP_SENDER_THREAD;p.udp_gso=true;p.udp_connect=true;p.udp_syscall_cheap=true;
        bool accepted=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        accepted=false;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        accepted=!pair;
#endif
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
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
static void threaded_tun_writer_accepts_reader_without_flow_or_compiled_diagnostic(void) {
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
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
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
            bool valid=(writer<=NC_TUN_WRITER_THREAD || !reader) &&
                (!extra || ((!budgets[b] || budgets[b]==8) && !reader && (writer>=2 && writer<=4)));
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
        NC_ASSERT(nc_netplan_validate(&s,&p)==(mode==NC_TUN_WRITER_THREAD ? NC_OK : NC_INVALID));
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
                    bool valid=(writer<=NC_TUN_WRITER_THREAD || !reader) && (!connected || writer!=5) &&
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
static void cpu_affinity_pack_netplan_requires_auto_dependencies_and_accepts_workers(void) {
    for (unsigned automatic=0;automatic<2;++automatic)
        for (unsigned connected=0;connected<2;++connected)
            for (unsigned reader=0;reader<2;++reader)
                for (unsigned writer=0;writer<=5;++writer) {
                    nc_settings s;nc_netplan p;defaults(&s,&p);
                    p.cpu_affinity_pack=true;p.cpu_affinity_auto=automatic;p.udp_connect=connected;
                    p.udp_rx_reader=(nc_udp_rx_reader)reader;p.tun_writer_mode=(nc_tun_writer_mode)writer;
                    bool valid=automatic && connected && !reader && writer!=NC_TUN_WRITER_UDP_PACKET8;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
                    valid=valid && !writer;
#endif
                    NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
                }
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(!p.cpu_affinity_pack);
    p.cpu_affinity_pack=true;p.cpu_affinity_auto=true;p.udp_connect=true;
    p.cpu_affinity_owner_only=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity_owner_only=false;p.cpu_affinity_others_excl=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity_others_excl=false;p.cpu_affinity=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_affinity=false;p.cpu_writer_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_writer_set=false;p.cpu_writer2_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_writer2_set=false;p.cpu_sender_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.cpu_sender_set=false;p.cpu_rx_set=true;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    p.cpu_rx_set=false;p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.udp_sender_mode=NC_UDP_SENDER_THREAD;
    p.udp_syscall_cheap=true;p.udp_sender_inline=8;
    p.nice_owner_set=p.nice_writer_set=p.nice_sender_set=true;
    p.nice_owner=p.nice_writer=p.nice_sender=5;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
    p.tun_writers=2;p.nice_writer2_set=true;p.nice_writer2=5;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
#endif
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
                bool valid=(!writer || ((!reader || writer==NC_TUN_WRITER_THREAD) && !audit)) &&
                    (!sender || (!audit && writer!=5)) && (!gso || sender);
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
static void udp_sender_inline_netplan_bounds_and_dependencies(void) {
    for (unsigned count=0;count<=9;++count) for (unsigned mask=0;mask<8;++mask) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.udp_sender_inline=count;
        p.udp_sender_mode=(mask&1) ? NC_UDP_SENDER_THREAD : NC_UDP_SENDER_INLINE;
        p.udp_connect=(mask&2)!=0;p.udp_syscall_cheap=(mask&4)!=0;
        bool valid=count<=8 && (!count || mask==7) && (!(mask&4) || (mask&2));
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        valid=valid && !(mask&1);
#endif
        NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
    }
    nc_settings s;nc_netplan p;defaults(&s,&p);
    p.udp_sender_mode=NC_UDP_SENDER_THREAD;p.udp_connect=true;p.udp_syscall_cheap=true;
    p.udp_sender_inline=UINT_MAX;NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void cheap_rx_netplan_accepts_thread_and_retains_layout_connect_and_ring_gates(void) {
    for (unsigned reader=0;reader<2;++reader) for (unsigned connected=0;connected<2;++connected)
        for (unsigned layout=0;layout<2;++layout) for (unsigned audit=0;audit<2;++audit)
            for (unsigned ring=0;ring<2;++ring) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.udp_syscall_cheap=true;p.udp_rx_reader=(nc_udp_rx_reader)reader;
        p.udp_connect=connected;p.udp_rx_layout=(nc_udp_rx_layout)layout;
        p.udp_rx_ring_frames=ring ? 256 : 0;
        if (audit)p.udp_flow_audit_source=(nc_endpoint){{10,22,33,44},5060};
        bool accepted=connected && !layout && !audit && (!ring || !reader);
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
    }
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
static void tun_writer_idle_inline_netplan_bounds_and_dependencies(void) {
    const unsigned maxima[]={0,1,512,1500,1501,UINT_MAX};
    for (unsigned count=0;count<=2;++count) for (unsigned mode=0;mode<=5;++mode)
        for (unsigned offload=0;offload<2;++offload)
        for (unsigned value=0;value<sizeof maxima/sizeof maxima[0];++value) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.tun_writer_mode=(nc_tun_writer_mode)mode;p.tun_writers=count;p.tun_offload_tcp=offload;
        nc_status baseline=nc_netplan_validate(&s,&p);
        p.tun_writer_idle_inline=maxima[value];
        bool accepted=baseline==NC_OK && maxima[value]<=1500 &&
            (!maxima[value] || (mode==NC_TUN_WRITER_THREAD && !offload));
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
    }
    for (unsigned overflow=0;overflow<2;++overflow) for (unsigned spill=0;spill<2;++spill) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writers=2;
        p.tun_writer_overflow=overflow ? NC_TUN_OVERFLOW_INLINE : NC_TUN_OVERFLOW_WAIT;
        p.tun_spill_depth=spill ? 16 : 0;
        nc_status baseline=nc_netplan_validate(&s,&p);
        p.tun_writer_idle_inline=1500;
        NC_ASSERT(nc_netplan_validate(&s,&p)==baseline);
    }
}
static void tun_writer_idle_inline_proto_netplan_defaults_bounds_and_dependencies(void) {
    _Static_assert(NC_TUN_IDLE_INLINE_ANY==0,"zero plans retain idle inline for any IP protocol");
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(p.tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY &&
        nc_netplan_validate(&s,&p)==NC_OK);
    const nc_tun_idle_inline_proto invalid[]={(nc_tun_idle_inline_proto)-1,
        (nc_tun_idle_inline_proto)2,(nc_tun_idle_inline_proto)UINT_MAX};
    for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        defaults(&s,&p);p.tun_writer_idle_inline_proto=invalid[i];
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
    const unsigned limits[]={0,1,1500};
    for (unsigned writers=1;writers<=2;++writers)
        for (unsigned value=0;value<sizeof limits/sizeof limits[0];++value) {
        defaults(&s,&p);p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writers=writers;
        p.tun_writer_idle_inline=limits[value];
        nc_status baseline=nc_netplan_validate(&s,&p);
        p.tun_writer_idle_inline_proto=NC_TUN_IDLE_INLINE_UDP;
        NC_ASSERT(nc_netplan_validate(&s,&p)==(limits[value] ? baseline : NC_INVALID));
        p.tun_writer_idle_inline_proto=NC_TUN_IDLE_INLINE_ANY;
        NC_ASSERT(nc_netplan_validate(&s,&p)==baseline);
    }
    defaults(&s,&p);p.tun_writer_idle_inline_proto=NC_TUN_IDLE_INLINE_UDP;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
static void tun_overflow_netplan_requires_plain_thread_and_bounded_mode(void) {
    _Static_assert(NC_TUN_OVERFLOW_WAIT==0,"zero-initialized plans keep waiting for queue space");
    for (unsigned count=0;count<=2;++count) for (unsigned mode=0;mode<=5;++mode)
        for (unsigned offload=0;offload<2;++offload) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.tun_writer_mode=(nc_tun_writer_mode)mode;p.tun_writers=count;p.tun_offload_tcp=offload;
        nc_status baseline=nc_netplan_validate(&s,&p);
        p.tun_writer_overflow=NC_TUN_OVERFLOW_INLINE;
        bool accepted=baseline==NC_OK && mode==NC_TUN_WRITER_THREAD && !offload;
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
    }
    const nc_tun_writer_overflow bad[]={(nc_tun_writer_overflow)-1,(nc_tun_writer_overflow)2,
        (nc_tun_writer_overflow)UINT_MAX};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        nc_settings s;nc_netplan p;defaults(&s,&p);p.tun_writer_mode=NC_TUN_WRITER_THREAD;
        p.tun_writer_overflow=bad[i];NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
}
static void tun_spill_depth_netplan_requires_two_writers_and_bounded_depth(void) {
    const unsigned depths[]={0,1,8,16,32,63,64,UINT_MAX};
    for (unsigned count=0;count<=2;++count) for (unsigned mode=0;mode<=5;++mode)
        for (unsigned i=0;i<sizeof depths/sizeof depths[0];++i) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        p.tun_writer_mode=(nc_tun_writer_mode)mode;p.tun_writers=count;
        nc_status baseline=nc_netplan_validate(&s,&p);
        p.tun_spill_depth=depths[i];
        bool accepted=baseline==NC_OK && (!depths[i] || (count==2 && depths[i]<=63));
        NC_ASSERT(nc_netplan_validate(&s,&p)==(accepted ? NC_OK : NC_INVALID));
    }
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
static void thread_nice_netplan_signed_bounds_for_every_active_role(void) {
    const int values[]={-10,-5,-1,0,19,-11,-20,20,INT_MIN,INT_MAX};
#if defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG) || defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    const unsigned roles=1;
#else
    const unsigned roles=4;
#endif
    for (unsigned role=0;role<roles;++role) for (unsigned i=0;i<sizeof values/sizeof values[0];++i) {
        nc_settings s;nc_netplan p;defaults(&s,&p);
        if (role==0) {p.nice_owner_set=true;p.nice_owner=values[i];}
        if (role==1) {
            p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.nice_writer_set=true;p.nice_writer=values[i];
        }
        if (role==2) {
            p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writers=2;
            p.nice_writer2_set=true;p.nice_writer2=values[i];
        }
        if (role==3) {p.udp_sender_mode=NC_UDP_SENDER_THREAD;p.nice_sender_set=true;p.nice_sender=values[i];}
        NC_ASSERT(nc_netplan_validate(&s,&p)==(i<5 ? NC_OK : NC_INVALID));
    }
}
static void thread_sched_netplan_requires_workers_and_excludes_same_role_nice(void) {
    nc_settings s;nc_netplan p;defaults(&s,&p);
    NC_ASSERT(!p.sched_writer_idle && !p.sched_writer2_idle && !p.sched_sender_idle && !p.sched_rx_idle);
    for (unsigned role=0;role<4;++role) {
        defaults(&s,&p);
        bool *selected[]={&p.sched_writer_idle,&p.sched_writer2_idle,&p.sched_sender_idle,&p.sched_rx_idle};
        *selected[role]=true;
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
        if (role<2) p.tun_writer_mode=NC_TUN_WRITER_THREAD;
        if (role==1) {
            NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
            p.tun_writers=2;
        }
        if (role==2) p.udp_sender_mode=NC_UDP_SENDER_THREAD;
        if (role==3) p.udp_rx_reader=NC_UDP_RX_THREAD;
        bool valid=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        valid=role==3;
#elif defined(NC_PIPELINE_PROFILE) || defined(NC_MATCHED_WINDOW_DIAG)
        valid=role!=1;
#endif
        NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
        /* The owner's priority belongs to another thread and is independent. */
        p.nice_owner_set=true;p.nice_owner=-5;
        NC_ASSERT(nc_netplan_validate(&s,&p)==(valid ? NC_OK : NC_INVALID));
        if (role==0) p.nice_writer_set=true;
        if (role==1) p.nice_writer2_set=true;
        if (role==2) p.nice_sender_set=true;
        if (role!=3) NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    }
    for (unsigned mode=1;mode<=5;++mode) {
        defaults(&s,&p);p.tun_writer_mode=(nc_tun_writer_mode)mode;p.sched_writer_idle=true;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
#else
        NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
#endif
    }
}
static void antiblock_netplan_bounds_port_range_and_fallback_identity(void) {
    nc_settings s,f1,f2; nc_netplan p;
    defaults(&s,&p);
    /* DNS hostname allows unresolved 0.0.0.0 in offline netplan_validate,
     * while empty host + 0.0.0.0 is rejected. */
    memset(s.endpoint.ipv4,0,4);
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    strcpy(s.endpoint_host,"vpn.example.invalid");
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);

    /* Port rotation bounds and port-range requirement. */
    defaults(&s,&p);
    p.port_rotate_interval_s=30;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID); /* no port range */
    s.endpoint_ports=(nc_range){51820,51820};
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID); /* singleton range */
    s.endpoint_ports=(nc_range){51820,51900};
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.port_rotate_interval_s=29; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.port_rotate_interval_s=86400; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.port_rotate_interval_s=86401; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.port_rotate_interval_s=0; p.port_rotate_mb=1;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.port_rotate_mb=1048576; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    p.port_rotate_mb=1048577; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.port_rotate_mb=0; p.port_rotate_soft=true;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.port_rotate_mb=10; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);

    /* Fallback profile count, timeout bounds, identity match, route exclusion. */
    defaults(&s,&p); f1=s; f2=s;
    f1.endpoint=(nc_endpoint){{198,51,100,1},443}; f1.s[0]=20;
    f2.endpoint=(nc_endpoint){{198,51,100,2},8443}; f2.endpoint_ports=(nc_range){8440,8450};
    p.fallback_profiles[0]=&s; p.fallback_profiles[1]=&f1; p.fallback_profiles[2]=&f2;
    p.fallback_count=1; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.fallback_count=NC_FALLBACK_MAX+1; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.fallback_count=3; p.fallback_after_s=4; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.fallback_after_s=601; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    p.fallback_after_s=30; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    /* Port rotation allowed when a fallback profile carries the port range. */
    p.port_rotate_interval_s=60; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    /* Reject fallback identity mismatch and tun_route collision. */
    f1.mtu=s.mtu+16; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    f1.mtu=s.mtu; f1.sk[0]^=1; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    f1.sk[0]^=1; memcpy(f1.endpoint.ipv4,p.tun_routes[0].addr,4);
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
    f1.endpoint.ipv4[0]=198; f1.endpoint.ipv4[1]=51; f1.endpoint.ipv4[2]=100; f1.endpoint.ipv4[3]=1;
    NC_ASSERT(nc_netplan_validate(&s,&p)==NC_OK);
    /* Reject fallback_after without fallback_count. */
    defaults(&s,&p); p.fallback_after_s=30; NC_ASSERT(nc_netplan_validate(&s,&p)==NC_INVALID);
}
const nc_test_case nc_netplan_tests[]={
    {"netplan","antiblock_netplan_bounds_port_range_and_fallback_identity",antiblock_netplan_bounds_port_range_and_fallback_identity},
    {"netplan","tun_writer_path_netplan_defaults_bounds_and_dependencies",tun_writer_path_netplan_defaults_bounds_and_dependencies},
    {"netplan","tun_writer_gso_options_netplan_bounds_and_dependencies",tun_writer_gso_options_netplan_bounds_and_dependencies},
    {"netplan","tun_writer_packet_path_accepts_queue_and_sender_combinations",tun_writer_packet_path_accepts_queue_and_sender_combinations},
    {"netplan","tun_overflow_netplan_requires_plain_thread_and_bounded_mode",tun_overflow_netplan_requires_plain_thread_and_bounded_mode},
    {"netplan","tun_spill_depth_netplan_requires_two_writers_and_bounded_depth",tun_spill_depth_netplan_requires_two_writers_and_bounded_depth},
    {"netplan","tun_writer_idle_inline_netplan_bounds_and_dependencies",tun_writer_idle_inline_netplan_bounds_and_dependencies},
    {"netplan","tun_writer_idle_inline_proto_netplan_defaults_bounds_and_dependencies",tun_writer_idle_inline_proto_netplan_defaults_bounds_and_dependencies},
    {"netplan","cpu_affinity_pack_netplan_requires_auto_dependencies_and_accepts_workers",cpu_affinity_pack_netplan_requires_auto_dependencies_and_accepts_workers},
    {"netplan","thread_nice_netplan_signed_bounds_for_every_active_role",thread_nice_netplan_signed_bounds_for_every_active_role},
    {"netplan","thread_sched_netplan_requires_workers_and_excludes_same_role_nice",thread_sched_netplan_requires_workers_and_excludes_same_role_nice},
    {"netplan","tun_writers_netplan_defaults_and_pair_compatibility",tun_writers_netplan_defaults_and_pair_compatibility},
    {"netplan","writer2_affinity_netplan_requires_pair_and_explicit_manual_cpu",writer2_affinity_netplan_requires_pair_and_explicit_manual_cpu},
    {"netplan","udp_sender_netplan_bounds_modes_and_rejects_incompatible_paths",udp_sender_netplan_bounds_modes_and_rejects_incompatible_paths},
    {"netplan","udp_sender_inline_netplan_bounds_and_dependencies",udp_sender_inline_netplan_bounds_and_dependencies},
    {"netplan","cheap_rx_netplan_accepts_thread_and_retains_layout_connect_and_ring_gates",cheap_rx_netplan_accepts_thread_and_retains_layout_connect_and_ring_gates},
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
    {"netplan","threaded_tun_writer_accepts_reader_without_flow_or_compiled_diagnostic",threaded_tun_writer_accepts_reader_without_flow_or_compiled_diagnostic},
    {"netplan","rejects_self_tunnel_default",test_netplan_rejects_self_tunnel_default},
    {"netplan","host_routes_only_and_endpoint_excluded",host_routes_only_and_endpoint_excluded},
    {"netplan","ipv6_requires_own_gateway_and_host_route",ipv6_requires_own_gateway_and_host_route},
};
const size_t nc_netplan_test_count=sizeof nc_netplan_tests/sizeof nc_netplan_tests[0];
