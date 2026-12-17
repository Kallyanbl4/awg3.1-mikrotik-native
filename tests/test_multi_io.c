#include <dirent.h>
#include "support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>

static void group(nc_settings s[4],const nc_settings *members[4],nc_netplan *p,size_t count) {
    *p=(nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}}};
    for (size_t i=0;i<count;++i) {
        nc_test_settings(&s[i]);s[i].sk[1]=(uint8_t)(i+1);
        s[i].addresses[0].addr[3]=(uint8_t)(3+i);
        members[i]=&s[i];
    }
}
static bool same_route(const nc_test_call *a,const nc_test_call *b) {
    return !memcmp(&a->route,&b->route,sizeof a->route) &&
        !memcmp(&a->gateway,&b->gateway,sizeof a->gateway) && a->oif==b->oif;
}
static void independent_sockets_and_shared_routes(void) {
    nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    group(s,members,&p,4);p.udp_connect=true;
    for (size_t i=0;i<4;++i) {s[i].listen_port=(uint16_t)(52000+i);s[i].endpoint.port=(uint16_t)(53000+i);}
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,4,&p,&io)==NC_OK && io);
    NC_ASSERT(io->tunnel_count==4 && io->extra_tunnels && io->multi_pending_ip);
    NC_ASSERT(nc_linux_tunnel_at(io,0)==&io->tunnel && io->owned_count==5);
    for (size_t i=0;i<4;++i) {
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,i);unsigned df=0,connected=0,buffer=0;
        NC_ASSERT(t->udp>=0 && t->bound_port==s[i].listen_port && io->tunnel_settings[i]==&s[i]);
        NC_ASSERT(t->generation_start==t->generation && !t->generation &&
            !t->rebind_attempts && !t->rebind_successes);
        for (size_t j=0;j<i;++j) NC_ASSERT(t->udp!=nc_linux_tunnel_at(io,j)->udp);
        for (size_t j=0;j<nc_test_journal_count;++j) {
            const nc_test_call *r=&nc_test_journal[j];if(r->fd!=t->udp)continue;
            if (!strcmp(r->name,"setsockopt") && r->flags==IPPROTO_IP && r->arg==IP_MTU_DISCOVER) {
                NC_ASSERT(r->oif==IP_PMTUDISC_DONT);++df;
            }
            if (!strcmp(r->name,"setsockopt") && r->arg==SO_RCVBUF) ++buffer;
            if (!strcmp(r->name,"connect")) {
                NC_ASSERT(!memcmp(&r->endpoint,&s[i].endpoint,sizeof r->endpoint));++connected;
            }
        }
        NC_ASSERT(df==1 && connected==1 && buffer==1);
    }
    size_t adds[5],added=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"netlink") && r->arg==RTM_NEWROUTE) {
            NC_ASSERT(added<5 && (r->flags&(NLM_F_EXCL|NLM_F_CREATE))==(NLM_F_EXCL|NLM_F_CREATE));
            adds[added++]=i;
        }
    }
    NC_ASSERT(added==5);nc_linux_close(io);size_t removed=0;
    for (size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"netlink") && r->arg==RTM_DELROUTE) {
            NC_ASSERT(removed<added && same_route(r,&nc_test_journal[adds[added-1-removed]]));++removed;
        }
    }
    NC_ASSERT(removed==added && !nc_test_open_fds());
}
static void route_union_supports_distinct_families_and_policies(void) {
    nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    group(s,members,&p,2);
    s[1].addresses[0]=(nc_cidr){6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4},128};
    s[1].allowed[0]=(nc_cidr){6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},128};
    p.router_gateway6=(nc_ipaddr){6,{0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
    p.tun_routes[1]=s[1].allowed[0];p.route_count=2;
    NC_ASSERT(nc_netplan_validate(&s[0],&p)==NC_INVALID && nc_netplan_validate(&s[1],&p)==NC_INVALID);
    NC_ASSERT(nc_netplan_validate_group(members,2,&p)==NC_OK && !nc_test_journal_count);
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_OK && io->owned_count==4);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
static void route_capacity_rejected_before_io(void) {
    nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    group(s,members,&p,4);
    for (size_t i=0;i<4;++i) {
        s[i].allowed[0]=(nc_cidr){4,{0},0};s[i].address_count=8;
        for(size_t j=0;j<8;++j)s[i].addresses[j]=(nc_cidr){4,{10,11,(uint8_t)i,(uint8_t)(j+1)},32};
    }
    p.route_count=41;
    for(size_t i=0;i<p.route_count;++i)p.tun_routes[i]=(nc_cidr){4,{10,12,0,(uint8_t)(i+1)},32};
    nc_linux *io=(void *)1;
    NC_ASSERT(nc_linux_open_group(members,4,&p,&io)==NC_INVALID && !io && !nc_test_journal_count);
    p.route_count=40;NC_ASSERT(nc_netplan_validate_group(members,4,&p)==NC_OK);
}
static void each_route_failure_rolls_back_only_confirmed_routes(void) {
    for (unsigned failed=1;failed<=3;++failed) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        group(s,members,&p,2);nc_test_ack_at(2,failed+2);nc_linux *io=(void *)1;
        NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
        size_t adds[3],added=0,removed=0;
        for(size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];if(strcmp(r->name,"netlink"))continue;
            if(r->arg==RTM_NEWROUTE) {NC_ASSERT(added<3);adds[added++]=i;}
            if(r->arg==RTM_DELROUTE) {
                NC_ASSERT(removed+1<added && same_route(r,&nc_test_journal[adds[added-2-removed]]));++removed;
            }
        }
        NC_ASSERT(added==failed && removed+1==added);
    }
}
static unsigned group_fd_count(void) {
    DIR *directory=opendir("/proc/self/fd");NC_ASSERT(directory);
    unsigned count=0;
    while (readdir(directory)) ++count;
    NC_ASSERT(!closedir(directory));
    return count;
}
static void pool_ring_allocation_failure_unwinds_group(void) {
    nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    group(s,members,&p,4);p.rx_decrypt_workers=2;p.tx_encrypt_workers=2;
    /* Two allocations per ring pair, RX and TX, for all four members.
     * Pool eventfds are real: the network syscall journal cannot see them. */
    for (unsigned nth=1;nth<=16;++nth) {
        nc_test_linux_reset();
        unsigned before=group_fd_count();
        nc_test_syscall_fail("pool_ring",ENOMEM,nth);
        nc_linux *io=NULL;
        NC_ASSERT(nc_linux_open_group(members,4,&p,&io)==NC_SYS && !io);
        NC_ASSERT(!nc_test_calls("socket") && !nc_test_open_fds() && group_fd_count()==before);
    }
    nc_test_linux_reset();
}
static void last_socket_failure_precedes_network_publication(void) {
    const char *operations[]={"socket","setsockopt","bind","connect","getsockname"};
    const unsigned calls[]={4,10,4,4,4};
    for(size_t i=0;i<sizeof calls/sizeof calls[0];++i) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        group(s,members,&p,4);p.udp_connect=true;
        nc_test_syscall_fail(operations[i],EIO,calls[i]);nc_linux *io=(void *)1;
        NC_ASSERT(nc_linux_open_group(members,4,&p,&io)==NC_SYS && !io && !nc_test_open_fds());
        NC_ASSERT(!nc_test_calls("open-tun") && !nc_test_calls("netlink"));
    }
}
static void single_member_keeps_embedded_storage_only(void) {
    nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    group(s,members,&p,1);nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open_group(members,1,&p,&io)==NC_OK && io->tunnel_count==1);
    NC_ASSERT(!io->extra_tunnels && !io->multi_pending_ip && nc_linux_tunnel_at(io,0)==&io->tunnel);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
static void reorder_storage_exists_only_when_enabled_and_is_per_tunnel(void) {
    for(unsigned enabled=0;enabled<2;++enabled) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        group(s,members,&p,4);p.rx_reorder=enabled ? NC_RX_REORDER_SERVICE : NC_RX_REORDER_OFF;
        p.rx_reorder_depth=enabled ? 8 : 0;p.rx_reorder_distance=enabled ? 4 : 0;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,4,&p,&io)==NC_OK);
        for(size_t i=0;i<4;++i) {
            nc_linux_tunnel *t=nc_linux_tunnel_at(io,i);
            NC_ASSERT(t->rx_reorder_mode==p.rx_reorder && (t->rx_reorder!=NULL)==(enabled!=0));
            if(!enabled)continue;
            NC_ASSERT(t->rx_reorder->mode==NC_RX_REORDER_SERVICE && t->rx_reorder->depth==8 &&
                t->rx_reorder->distance==4 && !t->rx_reorder->started && !t->rx_reorder->count);
            for(size_t j=0;j<i;++j)NC_ASSERT(t->rx_reorder!=nc_linux_tunnel_at(io,j)->rx_reorder);
        }
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
static void packet_address_union_limit_precedes_all_io(void) {
    for(unsigned ipv6=0;ipv6<2;++ipv6) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        group(s,members,&p,4);p.tun_writer_mode=NC_TUN_WRITER_THREAD;
        p.tun_writer_path=NC_TUN_WRITER_PATH_PACKET;
        for(size_t i=0;i<4;++i) {
            s[i].address_count=2;s[i].addresses[1]=s[i].addresses[0];s[i].addresses[1].addr[2]=32;
        }
        if(ipv6) {
            p.router_gateway6=(nc_ipaddr){6,{0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
            s[3].addresses[1]=(nc_cidr){6,{0xfd,2,0,0,0,0,0,0,0,0,0,0,0,0,0,2},128};
        }
        NC_ASSERT(nc_netplan_validate_group(members,4,&p)==NC_OK && !nc_test_journal_count);
        s[0].address_count=3;s[0].addresses[2]=s[0].addresses[1];s[0].addresses[2].addr[2]=33;
        nc_linux *io=(void *)1;
        NC_ASSERT(nc_linux_open_group(members,4,&p,&io)==NC_INVALID && !io && !nc_test_journal_count);
        p.tun_writer_path=NC_TUN_WRITER_PATH_TUN;
        NC_ASSERT(nc_netplan_validate_group(members,4,&p)==NC_OK && !nc_test_journal_count);
    }
}
static void rebind_preserves_other_tunnel_and_group_admission(void) {
    for(unsigned threaded=0;threaded<2;++threaded) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        group(s,members,&p,2);p.tun_writer_mode=threaded ? NC_TUN_WRITER_THREAD : NC_TUN_WRITER_INLINE;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_OK);
        nc_linux_tunnel *a=nc_linux_tunnel_at(io,0),*b=nc_linux_tunnel_at(io,1);
        int old_a=a->udp,old_b=b->udp;uint64_t generation_b=b->generation;
        a->pending=true;a->pending_len=16;a->tun_pending_len=16;
        memset(a->tun_pending,0x31,16);
        b->pending=true;b->pending_len=24;b->tun_pending_len=24;
        b->tun_pending_target=NC_TUN_PENDING_INLINE;memset(b->tun_pending,0x42,24);
        memset(b->tx,0x64,24);
        uint8_t *held_b=io->multi_pending_ip+NC_LINUX_TUN_READ_MAX;
        io->multi_pending_len[1]=32;memset(held_b,0x53,32);
        NC_ASSERT(nc_udp_rebind(io,a)==NC_OK && a->udp!=old_a && a->generation==1 && !a->pending);
        NC_ASSERT(!a->generation_start && a->rebind_attempts==1 && a->rebind_successes==1 &&
            !b->generation_start && !b->rebind_attempts && !b->rebind_successes);
        NC_ASSERT(b->udp==old_b && b->generation==generation_b && b->pending &&
            b->pending_len==24 && b->tun_pending_len==24 && b->tun_pending_target==NC_TUN_PENDING_INLINE);
        for(size_t i=0;i<24;++i)NC_ASSERT(b->tun_pending[i]==0x42 && b->tx[i]==0x64);
        NC_ASSERT(io->multi_pending_len[1]==32 && !io->multi_pending_len[0]);
        for(size_t i=0;i<32;++i)NC_ASSERT(held_b[i]==0x53);
        if(!threaded)NC_ASSERT(!a->tun_pending_len);
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
static void rebind_failures_and_saturation_stay_local_to_the_tunnel(void) {
    nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    group(s,members,&p,2);nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_OK);
    nc_linux_tunnel *a=nc_linux_tunnel_at(io,0),*b=nc_linux_tunnel_at(io,1);
    int old_a=a->udp,old_b=b->udp;
    nc_test_syscall_fail("bind",EIO,1);
    NC_ASSERT(nc_udp_rebind(io,a)==NC_SYS && a->udp==old_a && !a->generation &&
        !a->generation_start && a->rebind_attempts==1 && !a->rebind_successes);
    nc_test_syscall_fail(NULL,0,0);
    NC_ASSERT(nc_udp_rebind(io,a)==NC_OK && a->udp!=old_a && a->generation==1 &&
        !a->generation_start && a->rebind_attempts==2 && a->rebind_successes==1);
    a->rebind_attempts=a->rebind_successes=UINT64_MAX;
    NC_ASSERT(nc_udp_rebind(io,a)==NC_OK && a->generation==2 && !a->generation_start &&
        a->rebind_attempts==UINT64_MAX && a->rebind_successes==UINT64_MAX);
    a->generation=UINT64_MAX;
    size_t calls=nc_test_journal_count;
    NC_ASSERT(nc_udp_rebind(io,a)==NC_SYS && errno==EOVERFLOW &&
        nc_test_journal_count==calls && a->generation==UINT64_MAX && !a->generation_start &&
        a->rebind_attempts==UINT64_MAX && a->rebind_successes==UINT64_MAX);
    NC_ASSERT(b->udp==old_b && !b->generation_start && !b->generation &&
        !b->rebind_attempts && !b->rebind_successes);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
static void bounded_refill_and_prefilled_borrow_never_hide_more_io(void) {
    for(unsigned cheap=0;cheap<2;++cheap) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        group(s,members,&p,2);p.udp_connect=p.udp_syscall_cheap=cheap!=0;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_OK);
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,1);const uint8_t wire[]={1,2,3,4};
        nc_test_rx_continuous((nc_span){wire,sizeof wire},s[1].endpoint,0);
        nc_udp_refill_group(io,t);
        NC_ASSERT(t->udp_rx_calls==(cheap ? NC_LINUX_RX_BATCH : 1) &&
            t->udp_rx.count==NC_LINUX_RX_BATCH && t->udp_rx_messages==NC_LINUX_RX_BATCH);
        for(size_t i=0;i<NC_LINUX_RX_BATCH;++i) {
            nc_span packet={0};nc_endpoint from={0};nc_udp_lease lease={0};
            NC_ASSERT(nc_udp_borrow_prefilled(io,t,&packet,&from,&lease)==NC_OK && packet.len==sizeof wire &&
                !memcmp(packet.data,wire,sizeof wire) && nc_udp_release(t,&lease)==NC_OK);
        }
        for(unsigned i=0;i<2;++i) {
            nc_span packet={0};nc_endpoint from={0};nc_udp_lease lease={0};
            NC_ASSERT(nc_udp_borrow_prefilled(io,t,&packet,&from,&lease)==NC_AGAIN);
        }
        NC_ASSERT(t->udp_rx_calls==(cheap ? NC_LINUX_RX_BATCH : 1));
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
    }
}
static void egress_group(nc_settings s[4],const nc_settings *members[4],nc_netplan *p,size_t count) {
    group(s,members,p,count);
    p->router_egress_source_count=count;
    for(size_t i=0;i<count;++i) {
        s[i].allowed[0]=(nc_cidr){.family=4};
        p->router_egress_sources[i]=s[i].addresses[0];
    }
    p->router_egress_source=p->router_egress_sources[0];
}
/* Observe the actual rule bytes; unlike N=1 neither the lookup nor the rule
 * guard may contain FRA_SRC. Return request ordinals for ACK injection. */
static size_t group_egress_events(unsigned events[6],unsigned requests[6],bool table_guard) {
    size_t count=0;unsigned request=0;
    for(size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];if(strcmp(r->name,"netlink"))continue;
        ++request;unsigned event=0;
        const struct nlmsghdr *h=(const void *)r->data;
        if(r->arg==RTM_NEWRULE || r->arg==RTM_DELRULE) {
            const struct fib_rule_hdr *m=NLMSG_DATA(h);bool lookup=m->action==FR_ACT_TO_TBL;
            NC_ASSERT(m->family==AF_INET && !m->src_len && !m->dst_len && !m->tos && !m->flags);
            NC_ASSERT(lookup ? m->table==240 : !table_guard && !m->table && m->action==FR_ACT_UNREACHABLE);
            int left=(int)(h->nlmsg_len-NLMSG_LENGTH(sizeof *m));unsigned attrs=0;
            for(const struct rtattr *a=(const void *)((const uint8_t *)m+NLMSG_ALIGN(sizeof *m));
                RTA_OK(a,left);a=RTA_NEXT(a,left)) {
                switch(a->rta_type) {
                case FRA_IIFNAME:
                    NC_ASSERT(RTA_PAYLOAD(a)==6 && !memcmp(RTA_DATA(a),"veth4",6));attrs|=1;break;
                case FRA_PRIORITY: {
                    uint32_t priority;NC_ASSERT(RTA_PAYLOAD(a)==sizeof priority);
                    memcpy(&priority,RTA_DATA(a),sizeof priority);
                    NC_ASSERT(priority==(lookup ? (table_guard ? 200u : 32764u) : 32765u));attrs|=2;break;
                }
                case FRA_PROTOCOL:
                    NC_ASSERT(RTA_PAYLOAD(a)==1 && *(const uint8_t *)RTA_DATA(a)==RTPROT_STATIC);attrs|=4;break;
                default: NC_ASSERT(false);
                }
            }
            NC_ASSERT(!left && attrs==7);
            event=r->arg==RTM_NEWRULE ? (lookup ? 3u : 1u) : (lookup ? 4u : 6u);
        } else if((r->arg==RTM_NEWROUTE || r->arg==RTM_DELROUTE) && !r->route.prefix) {
            const struct rtmsg *m=NLMSG_DATA(h);
            NC_ASSERT(m->rtm_family==AF_INET && m->rtm_table==240 && m->rtm_protocol==RTPROT_STATIC && !r->gateway.family);
            if(m->rtm_type==RTN_UNREACHABLE) {
                NC_ASSERT(table_guard && !r->oif && m->rtm_scope==RT_SCOPE_UNIVERSE);
                event=r->arg==RTM_NEWROUTE ? 1u : 6u;
            } else {
                NC_ASSERT(m->rtm_type==RTN_UNICAST && r->oif==7 && m->rtm_scope==RT_SCOPE_LINK);
                event=r->arg==RTM_NEWROUTE ? 2u : 5u;
            }
        }
        if(event) {
            NC_ASSERT(count<6);events[count]=event;requests[count++]=request;
            if(r->arg==RTM_NEWRULE || r->arg==RTM_NEWROUTE)
                NC_ASSERT((r->flags&(NLM_F_CREATE|NLM_F_EXCL))==(NLM_F_CREATE|NLM_F_EXCL));
        }
    }
    return count;
}
static void egress_group_owns_one_iif_lookup_guard_and_default(void) {
    for(size_t tunnels=2;tunnels<=4;tunnels+=2) for(unsigned table=0;table<2;++table) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        egress_group(s,members,&p,tunnels);
        if(table)nc_test_egress_rule_priorities(200,201,202);
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,tunnels,&p,&io)==NC_OK);
        NC_ASSERT(io->egress.guard_owned && io->egress.lookup_owned && io->egress.default_owned);
        int main=io->nl,egress=io->egress.nl;NC_ASSERT(main!=egress);
        nc_linux_close(io);unsigned events[6],requests[6];
        NC_ASSERT(group_egress_events(events,requests,table!=0)==6 &&
            !memcmp(events,(unsigned[]){1,2,3,4,5,6},sizeof events));
        for(size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *r=&nc_test_journal[i];if(strcmp(r->name,"netlink") || r->arg==RTM_GETLINK)continue;
            NC_ASSERT(r->fd==((r->arg==RTM_NEWLINK || r->route.prefix ||
                (r->arg==RTM_GETROUTE && !(r->flags&NLM_F_DUMP))) ? main : egress));
        }
        NC_ASSERT(!nc_test_open_fds());
    }
}
static void egress_group_keeps_explicit_ipv6_routes_with_ipv4_policy(void) {
    nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
    egress_group(s,members,&p,2);
    p.router_gateway6=(nc_ipaddr){6,{0xfd,1,0,0x32,0,0,0,0,0,0,0,0,0,0,0,1}};
    p.tun_routes[1]=(nc_cidr){6,{0xfd,0,0,0x31,0,0,0,0,0,0,0,0,0,0,0,1},128};p.route_count=2;
    for(size_t i=0;i<2;++i) {
        s[i].addresses[1]=(nc_cidr){6,{0xfd,0,0,0x31,0,0,0,0,0,0,0,0,0,0,0,(uint8_t)(3+i)},128};
        s[i].address_count=2;s[i].allowed[1]=(nc_cidr){.family=6};s[i].allowed_count=2;
    }
    NC_ASSERT(p.router_egress_source_count==2 && nc_netplan_validate_group(members,2,&p)==NC_OK);
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_OK && io->owned_count==6);
    size_t added=0,ipv6=0,adds[6];
    for(size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if(strcmp(r->name,"netlink") || r->arg!=RTM_NEWROUTE || !r->route.prefix)continue;
        NC_ASSERT(added<6);adds[added++]=i;
        if(r->route.family!=6)continue;
        const struct nlmsghdr *h=(const void *)r->data;const struct rtmsg *m=NLMSG_DATA(h);
        NC_ASSERT(m->rtm_family==AF_INET6 && m->rtm_table==RT_TABLE_MAIN && r->route.prefix==128);
        if(r->route.addr[15]==1) {
            NC_ASSERT(!memcmp(&r->route,&p.tun_routes[1],sizeof r->route) && !r->gateway.family && r->oif==7);
        } else {
            NC_ASSERT(r->route.addr[15]==3 || r->route.addr[15]==4);
            const nc_cidr *address=&s[r->route.addr[15]-3].addresses[1];
            NC_ASSERT(!memcmp(&r->route,address,sizeof r->route) &&
                !memcmp(&r->gateway,&p.router_gateway6,sizeof r->gateway) && r->oif==3);
        }
        ++ipv6;
    }
    NC_ASSERT(added==6 && ipv6==3);nc_linux_close(io);
    unsigned events[6],requests[6];
    NC_ASSERT(group_egress_events(events,requests,false)==6 &&
        !memcmp(events,(unsigned[]){1,2,3,4,5,6},sizeof events));
    size_t removed=0;
    for(size_t i=0;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if(strcmp(r->name,"netlink") || r->arg!=RTM_DELROUTE || !r->route.prefix)continue;
        NC_ASSERT(removed<added && same_route(r,&nc_test_journal[adds[added-1-removed]]));++removed;
    }
    NC_ASSERT(removed==added && !nc_test_open_fds());
}
static void egress_group_rejects_incomplete_duplicate_and_extra_sources_before_io(void) {
    for(unsigned fault=0;fault<7;++fault) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        egress_group(s,members,&p,2);
        s[0].addresses[1]=(nc_cidr){4,{10,10,31,8},32};s[0].address_count=2;
        p.router_egress_sources[2]=s[0].addresses[1];p.router_egress_source_count=3;
        NC_ASSERT(nc_netplan_validate_group(members,2,&p)==NC_OK);
        if(fault==0)--p.router_egress_source_count;
        if(fault==1)p.router_egress_sources[2]=p.router_egress_sources[1];
        if(fault==2)++p.router_egress_sources[2].addr[3];
        if(fault==3)p.router_egress_sources[2].prefix=24;
        if(fault==4)p.router_egress_sources[2].family=6;
        if(fault==5)p.router_egress_source_count=33;
        if(fault==6)s[1].allowed[0]=(nc_cidr){4,{10,10,31,1},32};
        nc_linux *io=(void *)1;
        NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_INVALID && !io && !nc_test_journal_count);
    }
}
static void egress_group_rolls_back_and_retains_guard_on_uncertain_lookup(void) {
    for(unsigned table=0;table<2;++table) {
        nc_test_linux_reset();nc_settings s[4];const nc_settings *members[4];nc_netplan p;
        egress_group(s,members,&p,2);if(table)nc_test_egress_rule_priorities(200,201,202);
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==NC_OK);nc_linux_close(io);
        unsigned baseline[6],requests[6];NC_ASSERT(group_egress_events(baseline,requests,table!=0)==6);
        for(unsigned fault=0;fault<5;++fault) {
            nc_test_linux_reset();egress_group(s,members,&p,2);
            if(table)nc_test_egress_rule_priorities(200,201,202);
            unsigned target=fault<3 ? fault : fault==3 ? 2 : 3;
            if (fault==3) nc_test_lose_create_ack(requests[target],EINTR,NC_TEST_NL_DUMP_INTERRUPTED);
            else nc_test_ack_at(fault<3 ? 2 : 1,requests[target]);
            io=NULL;
            NC_ASSERT(nc_linux_open_group(members,2,&p,&io)==(fault==4 ? NC_OK : NC_SYS));
            nc_linux_close(io);unsigned events[6],actual_requests[6];
            const unsigned expected[][5]={{1},{1,2,6},{1,2,3,5,6},{1,2,3,5},{1,2,3,4,5}};
            const size_t lengths[]={1,3,5,4,5};
            NC_ASSERT(group_egress_events(events,actual_requests,table!=0)==lengths[fault] &&
                !memcmp(events,expected[fault],lengths[fault]*sizeof events[0]));
            NC_ASSERT(!nc_test_open_fds());
        }
    }
}
static void egress_create_ack_readback(bool neighbor) {
    for (size_t count=1;count<=2;++count) for (unsigned table=0;table<=!neighbor;++table) {
        nc_test_linux_reset(); nc_settings s[4]; const nc_settings *members[4]; nc_netplan p;
        egress_group(s,members,&p,count);
        if (table) nc_test_egress_rule_priorities(200,201,202);
        nc_linux *io=NULL; NC_ASSERT(nc_linux_open_group(members,count,&p,&io)==NC_OK);
        unsigned adds[6]; size_t added=0; unsigned request=0;
        for (size_t i=0;i<nc_test_journal_count;++i) {
            const nc_test_call *c=&nc_test_journal[i];
            if (strcmp(c->name,"netlink")) continue;
            ++request;
            if (c->arg==RTM_NEWROUTE || c->arg==RTM_NEWRULE) {
                NC_ASSERT(added<sizeof adds/sizeof adds[0]); adds[added++]=request;
            }
        }
        NC_ASSERT(added==count+4); nc_linux_close(io);

        for (size_t target=0;target<added;++target) {
            if (neighbor && target!=0 && target!=count+1) continue;
            nc_test_linux_reset();
            if (table) nc_test_egress_rule_priorities(200,201,202);
            nc_test_lose_create_ack(adds[target],target%2 ? EINTR : ENOBUFS,
                neighbor ? NC_TEST_NL_NEIGHBOR : NC_TEST_NL_EXACT);
            NC_ASSERT(nc_linux_open_group(members,count,&p,&io)==NC_SYS && !io);
            NC_ASSERT(nc_test_nl_create_present()==neighbor && !nc_test_open_fds());

            const nc_test_call *create=NULL; bool probed=false,deleted=false; request=0;
            for (size_t i=0;i<nc_test_journal_count;++i) {
                const nc_test_call *c=&nc_test_journal[i];
                if (strcmp(c->name,"netlink")) continue;
                if (++request==adds[target]) create=c;
                if (!create || c==create) continue;
                bool rule=create->arg==RTM_NEWRULE;
                if (c->arg==(rule ? RTM_GETRULE : RTM_GETROUTE) && (c->flags&NLM_F_DUMP)==NLM_F_DUMP) {
                    NC_ASSERT(c->fd!=create->fd); probed=true;
                }
                if (c->arg==(rule ? RTM_DELRULE : RTM_DELROUTE) && c->len==create->len &&
                    !memcmp(c->data+NLMSG_HDRLEN,create->data+NLMSG_HDRLEN,c->len-NLMSG_HDRLEN)) {
                    NC_ASSERT(probed); deleted=true;
                }
            }
            NC_ASSERT(create && probed && deleted!=neighbor);
        }
    }
}
static void egress_lost_create_ack_rolls_back_exact_objects(void) { egress_create_ack_readback(false); }
static void egress_lost_create_ack_leaves_other_selectors(void) { egress_create_ack_readback(true); }
const nc_test_case nc_multi_io_tests[]={
    {"multi_io","packet_address_union_limit_precedes_all_io",packet_address_union_limit_precedes_all_io},
    {"multi_io","reorder_storage_exists_only_when_enabled_and_is_per_tunnel",reorder_storage_exists_only_when_enabled_and_is_per_tunnel},
    {"multi_io","independent_sockets_and_shared_routes",independent_sockets_and_shared_routes},
    {"multi_io","route_union_supports_distinct_families_and_policies",route_union_supports_distinct_families_and_policies},
    {"multi_io","route_capacity_rejected_before_io",route_capacity_rejected_before_io},
    {"multi_io","each_route_failure_rolls_back_only_confirmed_routes",each_route_failure_rolls_back_only_confirmed_routes},
    {"multi_io","last_socket_failure_precedes_network_publication",last_socket_failure_precedes_network_publication},
    {"multi_io","pool_ring_allocation_failure_unwinds_group",pool_ring_allocation_failure_unwinds_group},
    {"multi_io","single_member_keeps_embedded_storage_only",single_member_keeps_embedded_storage_only},
    {"multi_io","rebind_preserves_other_tunnel_and_group_admission",rebind_preserves_other_tunnel_and_group_admission},
    {"multi_io","rebind_failures_and_saturation_stay_local_to_the_tunnel",rebind_failures_and_saturation_stay_local_to_the_tunnel},
    {"multi_io","bounded_refill_and_prefilled_borrow_never_hide_more_io",bounded_refill_and_prefilled_borrow_never_hide_more_io},
    {"multi_io","egress_group_owns_one_iif_lookup_guard_and_default",egress_group_owns_one_iif_lookup_guard_and_default},
    {"multi_io","egress_group_keeps_explicit_ipv6_routes_with_ipv4_policy",egress_group_keeps_explicit_ipv6_routes_with_ipv4_policy},
    {"multi_io","egress_group_rejects_incomplete_duplicate_and_extra_sources_before_io",egress_group_rejects_incomplete_duplicate_and_extra_sources_before_io},
    {"multi_io","egress_group_rolls_back_and_retains_guard_on_uncertain_lookup",egress_group_rolls_back_and_retains_guard_on_uncertain_lookup},
    {"multi_io","egress_lost_create_ack_rolls_back_exact_objects",egress_lost_create_ack_rolls_back_exact_objects},
    {"multi_io","egress_lost_create_ack_leaves_other_selectors",egress_lost_create_ack_leaves_other_selectors},
};
const size_t nc_multi_io_test_count=sizeof nc_multi_io_tests/sizeof nc_multi_io_tests[0];
