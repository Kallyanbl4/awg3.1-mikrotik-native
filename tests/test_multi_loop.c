#include "engine_support.h"
#include "linux_syscalls.h"
#include "../src/engine_internal.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#undef read
#undef close
#undef poll
#undef send
#undef sendto
#undef write
#include <linux/sock_diag.h>
#include <stdatomic.h>

extern int nc_test_linux_source_tunnel(const nc_linux *io,nc_span ip);
extern nc_status nc_test_linux_receive_tun_multi(nc_linux *io,nc_time now);
extern nc_status nc_test_linux_deliver_tun(nc_linux *io,nc_span ip);

static nc_netplan plan(void) {
    return (nc_netplan){.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.router_gateway6={6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}};
}
static void second(nc_settings *b,const nc_settings *a) {
    *b=*a;b->sk[1]^=1;b->addresses[0].addr[3]=4;
}
static nc_linux *open_pair(nc_settings *a,nc_settings *b) {
    const nc_settings *settings[]={a,b};nc_linux *io=NULL;nc_netplan p=plan();
    NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);return io;
}
static void select_exact_sources_and_malformed(void) {
    nc_test_linux_reset();nc_settings a,b;nc_test_settings(&a);second(&b,&a);
    a.addresses[1]=(nc_cidr){6,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3},128};a.address_count=2;
    b.addresses[1]=a.addresses[1];b.addresses[1].addr[15]=4;b.address_count=2;
    nc_linux *io=open_pair(&a,&b);uint8_t ip[56];nc_test_ip4(ip,true);
    NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==0);
    ip[15]=4;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==1);
    ip[15]=5;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==-1);
    ip[15]=3;for (size_t n=0;n<24;++n) NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,n})==-1);
    ip[0]=0x46;ip[3]=24;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==0);
    ip[0]=0x4f;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==-1);
    /* A later fragment carries the same source; the single-tunnel path forwards
     * it too, so the group must not drop it as an unknown source. */
    ip[0]=0x45;ip[7]=1;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==0);
    ip[15]=4;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==1);
    ip[2]=0;ip[3]=25;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,24})==-1);
    memset(ip,0,sizeof ip);ip[0]=0x60;ip[5]=8;ip[6]=17;memcpy(ip+8,a.addresses[1].addr,16);
    NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,48})==0);
    ip[23]=4;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,48})==1);
    for (size_t n=0;n<48;++n) NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,n})==-1);
    ip[6]=44;ip[40]=17;ip[43]=8;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,48})==1);
    ip[43]=0;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,48})==1);
    /* A malformed extension chain is the engine's to reject (nc_ip_validate). */
    ip[6]=0;ip[41]=2;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,48})==1);
    ip[5]=9;NC_ASSERT(nc_test_linux_source_tunnel(io,(nc_span){ip,48})==-1);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
static void dead_full_a_drops_and_b_accepts(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_test_settings(&a);second(&b,&a);nc_engine *engines[2]={0};
    nc_time now={1000,1700000000,0};
    NC_ASSERT(nc_engine_new(crypto,&a,now,&engines[0])==NC_OK);
    NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
    nc_linux *io=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,24},now)==NC_OK);
    nc_test_tun_rx((nc_span){ip,24});ip[15]=4;nc_test_tun_rx((nc_span){ip,24});
    ip[15]=99;nc_test_tun_rx((nc_span){ip,24});nc_test_tun_rx((nc_span){ip,12});
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK);
    nc_stats sa,sb;nc_engine_stats(engines[0],&sa);nc_engine_stats(engines[1],&sb);
    NC_ASSERT(sa.queued==64 && sa.queue_drops==1 && sb.queued==1 && !sb.queue_drops);
    NC_ASSERT(io->tunnel_unhandshaked_drops[0]==1 && !io->multi_pending_len[0] && io->multi_unknown_sources==2);
    nc_linux_close(io);for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
}
static void live_full_a_holds_exactly_once(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_wg_fixture fixture;nc_engine *engines[2]={0};
    engines[0]=nc_test_established(crypto,&a,&fixture);second(&b,&a);nc_time now=fixture.now;
    NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
    nc_linux *io=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,24},now)==NC_OK);
    ip[20]=0xa5;nc_test_tun_rx((nc_span){ip,24});ip[15]=4;nc_test_tun_rx((nc_span){ip,24});
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK && io->multi_pending_len[0]==24);
    unsigned reads=nc_test_calls("tun-read");NC_ASSERT(reads==1 && io->multi_pending_ip[20]==0xa5);
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK && nc_test_calls("tun-read")==reads);
    uint8_t bytes[1600];nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
    NC_ASSERT(nc_engine_next(engines[0],now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
    nc_engine_sent(engines[0],NC_OK,now);
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK && !io->multi_pending_len[0]);
    for (size_t i=0;i<24;++i) NC_ASSERT(!io->multi_pending_ip[i]);
    nc_stats sa,sb;nc_engine_stats(engines[0],&sa);nc_engine_stats(engines[1],&sb);
    NC_ASSERT(sa.queued==64 && !sa.queue_drops && sb.queued==1 && !io->tunnel_unhandshaked_drops[0]);
    /* The retained packet is the tail after the other 63 originals. */
    for (unsigned i=0;i<64;++i) {
        nc_engine_tick(engines[0],now);
        NC_ASSERT(nc_engine_next(engines[0],now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        if (i==63) NC_ASSERT(wire.len>24);
        nc_engine_sent(engines[0],NC_OK,now);
    }
    nc_engine_stats(engines[0],&sa);NC_ASSERT(!sa.queued && sa.tx==65);
    nc_linux_close(io);for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
}
/* With B active, a full live A holds one packet and drops the rest of its
 * own input; B's packets behind A's in the shared TUN are still admitted. */
static void contended_full_a_drops_its_own_and_admits_b(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_wg_fixture fixture;nc_engine *engines[2]={0};
    engines[0]=nc_test_established(crypto,&a,&fixture);second(&b,&a);nc_time now=fixture.now;
    NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
    nc_linux *io=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,24},now)==NC_OK);
    /* B was seen just now; then A, A, B, A, B arrive in the shared TUN. */
    io->multi_tun_seen[1]=now.mono_ms+1;
    ip[20]=0xa5;nc_test_tun_rx((nc_span){ip,24});ip[20]=0xa6;nc_test_tun_rx((nc_span){ip,24});
    ip[15]=4;nc_test_tun_rx((nc_span){ip,24});
    ip[15]=3;ip[20]=0xa7;nc_test_tun_rx((nc_span){ip,24});ip[15]=4;nc_test_tun_rx((nc_span){ip,24});
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK);
    NC_ASSERT(nc_test_calls("tun-read")>=5 && io->multi_pending_len[0]==24 && io->multi_pending_ip[20]==0xa5);
    NC_ASSERT(io->multi_admission_drops[0]==2 && !io->multi_admission_drops[1] && !io->multi_pending_len[1]);
    nc_stats sa,sb;nc_engine_stats(engines[0],&sa);nc_engine_stats(engines[1],&sb);
    NC_ASSERT(sa.queued==64 && !sa.queue_drops && sb.queued==2 && !io->tunnel_unhandshaked_drops[0]);
    /* Even after contention lapses, the next packet for B must get through. */
    now.mono_ms+=1000;
    nc_test_tun_rx((nc_span){ip,24});
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK && io->multi_pending_len[0]==24);
    nc_engine_stats(engines[1],&sb);NC_ASSERT(sb.queued==3 && !io->multi_admission_drops[1]);
    nc_linux_close(io);for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
}
static void expired_full_a_releases_shared_tun(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_wg_fixture fixture;nc_engine *engines[2]={0};
    engines[0]=nc_test_established(crypto,&a,&fixture);second(&b,&a);nc_time now=fixture.now;
    NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
    nc_linux *io=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,sizeof ip},now)==NC_OK);
    nc_test_tun_rx((nc_span){ip,sizeof ip});ip[15]=4;nc_test_tun_rx((nc_span){ip,sizeof ip});
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK && io->multi_pending_len[0]==sizeof ip);
    NC_ASSERT(nc_test_calls("tun-read")==1);

    /* The key expires before zero_due flushes the still-full queue. */
    now.mono_ms+=180000;
    nc_engine_tick(engines[0],now);
    nc_stats sa,sb;nc_engine_stats(engines[0],&sa);
    NC_ASSERT(sa.state==NC_HANDSHAKING && sa.queued==64);
    NC_ASSERT(nc_test_linux_receive_tun_multi(io,now)==NC_OK);
    nc_engine_stats(engines[1],&sb);NC_ASSERT(sb.queued==1);
    nc_engine_stats(engines[0],&sa);
    NC_ASSERT(sa.queued==64 && sa.queue_drops==1 && io->tunnel_unhandshaked_drops[0]==1);
    NC_ASSERT(!io->multi_pending_len[0]);
    for (size_t i=0;i<sizeof ip;++i) NC_ASSERT(!io->multi_pending_ip[i]);
    nc_linux_close(io);for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
}
static nc_linux *running;
static unsigned tx_previous;
static void bounded_hook(unsigned turn) {
    unsigned sends=nc_test_calls("sendto");NC_ASSERT(sends-tx_previous<=16);tx_previous=sends;
    if (turn==2) {
        NC_ASSERT(nc_test_calls("tun-read")>=2);
        NC_ASSERT(running->tunnel_unhandshaked_drops[0]==1);
        nc_stats b;nc_engine_stats(nc_linux_tunnel_at(running,1)->engine,&b);NC_ASSERT(b.queued==1);
    }
}
static void shared_loop_visits_b_despite_dead_full_a(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_test_settings(&a);second(&b,&a);nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
    for (unsigned i=0;i<2;++i) NC_ASSERT(nc_engine_new(crypto,i ? &b : &a,now,&engines[i])==NC_OK);
    running=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,24},now)==NC_OK);
    nc_test_tun_rx((nc_span){ip,24});ip[15]=4;nc_test_tun_rx((nc_span){ip,24});
    tx_previous=0;nc_test_poll_script(3,bounded_hook);NC_ASSERT(nc_linux_run(running,engines[0])==0);
    NC_ASSERT(nc_test_calls("sendto")>=2 && !running->tunnel.engine && !nc_linux_tunnel_at(running,1)->engine);
    nc_linux_close(running);running=NULL;
    for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
    nc_crypto_free(crypto);NC_ASSERT(!nc_test_open_fds());
}
static bool group_silence_established;
static void group_silence_poll(unsigned turn) {
    nc_time now={1000+1000*turn,1700000001+turn,0};
    nc_test_clock_timespec((struct timespec){(time_t)(now.mono_ms/1000),0},
        (struct timespec){(time_t)now.unix_sec,0});
    if (group_silence_established && turn==10) {
        /* Deliver an authenticated reply to A only, while B still waits for
         * a reply of its own. Refill A's socket-local queue as in RX tests. */
        nc_engine *peer=nc_linux_tunnel_at(running,1)->engine;
        uint8_t ip[24],bytes[1600]; nc_test_ip4(ip,false);
        nc_buf wire={bytes,sizeof bytes,0}; nc_kind kind;
        nc_engine_tick(peer,now);
        NC_ASSERT(nc_engine_enqueue(peer,(nc_span){ip,sizeof ip},now)==NC_OK);
        NC_ASSERT(nc_engine_next(peer,now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
        nc_engine_sent(peer,NC_OK,now);
        nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);
        nc_udp_refill_group(running,&running->tunnel);
    }
}
static void check_group_silence(bool established) {
    nc_test_linux_reset();
    nc_crypto *crypto=NULL; NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b; nc_engine *engines[2]={0}; nc_time now={1000,1700000001,0};
    nc_test_pair(crypto,&a,&b,&engines[0],&engines[1],now);
    const nc_settings *members[]={&a,&b}; nc_netplan p=plan(); p.tun_routes[0].addr[3]=9;
    a.allowed[a.allowed_count++]=p.tun_routes[0];
    nc_engine_free(engines[0]); engines[0]=NULL;
    NC_ASSERT(nc_engine_new(crypto,&a,now,&engines[0])==NC_OK);
    if (established) nc_test_exchange(engines[0],engines[1],now);
    NC_ASSERT(nc_linux_open_group(members,2,&p,&running)==NC_OK);
    NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);
    nc_linux_tunnel *ta=&running->tunnel,*tb=nc_linux_tunnel_at(running,1);
    int a_fd=ta->udp,b_fd=tb->udp; uint16_t a_port=ta->bound_port,b_port=tb->bound_port;
    unsigned binds=nc_test_calls("bind");
    uint8_t ip[24];
    if (established) { nc_test_ip4(ip,true); nc_test_tun_rx((nc_span){ip,sizeof ip}); }
    nc_test_ip4(ip,false); nc_test_tun_rx((nc_span){ip,sizeof ip});
    group_silence_established=established;
    nc_test_clock(now);
    nc_test_poll_script(established ? 25 : 123,group_silence_poll);
    NC_ASSERT(nc_linux_run(running,engines[0])==0);
    NC_ASSERT(ta->udp==a_fd && ta->bound_port==a_port && !ta->generation && !ta->rebind_attempts);
    nc_stats stats; nc_engine_stats(engines[1],&stats); NC_ASSERT(stats.tx>0);
    if (established) {
        NC_ASSERT(stats.rx>0 && nc_test_tun_writes()==1);
        NC_ASSERT(tb->udp!=b_fd && tb->bound_port!=b_port && tb->generation==1);
        NC_ASSERT(tb->rebind_attempts==1 && tb->rebind_successes==1 && nc_test_calls("bind")==binds+1);
    } else {
        NC_ASSERT(!stats.rx && !nc_test_tun_writes());
        NC_ASSERT(tb->udp==b_fd && tb->bound_port==b_port && !tb->generation);
        NC_ASSERT(!tb->rebind_attempts && !tb->rebind_successes && nc_test_calls("bind")==binds);
    }
    nc_linux_close(running); running=NULL;
    for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
    nc_crypto_free(crypto); NC_ASSERT(!nc_test_open_fds());
}
static void silent_b_rebinds_without_touching_a(void) { check_group_silence(true); }
static void never_handshaked_b_keeps_socket(void) { check_group_silence(false); }
static void flush_while_udp_blocked(unsigned turn) {
    if (turn!=2) return;
    nc_linux_tunnel *a=&running->tunnel;
    NC_ASSERT(a->pending && a->writable && a->pending_kind==NC_TRANSPORT);
    NC_ASSERT(running->multi_pending_len[0]==24 && !running->multi_pending_len[1] && nc_test_calls("sendto")==1);
    nc_time now=a->engine->now;now.mono_ms=a->engine->zero_due;
    nc_test_clock(now);
}
static void stale_group_send_keeps_admitted_packet(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_wg_fixture fixture;nc_engine *engines[2]={0};
    engines[0]=nc_test_established(crypto,&a,&fixture);second(&b,&a);nc_time now=fixture.now;
    NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
    running=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,true);
    for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,sizeof ip},now)==NC_OK);
    ip[20]=0xa5;nc_test_tun_rx((nc_span){ip,sizeof ip});
    nc_test_clock(now);nc_test_syscall_fail("sendto",EAGAIN,1);
    nc_test_poll_script(2,flush_while_udp_blocked);NC_ASSERT(nc_linux_run(running,engines[0])==0);
    nc_span head=nc_queue_head(engines[0]);nc_stats stats;nc_engine_stats(engines[0],&stats);
    NC_ASSERT(nc_test_calls("sendto")>=2 && stats.tx>=1);
    NC_ASSERT(stats.queued==1 && head.len==sizeof ip && !memcmp(head.data,ip,head.len));
    nc_linux_close(running);running=NULL;
    for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
    nc_crypto_free(crypto);NC_ASSERT(!nc_test_open_fds());
}
static void late_b_turn(unsigned turn) {
    if (turn==1) return;
    nc_linux_tunnel *a=&running->tunnel;
    NC_ASSERT(a->pending && a->writable && a->pending_kind==NC_TRANSPORT);
    NC_ASSERT(running->multi_pending_len[0]==24 && running->multi_pending_ip[20]==0xa5);
    nc_stats b;nc_engine_stats(nc_linux_tunnel_at(running,1)->engine,&b);
    if (turn==2) {
        /* No UDP event can wake the owner. The full tunnel gets one
         * millisecond of backpressure, not the full engine/poll timeout. */
        NC_ASSERT(nc_test_calls("tun-read")==1 && !b.queued);
        NC_ASSERT(nc_test_journal[nc_test_journal_count-1].arg==1);
    } else if (turn==3) {
        NC_ASSERT(nc_test_calls("tun-read")==65 && !b.queued);
        NC_ASSERT(running->multi_admission_drops[0]==64);
    } else {
        NC_ASSERT(turn==4 && b.queued==1 && !running->multi_admission_drops[1]);
        NC_ASSERT(running->multi_admission_drops[0]==65);
    }
}
static void late_b_behind_stalled_a_gets_a_poll_deadline(void) {
    for (unsigned stale=0;stale<2;++stale) {
        nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        nc_settings a,b;nc_wg_fixture fixture;nc_engine *engines[2]={0};
        engines[0]=nc_test_established(crypto,&a,&fixture);second(&b,&a);nc_time now=fixture.now;
        NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
        running=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);
        if (stale) running->multi_tun_seen[1]=now.mono_ms-100;
        uint8_t ip[24];nc_test_ip4(ip,true);
        for (unsigned i=0;i<64;++i) NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,24},now)==NC_OK);
        ip[20]=0xa5;nc_test_tun_rx((nc_span){ip,24});ip[20]=0xa6;
        for (unsigned i=0;i<65;++i) nc_test_tun_rx((nc_span){ip,24});
        ip[15]=4;nc_test_tun_rx((nc_span){ip,24});
        nc_test_clock(now);nc_test_syscall_fail("sendto",EAGAIN,1);
        nc_test_poll_override(running->tunnel.udp,0);
        nc_test_poll_script(3,late_b_turn);NC_ASSERT(nc_linux_run(running,engines[0])==0);
        NC_ASSERT(nc_test_calls("poll")==4);
        nc_linux_close(running);running=NULL;
        for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
        nc_crypto_free(crypto);NC_ASSERT(!nc_test_open_fds());
    }
}
static int fixed_rebind_b_fd;
static bool fixed_rebind_busy_port;
static void fixed_rebind_turn(unsigned turn) {
    nc_linux_tunnel *a=&running->tunnel,*b=nc_linux_tunnel_at(running,1);
    NC_ASSERT(b->udp==fixed_rebind_b_fd && !b->rebind_attempts);
    if (turn==2) {
        nc_stats stats;nc_engine_stats(b->engine,&stats);
        NC_ASSERT(stats.tx==1 && stats.queued==1 && a->rebind_attempts==1);
        if (fixed_rebind_busy_port) {
            NC_ASSERT(a->udp==-1 && !a->generation && !a->rebind_successes);
            uint8_t ip[24];nc_test_ip4(ip,true);ip[15]=4;
            nc_test_tun_rx((nc_span){ip,sizeof ip});
        } else NC_ASSERT(a->udp>=0 && a->generation==1 && a->rebind_successes==1);
    }
    if (fixed_rebind_busy_port && turn==3) {
        nc_stats stats;nc_engine_stats(b->engine,&stats);
        NC_ASSERT(stats.queued==2 && a->udp==-1 && a->rebind_attempts==1);
    }
    if (fixed_rebind_busy_port && turn==4)
        NC_ASSERT(a->udp>=0 && a->rebind_attempts==2 && a->generation==1 && a->rebind_successes==1);
}
static void fixed_listen_port_rebind_stays_local(void) {
    for (unsigned busy=0;busy<2;++busy) {
        nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        nc_settings a,b;nc_test_settings(&a);second(&b,&a);a.listen_port=51821;
        nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
        NC_ASSERT(nc_engine_new(crypto,&a,now,&engines[0])==NC_OK);
        NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
        running=open_pair(&a,&b);NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);
        uint8_t ip[24];nc_test_ip4(ip,true);
        nc_test_tun_rx((nc_span){ip,sizeof ip});ip[15]=4;nc_test_tun_rx((nc_span){ip,sizeof ip});
        int old_a=running->tunnel.udp;size_t start=nc_test_journal_count;
        fixed_rebind_b_fd=nc_linux_tunnel_at(running,1)->udp;fixed_rebind_busy_port=busy!=0;
        if (busy) { nc_test_send_short(false);nc_test_syscall_fail("bind",EADDRINUSE,1); }
        else nc_test_syscall_fail("sendto",ENETUNREACH,1);
        nc_test_poll_script(busy ? 3 : 1,fixed_rebind_turn);
        NC_ASSERT(nc_linux_run(running,engines[0])==0);
        NC_ASSERT(running->tunnel.bound_port==a.listen_port);
        size_t bind_at=nc_test_journal_count,close_at=nc_test_journal_count;
        for (size_t i=start;i<nc_test_journal_count;++i) {
            const nc_test_call *call=&nc_test_journal[i];
            if (!strcmp(call->name,"close") && call->fd==old_a && close_at==nc_test_journal_count) close_at=i;
            if (!strcmp(call->name,"bind")) { bind_at=i;break; }
        }
        NC_ASSERT(close_at<bind_at && bind_at<nc_test_journal_count);
        nc_linux_close(running);running=NULL;
        for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
        nc_crypto_free(crypto);NC_ASSERT(!nc_test_open_fds());
    }
}
static void stop_after_icmp_idle_interval(unsigned turn) {
    nc_time now;NC_ASSERT(nc_clock_read(&now)==NC_OK);
    if (now.mono_ms>=1100) nc_test_poll_script(turn-1,stop_after_icmp_idle_interval);
}
static void blocked_udp_icmp_does_not_spin(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_test_settings(&a);second(&b,&a);const nc_settings *settings[]={&a,&b};
    nc_netplan p=plan();p.udp_connect=true;nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);
    nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
    for (unsigned id=0;id<2;++id) NC_ASSERT(nc_engine_new(crypto,settings[id],now,&engines[id])==NC_OK);
    NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    uint8_t ip[24];nc_test_ip4(ip,false);nc_test_tun_again_once();
    NC_ASSERT(nc_test_linux_deliver_tun(io,(nc_span){ip,sizeof ip})==NC_AGAIN);
    NC_ASSERT(io->tunnel.tun_pending_len==sizeof ip && io->tunnel.tun_pending_target==NC_TUN_PENDING_INLINE && !io->tunnel.writable);
    /* A pending socket error is level-triggered even with events=0. The
     * fixture advances the timeout only when no descriptor reports readiness. */
    nc_test_poll_override(io->tunnel.udp,POLLERR);nc_test_poll_ready(POLLIN|POLLOUT,0);
    nc_test_poll_script(16,stop_after_icmp_idle_interval);
    NC_ASSERT(nc_linux_run(io,engines[0])==0);
    NC_ASSERT(nc_test_calls("poll")==2 && nc_test_tun_writes()==1);
    nc_linux_close(io);for (unsigned id=0;id<2;++id) nc_engine_free(engines[id]);nc_crypto_free(crypto);
    NC_ASSERT(!nc_test_open_fds());
}
static int group_pipe;
static uint8_t group_delivered[48];
static size_t group_delivered_len;
static void collect_writer_packets(unsigned turn) {
    if (turn!=2) return;
    while (group_delivered_len<sizeof group_delivered) {
        struct pollfd fd={group_pipe,POLLIN,0};NC_ASSERT(poll(&fd,1,1000)==1 && (fd.revents&POLLIN));
        ssize_t n=read(group_pipe,group_delivered+group_delivered_len,sizeof group_delivered-group_delivered_len);
        NC_ASSERT(n>0);group_delivered_len+=(size_t)n;
    }
}
static void socket_local_rx_reaches_shared_writers(void) {
    for (unsigned writers=0;writers<=2;++writers) {
        nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        nc_settings a,b;nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
        nc_test_pair(crypto,&a,&b,&engines[0],&engines[1],now);
        for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
        a.allowed[0]=b.allowed[0]=(nc_cidr){4,{0},0};
        NC_ASSERT(nc_engine_new(crypto,&a,now,&engines[0])==NC_OK);
        NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
        nc_test_exchange(engines[0],engines[1],now);
        const nc_settings *settings[]={&a,&b};nc_netplan p=plan();p.tun_routes[0].addr[3]=9;
        if (writers) { p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writers=writers; }
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);
        NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
        uint8_t ip[24],bytes[1600];nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
        /* Prefill each actual socket context with its peer's authenticated
         * transport. The fixture has no global 'try another engine' fallback. */
        for (unsigned target=0;target<2;++target) {
            unsigned sender=1-target;nc_test_ip4(ip,sender==0);ip[20]=(uint8_t)(0xa0+target);
            nc_engine_tick(engines[sender],now);
            NC_ASSERT(nc_engine_enqueue(engines[sender],(nc_span){ip,24},now)==NC_OK);
            NC_ASSERT(nc_engine_next(engines[sender],now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
            nc_engine_sent(engines[sender],NC_OK,now);
            nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);
            nc_udp_refill_group(io,nc_linux_tunnel_at(io,target));
        }
        int descriptors[2]={-1,-1},original_tun=io->tun;sigset_t blocked,oldmask;
        sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&oldmask));
        if (writers) {
            NC_ASSERT(!pipe2(descriptors,O_NONBLOCK|O_CLOEXEC));
            io->tun=descriptors[1];group_pipe=descriptors[0];group_delivered_len=0;
        }
        nc_test_poll_script(2,writers ? collect_writer_packets : NULL);
        NC_ASSERT(nc_linux_run(io,engines[0])==0);
        if (writers) {
            NC_ASSERT(group_delivered_len==48);
            NC_ASSERT((group_delivered[20]==0xa0 && group_delivered[44]==0xa1) ||
                (group_delivered[20]==0xa1 && group_delivered[44]==0xa0));
            nc_tun_writer_stats first={0},spill={0};
            NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&first));
            if (writers==2) NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer2,&spill));
            NC_ASSERT(first.delivered+spill.delivered==2 && !first.failed && !spill.failed);
            io->tun=original_tun;NC_ASSERT(!close(descriptors[0]) && !close(descriptors[1]));
        } else NC_ASSERT(nc_test_tun_writes()==2);
        nc_stats sa,sb;nc_engine_stats(engines[0],&sa);nc_engine_stats(engines[1],&sb);
        NC_ASSERT(sa.rx==2 && sb.rx==3);
        nc_linux_close(io);
        for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
        nc_crypto_free(crypto);
        NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&oldmask,NULL) && !nc_test_open_fds());
    }
}

static void release_one_writer_slot(unsigned turn) {
    nc_tun_writer *writer=running->tun_writer;
    nc_linux_tunnel *a=&running->tunnel,*b=nc_linux_tunnel_at(running,1);
    uint8_t block[4096]={0};
    if (turn==1) {
        for (unsigned i=0;i<64;++i) NC_ASSERT(!nc_tun_writer_enqueue(writer,block,sizeof block));
        for (size_t id=0;id<2;++id) {
            nc_linux_tunnel *t=nc_linux_tunnel_at(running,id);
            nc_test_ip4(t->tun_pending,false); t->tun_pending[20]=(uint8_t)id;
            t->tun_pending_len=24; t->tun_pending_target=NC_TUN_PENDING_QUEUE;
        }
    } else if (turn==2) {
        NC_ASSERT(running->multi_cursor==1 && a->tun_pending_len && b->tun_pending_len);
        NC_ASSERT(read(group_pipe,block,sizeof block)==(ssize_t)sizeof block);
        struct pollfd ready={nc_tun_writer_ready_fd(writer),POLLIN,0};
        NC_ASSERT(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        NC_ASSERT(nc_tun_writer_depth(writer)==63);
        /* Force the next admission attempt to happen before poll. */
        nc_test_syscall_fail("poll",EINTR,1);
    } else if (turn==3) {
        NC_ASSERT(a->tun_pending_len==24 && !b->tun_pending_len && nc_tun_writer_depth(writer)==64);
    }
}

static void shared_writer_retry_before_poll_rotates(void) {
    nc_test_linux_reset(); nc_crypto *crypto=NULL; NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b; nc_test_settings(&a); a.mtu=4096; second(&b,&a);
    const nc_settings *settings[]={&a,&b}; nc_netplan p=plan();
    p.tun_writer_mode=NC_TUN_WRITER_THREAD;
    NC_ASSERT(nc_linux_open_group(settings,2,&p,&running)==NC_OK);
    nc_time now={1000,1700000000,0}; nc_engine *engines[2]={0};
    for (size_t id=0;id<2;++id) NC_ASSERT(nc_engine_new(crypto,settings[id],now,&engines[id])==NC_OK);
    NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);

    sigset_t mask,old; sigemptyset(&mask); sigaddset(&mask,SIGTERM); sigaddset(&mask,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&mask,&old));
    int pipes[2],tun=running->tun; uint8_t block[4096]={0};
    NC_ASSERT(!pipe2(pipes,O_NONBLOCK|O_CLOEXEC) && fcntl(pipes[1],F_SETPIPE_SZ,sizeof block)==(int)sizeof block);
    NC_ASSERT(write(pipes[1],block,sizeof block)==(ssize_t)sizeof block);
    running->tun=pipes[1]; group_pipe=pipes[0];
    nc_test_poll_script(2,release_one_writer_slot);
    NC_ASSERT(nc_linux_run(running,engines[0])==0 && nc_test_calls("poll")==3);
    running->tun=tun;
    NC_ASSERT(!close(pipes[0]) && !close(pipes[1]) && !pthread_sigmask(SIG_SETMASK,&old,NULL));
    nc_linux_close(running); running=NULL;
    for (size_t id=0;id<2;++id) nc_engine_free(engines[id]);
    nc_crypto_free(crypto); NC_ASSERT(!nc_test_open_fds());
}

static void drop_gate_enable(nc_linux *io) {
    nc_tun_packet_path_init(&io->tun_packet);
    io->tun_writer_gso_drop_ms=100;
}

static void receive_drop_sample(nc_linux *io,size_t id,uint32_t drops) {
    nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
    uint8_t wire[4]={0}; nc_udp_control control={0};
    struct cmsghdr header={.cmsg_level=SOL_SOCKET,.cmsg_type=SO_RXQ_OVFL,.cmsg_len=CMSG_LEN(sizeof drops)};
    memcpy(control.bytes,&header,sizeof header);
    memcpy(control.bytes+CMSG_LEN(0),&drops,sizeof drops);
    nc_test_rx((nc_span){wire,sizeof wire},nc_test_source,0);
    nc_test_rx_control((nc_span){control.bytes,CMSG_SPACE(sizeof drops)},SIZE_MAX);
    nc_udp_refill_group(io,t);
    nc_span packet; nc_endpoint from; nc_udp_lease lease;
    NC_ASSERT(nc_udp_borrow_prefilled(io,t,&packet,&from,&lease)==NC_OK &&
        nc_udp_release(t,&lease)==NC_OK);
    NC_ASSERT(nc_udp_borrow_prefilled(io,t,&packet,&from,&lease)==NC_AGAIN);
}

static void shared_gso_gate_uses_socket_local_drop_counters(void) {
    nc_test_linux_reset(); nc_settings a,b; nc_test_settings(&a); second(&b,&a);
    nc_linux *io=open_pair(&a,&b); drop_gate_enable(io);
    nc_tun_gso_drop_tick(io,&io->tunnel,1000);
    receive_drop_sample(io,0,1); receive_drop_sample(io,1,2);
    NC_ASSERT(io->tun_gso_drop.closed && io->tun_gso_drop.until_ms==1100);
    nc_tun_gso_drop_tick(io,&io->tunnel,1050);
    receive_drop_sample(io,0,1); receive_drop_sample(io,1,2);
    NC_ASSERT(io->tun_gso_drop.until_ms==1100);
    nc_tun_gso_drop_tick(io,&io->tunnel,1100);
    NC_ASSERT(!io->tun_gso_drop.closed && atomic_load(&io->tun_packet.gso_drop_allowed));
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}

static void shared_gso_gate_samples_each_cheap_socket(void) {
    nc_test_linux_reset(); nc_settings a,b; nc_test_settings(&a); second(&b,&a);
    const nc_settings *settings[]={&a,&b}; nc_netplan p=plan(); p.udp_connect=p.udp_syscall_cheap=true;
    nc_linux *io=NULL; NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK); drop_gate_enable(io);
    uint32_t mem[SK_MEMINFO_VARS]={0}; size_t start=nc_test_journal_count;
    for (uint64_t now=1000;now<=1010;now+=5) for (size_t id=0;id<2;++id) {
        mem[SK_MEMINFO_DROPS]=(uint32_t)id+1;
        nc_test_socket_option(SO_MEMINFO,mem,sizeof mem,0);
        nc_tun_gso_drop_tick(io,nc_linux_tunnel_at(io,id),now);
    }
    unsigned samples[2]={0};
    for (size_t i=start;i<nc_test_journal_count;++i) {
        const nc_test_call *r=&nc_test_journal[i];
        if (!strcmp(r->name,"getsockopt") && r->arg==SO_MEMINFO) {
            size_t id=r->fd==io->tunnel.udp ? 0 : 1;
            NC_ASSERT(r->fd==nc_linux_tunnel_at(io,id)->udp); ++samples[id];
        }
    }
    NC_ASSERT(samples[0]==2 && samples[1]==2 && io->tun_gso_drop.until_ms==1100);
    nc_linux_close(io); NC_ASSERT(!nc_test_open_fds());
}

static void gso_gate_poll_deadline(unsigned turn) {
    if (turn==1) {
        const nc_test_call *r=&nc_test_journal[nc_test_journal_count-1];
        NC_ASSERT(!strcmp(r->name,"poll") && r->arg==100);
    } else if (turn==2) NC_ASSERT(!running->tun_gso_drop.closed && running->tun_gso_drop.closed_ms==100);
}

static void shared_gso_gate_reopens_while_idle(void) {
    nc_test_linux_reset(); nc_settings a,b; nc_test_settings(&a); second(&b,&a);
    running=open_pair(&a,&b); drop_gate_enable(running);
    nc_tun_gso_drop_tick(running,&running->tunnel,1000);
    receive_drop_sample(running,1,2);
    nc_crypto *crypto=NULL; nc_engine *engines[2]={0}; nc_time now={1000,1700000000,0};
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&a,now,&engines[0])==NC_OK &&
        nc_engine_new(crypto,&b,now,&engines[1])==NC_OK && nc_linux_set_engines(running,engines,2)==NC_OK);
    nc_test_poll_script(1,gso_gate_poll_deadline);
    NC_ASSERT(nc_linux_run(running,engines[0])==0 && nc_test_calls("poll")==2);
    nc_linux_close(running); running=NULL;
    for (size_t id=0;id<2;++id) nc_engine_free(engines[id]);
    nc_crypto_free(crypto); NC_ASSERT(!nc_test_open_fds());
}

/* Only the owner touches the adapter doubles. Worker hooks use their own
 * atomic journal and real eventfd polls, including throughout rebind. */
typedef struct {
    atomic_uint accepted,attempts;
    atomic_bool blocked;
    atomic_int fail_error;
    int fail_fd;
    struct { int fd;size_t len;uint8_t first;bool owner; } records[64];
    pthread_t owner;
} group_sender_probe;
static group_sender_probe *active_sender_probe;
static nc_linux *active_sender_io;
static unsigned active_sender_expected;
static bool active_sender_recover;
static void group_sender_wait(atomic_uint *value,unsigned minimum) {
    struct timespec delay={.tv_nsec=1000000};
    for (unsigned n=0;n<3000 && atomic_load_explicit(value,memory_order_acquire)<minimum;++n)
        NC_ASSERT(!nanosleep(&delay,NULL));
    NC_ASSERT(atomic_load_explicit(value,memory_order_acquire)>=minimum);
}
static void group_sender_probe_init(group_sender_probe *p) {
    memset(p,0,sizeof *p);atomic_init(&p->accepted,0);atomic_init(&p->attempts,0);
    atomic_init(&p->blocked,false);atomic_init(&p->fail_error,0);p->fail_fd=-1;
    p->owner=pthread_self();
}
static void group_sender_block_signals(sigset_t *old) {
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGTERM);sigaddset(&set,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&set,old));
}
static ssize_t group_sender_record(void *context,int fd,const void *data,size_t len) {
    group_sender_probe *p=context;
    atomic_fetch_add_explicit(&p->attempts,1,memory_order_release);
    if (atomic_load_explicit(&p->blocked,memory_order_acquire)) {errno=EAGAIN;return -1;}
    if (fd==p->fail_fd) {
        int error=atomic_exchange_explicit(&p->fail_error,0,memory_order_acq_rel);
        if (error) {errno=error;return -1;}
    }
    unsigned n=atomic_load_explicit(&p->accepted,memory_order_relaxed);NC_ASSERT(n<64 && len);
    p->records[n].fd=fd;p->records[n].len=len;p->records[n].first=((const uint8_t *)data)[0];
    p->records[n].owner=pthread_equal(pthread_self(),p->owner)!=0;
    atomic_store_explicit(&p->accepted,n+1,memory_order_release);return (ssize_t)len;
}
static ssize_t group_sender_send(void *context,int fd,const void *data,size_t len,int flags) {
    NC_ASSERT((flags&MSG_DONTWAIT) && (flags&MSG_NOSIGNAL));
    return group_sender_record(context,fd,data,len);
}
static ssize_t group_sender_sendto(void *context,int fd,const void *data,size_t len,int flags,
        const struct sockaddr *to,socklen_t size) {
    (void)to;NC_ASSERT(size==sizeof(struct sockaddr_in));
    return group_sender_send(context,fd,data,len,flags);
}
static int group_sender_poll(void *context,struct pollfd *fds,nfds_t count,int timeout) {
    group_sender_probe *p=context;NC_ASSERT(count==1 || count==2);
    if (count==2 && !atomic_load_explicit(&p->blocked,memory_order_acquire)) {
        fds[0].revents=0;fds[1].revents=POLLOUT;return 1;
    }
    if (count==2) fds[1].revents=0;
    return poll(fds,1,timeout<5 ? timeout : 5);
}
static void group_sender_hooks(nc_linux *io,group_sender_probe *p) {
    nc_udp_sender_test_hooks hooks={.context=p,.send=group_sender_send,
        .sendto=group_sender_sendto,.write=group_sender_record,.poll=group_sender_poll};
    NC_ASSERT(!nc_udp_sender_test_configure(io->udp_sender,&hooks));
}
static bool draw_on_admission;
static void failed_initial_turn(unsigned turn) {
    nc_engine *a=running->tunnel.engine,*b=nc_linux_tunnel_at(running,1)->engine;
    const nc_test_call *p=&nc_test_journal[nc_test_journal_count-1];
    NC_ASSERT(!strcmp(p->name,"poll") && p->arg>0 && p->arg<=1000);
    if (turn==1) nc_test_crypto_fault(a->c,NC_CRYPTO,1);
    if (turn==2) {
        nc_test_crypto_fault(a->c,NC_CRYPTO,0);
        NC_ASSERT(!a->stats.tx && a->count==NC_QUEUE_CAP && b->stats.tx==(draw_on_admission ? 2u : 3u));
        uint8_t ip[24];nc_test_ip4(ip,true);ip[20]=0x92;
        nc_test_tun_rx((nc_span){ip,sizeof ip});
    }
    if (turn==3) NC_ASSERT(b->stats.tx==4 && !b->count && !a->stats.tx);
    if (turn==(draw_on_admission ? 5u : 10u) && running->udp_sender && a->stats.tx)
        group_sender_wait(&active_sender_probe->accepted,3);
}
/* No more input for A, no authenticated RX to arm silence recovery. B sends
 * twice, including while A waits. The final signal must not hide the error. */
static void failed_initial_case(bool draw) {
    draw_on_admission=draw;
    for (unsigned mode=0;mode<3;++mode) {
        nc_test_linux_reset();nc_test_sender_sockets(mode==1);
        nc_crypto *ca=NULL,*cb=NULL;NC_ASSERT(nc_crypto_new(&ca)==NC_OK && nc_crypto_new(&cb)==NC_OK);
        nc_engine *engines[2]={0},*peer=NULL;nc_settings a,b,remote;nc_time now={1000,1700000000,0};
        nc_test_pair(cb,&b,&remote,&engines[1],&peer,now);second(&a,&b);
        if (draw) a.timers[NC_MAX_ATTEMPTS]=(nc_range){2,4};
        NC_ASSERT(nc_engine_new(ca,&a,now,&engines[0])==NC_OK);
        const nc_settings *settings[]={&a,&b};nc_netplan p=plan();
        if (mode==1) p.udp_sender_mode=NC_UDP_SENDER_THREAD;
        if (mode==2) {
            p.tx_encrypt_workers=1;p.tx_encrypt_min_bytes=128;
            NC_ASSERT(nc_engine_set_tx_workers(engines[1],1)==NC_OK);
        }
        nc_test_exchange(engines[1],peer,now);
        NC_ASSERT(nc_linux_open_group(settings,2,&p,&running)==NC_OK);
        NC_ASSERT(nc_linux_set_engines(running,engines,2)==NC_OK);
        group_sender_probe probe;
        if (mode==1) {
            group_sender_probe_init(&probe);group_sender_hooks(running,&probe);active_sender_probe=&probe;
        }
        uint8_t ip[24];nc_test_ip4(ip,true);ip[15]=4;
        for (unsigned i=0;i<NC_QUEUE_CAP;++i) {
            ip[20]=(uint8_t)i;
            if (draw) nc_test_tun_rx((nc_span){ip,sizeof ip});
            else NC_ASSERT(nc_engine_enqueue(engines[0],(nc_span){ip,sizeof ip},now)==NC_OK);
        }
        ip[15]=3;ip[20]=0x91;nc_test_tun_rx((nc_span){ip,sizeof ip});
        sigset_t old;group_sender_block_signals(&old);
        nc_test_clock(now);nc_test_poll_script(draw ? 4 : 9,failed_initial_turn);
        int code=nc_linux_run(running,engines[0]);
        NC_ASSERT(nc_test_calls("poll")==(draw ? 5u : 10u) && nc_linux_workers_joined(running));
        NC_ASSERT(engines[0]->stats.handshakes==1 && engines[0]->stats.retries==(draw ? 0u : 1u) && engines[0]->count==NC_QUEUE_CAP);
        NC_ASSERT(!nc_queue_head(engines[0]).data[20] && !engines[0]->stats.queue_drops);
        NC_ASSERT(!running->tunnel.rebind_attempts && !nc_linux_tunnel_at(running,1)->rebind_attempts);
        NC_ASSERT(engines[1]->stats.tx==4 && !engines[1]->count && !running->multi_admission_drops[1]);
        if (mode==1) {
            NC_ASSERT(atomic_load(&probe.accepted)==3 && probe.records[2].fd==running->tunnel.udp);
            active_sender_probe=NULL;
        } else NC_ASSERT(nc_test_calls("sendto")==3);
        NC_ASSERT(code==1);
        nc_linux_close(running);running=NULL;
        nc_engine_free(engines[0]);nc_engine_free(engines[1]);nc_engine_free(peer);
        nc_crypto_free(ca);nc_crypto_free(cb);
        NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
    }
}
static void full_keyless_a_retries_while_b_sends(void) { failed_initial_case(false); }
static void first_tun_draw_failure_retains_a_and_services_b(void) { failed_initial_case(true); }
static void group_sender_turn(unsigned turn) {
    if (turn==2) {
        if (active_sender_recover) {
            group_sender_wait(&active_sender_probe->attempts,1);
            /* Keep the first head on EAGAIN until poll has captured both
             * socket generations. Publish the worker's fatal error now so
             * ready_fd recovery runs against this same stale poll result. */
            NC_ASSERT(!active_sender_io->tunnel.generation);
            atomic_store_explicit(&active_sender_probe->blocked,false,memory_order_release);
            struct pollfd fd={nc_udp_sender_ready_fd(active_sender_io->udp_sender),POLLIN,0};
            NC_ASSERT(poll(&fd,1,3000)>0 && nc_udp_sender_error(active_sender_io->udp_sender)==EBADF);
            nc_test_poll_override(active_sender_io->tunnel.udp,POLLNVAL);
            nc_test_poll_override(fd.fd,POLLIN);
        } else group_sender_wait(&active_sender_probe->accepted,active_sender_expected);
    }
    if (turn==3 && active_sender_recover) {
        nc_test_poll_override(-1,0);
        NC_ASSERT(active_sender_io->tunnel.generation==1);
        group_sender_wait(&active_sender_probe->accepted,active_sender_expected);
    }
}
static void shared_sender_preserves_each_engines_prelude_and_socket(void) {
    for (unsigned inline_budget=0;inline_budget<=8;inline_budget+=8) {
        nc_test_linux_reset();nc_test_sender_sockets(true);nc_settings a,b;
        nc_test_settings(&a);second(&b,&a);a.jc=b.jc=2;a.jmin=a.jmax=b.jmin=b.jmax=4;
        b.endpoint.port++;const nc_settings *settings[]={&a,&b};nc_netplan p=plan();
        p.udp_sender_mode=NC_UDP_SENDER_THREAD;p.udp_connect=true;
        p.udp_syscall_cheap=inline_budget!=0;p.udp_sender_inline=inline_budget;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);
        group_sender_probe probe;group_sender_probe_init(&probe);group_sender_hooks(io,&probe);
        nc_crypto *crypto=NULL;nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        for (unsigned id=0;id<2;++id) {
            NC_ASSERT(nc_engine_new(crypto,settings[id],now,&engines[id])==NC_OK);
            uint8_t ip[24];nc_test_ip4(ip,true);ip[15]=(uint8_t)(3+id);
            NC_ASSERT(nc_engine_enqueue(engines[id],(nc_span){ip,sizeof ip},now)==NC_OK);
        }
        NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
        sigset_t old;group_sender_block_signals(&old);
        active_sender_probe=&probe;active_sender_io=io;active_sender_expected=6;active_sender_recover=false;
        nc_test_poll_script(2,group_sender_turn);NC_ASSERT(nc_linux_run(io,engines[0])==0);
        unsigned seen[2]={0};
        for (unsigned n=0;n<6;++n) {
            unsigned id=probe.records[n].fd==io->tunnel.udp ? 0 : 1;
            NC_ASSERT(probe.records[n].fd==nc_linux_tunnel_at(io,id)->udp && seen[id]<3);
            NC_ASSERT(probe.records[n].len==(seen[id]++<2 ? 4u : 148u));
            NC_ASSERT(probe.records[n].owner==(inline_budget!=0));
        }
        NC_ASSERT(seen[0]==3 && seen[1]==3);
        nc_udp_sender_stats stats;NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats));
        NC_ASSERT(stats.packets==(inline_budget ? 0u : 6u) && stats.inline_packets==(inline_budget ? 6u : 0u));
        for (unsigned id=0;id<2;++id) nc_engine_free(engines[id]);
        nc_crypto_free(crypto);
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
    }
}
static void shared_sender_network_loss_and_fatal_recover_only_a(void) {
    const int errors[]={ECONNREFUSED,EBADF};
    for (unsigned failure=0;failure<2;++failure) {
        nc_test_linux_reset();nc_test_sender_sockets(true);nc_settings a,b;
        nc_test_settings(&a);second(&b,&a);const nc_settings *settings[]={&a,&b};nc_netplan p=plan();
        p.udp_sender_mode=NC_UDP_SENDER_THREAD;p.udp_connect=true;
        nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);
        int fd_a=io->tunnel.udp,fd_b=nc_linux_tunnel_at(io,1)->udp;
        group_sender_probe probe;group_sender_probe_init(&probe);probe.fail_fd=fd_a;
        atomic_store(&probe.fail_error,errors[failure]);atomic_store(&probe.blocked,failure!=0);
        group_sender_hooks(io,&probe);
        nc_crypto *crypto=NULL;nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
        NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
        for (unsigned id=0;id<2;++id) {
            NC_ASSERT(nc_engine_new(crypto,settings[id],now,&engines[id])==NC_OK);
            uint8_t ip[24];nc_test_ip4(ip,true);ip[15]=(uint8_t)(3+id);
            NC_ASSERT(nc_engine_enqueue(engines[id],(nc_span){ip,sizeof ip},now)==NC_OK);
        }
        NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
        sigset_t old;group_sender_block_signals(&old);
        active_sender_probe=&probe;active_sender_io=io;active_sender_expected=1;active_sender_recover=failure!=0;
        nc_test_poll_script(failure ? 3 : 2,group_sender_turn);NC_ASSERT(nc_linux_run(io,engines[0])==0);
        NC_ASSERT(nc_linux_tunnel_at(io,1)->udp==fd_b && !nc_linux_tunnel_at(io,1)->generation);
        NC_ASSERT(io->tunnel.generation==(uint64_t)failure && (failure ? io->tunnel.udp!=fd_a : io->tunnel.udp==fd_a));
        bool b_sent=false;
        for (unsigned n=0;n<atomic_load(&probe.accepted);++n) b_sent|=probe.records[n].fd==fd_b;
        NC_ASSERT(b_sent);
        nc_udp_sender_tunnel_stats sa,sb;
        NC_ASSERT(!nc_udp_sender_tunnel_statistics(io->udp_sender,0,&sa) &&
            !nc_udp_sender_tunnel_statistics(io->udp_sender,1,&sb));
        NC_ASSERT(sa.errors==(uint64_t)failure && sa.icmp_errors==(uint64_t)!failure && !sb.errors && !sb.icmp_errors);
        for (unsigned id=0;id<2;++id) nc_engine_free(engines[id]);
        nc_crypto_free(crypto);
        nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
    }
}
static void check_rebind_preserves_b_fifo(bool fixed) {
    nc_test_linux_reset();nc_test_sender_sockets(true);nc_settings a,b;
    nc_test_settings(&a);second(&b,&a);const nc_settings *settings[]={&a,&b};nc_netplan p=plan();
    if (fixed) a.listen_port=51821;
    p.udp_sender_mode=NC_UDP_SENDER_THREAD;
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);
    group_sender_probe probe;group_sender_probe_init(&probe);atomic_store(&probe.blocked,true);
    group_sender_hooks(io,&probe);sigset_t old;group_sender_block_signals(&old);
    nc_udp_sender_socket sockets[2];
    for (unsigned id=0;id<2;++id) sockets[id]=(nc_udp_sender_socket){
        .fd=nc_linux_tunnel_at(io,id)->udp,.generation=nc_linux_tunnel_at(io,id)->generation};
    NC_ASSERT(!nc_udp_sender_start_group(io->udp_sender,sockets,2));
    for (unsigned n=0;n<6;++n) {
        nc_buf wire={0};NC_ASSERT(!nc_udp_sender_acquire(io->udp_sender,&wire));wire.data[0]=(uint8_t)n;
        NC_ASSERT(!nc_udp_sender_publish_tunnel(io->udp_sender,1,a.endpoint,NC_TRANSPORT,n%2,0));
    }
    NC_ASSERT(!nc_udp_sender_kick(io->udp_sender));group_sender_wait(&probe.attempts,1);
    NC_ASSERT(!atomic_load(&probe.accepted));int retired=io->tunnel.udp;
    if (fixed) nc_test_syscall_fail("bind",EADDRINUSE,1);
    NC_ASSERT(nc_udp_rebind(io,&io->tunnel)==(fixed ? NC_AGAIN : NC_OK));
    if (fixed) NC_ASSERT(io->tunnel.udp==-1 && !io->tunnel.generation);
    else NC_ASSERT(io->tunnel.udp!=retired && io->tunnel.generation==1);
    NC_ASSERT(nc_linux_tunnel_at(io,1)->udp==sockets[1].fd && !nc_linux_tunnel_at(io,1)->generation);
    NC_ASSERT(fcntl(retired,F_GETFL)==-1 && errno==EBADF);
    atomic_store_explicit(&probe.blocked,false,memory_order_release);
    group_sender_wait(&probe.accepted,3);
    if (fixed) NC_ASSERT(nc_udp_rebind(io,&io->tunnel)==NC_OK && io->tunnel.bound_port==a.listen_port && io->tunnel.generation==1);
    NC_ASSERT(!nc_udp_sender_stop(io->udp_sender));
    for (unsigned n=0;n<3;++n)
        NC_ASSERT(probe.records[n].fd==sockets[1].fd && probe.records[n].first==n*2+1);
    nc_udp_sender_tunnel_stats sa,sb;
    NC_ASSERT(!nc_udp_sender_tunnel_statistics(io->udp_sender,0,&sa) &&
        !nc_udp_sender_tunnel_statistics(io->udp_sender,1,&sb));
    NC_ASSERT(sa.cancelled==3 && !sa.packets && sb.packets==3 && !sb.cancelled);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static int shard_dgram;
static unsigned shard_count[2],shard_udp_count;
static uint8_t shard_tags[2][6];
static void collect_sharded_tcp_packets(unsigned turn) {
    if (turn!=2) return;
    while (shard_count[0]+shard_count[1]+shard_udp_count<16) {
        struct pollfd fd={shard_dgram,POLLIN,0};
        NC_ASSERT(poll(&fd,1,2000)==1 && (fd.revents&POLLIN));
        uint8_t pkt[64];
        ssize_t n=read(shard_dgram,pkt,sizeof pkt);
        if (n==32 && pkt[9]==17) { ++shard_udp_count; continue; }
        NC_ASSERT(n==44 && pkt[9]==6);
        unsigned id=pkt[40]>=0x60u;
        NC_ASSERT(shard_count[id]<6);
        shard_tags[id][shard_count[id]++]=pkt[40];
    }
}
static void group_two_writers_shard_tcp_by_tunnel_fifo(void) {
    nc_test_linux_reset();nc_crypto *crypto=NULL;NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    nc_settings a,b;nc_engine *engines[2]={0};nc_time now={1000,1700000000,0};
    nc_test_pair(crypto,&a,&b,&engines[0],&engines[1],now);
    for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
    a.allowed[0]=b.allowed[0]=(nc_cidr){4,{0},0};
    NC_ASSERT(nc_engine_new(crypto,&a,now,&engines[0])==NC_OK);
    NC_ASSERT(nc_engine_new(crypto,&b,now,&engines[1])==NC_OK);
    nc_test_exchange(engines[0],engines[1],now);
    const nc_settings *settings[]={&a,&b};nc_netplan p=plan();p.tun_routes[0].addr[3]=9;
    p.tun_writer_mode=NC_TUN_WRITER_THREAD;p.tun_writers=2;
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open_group(settings,2,&p,&io)==NC_OK);
    NC_ASSERT(nc_linux_set_engines(io,engines,2)==NC_OK);
    NC_ASSERT(!io->tunnel.tun_writer_secondary && nc_linux_tunnel_at(io,1)->tun_writer_secondary);
    for (unsigned target=0;target<2;++target) {
        unsigned sender=1-target;
        for (unsigned seq=0;seq<6;++seq) {
            uint8_t ip[44]={0},bytes[1600];nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
            nc_test_ip4(ip,sender==0);
            ip[2]=0;ip[3]=44;ip[9]=6;ip[32]=0x50;ip[33]=0x10;
            ip[40]=(uint8_t)((target ? 0x60u : 0x10u)+seq);
            nc_engine_tick(engines[sender],now);
            NC_ASSERT(nc_engine_enqueue(engines[sender],(nc_span){ip,sizeof ip},now)==NC_OK);
            NC_ASSERT(nc_engine_next(engines[sender],now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
            nc_engine_sent(engines[sender],NC_OK,now);
            nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);
        }
        /* Also send 2 UDP packets on each tunnel: below spill_depth they stay
         * consolidated on writer 1 for full sendmmsg batching. */
        for (unsigned seq=0;seq<2;++seq) {
            uint8_t ip[32]={0},bytes[1600];nc_buf wire={bytes,sizeof bytes,0};nc_kind kind;
            nc_test_ip4(ip,sender==0);
            ip[2]=0;ip[3]=32;ip[9]=17;ip[24]=0;ip[25]=12;
            ip[28]=(uint8_t)(0xa0u+target*4u+seq);
            nc_engine_tick(engines[sender],now);
            NC_ASSERT(nc_engine_enqueue(engines[sender],(nc_span){ip,sizeof ip},now)==NC_OK);
            NC_ASSERT(nc_engine_next(engines[sender],now,&wire,&kind)==NC_OK && kind==NC_TRANSPORT);
            nc_engine_sent(engines[sender],NC_OK,now);
            nc_test_rx((nc_span){wire.data,wire.len},nc_test_source,0);
        }
        nc_udp_refill_group(io,nc_linux_tunnel_at(io,target));
    }
    int pair[2]={-1,-1},original_tun=io->tun;sigset_t blocked,oldmask;
    sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&oldmask));
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    io->tun=pair[1];shard_dgram=pair[0];shard_udp_count=0;memset(shard_count,0,sizeof shard_count);memset(shard_tags,0,sizeof shard_tags);
    nc_test_poll_script(2,collect_sharded_tcp_packets);
    NC_ASSERT(nc_linux_run(io,engines[0])==0);
    NC_ASSERT(shard_count[0]==6 && shard_count[1]==6 && shard_udp_count==4);
    for (unsigned seq=0;seq<6;++seq)
        NC_ASSERT(shard_tags[0][seq]==(uint8_t)(0x10u+seq) && shard_tags[1][seq]==(uint8_t)(0x60u+seq));
    nc_tun_writer_stats first={0},second={0};
    NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&first));
    NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer2,&second));
    NC_ASSERT(first.delivered==10 && second.delivered==6 && !first.failed && !second.failed && !io->tun_spill_packets);
    io->tun=original_tun;NC_ASSERT(!close(pair[0]) && !close(pair[1]));
    nc_linux_close(io);
    for (unsigned i=0;i<2;++i) nc_engine_free(engines[i]);
    nc_crypto_free(crypto);
    NC_ASSERT(!pthread_sigmask(SIG_SETMASK,&oldmask,NULL) && !nc_test_open_fds());
}
static void rebind_a_retains_b_fifo_and_cancels_old_a(void) { check_rebind_preserves_b_fifo(false); }
static void fixed_rebind_a_retains_b_fifo(void) { check_rebind_preserves_b_fifo(true); }
const nc_test_case nc_multi_loop_tests[]={
    {"multi_loop","group_two_writers_shard_tcp_by_tunnel_fifo",group_two_writers_shard_tcp_by_tunnel_fifo},
    {"multi_loop","full_keyless_a_retries_while_b_sends",full_keyless_a_retries_while_b_sends},
    {"multi_loop","first_tun_draw_failure_retains_a_and_services_b",first_tun_draw_failure_retains_a_and_services_b},
    {"multi_loop","late_b_behind_stalled_a_gets_a_poll_deadline",late_b_behind_stalled_a_gets_a_poll_deadline},
    {"multi_loop","contended_full_a_drops_its_own_and_admits_b",contended_full_a_drops_its_own_and_admits_b},
    {"multi_loop","shared_sender_prelude_and_inline_sockets",shared_sender_preserves_each_engines_prelude_and_socket},
    {"multi_loop","shared_sender_loss_and_fatal_discard_retired_poll_fault",shared_sender_network_loss_and_fatal_recover_only_a},
    {"multi_loop","shared_sender_rebind_preserves_b",rebind_a_retains_b_fifo_and_cancels_old_a},
    {"multi_loop","shared_sender_fixed_rebind_preserves_b",fixed_rebind_a_retains_b_fifo},
    {"multi_loop","socket_rx_and_inline_one_two_writers",socket_local_rx_reaches_shared_writers},
    {"multi_loop","source_selector",select_exact_sources_and_malformed},
    {"multi_loop","dead_full_a_drops_b_accepts",dead_full_a_drops_and_b_accepts},
    {"multi_loop","live_full_a_holds_once",live_full_a_holds_exactly_once},
    {"multi_loop","expired_full_a_releases_shared_tun",expired_full_a_releases_shared_tun},
    {"multi_loop","shared_loop_fairness",shared_loop_visits_b_despite_dead_full_a},
    {"multi_loop","silent_b_rebinds_without_touching_a",silent_b_rebinds_without_touching_a},
    {"multi_loop","never_handshaked_b_keeps_socket",never_handshaked_b_keeps_socket},
    {"multi_loop","stale_send_keeps_shared_tun_packet",stale_group_send_keeps_admitted_packet},
    {"multi_loop","fixed_listen_port_rebind_stays_local",fixed_listen_port_rebind_stays_local},
    {"multi_loop","blocked_udp_icmp_does_not_spin",blocked_udp_icmp_does_not_spin},
    {"multi_loop","shared_writer_retry_before_poll_rotates",shared_writer_retry_before_poll_rotates},
    {"multi_loop","shared_gso_gate_uses_socket_local_drop_counters",shared_gso_gate_uses_socket_local_drop_counters},
    {"multi_loop","shared_gso_gate_samples_each_cheap_socket",shared_gso_gate_samples_each_cheap_socket},
    {"multi_loop","shared_gso_gate_reopens_while_idle",shared_gso_gate_reopens_while_idle},
};
const size_t nc_multi_loop_test_count=sizeof nc_multi_loop_tests/sizeof nc_multi_loop_tests[0];
