#define NC_LINUX_INTERNAL
#include "io.h"
#include "loop_wait.h"
#include "packet8.h"
#include "multi_report.h"
#include "nc/ip.h"
#include <inttypes.h>

#ifdef NC_UDP_NS_DIAG
static void udpns_report(const char *phase,const nc_udpns_snapshot *s) {
    int saved=errno;
    fprintf(stderr,"udp_ns_diag phase=%s namespace_inode=%" PRIu64 " monotonic_ns=%" PRIu64
        " present_mask=%" PRIu32 " error_mask=%" PRIu32 " rcvbuf_errors=%" PRIu64
        " in_errors=%" PRIu64 " in_csum_errors=%" PRIu64 " mem_errors=%" PRIu64
        " in_datagrams=%" PRIu64 " no_ports=%" PRIu64 "\n",phase,s->namespace_inode,s->monotonic_ns,
        s->present_mask,s->error_mask,s->values[NC_UDPNS_RCVBUF_ERRORS],s->values[NC_UDPNS_IN_ERRORS],
        s->values[NC_UDPNS_IN_CSUM_ERRORS],s->values[NC_UDPNS_MEM_ERRORS],s->values[NC_UDPNS_IN_DATAGRAMS],s->values[NC_UDPNS_NO_PORTS]);
    errno=saved;
}
#endif

static void thread_cpu_row(FILE *stream,const char *scope,const char *role,const nc_thread_cpu *cpu,uint64_t packets) {
    fprintf(stream,"thread_cpu %srole=%s user_us=%" PRIu64 " sys_us=%" PRIu64
        " vcsw=%" PRIu64 " ivcsw=%" PRIu64 " packets=%" PRIu64 " errors=%" PRIu64 " nice=%d sched=%s\n",
        scope,role,cpu->user_us,cpu->sys_us,cpu->vcsw,cpu->ivcsw,packets,cpu->errors,cpu->nice,
        cpu->sched==SCHED_IDLE ? "idle" : "other");
}
#ifdef NC_TESTING
/* Exercise the production formatter at the uint64 boundaries without adding
 * worker-side mutation hooks or touching a live packet counter. */
void nc_test_thread_cpu_row(FILE *stream,const char *role,uint64_t user_us,uint64_t sys_us,
        uint64_t vcsw,uint64_t ivcsw,uint64_t packets,uint64_t errors,int nice) {
    nc_thread_cpu cpu={user_us,sys_us,vcsw,ivcsw,errors,nice,SCHED_OTHER};
    thread_cpu_row(stream,"",role,&cpu,packets);
}
#endif
static void thread_cpu_report(nc_linux *io,nc_linux_tunnel *t,const nc_udp_sender_stats *sender) {
    nc_thread_cpu owner={0},rx={0};nc_tun_writer_stats writer={0},writer2={0};
    if (io->tun_writer) (void)nc_tun_writer_statistics(io->tun_writer,&writer);
    if (io->tun_writer2) (void)nc_tun_writer_statistics(io->tun_writer2,&writer2);
    if (t->rx_worker) (void)nc_rx_worker_cpu(t->rx_worker,&rx);
    nc_thread_cpu_capture(&owner);
    const nc_thread_cpu *roles[]={&owner,&writer.cpu,&writer2.cpu,&sender->cpu,&rx};
    const char *names[]={"owner","writer","writer2","sender","rx"};
    uint64_t owner_packets=t->udp_rx_messages;
    for (size_t id=1;id<io->tunnel_count;++id)
        nc_counter_add(&owner_packets,nc_linux_tunnel_at(io,id)->udp_rx_messages);
    const uint64_t packets[]={owner_packets,writer.delivered,writer2.delivered,
        sender->packets,t->rx_worker ? t->udp_rx_messages : 0};
    for (unsigned i=0;i<5;++i) thread_cpu_row(stderr,"",names[i],roles[i],packets[i]);
    /* Only the crypto pools belong to a single member. Report their lifetime
     * rusage after join, without attributing shared owner or writer time. */
    for (size_t id=0;id<io->tunnel_count;++id) {
        const nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
        char scope[32]="";
        if (io->tunnel_count>1) (void)snprintf(scope,sizeof scope,"tunnel=%zu ",id);
        nc_rx_decrypt_stats dstats={0};
        if (member->rx_decrypt && nc_rx_decrypt_statistics(member->rx_decrypt,&dstats)==0) {
            for (unsigned i=0;i<io->rx_decrypt_workers;++i)
                thread_cpu_row(stderr,scope,i ? "decrypt2" : "decrypt",&dstats.cpu[i],dstats.worker_packets[i]);
        }
        nc_tx_encrypt_stats estats={0};
        if (member->tx_encrypt && nc_tx_encrypt_statistics(member->tx_encrypt,&estats)==0) {
            for (unsigned i=0;i<io->tx_encrypt_workers;++i)
                thread_cpu_row(stderr,scope,i==0 ? "encrypt" : i==1 ? "encrypt2" : "encrypt3",&estats.cpu[i],estats.worker_packets[i]);
        }
    }
    if (io->diag_idle_burner) {
        thread_cpu_row(stderr,"","burner",&io->burner_cpu,0);
        fprintf(stderr,"io_diag burner_iterations=%" PRIu64 "\n",io->burner_iterations);
    }
}

static __attribute__((noinline, cold)) void reason(const char *field,nc_status status) {
    fprintf(stderr,"drop field=%s line=0 code=%d\n",field,(int)status);
}
static void packet_gso_merge(nc_tun_packet_gso_stats *to,const nc_tun_packet_gso_stats *from) {
    nc_counter_add(&to->frames,from->frames);nc_counter_add(&to->segments,from->segments);
    if (from->max_segments>to->max_segments) to->max_segments=from->max_segments;
    nc_counter_add(&to->refuse_csum,from->refuse_csum);nc_counter_add(&to->refuse_seq,from->refuse_seq);
    nc_counter_add(&to->refuse_flow,from->refuse_flow);nc_counter_add(&to->refuse_size,from->refuse_size);
    nc_counter_add(&to->refuse_window,from->refuse_window);nc_counter_add(&to->busy_skips,from->busy_skips);
    nc_counter_add(&to->drop_skips,from->drop_skips);
    nc_counter_add(&to->send_errors,from->send_errors);
    if (from->last_errno) to->last_errno=from->last_errno;
}
/* Diagnostic snapshots never read the worker's ordinary, join-only stats.
 * Each writer publishes a coherent atomic mirror only with --diag-tcp. */
static nc_tcp_writer_diag tcp_writer_snapshot(const nc_linux *io) {
    nc_tcp_writer_diag a={0},b={0};
    nc_tun_writer_tcp_diag_snapshot(io->tun_writer,&a);
    nc_tun_writer_tcp_diag_snapshot(io->tun_writer2,&b);
#define ADD(field) nc_counter_add(&a.field,b.field)
    ADD(frames);ADD(segments);ADD(end_batch);ADD(refuse_csum);ADD(refuse_size);
    ADD(refuse_window);ADD(busy_skips);ADD(packet_frames);ADD(gso_psh_inner);
    for (unsigned i=0;i<6;++i) {ADD(hist[i]);ADD(flow[i]);ADD(batch[i]);}
    for (unsigned i=0;i<2;++i) ADD(seq[i]);
#undef ADD
    return a;
}
static void tcp_diag_values(FILE *stream,const char *name,const uint64_t *values,size_t count) {
    fprintf(stream," %s=",name);
    for (size_t i=0;i<count;++i) fprintf(stream,"%s%" PRIu64,i ? "," : "",values[i]);
}
static void tcp_diag_time(FILE *stream,nc_time now) {
    uint64_t real_ms=now.unix_sec>UINT64_MAX/1000 ? UINT64_MAX : now.unix_sec*1000;
    nc_counter_add(&real_ms,now.unix_nsec/1000000);
    fprintf(stream," mono_ms=%" PRIu64 " real_ms=%" PRIu64,now.mono_ms,real_ms);
}
static void tcp_diag_row(FILE *stream,const nc_linux *io,const nc_linux_tunnel *t,const nc_tcp_writer_diag *w,
        bool tick,nc_time now,uint64_t udp_rx_drops,bool drops_ok) {
    const nc_tcp_rx_diag *r=&t->tcp_rx_diag;
    const uint64_t refuse[]={w->refuse_csum,w->refuse_size,w->refuse_window,w->busy_skips};
    const uint64_t order[]={r->in_order,r->gap,r->old,r->overlap,r->new_flow};
    fputs(tick ? "io_diag_tick" : "io_diag tcp_diag",stream);
    if (tick) tcp_diag_time(stream,now);
    tcp_diag_values(stream,"order",order,5);
    const nc_wg_rx_diag *g=&t->wg_rx_diag;
    fprintf(stream," wg_in=%" PRIu64 " wg_ahead=%" PRIu64 " wg_late=%" PRIu64,
        g->in_order,g->ahead,g->late);
    tcp_diag_values(stream,"wg_dist",g->dist,6);
    tcp_diag_values(stream,"wg_delay",g->delay,7);
    fprintf(stream," wg_same=%" PRIu64 " wg_late_tcp=%" PRIu64 " wg_late_tcp_old=%" PRIu64
        " wg_keepalive=%" PRIu64 " wg_epochs=%" PRIu64,
        g->same,g->late_tcp,g->late_tcp_old,g->keepalive,g->epochs);
    if (tick) {
        /* Live writer frames have not yet been folded into the owner totals. */
        uint64_t packet_frames=io->tun_packet_frames;
        nc_counter_add(&packet_frames,w->packet_frames);
        /* Tick names carry a t_ prefix: S1 requires each final counter, such
         * as udp_rx_drops, exactly once in the whole client journal. */
        fprintf(stream," t_inline_tcp=%" PRIu64 " t_owner_frames=%" PRIu64
            " t_packet_frames=%" PRIu64 " t_udp_rx_drops=%" PRIu64 " t_udp_rx_drops_ok=%u",
            io->tun_idle_inline_tcp,io->tun_packet_owner_frames,packet_frames,udp_rx_drops,(unsigned)drops_ok);
    }
    fputc('\n',stream);
    /* Full uint64 counters exceed the RouterOS line limit when combined.
     * Keep both complete numeric rows; their timestamps identify one tick. */
    fputs(tick ? "io_diag_tick_writer" : "io_diag tcp_diag_writer",stream);
    if (tick) tcp_diag_time(stream,now);
    fprintf(stream," frames=%" PRIu64 " segments=%" PRIu64,w->frames,w->segments);
    tcp_diag_values(stream,"hist",w->hist,6);
    fprintf(stream," end_batch=%" PRIu64,w->end_batch);
    tcp_diag_values(stream,"flow",w->flow,6);
    tcp_diag_values(stream,"seq",w->seq,2);
    tcp_diag_values(stream,"refuse",refuse,4);
    if (!tick) {
        tcp_diag_values(stream,"rx",r->service_hist,6);
        tcp_diag_values(stream,"batch",w->batch,6);
    }
    if (io->tun_writer_gso_psh) fprintf(stream," gso_psh_inner=%" PRIu64,w->gso_psh_inner);
    fputc('\n',stream);
}
#ifdef NC_TESTING
void nc_test_tcp_diag_row(FILE *stream,const nc_linux *io,const nc_tcp_writer_diag *writer,
        bool tick,nc_time now,uint64_t udp_rx_drops,bool drops_ok) {
    tcp_diag_row(stream,io,&io->tunnel,writer,tick,now,udp_rx_drops,drops_ok);
}
#endif
static uint64_t tcp_diag_next(uint64_t now,unsigned interval) {
    return interval>UINT64_MAX-now ? UINT64_MAX : now+interval;
}
static void tcp_diag_tick(nc_linux *io,nc_linux_tunnel *t,nc_time now) {
    int saved=errno;
    nc_tcp_writer_diag w=tcp_writer_snapshot(io);
    nc_udp_diagnostics d=nc_linux_udp_diagnostics(t);
    tcp_diag_row(stderr,io,t,&w,true,now,d.rx_drops,d.drops_ok);
    if (t->rx_reorder) nc_rx_reorder_row(stderr,t->rx_reorder,true,now.mono_ms);
    errno=saved;
}
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
struct tun_idle_busy_wait {
    nc_linux *io;
    nc_clock_cache *clock;
};
static void tun_idle_busy_before_wait(void *context) {
    struct tun_idle_busy_wait *wait=context;
    nc_tun_idle_busy_poll(wait->io,wait->clock);
}
#endif
static bool fatal(nc_status status) {
    return status==NC_CRYPTO || status==NC_NOMEM || status==NC_SYS || status==NC_INVALID;
}
static __attribute__((noinline, cold)) void owner_tx_failure(nc_linux *io,nc_linux_tunnel *t,nc_status status) {
    /* A transient construction failure has no published output. Let the
     * engine retry without interrupting the other tunnels, but remember
     * the failure through socket replacement and ordinary signal shutdown. */
    io->engine_tx_failed=true;
    if (io->tunnel_count==1) reason("engine_TX",status);
    else for (size_t id=0;id<io->tunnel_count;++id) if (nc_linux_tunnel_at(io,id)==t) {
        fprintf(stderr,"drop field=engine_TX line=0 code=%d tunnel=%zu\n",(int)status,id);
        break;
    }
}
static __attribute__((noinline, cold)) void next_failure(nc_linux *io,nc_linux_tunnel *t,nc_status status) {
    /* A timer error is reported first and consumes no challenge. */
    if (!nc_engine_cookie_waiting(t->engine)) {
        t->cookie_associated=false; t->cookie_to=(nc_endpoint){0};
    }
    if (fatal(status)) owner_tx_failure(io,t,status);
}
static void io_drop(nc_linux *io,const char *field,nc_status status) {
    nc_counter_add(&io->drops,1);
    if (__builtin_expect(fatal(status),0)) reason(field,status);
}
static int timeout_ms(uint64_t deadline,uint64_t now) {
    if (deadline<=now) return 1;
    uint64_t delta=deadline-now; return delta>1000 ? 1000 : (int)delta;
}
static inline uint64_t tunnel_tx_deadline(const nc_linux_tunnel *t) {
    if (__builtin_expect(t->udp<0,0)) return t->udp_retry_due;
    /* Even a partially occupied ring blocks inline control. Wait for its
     * head (or sender capacity), but keep timers and offloadable IP live. */
    if (t->tx_encrypt) {
        uint32_t in_flight=nc_tx_encrypt_in_flight(t->tx_encrypt);
        if (in_flight) return nc_engine_tx_backlog_deadline(t->engine,in_flight>=NC_TX_ENCRYPT_CAP);
    }
    return nc_engine_deadline(t->engine);
}
static uint64_t status_next(uint64_t now,unsigned interval) {
    uint64_t step=(uint64_t)interval*1000;
    return step>UINT64_MAX-now ? UINT64_MAX : now+step;
}
static void print_status(const nc_engine *e,uint64_t now,uint64_t started) {
    nc_stats stats; nc_engine_stats(e,&stats);
    const char *state=stats.state==NC_ESTABLISHED || stats.state==NC_REKEYING ? "established" :
        stats.state==NC_HANDSHAKING ? "handshaking" : "idle";
    fprintf(stdout,"status uptime_s=%" PRIu64 " state=%s handshake_age_s=",(now-started)/1000,state);
    if (stats.handshake_seen && now>=stats.handshake_ms)
        fprintf(stdout,"%" PRIu64,(now-stats.handshake_ms)/1000);
    else fputs("-1",stdout);
    fprintf(stdout," handshakes=%" PRIu64 " rekeys=%" PRIu64 " rx_bytes=%" PRIu64
        " tx_bytes=%" PRIu64 " rx_packets=%" PRIu64 " tx_packets=%" PRIu64 " drops=%" PRIu64 "\n",
        stats.handshakes,stats.rekeys,stats.rx_bytes,stats.tx_bytes,stats.rx,stats.tx,stats.drops);
    fflush(stdout);
}
static int affinity_auto_unpin(nc_linux *io) {
    int error=0;
    if (io->cpu_affinity_owner_only && nc_linux_affinity_restore(io)<0) error=errno;
    if (!io->cpu_affinity_owner_only && io->affinity_sender_cpu>=0 && io->udp_sender && !nc_udp_sender_joined(io->udp_sender)) {
        if (nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original)<0) error=errno;
    }
    if (!io->cpu_affinity_owner_only && io->affinity_writer2_cpu>=0 && io->tun_writer2) {
        if (nc_tun_writer_repin(io->tun_writer2,-1,&io->cpu_original)<0) error=errno;
    }
    if (!io->cpu_affinity_owner_only && io->affinity_writer_cpu>=0 && io->tun_writer) {
        if (nc_tun_writer_repin(io->tun_writer,-1,&io->cpu_original)<0) error=errno;
    }
    if (!io->cpu_affinity_owner_only && io->cpu_decrypt_mask_active &&
        io->tunnel.rx_decrypt && !nc_rx_decrypt_joined(io->tunnel.rx_decrypt)) {
        if (nc_rx_decrypt_set_mask(io->tunnel.rx_decrypt,&io->cpu_original)==0) io->cpu_decrypt_mask_active=false;
        else if (!error) error=errno;
    }
    if (!io->cpu_affinity_owner_only && io->cpu_encrypt_mask_active &&
        io->tunnel.tx_encrypt && !nc_tx_encrypt_joined(io->tunnel.tx_encrypt)) {
        if (nc_tx_encrypt_set_mask(io->tunnel.tx_encrypt,&io->cpu_original)==0) io->cpu_encrypt_mask_active=false;
        else if (!error) error=errno;
    }
    if (!io->cpu_affinity_owner_only && io->cpu_owner_active) {
        if (nc_cpu_affinity_restore(&io->cpu_original)==0) io->cpu_owner_active=false;
        else if (!error) error=errno;
    }
    io->affinity_owner_cpu=io->affinity_writer_cpu=io->affinity_sender_cpu=io->affinity_writer2_cpu=io->affinity_decrypt_cpu=io->affinity_decrypt2_cpu=io->affinity_encrypt_cpu=io->affinity_encrypt2_cpu=io->affinity_encrypt3_cpu=-1;
    io->cpu_auto_collision=false;
    return error;
}
void nc_linux_affinity_auto_disable(nc_linux *io,int error) {
    /* Exactly one report, including a failed rollback; continue to service the
     * tunnel. Retain cpu_owner_active if rollback failed so exit retries it. */
    io->cpu_auto_disabled=true;
    (void)affinity_auto_unpin(io);
    fprintf(stderr,"io_diag affinity_auto_disabled=1 errno=%d\n",error ? error : EIO);
}
static void affinity_auto_owner_check(nc_linux *io,int incoming,int owner) {
    bool collision=incoming==io->affinity_owner_cpu;
    bool sender_missing=io->cpu_affinity_others_excl && io->udp_sender && !io->cpu_sender_mask_active;
    bool relocate=io->affinity_owner_cpu<0 || sender_missing || (collision && io->cpu_auto_collision);
    io->cpu_auto_collision=collision;
    if (!relocate || (owner==io->affinity_owner_cpu && !sender_missing)) return;
    if (nc_cpu_affinity_set_tid(0,(unsigned)owner)<0) {
        nc_linux_affinity_auto_disable(io,errno);return;
    }
    io->cpu_owner_active=true;
    if (io->cpu_affinity_others_excl) {
        nc_cpu_mask mask=nc_cpu_affinity_others(&io->cpu_original,(unsigned)owner);
        int single=nc_cpu_mask_single(&mask);
        if (io->tun_writer) {
            io->cpu_writer_mask_active=true;
            if (nc_tun_writer_set_mask(io->tun_writer,&mask)<0) {
                nc_linux_affinity_auto_disable(io,errno);return;
            }
            io->affinity_writer_cpu=single;
        }
        if (io->udp_sender) {
            io->cpu_sender_mask_active=true;
            if (nc_udp_sender_set_mask(io->udp_sender,&mask)<0) {
                nc_linux_affinity_auto_disable(io,errno);return;
            }
            io->affinity_sender_cpu=single;
        }
        if (io->tun_writer2) {
            io->cpu_writer2_mask_active=true;
            if (nc_tun_writer_set_mask(io->tun_writer2,&mask)<0) {
                nc_linux_affinity_auto_disable(io,errno);return;
            }
            io->affinity_writer2_cpu=single;
        }
        if (io->tunnel.rx_decrypt) {
            io->cpu_decrypt_mask_active=true;
            if (nc_rx_decrypt_set_mask(io->tunnel.rx_decrypt,&mask)<0) {
                nc_linux_affinity_auto_disable(io,errno);return;
            }
            io->affinity_decrypt_cpu=single;
            if (io->rx_decrypt_workers==2) io->affinity_decrypt2_cpu=single;
        }
        if (io->tunnel.tx_encrypt) {
            io->cpu_encrypt_mask_active=true;
            if (nc_tx_encrypt_set_mask(io->tunnel.tx_encrypt,&mask)<0) {
                nc_linux_affinity_auto_disable(io,errno);return;
            }
            io->affinity_encrypt_cpu=single;
            if (io->tx_encrypt_workers>=2) io->affinity_encrypt2_cpu=single;
            if (io->tx_encrypt_workers>=3) io->affinity_encrypt3_cpu=single;
        }
    }
    io->affinity_owner_cpu=owner;
    io->cpu_auto_collision=false;
    nc_counter_add(&io->affinity_auto_moves,1);
}
void nc_linux_affinity_auto_check(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms) {
    if (!io || !io->cpu_affinity_auto || io->cpu_auto_disabled ||
        t->udp_rx_messages==io->cpu_auto_rx_seen) return;
    if (io->cpu_auto_checked && (now_ms<io->cpu_auto_check_ms ||
        now_ms-io->cpu_auto_check_ms<5000)) return;
    io->cpu_auto_checked=true;io->cpu_auto_check_ms=now_ms;
    io->cpu_auto_rx_seen=t->udp_rx_messages;
    int incoming=-1;socklen_t len=sizeof incoming;
    if (getsockopt(t->udp,SOL_SOCKET,SO_INCOMING_CPU,&incoming,&len)<0 || len!=sizeof incoming) {
        nc_linux_affinity_auto_disable(io,len==sizeof incoming ? errno : EIO);return;
    }
    nc_cpu_choice choice=nc_cpu_affinity_choose(incoming,&io->cpu_original,io->tun_writer!=NULL,io->udp_sender!=NULL);
    io->affinity_incoming_cpu=incoming<0 ? -1 : incoming;
    if (choice.owner<0) {
        int error=affinity_auto_unpin(io);
        if (error) nc_linux_affinity_auto_disable(io,error);
        return;
    }
    if (io->cpu_affinity_owner_only) { affinity_auto_owner_check(io,incoming,choice.owner);return; }
    /* Keep auto's owner/first-writer choice. Packing changes only helpers,
     * including on relocation and after a sender restarts on a new socket. */
    if (io->cpu_affinity_pack && io->udp_sender)
        choice.sender=io->tun_writer ? choice.writer : choice.owner;
    int writer2=io->tun_writer2 ? (io->cpu_affinity_pack ? choice.writer :
        nc_cpu_affinity_writer2(incoming,&io->cpu_original,choice,io->udp_sender!=NULL)) : -1;
    bool pinned=io->affinity_owner_cpu>=0;
    bool collision=incoming==io->affinity_owner_cpu || incoming==io->affinity_writer_cpu || incoming==io->affinity_sender_cpu || incoming==io->affinity_writer2_cpu;
    bool relocate=!pinned || (io->udp_sender && io->affinity_sender_cpu<0) ||
        (io->tun_writer2 && io->affinity_writer2_cpu<0) || (collision && io->cpu_auto_collision);
    io->cpu_auto_collision=collision;
    if (!relocate || (choice.owner==io->affinity_owner_cpu && choice.writer==io->affinity_writer_cpu &&
        choice.sender==io->affinity_sender_cpu && writer2==io->affinity_writer2_cpu)) return;
    /* Owner first; any failure restores both roles. The writer's live TID is
     * immutable until STOP/join, so relocation has no worker mutex boundary. */
    if (nc_cpu_affinity_set_tid(0,(unsigned)choice.owner)<0) {
        nc_linux_affinity_auto_disable(io,errno);return;
    }
    io->cpu_owner_active=true;
    if (io->tun_writer && nc_tun_writer_repin(io->tun_writer,choice.writer,&io->cpu_original)<0) {
        /* The failed set may follow an older successful writer assignment. */
        int error=errno;
        (void)nc_tun_writer_repin(io->tun_writer,-1,&io->cpu_original);
        nc_linux_affinity_auto_disable(io,error);return;
    }
    if (io->tun_writer) io->affinity_writer_cpu=choice.writer;
    if (io->udp_sender && nc_udp_sender_repin(io->udp_sender,choice.sender,&io->cpu_original)<0) {
        int error=errno;
        (void)nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original);
        nc_linux_affinity_auto_disable(io,error);return;
    }
    if (io->udp_sender) io->affinity_sender_cpu=choice.sender;
    if (io->tun_writer2 && nc_tun_writer_repin(io->tun_writer2,writer2,&io->cpu_original)<0) {
        int error=errno;
        (void)nc_tun_writer_repin(io->tun_writer2,-1,&io->cpu_original);
        nc_linux_affinity_auto_disable(io,error);return;
    }
    if (io->tunnel.rx_decrypt) {
        nc_cpu_mask others=nc_cpu_affinity_others(&io->cpu_original,(unsigned)choice.owner);
        io->cpu_decrypt_mask_active=true;
        if (nc_rx_decrypt_set_mask(io->tunnel.rx_decrypt,&others)<0) {
            int error=errno;
            (void)nc_rx_decrypt_set_mask(io->tunnel.rx_decrypt,&io->cpu_original);
            nc_linux_affinity_auto_disable(io,error);return;
        }
        int single=nc_cpu_mask_single(&others);
        io->affinity_decrypt_cpu=single;
        if (io->rx_decrypt_workers==2) io->affinity_decrypt2_cpu=single;
    }
    if (io->tunnel.tx_encrypt) {
        nc_cpu_mask others=nc_cpu_affinity_others(&io->cpu_original,(unsigned)choice.owner);
        io->cpu_encrypt_mask_active=true;
        if (nc_tx_encrypt_set_mask(io->tunnel.tx_encrypt,&others)<0) {
            int error=errno;
            (void)nc_tx_encrypt_set_mask(io->tunnel.tx_encrypt,&io->cpu_original);
            nc_linux_affinity_auto_disable(io,error);return;
        }
        int single=nc_cpu_mask_single(&others);
        io->affinity_encrypt_cpu=single;
        if (io->tx_encrypt_workers>=2) io->affinity_encrypt2_cpu=single;
        if (io->tx_encrypt_workers>=3) io->affinity_encrypt3_cpu=single;
    }
    io->affinity_owner_cpu=choice.owner;io->affinity_writer_cpu=choice.writer;io->affinity_sender_cpu=choice.sender;
    io->affinity_writer2_cpu=writer2;
    io->cpu_auto_collision=false;
    nc_counter_add(&io->affinity_auto_moves,1);
}
#ifdef NC_CPU_ATTRIBUTION_DIAG
static void cpu_checkpoint_failure(nc_linux *io) {
    if (io->cpu_notes.checkpoint_failures<UINT32_MAX) ++io->cpu_notes.checkpoint_failures;
}
/* Round the callback END upward to milliseconds. The next existing engine
 * clock must reach that value plus 1000; no catch-up and no packet clock. */
static bool cpu_checkpoint_next(uint64_t now_ms,uint64_t *due_ms) {
    struct timespec end;
    if (clock_gettime(CLOCK_MONOTONIC,&end)<0 || end.tv_sec<0 ||
        end.tv_nsec<0 || end.tv_nsec>=1000000000L ||
        (uint64_t)end.tv_sec>UINT64_MAX/1000) return false;
    uint64_t ms=(uint64_t)end.tv_sec*1000;
    uint64_t fraction=((uint64_t)end.tv_nsec+999999)/1000000;
    if (fraction>UINT64_MAX-ms) return false;
    ms+=fraction;
    if (ms<now_ms || ms>UINT64_MAX-1000) return false;
    *due_ms=ms+1000; return true;
}
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
static nc_mw_role *mw_owner(nc_linux *io) { return io->mw_owner.begun ? &io->mw_owner : NULL; }
static nc_mw_outcome mw_outcome(nc_status status) {
    return status==NC_OK ? NC_MW_RESULT_OK : status==NC_AGAIN ? NC_MW_RESULT_AGAIN : NC_MW_RESULT_ERROR;
}
static int writer_kick(nc_linux *io) {
    nc_mw_role *owner=mw_owner(io);
    nc_mw_token t=nc_mw_enter(owner,NC_MW_NOTIFY,(nc_mw_tag){0});
    int result=nc_tun_writer_kick_observed(io->tun_writer,owner);
    nc_mw_leave(owner,t,result ? NC_MW_RESULT_ERROR : NC_MW_RESULT_OK);return result;
}
static int writer_acknowledge(nc_linux *io,nc_tun_writer *writer) {
    nc_mw_role *owner=mw_owner(io);
    nc_mw_token t=nc_mw_enter(owner,NC_MW_NOTIFY,(nc_mw_tag){0});
    int result=nc_tun_writer_acknowledge_observed(writer,owner);
    nc_mw_leave(owner,t,result ? NC_MW_RESULT_ERROR : NC_MW_RESULT_OK);return result;
}
#else
static int writer_kick(nc_linux *io) {
    int first=nc_tun_writer_kick(io->tun_writer),saved=errno;
    /* Each queue owns its own need_kick; always service both, even if one
     * notification failed, so shutdown never strands the other worker. */
    int second=io->tun_writer2 ? nc_tun_writer_kick(io->tun_writer2) : 0;
    if (first<0) errno=saved;
    return first<0 || second<0 ? -1 : 0;
}
#define writer_acknowledge(io,writer) nc_tun_writer_acknowledge(writer)
#endif
/* Keep one base pointer in N=1 helpers. These shared bodies specialize at
 * compile time into ordinary single/group wrappers; only group wrappers take
 * an independent tunnel. Do not force the whole delivery chain into RX. */
static inline __attribute__((always_inline)) nc_status deliver_target_once_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,nc_tun_pending_target target,bool probe,bool single) {
    if (single) t=&io->tunnel;
#ifndef NC_MATCHED_WINDOW_DIAG
    (void)t;
#endif
    if (target==NC_TUN_PENDING_INLINE) {
        nc_status status=nc_tun_owner_write(io,ip);
#ifdef NC_MATCHED_WINDOW_DIAG
        if (status!=NC_AGAIN) nc_mw_count(mw_owner(io),status==NC_OK ? NC_MW_DELIVERED : NC_MW_FAILED,t->mw_pending_tag,1);
#endif
        return status;
    }
    if (target!=NC_TUN_PENDING_QUEUE) return NC_INVALID;
    if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
#ifdef NC_MATCHED_WINDOW_DIAG
    if (io->mw_owner.begun) {
        nc_mw_token token=nc_mw_enter(&io->mw_owner,NC_MW_ENQUEUE,t->mw_pending_tag);
        int result=probe ? nc_tun_writer_try_enqueue_observed(io->tun_writer,ip.data,ip.len,t->mw_pending_tag) :
            nc_tun_writer_enqueue_observed(io->tun_writer,ip.data,ip.len,t->mw_pending_tag);
        int error=errno;
        nc_mw_leave(&io->mw_owner,token,result==0 ? NC_MW_RESULT_OK : error==EAGAIN ? NC_MW_RESULT_AGAIN : NC_MW_RESULT_ERROR);
        nc_mw_count(&io->mw_owner,result==0 ? NC_MW_ENQUEUED : error==EAGAIN ? NC_MW_FULL : NC_MW_FAILED,t->mw_pending_tag,1);
        errno=error;return result==0 ? NC_OK : error==EAGAIN ? NC_AGAIN : NC_SYS;
    }
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_ENQUEUE);
    int result=probe ? nc_tun_writer_try_enqueue(io->tun_writer,ip.data,ip.len) :
        nc_tun_writer_enqueue(io->tun_writer,ip.data,ip.len);
    nc_pipeline_leave(&io->pipeline_profile,token);
    if (result==0) nc_pipeline_count(&io->pipeline_profile,NC_PIPELINE_ENQUEUED_PACKETS,1);
    if (result==0) return NC_OK;
#else
    if ((probe ? nc_tun_writer_try_enqueue(io->tun_writer,ip.data,ip.len) :
        nc_tun_writer_enqueue(io->tun_writer,ip.data,ip.len))==0) return NC_OK;
#endif
    return errno==EAGAIN ? NC_AGAIN : NC_SYS;
}
static nc_status deliver_target_once(nc_linux *io, nc_span ip, nc_tun_pending_target target, bool probe) {
    return deliver_target_once_impl(io, NULL, ip, target, probe, true);
}
static nc_status deliver_target_once_multi(
        nc_linux *io, nc_linux_tunnel *t, nc_span ip, nc_tun_pending_target target, bool probe) {
    return deliver_target_once_impl(io, t, ip, target, probe, false);
}
/* Only unaccepted IPv4 UDP may bypass a full queue. Keep the plaintext with
 * the owner on AGAIN; receive/retry performs the usual copy and wipe. */
static inline __attribute__((always_inline)) nc_status deliver_overflow_tun_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,bool single) {
    if (single) t=&io->tunnel;
    nc_status status=(single ? deliver_target_once(io, ip, NC_TUN_PENDING_INLINE, false) :
        deliver_target_once_multi(io, t, ip, NC_TUN_PENDING_INLINE, false));
    nc_counter_add(status==NC_OK ? &io->tun_overflow_inline_packets :
        status==NC_AGAIN ? &io->tun_overflow_inline_again : &io->tun_overflow_inline_errors,1);
    return status;
}
static nc_status deliver_overflow_tun(nc_linux *io, nc_span ip) {
    return deliver_overflow_tun_impl(io, NULL, ip, true);
}
static nc_status deliver_overflow_tun_multi(nc_linux *io, nc_linux_tunnel *t, nc_span ip) {
    return deliver_overflow_tun_impl(io, t, ip, false);
}
static inline __attribute__((always_inline)) nc_status deliver_target_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,nc_tun_pending_target target,bool single) {
    if (single) t=&io->tunnel;
    bool probe=target==NC_TUN_PENDING_QUEUE && io->tun_writer_overflow==NC_TUN_OVERFLOW_INLINE &&
        nc_ip_is_ipv4_udp(ip);
    nc_status status=(single ? deliver_target_once(io, ip, target, probe) : deliver_target_once_multi(io, t, ip, target, probe));
    if (probe && status==NC_AGAIN) {
        status=(single ? deliver_overflow_tun(io, ip) : deliver_overflow_tun_multi(io, t, ip));
        /* An inline refusal retains QUEUE as before. Before that packet can
         * sleep on ready, use ordinary admission to arm/recheck its queue;
         * a concurrent release can instead accept the packet immediately. */
        if (status==NC_AGAIN) status=(single ? deliver_target_once(io, ip, target, false) :
            deliver_target_once_multi(io, t, ip, target, false));
    }
    return status;
}
static nc_status deliver_target(nc_linux *io, nc_span ip, nc_tun_pending_target target) {
    return deliver_target_impl(io, NULL, ip, target, true);
}
static nc_status deliver_target_multi(nc_linux *io, nc_linux_tunnel *t, nc_span ip, nc_tun_pending_target target) {
    return deliver_target_impl(io, t, ip, target, false);
}
static unsigned tun_spill_depth(const nc_linux *io) {
    return io->tun_spill_depth ? io->tun_spill_depth : NC_TUN_SPILL_DEPTH;
}
static inline nc_tun_writer *tunnel_tcp_writer(const nc_linux *io,const nc_linux_tunnel *t,bool single) {
    return (!single && t && t->tun_writer_secondary && io->tun_writer2) ? io->tun_writer2 : io->tun_writer;
}
static nc_status deliver_two_queues(nc_linux *io,nc_tun_writer *primary,nc_tun_writer *secondary,
        nc_span ip,bool udp,bool spill,bool probe) {
    if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    nc_tun_writer *selected=spill ? secondary : primary;
    if ((probe ? nc_tun_writer_try_enqueue(selected,ip.data,ip.len) :
        nc_tun_writer_enqueue(selected,ip.data,ip.len))==0) {
        if (spill) nc_counter_add(&io->tun_spill_packets,1);
        return NC_OK;
    }
    if (errno!=EAGAIN) return NC_SYS;
    if (!udp) return NC_AGAIN;
    selected=spill ? primary : secondary;
    if ((probe ? nc_tun_writer_try_enqueue(selected,ip.data,ip.len) :
        nc_tun_writer_enqueue(selected,ip.data,ip.len))==0) return NC_OK;
    if (errno!=EAGAIN) return NC_SYS;
    return NC_AGAIN;
}
/* This path is selected once per receive service, outside the packet loop. */
static inline __attribute__((always_inline)) nc_status deliver_two_writers_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,bool single) {
    if (single) t=&io->tunnel;
    bool udp=nc_ip_is_ipv4_udp(ip);
    /* Keep UDP consolidated on tun_writer (spilling to tun_writer2 only past
     * spill_depth) for full sendmmsg batches; shard non-UDP (TCP) by tunnel
     * index in groups so concurrent TCP tunnels use both writers with strict
     * per-tunnel FIFO. */
    nc_tun_writer *primary=udp ? io->tun_writer : tunnel_tcp_writer(io,t,single);
    nc_tun_writer *secondary=primary==io->tun_writer ? io->tun_writer2 : io->tun_writer;
    bool spill=udp && nc_tun_writer_depth_at_least(primary,tun_spill_depth(io));
    bool probe=udp && io->tun_writer_overflow==NC_TUN_OVERFLOW_INLINE;
    nc_status status=deliver_two_queues(io,primary,secondary,ip,udp,spill,probe);
    if (probe && status==NC_AGAIN) {
        status=(single ? deliver_overflow_tun(io, ip) : deliver_overflow_tun_multi(io, t, ip));
        /* If inline also refuses, restore the ordinary two-queue admission
         * and waiter protocol before returning QUEUE backpressure. Neither
         * probe alone promises a wake; both queues may now have made room. */
        if (status==NC_AGAIN) status=deliver_two_queues(io,primary,secondary,ip,udp,spill,false);
    }
    return status;
}
static nc_status deliver_two_writers(nc_linux *io, nc_span ip) {
    return deliver_two_writers_impl(io, NULL, ip, true);
}
static nc_status deliver_two_writers_multi(nc_linux *io, nc_linux_tunnel *t, nc_span ip) {
    return deliver_two_writers_impl(io, t, ip, false);
}
static bool tun_writers_idle(const nc_linux *io,bool dual) {
    return nc_tun_writer_idle(io->tun_writer) && (!dual || nc_tun_writer_idle(io->tun_writer2));
}
/* The owner is the only producer. Acquired HEAD includes the completed write
 * and wipe, so neither queued nor in-flight TCP can be passed by this write.
 * Recheck after authentication before attempting the synchronous delivery. */
static inline __attribute__((always_inline)) nc_status deliver_idle_inline_tun_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,bool dual,bool single) {
    if (single) t=&io->tunnel;
    bool idle=tun_writers_idle(io,dual);
    unsigned remaining=0;
    /* The rest of a known short service may still occupy RX storage. New
     * records, an unfinished reader reservation or a lost drain observation
     * veto this write, including an EINTR retry of the same plaintext. */
    bool rx_idle=idle && io->tun_idle_inline_batch &&
        nc_udp_rx_short_batch(io,t,io->tun_idle_inline_left+1,&remaining);
    if (idle && !rx_idle) nc_counter_add(&io->tun_idle_inline_backlog,1);
    bool busy_allowed=nc_tun_idle_busy_allowed(io);
    bool tcp=io->tun_writer_idle_busy_tcp && nc_ip_is_tcp(ip);
    bool tcp_busy_allowed=!tcp || nc_tun_idle_busy_tcp_allowed(io);
    if (rx_idle && !busy_allowed) nc_counter_add(&io->tun_idle_inline_busy_refusals,1);
    if (rx_idle && !tcp_busy_allowed) nc_counter_add(&io->tun_idle_inline_tcp_busy_refusals,1);
    if (rx_idle && busy_allowed && tcp_busy_allowed) {
        nc_status status=(single ? deliver_target_once(io, ip, NC_TUN_PENDING_INLINE, false) :
            deliver_target_once_multi(io, t, ip, NC_TUN_PENDING_INLINE, false));
        int error=errno;
        if (status==NC_OK) {
            nc_counter_add(&io->tun_idle_inline_packets,1);
            if (tcp) nc_counter_add(&io->tun_idle_inline_tcp,1);
            if (io->tun_idle_inline_batch>io->tun_idle_inline_batch_max)
                io->tun_idle_inline_batch_max=io->tun_idle_inline_batch;
        }
        else if (status!=NC_AGAIN) nc_counter_add(&io->tun_idle_inline_errors,1);
        /* Match ordinary inline delivery on EINTR: keep its destination for
         * the owner retry. Only an unaccepted EAGAIN falls back to the FIFO. */
        if (status!=NC_AGAIN || (error!=EAGAIN && error!=EWOULDBLOCK)) {
            t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_INLINE : NC_TUN_PENDING_NONE;
            errno=error;return status;
        }
    }
    nc_counter_add(&io->tun_idle_inline_deferred,1);
    nc_status status=dual ? (single ? deliver_two_writers(io, ip) :
        deliver_two_writers_multi(io, t, ip)) : (single ? deliver_target(io, ip, NC_TUN_PENDING_QUEUE) : deliver_target_multi(io, t, ip, NC_TUN_PENDING_QUEUE));
    t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
    return status;
}
static nc_status deliver_idle_inline_tun(nc_linux *io, nc_span ip, bool dual) {
    return deliver_idle_inline_tun_impl(io, NULL, ip, dual, true);
}
static nc_status deliver_idle_inline_tun_multi(nc_linux *io, nc_linux_tunnel *t, nc_span ip, bool dual) {
    return deliver_idle_inline_tun_impl(io, t, ip, dual, false);
}
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
/* Speculative admission owns only unpublished storage. A failed reservation
 * leaves the legacy caller buffer available, including during backpressure. */
enum { NC_RES_SPILLED=1u, NC_RES_CHECKED_SPILL=2u };
static nc_tun_writer *reserve_tun_ip(nc_linux *io,const nc_linux_tunnel *t,nc_buf *ip,
        bool dual,bool single,bool known_udp_valid,bool known_udp,uint8_t *reserve_flags,
        uint8_t *secondary_skip) {
    if (reserve_flags) *reserve_flags=0;
    if (io->tun_writer_mode!=NC_TUN_WRITER_THREAD) return NULL;
    bool expect_udp=known_udp_valid ? known_udp : !t->rx_last_non_udp;
    bool tcp_shard=dual && !single && t && t->tun_writer_secondary && !expect_udp;
    nc_tun_writer *primary=tcp_shard ? io->tun_writer2 : io->tun_writer;
    nc_tun_writer *secondary=primary==io->tun_writer ? io->tun_writer2 : io->tun_writer;
    bool skip_sec=secondary_skip && *secondary_skip>0;
    if (skip_sec) --*secondary_skip;
    bool check_spill=dual && expect_udp && !tcp_shard;
    bool spill=check_spill && !skip_sec &&
        nc_tun_writer_depth_at_least(primary,tun_spill_depth(io));
    nc_tun_writer *selected=spill ? secondary : primary;
    nc_buf slot={0};
    if (nc_tun_writer_try_reserve(selected,&slot)==0) {
        if (reserve_flags) *reserve_flags=(uint8_t)((check_spill ? NC_RES_CHECKED_SPILL : 0u) |
            (spill ? NC_RES_SPILLED : 0u));
        *ip=slot;return selected;
    }
    if (errno!=EAGAIN || !dual) return NULL;
    if (spill && secondary_skip) *secondary_skip=7u;
    selected=spill ? primary : secondary;
    if (nc_tun_writer_try_reserve(selected,&slot)==0) {
        if (reserve_flags) *reserve_flags=(uint8_t)((check_spill ? NC_RES_CHECKED_SPILL : 0u) |
            (!spill && skip_sec && check_spill ? NC_RES_SPILLED : 0u));
        *ip=slot;return selected;
    }
    return NULL;
}
static nc_status commit_tun_ip(nc_tun_writer **reserved,nc_buf *ip) {
    if (nc_tun_writer_commit(*reserved,ip->len)<0) return NC_SYS;
    /* Publication transfers the bytes to the worker, which may erase them
     * immediately. The owner must never read or wipe this span again. */
    *reserved=NULL;*ip=(nc_buf){0};return NC_OK;
}
static nc_status deliver_reserved_tun(nc_linux *io,const nc_linux_tunnel *t,
        nc_tun_writer **reserved,nc_buf *ip,bool dual,bool single,uint8_t reserve_flags) {
    if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    if (!dual) return commit_tun_ip(reserved,ip);
    nc_span packet={ip->data,ip->len};
    bool udp=nc_ip_is_ipv4_udp(packet);
    if (udp && (reserve_flags&NC_RES_CHECKED_SPILL)) {
        /* UDP already chose writer 1 vs spill writer 2 at reserve time; commit
         * directly without repeating depth/probe cross-core atomic loads. */
        nc_status status=commit_tun_ip(reserved,ip);
        if (status==NC_OK && (reserve_flags&NC_RES_SPILLED)) nc_counter_add(&io->tun_spill_packets,1);
        return status;
    }
    /* Non-UDP stays on the tunnel's sharded writer for strict FIFO; a UDP
     * packet transitioning out of a TCP burst checks spill depth once here. */
    nc_tun_writer *primary=udp ? io->tun_writer : tunnel_tcp_writer(io,t,single);
    nc_tun_writer *secondary=primary==io->tun_writer ? io->tun_writer2 : io->tun_writer;
    bool spill=udp && nc_tun_writer_depth_at_least(primary,tun_spill_depth(io));
    nc_tun_writer *selected=spill ? secondary : primary;
    nc_status status;
    if (selected==*reserved) status=commit_tun_ip(reserved,ip);
    else if ((udp ? nc_tun_writer_try_enqueue(selected,packet.data,packet.len) :
        nc_tun_writer_enqueue(selected,packet.data,packet.len))==0) status=NC_OK;
    else {
        if (errno!=EAGAIN) return NC_SYS;
        if (!udp) return NC_AGAIN;
        return commit_tun_ip(reserved,ip);
    }
    if (status==NC_OK && spill) nc_counter_add(&io->tun_spill_packets,1);
    return status;
}
#endif
static void release_tun_ip(nc_tun_writer *reserved,nc_buf ip) {
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
    if (reserved) { (void)nc_tun_writer_release(reserved,ip.len);return; }
#else
    (void)reserved;
#endif
    if (ip.len) nc_wipe(ip.data,ip.len);
}
/* Experimental full L3 length cutoff; no new per-packet clocks or queues. */
#define NC_TUN_ADAPTIVE_INLINE_MAX 512u
static inline __attribute__((always_inline)) nc_status deliver_legacy_tun_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,bool single) {
    if (single) t=&io->tunnel;
    bool queued=io->tun_writer_mode==NC_TUN_WRITER_THREAD ||
        ((io->tun_writer_mode==NC_TUN_WRITER_UDP_THREAD || io->tun_writer_mode==NC_TUN_WRITER_UDP_HYBRID ||
          io->tun_writer_mode==NC_TUN_WRITER_UDP_ADAPTIVE || io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8) &&
         (io->tun_offload_tcp || nc_ip_is_ipv4_udp(ip)));
    bool try_inline=io->tun_writer_mode==NC_TUN_WRITER_UDP_HYBRID ||
        ((io->tun_writer_mode==NC_TUN_WRITER_UDP_ADAPTIVE || io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8) &&
         ip.len<=NC_TUN_ADAPTIVE_INLINE_MAX);
    if (queued && try_inline && nc_tun_writer_idle(io->tun_writer)) {
        /* The producer alone admits packets. idle's acquired HEAD includes
         * the completed worker write, so even a short TCP ACK cannot pass a
         * queued/in-flight TCP segment when TCP offload selects this FIFO. */
        nc_status status=(single ? deliver_target(io, ip, NC_TUN_PENDING_INLINE) :
            deliver_target_multi(io, t, ip, NC_TUN_PENDING_INLINE));
        int error=errno;
        /* Only an unaccepted EAGAIN may switch to queue admission. EINTR
         * retains INLINE; every subsequent retry keeps that chosen target. */
        if (status!=NC_AGAIN || (error!=EAGAIN && error!=EWOULDBLOCK)) {
            t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_INLINE : NC_TUN_PENDING_NONE;
            errno=error; return status;
        }
    }
    nc_tun_pending_target target=queued ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_INLINE;
    nc_status status=(single ? deliver_target(io, ip, target) : deliver_target_multi(io, t, ip, target));
    /* Select once, after engine authentication/validation. A retained packet
     * cannot change destination on readiness, rebind or buffer reuse. */
    t->tun_pending_target=status==NC_AGAIN ? target : NC_TUN_PENDING_NONE;
    return status;
}
static nc_status deliver_legacy_tun(nc_linux *io, nc_span ip) {
    return deliver_legacy_tun_impl(io, NULL, ip, true);
}
static nc_status deliver_legacy_tun_multi(nc_linux *io, nc_linux_tunnel *t, nc_span ip) {
    return deliver_legacy_tun_impl(io, t, ip, false);
}
/* A successful offer transfers this IP to the batch even if its flush blocks.
 * A fallback behind a partial batch has a separate immutable barrier target. */
static inline __attribute__((always_inline)) nc_status deliver_tun_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_span ip,uint64_t now,bool single) {
    if (single) t=&io->tunnel;
    if (io->packet8) {
        if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
        if (nc_packet8_eligible(io->packet8,ip) &&
            (nc_packet8_count(io->packet8) || nc_tun_writer_idle(io->tun_writer))) {
            nc_status status=nc_packet8_offer(io->packet8,ip);
            if (status!=NC_OK) { errno=EPROTO;return NC_SYS; }
            if (nc_packet8_count(io->packet8)==NC_PACKET8_CAPACITY) {
                status=nc_packet8_flush(io->packet8,now);
                if (status!=NC_OK && status!=NC_AGAIN) return status;
            }
            return NC_OK;
        }
        if (nc_packet8_count(io->packet8)) {
            nc_status status=nc_packet8_flush(io->packet8,now);
            if (status==NC_AGAIN) { t->tun_pending_target=NC_TUN_PENDING_AFTER_PACKET8;return NC_AGAIN; }
            if (status!=NC_OK) return status;
        }
    }
    return (single ? deliver_legacy_tun(io, ip) : deliver_legacy_tun_multi(io, t, ip));
}
static nc_status deliver_tun(nc_linux *io, nc_span ip, uint64_t now) {
    return deliver_tun_impl(io, NULL, ip, now, true);
}
static nc_status deliver_tun_multi(nc_linux *io, nc_linux_tunnel *t, nc_span ip, uint64_t now) {
    return deliver_tun_impl(io, t, ip, now, false);
}
static nc_status deliver_swap_two_queues(nc_linux *io,nc_tun_writer *primary,nc_tun_writer *secondary,
        uint8_t **buf_inout,uint16_t offset,size_t len,bool udp,bool spill,bool probe,uint8_t *secondary_skip,bool *swapped) {
    if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    nc_tun_writer *selected=spill ? secondary : primary;
    if ((probe ? nc_tun_writer_try_enqueue_swap_at(selected,buf_inout,offset,len) :
        nc_tun_writer_enqueue_swap_at(selected,buf_inout,offset,len))==0) {
        if (spill) nc_counter_add(&io->tun_spill_packets,1);
        *swapped=true;
        return NC_OK;
    }
    if (errno!=EAGAIN) return NC_SYS;
    if (!udp) return NC_AGAIN;
    if (spill && secondary_skip) *secondary_skip=7u;
    selected=spill ? primary : secondary;
    if ((probe ? nc_tun_writer_try_enqueue_swap_at(selected,buf_inout,offset,len) :
        nc_tun_writer_enqueue_swap_at(selected,buf_inout,offset,len))==0) {
        *swapped=true;
        return NC_OK;
    }
    if (errno!=EAGAIN) return NC_SYS;
    return NC_AGAIN;
}
static inline __attribute__((always_inline)) nc_status deliver_swap_tun_impl(
        nc_linux *io,nc_linux_tunnel *t,uint8_t **buf_inout,uint16_t offset,size_t len,bool udp,
        bool dual,bool single,uint8_t *secondary_skip,bool *swapped) {
    *swapped=false;
    if (single) t=&io->tunnel;
    bool probe=udp && io->tun_writer_overflow==NC_TUN_OVERFLOW_INLINE;
    if (!dual) {
        if (__builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
        if ((probe ? nc_tun_writer_try_enqueue_swap_at(io->tun_writer,buf_inout,offset,len) :
            nc_tun_writer_enqueue_swap_at(io->tun_writer,buf_inout,offset,len))==0) {
            *swapped=true;
            t->tun_pending_target=NC_TUN_PENDING_NONE;
            return NC_OK;
        }
        nc_status status=errno==EAGAIN ? NC_AGAIN : NC_SYS;
        if (probe && status==NC_AGAIN) {
            status=single ? deliver_overflow_tun(io,(nc_span){(*buf_inout)+offset,len}) :
                deliver_overflow_tun_multi(io,t,(nc_span){(*buf_inout)+offset,len});
            if (status==NC_AGAIN) {
                if (nc_tun_writer_enqueue_swap_at(io->tun_writer,buf_inout,offset,len)==0) {
                    *swapped=true;
                    t->tun_pending_target=NC_TUN_PENDING_NONE;
                    return NC_OK;
                }
                status=errno==EAGAIN ? NC_AGAIN : NC_SYS;
            }
        }
        t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
        return status;
    }
    nc_tun_writer *primary=udp ? io->tun_writer : tunnel_tcp_writer(io,t,single);
    nc_tun_writer *secondary=primary==io->tun_writer ? io->tun_writer2 : io->tun_writer;
    bool skip_sec=secondary_skip && *secondary_skip>0;
    if (skip_sec) --*secondary_skip;
    bool spill=udp && !skip_sec && nc_tun_writer_depth_at_least(primary,tun_spill_depth(io));
    nc_status status=deliver_swap_two_queues(io,primary,secondary,buf_inout,offset,len,udp,spill,probe,secondary_skip,swapped);
    if (probe && status==NC_AGAIN) {
        status=single ? deliver_overflow_tun(io,(nc_span){(*buf_inout)+offset,len}) :
            deliver_overflow_tun_multi(io,t,(nc_span){(*buf_inout)+offset,len});
        if (status==NC_AGAIN)
            status=deliver_swap_two_queues(io,primary,secondary,buf_inout,offset,len,udp,spill,false,NULL,swapped);
    }
    t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
    return status;
}
/* A direct input still owns its unpublished writer reservation. Buffered
 * plaintext uses the same FIFO admission, without the idle inline shortcut. */
typedef struct {
    nc_linux *io;
    nc_linux_tunnel *t;
    nc_time now;
    bool dual;
    nc_buf *original;
    nc_tun_writer **reserved;
    uint8_t reserve_flags;
    bool idle_candidate,rx_backlog,busy_refused,idle_inline,small_inline;
    unsigned idle_batch,idle_left;
    uint8_t **swap_buf;
    uint16_t swap_off;
    uint8_t *secondary_skip;
    bool swap_known_udp;
} reorder_delivery;
static inline __attribute__((always_inline)) nc_status reorder_fifo_delivery(reorder_delivery *d,nc_span packet,bool single) {
    nc_linux *io=d->io;nc_linux_tunnel *t=single ? &io->tunnel : d->t;
    nc_status status=d->dual ? (single ? deliver_two_writers(io, packet) : deliver_two_writers_multi(io, t, packet)) :
        (single ? deliver_tun(io, packet, d->now.mono_ms) : deliver_tun_multi(io, t, packet, d->now.mono_ms));
    if (d->dual) t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
    return status;
}
static inline __attribute__((always_inline)) nc_status reorder_deliver_impl(void *opaque,nc_span packet,bool single) {
    reorder_delivery *d=opaque;nc_linux *io=d->io;nc_linux_tunnel *t=single ? &io->tunnel : d->t;
    nc_status status;
    bool tcp=nc_ip_is_tcp(packet);
    bool direct=d->original && packet.data==d->original->data;
    if (packet.data==t->rx_reorder_retry_data) {
        nc_tun_pending_target target=t->rx_reorder_retry_target;
        if (target==NC_TUN_PENDING_AFTER_PACKET8 && !nc_packet8_count(io->packet8)) {
            /* The raw prefix is gone. Legacy admission now chooses the IP's
             * actual destination, which must survive its own AGAIN. */
            status=(single ? deliver_legacy_tun(io, packet) : deliver_legacy_tun_multi(io, t, packet));
        } else {
            status=target==NC_TUN_PENDING_AFTER_PACKET8 ? NC_AGAIN :
                target==NC_TUN_PENDING_QUEUE && d->dual ? (single ? deliver_two_writers(io, packet) :
                    deliver_two_writers_multi(io, t, packet)) :
                (single ? deliver_target(io, packet, target) : deliver_target_multi(io, t, packet, target));
            t->tun_pending_target=status==NC_AGAIN ? target : NC_TUN_PENDING_NONE;
        }
    } else if (direct) {
        bool eligible=packet.len<=io->tun_writer_idle_inline &&
            (io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY || nc_ip_is_ipv4_udp(packet));
        bool tcp_busy=eligible && io->tun_writer_idle_busy_tcp && tcp &&
            !nc_tun_idle_busy_tcp_allowed(io);
        if (d->rx_backlog && eligible) nc_counter_add(&io->tun_idle_inline_backlog,1);
        if (d->busy_refused && eligible) nc_counter_add(&io->tun_idle_inline_busy_refusals,1);
        if (d->idle_candidate && !d->rx_backlog && tcp_busy)
            nc_counter_add(&io->tun_idle_inline_tcp_busy_refusals,1);
        if (d->idle_inline && eligible && !tcp_busy && nc_rx_reorder_inline_allowed(t->rx_reorder)) {
            io->tun_idle_inline_batch=d->idle_batch;io->tun_idle_inline_left=d->idle_left;
            status=(single ? deliver_idle_inline_tun(io, packet, d->dual) : deliver_idle_inline_tun_multi(io, t, packet, d->dual));
        } else if (d->small_inline && nc_tun_idle_busy_allowed(io) && io->tun_writer && tun_writers_idle(io,d->dual) &&
                nc_rx_reorder_inline_allowed(t->rx_reorder) &&
                (!io->packet8 || !nc_packet8_count(io->packet8))) {
            status=(single ? deliver_target_once(io, packet, NC_TUN_PENDING_INLINE, false) :
                deliver_target_once_multi(io, t, packet, NC_TUN_PENDING_INLINE, false));
            int error=errno;
            if (status==NC_OK) {
                nc_counter_add(&io->tun_idle_inline_packets,1);
                t->tun_pending_target=NC_TUN_PENDING_NONE;
            } else if (status==NC_AGAIN && (error==EAGAIN || error==EWOULDBLOCK)) {
                status=reorder_fifo_delivery(d,packet,single);
            } else {
                t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_INLINE : NC_TUN_PENDING_NONE;
                errno=error;
            }
        } else {
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
            if (d->swap_buf) {
                bool swapped=false;
                status=deliver_swap_tun_impl(io,t,d->swap_buf,d->swap_off,packet.len,d->swap_known_udp,
                    d->dual,single,d->secondary_skip,&swapped);
                if (swapped) {
                    nc_counter_add(&io->rx_decrypt_zero_copy_swaps,1);
                    d->swap_buf=NULL;
                }
            } else if (d->reserved && *d->reserved) {
                status=deliver_reserved_tun(io,t,d->reserved,d->original,d->dual,single,d->reserve_flags);
                t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
            } else
#endif
            status=reorder_fifo_delivery(d,packet,single);
        }
    } else {
        status=reorder_fifo_delivery(d,packet,single);
    }
    /* UDP can change writers after decode. Its successful enqueue may leave
     * the other writer's reservation unpublished; return it before offer
     * releases TCP made contiguous by this counter. */
    if (direct && status!=NC_AGAIN && d->reserved && *d->reserved) {
        release_tun_ip(*d->reserved,*d->original);
        *d->reserved=NULL;*d->original=(nc_buf){0};
    }
    if (status==NC_AGAIN) {
        t->rx_reorder_retry_data=packet.data;t->rx_reorder_retry_target=t->tun_pending_target;
    } else {
        t->rx_reorder_retry_data=NULL;t->rx_reorder_retry_target=NC_TUN_PENDING_NONE;
    }
    /* Only UDP owns the audit's single active observation. A buffered TCP
     * flushed before the current UDP must not finish that UDP's delivery. */
    if (!tcp) nc_udp_flow_audit_tun(t,direct ? (nc_span){d->original->data,d->original->len} : packet,status);
    if (status!=NC_OK && status!=NC_AGAIN) io_drop(io,"TUN_write",status);
    return status;
}
static nc_status reorder_deliver(void *opaque,nc_span packet) {
    return reorder_deliver_impl(opaque,packet,true);
}
static nc_status reorder_deliver_multi(void *opaque,nc_span packet) {
    return reorder_deliver_impl(opaque,packet,false);
}
static uint64_t reorder_us(nc_time now) {
    return now.mono_ms>UINT64_MAX/1000 ? UINT64_MAX : now.mono_ms*1000;
}
static inline __attribute__((always_inline)) nc_status reorder_continue_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool single) {
    if (single) t=&io->tunnel;
    reorder_delivery d={.io=io,.t=single ? NULL : t,.now=now,.dual=io->tun_writer2!=NULL};
    uint64_t us=reorder_us(now);
    if (us<t->rx_reorder_now_us) us=t->rx_reorder_now_us;
    t->rx_reorder_now_us=us;
    nc_status status=nc_rx_reorder_resume(t->rx_reorder,us,single ? reorder_deliver : reorder_deliver_multi,&d);
    if (status==NC_OK && !t->tun_pending_reorder)
        status=nc_rx_reorder_expire(t->rx_reorder,us,single ? reorder_deliver : reorder_deliver_multi,&d);
    if (io->tun_writer && writer_kick(io)<0) return NC_SYS;
    return status==NC_AGAIN || status==NC_DROP ? NC_OK : status;
}
static nc_status reorder_continue(nc_linux *io, nc_time now) {
    return reorder_continue_impl(io, NULL, now, true);
}
static nc_status reorder_continue_multi(nc_linux *io, nc_linux_tunnel *t, nc_time now) {
    return reorder_continue_impl(io, t, now, false);
}
static nc_status retry_tun(nc_linux *io);
static nc_status retry_tun_multi(nc_linux *io,nc_linux_tunnel *t);
static inline __attribute__((always_inline)) nc_status reorder_before_receive_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool single) {
    if (single) t=&io->tunnel;
    nc_status status=(single ? reorder_continue(io, now) : reorder_continue_multi(io, t, now));
    if (status==NC_OK && t->tun_pending_reorder) status=(single ? retry_tun(io) : retry_tun_multi(io, t));
    return status;
}
static nc_status reorder_before_receive(nc_linux *io, nc_time now) {
    return reorder_before_receive_impl(io, NULL, now, true);
}
static nc_status reorder_before_receive_multi(nc_linux *io, nc_linux_tunnel *t, nc_time now) {
    return reorder_before_receive_impl(io, t, now, false);
}
/* Constant specialization removes the dual-writer selection entirely from
 * the ordinary per-packet path; the owner chooses a service before entry. */
static inline __attribute__((always_inline)) nc_status receive_udp_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool tun_was_ready,bool dual,bool diag_tcp,bool reorder,
        const nc_clock_cache *clock_cache,bool multi) {
    const bool single=!multi;
    if (single) t=&io->tunnel;
    nc_engine *e=t->engine;
    uint64_t generation=t->generation;
    if (io->tun_writer_gso_drop_ms) nc_tun_gso_drop_tick(io,t,now.mono_ms);
    nc_udp_stamp started=nc_udp_diag_service_begin(t);
    bool prev_ring_batch=io->tun_tx_ring_owner_batching;
    if (io->tun_tx_ring_owner.ready) io->tun_tx_ring_owner_batching=true;
    bool exhausted=false;
    if (reorder) {
        t->rx_reorder_now_us=reorder_us(now);
        (void)nc_clock_diag_us(clock_cache,&t->rx_reorder_now_us);
    }
    if (multi) nc_udp_refill_group(io,t);
    else nc_udp_refill(io,t);
    if (diag_tcp) {
        uint64_t arrival_us=0;
        bool time_valid=nc_clock_diag_us(clock_cache,&arrival_us);
        nc_wg_diag_service(&t->wg_rx_diag,arrival_us,time_valid);
    }
    nc_status outcome=NC_OK;
    bool extra=t->udp_rx_extra!=0,qualified=extra;
    unsigned budget=extra ? 16 : t->udp_rx_budget==1 ? 32 : t->udp_rx_budget;
    /* Conditional extensions can stop at eight; do not classify that full
     * base service as short using its speculative upper limit. */
    unsigned idle_budget=extra || t->udp_rx_budget==1 ? 8 : budget;
    unsigned idle_batch=0;
    unsigned tcp_data_count=0;
    /* Snapshot before processing any record: a full or unknown service must
     * never become eligible merely because its tail is now short. N=0 does
     * not inspect RX state or add reader locking. */
    bool idle_service=(!reorder || nc_rx_reorder_inline_allowed(t->rx_reorder)) && io->tun_writer_idle_inline &&
        nc_udp_rx_short_batch(io,t,idle_budget,&idle_batch) && idle_batch;
    /* Concurrent sources may grow after the snapshot. The synchronous
     * arena cannot; let it consume its trailing marker without I/O so the
     * next owner turn does not mistake that marker for new buffered work. */
    bool cap_idle_service=!reorder && idle_service && (t->udp_rx_ring.ready || t->udp_rx_reader==NC_UDP_RX_THREAD);
    /* Logical datagrams/attempts include malformed objects and GRO segments.
     * Adaptive starts with8 and extends only for retained real records (which
     * includes a partially consumed GRO aggregate), never a terminal marker.
     * Prefill has its separate existing512-record/2MiB bound. */
    for (unsigned i=0;i<budget && (!cap_idle_service || i<idle_batch) &&
            !t->tun_pending_len && (!reorder || (!t->rx_reorder->blocked && !t->tun_pending_reorder)) &&
            (!io->packet8 || !nc_packet8_blocked(io->packet8));++i) {
        if (i==8 && t->udp_rx_budget==1 && !nc_udp_retained(t)) break;
        if (extra && i>=8) {
            nc_stats stats; nc_engine_stats(e,&stats);
            if (!qualified || tun_was_ready || t->generation!=generation || stats.state!=NC_ESTABLISHED ||
                stats.queued || nc_engine_deadline(e)<=now.mono_ms || t->pending || t->writable ||
                t->cookie_associated || nc_tun_writer_error(io->tun_writer) ||
                (dual && nc_tun_writer_error(io->tun_writer2)) || t->udp_rx.terminal==NC_SYS ||
                !nc_udp_retained(t)) break;
        }
        nc_span wire={0}; nc_endpoint from; nc_udp_lease lease={0};
        nc_status status=multi ? nc_udp_borrow_prefilled(io,t,&wire,&from,&lease) :
            nc_udp_borrow(io,t,&wire,&from,&lease);
        if (status==NC_AGAIN) {
            /* Group refill yields after one batch. Its arena-end marker is
             * not socket exhaustion after a full batch; keep this tunnel's
             * SERVICE open across the visit to its neighbour. */
            exhausted=!multi || t->udp_rx.drained;break;
        }
        if (status!=NC_OK) {
            qualified=false;
            io_drop(io,"UDP_RX",status);
            if (fatal(status)) { outcome=status; break; }
            if (extra && i>=8) break;
            continue;
        }
        nc_buf ip={io->ip,sizeof io->ip,0}; nc_rx_result result={0};
        nc_tun_writer *reserved=NULL;
        uint8_t reserve_flags=0;
        /* Every record of the initial short, drained service is eligible.
         * Recheck both writers here and the remaining RX snapshot after
         * authentication, before synchronous delivery. */
        bool idle_candidate=(!reorder || nc_rx_reorder_inline_allowed(t->rx_reorder)) &&
            io->tun_writer_idle_inline && tun_writers_idle(io,dual);
        bool rx_backlog=idle_candidate && (!idle_service || i>=idle_batch);
        bool busy_refused=idle_candidate && !rx_backlog && !nc_tun_idle_busy_allowed(io);
        bool idle_inline=idle_candidate && !rx_backlog && !busy_refused;
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
        if (!idle_inline) reserved=reserve_tun_ip(io,t,&ip,dual,single,false,false,&reserve_flags,NULL);
#endif
#ifdef NC_MATCHED_WINDOW_DIAG
        nc_mw_step(&io->mw_shared,mw_owner(io));
        nc_mw_token mw_engine=nc_mw_enter(mw_owner(io),NC_MW_ENGINE,(nc_mw_tag){0});
#endif
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_count(&io->pipeline_profile,NC_PIPELINE_UDP_RX_PACKETS,1);
        nc_pipeline_profile *previous_profile=nc_pipeline_bind(&io->pipeline_profile);
#endif
        status=nc_engine_receive(e,wire,from,now,&ip,&result);
#ifdef NC_MATCHED_WINDOW_DIAG
        /* All role operations: selection precedes outcome, no crypto/flow-only
         * label is inferred for this authenticated engine call. */
        nc_mw_leave(mw_owner(io),mw_engine,mw_outcome(status));
#endif
#ifdef NC_PIPELINE_PROFILE
        (void)nc_pipeline_bind(previous_profile);
#endif
        bool accepted=status==NC_OK && result.accept_endpoint && ip.len;
        if (diag_tcp && status==NC_OK && nc_wg_diag_receive(&t->wg_rx_diag,&result,
                ip.data,ip.len,&t->tcp_rx_diag))
            ++tcp_data_count;
        bool udp=extra && accepted && !result.handshake_complete && !result.keepalive &&
            nc_ip_is_ipv4_udp((nc_span){ip.data,ip.len});
#ifdef NC_MATCHED_WINDOW_DIAG
        t->mw_pending_tag=(nc_mw_tag){0};
        if (accepted && io->mw_owner.begun) {
            t->mw_pending_tag=nc_mw_accept(&io->mw_shared,&io->mw_owner,(nc_span){ip.data,ip.len});
            nc_mw_count(&io->mw_owner,NC_MW_ACCEPTED,t->mw_pending_tag,1);
        }
#endif
        if (accepted) {
            nc_udp_flow_audit_accept(t,(nc_span){ip.data,ip.len});
            t->rx_last_non_udp=!nc_ip_is_ipv4_udp((nc_span){ip.data,ip.len});
        }
        nc_status released=nc_udp_release(t,&lease);
        if (released!=NC_OK) {
            if (accepted && t->udp_flow.source.port) t->udp_flow.incomplete=true;
            nc_udp_flow_audit_tun(t,(nc_span){ip.data,ip.len},released);
#ifdef NC_MATCHED_WINDOW_DIAG
            if (accepted) nc_mw_count(mw_owner(io),NC_MW_FAILED,t->mw_pending_tag,1);
            t->mw_pending_tag=(nc_mw_tag){0};
#endif
            release_tun_ip(reserved,ip); reason("UDP_release",released); outcome=released; break;
        }
        if (status==NC_OK && result.handshake_complete && io->packet8 &&
            nc_packet8_arm(io->packet8)!=NC_OK) {
            release_tun_ip(reserved,ip);reason("packet8_arm",NC_SYS);outcome=NC_SYS;break;
        }
        if (status==NC_OK && result.handshake_complete && io->tun_writer_path==NC_TUN_WRITER_PATH_PACKET)
            nc_linux_tun_packet_arm(io);
        /* Cookie challenges reserve work, not an RX rejection. */
        if (status!=NC_OK && status!=NC_AGAIN) nc_counter_add(&t->engine_rx_rejects,1);
        if (status==NC_AGAIN) {
            /* Only this status reserves a challenge, never arbitrary recvfrom. */
            t->cookie_to=from; t->cookie_associated=true;
        } else if (reorder && status==NC_OK && result.transport) {
            /* offer may flush older slots before accepting this input. An
             * unpublished writer reservation would veto their FIFO enqueue.
             * Move only such inputs to stable owner storage before release;
             * the ordinary in-order commit retains its direct decode path. */
            /* Copy only what offer cannot publish in place first: TCP data
             * that will be held, or input behind an epoch flush of held slots.
             * Non-TCP ahead of a hole (often a lost datagram) with nothing held
             * keeps its writer reservation, so losses do not slow later packets. */
            bool reorder_hold=ip.len && result.epoch==t->rx_reorder->epoch &&
                result.counter>t->rx_reorder->next_expected &&
                nc_ip_tcp_has_payload((nc_span){ip.data,ip.len});
            bool reorder_epoch_flush=result.epoch!=t->rx_reorder->epoch && t->rx_reorder->count;
            if (reserved && (!ip.len || reorder_hold || reorder_epoch_flush)) {
                nc_buf saved={io->ip,sizeof io->ip,ip.len};
                if (ip.len) memcpy(saved.data,ip.data,ip.len);
                release_tun_ip(reserved,ip);reserved=NULL;ip=saved;
            }
            reorder_delivery d={.io=io,.t=single ? NULL : t,.now=now,.dual=dual,.original=&ip,.reserved=&reserved,
                .reserve_flags=reserve_flags,.idle_candidate=idle_candidate,.rx_backlog=rx_backlog,
                .busy_refused=busy_refused,.idle_inline=idle_inline,.small_inline=false,
                .idle_batch=idle_batch,.idle_left=idle_batch>i ? idle_batch-i-1 : 0};
            status=nc_rx_reorder_offer(t->rx_reorder,&result,(nc_span){ip.data,ip.len},
                t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&d);
            if (status==NC_AGAIN) {
                memcpy(t->tun_pending,ip.data,ip.len);t->tun_pending_len=ip.len;
                if (t->rx_reorder_retry_data==ip.data) t->rx_reorder_retry_data=t->tun_pending;
                t->tun_pending_reorder=true;t->tun_pending_rx=result;
            }
        } else if (status==NC_OK && result.accept_endpoint && ip.len) {
            /* Classify only authenticated, validated IP. In UDP-only mode
             * TCP retains ordinary FIFO admission (and QUEUE on retry), so
             * it cannot pass queued/in-flight TCP on either writer. */
            bool idle_eligible=ip.len<=io->tun_writer_idle_inline &&
                (io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY ||
                 nc_ip_is_ipv4_udp((nc_span){ip.data,ip.len}));
            bool tcp_busy_refused=idle_eligible && io->tun_writer_idle_busy_tcp &&
                nc_ip_is_tcp((nc_span){ip.data,ip.len}) && !nc_tun_idle_busy_tcp_allowed(io);
            if (rx_backlog && idle_eligible)
                nc_counter_add(&io->tun_idle_inline_backlog,1);
            if (busy_refused && idle_eligible)
                nc_counter_add(&io->tun_idle_inline_busy_refusals,1);
            if (idle_candidate && !rx_backlog && tcp_busy_refused)
                nc_counter_add(&io->tun_idle_inline_tcp_busy_refusals,1);
            if (idle_inline && idle_eligible && !tcp_busy_refused) {
                io->tun_idle_inline_batch=idle_batch;
                io->tun_idle_inline_left=idle_batch-i-1;
                status=(single ? deliver_idle_inline_tun(io, (nc_span){ip.data,ip.len}, dual) :
                    deliver_idle_inline_tun_multi(io, t, (nc_span){ip.data,ip.len}, dual));
            } else {
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
                if (reserved) {
                    status=deliver_reserved_tun(io,t,&reserved,&ip,dual,single,reserve_flags);
                    t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
                }
                else
#endif
                status=dual ? (single ? deliver_two_writers(io, (nc_span){ip.data,ip.len}) :
                    deliver_two_writers_multi(io, t, (nc_span){ip.data,ip.len})) :
                    (single ? deliver_tun(io, (nc_span){ip.data,ip.len}, now.mono_ms) :
                        deliver_tun_multi(io, t, (nc_span){ip.data,ip.len}, now.mono_ms));
                if (dual) t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
            }
            nc_udp_flow_audit_tun(t,(nc_span){ip.data,ip.len},status);
            if (status==NC_AGAIN) {
                memcpy(t->tun_pending,ip.data,ip.len); t->tun_pending_len=ip.len;
            } else if (status!=NC_OK) io_drop(io,"TUN_write",status);
        } else if (__builtin_expect(fatal(status),0)) reason("engine_RX",status);
#ifdef NC_MATCHED_WINDOW_DIAG
        if (!t->tun_pending_len) t->mw_pending_tag=(nc_mw_tag){0};
#endif
        qualified=qualified && udp && status==NC_OK;
        release_tun_ip(reserved,ip);
        if (fatal(status)) { outcome=status; break; }
        if (extra && i>=8 && !qualified) break;
    }
    if (reorder && outcome==NC_OK && !t->tun_pending_reorder) {
        reorder_delivery d={.io=io,.t=single ? NULL : t,.now=now,.dual=dual};
        nc_status status=nc_rx_reorder_service_end(t->rx_reorder,exhausted,
            t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&d);
        if (status!=NC_OK && status!=NC_AGAIN && status!=NC_DROP) outcome=status;
    }
    if (outcome==NC_OK && io->packet8 && nc_packet8_count(io->packet8) && !nc_packet8_blocked(io->packet8)) {
        nc_status status=nc_packet8_flush(io->packet8,now.mono_ms);
        if (status!=NC_OK && status!=NC_AGAIN) outcome=status;
    }
    io->tun_tx_ring_owner_batching=prev_ring_batch;
    if (!prev_ring_batch && __builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    if (io->tun_writer && writer_kick(io)<0) outcome=NC_SYS;
    if (diag_tcp) nc_tcp_diag_histogram(t->tcp_rx_diag.service_hist,tcp_data_count);
    nc_udp_diag_service_end(t,started); return outcome;
}
/* The ordinary wrappers keep their N=1 call targets; the group wrappers pass
 * their tunnel to every delivery, reorder and pending-target helper. */
static inline __attribute__((always_inline)) nc_status decrypt_deliver_one_impl(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,nc_buf *ip,nc_tun_writer **reserved,uint8_t reserve_flags,
        const nc_rx_result *result,unsigned *tcp_data_count,bool small_inline,bool idle_inline,
        bool decrypt_inline,bool single) {
    bool accepted=result->accept_endpoint && ip->len;
    if (diag_tcp && nc_wg_diag_receive(&t->wg_rx_diag,result,ip->data,ip->len,&t->tcp_rx_diag))
        if (tcp_data_count) ++*tcp_data_count;
#ifdef NC_MATCHED_WINDOW_DIAG
    t->mw_pending_tag=(nc_mw_tag){0};
    if (accepted && io->mw_owner.begun) {
        t->mw_pending_tag=nc_mw_accept(&io->mw_shared,&io->mw_owner,(nc_span){ip->data,ip->len});
        nc_mw_count(&io->mw_owner,NC_MW_ACCEPTED,t->mw_pending_tag,1);
    }
#endif
    if (accepted) {
        nc_udp_flow_audit_accept(t,(nc_span){ip->data,ip->len});
        t->rx_last_non_udp=!nc_ip_is_ipv4_udp((nc_span){ip->data,ip->len});
    }
    if (result->handshake_complete && io->packet8 && nc_packet8_arm(io->packet8)!=NC_OK) {
        release_tun_ip(*reserved,*ip);*reserved=NULL;*ip=(nc_buf){0};
        reason("packet8_arm",NC_SYS);return NC_SYS;
    }
    if (result->handshake_complete && io->tun_writer_path==NC_TUN_WRITER_PATH_PACKET)
        nc_linux_tun_packet_arm(io);
    nc_status status=NC_OK;
    if (reorder && result->transport) {
        bool reorder_hold=ip->len && result->epoch==t->rx_reorder->epoch &&
            result->counter>t->rx_reorder->next_expected &&
            nc_ip_tcp_has_payload((nc_span){ip->data,ip->len});
        bool reorder_epoch_flush=result->epoch!=t->rx_reorder->epoch && t->rx_reorder->count;
        if (*reserved && (!ip->len || reorder_hold || reorder_epoch_flush)) {
            nc_buf saved={io->ip,sizeof io->ip,ip->len};
            if (ip->len) memcpy(saved.data,ip->data,ip->len);
            release_tun_ip(*reserved,*ip);*reserved=NULL;*ip=saved;
        }
        reorder_delivery d={.io=io,.t=single ? NULL : t,.now=now,.dual=dual,.original=ip,.reserved=reserved,
            .reserve_flags=reserve_flags,.small_inline=small_inline};
        status=nc_rx_reorder_offer(t->rx_reorder,result,(nc_span){ip->data,ip->len},
            t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&d);
        if (status==NC_AGAIN) {
            memcpy(t->tun_pending,ip->data,ip->len);t->tun_pending_len=ip->len;
            if (t->rx_reorder_retry_data==ip->data) t->rx_reorder_retry_data=t->tun_pending;
            t->tun_pending_reorder=true;t->tun_pending_rx=*result;
        }
    } else if (accepted) {
        bool delivered_inline=false;
        if (small_inline && nc_tun_idle_busy_allowed(io) && io->tun_writer && tun_writers_idle(io,dual) &&
                (!io->packet8 || !nc_packet8_count(io->packet8))) {
            status=single ? deliver_target_once(io,(nc_span){ip->data,ip->len},NC_TUN_PENDING_INLINE,false) :
                deliver_target_once_multi(io,t,(nc_span){ip->data,ip->len},NC_TUN_PENDING_INLINE,false);
            int error=errno;
            if (status==NC_OK) {
                nc_counter_add(&io->tun_idle_inline_packets,1);
                t->tun_pending_target=NC_TUN_PENDING_NONE;
                delivered_inline=true;
            } else if (status!=NC_AGAIN || (error!=EAGAIN && error!=EWOULDBLOCK)) {
                t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_INLINE : NC_TUN_PENDING_NONE;
                errno=error;
                delivered_inline=true;
            }
        } else if (idle_inline && io->tun_writer && tun_writers_idle(io,dual) &&
                (!io->packet8 || !nc_packet8_count(io->packet8)) &&
                ip->len<=io->tun_writer_idle_inline &&
                (io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY ||
                 nc_ip_is_ipv4_udp((nc_span){ip->data,ip->len}))) {
            bool tcp=io->tun_writer_idle_busy_tcp && nc_ip_is_tcp((nc_span){ip->data,ip->len});
            bool tcp_busy_allowed=!tcp || nc_tun_idle_busy_tcp_allowed(io);
            if (tcp && !tcp_busy_allowed) nc_counter_add(&io->tun_idle_inline_tcp_busy_refusals,1);
            if (tcp_busy_allowed) {
                status=single ? deliver_target_once(io,(nc_span){ip->data,ip->len},NC_TUN_PENDING_INLINE,false) :
                    deliver_target_once_multi(io,t,(nc_span){ip->data,ip->len},NC_TUN_PENDING_INLINE,false);
                int error=errno;
                if (status==NC_OK) {
                    nc_counter_add(&io->tun_idle_inline_packets,1);
                    if (tcp) nc_counter_add(&io->tun_idle_inline_tcp,1);
                    t->tun_pending_target=NC_TUN_PENDING_NONE;
                    delivered_inline=true;
                } else if (status!=NC_AGAIN || (error!=EAGAIN && error!=EWOULDBLOCK)) {
                    if (status!=NC_AGAIN) nc_counter_add(&io->tun_idle_inline_errors,1);
                    t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_INLINE : NC_TUN_PENDING_NONE;
                    errno=error;
                    delivered_inline=true;
                } else {
                    nc_counter_add(&io->tun_idle_inline_deferred,1);
                }
            }
        }
        if (!delivered_inline) {
            if (__builtin_expect(decrypt_inline && !idle_inline && io->tun_writer_idle_inline &&
                    io->tun_writer && io->rx_decrypt_idle_rate.high &&
                    (!io->packet8 || !nc_packet8_count(io->packet8)) && tun_writers_idle(io,dual) &&
                    ip->len<=io->tun_writer_idle_inline &&
                    (io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY ||
                     nc_ip_is_ipv4_udp((nc_span){ip->data,ip->len})),0))
                nc_counter_add(&io->tun_idle_inline_backlog,1);
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
            if (*reserved) {
                status=deliver_reserved_tun(io,t,reserved,ip,dual,single,reserve_flags);
                t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
            } else
#endif
            {
                status=dual ? (single ? deliver_two_writers(io,(nc_span){ip->data,ip->len}) :
                        deliver_two_writers_multi(io,t,(nc_span){ip->data,ip->len})) :
                    (single ? deliver_tun(io,(nc_span){ip->data,ip->len},now.mono_ms) :
                        deliver_tun_multi(io,t,(nc_span){ip->data,ip->len},now.mono_ms));
                if (dual) t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
            }
        }
        nc_udp_flow_audit_tun(t,(nc_span){ip->data,ip->len},status);
        if (status==NC_AGAIN) {
            memcpy(t->tun_pending,ip->data,ip->len);t->tun_pending_len=ip->len;
        } else if (status!=NC_OK) io_drop(io,"TUN_write",status);
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (!t->tun_pending_len) t->mw_pending_tag=(nc_mw_tag){0};
#endif
    release_tun_ip(*reserved,*ip);*reserved=NULL;*ip=(nc_buf){0};
    return status;
}
static nc_status decrypt_deliver_one(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,nc_buf *ip,nc_tun_writer **reserved,uint8_t reserve_flags,
        const nc_rx_result *result,unsigned *tcp_data_count,bool small_inline,bool idle_inline,
        bool decrypt_inline) {
    return decrypt_deliver_one_impl(io,t,now,dual,diag_tcp,reorder,ip,reserved,reserve_flags,result,tcp_data_count,
        small_inline,idle_inline,decrypt_inline,true);
}
static nc_status decrypt_deliver_one_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool reorder,nc_buf *ip,nc_tun_writer **reserved,uint8_t reserve_flags,
        const nc_rx_result *result,bool small_inline,bool idle_inline,bool decrypt_inline) {
    return decrypt_deliver_one_impl(io,t,now,dual,false,reorder,ip,reserved,reserve_flags,result,NULL,
        small_inline,idle_inline,decrypt_inline,false);
}
/* One two-tier packet-rate gate per owner, not per decrypt pool.
 * Tier 1 (tun_writer bypass, >13 kpps = >2600 pkts/200 ms): keeps single-tunnel
 * u100p1200 (~10.4 kpps) inline to TUN while moving dual u100p1200 (~20.8 kpps)
 * and concurrent TX+RX loads onto tun_writer so owner avoids per-packet TUN sys
 * saturation. Rearms after 2 consecutive <=11.5 kpps windows or >=400 ms idle.
 * Tier 2 (rx_decrypt offload, >23 kpps sustained for 2 windows or >26 kpps burst
 * = >4600 / >5200 pkts/200 ms): keeps moderate loads (N=1 TCP 7-12 kpps, dual
 * u100p1200 ~20.8 kpps) inline-decrypted on owner -> zero-copy tun_writer to
 * avoid cross-core eventfd wakeups and writer preemption, while offloading heavy
 * loads (u250p1200 ~25-26 kpps, isolation-b ~25.2 kpps, dual tcp4 27-31 kpps,
 * u100p256 ~47 kpps) to rx_decrypt workers. Rearms after 2 consecutive <=21.5 kpps
 * windows or >=400 ms idle. */
#define NC_RX_DECRYPT_IDLE_RATE_WINDOW_MS 200u
#define NC_RX_DECRYPT_IDLE_RATE_TRIP_PKTS 2600u
#define NC_RX_DECRYPT_IDLE_RATE_REARM_PKTS 2300u
#define NC_RX_DECRYPT_OFFLOAD_RATE_SUSTAINED_PKTS 4600u
#define NC_RX_DECRYPT_OFFLOAD_RATE_BURST_PKTS 5200u
#define NC_RX_DECRYPT_OFFLOAD_RATE_REARM_PKTS 4300u
#define NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS 2u
static bool decrypt_idle_rate_can_probe(const nc_rx_idle_rate *rate,uint64_t now_ms) {
    if (!rate->high || now_ms<rate->window_ms) return true;
    return (now_ms-rate->window_ms)>=
        (uint64_t)NC_RX_DECRYPT_IDLE_RATE_WINDOW_MS*NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS;
}
static bool decrypt_offload_rate_can_probe(const nc_rx_idle_rate *rate,uint64_t now_ms) {
    if (!rate->decrypt_high || now_ms<rate->window_ms) return true;
    return (now_ms-rate->window_ms)>=
        (uint64_t)NC_RX_DECRYPT_IDLE_RATE_WINDOW_MS*NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS;
}
static void decrypt_idle_rate_charge(nc_rx_idle_rate *rate,uint64_t now_ms,unsigned count) {
    if (!rate->initialized || now_ms<rate->window_ms) {
        *rate=(nc_rx_idle_rate){.window_ms=now_ms,.initialized=true};
    } else if (now_ms-rate->window_ms>=NC_RX_DECRYPT_IDLE_RATE_WINDOW_MS) {
        uint64_t windows=(now_ms-rate->window_ms)/NC_RX_DECRYPT_IDLE_RATE_WINDOW_MS;
        if (rate->high) {
            rate->low_windows=rate->packets<=NC_RX_DECRYPT_IDLE_RATE_REARM_PKTS ? rate->low_windows+1 : 0;
            if (windows>=NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS ||
                rate->low_windows>=NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS) {
                rate->high=false;
                rate->low_windows=0;
            }
        }
        if (rate->decrypt_high) {
            rate->decrypt_low_windows=rate->packets<=NC_RX_DECRYPT_OFFLOAD_RATE_REARM_PKTS ?
                rate->decrypt_low_windows+1 : 0;
            if (windows>=NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS ||
                rate->decrypt_low_windows>=NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS) {
                rate->decrypt_high=false;
                rate->decrypt_low_windows=0;
                rate->decrypt_high_windows=0;
            }
        } else if (windows==1 && rate->packets>NC_RX_DECRYPT_OFFLOAD_RATE_SUSTAINED_PKTS) {
            ++rate->decrypt_high_windows;
            if (rate->decrypt_high_windows>=NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS) {
                rate->decrypt_high=true;
                rate->decrypt_high_windows=0;
                rate->decrypt_low_windows=0;
            }
        } else {
            rate->decrypt_high_windows=0;
        }
        rate->packets=0;
        rate->window_ms=now_ms;
    }
    bool trip_tun=count>NC_RX_DECRYPT_IDLE_RATE_TRIP_PKTS ||
        rate->packets>NC_RX_DECRYPT_IDLE_RATE_TRIP_PKTS-count;
    bool trip_sustained=count>NC_RX_DECRYPT_OFFLOAD_RATE_SUSTAINED_PKTS ||
        rate->packets>NC_RX_DECRYPT_OFFLOAD_RATE_SUSTAINED_PKTS-count;
    bool trip_burst=count>NC_RX_DECRYPT_OFFLOAD_RATE_BURST_PKTS ||
        rate->packets>NC_RX_DECRYPT_OFFLOAD_RATE_BURST_PKTS-count;
    bool trip_decrypt=trip_burst ||
        (rate->decrypt_high_windows>=NC_RX_DECRYPT_IDLE_RATE_REARM_WINDOWS-1u && trip_sustained);
    /* Saturate at the burst threshold: a refused probe can return as a completion. */
    if (trip_decrypt) {
        rate->packets=NC_RX_DECRYPT_OFFLOAD_RATE_BURST_PKTS;
        rate->decrypt_high=true;
        rate->decrypt_high_windows=0;
        rate->decrypt_low_windows=0;
    } else {
        rate->packets+=count;
    }
    if (trip_tun) {
        rate->high=true;
        rate->low_windows=0;
    }
}
static inline __attribute__((always_inline)) nc_status decrypt_drain_done_impl(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_clock_cache *clock_cache,
        unsigned *tcp_data_count,bool single) {
    nc_rx_decrypt *d=t->rx_decrypt;
    nc_engine *e=t->engine;
    nc_rx_decrypt_done item;
    nc_status outcome=NC_OK;
    bool any=false;
    bool prev_ring_batch=io->tun_tx_ring_owner_batching;
    if (io->tun_tx_ring_owner.ready) io->tun_tx_ring_owner_batching=true;
    if (reorder && nc_rx_decrypt_head_ready(d)) {
        t->rx_reorder_now_us=reorder_us(now);
        if (clock_cache) (void)nc_clock_diag_us(clock_cache,&t->rx_reorder_now_us);
    }
    uint8_t secondary_skip=0;
    while (!t->tun_pending_len &&
           (!reorder || (!t->rx_reorder->blocked && !t->tun_pending_reorder)) &&
           (!io->packet8 || !nc_packet8_blocked(io->packet8)) &&
           nc_rx_decrypt_peek_done(d,&item)) {
        any=true;
        nc_buf ip={io->ip,sizeof io->ip,0};
        nc_tun_writer *reserved=NULL;
        uint8_t reserve_flags=0;
        nc_rx_result result={0};
        bool idle_inline=false;
        bool known_udp=item.auth_ok && nc_ip_is_ipv4_udp((nc_span){item.plain,item.plain_len});
        if (item.auth_ok && !reorder && io->tun_writer_idle_inline && io->tun_writer) {
            decrypt_idle_rate_charge(&io->rx_decrypt_idle_rate,now.mono_ms,1u);
            bool rate_ok=!io->rx_decrypt_idle_rate.high;
            bool eligible=item.plain_len<=(size_t)io->tun_writer_idle_inline+15u &&
                (io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY || known_udp);
            bool tcp_busy=eligible && io->tun_writer_idle_busy_tcp &&
                nc_ip_is_tcp((nc_span){item.plain,item.plain_len}) && !nc_tun_idle_busy_tcp_allowed(io);
            if (eligible && (!io->packet8 || !nc_packet8_count(io->packet8)) && tun_writers_idle(io,dual)) {
                if (rate_ok) {
                    if (tcp_busy) {
                        nc_counter_add(&io->tun_idle_inline_tcp_busy_refusals,1);
                    } else if (nc_tun_idle_busy_allowed(io)) {
                        idle_inline=true;
                    } else {
                        nc_counter_add(&io->tun_idle_inline_busy_refusals,1);
                    }
                } else {
                    nc_counter_add(&io->tun_idle_inline_backlog,1);
                }
            }
        }
        uint8_t **swap_buf=NULL;
        uint16_t swap_off=0;
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
        if (io->rx_decrypt_zero_copy && item.auth_ok && !idle_inline && !io->packet8 &&
            io->tun_writer && nc_rx_decrypt_swap_enabled(d) &&
            nc_tun_writer_swap_cap(io->tun_writer)==nc_rx_decrypt_slot_cap(d) &&
            (!dual || nc_tun_writer_swap_cap(io->tun_writer2)==nc_rx_decrypt_slot_cap(d))) {
            swap_buf=nc_rx_decrypt_head_buf_ptr(d,&swap_off);
            if (swap_buf && *swap_buf && swap_off>=14u) {
                ip=(nc_buf){(*swap_buf)+swap_off,io->mtu,0};
            } else {
                swap_buf=NULL;
            }
        }
        if (!swap_buf && item.auth_ok && !idle_inline)
            reserved=reserve_tun_ip(io,t,&ip,dual,single,true,known_udp,&reserve_flags,&secondary_skip);
#endif
        nc_status status=nc_engine_rx_commit(e,item.auth_ok,(nc_span){item.plain,item.plain_len},
            item.key_serial,item.key_birth,item.key_local,item.counter,item.wire_len,
            item.from,now,&ip,&result);
        if (!swap_buf) nc_rx_decrypt_consume_head(d);
        if (status!=NC_OK) {
            if (swap_buf) nc_rx_decrypt_consume_head(d);
            else release_tun_ip(reserved,ip);
            if (status==NC_AUTH) nc_rx_decrypt_count_auth_drop(d);
            else if (status==NC_REPLAY) nc_rx_decrypt_count_replay_drop(d);
            nc_counter_add(&t->engine_rx_rejects,1);
            if (__builtin_expect(fatal(status),0)) { reason("engine_RX",status);outcome=status;break; }
            continue;
        }
        if (swap_buf) {
            bool accepted=result.accept_endpoint && ip.len;
            if (diag_tcp && nc_wg_diag_receive(&t->wg_rx_diag,&result,ip.data,ip.len,&t->tcp_rx_diag) && tcp_data_count)
                ++*tcp_data_count;
            if (accepted) {
                nc_udp_flow_audit_accept(t,(nc_span){ip.data,ip.len});
                t->rx_last_non_udp=!known_udp;
            }
            nc_status delivered=NC_OK;
            if (reorder && result.transport) {
                reorder_delivery rd={.io=io,.t=single ? NULL : t,.now=now,.dual=dual,
                    .original=&ip,.reserved=&reserved,.swap_buf=swap_buf,.swap_off=swap_off,
                    .secondary_skip=&secondary_skip,.swap_known_udp=known_udp};
                delivered=nc_rx_reorder_offer(t->rx_reorder,&result,(nc_span){ip.data,ip.len},
                    t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&rd);
                if (delivered==NC_AGAIN) {
                    memcpy(t->tun_pending,ip.data,ip.len);t->tun_pending_len=ip.len;
                    if (t->rx_reorder_retry_data==ip.data) t->rx_reorder_retry_data=t->tun_pending;
                    t->tun_pending_reorder=true;t->tun_pending_rx=result;
                }
            } else if (accepted) {
                bool swapped=false;
                delivered=deliver_swap_tun_impl(io,t,swap_buf,swap_off,ip.len,known_udp,dual,single,&secondary_skip,&swapped);
                if (swapped) nc_counter_add(&io->rx_decrypt_zero_copy_swaps,1);
                nc_udp_flow_audit_tun(t,(nc_span){NULL,ip.len},delivered);
                if (delivered==NC_AGAIN) {
                    memcpy(t->tun_pending,(*swap_buf)+swap_off,ip.len);t->tun_pending_len=ip.len;
                } else if (delivered!=NC_OK) io_drop(io,"TUN_write",delivered);
            }
            nc_rx_decrypt_consume_head(d);
            if (fatal(delivered)) { outcome=delivered;break; }
            continue;
        }
        nc_status delivered=single ?
            decrypt_deliver_one(io,t,now,dual,diag_tcp,reorder,&ip,&reserved,reserve_flags,&result,tcp_data_count,false,idle_inline,false) :
            decrypt_deliver_one_multi(io,t,now,dual,reorder,&ip,&reserved,reserve_flags,&result,false,idle_inline,false);
        if (fatal(delivered)) { outcome=delivered;break; }
    }
    if (any && reorder && outcome==NC_OK && !t->tun_pending_reorder && !t->rx_reorder->blocked &&
        !nc_rx_decrypt_in_flight(d) && !nc_udp_buffered(t)) {
        reorder_delivery rd={.io=io,.t=single ? NULL : t,.now=now,.dual=dual};
        nc_status rs=nc_rx_reorder_service_end(t->rx_reorder,t->udp_rx.drained,
            t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&rd);
        if (rs!=NC_OK && rs!=NC_AGAIN && rs!=NC_DROP) outcome=rs;
    }
    if (any && outcome==NC_OK && io->packet8 && nc_packet8_count(io->packet8) && !nc_packet8_blocked(io->packet8)) {
        nc_status ps=nc_packet8_flush(io->packet8,now.mono_ms);
        if (ps!=NC_OK && ps!=NC_AGAIN) outcome=ps;
    }
    io->tun_tx_ring_owner_batching=prev_ring_batch;
    if (!prev_ring_batch && __builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    if (any && io->tun_writer && writer_kick(io)<0) outcome=NC_SYS;
    if (outcome==NC_OK && nc_rx_decrypt_error(d)) { reason("RX_decrypt",NC_SYS);outcome=NC_SYS; }
    return outcome;
}
static nc_status decrypt_drain_done(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_clock_cache *clock_cache,
        unsigned *tcp_data_count) {
    return decrypt_drain_done_impl(io,t,now,dual,diag_tcp,reorder,clock_cache,tcp_data_count,true);
}
static nc_status decrypt_drain_done_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool reorder,const nc_clock_cache *clock_cache) {
    /* Never commit a completion from a retired UDP socket, even if its key
     * is still valid. Only the owner advances head, always in FIFO order. */
    while (__builtin_expect(t->rx_retired!=0,0)) {
        if (!nc_rx_decrypt_head_ready(t->rx_decrypt)) {
            if (nc_rx_decrypt_error(t->rx_decrypt)) { reason("RX_decrypt",NC_SYS);return NC_SYS; }
            return NC_OK;
        }
        nc_rx_decrypt_consume_head(t->rx_decrypt);
        --t->rx_retired;
    }
    return decrypt_drain_done_impl(io,t,now,dual,false,reorder,clock_cache,NULL,false);
}
static nc_status decrypt_drain_all(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_clock_cache *clock_cache,
        unsigned *tcp_data_count) {
    nc_rx_decrypt *d=t->rx_decrypt;
    while (nc_rx_decrypt_in_flight(d)) {
        nc_status status=decrypt_drain_done(io,t,now,dual,diag_tcp,reorder,clock_cache,tcp_data_count);
        if (status!=NC_OK) return status;
        if (!nc_rx_decrypt_in_flight(d)) break;
        if (t->tun_pending_len || (reorder && (t->rx_reorder->blocked || t->tun_pending_reorder)) ||
            (io->packet8 && nc_packet8_blocked(io->packet8)))
            break;
        if (nc_rx_decrypt_wait_head(d)<0) { reason("RX_decrypt",NC_SYS);return NC_SYS; }
    }
    return NC_OK;
}
static inline __attribute__((always_inline)) nc_status decrypt_sync_one_impl(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_rx_frame *frame,nc_endpoint from,
        unsigned *tcp_data_count,bool small_inline,bool small_direct,bool idle_inline,bool decrypt_inline,
        uint8_t *secondary_skip,bool single) {
    nc_engine *e=t->engine;
    nc_buf ip={io->ip,sizeof io->ip,0};
    nc_tun_writer *reserved=NULL;
    uint8_t reserve_flags=0;
    nc_rx_result result={0};
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG)
    bool want_direct=small_direct || idle_inline;
    if (!want_direct) reserved=reserve_tun_ip(io,t,&ip,dual,single,false,false,&reserve_flags,secondary_skip);
#endif
    nc_status status=nc_engine_rx_receive(e,frame,from,now,&ip,&result);
    if (status!=NC_OK && status!=NC_AGAIN) {
        if ((small_inline || decrypt_inline) && status==NC_AUTH) nc_rx_decrypt_count_auth_drop(t->rx_decrypt);
        nc_counter_add(&t->engine_rx_rejects,1);
    }
    if (status==NC_AGAIN) {
        t->cookie_to=from;t->cookie_associated=true;
        release_tun_ip(reserved,ip);
        return NC_OK;
    }
    if (status!=NC_OK) {
        release_tun_ip(reserved,ip);
        if (__builtin_expect(fatal(status),0)) { reason("engine_RX",status);return status; }
        return NC_OK;
    }
    nc_status delivered=single ?
        decrypt_deliver_one(io,t,now,dual,diag_tcp,reorder,&ip,&reserved,reserve_flags,&result,tcp_data_count,small_direct,idle_inline,decrypt_inline) :
        decrypt_deliver_one_multi(io,t,now,dual,reorder,&ip,&reserved,reserve_flags,&result,small_direct,idle_inline,decrypt_inline);
    return fatal(delivered) ? delivered : NC_OK;
}
static nc_status decrypt_sync_one(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_rx_frame *frame,nc_endpoint from,
        unsigned *tcp_data_count,bool small_inline,bool small_direct,bool idle_inline,bool decrypt_inline,
        uint8_t *secondary_skip) {
    return decrypt_sync_one_impl(io,t,now,dual,diag_tcp,reorder,frame,from,tcp_data_count,
        small_inline,small_direct,idle_inline,decrypt_inline,secondary_skip,true);
}
static nc_status decrypt_sync_one_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool reorder,const nc_rx_frame *frame,nc_endpoint from,bool small_inline,bool small_direct,
        bool idle_inline,bool decrypt_inline,uint8_t *secondary_skip) {
    return decrypt_sync_one_impl(io,t,now,dual,false,reorder,frame,from,NULL,
        small_inline,small_direct,idle_inline,decrypt_inline,secondary_skip,false);
}
#define NC_RXD_SYNC(w,f,small,sdir,idle,dinl,skip) (single ? \
    decrypt_sync_one(io,t,now,dual,diag_tcp,reorder,(w),(f),&tcp_data_count,(small),(sdir),(idle),(dinl),(skip)) : \
    decrypt_sync_one_multi(io,t,now,dual,reorder,(w),(f),(small),(sdir),(idle),(dinl),(skip)))
/* A deferred sync packet is a FIFO barrier for its own tunnel only. In a
 * group the owner returns to poll rather than waiting on one pool's head. */
#define NC_RXD_DRAIN_BEFORE_SYNC() (single ? \
    decrypt_drain_all(io,t,now,dual,diag_tcp,reorder,clock_cache,&tcp_data_count) : \
    decrypt_drain_done_multi(io,t,now,dual,reorder,clock_cache))
#define NC_RXD_DRAIN_DONE() (single ? \
    decrypt_drain_done(io,t,now,dual,diag_tcp,reorder,clock_cache,&tcp_data_count) : \
    decrypt_drain_done_multi(io,t,now,dual,reorder,clock_cache))
static inline __attribute__((always_inline)) nc_status receive_udp_decrypt_impl(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_clock_cache *clock_cache,bool single) {
    nc_rx_decrypt *d=t->rx_decrypt;
    nc_engine *e=t->engine;
    if (reorder) {
        nc_status pre=single ? reorder_before_receive(io,now) : reorder_before_receive_multi(io,t,now);
        if (pre!=NC_OK || t->rx_reorder->blocked || t->tun_pending_reorder) return pre;
    }
    if (io->tun_writer_gso_drop_ms) nc_tun_gso_drop_tick(io,t,now.mono_ms);
    nc_udp_stamp started=nc_udp_diag_service_begin(t);
    bool prev_ring_batch=io->tun_tx_ring_owner_batching;
    if (io->tun_tx_ring_owner.ready) io->tun_tx_ring_owner_batching=true;
    bool exhausted=false;
    if (reorder) {
        t->rx_reorder_now_us=reorder_us(now);
        if (clock_cache) (void)nc_clock_diag_us(clock_cache,&t->rx_reorder_now_us);
    }
    if (diag_tcp) {
        uint64_t arrival_us=0;
        bool time_valid=clock_cache ? nc_clock_diag_us(clock_cache,&arrival_us) : false;
        nc_wg_diag_service(&t->wg_rx_diag,arrival_us,time_valid);
    }
    nc_status outcome=NC_OK;
    unsigned tcp_data_count=0;
    unsigned pending_wake=0;
    bool writers_busy=false;
    uint8_t secondary_skip=0;
    if (nc_rx_decrypt_has_deferred(d)) {
        outcome=NC_RXD_DRAIN_BEFORE_SYNC();
        if (outcome!=NC_OK || nc_rx_decrypt_in_flight(d) || t->tun_pending_len ||
            (reorder && (t->rx_reorder->blocked || t->tun_pending_reorder)) ||
            (io->packet8 && nc_packet8_blocked(io->packet8))) goto finish;
        nc_endpoint dfrom={0};
        const nc_rx_frame *frame=nc_rx_decrypt_deferred(d,&dfrom);
        outcome=NC_RXD_SYNC(frame,dfrom,false,false,false,false,&secondary_skip);
        nc_rx_decrypt_clear_deferred(d);
        if (outcome!=NC_OK || t->tun_pending_len ||
            (reorder && (t->rx_reorder->blocked || t->tun_pending_reorder)) ||
            (io->packet8 && nc_packet8_blocked(io->packet8))) goto finish;
    }
    if (single) nc_udp_refill(io,t);
    else nc_udp_refill_group(io,t);
    unsigned budget=t->udp_rx_extra ? 16 : t->udp_rx_budget==1 ? 32 : t->udp_rx_budget;
    for (unsigned i=0;i<budget && !t->tun_pending_len &&
            (!reorder || (!t->rx_reorder->blocked && !t->tun_pending_reorder)) &&
            (!io->packet8 || !nc_packet8_blocked(io->packet8));++i) {
        if (i==8 && t->udp_rx_budget==1 && !nc_udp_retained(t)) break;
        nc_span wire={0}; nc_endpoint from; nc_udp_lease lease={0};
        nc_status status=single ? nc_udp_borrow(io,t,&wire,&from,&lease) :
            nc_udp_borrow_prefilled(io,t,&wire,&from,&lease);
        /* Group refill yields after one batch; only a drained socket ends
         * this tunnel's SERVICE, exactly as in receive_udp_impl. */
        if (status==NC_AGAIN) { exhausted=single || t->udp_rx.drained;break; }
        if (status!=NC_OK) {
            io_drop(io,"UDP_RX",status);
            if (fatal(status)) { outcome=status;break; }
            continue;
        }
        nc_rx_prepared prep;
        nc_rx_prepare_outcome decision=nc_engine_rx_prepare(e,wire,from,now,
            nc_rx_decrypt_slot_cap(d),&prep);
        if (decision!=NC_RX_PREPARE_OFFLOAD && decision!=NC_RX_PREPARE_FALLBACK) {
            nc_status released=nc_udp_release(t,&lease);
            if (decision==NC_RX_PREPARE_REPLAY) nc_rx_decrypt_count_replay_drop(d);
            nc_counter_add(&t->engine_rx_rejects,1);
            if (decision==NC_RX_PREPARE_ERROR) { reason("engine_RX",prep.error);outcome=prep.error; }
            if (released!=NC_OK) { reason("UDP_release",released);outcome=released;break; }
            if (outcome!=NC_OK) break;
            continue;
        }
        bool deferred=false,blocked=false;
        if (decision==NC_RX_PREPARE_FALLBACK) goto fallback;
        if (io->rx_decrypt_min_bytes && prep.frame.cipher_tag.len<io->rx_decrypt_min_bytes &&
                !nc_rx_decrypt_in_flight(d)) {
            if (!single && !reorder && io->tun_writer_idle_inline && io->tun_writer)
                decrypt_idle_rate_charge(&io->rx_decrypt_idle_rate,now.mono_ms,1u);
            nc_rx_decrypt_count_inline_small(d);
            bool small_direct=!writers_busy && nc_tun_idle_busy_allowed(io) && io->tun_writer &&
                (!io->packet8 || !nc_packet8_count(io->packet8)) && tun_writers_idle(io,dual);
            if (!small_direct) writers_busy=true;
            outcome=NC_RXD_SYNC(&prep.frame,from,true,small_direct,false,false,&secondary_skip);
            goto release;
        }
        /* Two-tier inline decrypt bypass:
         * - Tier 1 (<=13 kpps with idle writers and no packet8 backlog):
         *   matches 69f918b7 for both N=1 and groups by decrypting low-rate
         *   UDP (direct to TUN) and first-of-burst low-rate TCP (zero-copy
         *   into tun_writer) inline on owner without waking rx_decrypt;
         *   subsequent packets of a TCP burst see !tun_writers_idle and
         *   pipeline to rx_decrypt.
         * - Tier 2 (<=23 kpps sustained / <=26 kpps burst, groups only and
         *   UDP-only when proto=udp): keeps dual u100p1200 (~20.8 kpps) inline
         *   on owner -> zero-copy tun_writer, while N=1 keeps exact 69f918b7
         *   offload above 13 kpps (u250p1200, u100p256) and heavy group loads
         *   (>23 kpps: isolation-b, dual tcp4) offload to rx_decrypt. */
        if (!reorder && io->tun_writer_idle_inline && io->tun_writer &&
                !nc_rx_decrypt_in_flight(d) &&
                prep.frame.cipher_tag.len<=(size_t)io->tun_writer_idle_inline+31u &&
                nc_tun_idle_busy_allowed(io) &&
                (!t->rx_last_non_udp || nc_tun_idle_busy_tcp_allowed(io))) {
            bool proto_ok=io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_ANY ||
                !t->rx_last_non_udp;
            bool can_tier2=!single && proto_ok &&
                decrypt_offload_rate_can_probe(&io->rx_decrypt_idle_rate,now.mono_ms);
            bool tun_idle_checked=false,tun_idle_now=false,can_tier1=false;
            if (decrypt_idle_rate_can_probe(&io->rx_decrypt_idle_rate,now.mono_ms)) {
                tun_idle_checked=true;
                tun_idle_now=(!io->packet8 || !nc_packet8_count(io->packet8)) &&
                    tun_writers_idle(io,dual);
                can_tier1=tun_idle_now;
            }
            if (can_tier1 || can_tier2) {
                decrypt_idle_rate_charge(&io->rx_decrypt_idle_rate,now.mono_ms,1u);
                if (!io->rx_decrypt_idle_rate.high && !tun_idle_checked)
                    tun_idle_now=(!io->packet8 || !nc_packet8_count(io->packet8)) &&
                        tun_writers_idle(io,dual);
                bool allow_tier1=tun_idle_now && !io->rx_decrypt_idle_rate.high;
                bool allow_tier2=!single && proto_ok && !io->rx_decrypt_idle_rate.decrypt_high;
                if (allow_tier1 || allow_tier2) {
                    bool tun_inline=allow_tier1 && proto_ok;
                    nc_rx_decrypt_count_inline_idle(d);
                    outcome=NC_RXD_SYNC(&prep.frame,from,false,false,tun_inline,true,&secondary_skip);
                    goto release;
                }
            }
        }
        if (nc_rx_decrypt_full(d)) {
            if (pending_wake) {
                if (nc_rx_decrypt_wake(d)<0) { reason("RX_decrypt_wake",NC_SYS);outcome=NC_SYS;goto release; }
                pending_wake=0;
            }
            outcome=NC_RXD_DRAIN_DONE();
            if (outcome!=NC_OK) goto release;
            blocked=t->tun_pending_len || (reorder && (t->rx_reorder->blocked || t->tun_pending_reorder)) ||
                (io->packet8 && nc_packet8_blocked(io->packet8));
            if (blocked || nc_rx_decrypt_full(d)) goto fallback;
        }
        uint8_t **udp_buf=nc_rx_decrypt_swap_enabled(d) ? nc_udp_lease_buf_ptr(t,&lease) : NULL;
        int sub_rc=-1;
        if (udp_buf && *udp_buf && prep.frame.cipher_tag.data>=wire.data) {
            size_t rel=(size_t)(prep.frame.cipher_tag.data-wire.data);
            size_t off=NC_TUN_WRITER_SWAP_HEADROOM+rel;
            if (off>=14u && off<=UINT16_MAX && rel+prep.frame.cipher_tag.len<=wire.len) {
                sub_rc=nc_rx_decrypt_submit_swap_nowake(d,&prep,from,now,udp_buf,(uint16_t)off);
                if (sub_rc==0) nc_counter_add(&t->udp_rx_zero_copy_swaps,1);
            } else {
                sub_rc=nc_rx_decrypt_submit_nowake(d,&prep,from,now);
            }
        } else {
            sub_rc=nc_rx_decrypt_submit_nowake(d,&prep,from,now);
        }
        if (sub_rc<0) {
            reason("RX_decrypt_submit",NC_SYS);outcome=NC_SYS;
        } else ++pending_wake;
        goto release;
fallback:
        if (pending_wake) {
            if (nc_rx_decrypt_wake(d)<0) { reason("RX_decrypt_wake",NC_SYS);outcome=NC_SYS;goto release; }
            pending_wake=0;
        }
        nc_rx_decrypt_count_fallback(d);
        deferred=blocked || nc_rx_decrypt_in_flight(d);
        if (deferred) {
            if (nc_rx_decrypt_defer(d,&prep.frame,from)<0) {
                outcome=errno==ENOMEM ? NC_NOMEM : NC_INVALID;
                reason("RX_decrypt_defer",outcome);
            }
        } else outcome=NC_RXD_SYNC(&prep.frame,from,false,false,false,false,&secondary_skip);
release:
        /* All successful prepares end here, including submit/wake failures.
         * Only the owned deferred copy may cross the UDP lease boundary. */
        nc_wipe(prep.frame.body,prep.frame.body_len);
        status=nc_udp_release(t,&lease);
        if (status!=NC_OK) { reason("UDP_release",status);outcome=status;break; }
        if (outcome!=NC_OK || blocked) break;
        if (pending_wake==4u) {
            if (nc_rx_decrypt_wake(d)<0) { reason("RX_decrypt_wake",NC_SYS);outcome=NC_SYS;break; }
            pending_wake=0;
        }
        if (deferred) {
            outcome=NC_RXD_DRAIN_BEFORE_SYNC();
            if (outcome!=NC_OK) break;
            if (nc_rx_decrypt_in_flight(d) || t->tun_pending_len ||
                (reorder && (t->rx_reorder->blocked || t->tun_pending_reorder)) ||
                (io->packet8 && nc_packet8_blocked(io->packet8)))
                break;
            nc_endpoint dfrom={0};
            const nc_rx_frame *frame=nc_rx_decrypt_deferred(d,&dfrom);
            outcome=NC_RXD_SYNC(frame,dfrom,false,false,false,false,&secondary_skip);
            nc_rx_decrypt_clear_deferred(d);
            if (outcome!=NC_OK) break;
        }
    }
finish:
    if (outcome==NC_OK && pending_wake) {
        if (nc_rx_decrypt_wake(d)<0) { reason("RX_decrypt_wake",NC_SYS);outcome=NC_SYS; }
        pending_wake=0;
    }
    if (outcome==NC_OK)
        outcome=NC_RXD_DRAIN_DONE();
    if (reorder && outcome==NC_OK && !t->tun_pending_reorder && !t->rx_reorder->blocked &&
        !nc_rx_decrypt_in_flight(d)) {
        reorder_delivery rd={.io=io,.t=single ? NULL : t,.now=now,.dual=dual};
        nc_status rs=nc_rx_reorder_service_end(t->rx_reorder,exhausted,
            t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&rd);
        if (rs!=NC_OK && rs!=NC_AGAIN && rs!=NC_DROP) outcome=rs;
    }
    if (outcome==NC_OK && io->packet8 && nc_packet8_count(io->packet8) && !nc_packet8_blocked(io->packet8)) {
        nc_status ps=nc_packet8_flush(io->packet8,now.mono_ms);
        if (ps!=NC_OK && ps!=NC_AGAIN) outcome=ps;
    }
    io->tun_tx_ring_owner_batching=prev_ring_batch;
    if (!prev_ring_batch && __builtin_expect(io->tun_tx_ring_owner.pending!=0,0)) nc_tun_owner_flush(io);
    if (io->tun_writer && writer_kick(io)<0) outcome=NC_SYS;
    if (diag_tcp) nc_tcp_diag_histogram(t->tcp_rx_diag.service_hist,tcp_data_count);
    nc_udp_diag_service_end(t,started);
    return outcome;
}
#undef NC_RXD_SYNC
#undef NC_RXD_DRAIN_BEFORE_SYNC
#undef NC_RXD_DRAIN_DONE
static nc_status receive_udp_decrypt(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool diag_tcp,bool reorder,const nc_clock_cache *clock_cache) {
    return receive_udp_decrypt_impl(io,t,now,dual,diag_tcp,reorder,clock_cache,true);
}
static nc_status receive_udp_decrypt_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool dual,bool reorder,const nc_clock_cache *clock_cache) {
    return receive_udp_decrypt_impl(io,t,now,dual,false,reorder,clock_cache,false);
}
static nc_status receive_udp(nc_linux *io,nc_time now,bool tun_was_ready,
        const nc_clock_cache *clock_cache) {
    nc_linux_tunnel *t=&io->tunnel;
    if (__builtin_expect(t->rx_decrypt!=NULL,0))
        return receive_udp_decrypt(io,t,now,false,t->diag_tcp,t->rx_reorder_mode!=0,clock_cache);
    if (t->rx_reorder_mode) {
        nc_status status=reorder_before_receive(io, now);
        if (status!=NC_OK || t->rx_reorder->blocked || t->tun_pending_reorder)
            return status;
        if (t->diag_tcp) return receive_udp_impl(io,t,now,tun_was_ready,false,true,true,clock_cache,false);
        return receive_udp_impl(io,t,now,tun_was_ready,false,false,true,clock_cache,false);
    }
    if (t->diag_tcp) return receive_udp_impl(io,t,now,tun_was_ready,false,true,false,clock_cache,false);
    return receive_udp_impl(io,t,now,tun_was_ready,false,false,false,clock_cache,false);
}
static nc_status receive_udp_two(nc_linux *io,nc_time now,bool tun_was_ready,
        const nc_clock_cache *clock_cache) {
    nc_linux_tunnel *t=&io->tunnel;
    if (__builtin_expect(t->rx_decrypt!=NULL,0))
        return receive_udp_decrypt(io,t,now,true,t->diag_tcp,t->rx_reorder_mode!=0,clock_cache);
    if (t->rx_reorder_mode) {
        nc_status status=reorder_before_receive(io, now);
        if (status!=NC_OK || t->rx_reorder->blocked || t->tun_pending_reorder)
            return status;
        if (t->diag_tcp) return receive_udp_impl(io,t,now,tun_was_ready,true,true,true,clock_cache,false);
        return receive_udp_impl(io,t,now,tun_was_ready,true,false,true,clock_cache,false);
    }
    if (t->diag_tcp) return receive_udp_impl(io,t,now,tun_was_ready,true,true,false,clock_cache,false);
    return receive_udp_impl(io,t,now,tun_was_ready,true,false,false,clock_cache,false);
}
static nc_status receive_udp_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,
        bool tun_was_ready,const nc_clock_cache *clock_cache) {
    if (__builtin_expect(t->rx_decrypt!=NULL,0))
        return receive_udp_decrypt_multi(io,t,now,io->tun_writer2!=NULL,t->rx_reorder_mode!=0,clock_cache);
    if (t->rx_reorder_mode) {
        nc_status status=reorder_before_receive_multi(io, t, now);
        if (status!=NC_OK || t->rx_reorder->blocked || t->tun_pending_reorder)
            return status;
        if (io->tun_writer2)
            return receive_udp_impl(io,t,now,tun_was_ready,true,false,true,clock_cache,true);
        return receive_udp_impl(io,t,now,tun_was_ready,false,false,true,clock_cache,true);
    }
    if (io->tun_writer2) {
        if (t->diag_tcp) return receive_udp_impl(io,t,now,tun_was_ready,true,true,false,clock_cache,true);
        return receive_udp_impl(io,t,now,tun_was_ready,true,false,false,clock_cache,true);
    }
    if (t->diag_tcp) return receive_udp_impl(io,t,now,tun_was_ready,false,true,false,clock_cache,true);
    return receive_udp_impl(io,t,now,tun_was_ready,false,false,false,clock_cache,true);
}
static inline __attribute__((always_inline)) nc_status retry_tun_impl(nc_linux *io,nc_linux_tunnel *t,bool single) {
    if (single) t=&io->tunnel;
    if (t->tun_pending_reorder) {
        reorder_delivery d={.io=io,.t=single ? NULL : t,.now={.mono_ms=t->rx_reorder_now_us/1000},.dual=io->tun_writer2!=NULL};
        nc_status status=nc_rx_reorder_offer(t->rx_reorder,&t->tun_pending_rx,
            (nc_span){t->tun_pending,t->tun_pending_len},t->rx_reorder_now_us,single ? reorder_deliver : reorder_deliver_multi,&d);
        if (status!=NC_AGAIN) {
            nc_wipe(t->tun_pending,t->tun_pending_len);t->tun_pending_len=0;
            t->tun_pending_reorder=false;t->tun_pending_rx=(nc_rx_result){0};
            if (!t->rx_reorder->blocked) t->tun_pending_target=NC_TUN_PENDING_NONE;
        }
        if (io->tun_writer && writer_kick(io)<0) return NC_SYS;
        return status==NC_AGAIN || status==NC_DROP ? NC_OK : status;
    }
    nc_span ip={t->tun_pending,t->tun_pending_len};
    nc_status status=io->tun_writer_idle_inline && t->tun_pending_target==NC_TUN_PENDING_INLINE ?
        (single ? deliver_idle_inline_tun(io, ip, io->tun_writer2!=NULL) :
            deliver_idle_inline_tun_multi(io, t, ip, io->tun_writer2!=NULL)) :
        t->tun_pending_target==NC_TUN_PENDING_AFTER_PACKET8 ?
        (single ? deliver_legacy_tun(io, ip) : deliver_legacy_tun_multi(io, t, ip)) :
        io->tun_writer2 && t->tun_pending_target==NC_TUN_PENDING_QUEUE ? (single ? deliver_two_writers(io, ip) :
            deliver_two_writers_multi(io, t, ip)) :
        (single ? deliver_target(io, ip, t->tun_pending_target) : deliver_target_multi(io, t, ip, t->tun_pending_target));
    nc_udp_flow_audit_tun(t,(nc_span){t->tun_pending,t->tun_pending_len},status);
    if (status==NC_AGAIN) {
        return io->tun_writer && writer_kick(io)<0 ? NC_SYS : NC_OK;
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    t->mw_pending_tag=(nc_mw_tag){0};
#endif
    nc_wipe(t->tun_pending,t->tun_pending_len); t->tun_pending_len=0;
    t->tun_pending_target=NC_TUN_PENDING_NONE;
    if (status!=NC_OK) io_drop(io,"TUN_write",status);
    if (io->tun_writer && writer_kick(io)<0) return NC_SYS;
    return status==NC_DROP ? NC_OK : status;
}
static nc_status retry_tun(nc_linux *io) {
    return retry_tun_impl(io, NULL, true);
}
static nc_status retry_tun_multi(nc_linux *io, nc_linux_tunnel *t) {
    return retry_tun_impl(io, t, false);
}
#ifdef NC_TESTING
nc_status nc_test_linux_receive_udp(nc_linux *io,nc_engine *e,nc_time now) {
    nc_linux_tunnel *t=&io->tunnel;nc_engine *previous=t->engine;t->engine=e;
    nc_status status=io->tun_writer2 ? receive_udp_two(io,now,false,NULL) : receive_udp(io,now,false,NULL);
    t->engine=previous;return status;
}
nc_status nc_test_linux_deliver_tun(nc_linux *io,nc_span ip) {
    nc_linux_tunnel *t=&io->tunnel;
    nc_status status=io->tun_writer2 ? deliver_two_writers(io, ip) : deliver_tun(io, ip, 0);
    if (io->tun_writer2) t->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
    if (status==NC_AGAIN) {
        memcpy(t->tun_pending,ip.data,ip.len);t->tun_pending_len=ip.len;
    }
    return status;
}
nc_status nc_test_linux_retry_tun(nc_linux *io) { return retry_tun(io); }
nc_status nc_test_linux_receive_udp_multi(nc_linux *io,size_t id,nc_time now) {
    return receive_udp_multi(io,nc_linux_tunnel_at(io,id),now,false,NULL);
}
nc_status nc_test_linux_retry_tun_multi(nc_linux *io,size_t id) {
    return retry_tun_multi(io, nc_linux_tunnel_at(io,id));
}
nc_status nc_test_linux_reorder_continue(nc_linux *io,nc_time now) { return reorder_continue(io, now); }
#endif
static nc_status receive_tun(nc_linux *io,nc_time now) {
    nc_linux_tunnel *t=&io->tunnel;
    nc_engine *e=t->engine;
    t->tx_direct_used=0;
    unsigned total_read=0;
#ifndef NC_PIPELINE_PROFILE
    /* Zero-copy TUN -> tx_encrypt fast-path: emit TUN/GSO segments directly into
     * the tx_encrypt slot buffer at plain_offset, eliminating both the io->ip
     * and engine queue copies/wipes on uplink bursts while keeping the 42-pkt
     * per-turn TX fairness budget. */
    nc_tx_encrypt *tx=t->tx_encrypt;
    size_t plain_offset=0;
    if (tx && t->udp>=0 && nc_tx_encrypt_direct(tx) &&
            nc_engine_tx_direct_offset(e,now,&plain_offset)) {
        unsigned submitted=0;
        const size_t need_tail=(size_t)io->mtu+1u+sizeof(struct virtio_net_hdr);
        bool tun_eagain=false;
        for (;total_read<42u && !nc_tx_encrypt_full(tx);) {
            size_t slot_cap=0;
            uint8_t *slot_buf=nc_tx_encrypt_slot_buf(tx,&slot_cap);
            if (!slot_buf || plain_offset+need_tail>slot_cap) break;
            nc_buf ip={slot_buf+plain_offset,slot_cap-plain_offset,0};
            nc_status status=nc_tun_read(io,&ip);
            if (status==NC_AGAIN) { tun_eagain=true; break; }
            ++total_read;
            if (status!=NC_OK) {
                if (ip.len) nc_wipe(ip.data,ip.len);
                io_drop(io,"TUN_read",status);
                if (fatal(status)) {
                    if (submitted) { t->tx_direct_used=(uint8_t)submitted; (void)nc_tx_encrypt_wake(tx); }
                    return status;
                }
                continue;
            }
            if (!nc_tx_encrypt_in_flight(tx) && ip.len<io->tx_encrypt_min_bytes) {
                nc_status eq=nc_engine_enqueue(e,(nc_span){ip.data,ip.len},now);
                nc_wipe(ip.data,ip.len);
                if (fatal(eq)) { reason("TUN_enqueue",eq); return eq; }
                break;
            }
            nc_tx_prepared prep={0};
            nc_status pst=nc_engine_tx_prepare_inplace(e,now,slot_buf,slot_cap,plain_offset,ip.len,&prep);
            if (pst==NC_OK) {
                if (nc_tx_encrypt_commit_nowake(tx,&prep)<0) {
                    nc_tx_key_release(prep.key_ref);
                    nc_wipe(slot_buf,prep.wire_len);
                    reason("TX_encrypt",NC_SYS);
                    return NC_SYS;
                }
                ++submitted;
                continue;
            }
            if (pst==NC_DROP) {
                nc_wipe(ip.data,ip.len);
                continue;
            }
            if (pst==NC_AGAIN) {
                nc_status eq=nc_engine_enqueue(e,(nc_span){ip.data,ip.len},now);
                nc_wipe(ip.data,ip.len);
                if (submitted) {
                    t->tx_direct_used=(uint8_t)submitted;
                    if (nc_tx_encrypt_wake(tx)<0) { reason("TX_encrypt",NC_SYS); return NC_SYS; }
                }
                if (fatal(eq)) { reason("TUN_enqueue",eq); return eq; }
                break;
            }
            nc_wipe(ip.data,ip.len);
            if (submitted) {
                t->tx_direct_used=(uint8_t)submitted;
                if (nc_tx_encrypt_wake(tx)<0) { reason("TX_encrypt",NC_SYS); return NC_SYS; }
            }
            if (fatal(pst)) { reason("TX_prepare",pst); return pst; }
            break;
        }
        if (submitted) {
            t->tx_direct_used=(uint8_t)submitted;
            if (nc_tx_encrypt_wake(tx)<0) { reason("TX_encrypt",NC_SYS); return NC_SYS; }
        }
        if (tun_eagain) return NC_OK;
    }
#endif
    /* Leave excess input in the kernel instead of reading into a full queue. */
    for (;total_read<64 && nc_engine_queue_space(e);++total_read) {
        nc_buf ip={io->ip,sizeof io->ip,0}; nc_status status=nc_tun_read(io,&ip);
        if (status==NC_AGAIN) break;
        if (status!=NC_OK) {
            io_drop(io,"TUN_read",status);
            if (fatal(status)) return status;
            continue;
        }
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_profile *previous_profile=nc_pipeline_bind(&io->pipeline_profile);
#endif
        status=nc_engine_enqueue(e,(nc_span){ip.data,ip.len},now);
#ifdef NC_PIPELINE_PROFILE
        (void)nc_pipeline_bind(previous_profile);
#endif
        nc_wipe(io->ip,ip.len);
        if (fatal(status)) { reason("TUN_enqueue",status); return status; }
    }
    return NC_OK;
}
/* Multi admission runs only after the owner selected the N>1 service.
 * Dispatch only: the fixed header names the source of every packet, later
 * fragments included, exactly as the single-tunnel path forwards them. The
 * selected engine stays authoritative for lengths, extension chains,
 * destination and AllowedIPs (nc_ip_validate). */
static int source_tunnel(const nc_linux *io,nc_span ip) {
    const uint8_t *source=NULL; unsigned family=0;
    if (!ip.data || !ip.len) return -1;
    if ((ip.data[0]>>4)==4) {
        if (ip.len<20) return -1;
        size_t header=(size_t)(ip.data[0]&15)*4;
        size_t length=(size_t)ip.data[2]*256+ip.data[3];
        if (header<20 || header>ip.len || length<header || length>ip.len) return -1;
        family=4;source=ip.data+12;
    } else if ((ip.data[0]>>4)==6) {
        if (ip.len<40 || 40+(size_t)ip.data[4]*256+ip.data[5]>ip.len) return -1;
        family=6;source=ip.data+8;
    } else return -1;
    for (size_t id=0;id<io->tunnel_count;++id) {
        const nc_settings *settings=io->tunnel_settings[id];
        for (size_t a=0;a<settings->address_count;++a)
            if (settings->addresses[a].family==family &&
                !memcmp(settings->addresses[a].addr,source,family==4 ? 4 : 16)) return (int)id;
    }
    return -1;
}
static bool multi_can_drain_queue(const nc_linux_tunnel *t) {
    if (t->udp<0) return false;
    nc_stats stats;nc_engine_stats(t->engine,&stats);
    return stats.state==NC_ESTABLISHED || stats.state==NC_REKEYING;
}
/* One held packet per full live tunnel. Recent contention bypasses the
 * one-tick grace period immediately. Otherwise let TX drain a short burst
 * before dropping excess input. Never wait for a socket to become writable
 * to discover another tunnel's first packet behind that burst. */
#define NC_MULTI_CONTENTION_MS 50u
static bool multi_contended(const nc_linux *io,size_t id,uint64_t now_ms) {
    for (size_t other=0;other<io->tunnel_count;++other) {
        uint64_t seen=io->multi_tun_seen[other];
        if (other!=id && seen && now_ms+1>=seen && now_ms+1-seen<=NC_MULTI_CONTENTION_MS) return true;
    }
    return false;
}
static bool multi_admission_blocked(const nc_linux *io,uint64_t now_ms) {
    if (!io->multi_held_mask) return false;
    if (io->multi_held_mask==((size_t)1<<io->tunnel_count)-1) return true;
    if (now_ms!=io->multi_hold_started_ms) return false;
    for (size_t id=0;id<io->tunnel_count;++id)
        if (io->multi_pending_len[id] && !multi_contended(io,id,now_ms)) return true;
    return false;
}
static bool multi_admission_held(const nc_linux *io) { return io->multi_held_mask!=0; }
static nc_status multi_retry_admission(nc_linux *io,nc_time now) {
    for (size_t id=0;id<io->tunnel_count;++id) {
        size_t len=io->multi_pending_len[id];
        if (!len) continue;
        uint8_t *held=io->multi_pending_ip+id*NC_LINUX_TUN_READ_MAX;
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        nc_engine *e=t->engine;
        if (!nc_engine_queue_space(e)) {
            if (multi_can_drain_queue(t)) continue;
            nc_counter_add(&io->tunnel_unhandshaked_drops[id],1);
        }
        nc_status status=nc_engine_enqueue(e,(nc_span){held,len},now);
        nc_wipe(held,len);io->multi_pending_len[id]=0;io->multi_held_mask&=~((size_t)1<<id);
        if (fatal(status)) { reason("TUN_enqueue",status);return status; }
    }
    return NC_OK;
}
static nc_status receive_tun_multi(nc_linux *io,nc_time now) {
    nc_status status=multi_retry_admission(io,now);
    if (status!=NC_OK || multi_admission_blocked(io,now.mono_ms)) return status;
    for (unsigned i=0;i<64;++i) {
        nc_buf ip={io->ip,sizeof io->ip,0};status=nc_tun_read(io,&ip);
        if (status==NC_AGAIN) break;
        if (status!=NC_OK) {
            io_drop(io,"TUN_read",status);
            if (fatal(status)) return status;
            nc_counter_add(&io->multi_unknown_sources,1);continue;
        }
        int id=source_tunnel(io,(nc_span){ip.data,ip.len});
        if (id<0) {
            nc_counter_add(&io->multi_unknown_sources,1);
            nc_wipe(ip.data,ip.len);continue;
        }
        io->multi_tun_seen[id]=now.mono_ms+1;
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,(unsigned)id);
        nc_engine *e=t->engine;
        if (!nc_engine_queue_space(e)) {
            if (multi_can_drain_queue(t)) {
                if (!io->multi_pending_len[id]) {
                    memcpy(io->multi_pending_ip+(size_t)id*NC_LINUX_TUN_READ_MAX,ip.data,ip.len);
                    if (!io->multi_held_mask) io->multi_hold_started_ms=now.mono_ms;
                    io->multi_pending_len[id]=ip.len;io->multi_held_mask|=(size_t)1<<id;nc_wipe(ip.data,ip.len);
                    if (multi_admission_blocked(io,now.mono_ms)) break;
                    continue;
                }
                /* Keep the oldest packet; only this member loses excess input. */
                nc_counter_add(&io->multi_admission_drops[id],1);
                nc_wipe(ip.data,ip.len);continue;
            }
            nc_counter_add(&io->tunnel_unhandshaked_drops[id],1);
        }
        /* The engine accounts its own queue drop for a full tunnel. */
        status=nc_engine_enqueue(e,(nc_span){ip.data,ip.len},now);
        nc_wipe(ip.data,ip.len);
        if (fatal(status)) { reason("TUN_enqueue",status);return status; }
    }
    return NC_OK;
}
#ifdef NC_TESTING
int nc_test_linux_source_tunnel(const nc_linux *io,nc_span ip) { return source_tunnel(io,ip); }
nc_status nc_test_linux_receive_tun_multi(nc_linux *io,nc_time now) { return receive_tun_multi(io,now); }
#endif
enum { UDP_RECOVERY_SHIFT=10, UDP_SILENCE_S=15, UDP_RECOVERY_MAX_S=120 };
static __attribute__((noinline, cold)) nc_status udp_recovery_single(nc_linux *io,uint64_t now_ms);
static __attribute__((noinline, cold)) nc_status udp_recovery_group(nc_linux *io,uint64_t now_ms);
#if defined(__clang__) && defined(__ARM_EABI__) && defined(__ARMEL__) && !defined(__thumb__)
#define NC_ARM_RECOVERY_DISPATCH 1
static nc_status transmit_or_recover(nc_linux *io,nc_time now,bool writable,bool *immediate);
#endif
static __attribute__((noinline, cold)) void defer_udp_rebind(nc_linux_tunnel *t,uint64_t now_ms) {
    const unsigned retry_seconds=1;
    t->udp_retry_due=status_next(now_ms,retry_seconds);
    fprintf(stderr,"warning field=UDP_rebind listen_port=%u errno=%d retry_s=%u\n",
        (unsigned)t->listen_port,errno,retry_seconds);
}
static __attribute__((noinline, cold)) nc_status rebind_udp(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms) {
    nc_status status=nc_udp_rebind(io,t);
    if (status==NC_AGAIN) {
        defer_udp_rebind(t,now_ms);
        return NC_OK;
    }
    if (status!=NC_OK) {reason("UDP_rebind",NC_SYS);return NC_SYS;}
    return NC_OK;
}
static __attribute__((noinline, cold)) nc_status retry_udp_rebind(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms) {
    if (now_ms<t->udp_retry_due) return NC_OK;
    return rebind_udp(io,t,now_ms);
}
static __attribute__((noinline, cold)) nc_status udp_tx_recover(nc_linux *io,nc_linux_tunnel *t,uint64_t now_ms,nc_status status) {
    io_drop(io,"UDP_TX",status);
    return rebind_udp(io,t,now_ms);
}
static __attribute__((noinline, cold)) nc_status sender_recover_group(nc_linux *io,uint64_t now_ms) {
    size_t id=nc_udp_sender_error_tunnel(io->udp_sender);
    if (id>=io->tunnel_count) {reason("UDP_sender",NC_SYS);return NC_SYS;}
    return udp_tx_recover(io,nc_linux_tunnel_at(io,id),now_ms,NC_SYS);
}
/* Only the encrypt-pool fallback passes handoff. Count fresh data at
 * construction, never a poll, handshake, keepalive or ciphertext retry.
 * Recheck the next head after every owner action, including control. */
static inline bool tx_handoff(nc_linux *io,nc_linux_tunnel *t,unsigned actions,unsigned *handoff) {
    if (!handoff || !nc_engine_tx_can_offload(t->engine,io->tx_encrypt_min_bytes)) return false;
    *handoff=actions;
    return true;
}
/* The ordinary service passes constant false: no group lookup or generation
 * work is added to the single-tunnel producer's packet path. */
static inline __attribute__((always_inline)) nc_status transmit_thread_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool *immediate,bool group,unsigned id,bool single,unsigned *handoff) {
    if (single) t=&io->tunnel;
    nc_engine *e=t->engine;
    *immediate=false;
    unsigned sent=0;nc_kind last_sent=0;
    /* One acquire snapshot per opt-in batch. No idle load at all for N=0.
     * Until the first publication only this owner can make the ring nonempty. */
    unsigned inline_left=io->udp_sender_inline && nc_udp_sender_idle(io->udp_sender) ? io->udp_sender_inline : 0;
    bool published=false;
    for (unsigned actions=0;actions<8;++actions) {
        if (actions && tx_handoff(io,t,actions,handoff)) break;
        nc_buf wire={0};nc_kind kind=0;
        /* Reserve before next: FULL cannot encrypt, consume a nonce, or
         * remove input from the engine queue. Its bound propagates to TUN. */
        if (nc_udp_sender_acquire(io->udp_sender,&wire)<0) {
            if (errno==EAGAIN) break;
            return group ? sender_recover_group(io,now.mono_ms) : udp_tx_recover(io,t,now.mono_ms,NC_SYS);
        }
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_profile *previous_profile=nc_pipeline_bind(&io->pipeline_profile);
#endif
        nc_status status=nc_engine_next(e,now,&wire,&kind);
#ifdef NC_PIPELINE_PROFILE
        (void)nc_pipeline_bind(previous_profile);
#endif
        if (status==NC_AGAIN) { nc_udp_sender_unreserve(io->udp_sender);break; }
        if (status==NC_EMPTY) {
            nc_udp_sender_unreserve(io->udp_sender);
            t->cookie_associated=false;t->cookie_to=(nc_endpoint){0};break;
        }
        if (status!=NC_OK) {
            nc_udp_sender_cancel(io->udp_sender);
            next_failure(io,t,status);
            continue;
        }
        if (kind==NC_COOKIE && !t->cookie_associated) {
            nc_engine_sent(e,NC_SYS,now);nc_udp_sender_cancel(io->udp_sender);
            reason("COOKIE_destination",NC_SYS);return NC_SYS;
        }
        nc_stats stats;nc_engine_stats(e,&stats);
        if (handoff && kind==NC_TRANSPORT && stats.queued) nc_tx_encrypt_count_inline_small(t->tx_encrypt);
        nc_endpoint to=kind==NC_COOKIE ? t->cookie_to : stats.endpoint;
        /* Commit engine ownership before either send or publication. From here
         * any unsent output is network loss, never a repeated engine nonce.
         * A deferred inline send keeps these exact ciphertext bytes. */
        nc_engine_sent(e,NC_OK,now);
        bool inline_sent=false;
        if (inline_left && kind!=NC_COOKIE && to.port==t->udp_endpoint.port &&
                !memcmp(to.ipv4,t->udp_endpoint.ipv4,sizeof to.ipv4)) {
            --inline_left;
            int result=group ? nc_udp_sender_send_reserved_tunnel(io->udp_sender,wire.len,id,t->generation) :
                nc_udp_sender_send_reserved(io->udp_sender,wire.len);
            if (__builtin_expect(result<0,0)) {
                nc_udp_sender_cancel(io->udp_sender);
                return group ? sender_recover_group(io,now.mono_ms) : udp_tx_recover(io,t,now.mono_ms,NC_SYS);
            }
            inline_sent=result==0;
        }
        if (!inline_sent) {
            /* Once any kind enters the FIFO, every successor follows it,
             * even if the worker finishes it before the next engine action. */
            inline_left=0;
            int result=group ? nc_udp_sender_publish_tunnel(io->udp_sender,wire.len,to,kind,id,t->generation) :
                nc_udp_sender_publish(io->udp_sender,wire.len,to,kind);
            if (__builtin_expect(result<0,0)) {
                nc_udp_sender_cancel(io->udp_sender);
                return group ? sender_recover_group(io,now.mono_ms) : udp_tx_recover(io,t,now.mono_ms,NC_SYS);
            }
            published=true;
        }
        if (kind==NC_COOKIE) {t->cookie_associated=false;t->cookie_to=(nc_endpoint){0};}
        ++sent;last_sent=kind;
    }
    if (io->tunnel_count>1 && sent && !t->rx_reorder && io->tun_writer_idle_inline && io->tun_writer)
        decrypt_idle_rate_charge(&io->rx_decrypt_idle_rate,now.mono_ms,sent);
    if (published && __builtin_expect(nc_udp_sender_kick(io->udp_sender)<0,0))
        return group ? sender_recover_group(io,now.mono_ms) : udp_tx_recover(io,t,now.mono_ms,NC_SYS);
    /* The eighth action ends owner work, not the 32-action pool budget. */
    if (sent==8 && !tx_handoff(io,t,8,handoff)) {
        nc_counter_add(&t->tx_budget_yields,1);
        nc_stats stats;nc_engine_stats(e,&stats);
        *immediate=last_sent==NC_TRANSPORT && stats.queued && stats.state==NC_ESTABLISHED;
    }
    return NC_OK;
}
/* Specialize the no-pool paths: no per-packet handoff checks or counters.
 * Keep the sender loop out of the direct worker dispatch on ARM. */
static __attribute__((noinline)) nc_status transmit_thread(nc_linux *io,nc_time now,bool *immediate) {
    return transmit_thread_impl(io,NULL,now,immediate,false,0,true,NULL);
}
static __attribute__((noinline)) nc_status transmit_thread_prefix(
        nc_linux *io,nc_time now,bool *immediate,unsigned *handoff) {
    return transmit_thread_impl(io,NULL,now,immediate,false,0,true,handoff);
}
static nc_status transmit_inline_prefix(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate,unsigned *handoff);
static nc_status drain_tx_encrypt(nc_linux *io,nc_linux_tunnel *t,nc_time now,bool *published) {
    nc_tx_encrypt *tx=t->tx_encrypt;
    nc_tx_encrypt_done done;
    t->tx_encrypt_sender_full=false;
    if (nc_tx_encrypt_direct(tx)) {
        while (nc_tx_encrypt_peek_done(tx,&done)) {
            nc_tx_encrypt_consume_head(tx);
            if (!done.ok && nc_tx_encrypt_error(tx)) {
                reason("TX_encrypt",NC_SYS);
                return NC_SYS;
            }
        }
        if (nc_tx_encrypt_error(tx)) {
            reason("TX_encrypt",NC_SYS);
            return NC_SYS;
        }
        if (__builtin_expect(nc_tx_encrypt_socket_error(tx)!=0,0))
            return udp_tx_recover(io,t,now.mono_ms,NC_SYS);
        return NC_OK;
    }
    while (nc_tx_encrypt_peek_done(tx,&done)) {
        if (!done.ok) {
            nc_tx_encrypt_consume_head(tx);
            reason("TX_encrypt",NC_SYS);
            return NC_SYS;
        }
        nc_buf wire={0};
        if (nc_udp_sender_acquire(io->udp_sender,&wire)<0) {
            if (errno==EAGAIN) {
                t->tx_encrypt_sender_full=true;
                break;
            }
            return udp_tx_recover(io,t,now.mono_ms,NC_SYS);
        }
        if (done.wire_len>wire.cap) {
            nc_udp_sender_cancel(io->udp_sender);
            nc_tx_encrypt_consume_head(tx);
            reason("TX_encrypt_cap",NC_LIMIT);
            return NC_SYS;
        }
        memcpy(wire.data,done.wire,done.wire_len);
        int pub=nc_udp_sender_publish(io->udp_sender,done.wire_len,done.endpoint,NC_TRANSPORT);
        nc_tx_encrypt_consume_head(tx);
        if (__builtin_expect(pub<0,0)) {
            nc_udp_sender_cancel(io->udp_sender);
            return udp_tx_recover(io,t,now.mono_ms,NC_SYS);
        }
        *published=true;
    }
    if (nc_tx_encrypt_error(tx)) {
        reason("TX_encrypt",NC_SYS);
        return NC_SYS;
    }
    return NC_OK;
}
static __attribute__((noinline, cold)) nc_status tx_encrypt_group_sender(void) {
    reason("TX_encrypt_group_sender",NC_INVALID);return NC_INVALID;
}
/* A group admits encrypt workers only in the direct mode (no shared sender),
 * so its specialization never reaches the sender-thread fallback. */
static inline __attribute__((always_inline)) nc_status transmit_tx_encrypt_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate,bool single) {
    if (single) t=&io->tunnel;
    nc_tx_encrypt *tx=t->tx_encrypt;
    nc_engine *e=t->engine;
    const bool direct=nc_tx_encrypt_direct(tx);
    *immediate=false;
    bool published=false;
    nc_status status=drain_tx_encrypt(io,t,now,&published);
    /* Recovery may have joined the pool and deferred the replacement bind. */
    if (status!=NC_OK || t->udp<0) return status;
    /* An idle ring may have a short prefix, pending ciphertext or control.
     * Flush older sender publications before entering the owner batch.
     * Only a handoff to eligible data continues without an extra poll. */
    unsigned used=t->tx_direct_used;
    t->tx_direct_used=0;
    if (!used && !nc_tx_encrypt_in_flight(tx) && !nc_engine_tx_can_offload(e,io->tx_encrypt_min_bytes)) {
        if (published && __builtin_expect(nc_udp_sender_kick(io->udp_sender)<0,0))
            return udp_tx_recover(io,t,now.mono_ms,NC_SYS);
        published=false;
        status=direct ? transmit_inline_prefix(io,t,now,writable,immediate,&used) :
            single ? transmit_thread_prefix(io,now,immediate,&used) : tx_encrypt_group_sender();
        if (status!=NC_OK || !used || t->udp<0) return status;
    }
    /* Once a slot is published every successor follows it, even short IP.
     * Defer wakeup until the chunk finishes so direct TX workers claim full
     * UDP_SEGMENT batches (42 for single-tunnel, 32 for group fairness). */
    const unsigned tx_budget=single && direct ? 42u : 32u;
    unsigned submitted=0;
    bool control=false;
    for (;used+submitted<tx_budget && !nc_tx_encrypt_full(tx);++submitted) {
        size_t slot_cap=0;
        uint8_t *slot_buf=nc_tx_encrypt_slot_buf(tx,&slot_cap);
        if (!slot_buf) {
            if (errno==EAGAIN) break;
            reason("TX_encrypt",NC_SYS);
            return NC_SYS;
        }
        nc_tx_prepared prep={0};
        nc_status prep_st=nc_engine_tx_prepare(e,now,slot_buf,slot_cap,&prep);
        if (prep_st==NC_EMPTY) break;
        if (prep_st==NC_AGAIN) {
            control=true;
            break;
        }
        if (prep_st!=NC_OK) {
            if (fatal(prep_st)) {
                owner_tx_failure(io,t,prep_st);
                if (prep_st==NC_INVALID) return prep_st;
            }
            /* A failed preparation has not published the current slot.
             * Wake older submissions before waiting for engine backoff. */
            break;
        }
        if (nc_tx_encrypt_commit_nowake(tx,&prep)<0) {
            nc_tx_key_release(prep.key_ref);
            nc_wipe(slot_buf,prep.wire_len);
            reason("TX_encrypt",NC_SYS);
            return NC_SYS;
        }
    }
    if (submitted) {
        if (io->tunnel_count>1 && !t->rx_reorder && io->tun_writer_idle_inline && io->tun_writer)
            decrypt_idle_rate_charge(&io->rx_decrypt_idle_rate,now.mono_ms,submitted);
        if (nc_tx_encrypt_wake(tx)<0) {
            reason("TX_encrypt",NC_SYS);
            return NC_SYS;
        }
        status=drain_tx_encrypt(io,t,now,&published);
        if (status!=NC_OK || t->udp<0) return status;
    }
    if (published && __builtin_expect(nc_udp_sender_kick(io->udp_sender)<0,0))
        return udp_tx_recover(io,t,now.mono_ms,NC_SYS);

    /* A submission can start rekey. If this drain completed the last slot,
     * there may be no more eventfd notifications to start the prelude. */
    if (control && !nc_tx_encrypt_in_flight(tx) && nc_engine_deadline(e)<=now.mono_ms)
        *immediate=true;
    if (used+submitted==tx_budget) {
        nc_counter_add(&t->tx_budget_yields,1);
        if (nc_engine_queue_head_len(e) && !nc_tx_encrypt_full(tx))
            *immediate=true;
    }
    if (!t->tx_encrypt_sender_full && nc_tx_encrypt_head_ready(tx))
        *immediate=true;
    return NC_OK;
}
static nc_status transmit_tx_encrypt(nc_linux *io,nc_time now,bool writable,bool *immediate) {
    return transmit_tx_encrypt_impl(io,NULL,now,writable,immediate,true);
}
static nc_status transmit_tx_encrypt_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate) {
    return transmit_tx_encrypt_impl(io,t,now,writable,immediate,false);
}
static nc_status transmit_thread_multi(nc_linux *io,nc_linux_tunnel *t,nc_time now,bool *immediate) {
    return transmit_thread_impl(io,t,now,immediate,false,0,false,NULL);
}
static inline __attribute__((always_inline)) nc_status transmit_inline_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate,unsigned *handoff) {
    nc_engine *e=t->engine;
    *immediate=false;
    if (t->pending && t->writable && !writable) return NC_OK;
    unsigned sent=0; nc_kind last_sent=0;
    /* Bounds actual sends as well as construction calls, including failures. */
    for (unsigned actions=0;actions<8;++actions) {
        if (!t->pending) {
            if (actions && tx_handoff(io,t,actions,handoff)) break;
            nc_buf wire={t->tx,sizeof t->tx,0}; nc_kind kind=0;
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_profile *previous_profile=nc_pipeline_bind(&io->pipeline_profile);
#endif
            nc_status status=nc_engine_next(e,now,&wire,&kind);
#ifdef NC_PIPELINE_PROFILE
            (void)nc_pipeline_bind(previous_profile);
#endif
            if (status==NC_AGAIN) break;
            if (status==NC_EMPTY) { t->cookie_associated=false; t->cookie_to=(nc_endpoint){0}; break; }
            if (status!=NC_OK) {
                next_failure(io,t,status);
                continue;
            }
            nc_stats stats; nc_engine_stats(e,&stats);
            if (handoff && kind==NC_TRANSPORT && stats.queued) nc_tx_encrypt_count_inline_small(t->tx_encrypt);
            if (kind==NC_COOKIE && !t->cookie_associated) {
                nc_engine_sent(e,NC_SYS,now);
                reason("COOKIE_destination",NC_SYS); return NC_SYS;
            }
            t->pending_to=kind==NC_COOKIE ? t->cookie_to : stats.endpoint;
            t->pending_len=wire.len; t->pending_kind=kind; t->pending=true;
        }
        nc_status status=nc_udp_send(io,t,t->pending_to,(nc_span){t->tx,t->pending_len});
        nc_engine_sent(e,status,now);
        if (status==NC_AGAIN) { t->writable=true; break; }
        nc_kind kind=t->pending_kind; bool cookie=kind==NC_COOKIE;
        /* engine_next writes wire output only; release ciphertext ownership. */
        t->pending=t->writable=false; t->pending_len=0; t->pending_kind=0;
        if (cookie) { t->cookie_associated=false; t->cookie_to=(nc_endpoint){0}; }
        if (__builtin_expect(status!=NC_OK,0)) return udp_tx_recover(io,t,now.mono_ms,status);
        ++sent; last_sent=kind;
    }
    if (io->tunnel_count>1 && sent && !t->rx_reorder && io->tun_writer_idle_inline && io->tun_writer)
        decrypt_idle_rate_charge(&io->rx_decrypt_idle_rate,now.mono_ms,sent);
    if (sent==8 && !tx_handoff(io,t,8,handoff)) {
        nc_counter_add(&t->tx_budget_yields,1);
        nc_stats stats; nc_engine_stats(e,&stats);
        /* Only a successful established data burst justifies another immediate
         * tick. Failed/blocked output and prelude/key gates keep their timers. */
        *immediate=last_sent==NC_TRANSPORT && stats.queued && stats.state==NC_ESTABLISHED;
    }
    return NC_OK;
}
static __attribute__((noinline)) nc_status transmit_inline_prefix(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate,unsigned *handoff) {
    return transmit_inline_impl(io,t,now,writable,immediate,handoff);
}
static __attribute__((noinline)) nc_status transmit_inline(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate) {
    return transmit_inline_impl(io,t,now,writable,immediate,NULL);
}
static inline __attribute__((always_inline)) nc_status transmit_impl(
        nc_linux *io,nc_linux_tunnel *t,nc_time now,bool writable,bool *immediate,bool single) {
    if (single) t=&io->tunnel;
    if (__builtin_expect(t->tx_encrypt!=NULL,0))
        return single ? transmit_tx_encrypt(io,now,writable,immediate) : transmit_tx_encrypt_multi(io,t,now,writable,immediate);
    if (io->udp_sender) return (single ? transmit_thread(io, now, immediate) : transmit_thread_multi(io, t, now, immediate));
    return transmit_inline(io,t,now,writable,immediate);
}
#ifdef NC_ARM_RECOVERY_DISPATCH
__attribute__((noinline))
#endif
static nc_status transmit(nc_linux *io, nc_time now, bool writable, bool *immediate) {
    return transmit_impl(io, NULL, now, writable, immediate, true);
}
static nc_status transmit_multi(nc_linux *io, nc_linux_tunnel *t, nc_time now, bool writable, bool *immediate) {
    return transmit_impl(io, t, now, writable, immediate, false);
}
#ifdef NC_TESTING
nc_status nc_test_linux_transmit(nc_linux *io,nc_engine *e,nc_time now,bool *immediate) {
    nc_linux_tunnel *t=&io->tunnel;nc_engine *previous=t->engine;t->engine=e;
    nc_status status=transmit(io, now, false, immediate);
    t->engine=previous;return status;
}
#endif
static bool udp_flow_balance(const nc_udp_flow_audit *a) {
    if (!a->source.port || a->incomplete || a->overflow) return false;
    uint64_t datagrams=a->accepted.datagrams,bytes=a->accepted.payload_bytes;
    const nc_udp_flow_count *outcomes[]={&a->delivered,&a->failed,&a->cancelled};
    for (unsigned i=0;i<3;++i) {
        if (outcomes[i]->datagrams>datagrams || outcomes[i]->payload_bytes>bytes) return false;
        datagrams-=outcomes[i]->datagrams; bytes-=outcomes[i]->payload_bytes;
    }
    return datagrams==(uint64_t)a->active && bytes==a->active_bytes;
}
static uint32_t udp_flow_ipv4(const uint8_t ip[4]) {
    return (uint32_t)ip[0]<<24 | (uint32_t)ip[1]<<16 | (uint32_t)ip[2]<<8 | (uint32_t)ip[3];
}
static void udp_flow_log(const nc_linux_tunnel *t) {
    const nc_udp_flow_audit *a=&t->udp_flow;
    fprintf(stderr,"io_diag udp_flow_enabled=%u udp_flow_complete=%u udp_flow_overflow=%u udp_flow_pinned=%u udp_flow_balance_ok=%u"
            " udp_flow_source_ipv4=%" PRIu32 " udp_flow_source_port=%u udp_flow_destination_ipv4=%" PRIu32 " udp_flow_destination_port=%u\n",
            (unsigned)(a->source.port!=0),(unsigned)(a->source.port && !a->incomplete && !a->overflow),(unsigned)a->overflow,(unsigned)a->pinned,(unsigned)udp_flow_balance(a),
            a->source.port ? udp_flow_ipv4(a->source.ipv4) : 0,(unsigned)a->source.port,
            a->pinned ? udp_flow_ipv4(a->destination) : 0,(unsigned)(a->pinned ? a->destination_port : 0));
    const nc_udp_flow_count *counts[]={&a->accepted,&a->delivered,&a->failed,&a->cancelled,&a->retained_final};
    const char *names[]={"accepted","delivered","failed","cancelled","retained_final"};
    for (unsigned i=0;i<5;++i)
        fprintf(stderr,"io_diag udp_flow_%s_datagrams=%" PRIu64 " udp_flow_%s_payload_bytes=%" PRIu64 "\n",
                names[i],counts[i]->datagrams,names[i],counts[i]->payload_bytes);
    fprintf(stderr,"io_diag udp_flow_pending_datagrams=%u udp_flow_pending_payload_bytes=%" PRIu64 "\n",
            (unsigned)a->active,a->active_bytes);
}
/* One bounded owner turn for the supported group modes. Startup, workers,
 * packet services, shutdown and ownership remain in the ordinary runtime. */
/* Keep the group loop out of the single-tunnel loop's instruction footprint. */
static __attribute__((noinline, cold)) nc_status signalfd_read_failure(ssize_t bytes) {
    int error=bytes<0 ? errno : EPROTO;
    fprintf(stderr,"error field=signalfd line=0 code=%d reason=%s errno=%d\n",(int)NC_SYS,
        bytes<0 ? "read_signalfd" : "signalfd_short_read",error);
    return NC_SYS;
}
static __attribute__((noinline, cold)) nc_status clock_tick_failure(nc_status status) {
    int error=status==NC_OK ? ERANGE : errno;
    fprintf(stderr,"error field=clock line=0 code=%d reason=%s errno=%d\n",(int)NC_SYS,
        error==ERANGE ? "monotonic_regressed" : "clock_tick",error);
    return NC_SYS;
}
static __attribute__((noinline, cold)) void multi_gso_drop_tick(nc_linux *io,size_t count,uint64_t now_ms) {
    for (size_t id=0;id<count;++id)
        nc_tun_gso_drop_tick(io,nc_linux_tunnel_at(io,id),now_ms);
}
static __attribute__((noinline)) nc_status multi_turn(nc_linux *io,nc_time *now,nc_clock_cache *clock_cache,
        uint64_t *status_due,uint64_t status_started,bool *immediate,bool *stopped) {
    size_t count=io->tunnel_count;
    if (__builtin_expect(nc_udp_sender_error(io->udp_sender)!=0,0) &&
        sender_recover_group(io,now->mono_ms)!=NC_OK) return NC_SYS;
    struct pollfd fds[NC_LINUX_MAX_TUNNELS*3+6];
    /* Worker done descriptors follow the shared slots, two per tunnel. */
    const size_t worker_base=count+6;
    const bool workers=io->rx_decrypt_workers || io->tx_encrypt_workers;
    uint64_t generations[NC_LINUX_MAX_TUNNELS];
    uint64_t deadline=UINT64_MAX;bool buffered=false;short tun_events=0;
    if (multi_retry_admission(io,*now)!=NC_OK) return NC_SYS;
    if (!multi_admission_blocked(io,now->mono_ms)) tun_events=POLLIN;
    else if (io->multi_held_mask!=((size_t)1<<count)-1) deadline=now->mono_ms+1;
    for (size_t step=0;step<count;++step) {
        size_t id=(io->multi_cursor+step)%count;
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        if (__builtin_expect(t->udp<0 && now->mono_ms>=t->udp_retry_due,0) &&
            rebind_udp(io,t,now->mono_ms)!=NC_OK) return NC_SYS;
        if (__builtin_expect(t->tx_encrypt!=NULL,0)) {
            if (nc_tx_encrypt_error(t->tx_encrypt)) { reason("TX_encrypt",NC_SYS);return NC_SYS; }
            /* A direct worker's socket fault rebinds only its own tunnel. */
            if (__builtin_expect(nc_tx_encrypt_socket_error(t->tx_encrypt)!=0,0) &&
                udp_tx_recover(io,t,now->mono_ms,NC_SYS)!=NC_OK) return NC_SYS;
        }
        if (t->rx_reorder && reorder_before_receive_multi(io, t, *now)!=NC_OK) return NC_SYS;
        if (t->tun_pending_len && io->tun_writer && retry_tun_multi(io, t)!=NC_OK) return NC_SYS;
        bool reorder_blocked=t->rx_reorder && (t->rx_reorder->blocked || t->tun_pending_reorder);
        if (__builtin_expect(t->rx_decrypt!=NULL,0)) {
            if (!t->tun_pending_len && !reorder_blocked && nc_rx_decrypt_head_ready(t->rx_decrypt)) {
                if (decrypt_drain_done_multi(io,t,*now,io->tun_writer2!=NULL,t->rx_reorder_mode!=0,clock_cache)!=NC_OK)
                    return NC_SYS;
                reorder_blocked=t->rx_reorder && (t->rx_reorder->blocked || t->tun_pending_reorder);
            }
            if (nc_rx_decrypt_error(t->rx_decrypt)) { reason("RX_decrypt",NC_SYS);return NC_SYS; }
        }
        if ((t->tun_pending_len || reorder_blocked) && t->tun_pending_target==NC_TUN_PENDING_INLINE)
            tun_events|=POLLOUT;
        /* A socket backlog behind a deferred packet is not runnable. Still
         * arm the pool below so its head can wake the owner without new UDP. */
        bool deferred=t->rx_decrypt && nc_rx_decrypt_has_deferred(t->rx_decrypt);
        bool rx_blocked=t->tun_pending_len || reorder_blocked ||
            (deferred && nc_rx_decrypt_in_flight(t->rx_decrypt));
        short events=(short)((rx_blocked ? 0 : POLLIN)|(t->writable ? POLLOUT : 0));
        /* Even events=0 would report a pending UDP socket error. */
        fds[id]=(struct pollfd){events ? t->udp : -1,events,0};
        generations[id]=t->generation;
        uint64_t due=tunnel_tx_deadline(t);
        if (due<deadline) deadline=due;
        if (__builtin_expect(io->tun_writer_gso_drop_ms!=0,0)) {
            uint64_t drop_due=nc_tun_gso_drop_deadline(io,t);
            if (drop_due<deadline) deadline=drop_due;
        }
        nc_stats stats;nc_engine_stats(t->engine,&stats);
        if (stats.queued || t->pending) nc_counter_add(&t->tx_backlog_polls,1);
        if (t->udp>=0) nc_udp_diag_wait(t);
        /* A budget stop leaves this tunnel's SERVICE open. Revisit it even
         * without another socket edge, until its own terminal AGAIN. */
        bool reorder_service=t->rx_reorder && t->rx_reorder_mode==NC_RX_REORDER_SERVICE && t->rx_reorder->count &&
            (!t->rx_decrypt || !nc_rx_decrypt_in_flight(t->rx_decrypt));
        buffered=buffered || (t->udp>=0 && !rx_blocked && (deferred || nc_udp_buffered(t) || reorder_service));
        if (t->rx_reorder && nc_rx_reorder_deadline_ms(t->rx_reorder)<deadline)
            deadline=nc_rx_reorder_deadline_ms(t->rx_reorder);
        if (workers) {
            /* Arm last: nothing consumes a worker head between here and poll. */
            bool worker_ready=false;
            if (t->rx_decrypt && !t->tun_pending_len && !reorder_blocked)
                worker_ready=nc_rx_decrypt_arm(t->rx_decrypt);
            if (t->tx_encrypt && !t->tx_encrypt_sender_full && nc_tx_encrypt_arm(t->tx_encrypt)) worker_ready=true;
            fds[worker_base+2*id]=(struct pollfd){t->rx_decrypt ? nc_rx_decrypt_done_fd(t->rx_decrypt) : -1,POLLIN,0};
            fds[worker_base+2*id+1]=(struct pollfd){t->tx_encrypt ? nc_tx_encrypt_done_fd(t->tx_encrypt) : -1,POLLIN,0};
            buffered=buffered || worker_ready;
        }
    }
    if (nc_tun_rx_pending(io) && !multi_admission_blocked(io,now->mono_ms)) buffered=true;
    if (io->status_interval && *status_due<deadline) deadline=*status_due;
    fds[count]=(struct pollfd){io->tun,tun_events,0};
    fds[count+1]=(struct pollfd){io->signal,POLLIN,0};
    fds[count+2]=(struct pollfd){nc_tun_writer_ready_fd(io->tun_writer),POLLIN,0};
    fds[count+3]=(struct pollfd){nc_tun_writer_ready_fd(io->tun_writer2),POLLIN,0};
    fds[count+4]=(struct pollfd){nc_udp_sender_ready_fd(io->udp_sender),POLLIN,0};
    int packet_monitor=nc_linux_tun_packet_monitor(io);
    fds[count+5]=(struct pollfd){packet_monitor,POLLIN,0};
    nfds_t poll_count=(nfds_t)(workers ? worker_base+2*count :
        count+(packet_monitor>=0 ? 6 : io->udp_sender ? 5 : 4));
    if (nc_tun_writer_error(io->tun_writer) || nc_tun_writer_error(io->tun_writer2)) {
        reason("TUN_writer",NC_SYS);return NC_SYS;
    }
    if (nc_tun_idle_busy_enabled(io)) nc_tun_idle_busy_poll(io,clock_cache);
    int ready=poll(fds,poll_count,*immediate || buffered ? 0 : timeout_ms(deadline,now->mono_ms));
    if (ready<0) {
        if (errno==EINTR) return NC_OK;
        reason("poll",NC_SYS);return NC_SYS;
    }
    if (fds[count+1].revents&POLLIN) {
        struct signalfd_siginfo signal;
        ssize_t bytes=read(io->signal,&signal,sizeof signal);
        if (__builtin_expect(bytes!=(ssize_t)sizeof signal,0)) return signalfd_read_failure(bytes);
        if (signal.ssi_signo==SIGTERM || signal.ssi_signo==SIGINT) { *stopped=true;return NC_OK; }
    }
    if (packet_monitor>=0) nc_linux_tun_packet_check(io,fds[count+5].revents);
    for (size_t slot=count;slot<count+(io->udp_sender ? 5 : 4);++slot)
        if (fds[slot].revents&(POLLERR|POLLHUP|POLLNVAL)) { reason("poll_fd",NC_SYS);return NC_SYS; }
    nc_time fresh;
    nc_status clock_status=nc_clock_tick(clock_cache,&fresh);
    if (__builtin_expect(clock_status!=NC_OK || fresh.mono_ms<now->mono_ms,0))
        return clock_tick_failure(clock_status);
    *now=fresh;
    if (workers) for (size_t id=0;id<count;++id) {
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        if (t->rx_decrypt) {
            short revents=fds[worker_base+2*id].revents;
            if (revents&(POLLERR|POLLHUP|POLLNVAL)) { reason("RX_decrypt",NC_SYS);return NC_SYS; }
            if ((revents&POLLIN) && nc_rx_decrypt_acknowledge(t->rx_decrypt)<0) { reason("RX_decrypt",NC_SYS);return NC_SYS; }
            nc_rx_decrypt_disarm(t->rx_decrypt);
        }
        if (t->tx_encrypt) {
            short revents=fds[worker_base+2*id+1].revents;
            if (revents&(POLLERR|POLLHUP|POLLNVAL)) { reason("TX_encrypt",NC_SYS);return NC_SYS; }
            if ((revents&POLLIN) && nc_tx_encrypt_acknowledge(t->tx_encrypt)<0) { reason("TX_encrypt",NC_SYS);return NC_SYS; }
            nc_tx_encrypt_disarm(t->tx_encrypt);
        }
        /* Commit ready heads before expiry. Outstanding slots retain their
         * own key references; rx_commit rejects a retired key after tick. */
        if (t->rx_decrypt && nc_rx_decrypt_in_flight(t->rx_decrypt) && nc_engine_key_expiring(t->engine,*now) &&
            decrypt_drain_done_multi(io,t,*now,io->tun_writer2!=NULL,t->rx_reorder_mode!=0,clock_cache)!=NC_OK)
            return NC_SYS;
    }
    if (nc_tun_idle_busy_enabled(io)) nc_tun_idle_busy_tick(io,clock_cache);
    if (__builtin_expect(io->tun_writer_gso_drop_ms!=0,0)) multi_gso_drop_tick(io,count,now->mono_ms);
    if ((fds[count+2].revents&POLLIN) && writer_acknowledge(io,io->tun_writer)<0) return NC_SYS;
    if ((fds[count+3].revents&POLLIN) && writer_acknowledge(io,io->tun_writer2)<0) return NC_SYS;
    if (io->udp_sender && (fds[count+4].revents&POLLIN) &&
        __builtin_expect(nc_udp_sender_acknowledge(io->udp_sender)<0,0) &&
        sender_recover_group(io,now->mono_ms)!=NC_OK) return NC_SYS;
    /* Timers belong to every engine, even while another tunnel retains its
     * outbound slot or a writer is full. */
    for (size_t id=0;id<count;++id) nc_engine_tick(nc_linux_tunnel_at(io,id)->engine,*now);
    *immediate=false;
    for (size_t step=0;step<count;++step) {
        size_t id=(io->multi_cursor+step)%count;nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        /* Sender recovery above may have replaced this socket. Neither
         * readiness nor faults from its retired poll snapshot apply now. */
        bool same_socket=t->udp>=0 && generations[id]==t->generation;
        short events=same_socket ? fds[id].revents : 0;
        if (events&(POLLHUP|POLLNVAL|(t->udp_connect ? 0 : POLLERR))) {
            reason("poll_fd",NC_SYS);return NC_SYS;
        }
        if (t->rx_reorder && reorder_continue_multi(io, t, *now)!=NC_OK) return NC_SYS;
        if ((t->tun_pending_len || t->tun_pending_reorder) &&
            (io->tun_writer || (fds[count].revents&POLLOUT)) && retry_tun_multi(io, t)!=NC_OK)
            return NC_SYS;
        bool reorder_blocked=t->rx_reorder && (t->rx_reorder->blocked || t->tun_pending_reorder);
        if (__builtin_expect(t->rx_decrypt!=NULL,0) && !t->tun_pending_len && !reorder_blocked &&
            nc_rx_decrypt_head_ready(t->rx_decrypt)) {
            if (decrypt_drain_done_multi(io,t,*now,io->tun_writer2!=NULL,t->rx_reorder_mode!=0,clock_cache)!=NC_OK)
                return NC_SYS;
            reorder_blocked=t->rx_reorder && (t->rx_reorder->blocked || t->tun_pending_reorder);
        }
        bool reorder_service=t->rx_reorder && t->rx_reorder_mode==NC_RX_REORDER_SERVICE && t->rx_reorder->count &&
            (!t->rx_decrypt || !nc_rx_decrypt_in_flight(t->rx_decrypt));
        bool deferred=t->rx_decrypt && nc_rx_decrypt_has_deferred(t->rx_decrypt);
        if (same_socket && !t->tun_pending_len && !reorder_blocked &&
            (deferred ? !nc_rx_decrypt_in_flight(t->rx_decrypt) :
             ((events&(POLLIN|(t->udp_connect ? POLLERR : 0))) || nc_udp_buffered(t) || reorder_service))) {
            nc_status status=receive_udp_multi(io,t,*now,(fds[count].revents&POLLIN)!=0,clock_cache);
            if (status!=NC_OK) return status;
        }
    }
    if (((fds[count].revents&POLLIN) || multi_admission_held(io) || nc_tun_rx_pending(io)) && receive_tun_multi(io,*now)!=NC_OK) return NC_SYS;
    if (__builtin_expect(((uint32_t)now->mono_ms>>UDP_RECOVERY_SHIFT)!=io->tunnel.udp_recovery_bucket,0)) {
        nc_status status=udp_recovery_group(io,now->mono_ms);
        if (status!=NC_OK) return status;
    }
    for (size_t step=0;step<count;++step) {
        size_t id=(io->multi_cursor+step)%count;nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);bool again=false;
        if (t->udp<0) continue;
        bool writable=generations[id]==t->generation && (fds[id].revents&POLLOUT);
        nc_status status=io->udp_sender ? transmit_thread_impl(io,t,*now,&again,true,(unsigned)id,false,NULL) :
            transmit_multi(io, t, *now, writable, &again);
        if (status!=NC_OK) return status;
        *immediate=*immediate || again;
    }
    io->multi_cursor=(io->multi_cursor+1)%(unsigned)count;
    if (io->status_interval && now->mono_ms>=*status_due) {
        nc_multi_report_entry entries[NC_LINUX_MAX_TUNNELS];
        nc_multi_report_snapshot(entries,count,io);
        nc_multi_status(stderr,entries,count,now->mono_ms,status_started);
        *status_due=status_next(now->mono_ms,io->status_interval);
    }
    return NC_OK;
}
static int sender_start_group(nc_linux *io) {
    nc_udp_sender_socket sockets[NC_LINUX_MAX_TUNNELS];
    for (size_t id=0;id<io->tunnel_count;++id) {
        const nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        sockets[id]=(nc_udp_sender_socket){.fd=t->udp,.connected=t->udp_connect,
            .cheap=t->udp_syscall_cheap,.endpoint=t->udp_endpoint,.generation=t->generation};
    }
    return nc_udp_sender_start_group(io->udp_sender,sockets,io->tunnel_count);
}
/* Tunnel 0 starts its pools on the N=1 path; members follow with their own
 * engines and sockets. Pins are role-wide, as for every other group thread. */
static __attribute__((noinline, cold)) nc_status group_workers_start(nc_linux *io) {
    for (size_t id=1;id<io->tunnel_count;++id) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
        if (member->rx_decrypt) {
            if (nc_engine_set_rx_workers(member->engine,io->rx_decrypt_workers)!=NC_OK) {
                reason("RX_decrypt_engine",NC_INVALID);return NC_INVALID;
            }
            if (nc_rx_decrypt_start(member->rx_decrypt)<0) { reason("RX_decrypt_start",NC_SYS);return NC_SYS; }
        }
        if (member->tx_encrypt) {
            if (nc_engine_set_tx_workers(member->engine,io->tx_encrypt_workers)!=NC_OK) {
                reason("TX_encrypt_engine",NC_INVALID);return NC_INVALID;
            }
            if (io->udp_sender) { reason("TX_encrypt_group_sender",NC_INVALID);return NC_INVALID; }
            if (nc_tx_encrypt_start_direct(member->tx_encrypt,member->udp,member->udp_connect,member->udp_endpoint,
                    member->udp_syscall_cheap,io->udp_gso)<0) { reason("TX_encrypt_start",NC_SYS);return NC_SYS; }
        }
    }
    return NC_OK;
}
/* Shared process rows are emitted exactly once, after all workers joined.
 * Keep the legacy N=1 format and order; socket-only rows stay in each path. */
/* Tunnel 0 keeps the legacy io_diag rows; members add one row each. */
static __attribute__((noinline, cold)) void group_worker_report(const nc_linux_tunnel *member,size_t id) {
    nc_rx_decrypt_stats d={0};nc_tx_encrypt_stats x={0};
    bool rx=member->rx_decrypt && nc_rx_decrypt_statistics(member->rx_decrypt,&d)==0;
    bool tx=member->tx_encrypt && nc_tx_encrypt_statistics(member->tx_encrypt,&x)==0;
    if (!rx && !tx) return;
    fprintf(stderr,"io_diag tunnel=%zu rx_decrypt_offloaded=%" PRIu64 " rx_decrypt_fallback=%" PRIu64
        " rx_decrypt_auth_drops=%" PRIu64 " rx_decrypt_replay_drops=%" PRIu64 " rx_decrypt_inline_small=%" PRIu64
        " rx_decrypt_inline_idle=%" PRIu64 " tx_encrypt_offloaded=%" PRIu64 " tx_encrypt_inline_small=%" PRIu64
        " tx_encrypt_errors=%" PRIu64 " tx_encrypt_direct_send=%u tx_encrypt_direct_packets=%" PRIu64
        " tx_encrypt_gso_enabled=%u tx_encrypt_gso_batches=%" PRIu64 " tx_encrypt_gso_segments=%" PRIu64
        " tx_encrypt_gso_fallbacks=%" PRIu64 " tx_encrypt_icmp_errors=%" PRIu64
        " tx_encrypt_poll_waits=%" PRIu64 " tx_encrypt_turn_waits=%" PRIu64 "\n",
        id,d.offloaded,d.fallback,d.auth_drops,d.replay_drops,d.inline_small,d.inline_idle,
        x.offloaded,x.inline_small,x.errors,(unsigned)x.direct_send,x.direct_packets,
        (unsigned)x.direct_gso_enabled,x.direct_gso_batches,x.direct_gso_segments,x.direct_gso_fallbacks,
        x.direct_icmp_errors,x.direct_poll_waits,x.direct_turn_waits);
}
static void process_final_report(nc_linux *io,nc_linux_tunnel *t,const nc_udp_sender_stats *sender,
        const struct nc_loop_wait *loop_wait,const nc_clock_cache *clock_cache) {
    uint64_t engine_rx_rejects=t->engine_rx_rejects,tx_budget_yields=t->tx_budget_yields;
    uint64_t tx_backlog_polls=t->tx_backlog_polls,icmp_errors=t->udp_icmp_errors;
    /* Cold sums: no extra work or shared counters on the packet path. */
    for (size_t id=1;id<io->tunnel_count;++id) {
        const nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
        nc_counter_add(&engine_rx_rejects,member->engine_rx_rejects);
        nc_counter_add(&tx_budget_yields,member->tx_budget_yields);
        nc_counter_add(&tx_backlog_polls,member->tx_backlog_polls);
        nc_counter_add(&icmp_errors,member->udp_icmp_errors);
        nc_counter_add(&icmp_errors,member->udp_rx_icmp_errors);
    }
    nc_counter_add(&icmp_errors,t->udp_rx_icmp_errors);
    nc_counter_add(&icmp_errors,sender->icmp_errors);
    /* Preserve the default/N=0 report byte for byte. Both uint64 values and
     * their fixed field names fit even when the counters saturate. */
    char inline_diag[128]="";
    if (io->udp_sender_inline)
        (void)snprintf(inline_diag,sizeof inline_diag," udp_sender_inline_packets=%" PRIu64
            " udp_sender_inline_deferred=%" PRIu64,sender->inline_packets,sender->inline_deferred);
    char tun_queue_diag[320]="";
    if (io->tun_queue_options_set)
        (void)snprintf(tun_queue_diag,sizeof tun_queue_diag," tun_overflow_mode=%s"
            " tun_overflow_inline_packets=%" PRIu64 " tun_overflow_inline_again=%" PRIu64
            " tun_overflow_inline_errors=%" PRIu64 " tun_spill_depth=%u",
            io->tun_writer_overflow==NC_TUN_OVERFLOW_INLINE ? "inline" : "wait",
            io->tun_overflow_inline_packets,io->tun_overflow_inline_again,
            io->tun_overflow_inline_errors,tun_spill_depth(io));
    char tun_idle_diag[640]="";
    if (io->tun_writer_idle_inline)
        (void)snprintf(tun_idle_diag,sizeof tun_idle_diag," tun_idle_inline_max=%u"
            " tun_idle_inline_proto=%s"
            " tun_idle_inline_packets=%" PRIu64 " tun_idle_inline_deferred=%" PRIu64
            " tun_idle_inline_errors=%" PRIu64 " tun_idle_inline_backlog=%" PRIu64
            " tun_idle_inline_batch_max=%" PRIu64,io->tun_writer_idle_inline,
            io->tun_writer_idle_inline_proto==NC_TUN_IDLE_INLINE_UDP ? "udp" : "any",
            io->tun_idle_inline_packets,io->tun_idle_inline_deferred,io->tun_idle_inline_errors,
            io->tun_idle_inline_backlog,io->tun_idle_inline_batch_max);
    if (io->tun_writer_idle_busy) {
        size_t used=strlen(tun_idle_diag);
        (void)snprintf(tun_idle_diag+used,sizeof tun_idle_diag-used,
            " tun_idle_inline_busy_refusals=%" PRIu64 " tun_idle_busy_pct_last=%u",
            io->tun_idle_inline_busy_refusals,io->tun_idle_busy_pct_last);
    }
    if (io->tun_writer_idle_busy_tcp) {
        size_t used=strlen(tun_idle_diag);
        (void)snprintf(tun_idle_diag+used,sizeof tun_idle_diag-used,
            " tun_idle_busy_tcp=%u tun_idle_inline_tcp=%" PRIu64
            " tun_idle_inline_tcp_busy_refusals=%" PRIu64,
            io->tun_writer_idle_busy_tcp,io->tun_idle_inline_tcp,io->tun_idle_inline_tcp_busy_refusals);
    }
    /* RouterOS keeps about 1000 bytes of a container log line, so the summary
     * is split into rows that stay below that even at maximum field widths. */
    fprintf(stderr,"io_diag io_drops=%" PRIu64 " tun_read_again=%" PRIu64 " tun_write_again=%" PRIu64
            " engine_rx_rejects=%" PRIu64 " tx_budget_yields=%" PRIu64 " tx_backlog_polls=%" PRIu64
            " udp_icmp_errors=%" PRIu64 " affinity_auto_moves=%" PRIu64
            " tun_writer_resume=%u tun_writer_full=%" PRIu64 " tun_writer_ready_writes=%" PRIu64
            " tun_writers=%u tun_writer2_packets=%" PRIu64 " tun_writer2_full=%" PRIu64
            " tun_writer2_ready_writes=%" PRIu64 " tun_spill_packets=%" PRIu64 "\n",
            io->drops,io->tun_read_again,io->tun_write_again,engine_rx_rejects,tx_budget_yields,tx_backlog_polls,
            icmp_errors,io->affinity_auto_moves,io->tun_writer_resume,io->tun_writer_full,io->tun_writer_ready_writes,
            io->tun_writers,io->tun_writer2_packets,io->tun_writer2_full,io->tun_writer2_ready_writes,
            io->tun_spill_packets);
    fprintf(stderr,"io_diag tun_writer_head_reloads=%" PRIu64 " tun_writer_depth_reloads=%" PRIu64
            " tun_writer_probe_full=%" PRIu64 " tun_writer2_probe_full=%" PRIu64 "\n",
            io->tun_writer_head_reloads,io->tun_writer_depth_reloads,
            io->tun_writer_probe_full,io->tun_writer2_probe_full);
    fprintf(stderr,"io_diag affinity_writer2_cpu=%d"
            " tun_gso_writes=%" PRIu64 " tun_gso_segments=%" PRIu64 " tun_vnet_unexpected=%" PRIu64
            " affinity_incoming_cpu=%d affinity_owner_cpu=%d affinity_writer_cpu=%d tun_txqueuelen=%u"
            " tun_rps_mask=%" PRIx32 " udp_rps_mask=%" PRIx32
            " affinity_sender_cpu=%d udp_sender_enabled=%u udp_sender_packets=%" PRIu64
            " udp_sender_queue_full=%" PRIu64 " udp_sender_wakeups=%" PRIu64
            " udp_sender_poll_waits=%" PRIu64 " udp_sender_errors=%" PRIu64 "\n",
            io->affinity_writer2_cpu,
            io->tun_gso_writes,io->tun_gso_segments,io->tun_vnet_unexpected,
            io->affinity_incoming_cpu,io->affinity_owner_cpu,io->affinity_writer_cpu,io->tun_txqueuelen,
            io->tun_rps_mask,io->udp_rps_mask,
            io->affinity_sender_cpu,(unsigned)(io->udp_sender!=NULL),sender->packets,
            sender->queue_full,sender->wakeups,sender->poll_waits,sender->errors);
    fprintf(stderr,"io_diag udp_gso_enabled=%u udp_gso_batches=%" PRIu64 " udp_gso_segments=%" PRIu64 " udp_gso_fallbacks=%" PRIu64
            " udp_gso_fallback_errno=%d udp_gso_fallback_segment=%" PRIu64 " udp_gso_fallback_count=%" PRIu64
            " loop_wait_epoll=%u loop_epoll_ctl=%" PRIu64 " loop_epoll_errors=%" PRIu64
            " udp_syscall_cheap=%u clock_counter=%u clock_counter_hz=%" PRIu64 " clock_counter_fallbacks=%" PRIu64 "%s affinity_mode=%s%s\n",
            (unsigned)sender->gso_enabled,sender->gso_batches,sender->gso_segments,sender->gso_fallbacks,
            sender->gso_fallback_errno,sender->gso_fallback_segment,sender->gso_fallback_count,
            (unsigned)(io->loop_wait_mode==NC_LOOP_WAIT_EPOLL),loop_wait->ctl_count,loop_wait->errors,
            (unsigned)t->udp_syscall_cheap,(unsigned)clock_cache->counter_enabled,
            clock_cache->counter_hz,clock_cache->counter_fallbacks,inline_diag,
            io->cpu_affinity_auto ? (io->cpu_affinity_others_excl ? "auto-owner-excl" :
                io->cpu_affinity_owner_only ? "auto-owner" : io->cpu_affinity_pack ? "auto-pack" : "auto") : io->cpu_affinity ? "explicit" : "none",
            io->cpu_affinity_others_excl ? " affinity_others_excluded=1" : "");
    if (tun_queue_diag[0]) fprintf(stderr,"io_diag%s\n",tun_queue_diag);
    if (tun_idle_diag[0]) fprintf(stderr,"io_diag%s\n",tun_idle_diag);
    if (io->tun_rx_gso) {
        fprintf(stderr,"io_diag tun_rx_gso_frames=%" PRIu64 " tun_rx_gso_segments=%" PRIu64
            " tun_rx_gso_max_segments=%" PRIu64 " tun_rx_csum_partial=%" PRIu64 "\n",
            io->tun_rx_gso_frames,io->tun_rx_gso_segments,io->tun_rx_gso_max_segments,io->tun_rx_csum_partial);
    }
    if (t->udp_syscall_mmsg)
        fprintf(stderr,"io_diag udp_syscall_mmsg=1 udp_rx_mmsg_stride=%u\n",t->udp_rx_mmsg_stride);
    if (io->tun_writer_capacity || io->tun_writer_kick_coalesce || io->rx_decrypt_zero_copy)
        fprintf(stderr,"io_diag tun_writer_capacity=%u tun_writer_kick_coalesce=%u"
            " rx_decrypt_zero_copy=%u rx_decrypt_zero_copy_swaps=%" PRIu64
            " udp_rx_zero_copy_swaps=%" PRIu64 " tun_writer2_packet_fd_dedicated=%u\n",
            io->tun_writer_capacity ? io->tun_writer_capacity : 64u,
            (unsigned)io->tun_writer_kick_coalesce,
            (unsigned)io->rx_decrypt_zero_copy,io->rx_decrypt_zero_copy_swaps,
            t->udp_rx_zero_copy_swaps,
            (unsigned)(io->tun_packet.secondary_packet_fd>=0));
    if (t->rx_decrypt) {
        nc_rx_decrypt_stats dstats={0};
        if (nc_rx_decrypt_statistics(t->rx_decrypt,&dstats)==0) {
            /* A group needs the same complete fields for every member,
             * including a measured zero or idle-inline with min_bytes=0. */
            if (io->tunnel_count>1 || dstats.inline_idle)
                fprintf(stderr,"io_diag rx_decrypt_workers=%u rx_decrypt_offloaded=%" PRIu64
                    " rx_decrypt_fallback=%" PRIu64 " rx_decrypt_auth_drops=%" PRIu64
                    " rx_decrypt_replay_drops=%" PRIu64 " rx_decrypt_spin=%u"
                    " rx_decrypt_min_bytes=%u rx_decrypt_inline_small=%" PRIu64
                    " rx_decrypt_inline_idle=%" PRIu64 "\n",
                    io->rx_decrypt_workers,dstats.offloaded,dstats.fallback,
                    dstats.auth_drops,dstats.replay_drops,io->rx_decrypt_spin,
                    io->rx_decrypt_min_bytes,dstats.inline_small,dstats.inline_idle);
            else if (io->rx_decrypt_min_bytes)
                fprintf(stderr,"io_diag rx_decrypt_workers=%u rx_decrypt_offloaded=%" PRIu64
                    " rx_decrypt_fallback=%" PRIu64 " rx_decrypt_auth_drops=%" PRIu64
                    " rx_decrypt_replay_drops=%" PRIu64 " rx_decrypt_spin=%u"
                    " rx_decrypt_min_bytes=%u rx_decrypt_inline_small=%" PRIu64 "\n",
                    io->rx_decrypt_workers,dstats.offloaded,dstats.fallback,
                    dstats.auth_drops,dstats.replay_drops,io->rx_decrypt_spin,
                    io->rx_decrypt_min_bytes,dstats.inline_small);
            else
                fprintf(stderr,"io_diag rx_decrypt_workers=%u rx_decrypt_offloaded=%" PRIu64
                    " rx_decrypt_fallback=%" PRIu64 " rx_decrypt_auth_drops=%" PRIu64
                    " rx_decrypt_replay_drops=%" PRIu64 " rx_decrypt_spin=%u\n",
                    io->rx_decrypt_workers,dstats.offloaded,dstats.fallback,
                    dstats.auth_drops,dstats.replay_drops,io->rx_decrypt_spin);
        }
    }
    if (t->tx_encrypt) {
        nc_tx_encrypt_stats estats={0};
        if (nc_tx_encrypt_statistics(t->tx_encrypt,&estats)==0) {
            if (estats.direct_send)
                fprintf(stderr,"io_diag tx_encrypt_workers=%u tx_encrypt_offloaded=%" PRIu64
                    " tx_encrypt_inline_small=%" PRIu64 " tx_encrypt_errors=%" PRIu64
                    " tx_encrypt_spin=%u tx_encrypt_min_bytes=%u"
                    " tx_encrypt_direct_send=1 tx_encrypt_direct_packets=%" PRIu64
                    " tx_encrypt_gso_enabled=%u tx_encrypt_gso_batches=%" PRIu64
                    " tx_encrypt_gso_segments=%" PRIu64 " tx_encrypt_gso_fallbacks=%" PRIu64
                    " tx_encrypt_icmp_errors=%" PRIu64 " tx_encrypt_poll_waits=%" PRIu64
                    " tx_encrypt_turn_waits=%" PRIu64 "\n",
                    io->tx_encrypt_workers,estats.offloaded,estats.inline_small,
                    estats.errors,io->tx_encrypt_spin,io->tx_encrypt_min_bytes,
                    estats.direct_packets,(unsigned)estats.direct_gso_enabled,
                    estats.direct_gso_batches,estats.direct_gso_segments,
                    estats.direct_gso_fallbacks,estats.direct_icmp_errors,
                    estats.direct_poll_waits,estats.direct_turn_waits);
            else
                fprintf(stderr,"io_diag tx_encrypt_workers=%u tx_encrypt_offloaded=%" PRIu64
                    " tx_encrypt_inline_small=%" PRIu64 " tx_encrypt_errors=%" PRIu64
                    " tx_encrypt_spin=%u tx_encrypt_min_bytes=%u\n",
                    io->tx_encrypt_workers,estats.offloaded,estats.inline_small,
                    estats.errors,io->tx_encrypt_spin,io->tx_encrypt_min_bytes);
        }
    }
    for (size_t id=1;id<io->tunnel_count;++id) group_worker_report(nc_linux_tunnel_at(io,id),id);
    thread_cpu_report(io,t,sender);
}

/* SIGTERM can win the last poll, and a worker may fail inside stop itself.
 * After join, report every fatal latch, including on a failed direct restart.
 * Bad tags and recoverable UDP errors do not set these latches. */
static __attribute__((noinline, cold)) bool worker_failed(const nc_linux_tunnel *t,size_t id) {
    int rx=nc_rx_decrypt_error(t->rx_decrypt),tx=nc_tx_encrypt_error(t->tx_encrypt);
    if (rx) fprintf(stderr,"error field=RX_decrypt line=0 code=SYS tunnel=%zu errno=%d\n",id,rx);
    if (tx) fprintf(stderr,"error field=TX_encrypt line=0 code=SYS tunnel=%zu errno=%d\n",id,tx);
    return rx || tx;
}

int nc_linux_run(nc_linux *io,nc_engine *e) {
    if (!io || !e) return 1;
    nc_linux_tunnel *t=&io->tunnel;
    if ((io->tunnel_count>1 ? t->engine!=e : t->engine!=NULL) || io->signal>=0) return 1;
    if (io->loop_wait_mode!=NC_LOOP_WAIT_POLL && io->loop_wait_mode!=NC_LOOP_WAIT_EPOLL) return 1;
    if (io->tun_writer_mode!=NC_TUN_WRITER_INLINE &&
        (!io->tun_writer || (t->udp_rx_reader!=NC_UDP_RX_INLINE &&
         io->tun_writer_mode!=NC_TUN_WRITER_THREAD) || t->udp_flow.source.port)) return 1;
    if (io->udp_sender_mode==NC_UDP_SENDER_THREAD &&
        (!io->udp_sender || t->udp_flow.source.port ||
         io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)) return 1;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (io->diag_idle_burner) return 1;
    if (io->tun_writer_mode!=NC_TUN_WRITER_INLINE || io->udp_sender_mode!=NC_UDP_SENDER_INLINE ||
        io->loop_wait_mode!=NC_LOOP_WAIT_POLL) return 1;
#endif
    if (io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 && !io->packet8) return 1;
    sigset_t set,old; sigemptyset(&set); sigaddset(&set,SIGTERM); sigaddset(&set,SIGINT);
    if (sigprocmask(SIG_BLOCK,&set,&old)<0) { reason("signal_mask",NC_SYS); return 1; }
    io->signal=signalfd(-1,&set,SFD_NONBLOCK|SFD_CLOEXEC);
    int code=1; nc_time now={0}; nc_clock_cache clock_cache={0}; nc_stats stats;
    uint64_t status_started=0,status_due=0,tcp_diag_due=0;
    struct nc_loop_wait loop_wait={.epfd=-1};
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    struct tun_idle_busy_wait busy_wait={io,&clock_cache};
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    static nc_syscall_report syscall_report;
    bool syscall_attempted=false,syscall_started=false,syscall_finished=false;
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
    /* Static bounded report avoids a large ARM owner-stack allocation. */
    static nc_cpu_diag_report cpu_report;
    bool cpu_attempted=false,cpu_started=false,cpu_finished=false,cpu_due_valid=false;
    uint64_t cpu_due_ms=0; unsigned cpu_checkpoint_calls=0;
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_begin(&io->pipeline_profile);
#endif
    if (io->signal<0) { reason("signal",NC_SYS); goto done; }
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (io->loop_wait_mode==NC_LOOP_WAIT_EPOLL && nc_loop_wait_init(&loop_wait)<0) {
        reason("epoll_create",NC_SYS); goto done;
    }
    if (nc_tun_idle_busy_enabled(io) && io->loop_wait_mode==NC_LOOP_WAIT_EPOLL) {
        loop_wait.before_wait=tun_idle_busy_before_wait;
        loop_wait.wait_context=&busy_wait;
    }
#endif
    if (io->cpu_affinity) {
        if (nc_cpu_affinity_set(io->cpu_owner)<0) { reason("cpu_affinity_owner",NC_SYS); goto done; }
        io->cpu_owner_active=true;
    }
    /* Probe in the sole owner before any RX/TUN/sender worker starts. */
    if (io->clock_counter && nc_clock_counter_enable(&clock_cache)!=NC_OK) {
        fprintf(stderr,"error field=clock_counter line=0 code=%d reason=unavailable\n",(int)NC_SYS);
        goto done;
    }
    if (nc_clock_tick(&clock_cache,&now)!=NC_OK) { reason("clock",NC_SYS); goto done; }
    if (nc_tun_idle_busy_enabled(io)) nc_tun_idle_busy_tick(io,&clock_cache);
    if (io->tun_writer_gso_drop_ms) nc_tun_gso_drop_tick(io,t,now.mono_ms);
    if (io->status_interval) {
        status_started=now.mono_ms; status_due=status_next(now.mono_ms,io->status_interval);
    }
    if (t->diag_interval_ms) tcp_diag_due=tcp_diag_next(now.mono_ms,t->diag_interval_ms);
    t->engine=e; bool immediate=false;
    io->engine_tx_failed=false;
    unsigned ring_fast_passes=0;
    if (nc_udp_reader_start(io,t)!=NC_OK) { reason("UDP_reader_start",NC_SYS); goto done; }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (io->mw_shared.initialized) {
        (void)nc_mw_role_begin(&io->mw_owner,&io->mw_shared,NC_MW_OWNER);
        /* Attach is cold, before START, shared belongs to io through join. */
        if (nc_tun_writer_observe(io->tun_writer,&io->mw_shared)<0) io->mw_owner.quality|=NC_MW_Q_INCOMPLETE;
    }
#endif
    if (io->tun_writer && nc_tun_writer_start(io->tun_writer,io->tun)<0) { reason("TUN_writer_start",NC_SYS); goto done; }
    if (io->tun_writer2 && nc_tun_writer_start(io->tun_writer2,io->tun)<0) { reason("TUN_writer",NC_SYS); goto done; }
    if (io->cpu_writer2_set && io->tun_writer2) io->affinity_writer2_cpu=(int)io->cpu_writer2;
    if (t->rx_decrypt) {
        if (nc_engine_set_rx_workers(e,io->rx_decrypt_workers)!=NC_OK) { reason("RX_decrypt_engine",NC_INVALID); goto done; }
        if (nc_rx_decrypt_start(t->rx_decrypt)<0) { reason("RX_decrypt_start",NC_SYS); goto done; }
        if (io->cpu_decrypt_set) io->affinity_decrypt_cpu=(int)io->cpu_decrypt;
        if (io->cpu_decrypt2_set) io->affinity_decrypt2_cpu=(int)io->cpu_decrypt2;
    }
    if (t->tx_encrypt) {
        if (nc_engine_set_tx_workers(e,io->tx_encrypt_workers)!=NC_OK) { reason("TX_encrypt_engine",NC_INVALID); goto done; }
        int tx_start=io->udp_sender ? nc_tx_encrypt_start(t->tx_encrypt) :
            nc_tx_encrypt_start_direct(t->tx_encrypt,t->udp,t->udp_connect,t->udp_endpoint,
                t->udp_syscall_cheap,io->udp_gso);
        if (tx_start<0) { reason("TX_encrypt_start",NC_SYS); goto done; }
        if (io->cpu_encrypt_set) io->affinity_encrypt_cpu=(int)io->cpu_encrypt;
        if (io->cpu_encrypt2_set) io->affinity_encrypt2_cpu=(int)io->cpu_encrypt2;
        if (io->cpu_encrypt3_set) io->affinity_encrypt3_cpu=(int)io->cpu_encrypt3;
    }
    if (io->tunnel_count>1 && group_workers_start(io)!=NC_OK) goto done;
    if (io->udp_sender && (io->tunnel_count>1 ? sender_start_group(io) :
        nc_udp_sender_start(io->udp_sender,t->udp,t->udp_connect,t->udp_endpoint))<0) {
        reason("UDP_sender_start",NC_SYS); goto done;
    }
    if (io->diag_idle_burner && nc_diag_idle_burner_start(io)<0) goto done;
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    if (t->udp_rx_reader==NC_UDP_RX_INLINE) {
        int saved=errno;syscall_attempted=true;
        syscall_started=nc_syscall_diag_begin()==NC_OK;
        errno=saved;
    }
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
    if (t->udp_rx_reader!=NC_UDP_RX_INLINE) { reason("cpu_attribution_inline_required",NC_INVALID); goto done; }
    memset(&io->cpu_notes,0,sizeof io->cpu_notes);
    /* An unsuccessful start can retain recovery ownership. Every attempt gets
     * finish before reader shutdown, including NC_SYS from start. */
    cpu_attempted=true;
    nc_status cpu_start_status=nc_cpu_diag_start();
    if (cpu_start_status!=NC_OK) { reason("cpu_attribution_start",cpu_start_status); goto done; }
    cpu_started=true;
    if (now.mono_ms<=UINT64_MAX-1000) { cpu_due_ms=now.mono_ms+1000; cpu_due_valid=true; }
    else cpu_checkpoint_failure(io);
#endif
    if (t->udp_rx_reader==NC_UDP_RX_THREAD)
        fprintf(stderr,"rx_reader mode=thread timing_supported=0 service_requested=%u service_effective=0 stack_bytes=%zu guard_bytes=%zu control_bytes=%zu\n",
                (unsigned)t->udp_service_diagnostics_requested,nc_rx_worker_stack_size(t->rx_worker),
                nc_rx_worker_guard_size(t->rx_worker),nc_rx_worker_control_size());
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_event(io->startup_trace,NC_STARTUP_LOOP_READY,NC_OK,0);
#endif
#ifdef NC_UDP_NS_DIAG
    (void)nc_udpns_read(&io->udpns_before);io->udpns_started=true;
#endif
    /* Start workers first: pthread_create inherits the owner's current nice. */
    if (io->nice_owner_set && nc_thread_nice_set(io->nice_owner)<0) {
        reason("thread_nice_owner",NC_SYS);goto done;
    }
    for (;;) {
        if (io->tunnel_count>1) {
            bool stopped=false;
            if (multi_turn(io,&now,&clock_cache,&status_due,status_started,&immediate,&stopped)!=NC_OK) break;
            if (stopped) { code=0;break; }
            continue;
        }
#ifdef NC_MATCHED_WINDOW_DIAG
        nc_mw_step(&io->mw_shared,mw_owner(io));
#endif
        bool threaded=t->udp_rx_reader==NC_UDP_RX_THREAD;
        bool writer=io->tun_writer_mode!=NC_TUN_WRITER_INLINE;
        bool raw_blocked=io->packet8 && nc_packet8_blocked(io->packet8);
        if (__builtin_expect(t->udp<0,0)) {
            if (retry_udp_rebind(io,t,now.mono_ms)!=NC_OK) break;
        } else if (__builtin_expect(nc_udp_sender_error(io->udp_sender)!=0,0) &&
            udp_tx_recover(io,t,now.mono_ms,NC_SYS)!=NC_OK) break;
        if (t->rx_reorder) {
            if (reorder_continue(io, now)!=NC_OK) break;
            if (t->tun_pending_reorder && retry_tun(io)!=NC_OK) break;
        }
        bool reorder_blocked=t->rx_reorder && (t->rx_reorder->blocked || t->tun_pending_reorder);
        if (__builtin_expect(t->rx_decrypt!=NULL,0)) {
            if (!t->tun_pending_len && !raw_blocked && !reorder_blocked &&
                nc_rx_decrypt_head_ready(t->rx_decrypt)) {
                if (decrypt_drain_done(io,t,now,io->tun_writer2!=NULL,t->diag_tcp,
                    t->rx_reorder_mode!=0,&clock_cache,NULL)!=NC_OK) break;
                raw_blocked=io->packet8 && nc_packet8_blocked(io->packet8);
                reorder_blocked=t->rx_reorder && (t->rx_reorder->blocked || t->tun_pending_reorder);
            }
            if (nc_rx_decrypt_error(t->rx_decrypt)) { reason("RX_decrypt",NC_SYS); break; }
        }
        if (__builtin_expect(t->tx_encrypt!=NULL,0)) {
            if (nc_tx_encrypt_error(t->tx_encrypt)) { reason("TX_encrypt",NC_SYS); break; }
            if (__builtin_expect(nc_tx_encrypt_socket_error(t->tx_encrypt)!=0,0) &&
                udp_tx_recover(io,t,now.mono_ms,NC_SYS)!=NC_OK) break;
        }
        bool udp_available=t->udp>=0;
        /* A budget stop does not flush SERVICE. Schedule another bounded
         * service even without a fresh readiness edge, so it can observe
         * the terminal AGAIN before an otherwise indefinite wait. */
        bool reorder_service=t->rx_reorder && t->rx_reorder_mode==NC_RX_REORDER_SERVICE &&
            t->rx_reorder->count && !reorder_blocked &&
            (!t->rx_decrypt || !nc_rx_decrypt_in_flight(t->rx_decrypt));
        int packet_monitor=nc_linux_tun_packet_monitor(io);
        int rx_fd=nc_udp_rx_ring_poll_fd(t);
        bool ring_active=rx_fd!=t->udp;
        int ring_monitor=nc_udp_rx_ring_monitor_fd(t);
        uint64_t deadline=tunnel_tx_deadline(t);
        if (io->tun_writer_gso_drop_ms && nc_tun_gso_drop_deadline(io,t)<deadline)
            deadline=nc_tun_gso_drop_deadline(io,t);
        if (io->status_interval && status_due<deadline) deadline=status_due;
        if (t->diag_interval_ms && tcp_diag_due<deadline) deadline=tcp_diag_due;
        if (t->rx_reorder && nc_rx_reorder_deadline_ms(t->rx_reorder)<deadline)
            deadline=nc_rx_reorder_deadline_ms(t->rx_reorder);
        if (io->packet8 && nc_packet8_deadline(io->packet8)<deadline) deadline=nc_packet8_deadline(io->packet8);
        if (nc_tun_writer_error(io->tun_writer) || nc_tun_writer_error(io->tun_writer2)) { reason("TUN_writer",NC_SYS); break; }
        /* A ready token may already have been consumed before a pending UDP
         * changes queues. Retry before sleeping: failure arms/rechecks both
         * queues; success consumes the retained packet exactly once. */
        if (io->tun_writer2 && t->tun_pending_len && t->tun_pending_target==NC_TUN_PENDING_QUEUE &&
            retry_tun(io)!=NC_OK) break;
        short tun_events=(short)((nc_engine_queue_space(e) ? POLLIN : 0)|
            ((t->tun_pending_len || reorder_blocked) && t->tun_pending_target==NC_TUN_PENDING_INLINE ? POLLOUT : 0));
        bool udp_poll=!threaded || (t->writable && !nc_udp_reader_error(t));
        /* Each active slot owns a different open description: UDP, TUN,
         * signalfd, worker eventfds, and packet8's separate RAW/monitor sockets.
         * Disabled slots are negative; workers never publish the borrowed UDP. */
        struct pollfd fds[]={{udp_poll ? rx_fd : -1,(short)((threaded || t->tun_pending_len || raw_blocked || reorder_blocked ? 0 : POLLIN)|(!ring_active && t->writable ? POLLOUT : 0)),0},
            {io->tun,tun_events,0},{io->signal,POLLIN,0},
            {udp_available ? nc_rx_worker_ready_fd(t->rx_worker) : -1,(short)(t->tun_pending_len || raw_blocked || reorder_blocked ? 0 : POLLIN),0},
            {nc_tun_writer_ready_fd(io->tun_writer),POLLIN,0},
            {raw_blocked ? nc_packet8_write_fd(io->packet8) : -1,POLLOUT,0},
            {io->packet8 ? nc_packet8_monitor_fd(io->packet8) : packet_monitor,POLLIN,0},
            {udp_available ? nc_udp_sender_ready_fd(io->udp_sender) : -1,POLLIN,0},
            {nc_tun_writer_ready_fd(io->tun_writer2),POLLIN,0},
            {ring_active && t->writable ? t->udp : -1,POLLOUT,0},
            {ring_monitor,POLLIN,0},
            {nc_rx_decrypt_done_fd(t->rx_decrypt),POLLIN,0},
            {nc_tx_encrypt_done_fd(t->tx_encrypt),POLLIN,0}};
        nfds_t poll_count=t->tx_encrypt ? 13u : t->rx_decrypt ? 12u : ring_active ? 11u : io->tun_writer2 ? 9u : io->udp_sender ? 8u : io->packet8 || packet_monitor>=0 ? 7u : writer ? 5u : threaded ? 4u : 3u;
        /* Counts polls entered with queued IP or retained TX, even when gated.
         * It does not imply that the engine had immediately sendable work. */
        nc_engine_stats(e,&stats);
        if (stats.queued || t->pending) nc_counter_add(&t->tx_backlog_polls,1);
        if (udp_available) nc_udp_diag_wait(t);
        else immediate=false;
        uint64_t generation=t->generation;
        bool decrypt_ready=false,decrypt_deferred=false,encrypt_ready=false;
        if (__builtin_expect(t->rx_decrypt!=NULL,0) && !t->tun_pending_len && !raw_blocked && !reorder_blocked) {
            decrypt_ready=nc_rx_decrypt_arm(t->rx_decrypt);
            decrypt_deferred=nc_rx_decrypt_has_deferred(t->rx_decrypt);
        }
        if (__builtin_expect(t->tx_encrypt!=NULL,0) && !t->tx_encrypt_sender_full)
            encrypt_ready=nc_tx_encrypt_arm(t->tx_encrypt);
        bool tun_rx_ready=nc_tun_rx_pending(io) && nc_engine_queue_space(e);
        bool buffered=decrypt_ready || decrypt_deferred || encrypt_ready || tun_rx_ready ||
            (udp_available && (nc_udp_buffered(t) || reorder_service) && !t->tun_pending_len && !raw_blocked && !reorder_blocked);
        /* A ciphertext lease can be read directly from shared memory. Bound
         * control-plane latency under continuous RX: every 64 services still
         * samples signals, netlink and worker readiness with a zero wait. */
        bool ring_fast=ring_active && buffered && ring_fast_passes<63;
        if (ring_fast) ++ring_fast_passes;
        else { ring_fast_passes=0; if (ring_active) nc_udp_rx_ring_polled(t); }
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
        int n=0;
        if (!ring_fast) {
            int nc_diag_timeout=immediate || buffered ? 0 : timeout_ms(deadline,now.mono_ms);
            int nc_diag_errno_before=errno;
            nc_syscall_token nc_diag_token=nc_syscall_diag_enter(nc_diag_timeout==0 ? NC_SYSCALL_POLL_ZERO : NC_SYSCALL_POLL_WAIT);
            errno=nc_diag_errno_before;
            if (nc_tun_idle_busy_enabled(io)) nc_tun_idle_busy_poll(io,&clock_cache);
            n=poll(fds,poll_count,nc_diag_timeout);
            int nc_diag_errno_after=errno;
            nc_syscall_diag_leave(nc_diag_token,(int64_t)n,nc_diag_errno_after);
            errno=nc_diag_errno_after;
        }
#else
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_token pipeline_token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_POLL);
#endif
        int wait_timeout=immediate || buffered ? 0 : timeout_ms(deadline,now.mono_ms);
#ifdef NC_CPU_ATTRIBUTION_DIAG
        if (nc_tun_idle_busy_enabled(io) && !ring_fast) nc_tun_idle_busy_poll(io,&clock_cache);
        int n=ring_fast ? 0 : poll(fds,poll_count,wait_timeout);
#else
        if (nc_tun_idle_busy_enabled(io) && !ring_fast && io->loop_wait_mode==NC_LOOP_WAIT_POLL)
            nc_tun_idle_busy_poll(io,&clock_cache);
        int n=ring_fast ? 0 : io->loop_wait_mode==NC_LOOP_WAIT_EPOLL ?
            nc_loop_wait(&loop_wait,fds,poll_count,wait_timeout,generation) : poll(fds,poll_count,wait_timeout);
#endif
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_leave(&io->pipeline_profile,pipeline_token);
#endif
#endif
        /* The busy gate reuses the loop's existing read, immediately after
         * a wait (also EINTR/termination), or after the no-poll fast pass.
         * Preserve poll errno across cold calibration/syscall fallback. */
        if (nc_tun_idle_busy_enabled(io) || io->tun_writer_gso_drop_ms) {
            int wait_error=errno;
            nc_time fresh;
            if (nc_clock_tick(&clock_cache,&fresh)!=NC_OK || fresh.mono_ms<now.mono_ms) { reason("clock",NC_SYS); break; }
            now=fresh;
            if (nc_tun_idle_busy_enabled(io)) nc_tun_idle_busy_tick(io,&clock_cache);
            if (io->tun_writer_gso_drop_ms) nc_tun_gso_drop_tick(io,t,now.mono_ms);
            errno=wait_error;
        }
#ifdef NC_CPU_ATTRIBUTION_DIAG
        if (n<0) { int error=errno; nc_cpu_returned_eintr(io,t,0,error); }
#endif
        if (n<0) { if (errno==EINTR) continue; reason(io->loop_wait_mode==NC_LOOP_WAIT_EPOLL ? "epoll" : "poll",NC_SYS); break; }
        if (fds[2].revents&POLLIN) {
            struct signalfd_siginfo signal;
#ifdef NC_CPU_ATTRIBUTION_DIAG
            ssize_t signal_bytes=read(io->signal,&signal,sizeof signal);
            if (signal_bytes<0) { int error=errno; nc_cpu_returned_eintr(io,t,1,error); }
            if (signal_bytes!=(ssize_t)sizeof signal) { reason("signal",NC_SYS); break; }
#else
            if (read(io->signal,&signal,sizeof signal)!=(ssize_t)sizeof signal) { reason("signal",NC_SYS); break; }
#endif
            if (signal.ssi_signo==SIGTERM || signal.ssi_signo==SIGINT) { code=0; break; }
        }
        if (packet_monitor>=0) nc_linux_tun_packet_check(io,fds[6].revents);
        if (ring_monitor>=0) nc_udp_rx_ring_check(io,t,fds[10].revents);
        if (ring_active && (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)))
            nc_udp_rx_ring_fail(t,"ring_poll",EIO);
        short faults=(short)(fds[1].revents|fds[2].revents|(threaded ? fds[3].revents : 0)|(writer ? fds[4].revents : 0));
        faults|=(short)((ring_active ? fds[9].revents : fds[0].revents)&((threaded || t->udp_connect) ? POLLHUP|POLLNVAL : POLLERR|POLLHUP|POLLNVAL));
        if (io->packet8) faults|=(short)(fds[5].revents|fds[6].revents);
        if (io->udp_sender) faults|=fds[7].revents;
        if (io->tun_writer2 && (fds[8].revents&(POLLERR|POLLHUP|POLLNVAL))) { reason("TUN_writer",NC_SYS); break; }
        if (t->rx_decrypt && (fds[11].revents&(POLLERR|POLLHUP|POLLNVAL))) { reason("RX_decrypt",NC_SYS); break; }
        if (t->tx_encrypt && (fds[12].revents&(POLLERR|POLLHUP|POLLNVAL))) { reason("TX_encrypt",NC_SYS); break; }
        if (faults&(POLLERR|POLLHUP|POLLNVAL)) { reason("poll_fd",NC_SYS); break; }
        if (t->rx_decrypt) {
            if ((fds[11].revents&POLLIN) && nc_rx_decrypt_acknowledge(t->rx_decrypt)<0) { reason("RX_decrypt",NC_SYS); break; }
            nc_rx_decrypt_disarm(t->rx_decrypt);
        }
        if (t->tx_encrypt) {
            if ((fds[12].revents&POLLIN) && nc_tx_encrypt_acknowledge(t->tx_encrypt)<0) { reason("TX_encrypt",NC_SYS); break; }
            nc_tx_encrypt_disarm(t->tx_encrypt);
        }
        if (!nc_tun_idle_busy_enabled(io) && !io->tun_writer_gso_drop_ms) {
            nc_time fresh;
            if (nc_clock_tick(&clock_cache,&fresh)!=NC_OK || fresh.mono_ms<now.mono_ms) { reason("clock",NC_SYS); break; }
            now=fresh;
        }
        if (__builtin_expect(t->rx_decrypt!=NULL,0) && nc_rx_decrypt_in_flight(t->rx_decrypt) &&
            nc_engine_key_expiring(e,now)) {
            if (decrypt_drain_all(io,t,now,io->tun_writer2!=NULL,t->diag_tcp,
                t->rx_reorder_mode!=0,&clock_cache,NULL)!=NC_OK) break;
        }
        nc_engine_tick(e,now);
        if (t->diag_interval_ms && now.mono_ms>=tcp_diag_due) {
            tcp_diag_tick(io,t,now);
            tcp_diag_due=tcp_diag_next(now.mono_ms,t->diag_interval_ms);
        }
        if (io->udp_sender && (fds[7].revents&POLLIN)) {
            t->tx_encrypt_sender_full=false;
            if (__builtin_expect(nc_udp_sender_acknowledge(io->udp_sender)<0,0)) {
                if (udp_tx_recover(io,t,now.mono_ms,NC_SYS)!=NC_OK) break;
                immediate=false;continue; /* Discard the old socket's poll snapshot. */
            }
        }
        if (io->packet8) {
            if (nc_packet8_tick(io->packet8,now.mono_ms)!=NC_OK ||
                ((fds[6].revents&POLLIN) && nc_packet8_check(io->packet8)!=NC_OK)) {
                reason("packet8_monitor",NC_SYS);break;
            }
            if (nc_packet8_blocked(io->packet8) && (fds[5].revents&POLLOUT)) {
                nc_status status=nc_packet8_flush(io->packet8,now.mono_ms);
                if (status!=NC_OK && status!=NC_AGAIN) { reason("packet8_flush",status);break; }
            }
        }
        if (writer && (fds[4].revents&POLLIN) && writer_acknowledge(io,io->tun_writer)<0) { reason("TUN_writer",NC_SYS); break; }
        if (io->tun_writer2 && (fds[8].revents&POLLIN) && writer_acknowledge(io,io->tun_writer2)<0) { reason("TUN_writer",NC_SYS); break; }
        if (t->rx_reorder && reorder_continue(io, now)!=NC_OK) break;
        bool pending_ready=(t->tun_pending_target==NC_TUN_PENDING_AFTER_PACKET8 && !nc_packet8_count(io->packet8)) ||
            io->tun_writer_mode==NC_TUN_WRITER_THREAD ||
            (t->tun_pending_target==NC_TUN_PENDING_QUEUE && (fds[4].revents&POLLIN)) ||
            (t->tun_pending_target==NC_TUN_PENDING_INLINE && (fds[1].revents&POLLOUT));
        if ((t->tun_pending_len || t->tun_pending_reorder) && pending_ready && retry_tun(io)!=NC_OK) break;
        if (__builtin_expect(t->rx_decrypt!=NULL,0) && !t->tun_pending_len &&
            (!t->rx_reorder || (!t->rx_reorder->blocked && !t->tun_pending_reorder)) &&
            (!io->packet8 || !nc_packet8_blocked(io->packet8)) &&
            nc_rx_decrypt_head_ready(t->rx_decrypt)) {
            if (decrypt_drain_done(io,t,now,io->tun_writer2!=NULL,t->diag_tcp,
                t->rx_reorder_mode!=0,&clock_cache,NULL)!=NC_OK) break;
        }
        /* A changed owner makes the old poll snapshot unusable even if fd is recycled. */
        if (t->udp>=0 && generation==t->generation && (((threaded ? fds[3].revents : fds[0].revents)&(POLLIN|(!threaded && t->udp_connect ? POLLERR : 0))) ||
            (ring_active && (fds[9].revents&POLLERR)) || nc_udp_buffered(t) || reorder_service ||
            (t->rx_decrypt && nc_rx_decrypt_has_deferred(t->rx_decrypt))) && !t->tun_pending_len &&
            (!t->rx_reorder || (!t->rx_reorder->blocked && !t->tun_pending_reorder)) &&
            (!io->packet8 || !nc_packet8_blocked(io->packet8))) {
            nc_status received=io->tun_writer2 ? receive_udp_two(io,now,(fds[1].revents&POLLIN)!=0,&clock_cache) :
                receive_udp(io,now,(fds[1].revents&POLLIN)!=0,&clock_cache);
            if (received!=NC_OK) break;
        }
        if (t->udp>=0) nc_linux_affinity_auto_check(io,t,now.mono_ms);
        if (((fds[1].revents&POLLIN) || nc_tun_rx_pending(io)) && receive_tun(io,now)!=NC_OK) break;
#ifdef NC_ARM_RECOVERY_DISPATCH
        /* Keep Clang's emission order for transmit and its local constants. */
        __asm__ volatile("" :: "X"(transmit));
#endif
        bool writable=generation==t->generation && ((ring_active ? fds[9].revents : fds[0].revents)&POLLOUT);
#ifdef NC_ARM_RECOVERY_DISPATCH
        if (t->udp>=0 && transmit_or_recover(io,now,writable,&immediate)!=NC_OK) break;
#else
        if (t->udp>=0 && __builtin_expect(((uint32_t)now.mono_ms>>UDP_RECOVERY_SHIFT)!=t->udp_recovery_bucket,0)) {
            if (udp_recovery_single(io,now.mono_ms)!=NC_OK) break;
            writable=writable && generation==t->generation;
        }
        if (t->udp>=0 && transmit(io,now,writable,&immediate)!=NC_OK) break;
#endif
        if (io->status_interval && now.mono_ms>=status_due) {
            print_status(e,now.mono_ms,status_started);
            status_due=status_next(now.mono_ms,io->status_interval);
        }
#ifdef NC_CPU_ATTRIBUTION_DIAG
        if (cpu_due_valid && cpu_checkpoint_calls<NC_CPU_CHECKPOINT_CAP && now.mono_ms>=cpu_due_ms) {
            nc_engine_stats(e,&stats);
            const nc_endpoint *peer=stats.rx && stats.endpoint.port ? &stats.endpoint : NULL;
            ++cpu_checkpoint_calls;
            if (nc_cpu_diag_checkpoint(t->udp,t->generation,peer)!=NC_OK) cpu_checkpoint_failure(io);
            /* Exactly one post-callback clock, including failed checkpoints.
             * A failed cadence clock disables further calls explicitly. */
            if (!cpu_checkpoint_next(now.mono_ms,&cpu_due_ms)) {
                cpu_checkpoint_failure(io); cpu_due_valid=false;
            }
        }
#endif
    }
done:
    if (t->rx_reorder) nc_rx_reorder_reset(t->rx_reorder);
    t->rx_reorder_retry_data=NULL;t->rx_reorder_retry_target=NC_TUN_PENDING_NONE;
    if (t->tun_pending_reorder) {
        nc_wipe(t->tun_pending,t->tun_pending_len);t->tun_pending_len=0;
        t->tun_pending_reorder=false;t->tun_pending_rx=(nc_rx_result){0};
        t->tun_pending_target=NC_TUN_PENDING_NONE;
    }
    if (io->tunnel_count>1) for (size_t id=1;id<io->tunnel_count;++id) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
        if (member->rx_reorder) nc_rx_reorder_reset(member->rx_reorder);
        member->rx_reorder_retry_data=NULL;member->rx_reorder_retry_target=NC_TUN_PENDING_NONE;
        if (member->tun_pending_reorder) {
            nc_wipe(member->tun_pending,member->tun_pending_len);member->tun_pending_len=0;
            member->tun_pending_reorder=false;member->tun_pending_rx=(nc_rx_result){0};
            member->tun_pending_target=NC_TUN_PENDING_NONE;
        }
    }
    if (io->diag_idle_burner && nc_diag_idle_burner_stop(io)<0) code=1;
    /* Independent of worker ownership: every startup/runtime exit releases it. */
#if !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    nc_loop_wait_close(&loop_wait);
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    if (syscall_attempted) {
        int saved=errno;syscall_finished=nc_syscall_diag_finish(&syscall_report)==NC_OK;errno=saved;
    }
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
    if (cpu_attempted) {
        nc_status status=nc_cpu_diag_finish(&cpu_report);
        cpu_finished=status==NC_OK;
        if (!cpu_finished) { reason("cpu_attribution_finish",status); code=1; }
    }
#endif
    if (io->cpu_affinity_owner_only && nc_linux_affinity_restore(io)<0 && !io->cpu_auto_disabled)
        nc_linux_affinity_auto_disable(io,errno);
    for (size_t id=0;id<io->tunnel_count;++id) {
        nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
        if (nc_rx_decrypt_stop(member->rx_decrypt)<0) { reason("RX_decrypt_stop",NC_SYS); code=1; }
        else member->rx_retired=0;
        if (nc_tx_encrypt_stop(member->tx_encrypt)<0) { reason("TX_encrypt_stop",NC_SYS); code=1; }
        if (worker_failed(member,id)) code=1;
        nc_status deferred=nc_engine_deferred_error(member->engine);
        if (fatal(deferred)) owner_tx_failure(io,member,deferred);
    }
    if (io->engine_tx_failed) code=1;
    if (nc_udp_sender_stop(io->udp_sender)<0) { reason("UDP_sender_stop",NC_SYS); code=1; }
    if (nc_tun_writer_stop(io->tun_writer2)<0) { reason("TUN_writer",NC_SYS); code=1; }
    if (nc_tun_writer_stop(io->tun_writer)<0) { reason("TUN_writer_stop",NC_SYS); code=1; }
    if (nc_udp_reader_stop(t)!=NC_OK) { reason("UDP_reader_stop",NC_SYS); code=1; }
    if (!nc_linux_workers_joined(io)) {
#ifdef NC_CPU_ATTRIBUTION_DIAG
        reason("cpu_attribution_report_unavailable",NC_SYS);
#endif
        reason("UDP_reader_join_owner_retained",NC_SYS); return 1;
    }
#ifdef NC_UDP_NS_DIAG
    if(io->udpns_started) {
        (void)nc_udpns_read(&io->udpns_after);io->udpns_finished=true;
        udpns_report("before",&io->udpns_before);udpns_report("after",&io->udpns_after);
    }
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_finish(&io->pipeline_profile);
    nc_pipeline_report(stderr,"owner",&io->pipeline_profile);
    {int saved=errno;
        fprintf(stderr,"pipeline_profile receive_available=%u rx_inline=%u queue_interval=publication_to_first_attempt observer_cost=inclusive engine_leaf=1 transport_aead=1\n",
            (unsigned)(t->udp_rx_reader==NC_UDP_RX_INLINE),(unsigned)(t->udp_rx_reader==NC_UDP_RX_INLINE));
        errno=saved;
    }
    if (io->tun_writer) {
        nc_pipeline_profile profile;
        if (nc_tun_writer_profile_snapshot(io->tun_writer,&profile)==0)
            nc_pipeline_report(stderr,"worker",&profile);
    }
    if (io->udp_sender) {
        nc_pipeline_profile profile;
        if (nc_udp_sender_profile_snapshot(io->udp_sender,&profile)==0)
            nc_pipeline_report(stderr,"sender",&profile);
    }
#endif
#ifdef NC_STARTUP_TRACE
    /* Both worker join guards above succeeded; never finalize a live trace. */
    nc_startup_trace_finish(io->startup_trace,true);
#endif
    if (io->tun_writer && !io->tun_writer_stats_merged) {
        nc_tun_writer_stats w;
        if (nc_tun_writer_statistics(io->tun_writer,&w)<0) { reason("TUN_writer_statistics",NC_SYS); code=1; }
        else {
            io->tun_writer_full=w.full; io->tun_writer_ready_writes=w.ready_writes;
            io->tun_writer_probe_full=w.probe_full;
            nc_counter_add(&io->tun_writer_head_reloads,w.head_reloads);
            nc_counter_add(&io->tun_writer_depth_reloads,w.depth_reloads);
            nc_counter_add(&io->tun_write_again,w.write_again); nc_counter_add(&io->drops,w.failed);
            nc_counter_add(&io->tun_gso_writes,w.tun_gso_writes);
            nc_counter_add(&io->tun_gso_segments,w.tun_gso_segments);
            nc_counter_add(&io->tun_packet_frames,w.tun_packet_frames);
            nc_counter_add(&io->tun_packet_batches,w.tun_packet_batches);
            nc_counter_add(&io->tun_packet_writev_frames,w.tun_packet_writev_frames);
            nc_counter_add(&io->tun_packet_partial,w.tun_packet_partial);
            nc_counter_add(&io->tun_packet_dropped,w.tun_packet_dropped);
            nc_counter_add(&io->tun_packet_fallback,w.tun_packet_fallback);
            packet_gso_merge(&io->tun_packet_gso,&w.tun_packet_gso);
            fprintf(stderr,"tun_writer mode=%s timing_scope=main_only capacity=%u enqueued=%" PRIu64 " delivered=%" PRIu64
                    " failed=%" PRIu64 " cancelled=%" PRIu64 " full=%" PRIu64 " high_water=%" PRIu64 "\n",
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ? "udp-packet8" :
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_ADAPTIVE ? "udp-adaptive" :
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_HYBRID ? "udp-hybrid" :
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_THREAD ? "udp-thread" : "thread",
                    io->tun_writer_capacity ? io->tun_writer_capacity : 64u,
                    w.enqueued,w.delivered,w.failed,w.cancelled,w.full,w.high_water);
            io->tun_writer_stats_merged=true;
        }
        if (nc_tun_writer_error(io->tun_writer)) { reason("TUN_writer",NC_SYS); code=1; }
    }
    if (io->tun_writer2 && !io->tun_writer2_stats_merged) {
        nc_tun_writer_stats w;
        if (nc_tun_writer_statistics(io->tun_writer2,&w)<0) { reason("TUN_writer",NC_SYS); code=1; }
        else {
            io->tun_writer2_packets=w.enqueued;io->tun_writer2_full=w.full;
            io->tun_writer2_ready_writes=w.ready_writes;
            io->tun_writer2_probe_full=w.probe_full;
            nc_counter_add(&io->tun_writer_head_reloads,w.head_reloads);
            nc_counter_add(&io->tun_writer_depth_reloads,w.depth_reloads);
            nc_counter_add(&io->tun_write_again,w.write_again);nc_counter_add(&io->drops,w.failed);
            nc_counter_add(&io->tun_packet_frames,w.tun_packet_frames);
            nc_counter_add(&io->tun_packet_batches,w.tun_packet_batches);
            nc_counter_add(&io->tun_packet_writev_frames,w.tun_packet_writev_frames);
            nc_counter_add(&io->tun_packet_partial,w.tun_packet_partial);
            nc_counter_add(&io->tun_packet_dropped,w.tun_packet_dropped);
            nc_counter_add(&io->tun_packet_fallback,w.tun_packet_fallback);
            nc_counter_add(&io->tun_gso_segments,w.tun_gso_segments);
            packet_gso_merge(&io->tun_packet_gso,&w.tun_packet_gso);
            io->tun_writer2_stats_merged=true;
        }
        if (nc_tun_writer_error(io->tun_writer2)) { reason("TUN_writer",NC_SYS); code=1; }
    }
    if (io->tun_writer_path==NC_TUN_WRITER_PATH_PACKET) {
        const char *stage=io->tun_packet_stage ? io->tun_packet_stage : "pending";
        if (atomic_load_explicit(&io->tun_packet.state,memory_order_acquire)==2 && !strcmp(stage,"ready"))
            stage="packet_write";
        fprintf(stderr,"io_diag tun_packet_path_ready=%u tun_packet_path_stage=%s"
            " tun_packet_frames=%" PRIu64 " tun_packet_batches=%" PRIu64 " tun_packet_partial=%" PRIu64
            " tun_packet_dropped=%" PRIu64 " tun_packet_fallback=%" PRIu64 " tun_packet_disabled=%u"
            " tun_packet_writev_frames=%" PRIu64 " tun_packet_owner_frames=%" PRIu64
            " tun_packet_owner_fallback=%" PRIu64 "\n",
            (unsigned)nc_tun_packet_path_ready(&io->tun_packet),stage,
            io->tun_packet_frames,io->tun_packet_batches,io->tun_packet_partial,
            io->tun_packet_dropped,io->tun_packet_fallback,
            atomic_load_explicit(&io->tun_packet.disabled,memory_order_relaxed),
            io->tun_packet_writev_frames,io->tun_packet_owner_frames,io->tun_packet_owner_fallback);
    }
    if (io->tun_writer_gso_tcp) {
        const nc_tun_packet_gso_stats *g=&io->tun_packet_gso;
        if (io->tun_writer_gso_drop_ms)
            fprintf(stderr,"io_diag tun_gso_drop_closes=%" PRIu64 " tun_gso_drop_closed_ms=%" PRIu64
                " tun_gso_drop_skips=%" PRIu64 "\n",
                io->tun_gso_drop.closes,io->tun_gso_drop.closed_ms,g->drop_skips);
        if (io->tun_writer_gso_flows || io->tun_writer_gso_busy || io->tun_packet_nohook)
            fprintf(stderr,"io_diag tun_gso_frames=%" PRIu64 " tun_gso_max_segments=%" PRIu64
                " tun_gso_refuse_csum=%" PRIu64 " tun_gso_refuse_seq=%" PRIu64
                " tun_gso_refuse_flow=%" PRIu64 " tun_gso_refuse_size=%" PRIu64
                " tun_gso_send_errors=%" PRIu64 " tun_gso_last_errno=%d tun_gso_disabled=%u"
                " tun_gso_flows=%u tun_gso_segments=%" PRIu64 " tun_gso_refuse_window=%" PRIu64
                " tun_gso_busy_skips=%" PRIu64 " tun_packet_nohook=%u\n",
                g->frames,g->max_segments,g->refuse_csum,g->refuse_seq,g->refuse_flow,g->refuse_size,
                g->send_errors,g->last_errno,atomic_load_explicit(&io->tun_packet.gso_disabled,memory_order_relaxed),
                io->tun_writer_gso_flows ? io->tun_writer_gso_flows : 1,g->segments,
                g->refuse_window,g->busy_skips,(unsigned)io->tun_packet_nohook);
        else /* Keep the original row and stdio/syscall selection without new flags. */
            fprintf(stderr,"io_diag tun_gso_frames=%" PRIu64 " tun_gso_max_segments=%" PRIu64
                " tun_gso_refuse_csum=%" PRIu64 " tun_gso_refuse_seq=%" PRIu64
                " tun_gso_refuse_flow=%" PRIu64 " tun_gso_refuse_size=%" PRIu64
                " tun_gso_send_errors=%" PRIu64 " tun_gso_last_errno=%d tun_gso_disabled=%u\n",
                g->frames,g->max_segments,g->refuse_csum,g->refuse_seq,g->refuse_flow,g->refuse_size,
                g->send_errors,g->last_errno,atomic_load_explicit(&io->tun_packet.gso_disabled,memory_order_relaxed));
    } else if (io->tun_packet_nohook) fprintf(stderr,"io_diag tun_packet_nohook=1\n");
    if (io->tunnel_count>1) {
        nc_multi_report_entry entries[NC_LINUX_MAX_TUNNELS];
        for (size_t id=0;id<io->tunnel_count;++id) nc_udp_diag_stop(nc_linux_tunnel_at(io,id));
        nc_multi_report_snapshot(entries,io->tunnel_count,io);
        nc_multi_final_report(stderr,entries,io->tunnel_count,io->multi_unknown_sources);
        /* Separate row: the S1 tunnel groups stay byte for byte unchanged. */
        fprintf(stderr,"io_diag multi_admission_drops=");
        for (size_t id=0;id<io->tunnel_count;++id)
            fprintf(stderr,"%s%" PRIu64,id ? "," : "",io->multi_admission_drops[id]);
        fprintf(stderr,"\n");
        if (nc_multi_sender_report(stderr,io)<0) {reason("UDP_sender_statistics",NC_SYS);code=1;}
        nc_udp_sender_stats sender_stats={0};
        if (io->udp_sender && nc_udp_sender_statistics(io->udp_sender,&sender_stats)<0) {
            reason("UDP_sender_statistics",NC_SYS);code=1;
        }
        if (io->udp_sender)
            fprintf(stderr,"io_diag udp_sender_cancelled=%" PRIu64 "\n",sender_stats.cancelled);
        process_final_report(io,t,&sender_stats,&loop_wait,&clock_cache);
        for (size_t id=0;id<io->tunnel_count;++id) {
            nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
            if (member->pending) nc_engine_sent(member->engine,NC_SYS,now);
            member->engine=NULL;
        }
        nc_linux_pending_clear(io);
        goto signal_done;
    }
    nc_udp_rx_ring_report(t);
    nc_udp_diag_stop(t);
    nc_engine_stats(e,&stats);
    fprintf(stderr,"state=%d tx=%" PRIu64 " rx=%" PRIu64 " drops=%" PRIu64 " handshakes=%" PRIu64 " rekeys=%" PRIu64 " queued=%zu\n",
            (int)stats.state,stats.tx,stats.rx,stats.drops,stats.handshakes,stats.rekeys,stats.queued);
    nc_udp_diagnostics d=nc_linux_udp_diagnostics(t);
    if (t->diag_tcp) {
        nc_tcp_writer_diag w=tcp_writer_snapshot(io);
        tcp_diag_row(stderr,io,t,&w,false,now,d.rx_drops,d.drops_ok);
    }
    if (t->rx_reorder) nc_rx_reorder_row(stderr,t->rx_reorder,false,now.mono_ms);
    nc_udp_sender_stats sender_stats={0};
    if (io->udp_sender && nc_udp_sender_statistics(io->udp_sender,&sender_stats)<0) {
        reason("UDP_sender_statistics",NC_SYS);code=1;
    }
    process_final_report(io,t,&sender_stats,&loop_wait,&clock_cache);
    fprintf(stderr,"io_diag udp_rcvbuf_ok=%u udp_rcvbuf=%" PRIu32 " udp_sndbuf_ok=%u udp_sndbuf=%" PRIu32
            " udp_mem_ok=%u udp_rmem=%" PRIu32 " udp_wmem=%" PRIu32 " udp_fwd_alloc=%" PRIu32
            " udp_wmem_queued=%" PRIu32 " udp_optmem=%" PRIu32 " udp_backlog=%" PRIu32
            " udp_rx_drops_ok=%u udp_rx_drops=%" PRIu64 "\n",
            (unsigned)d.rcvbuf_ok,d.rcvbuf,(unsigned)d.sndbuf_ok,d.sndbuf,(unsigned)d.mem_ok,d.rmem,d.wmem,
            d.fwd_alloc,d.wmem_queued,d.optmem,d.backlog,(unsigned)d.drops_ok,d.rx_drops);
    fprintf(stderr,"io_diag udp_gro_configured=%u udp_gro_readback_ok=%u udp_gro_readback=%u"
            " udp_rx_calls=%" PRIu64 " udp_rx_batches=%" PRIu64 " udp_rx_messages=%" PRIu64 " udp_rx_max_batch=%" PRIu64
            " udp_gro_aggregates=%" PRIu64 " udp_gro_segments=%" PRIu64 " udp_gro_max_aggregate=%" PRIu64
            " udp_gro_bad_control=%" PRIu64 " udp_gro_truncated=%" PRIu64 "\n",
            (unsigned)t->gro.configured,(unsigned)t->gro.readback_ok,(unsigned)t->gro.readback,
            t->udp_rx_calls,t->udp_rx_batches,t->udp_rx_messages,t->udp_rx_max_batch,
            t->udp_gro_aggregates,t->udp_gro_segments,t->udp_gro_max_aggregate,t->udp_gro_bad_control,t->udp_gro_truncated);
    if (t->udp_rx_reader==NC_UDP_RX_THREAD)
        fprintf(stderr,"io_diag udp_rx_prefills=%" PRIu64 " udp_rx_max_prefill=%" PRIu64 " udp_rx_arena_high_water=%" PRIu64
                " udp_rx_reader_batches=%" PRIu64 " udp_rx_reader_reserved=%" PRIu64
                " udp_rx_reader_published=%" PRIu64 " udp_rx_reader_lock_waits=%" PRIu64 "\n",
                t->udp_rx_prefills,t->udp_rx_max_prefill,t->udp_rx_arena_high_water,
                t->udp_rx_reader_batches,t->udp_rx_reader_reserved,
                t->udp_rx_reader_published,t->udp_rx_reader_lock_waits);
    else
        fprintf(stderr,"io_diag udp_rx_prefills=%" PRIu64 " udp_rx_max_prefill=%" PRIu64 " udp_rx_arena_high_water=%" PRIu64 "\n",
                t->udp_rx_prefills,t->udp_rx_max_prefill,t->udp_rx_arena_high_water);
    nc_udp_diag_log(t);
    /* A retained output is cancelled, never committed, on loop exit. */
    if (t->pending) nc_engine_sent(e,NC_SYS,now);
    /* Snapshot the censored stop tail separately, then cancel it once. The
     * terminal balance uses pending=0; retained_final is not another outcome. */
    if (t->udp_flow.active) {
        if (t->udp_flow.retained_final.datagrams==UINT64_MAX ||
            t->udp_flow.active_bytes>UINT64_MAX-t->udp_flow.retained_final.payload_bytes)
            t->udp_flow.overflow=t->udp_flow.incomplete=true;
        nc_counter_add(&t->udp_flow.retained_final.datagrams,1);
        nc_counter_add(&t->udp_flow.retained_final.payload_bytes,t->udp_flow.active_bytes);
    }
    nc_linux_pending_clear(io); udp_flow_log(t); t->engine=NULL;
    if (io->packet8) {
        nc_packet8_stats p;
        if (nc_packet8_statistics(io->packet8,&p)!=NC_OK) code=1;
        else fprintf(stderr,"packet8 offered=%" PRIu64 " accepted=%" PRIu64 " send_calls=%" PRIu64
            " partial=%" PRIu64 " again=%" PRIu64 " cancelled=%" PRIu64
            " memory_bytes=%zu acceptance_scope=kernel_admission memory_scope=reserved_userspace\n",
            p.offered,p.accepted,p.send_calls,p.partial,p.again,p.cancelled,p.memory_bytes);
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    if (io->mw_shared.config.enabled) {
        int saved=errno;nc_mw_role worker;
        nc_mw_finish(&io->mw_owner);
        if (nc_tun_writer_observation(io->tun_writer,&worker)==0 &&
            io->mw_owner.finished && worker.finished)
            nc_mw_report(stderr,&io->mw_shared,&io->mw_owner,&worker);
        else fprintf(stderr,"matched_window available=0 reason=joined_snapshot quality=%u\n",io->mw_owner.quality);
        errno=saved;
    }
#endif
signal_done:
    if (io->signal>=0) {
        if (close(io->signal)<0) { reason("signal_close",NC_SYS); code=1; }
        io->signal=-1;
    }
#ifdef NC_CPU_ATTRIBUTION_DIAG
    if (!code && cpu_started && cpu_finished) {
        int directory=open(NC_CPU_WRITER_DIRECTORY,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        nc_status status=directory<0 ? NC_SYS : nc_cpu_diag_write_report(&cpu_report,directory,&io->cpu_notes);
        if (directory>=0 && close(directory)<0) status=NC_SYS;
        if (status!=NC_OK) { reason("cpu_attribution_report_unavailable",status); code=1; }
    } else reason("cpu_attribution_report_unavailable",NC_SYS);
#endif
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    /* Diagnostic publication is cold and never changes the VPN return code. */
    if (!code && syscall_started && syscall_finished) {
        int saved=errno;
        int directory=open(NC_SYSCALL_WRITER_DIRECTORY,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        nc_syscall_binding binding;
        nc_status status=directory<0 ? NC_SYS : nc_syscall_diag_read_binding(directory,&binding);
        if (status==NC_OK) status=nc_syscall_diag_write_report(&syscall_report,directory,&binding);
        if (directory>=0 && close(directory)<0) status=NC_SYS;
        if (status!=NC_OK) fprintf(stderr,"io_diag syscall_report_available=0\n");
        errno=saved;
    } else {
        int saved=errno;fprintf(stderr,"io_diag syscall_report_available=0\n");errno=saved;
    }
#endif
    /* Packet spans are erased before every receive path returns, including
     * partial TUN writes. close() still wipes the entire owner at destruction. */
    if (nc_linux_affinity_restore(io)<0) {
        if (io->cpu_affinity_auto) {
            if (!io->cpu_auto_disabled) nc_linux_affinity_auto_disable(io,errno);
        } else { reason("cpu_affinity_restore",NC_SYS);code=1; }
    }
    if (sigprocmask(SIG_SETMASK,&old,NULL)<0) code=1;
    return code;
}

static __attribute__((noinline, cold)) nc_status udp_fallback_tick(nc_linux *io,nc_linux_tunnel *t,
        nc_engine *e,const nc_stats *stats,uint64_t total_bytes,uint64_t now_ms,bool *acted) {
    *acted=false;
    if (stats->rx!=t->fallback.rx_baseline) {
        t->fallback.rx_baseline=stats->rx;
        t->fallback.armed=false;
        t->fallback.due_ms=0;
    }
    if (!t->fallback.armed) {
        if (nc_engine_peer_waiting(e)) {
            t->fallback.armed=true;
            t->fallback.due_ms=status_next(now_ms,t->fallback.after_s);
        }
        return NC_OK;
    }
    if (now_ms<t->fallback.due_ms) return NC_OK;
    for (size_t step=1;step<=t->fallback.count;++step) {
        size_t cand_idx=(t->fallback.index+step)%t->fallback.count;
        const nc_settings *cand=t->fallback.profiles[cand_idx];
        if (!cand) continue;
        nc_endpoint next_ep=cand->endpoint;
        if (cand->endpoint_host[0]) {
            uint8_t ip[4]={0};
            if (nc_dns_resolve_ipv4(cand->endpoint_host,ip)==NC_OK) {
                memcpy(next_ep.ipv4,ip,4);
            } else {
                nc_counter_add(&t->port_rotate.dns_failures,1);
                if ((next_ep.ipv4[0]|next_ep.ipv4[1]|next_ep.ipv4[2]|next_ep.ipv4[3])==0) {
                    fprintf(stderr,"io_diag fallback_dns_fail=1 profile_index=%zu\n",cand_idx);
                    continue;
                }
            }
        }
        if ((next_ep.ipv4[0]|next_ep.ipv4[1]|next_ep.ipv4[2]|next_ep.ipv4[3])==0) continue;
        if (cand->endpoint_ports.lo && cand->endpoint_ports.hi>cand->endpoint_ports.lo) {
            uint16_t picked=0;
            if (nc_engine_pick_port(e,cand->endpoint_ports,0,&picked)==NC_OK) next_ep.port=picked;
        }
        nc_status status=nc_udp_rebind_profile(io,t,cand,next_ep);
        if (status==NC_OK || status==NC_AGAIN) {
            int error=status==NC_OK ? 0 : errno;
            t->fallback.index=cand_idx;
            nc_counter_add(&t->fallback.switches,1);
            t->fallback.due_ms=status_next(now_ms,t->fallback.after_s);
            t->fallback.armed=true;
            t->udp_recovery.due_ms=0;
            t->port_rotate.pending=false;
            t->port_rotate.pending_reason=0;
            t->port_rotate.base_bytes=total_bytes;
            t->port_rotate.next_due_ms=t->port_rotate.interval_s ?
                status_next(now_ms,t->port_rotate.interval_s) : 0;
            fprintf(stderr,"io_diag fallback_switch=1 profile_index=%zu profile_count=%zu endpoint_port=%u\n",
                    cand_idx,t->fallback.count,(unsigned)next_ep.port);
            if (status==NC_AGAIN) { errno=error; defer_udp_rebind(t,now_ms); }
            *acted=true;
            return NC_OK;
        }
        if (!t->udp_rebind_retryable) { reason("UDP_fallback",status); return status; }
        t->fallback.due_ms=status_next(now_ms,t->fallback.after_s);
        *acted=true;
        return NC_OK;
    }
    t->fallback.due_ms=status_next(now_ms,t->fallback.after_s);
    return NC_OK;
}

static __attribute__((noinline, cold)) nc_status udp_port_rotate_tick(nc_linux *io,nc_linux_tunnel *t,
        nc_engine *e,const nc_stats *stats,size_t id,bool group,uint64_t total_bytes,
        uint64_t now_ms,bool *acted) {
    *acted=false;
    if (!t->port_rotate.initialized) {
        t->port_rotate.initialized=true;
        t->port_rotate.next_due_ms=t->port_rotate.interval_s ?
            status_next(now_ms,t->port_rotate.interval_s) : 0;
        t->port_rotate.base_bytes=total_bytes;
        t->port_rotate.last_tx=stats->tx;
        t->port_rotate.last_rx=stats->rx;
        t->port_rotate.last_rekeys=stats->rekeys;
        return NC_OK;
    }
    bool quiet=(stats->tx==t->port_rotate.last_tx && stats->rx==t->port_rotate.last_rx);
    bool rekeyed=(stats->rekeys!=t->port_rotate.last_rekeys);
    t->port_rotate.last_tx=stats->tx;
    t->port_rotate.last_rx=stats->rx;
    t->port_rotate.last_rekeys=stats->rekeys;
    if (!stats->rx) return NC_OK;
    bool time_due=t->port_rotate.interval_s && now_ms>=t->port_rotate.next_due_ms;
    uint64_t limit=(uint64_t)t->port_rotate.mb*(UINT64_C(1)<<20);
    bool bytes_due=t->port_rotate.mb && total_bytes>=t->port_rotate.base_bytes &&
        (total_bytes-t->port_rotate.base_bytes)>=limit;
    bool trigger=false;
    const char *rot_reason="interval";
    if (t->port_rotate.pending) {
        if (quiet || rekeyed || stats->state==NC_IDLE || now_ms>=t->port_rotate.soft_deadline_ms) {
            trigger=true;
            rot_reason=now_ms>=t->port_rotate.soft_deadline_ms ? "soft_cap" :
                (t->port_rotate.pending_reason==2 ? "volume_soft" : "interval_soft");
        }
    } else if (time_due || bytes_due) {
        uint8_t kind=time_due ? 1 : 2;
        if (t->port_rotate.soft && !quiet && !rekeyed && stats->state!=NC_IDLE) {
            t->port_rotate.pending=true;
            t->port_rotate.pending_reason=kind;
            t->port_rotate.soft_deadline_ms=status_next(now_ms,30);
        } else {
            trigger=true;
            rot_reason=kind==2 ? "volume" : "interval";
        }
    }
    if (!trigger) return NC_OK;
    uint16_t new_port=0;
    nc_status pick=nc_engine_pick_port(e,t->endpoint_ports,t->udp_endpoint.port,&new_port);
    if (pick!=NC_OK) { reason("UDP_port_rotate",pick); return pick; }
    nc_endpoint old_ep=t->udp_endpoint;
    t->udp_endpoint.port=new_port;
    nc_engine_set_endpoint(e,t->udp_endpoint);
    nc_status status=nc_udp_rebind(io,t);
    int error=status==NC_OK ? 0 : errno;
    char member[32]="";
    if (group) (void)snprintf(member,sizeof member," tunnel=%zu",id);
    if (status==NC_OK || status==NC_AGAIN) {
        nc_counter_add(&t->port_rotate.rotations,1);
        t->port_rotate.pending=false;
        t->port_rotate.pending_reason=0;
        t->port_rotate.base_bytes=total_bytes;
        t->port_rotate.next_due_ms=t->port_rotate.interval_s ?
            status_next(now_ms,t->port_rotate.interval_s) : 0;
        fprintf(stderr,"io_diag port_rotate=1 reason=%s prev_port=%u new_port=%u%s\n",
                rot_reason,(unsigned)old_ep.port,(unsigned)new_port,member);
        if (status==NC_AGAIN) { errno=error; defer_udp_rebind(t,now_ms); }
        *acted=true;
        return NC_OK;
    }
    t->udp_endpoint=old_ep;
    nc_engine_set_endpoint(e,old_ep);
    if (!t->udp_rebind_retryable) { reason("UDP_port_rotate",status); return status; }
    t->port_rotate.next_due_ms=status_next(now_ms,UDP_SILENCE_S);
    return NC_OK;
}

static __attribute__((noinline, cold)) nc_status udp_recovery_tick(nc_linux *io,nc_linux_tunnel *t,
        size_t id,bool group,uint64_t now_ms) {
    /* The engine updates rx at the authenticated receive boundary, including
     * handshake and keepalive. Sample it here after this iteration's RX. */
    nc_engine *e=t->engine;
    nc_stats stats; nc_engine_stats(e,&stats);
    uint64_t total_bytes=stats.tx_bytes>UINT64_MAX-stats.rx_bytes ?
        UINT64_MAX : stats.tx_bytes+stats.rx_bytes;
    if (!group && t->fallback.count>=2) {
        bool acted=false;
        nc_status status=udp_fallback_tick(io,t,e,&stats,total_bytes,now_ms,&acted);
        if (status!=NC_OK || acted) return status;
    }
    if (t->endpoint_ports.lo && t->endpoint_ports.hi>t->endpoint_ports.lo &&
        (t->port_rotate.interval_s || t->port_rotate.mb)) {
        bool acted=false;
        nc_status status=udp_port_rotate_tick(io,t,e,&stats,id,group,total_bytes,now_ms,&acted);
        if (status!=NC_OK || acted) return status;
    }
    /* A group member that has never heard its peer uses engine INIT retries
     * and the group's bounded admission until its first authenticated RX. */
    if (group && !stats.rx) return NC_OK;
    if (stats.rx!=t->udp_recovery.rx) {
        t->udp_recovery.rx=stats.rx;
        t->udp_recovery.due_ms=0;
    }
    if (!t->udp_recovery.due_ms) {
        /* Idle peers and unacknowledged keepalives alone need no response. */
        if (nc_engine_peer_waiting(e)) {
            t->udp_recovery.interval_s=UDP_SILENCE_S;
            t->udp_recovery.due_ms=status_next(now_ms,UDP_SILENCE_S);
        }
        return NC_OK;
    }
    if (now_ms<t->udp_recovery.due_ms) return NC_OK;
    /* Keep the recovery armed after the engine exhausts its INIT attempts. */
    unsigned interval=t->udp_recovery.interval_s*2;
    if (interval>UDP_RECOVERY_MAX_S) interval=UDP_RECOVERY_MAX_S;
    t->udp_recovery.interval_s=interval;
    t->udp_recovery.due_ms=status_next(now_ms,interval);
    nc_endpoint old_ep=t->udp_endpoint,new_ep=old_ep;
    bool dns_changed=false,port_changed=false;
    if (t->endpoint_host[0]) {
        uint8_t ip[4]={0};
        if (nc_dns_resolve_ipv4(t->endpoint_host,ip)==NC_OK) {
            if (memcmp(ip,old_ep.ipv4,4)!=0) {
                memcpy(new_ep.ipv4,ip,4);
                dns_changed=true;
            }
        } else {
            nc_counter_add(&t->port_rotate.dns_failures,1);
        }
    }
    if (t->endpoint_ports.lo && t->endpoint_ports.hi>t->endpoint_ports.lo) {
        uint16_t picked=0;
        if (nc_engine_pick_port(e,t->endpoint_ports,old_ep.port,&picked)==NC_OK && picked!=old_ep.port) {
            new_ep.port=picked;
            port_changed=true;
        }
    }
    bool endpoint_changed=dns_changed || port_changed;
    if (!group && t->listen_port && !endpoint_changed) {
        nc_status status=nc_udp_restart_handshake(io,t);
        if (status!=NC_OK) { reason("UDP_restart",status); return status; }
        nc_counter_add(&t->udp_recovery.attempts,1);
        fprintf(stderr,"io_diag udp_silence_restart=1 udp_restart_port=%u udp_restart_next_s=%u\n",
                (unsigned)t->bound_port,interval);
        return NC_OK;
    }
    if (endpoint_changed) {
        t->udp_endpoint=new_ep;
        nc_engine_set_endpoint(e,new_ep);
    }
    uint16_t previous=t->bound_port;
    nc_status status=nc_udp_rebind(io,t);
    int error=status==NC_OK ? 0 : errno;
    if (endpoint_changed && status!=NC_OK && status!=NC_AGAIN) {
        t->udp_endpoint=old_ep;
        nc_engine_set_endpoint(e,old_ep);
    }
    nc_counter_add(&t->udp_recovery.attempts,1);
    char member[32]="";
    if (group) (void)snprintf(member,sizeof member," tunnel=%zu",id);
    if (status==NC_OK || status==NC_AGAIN) {
        if (dns_changed) {
            nc_counter_add(&t->port_rotate.dns_rebinds,1);
            fprintf(stderr,"io_diag dns_rebind=1 endpoint_ip=%u.%u.%u.%u%s\n",
                    (unsigned)new_ep.ipv4[0],(unsigned)new_ep.ipv4[1],
                    (unsigned)new_ep.ipv4[2],(unsigned)new_ep.ipv4[3],member);
        }
        if (port_changed) {
            nc_counter_add(&t->port_rotate.rotations,1);
            t->port_rotate.pending=false;
            t->port_rotate.pending_reason=0;
            t->port_rotate.base_bytes=total_bytes;
            if (t->port_rotate.interval_s)
                t->port_rotate.next_due_ms=status_next(now_ms,t->port_rotate.interval_s);
            fprintf(stderr,"io_diag port_rotate=1 reason=silence prev_port=%u new_port=%u%s\n",
                    (unsigned)old_ep.port,(unsigned)new_ep.port,member);
        }
    }
    fprintf(stderr,"io_diag udp_silence_rebind=1 udp_rebind_previous_port=%u udp_rebind_port=%u"
        " udp_rebind_errno=%d udp_rebind_next_s=%u%s\n",(unsigned)previous,
        (unsigned)t->bound_port,error,interval,member);
    if (status==NC_AGAIN) {
        errno=error;
        defer_udp_rebind(t,now_ms);
    } else if (status!=NC_OK && !t->udp_rebind_retryable) {
        reason("UDP_rebind",status); return status;
    }
    return NC_OK;
}

/* The low 32 bits limit sampling frequency only. Compare deadlines with the
 * full clock. Both loops cap their poll wait, including with no engine due. */
static __attribute__((noinline, cold)) nc_status udp_recovery_single(nc_linux *io,uint64_t now_ms) {
    io->tunnel.udp_recovery_bucket=(uint32_t)now_ms>>UDP_RECOVERY_SHIFT;
    return udp_recovery_tick(io,&io->tunnel,0,false,now_ms);
}
static __attribute__((noinline, cold)) nc_status udp_recovery_group(nc_linux *io,uint64_t now_ms) {
    io->tunnel.udp_recovery_bucket=(uint32_t)now_ms>>UDP_RECOVERY_SHIFT;
    for (size_t id=0;id<io->tunnel_count;++id) {
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,id);
        if (t->udp<0) continue;
        nc_status status=udp_recovery_tick(io,t,id,true,now_ms);
        if (status!=NC_OK) return status;
    }
    return NC_OK;
}

#ifdef NC_ARM_RECOVERY_DISPATCH
static __attribute__((noinline, cold)) nc_status recover_then_transmit(nc_linux *io,
        nc_time now,bool writable,bool *immediate) {
    uint64_t generation=io->tunnel.generation;
    nc_status status=udp_recovery_single(io,now.mono_ms);
    if (status!=NC_OK) return status;
    return transmit(io,now,writable && generation==io->tunnel.generation,immediate);
}
/* The AAPCS passes io in r0 and the low half of now.mono_ms in r2.
 * Tail-branch with the original arguments and stack intact. This keeps
 * the deadline check out of nc_linux_run's register allocation. */
static __attribute__((naked, noinline)) nc_status transmit_or_recover(nc_linux *io,
        nc_time now,bool writable,bool *immediate) {
    __asm__ volatile(
        "ldr ip, [r0, %c[offset]]\n"
        "cmp ip, r2, lsr #%c[shift]\n"
        "bne %c[recover]\n"
        "b %c[tx_fn]"
        :: [offset] "i"(offsetof(nc_linux,tunnel.udp_recovery_bucket)),
           [shift] "I"(UDP_RECOVERY_SHIFT),
           [recover] "X"(recover_then_transmit), [tx_fn] "X"(transmit));
}
#endif
