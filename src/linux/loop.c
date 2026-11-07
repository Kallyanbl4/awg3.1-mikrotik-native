#define NC_LINUX_INTERNAL
#include "io.h"
#include "loop_wait.h"
#include "packet8.h"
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

static void reason(const char *field,nc_status status) {
    fprintf(stderr,"drop field=%s line=0 code=%d\n",field,(int)status);
}
static bool fatal(nc_status status) {
    return status==NC_CRYPTO || status==NC_NOMEM || status==NC_SYS || status==NC_INVALID;
}
static void io_drop(nc_linux *io,const char *field,nc_status status) {
    nc_counter_add(&io->drops,1);
    if (fatal(status)) reason(field,status);
}
static int timeout_ms(uint64_t deadline,uint64_t now) {
    if (deadline<=now) return 1;
    uint64_t delta=deadline-now; return delta>1000 ? 1000 : (int)delta;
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
    if (io->affinity_sender_cpu>=0 && io->udp_sender && !nc_udp_sender_joined(io->udp_sender)) {
        if (nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original)<0) error=errno;
    }
    if (io->affinity_writer2_cpu>=0 && io->tun_writer2) {
        if (nc_tun_writer_repin(io->tun_writer2,-1,&io->cpu_original)<0) error=errno;
    }
    if (io->affinity_writer_cpu>=0 && io->tun_writer) {
        if (nc_tun_writer_repin(io->tun_writer,-1,&io->cpu_original)<0) error=errno;
    }
    if (io->cpu_owner_active) {
        if (nc_cpu_affinity_restore(&io->cpu_original)==0) io->cpu_owner_active=false;
        else if (!error) error=errno;
    }
    io->affinity_owner_cpu=io->affinity_writer_cpu=io->affinity_sender_cpu=io->affinity_writer2_cpu=-1;
    io->cpu_auto_collision=false;
    return error;
}
static void affinity_auto_disable(nc_linux *io,int error) {
    /* Exactly one report, including a failed rollback; continue to service the
     * tunnel. Retain cpu_owner_active if rollback failed so exit retries it. */
    io->cpu_auto_disabled=true;
    (void)affinity_auto_unpin(io);
    fprintf(stderr,"io_diag affinity_auto_disabled=1 errno=%d\n",error ? error : EIO);
}
void nc_linux_affinity_auto_check(nc_linux *io,uint64_t now_ms) {
    if (!io || !io->cpu_affinity_auto || io->cpu_auto_disabled ||
        io->udp_rx_messages==io->cpu_auto_rx_seen) return;
    if (io->cpu_auto_checked && (now_ms<io->cpu_auto_check_ms ||
        now_ms-io->cpu_auto_check_ms<5000)) return;
    io->cpu_auto_checked=true;io->cpu_auto_check_ms=now_ms;
    io->cpu_auto_rx_seen=io->udp_rx_messages;
    int incoming=-1;socklen_t len=sizeof incoming;
    if (getsockopt(io->udp,SOL_SOCKET,SO_INCOMING_CPU,&incoming,&len)<0 || len!=sizeof incoming) {
        affinity_auto_disable(io,len==sizeof incoming ? errno : EIO);return;
    }
    nc_cpu_choice choice=nc_cpu_affinity_choose(incoming,&io->cpu_original,io->tun_writer!=NULL,io->udp_sender!=NULL);
    io->affinity_incoming_cpu=incoming<0 ? -1 : incoming;
    if (choice.owner<0) {
        int error=affinity_auto_unpin(io);
        if (error) affinity_auto_disable(io,error);
        return;
    }
    int writer2=io->tun_writer2 ? nc_cpu_affinity_writer2(incoming,&io->cpu_original,choice,io->udp_sender!=NULL) : -1;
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
        affinity_auto_disable(io,errno);return;
    }
    io->cpu_owner_active=true;
    if (io->tun_writer && nc_tun_writer_repin(io->tun_writer,choice.writer,&io->cpu_original)<0) {
        /* The failed set may follow an older successful writer assignment. */
        int error=errno;
        (void)nc_tun_writer_repin(io->tun_writer,-1,&io->cpu_original);
        affinity_auto_disable(io,error);return;
    }
    if (io->tun_writer) io->affinity_writer_cpu=choice.writer;
    if (io->udp_sender && nc_udp_sender_repin(io->udp_sender,choice.sender,&io->cpu_original)<0) {
        int error=errno;
        (void)nc_udp_sender_repin(io->udp_sender,-1,&io->cpu_original);
        affinity_auto_disable(io,error);return;
    }
    if (io->udp_sender) io->affinity_sender_cpu=choice.sender;
    if (io->tun_writer2 && nc_tun_writer_repin(io->tun_writer2,writer2,&io->cpu_original)<0) {
        int error=errno;
        (void)nc_tun_writer_repin(io->tun_writer2,-1,&io->cpu_original);
        affinity_auto_disable(io,error);return;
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
static nc_status deliver_target(nc_linux *io,nc_span ip,nc_tun_pending_target target) {
    if (target==NC_TUN_PENDING_INLINE) {
        nc_status status=nc_tun_write(io,ip);
#ifdef NC_MATCHED_WINDOW_DIAG
        if (status!=NC_AGAIN) nc_mw_count(mw_owner(io),status==NC_OK ? NC_MW_DELIVERED : NC_MW_FAILED,io->mw_pending_tag,1);
#endif
        return status;
    }
    if (target!=NC_TUN_PENDING_QUEUE) return NC_INVALID;
#ifdef NC_MATCHED_WINDOW_DIAG
    if (io->mw_owner.begun) {
        nc_mw_token token=nc_mw_enter(&io->mw_owner,NC_MW_ENQUEUE,io->mw_pending_tag);
        int result=nc_tun_writer_enqueue_observed(io->tun_writer,ip.data,ip.len,io->mw_pending_tag);
        int error=errno;
        nc_mw_leave(&io->mw_owner,token,result==0 ? NC_MW_RESULT_OK : error==EAGAIN ? NC_MW_RESULT_AGAIN : NC_MW_RESULT_ERROR);
        nc_mw_count(&io->mw_owner,result==0 ? NC_MW_ENQUEUED : error==EAGAIN ? NC_MW_FULL : NC_MW_FAILED,io->mw_pending_tag,1);
        errno=error;return result==0 ? NC_OK : error==EAGAIN ? NC_AGAIN : NC_SYS;
    }
#endif
#ifdef NC_PIPELINE_PROFILE
    nc_pipeline_token token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_ENQUEUE);
    int result=nc_tun_writer_enqueue(io->tun_writer,ip.data,ip.len);
    nc_pipeline_leave(&io->pipeline_profile,token);
    if (result==0) nc_pipeline_count(&io->pipeline_profile,NC_PIPELINE_ENQUEUED_PACKETS,1);
    if (result==0) return NC_OK;
#else
    if (nc_tun_writer_enqueue(io->tun_writer,ip.data,ip.len)==0) return NC_OK;
#endif
    return errno==EAGAIN ? NC_AGAIN : NC_SYS;
}
/* This path is selected once per receive service, outside the packet loop.
 * The single-writer delivery path above keeps its existing operations. */
static nc_status deliver_two_writers(nc_linux *io,nc_span ip) {
    bool udp=nc_ip_is_ipv4_udp(ip);
    bool spill=udp && nc_tun_writer_depth(io->tun_writer)>=NC_TUN_SPILL_DEPTH;
    nc_tun_writer *selected=spill ? io->tun_writer2 : io->tun_writer;
    if (nc_tun_writer_enqueue(selected,ip.data,ip.len)==0) {
        if (spill) nc_counter_add(&io->tun_spill_packets,1);
        return NC_OK;
    }
    if (errno!=EAGAIN) return NC_SYS;
    if (!udp) return NC_AGAIN;
    selected=spill ? io->tun_writer : io->tun_writer2;
    if (nc_tun_writer_enqueue(selected,ip.data,ip.len)==0) return NC_OK;
    return errno==EAGAIN ? NC_AGAIN : NC_SYS;
}
/* Experimental full L3 length cutoff; no new per-packet clocks or queues. */
#define NC_TUN_ADAPTIVE_INLINE_MAX 512u
static nc_status deliver_legacy_tun(nc_linux *io,nc_span ip) {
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
        nc_status status=deliver_target(io,ip,NC_TUN_PENDING_INLINE);
        int error=errno;
        /* Only an unaccepted EAGAIN may switch to queue admission. EINTR
         * retains INLINE; every subsequent retry keeps that chosen target. */
        if (status!=NC_AGAIN || (error!=EAGAIN && error!=EWOULDBLOCK)) {
            io->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_INLINE : NC_TUN_PENDING_NONE;
            errno=error; return status;
        }
    }
    nc_tun_pending_target target=queued ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_INLINE;
    nc_status status=deliver_target(io,ip,target);
    /* Select once, after engine authentication/validation. A retained packet
     * cannot change destination on readiness, rebind or buffer reuse. */
    io->tun_pending_target=status==NC_AGAIN ? target : NC_TUN_PENDING_NONE;
    return status;
}
/* A successful offer transfers this IP to the batch even if its flush blocks.
 * A fallback behind a partial batch has a separate immutable barrier target. */
static nc_status deliver_tun(nc_linux *io,nc_span ip,uint64_t now) {
    if (io->packet8) {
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
            if (status==NC_AGAIN) { io->tun_pending_target=NC_TUN_PENDING_AFTER_PACKET8;return NC_AGAIN; }
            if (status!=NC_OK) return status;
        }
    }
    return deliver_legacy_tun(io,ip);
}
/* Constant specialization removes the dual-writer selection entirely from
 * the ordinary per-packet path; the owner chooses a service before entry. */
static inline __attribute__((always_inline)) nc_status receive_udp_impl(
        nc_linux *io,nc_engine *e,nc_time now,bool tun_was_ready,bool dual) {
    uint64_t generation=io->generation;
    nc_udp_stamp started=nc_udp_diag_service_begin(io);
    nc_udp_refill(io);
    nc_status outcome=NC_OK;
    bool extra=io->udp_rx_extra!=0,qualified=extra;
    unsigned budget=extra ? 16 : io->udp_rx_budget==1 ? 32 : io->udp_rx_budget;
    /* Logical datagrams/attempts include malformed objects and GRO segments.
     * Adaptive starts with8 and extends only for retained real records (which
     * includes a partially consumed GRO aggregate), never a terminal marker.
     * Prefill has its separate existing512-record/2MiB bound. */
    for (unsigned i=0;i<budget && !io->tun_pending_len && (!io->packet8 || !nc_packet8_blocked(io->packet8));++i) {
        if (i==8 && io->udp_rx_budget==1 && !nc_udp_retained(io)) break;
        if (extra && i>=8) {
            nc_stats stats; nc_engine_stats(e,&stats);
            if (!qualified || tun_was_ready || io->generation!=generation || stats.state!=NC_ESTABLISHED ||
                stats.queued || nc_engine_deadline(e)<=now.mono_ms || io->pending || io->writable ||
                io->cookie_associated || nc_tun_writer_error(io->tun_writer) ||
                (dual && nc_tun_writer_error(io->tun_writer2)) || io->udp_rx.terminal==NC_SYS ||
                !nc_udp_retained(io)) break;
        }
        nc_span wire={0}; nc_endpoint from; nc_udp_lease lease={0};
        nc_status status=nc_udp_borrow(io,&wire,&from,&lease);
        if (status==NC_AGAIN) break;
        if (status!=NC_OK) {
            qualified=false;
            io_drop(io,"UDP_RX",status);
            if (fatal(status)) { outcome=status; break; }
            if (extra && i>=8) break;
            continue;
        }
        nc_buf ip={io->ip,sizeof io->ip,0}; nc_rx_result result={0};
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
        bool udp=extra && accepted && !result.handshake_complete && !result.keepalive &&
            nc_ip_is_ipv4_udp((nc_span){ip.data,ip.len});
#ifdef NC_MATCHED_WINDOW_DIAG
        io->mw_pending_tag=(nc_mw_tag){0};
        if (accepted && io->mw_owner.begun) {
            io->mw_pending_tag=nc_mw_accept(&io->mw_shared,&io->mw_owner,(nc_span){ip.data,ip.len});
            nc_mw_count(&io->mw_owner,NC_MW_ACCEPTED,io->mw_pending_tag,1);
        }
#endif
        if (accepted) nc_udp_flow_audit_accept(io,(nc_span){ip.data,ip.len});
        nc_status released=nc_udp_release(io,&lease);
        if (released!=NC_OK) {
            if (accepted && io->udp_flow.source.port) io->udp_flow.incomplete=true;
            nc_udp_flow_audit_tun(io,(nc_span){ip.data,ip.len},released);
#ifdef NC_MATCHED_WINDOW_DIAG
            if (accepted) nc_mw_count(mw_owner(io),NC_MW_FAILED,io->mw_pending_tag,1);
            io->mw_pending_tag=(nc_mw_tag){0};
#endif
            nc_wipe(io->ip,ip.len); reason("UDP_release",released); outcome=released; break;
        }
        if (status==NC_OK && result.handshake_complete && io->packet8 &&
            nc_packet8_arm(io->packet8)!=NC_OK) {
            nc_wipe(io->ip,ip.len);reason("packet8_arm",NC_SYS);outcome=NC_SYS;break;
        }
        /* Cookie challenges reserve work, not an RX rejection. */
        if (status!=NC_OK && status!=NC_AGAIN) nc_counter_add(&io->engine_rx_rejects,1);
        if (status==NC_AGAIN) {
            /* Only this status reserves a challenge, never arbitrary recvfrom. */
            io->cookie_to=from; io->cookie_associated=true;
        } else if (status==NC_OK && result.accept_endpoint && ip.len) {
            status=dual ? deliver_two_writers(io,(nc_span){ip.data,ip.len}) :
                deliver_tun(io,(nc_span){ip.data,ip.len},now.mono_ms);
            if (dual) io->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
            nc_udp_flow_audit_tun(io,(nc_span){ip.data,ip.len},status);
            if (status==NC_AGAIN) {
                memcpy(io->tun_pending,ip.data,ip.len); io->tun_pending_len=ip.len;
            } else if (status!=NC_OK) io_drop(io,"TUN_write",status);
        } else if (fatal(status)) reason("engine_RX",status);
#ifdef NC_MATCHED_WINDOW_DIAG
        if (!io->tun_pending_len) io->mw_pending_tag=(nc_mw_tag){0};
#endif
        qualified=qualified && udp && status==NC_OK;
        nc_wipe(io->ip,ip.len);
        if (fatal(status)) { outcome=status; break; }
        if (extra && i>=8 && !qualified) break;
    }
    if (outcome==NC_OK && io->packet8 && nc_packet8_count(io->packet8) && !nc_packet8_blocked(io->packet8)) {
        nc_status status=nc_packet8_flush(io->packet8,now.mono_ms);
        if (status!=NC_OK && status!=NC_AGAIN) outcome=status;
    }
    if (io->tun_writer && writer_kick(io)<0) outcome=NC_SYS;
    nc_udp_diag_service_end(io,started); return outcome;
}
static nc_status receive_udp(nc_linux *io,nc_engine *e,nc_time now,bool tun_was_ready) {
    return receive_udp_impl(io,e,now,tun_was_ready,false);
}
static nc_status receive_udp_two(nc_linux *io,nc_engine *e,nc_time now,bool tun_was_ready) {
    return receive_udp_impl(io,e,now,tun_was_ready,true);
}
static nc_status retry_tun(nc_linux *io) {
    nc_span ip={io->tun_pending,io->tun_pending_len};
    nc_status status=io->tun_pending_target==NC_TUN_PENDING_AFTER_PACKET8 ?
        deliver_legacy_tun(io,ip) :
        io->tun_writer2 && io->tun_pending_target==NC_TUN_PENDING_QUEUE ? deliver_two_writers(io,ip) :
        deliver_target(io,ip,io->tun_pending_target);
    nc_udp_flow_audit_tun(io,(nc_span){io->tun_pending,io->tun_pending_len},status);
    if (status==NC_AGAIN) {
        return io->tun_writer && writer_kick(io)<0 ? NC_SYS : NC_OK;
    }
#ifdef NC_MATCHED_WINDOW_DIAG
    io->mw_pending_tag=(nc_mw_tag){0};
#endif
    nc_wipe(io->tun_pending,io->tun_pending_len); io->tun_pending_len=0;
    io->tun_pending_target=NC_TUN_PENDING_NONE;
    if (status!=NC_OK) io_drop(io,"TUN_write",status);
    if (io->tun_writer && writer_kick(io)<0) return NC_SYS;
    return status;
}
#ifdef NC_TESTING
nc_status nc_test_linux_deliver_tun(nc_linux *io,nc_span ip) {
    nc_status status=io->tun_writer2 ? deliver_two_writers(io,ip) : deliver_tun(io,ip,0);
    if (io->tun_writer2) io->tun_pending_target=status==NC_AGAIN ? NC_TUN_PENDING_QUEUE : NC_TUN_PENDING_NONE;
    if (status==NC_AGAIN) {
        memcpy(io->tun_pending,ip.data,ip.len);io->tun_pending_len=ip.len;
    }
    return status;
}
nc_status nc_test_linux_retry_tun(nc_linux *io) { return retry_tun(io); }
#endif
static nc_status receive_tun(nc_linux *io,nc_engine *e,nc_time now) {
    /* Leave excess input in the kernel instead of reading into a full queue. */
    for (unsigned i=0;i<64 && nc_engine_queue_space(e);++i) {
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
static nc_status sender_recover(nc_linux *io) {
    io_drop(io,"UDP_TX",NC_SYS);
    if (nc_udp_rebind(io)!=NC_OK) { reason("UDP_rebind",NC_SYS); return NC_SYS; }
    return NC_OK;
}
static nc_status transmit_thread(nc_linux *io,nc_engine *e,nc_time now,bool *immediate) {
    *immediate=false;
    unsigned sent=0;nc_kind last_sent=0;
    for (unsigned actions=0;actions<8;++actions) {
        nc_buf wire={0};nc_kind kind=0;
        /* Reserve before next: FULL cannot encrypt, consume a nonce, or
         * remove input from the engine queue. Its bound propagates to TUN. */
        if (nc_udp_sender_acquire(io->udp_sender,&wire)<0) {
            if (errno==EAGAIN) break;
            return sender_recover(io);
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
            io->cookie_associated=false;io->cookie_to=(nc_endpoint){0};break;
        }
        if (status!=NC_OK) {
            nc_udp_sender_cancel(io->udp_sender);
            io->cookie_associated=false;io->cookie_to=(nc_endpoint){0};
            if (fatal(status)) reason("engine_TX",status);
            continue;
        }
        if (kind==NC_COOKIE && !io->cookie_associated) {
            nc_engine_sent(e,NC_SYS,now);nc_udp_sender_cancel(io->udp_sender);
            reason("COOKIE_destination",NC_SYS);return NC_SYS;
        }
        nc_stats stats;nc_engine_stats(e,&stats);
        nc_endpoint to=kind==NC_COOKIE ? io->cookie_to : stats.endpoint;
        /* Commit engine ownership before the release publication. From here
         * any unsent output is network loss, never a repeated engine nonce.
         * Every kind, including cookie/junk/handshake, uses this one FIFO. */
        nc_engine_sent(e,NC_OK,now);
        if (nc_udp_sender_publish(io->udp_sender,wire.len,to,kind)<0) {
            nc_udp_sender_cancel(io->udp_sender);return sender_recover(io);
        }
        if (kind==NC_COOKIE) {io->cookie_associated=false;io->cookie_to=(nc_endpoint){0};}
        ++sent;last_sent=kind;
    }
    if (nc_udp_sender_kick(io->udp_sender)<0) return sender_recover(io);
    if (sent==8) {
        nc_counter_add(&io->tx_budget_yields,1);
        nc_stats stats;nc_engine_stats(e,&stats);
        *immediate=last_sent==NC_TRANSPORT && stats.queued && stats.state==NC_ESTABLISHED;
    }
    return NC_OK;
}
static nc_status transmit(nc_linux *io,nc_engine *e,nc_time now,bool writable,bool *immediate) {
    if (io->udp_sender) return transmit_thread(io,e,now,immediate);
    *immediate=false;
    if (io->pending && io->writable && !writable) return NC_OK;
    unsigned sent=0; nc_kind last_sent=0;
    /* Bounds actual sends as well as construction calls, including failures. */
    for (unsigned actions=0;actions<8;++actions) {
        if (!io->pending) {
            nc_buf wire={io->tx,sizeof io->tx,0}; nc_kind kind=0;
#ifdef NC_PIPELINE_PROFILE
            nc_pipeline_profile *previous_profile=nc_pipeline_bind(&io->pipeline_profile);
#endif
            nc_status status=nc_engine_next(e,now,&wire,&kind);
#ifdef NC_PIPELINE_PROFILE
            (void)nc_pipeline_bind(previous_profile);
#endif
            if (status==NC_AGAIN) break;
            if (status==NC_EMPTY) { io->cookie_associated=false; io->cookie_to=(nc_endpoint){0}; break; }
            if (status!=NC_OK) {
                io->cookie_associated=false; io->cookie_to=(nc_endpoint){0};
                if (fatal(status)) reason("engine_TX",status);
                continue;
            }
            nc_stats stats; nc_engine_stats(e,&stats);
            if (kind==NC_COOKIE && !io->cookie_associated) {
                nc_engine_sent(e,NC_SYS,now); nc_wipe(wire.data,wire.len);
                reason("COOKIE_destination",NC_SYS); return NC_SYS;
            }
            io->pending_to=kind==NC_COOKIE ? io->cookie_to : stats.endpoint;
            io->pending_len=wire.len; io->pending_kind=kind; io->pending=true;
        }
        nc_status status=nc_udp_send(io,io->pending_to,(nc_span){io->tx,io->pending_len});
        nc_engine_sent(e,status,now);
        if (status==NC_AGAIN) { io->writable=true; break; }
        nc_kind kind=io->pending_kind; bool cookie=kind==NC_COOKIE;
        nc_wipe(io->tx,io->pending_len);
        io->pending=io->writable=false; io->pending_len=0; io->pending_kind=0;
        if (cookie) { io->cookie_associated=false; io->cookie_to=(nc_endpoint){0}; }
        if (status!=NC_OK) {
            io_drop(io,"UDP_TX",status);
            if (nc_udp_rebind(io)!=NC_OK) { reason("UDP_rebind",NC_SYS); return NC_SYS; }
            break;
        }
        ++sent; last_sent=kind;
    }
    if (sent==8) {
        nc_counter_add(&io->tx_budget_yields,1);
        nc_stats stats; nc_engine_stats(e,&stats);
        /* Only a successful established data burst justifies another immediate
         * tick. Failed/blocked output and prelude/key gates keep their timers. */
        *immediate=last_sent==NC_TRANSPORT && stats.queued && stats.state==NC_ESTABLISHED;
    }
    return NC_OK;
}
#ifdef NC_TESTING
nc_status nc_test_linux_transmit(nc_linux *io,nc_engine *e,nc_time now,bool *immediate) {
    return transmit(io,e,now,false,immediate);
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
static void udp_flow_log(const nc_linux *io) {
    const nc_udp_flow_audit *a=&io->udp_flow;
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
int nc_linux_run(nc_linux *io,nc_engine *e) {
    if (!io || !e || io->engine || io->signal>=0) return 1;
    if (io->loop_wait_mode!=NC_LOOP_WAIT_POLL && io->loop_wait_mode!=NC_LOOP_WAIT_EPOLL) return 1;
    if (io->tun_writer_mode!=NC_TUN_WRITER_INLINE &&
        (!io->tun_writer || io->udp_rx_reader!=NC_UDP_RX_INLINE || io->udp_flow.source.port)) return 1;
    if (io->udp_sender_mode==NC_UDP_SENDER_THREAD &&
        (!io->udp_sender || io->udp_rx_reader!=NC_UDP_RX_INLINE || io->udp_flow.source.port ||
         io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8)) return 1;
#if defined(NC_CPU_ATTRIBUTION_DIAG) || defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    if (io->tun_writer_mode!=NC_TUN_WRITER_INLINE || io->udp_sender_mode!=NC_UDP_SENDER_INLINE ||
        io->loop_wait_mode!=NC_LOOP_WAIT_POLL) return 1;
#endif
    if (io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 && !io->packet8) return 1;
    sigset_t set,old; sigemptyset(&set); sigaddset(&set,SIGTERM); sigaddset(&set,SIGINT);
    if (sigprocmask(SIG_BLOCK,&set,&old)<0) { reason("signal_mask",NC_SYS); return 1; }
    io->signal=signalfd(-1,&set,SFD_NONBLOCK|SFD_CLOEXEC);
    int code=1; nc_time now={0}; nc_clock_cache clock_cache={0}; nc_stats stats;
    uint64_t status_started=0,status_due=0;
    struct nc_loop_wait loop_wait={.epfd=-1};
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
    if (io->status_interval) {
        status_started=now.mono_ms; status_due=status_next(now.mono_ms,io->status_interval);
    }
    io->engine=e; bool immediate=false;
    if (nc_udp_reader_start(io)!=NC_OK) { reason("UDP_reader_start",NC_SYS); goto done; }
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
    if (io->udp_sender && nc_udp_sender_start(io->udp_sender,io->udp,io->udp_connect,io->udp_endpoint)<0) { reason("UDP_sender_start",NC_SYS); goto done; }
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
    if (io->udp_rx_reader==NC_UDP_RX_INLINE) {
        int saved=errno;syscall_attempted=true;
        syscall_started=nc_syscall_diag_begin()==NC_OK;
        errno=saved;
    }
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
    if (io->udp_rx_reader!=NC_UDP_RX_INLINE) { reason("cpu_attribution_inline_required",NC_INVALID); goto done; }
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
    if (io->udp_rx_reader==NC_UDP_RX_THREAD)
        fprintf(stderr,"rx_reader mode=thread timing_supported=0 service_requested=%u service_effective=0 stack_bytes=%zu guard_bytes=%zu control_bytes=%zu\n",
                (unsigned)io->udp_service_diagnostics_requested,nc_rx_worker_stack_size(io->rx_worker),
                nc_rx_worker_guard_size(io->rx_worker),nc_rx_worker_control_size());
#ifdef NC_STARTUP_TRACE
    nc_startup_trace_event(io->startup_trace,NC_STARTUP_LOOP_READY,NC_OK,0);
#endif
#ifdef NC_UDP_NS_DIAG
    (void)nc_udpns_read(&io->udpns_before);io->udpns_started=true;
#endif
    for (;;) {
#ifdef NC_MATCHED_WINDOW_DIAG
        nc_mw_step(&io->mw_shared,mw_owner(io));
#endif
        bool threaded=io->udp_rx_reader==NC_UDP_RX_THREAD;
        bool writer=io->tun_writer_mode!=NC_TUN_WRITER_INLINE;
        bool raw_blocked=io->packet8 && nc_packet8_blocked(io->packet8);
        if (nc_udp_sender_error(io->udp_sender) && sender_recover(io)!=NC_OK) break;
        uint64_t deadline=nc_engine_deadline(e);
        if (io->status_interval && status_due<deadline) deadline=status_due;
        if (io->packet8 && nc_packet8_deadline(io->packet8)<deadline) deadline=nc_packet8_deadline(io->packet8);
        if (nc_tun_writer_error(io->tun_writer) || nc_tun_writer_error(io->tun_writer2)) { reason("TUN_writer",NC_SYS); break; }
        /* A ready token may already have been consumed before a pending UDP
         * changes queues. Retry before sleeping: failure arms/rechecks both
         * queues; success consumes the retained packet exactly once. */
        if (io->tun_writer2 && io->tun_pending_len && io->tun_pending_target==NC_TUN_PENDING_QUEUE &&
            retry_tun(io)!=NC_OK) break;
        short tun_events=(short)((nc_engine_queue_space(e) ? POLLIN : 0)|
            (io->tun_pending_len && io->tun_pending_target==NC_TUN_PENDING_INLINE ? POLLOUT : 0));
        bool udp_poll=!threaded || (io->writable && !nc_udp_reader_error(io));
        /* Each active slot owns a different open description: UDP, TUN,
         * signalfd, worker eventfds, and packet8's separate RAW/monitor sockets.
         * Disabled slots are negative; workers never publish the borrowed UDP. */
        struct pollfd fds[]={{udp_poll ? io->udp : -1,(short)((threaded || io->tun_pending_len || raw_blocked ? 0 : POLLIN)|(io->writable ? POLLOUT : 0)),0},
            {io->tun,tun_events,0},{io->signal,POLLIN,0},
            {nc_rx_worker_ready_fd(io->rx_worker),(short)(io->tun_pending_len || raw_blocked ? 0 : POLLIN),0},
            {nc_tun_writer_ready_fd(io->tun_writer),POLLIN,0},
            {raw_blocked ? nc_packet8_write_fd(io->packet8) : -1,POLLOUT,0},
            {io->packet8 ? nc_packet8_monitor_fd(io->packet8) : -1,POLLIN,0},
            {nc_udp_sender_ready_fd(io->udp_sender),POLLIN,0},
            {nc_tun_writer_ready_fd(io->tun_writer2),POLLIN,0}};
        nfds_t poll_count=io->tun_writer2 ? 9u : io->udp_sender ? 8u : io->packet8 ? 7u : writer ? 5u : threaded ? 4u : 3u;
        /* Counts polls entered with queued IP or retained TX, even when gated.
         * It does not imply that the engine had immediately sendable work. */
        nc_engine_stats(e,&stats);
        if (stats.queued || io->pending) nc_counter_add(&io->tx_backlog_polls,1);
        nc_udp_diag_wait(io);
        uint64_t generation=io->generation;
        bool buffered=nc_udp_buffered(io) && !io->tun_pending_len && !raw_blocked;
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
        int nc_diag_timeout=immediate || buffered ? 0 : timeout_ms(deadline,now.mono_ms);
        int nc_diag_errno_before=errno;
        nc_syscall_token nc_diag_token=nc_syscall_diag_enter(nc_diag_timeout==0 ? NC_SYSCALL_POLL_ZERO : NC_SYSCALL_POLL_WAIT);
        errno=nc_diag_errno_before;
        int n=poll(fds,poll_count,nc_diag_timeout);
        int nc_diag_errno_after=errno;
        nc_syscall_diag_leave(nc_diag_token,(int64_t)n,nc_diag_errno_after);
        errno=nc_diag_errno_after;
#else
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_token pipeline_token=nc_pipeline_enter(&io->pipeline_profile,NC_PIPELINE_POLL);
#endif
        int wait_timeout=immediate || buffered ? 0 : timeout_ms(deadline,now.mono_ms);
#ifdef NC_CPU_ATTRIBUTION_DIAG
        int n=poll(fds,poll_count,wait_timeout);
#else
        int n=io->loop_wait_mode==NC_LOOP_WAIT_EPOLL ?
            nc_loop_wait(&loop_wait,fds,poll_count,wait_timeout,generation) : poll(fds,poll_count,wait_timeout);
#endif
#ifdef NC_PIPELINE_PROFILE
        nc_pipeline_leave(&io->pipeline_profile,pipeline_token);
#endif
#endif
#ifdef NC_CPU_ATTRIBUTION_DIAG
        if (n<0) { int error=errno; nc_cpu_returned_eintr(io,0,error); }
#endif
        if (n<0) { if (errno==EINTR) continue; reason(io->loop_wait_mode==NC_LOOP_WAIT_EPOLL ? "epoll" : "poll",NC_SYS); break; }
        if (fds[2].revents&POLLIN) {
            struct signalfd_siginfo signal;
#ifdef NC_CPU_ATTRIBUTION_DIAG
            ssize_t signal_bytes=read(io->signal,&signal,sizeof signal);
            if (signal_bytes<0) { int error=errno; nc_cpu_returned_eintr(io,1,error); }
            if (signal_bytes!=(ssize_t)sizeof signal) { reason("signal",NC_SYS); break; }
#else
            if (read(io->signal,&signal,sizeof signal)!=(ssize_t)sizeof signal) { reason("signal",NC_SYS); break; }
#endif
            if (signal.ssi_signo==SIGTERM || signal.ssi_signo==SIGINT) { code=0; break; }
        }
        short faults=(short)(fds[1].revents|fds[2].revents|(threaded ? fds[3].revents : 0)|(writer ? fds[4].revents : 0));
        faults|=(short)(fds[0].revents&((threaded || io->udp_connect) ? POLLHUP|POLLNVAL : POLLERR|POLLHUP|POLLNVAL));
        if (io->packet8) faults|=(short)(fds[5].revents|fds[6].revents);
        if (io->udp_sender) faults|=fds[7].revents;
        if (io->tun_writer2 && (fds[8].revents&(POLLERR|POLLHUP|POLLNVAL))) { reason("TUN_writer",NC_SYS); break; }
        if (faults&(POLLERR|POLLHUP|POLLNVAL)) { reason("poll_fd",NC_SYS); break; }
        nc_time fresh;
        if (nc_clock_tick(&clock_cache,&fresh)!=NC_OK || fresh.mono_ms<now.mono_ms) { reason("clock",NC_SYS); break; }
        now=fresh; nc_engine_tick(e,now);
        if (io->udp_sender && (fds[7].revents&POLLIN) && nc_udp_sender_acknowledge(io->udp_sender)<0) {
            if (sender_recover(io)!=NC_OK) break;
            immediate=false;continue; /* Discard the old socket's poll snapshot. */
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
        bool pending_ready=(io->tun_pending_target==NC_TUN_PENDING_AFTER_PACKET8 && !nc_packet8_count(io->packet8)) ||
            io->tun_writer_mode==NC_TUN_WRITER_THREAD ||
            (io->tun_pending_target==NC_TUN_PENDING_QUEUE && (fds[4].revents&POLLIN)) ||
            (io->tun_pending_target==NC_TUN_PENDING_INLINE && (fds[1].revents&POLLOUT));
        if (io->tun_pending_len && pending_ready && retry_tun(io)!=NC_OK) break;
        /* A changed owner makes the old poll snapshot unusable even if fd is recycled. */
        if (generation==io->generation && (((threaded ? fds[3].revents : fds[0].revents)&(POLLIN|(!threaded && io->udp_connect ? POLLERR : 0))) || nc_udp_buffered(io)) && !io->tun_pending_len && (!io->packet8 || !nc_packet8_blocked(io->packet8))) {
            nc_status received=io->tun_writer2 ? receive_udp_two(io,e,now,(fds[1].revents&POLLIN)!=0) :
                receive_udp(io,e,now,(fds[1].revents&POLLIN)!=0);
            if (received!=NC_OK) break;
        }
        nc_linux_affinity_auto_check(io,now.mono_ms);
        if ((fds[1].revents&POLLIN) && receive_tun(io,e,now)!=NC_OK) break;
        bool writable=generation==io->generation && (fds[0].revents&POLLOUT);
        if (transmit(io,e,now,writable,&immediate)!=NC_OK) break;
        if (io->status_interval && now.mono_ms>=status_due) {
            print_status(e,now.mono_ms,status_started);
            status_due=status_next(now.mono_ms,io->status_interval);
        }
#ifdef NC_CPU_ATTRIBUTION_DIAG
        if (cpu_due_valid && cpu_checkpoint_calls<NC_CPU_CHECKPOINT_CAP && now.mono_ms>=cpu_due_ms) {
            nc_engine_stats(e,&stats);
            const nc_endpoint *peer=stats.rx && stats.endpoint.port ? &stats.endpoint : NULL;
            ++cpu_checkpoint_calls;
            if (nc_cpu_diag_checkpoint(io->udp,io->generation,peer)!=NC_OK) cpu_checkpoint_failure(io);
            /* Exactly one post-callback clock, including failed checkpoints.
             * A failed cadence clock disables further calls explicitly. */
            if (!cpu_checkpoint_next(now.mono_ms,&cpu_due_ms)) {
                cpu_checkpoint_failure(io); cpu_due_valid=false;
            }
        }
#endif
    }
done:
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
    if (nc_udp_sender_stop(io->udp_sender)<0) { reason("UDP_sender_stop",NC_SYS); code=1; }
    if (nc_tun_writer_stop(io->tun_writer2)<0) { reason("TUN_writer",NC_SYS); code=1; }
    if (nc_tun_writer_stop(io->tun_writer)<0) { reason("TUN_writer_stop",NC_SYS); code=1; }
    if (nc_udp_reader_stop(io)!=NC_OK) { reason("UDP_reader_stop",NC_SYS); code=1; }
    if ((io->rx_worker && !nc_rx_worker_joined(io->rx_worker)) || !nc_tun_writer_joined(io->tun_writer) ||
        !nc_tun_writer_joined(io->tun_writer2) ||
        !nc_udp_sender_joined(io->udp_sender)) {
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
            (unsigned)(io->udp_rx_reader==NC_UDP_RX_INLINE),(unsigned)(io->udp_rx_reader==NC_UDP_RX_INLINE));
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
            nc_counter_add(&io->tun_write_again,w.write_again); nc_counter_add(&io->drops,w.failed);
            nc_counter_add(&io->tun_gso_writes,w.tun_gso_writes);
            nc_counter_add(&io->tun_gso_segments,w.tun_gso_segments);
            fprintf(stderr,"tun_writer mode=%s timing_scope=main_only capacity=64 enqueued=%" PRIu64 " delivered=%" PRIu64
                    " failed=%" PRIu64 " cancelled=%" PRIu64 " full=%" PRIu64 " high_water=%" PRIu64 "\n",
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_PACKET8 ? "udp-packet8" :
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_ADAPTIVE ? "udp-adaptive" :
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_HYBRID ? "udp-hybrid" :
                    io->tun_writer_mode==NC_TUN_WRITER_UDP_THREAD ? "udp-thread" : "thread",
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
            nc_counter_add(&io->tun_write_again,w.write_again);nc_counter_add(&io->drops,w.failed);
            io->tun_writer2_stats_merged=true;
        }
        if (nc_tun_writer_error(io->tun_writer2)) { reason("TUN_writer",NC_SYS); code=1; }
    }
    nc_udp_diag_stop(io);
    nc_engine_stats(e,&stats);
    fprintf(stderr,"state=%d tx=%" PRIu64 " rx=%" PRIu64 " drops=%" PRIu64 " handshakes=%" PRIu64 " rekeys=%" PRIu64 " queued=%zu\n",
            (int)stats.state,stats.tx,stats.rx,stats.drops,stats.handshakes,stats.rekeys,stats.queued);
    nc_udp_diagnostics d=nc_linux_udp_diagnostics(io);
    nc_udp_sender_stats sender_stats={0};
    if (io->udp_sender && nc_udp_sender_statistics(io->udp_sender,&sender_stats)<0) {
        reason("UDP_sender_statistics",NC_SYS);code=1;
    }
    uint64_t icmp_errors=io->udp_icmp_errors;
    nc_counter_add(&icmp_errors,io->udp_rx_icmp_errors);
    nc_counter_add(&icmp_errors,sender_stats.icmp_errors);
    fprintf(stderr,"io_diag io_drops=%" PRIu64 " tun_read_again=%" PRIu64 " tun_write_again=%" PRIu64
            " engine_rx_rejects=%" PRIu64 " tx_budget_yields=%" PRIu64 " tx_backlog_polls=%" PRIu64
            " udp_icmp_errors=%" PRIu64 " affinity_auto_moves=%" PRIu64
            " tun_writer_resume=%u tun_writer_full=%" PRIu64 " tun_writer_ready_writes=%" PRIu64
            " tun_writers=%u tun_writer2_packets=%" PRIu64 " tun_writer2_full=%" PRIu64
            " tun_writer2_ready_writes=%" PRIu64 " tun_spill_packets=%" PRIu64 " affinity_writer2_cpu=%d"
            " tun_gso_writes=%" PRIu64 " tun_gso_segments=%" PRIu64 " tun_vnet_unexpected=%" PRIu64
            " affinity_incoming_cpu=%d affinity_owner_cpu=%d affinity_writer_cpu=%d tun_txqueuelen=%u"
            " tun_rps_mask=%" PRIx32 " udp_rps_mask=%" PRIx32
            " affinity_sender_cpu=%d udp_sender_enabled=%u udp_sender_packets=%" PRIu64
            " udp_sender_queue_full=%" PRIu64 " udp_sender_wakeups=%" PRIu64
            " udp_sender_poll_waits=%" PRIu64 " udp_sender_errors=%" PRIu64
            " udp_gso_enabled=%u udp_gso_batches=%" PRIu64 " udp_gso_segments=%" PRIu64 " udp_gso_fallbacks=%" PRIu64
            " udp_gso_fallback_errno=%d udp_gso_fallback_segment=%" PRIu64 " udp_gso_fallback_count=%" PRIu64
            " loop_wait_epoll=%u loop_epoll_ctl=%" PRIu64 " loop_epoll_errors=%" PRIu64
            " udp_syscall_cheap=%u clock_counter=%u clock_counter_hz=%" PRIu64 " clock_counter_fallbacks=%" PRIu64 "\n",
            io->drops,io->tun_read_again,io->tun_write_again,io->engine_rx_rejects,io->tx_budget_yields,io->tx_backlog_polls,
            icmp_errors,io->affinity_auto_moves,io->tun_writer_resume,io->tun_writer_full,io->tun_writer_ready_writes,
            io->tun_writers,io->tun_writer2_packets,io->tun_writer2_full,io->tun_writer2_ready_writes,
            io->tun_spill_packets,io->affinity_writer2_cpu,
            io->tun_gso_writes,io->tun_gso_segments,io->tun_vnet_unexpected,
            io->affinity_incoming_cpu,io->affinity_owner_cpu,io->affinity_writer_cpu,io->tun_txqueuelen,
            io->tun_rps_mask,io->udp_rps_mask,
            io->affinity_sender_cpu,(unsigned)(io->udp_sender!=NULL),sender_stats.packets,
            sender_stats.queue_full,sender_stats.wakeups,sender_stats.poll_waits,sender_stats.errors,
            (unsigned)sender_stats.gso_enabled,sender_stats.gso_batches,sender_stats.gso_segments,sender_stats.gso_fallbacks,
            sender_stats.gso_fallback_errno,sender_stats.gso_fallback_segment,sender_stats.gso_fallback_count,
            (unsigned)(io->loop_wait_mode==NC_LOOP_WAIT_EPOLL),loop_wait.ctl_count,loop_wait.errors,
            (unsigned)io->udp_syscall_cheap,(unsigned)clock_cache.counter_enabled,
            clock_cache.counter_hz,clock_cache.counter_fallbacks);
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
            (unsigned)io->gro.configured,(unsigned)io->gro.readback_ok,(unsigned)io->gro.readback,
            io->udp_rx_calls,io->udp_rx_batches,io->udp_rx_messages,io->udp_rx_max_batch,
            io->udp_gro_aggregates,io->udp_gro_segments,io->udp_gro_max_aggregate,io->udp_gro_bad_control,io->udp_gro_truncated);
    fprintf(stderr,"io_diag udp_rx_prefills=%" PRIu64 " udp_rx_max_prefill=%" PRIu64 " udp_rx_arena_high_water=%" PRIu64 "\n",
            io->udp_rx_prefills,io->udp_rx_max_prefill,io->udp_rx_arena_high_water);
    nc_udp_diag_log(io);
    /* A retained output is cancelled, never committed, on loop exit. */
    if (io->pending) nc_engine_sent(e,NC_SYS,now);
    /* Snapshot the censored stop tail separately, then cancel it once. The
     * terminal balance uses pending=0; retained_final is not another outcome. */
    if (io->udp_flow.active) {
        if (io->udp_flow.retained_final.datagrams==UINT64_MAX ||
            io->udp_flow.active_bytes>UINT64_MAX-io->udp_flow.retained_final.payload_bytes)
            io->udp_flow.overflow=io->udp_flow.incomplete=true;
        nc_counter_add(&io->udp_flow.retained_final.datagrams,1);
        nc_counter_add(&io->udp_flow.retained_final.payload_bytes,io->udp_flow.active_bytes);
    }
    nc_linux_pending_clear(io); udp_flow_log(io); io->engine=NULL;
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
    if (io->signal>=0) { close(io->signal); io->signal=-1; }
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
            if (!io->cpu_auto_disabled) affinity_auto_disable(io,errno);
        } else { reason("cpu_affinity_restore",NC_SYS);code=1; }
    }
    if (sigprocmask(SIG_SETMASK,&old,NULL)<0) code=1;
    return code;
}
