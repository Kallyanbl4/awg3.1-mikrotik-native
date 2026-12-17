#ifndef NC_LINUX_MULTI_REPORT_H
#define NC_LINUX_MULTI_REPORT_H

#include "io.h"
#include <inttypes.h>

/* Cold owner-side snapshots. Workers must be joined before the final report;
 * no packet contents, configured addresses or key material enter these rows. */
typedef struct {
    nc_stats stats;
    nc_udp_diagnostics udp;
    uint64_t unhandshaked_drops;
    uint64_t engine_rx_rejects,tx_budget_yields,tx_backlog_polls;
    uint64_t generation_start,generation_end,rebind_attempts,rebind_successes;
    bool reorder_enabled;
    nc_rx_reorder_stats reorder;
} nc_multi_report_entry;

static inline void nc_multi_report_snapshot(nc_multi_report_entry *entries,size_t count,nc_linux *io) {
    for (size_t i=0;i<count;++i) {
        nc_linux_tunnel *t=nc_linux_tunnel_at(io,i);
        entries[i]=(nc_multi_report_entry){
            .udp=nc_linux_udp_diagnostics(t),
            .unhandshaked_drops=io->tunnel_unhandshaked_drops[i],
            .engine_rx_rejects=t->engine_rx_rejects,
            .tx_budget_yields=t->tx_budget_yields,
            .tx_backlog_polls=t->tx_backlog_polls,
            .generation_start=t->generation_start,
            .generation_end=t->generation,
            .rebind_attempts=t->rebind_attempts,
            .rebind_successes=t->rebind_successes,
            .reorder_enabled=t->rx_reorder!=NULL,
            .reorder=t->rx_reorder ? t->rx_reorder->stats : (nc_rx_reorder_stats){0}
        };
        nc_engine_stats(t->engine,&entries[i].stats);
    }
}

static inline void nc_multi_size_add(size_t *total,size_t add) {
    *total=add>SIZE_MAX-*total ? SIZE_MAX : *total+add;
}

static inline nc_multi_report_entry nc_multi_report_sum(const nc_multi_report_entry *entries,size_t count) {
    nc_multi_report_entry total={.udp={.drops_ok=true}};
    for (size_t i=0;i<count;++i) {
        const nc_multi_report_entry *s=&entries[i];
        nc_counter_add(&total.stats.tx,s->stats.tx);
        nc_counter_add(&total.stats.rx,s->stats.rx);
        nc_counter_add(&total.stats.drops,s->stats.drops);
        nc_counter_add(&total.stats.retries,s->stats.retries);
        nc_counter_add(&total.stats.handshakes,s->stats.handshakes);
        nc_counter_add(&total.stats.rekeys,s->stats.rekeys);
        nc_counter_add(&total.stats.queue_drops,s->stats.queue_drops);
        nc_counter_add(&total.stats.tx_bytes,s->stats.tx_bytes);
        nc_counter_add(&total.stats.rx_bytes,s->stats.rx_bytes);
        nc_multi_size_add(&total.stats.queued,s->stats.queued);
        nc_multi_size_add(&total.stats.keypairs,s->stats.keypairs);
        nc_counter_add(&total.udp.rx_drops,s->udp.rx_drops);
        total.udp.drops_ok=total.udp.drops_ok && s->udp.drops_ok;
        nc_counter_add(&total.unhandshaked_drops,s->unhandshaked_drops);
        nc_counter_add(&total.engine_rx_rejects,s->engine_rx_rejects);
        nc_counter_add(&total.tx_budget_yields,s->tx_budget_yields);
        nc_counter_add(&total.tx_backlog_polls,s->tx_backlog_polls);
    }
    return total;
}

static inline void nc_multi_final_report(FILE *stream,const nc_multi_report_entry *entries,
        size_t count,uint64_t unknown_sources) {
    nc_multi_report_entry total=nc_multi_report_sum(entries,count);
    const nc_stats *s=&total.stats;
    /* The four bare S1 names occur only here. The remaining three belong to
     * the one shared-TUN snapshot in nc_linux_close(), never to a tunnel. */
    fprintf(stream,"tunnels=%zu tx=%" PRIu64 " rx=%" PRIu64 " drops=%" PRIu64
        " handshakes=%" PRIu64 " rekeys=%" PRIu64 " queued=%zu\n",
        count,s->tx,s->rx,s->drops,s->handshakes,s->rekeys,s->queued);
    fprintf(stream,"io_diag udp_rx_drops_ok=%u udp_rx_drops=%" PRIu64 "\n",
        (unsigned)total.udp.drops_ok,total.udp.rx_drops);
    for (size_t i=0;i<count;++i) {
        const nc_multi_report_entry *t=&entries[i];
        fprintf(stream,"tunnel id=%zu tn_state=%d tn_handshakes=%" PRIu64
            " tn_rekeys=%" PRIu64 " tn_udp_rx_drops=%" PRIu64 " tn_udp_rx_drops_ok=%u"
            " tn_queue_drops=%" PRIu64 " tn_unhandshaked_drops=%" PRIu64 "\n",
            i,(int)t->stats.state,t->stats.handshakes,t->stats.rekeys,t->udp.rx_drops,
            (unsigned)t->udp.drops_ok,t->stats.queue_drops,t->unhandshaked_drops);
        fprintf(stream,"tunnel id=%zu tn_tx=%" PRIu64 " tn_rx=%" PRIu64
            " tn_drops=%" PRIu64 " tn_queued=%zu tn_engine_rx_rejects=%" PRIu64
            " tn_tx_budget_yields=%" PRIu64 " tn_tx_backlog_polls=%" PRIu64 "\n",
            i,t->stats.tx,t->stats.rx,t->stats.drops,t->stats.queued,t->engine_rx_rejects,
            t->tx_budget_yields,t->tx_backlog_polls);
        fprintf(stream,"tunnel id=%zu tn_generation_start=%" PRIu64 " tn_generation_end=%" PRIu64
            " tn_rebind_attempts=%" PRIu64 " tn_rebind_successes=%" PRIu64 "\n",
            i,t->generation_start,t->generation_end,t->rebind_attempts,t->rebind_successes);
        if (t->reorder_enabled) {
            const nc_rx_reorder_stats *r=&t->reorder;
            fprintf(stream,"tunnel id=%zu tn_ro_held=%" PRIu64 " tn_ro_gap=%" PRIu64
                " tn_ro_service=%" PRIu64 " tn_ro_deadline=%" PRIu64 " tn_ro_distance=%" PRIu64
                " tn_ro_depth=%" PRIu64 " tn_ro_epoch=%" PRIu64 " tn_ro_late=%" PRIu64
                " tn_ro_non_tcp=%" PRIu64 " tn_ro_keepalive=%" PRIu64 " tn_ro_max_depth=%" PRIu64
                " tn_ro_hold_us=",i,r->held,r->released[NC_RO_GAP],r->released[NC_RO_SERVICE],
                r->released[NC_RO_DEADLINE],r->released[NC_RO_DISTANCE],r->released[NC_RO_DEPTH],
                r->released[NC_RO_EPOCH],r->late,r->non_tcp,r->keepalive,r->max_depth);
            for (unsigned bin=0;bin<6;++bin) fprintf(stream,"%s%" PRIu64,bin ? "," : "",r->hold_us[bin]);
            fputc('\n',stream);
        }
    }
    fprintf(stream,"io_diag multi_unknown_sources=%" PRIu64 "\n",unknown_sources);
}

/* Per-socket worker snapshots after join. Shared FIFO/GSO/CPU rows belong
 * to the common process report, preserving the N=1 format for every N. */
static inline int nc_multi_sender_report(FILE *stream,nc_linux *io) {
    if (!io->udp_sender) return 0;
    for (size_t id=0;id<io->tunnel_count;++id) {
        nc_udp_sender_tunnel_stats t;
        if (nc_udp_sender_tunnel_statistics(io->udp_sender,(unsigned)id,&t)<0) return -1;
        const nc_linux_tunnel *member=nc_linux_tunnel_at(io,id);
        uint64_t icmp=t.icmp_errors;
        nc_counter_add(&icmp,member->udp_icmp_errors);
        nc_counter_add(&icmp,member->udp_rx_icmp_errors);
        fprintf(stream,"tunnel id=%zu tn_udp_sender_packets=%" PRIu64
            " tn_udp_sender_inline_packets=%" PRIu64 " tn_udp_sender_errors=%" PRIu64
            " tn_udp_sender_icmp_errors=%" PRIu64 " tn_udp_sender_cancelled=%" PRIu64
            " tn_udp_icmp_errors=%" PRIu64 "\n",
            id,t.packets,t.inline_packets,t.errors,t.icmp_errors,t.cancelled,icmp);
    }
    return 0;
}

static inline void nc_multi_status(FILE *stream,const nc_multi_report_entry *entries,
        size_t count,uint64_t now,uint64_t started) {
    nc_multi_report_entry total=nc_multi_report_sum(entries,count);
    const nc_stats *s=&total.stats;
    fprintf(stream,"status t_uptime_s=%" PRIu64 " t_tunnels=%zu t_handshakes=%" PRIu64
        " t_rekeys=%" PRIu64 " t_rx_bytes=%" PRIu64 " t_tx_bytes=%" PRIu64
        " t_rx_packets=%" PRIu64 " t_tx_packets=%" PRIu64 " t_drops=%" PRIu64 "\n",
        now>=started ? (now-started)/1000 : 0,count,s->handshakes,s->rekeys,
        s->rx_bytes,s->tx_bytes,s->rx,s->tx,s->drops);
    for (size_t i=0;i<count;++i) {
        const nc_stats *t=&entries[i].stats;
        fprintf(stream,"status_tunnel id=%zu tn_state=%d tn_handshakes=%" PRIu64
            " tn_rekeys=%" PRIu64 " tn_queued=%zu\n",
            i,(int)t->state,t->handshakes,t->rekeys,t->queued);
    }
    fflush(stream);
}

#endif
