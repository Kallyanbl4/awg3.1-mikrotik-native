/* Owner-only fixtures exercise the real admission/release code without a
 * scheduling race: no worker exists, and every manually seeded state belongs
 * to this thread. Real worker interleavings live in test_resume.c. */
#define _GNU_SOURCE
#include "../../src/linux/tun_writer.h"
static void observe_exchange(const volatile void *);
static void observe_load(const volatile void *);
#undef atomic_exchange_explicit
#define atomic_exchange_explicit(object,desired,order) \
    (observe_exchange(object),__atomic_exchange_n(object,desired,order))
#undef atomic_load_explicit
#define atomic_load_explicit(object,order) \
    (observe_load(object),__atomic_load_n(object,order))
#include "../../src/linux/tun_writer.c"
#undef atomic_exchange_explicit
#undef atomic_load_explicit
#define atomic_load_explicit(object,order) __atomic_load_n(object,order)
#include <stddef.h>

static nc_tun_writer *observed_writer;
static unsigned waiting_exchanges,waiting_loads,blocked_loads;
static void observe_exchange(const volatile void *object) {
    if (observed_writer && object==&observed_writer->waiting) ++waiting_exchanges;
}
static void observe_load(const volatile void *object) {
    if (observed_writer && object==&observed_writer->waiting) ++waiting_loads;
    if (observed_writer && object==&observed_writer->write_blocked) ++blocked_loads;
}

static int fail(const char *name) {
    fprintf(stderr,"FAIL head_cache_%s errno=%d\n",name,errno);return 1;
}
#define CHECK(c,n) do {if (!(c)) return fail(n);} while (0)
static int fixture(nc_tun_writer **out,unsigned resume,uint32_t base,unsigned depth,unsigned consumed) {
    CHECK(!nc_tun_writer_create(128,out),"create");nc_tun_writer *w=*out;
    CHECK(!nc_tun_writer_set_resume(w,resume),"resume");
    atomic_store(&w->head,base+consumed);atomic_store(&w->tail,base+depth);
    w->head_cache=base;w->running=true;observed_writer=w;
    waiting_exchanges=waiting_loads=blocked_loads=0;return 0;
}
static int dispose(nc_tun_writer *w) {
    observed_writer=NULL;
    w->running=false;CHECK(!nc_tun_writer_destroy(w),"destroy");return 0;
}
static int cache_has_room(unsigned resume,bool wrap) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,resume,base,16,12)) return 1;
    /* A warmed queue has already observed its maximum; stale depth must not
     * force a statistics-only HEAD read on this steady-state admission path. */
    w->stats.high_water=64;
    uint8_t byte=0x6a;uint64_t reloads=w->head_reloads;
    for (unsigned i=0;i<8;++i) CHECK(!nc_tun_writer_enqueue(w,&byte,1),"cached_enqueue");
    CHECK(w->head_cache==base && w->head_reloads==reloads,"stale_free_no_head_reads");
    nc_buf slot={0};CHECK(!nc_tun_writer_reserve(w,&slot),"cached_reserve");slot.data[0]=byte;
    CHECK(!nc_tun_writer_commit(w,1) && w->head_reloads==reloads,"cached_commit_no_head_read");
    CHECK(!atomic_load(&w->waiting) && !w->depth_reloads && !waiting_exchanges,"free_no_waiting_or_depth_reload");
    return dispose(w);
}
static int full_and_resume(unsigned resume,bool wrap) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,resume,base,64,0)) return 1;
    uint8_t byte=0x6b;errno=0;
    CHECK(nc_tun_writer_enqueue(w,&byte,1)==-1 && errno==EAGAIN,"full_again");
    CHECK(atomic_load(&w->waiting) && w->head_reloads && w->stats.full==1,"full_arms_waiter");
    for (unsigned i=1;i<resume;++i) {
        release_head(w,base+i-1);errno=0;
        CHECK(atomic_load(&w->waiting) && !w->stats.ready_writes,"below_threshold_no_wake");
        CHECK(nc_tun_writer_enqueue(w,&byte,1)==-1 && errno==EAGAIN,"resume_hysteresis");
    }
    release_head(w,base+resume-1);
    CHECK(!atomic_load(&w->waiting) && w->stats.ready_writes==1,"threshold_single_wake");
    CHECK(!nc_tun_writer_enqueue(w,&byte,1),"resume_enqueue");
    /* Once resumed, fewer than resume free slots still admit packets until
     * the next FULL. A stale owner waiter must never reintroduce hysteresis. */
    for (unsigned i=1;i<resume;++i) CHECK(!nc_tun_writer_enqueue(w,&byte,1),"refill_after_resume");
    CHECK((uint32_t)(atomic_load(&w->tail)-atomic_load(&w->head))==64,"refilled_capacity");
    errno=0;CHECK(nc_tun_writer_enqueue(w,&byte,1)==-1 && errno==EAGAIN,"next_full_episode");
    CHECK(w->stats.full==resume+1 && w->stats.ready_writes==1,"full_and_wake_counters");
    return dispose(w);
}
static int try_full_without_arm(unsigned resume,bool wrap) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,resume,base,64,0)) return 1;
    uint8_t byte=0x71;nc_buf slot={(uint8_t *)1,2,3};
    CHECK(nc_tun_writer_try_enqueue(w,&byte,1)==-1 && errno==EAGAIN,"try_enqueue_full");
    CHECK(nc_tun_writer_try_reserve(w,&slot)==-1 && errno==EAGAIN,"try_reserve_full");
    CHECK(slot.data==(uint8_t *)1 && slot.cap==2 && slot.len==3,"try_reserve_failure_untouched");
    CHECK(!atomic_load(&w->waiting) && !w->capacity_waiting && !w->reserved && !w->need_kick,"try_full_no_arm_or_reserve");
    CHECK(w->head_reloads==2 && !waiting_exchanges && !waiting_loads && !blocked_loads,"try_full_one_head_no_waiter_access");
    CHECK(w->probe_full==2 && w->stats.full==1 && !w->stats.enqueued,"try_full_refusal_counters");
    w->probe_full=UINT64_MAX;
    CHECK(nc_tun_writer_try_reserve(w,&slot)==-1 && errno==EAGAIN && w->probe_full==UINT64_MAX,"try_probe_counter_saturates");
    w->running=false;nc_tun_writer_stats stats;
    CHECK(!nc_tun_writer_statistics(w,&stats) && stats.probe_full==UINT64_MAX,"try_probe_joined_snapshot");
    return dispose(w);
}
static int try_one_free(unsigned resume,bool wrap,bool reserve,bool refresh) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,resume,base,refresh ? 64 : 63,refresh ? 1 : 0)) return 1;
    w->stats.high_water=64;uint8_t byte=0x72;nc_buf slot={0};
    if (reserve) {
        CHECK(!nc_tun_writer_try_reserve(w,&slot),"try_one_free_reserve");
        CHECK(slot.cap==128 && !slot.len && w->reserved && !w->stats.enqueued,"try_slot_contract");
        slot.data[0]=byte;CHECK(!nc_tun_writer_commit(w,1),"try_reservation_commit");
    } else CHECK(!nc_tun_writer_try_enqueue(w,&byte,1),"try_one_free_enqueue");
    CHECK(w->head_reloads==(refresh ? 1u : 0u) && !waiting_exchanges && !waiting_loads && !blocked_loads,"try_one_free_no_resume_wait");
    CHECK(!atomic_load(&w->waiting) && !w->capacity_waiting && !w->probe_full &&
        !w->stats.full && w->stats.enqueued==1 && w->need_kick,"try_one_free_counters");
    uint32_t tail=atomic_load(&w->tail);
    CHECK(w->length[(tail-1)%64]==1 && w->payload[((tail-1)%64)*128]==byte,"try_published_slot");
    return dispose(w);
}
static int try_finishes_old_arm(unsigned resume,bool wrap,bool reserve) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,resume,base,64,0)) return 1;
    w->stats.high_water=64;uint8_t byte=0x73;nc_buf slot={0};
    CHECK(nc_tun_writer_enqueue(w,&byte,1)==-1 && errno==EAGAIN &&
        w->capacity_waiting && atomic_load(&w->waiting),"try_old_arm_setup");
    if (resume>1) {
        atomic_store(&w->head,base+1);
        int result=reserve ? nc_tun_writer_try_reserve(w,&slot) : nc_tun_writer_try_enqueue(w,&byte,1);
        CHECK(result==-1 && errno==EAGAIN && w->capacity_waiting && atomic_load(&w->waiting) &&
            !w->probe_full,"try_old_arm_keeps_hysteresis");
    }
    /* A depth query may refresh cache while the worker still owes its clear.
     * Both try APIs must then enter the original arm/disarm protocol. */
    if (resume==1) release_head(w,base);
    else atomic_store(&w->head,base+resume);
    CHECK(nc_tun_writer_depth(w)==64-resume,"try_old_arm_refresh_cache");
    unsigned exchanges=waiting_exchanges;
    int result=reserve ? nc_tun_writer_try_reserve(w,&slot) : nc_tun_writer_try_enqueue(w,&byte,1);
    CHECK(!result && !w->capacity_waiting && !atomic_load(&w->waiting) && !w->probe_full &&
        (resume==1 || waiting_exchanges>exchanges),"try_old_arm_finishes_protocol");
    if (reserve) CHECK(!nc_tun_writer_release(w,0),"try_old_arm_release");
    return dispose(w);
}
static int threshold_snapshot(bool wrap) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,8,base,40,25)) return 1;
    errno=EDOM;
    CHECK(!nc_tun_writer_depth_at_least(w,32) && errno==EDOM,"stale_depth_does_not_spill");
    CHECK(w->head_cache==base+25 && w->head_reloads==1 && w->depth_reloads==1,"depth_refresh_counters");
    CHECK(!nc_tun_writer_depth_at_least(w,32) && w->head_reloads==1 && w->depth_reloads==1,"below_threshold_no_read");
    CHECK(nc_tun_writer_depth_at_least(w,15) && w->head_reloads==2 && w->depth_reloads==2,"at_threshold_fresh_true");
    atomic_store(&w->head,base+26);
    CHECK(!nc_tun_writer_depth_at_least(w,15) && w->head_reloads==3 && w->depth_reloads==3,"new_head_avoids_false_spill");
    CHECK(nc_tun_writer_depth(w)==14 && errno==EDOM,"exact_depth_preserved");
    return dispose(w);
}
static int idle_and_counters(bool wrap) {
    nc_tun_writer *w=NULL;uint32_t base=wrap ? UINT32_MAX-5 : 0;
    if (fixture(&w,8,base,0,0)) return 1;
    errno=EDOM;
    CHECK(nc_tun_writer_idle(w) && errno==EDOM && !w->head_reloads,"cached_empty_no_read");
    atomic_store(&w->error,EIO);
    CHECK(!nc_tun_writer_idle(w) && errno==EDOM && !w->head_reloads,"cached_empty_sticky_error");
    atomic_store(&w->error,0);atomic_store(&w->tail,base+1);
    CHECK(!nc_tun_writer_idle(w) && w->head_reloads==1,"inflight_not_idle");
    release_head(w,base);
    CHECK(nc_tun_writer_idle(w) && w->head_reloads==2 && w->head_cache==base+1,"completed_write_refresh");
    CHECK(nc_tun_writer_idle(w) && w->head_reloads==2,"empty_refresh_reused");
    w->running=false;nc_tun_writer_stats stats;
    CHECK(!nc_tun_writer_statistics(w,&stats) && stats.head_reloads==2 && !stats.depth_reloads,"joined_counter_snapshot");
    return dispose(w);
}
static int refreshed_waiter_does_not_stick(void) {
    nc_tun_writer *w=NULL;if (fixture(&w,8,0,64,0)) return 1;
    uint8_t byte=0x6c;errno=0;
    CHECK(nc_tun_writer_enqueue(w,&byte,1)==-1 && errno==EAGAIN,"refresh_waiter_arm");
    /* HEAD may be observed by depth/idle before the worker's waiting clear.
     * A successful admission must finish the original waiter protocol even
     * with enough cached space; otherwise its next retry spuriously stalls. */
    atomic_store(&w->head,8);
    CHECK(nc_tun_writer_depth(w)==56 && atomic_load(&w->waiting),"refresh_while_waiter_armed");
    CHECK(!nc_tun_writer_enqueue(w,&byte,1) && !atomic_load(&w->waiting),"resume_clears_outstanding_waiter");
    CHECK(!nc_tun_writer_enqueue(w,&byte,1),"continued_admission_below_resume");
    return dispose(w);
}
static int high_water_and_saturation(void) {
    nc_tun_writer *w=NULL;if (fixture(&w,8,0,10,10)) return 1;
    uint8_t byte=0x6d;w->stats.high_water=2;
    CHECK(!nc_tun_writer_enqueue(w,&byte,1),"high_water_enqueue");
    CHECK(w->stats.high_water==2 && w->head_reloads==1 && w->head_cache==10,"no_fictitious_high_water");
    w->head_reloads=w->depth_reloads=UINT64_MAX;
    CHECK(nc_tun_writer_depth_at_least(w,1) && nc_tun_writer_depth(w)==1,"saturated_depth_result");
    CHECK(w->head_reloads==UINT64_MAX && w->depth_reloads==UINT64_MAX,"reload_counters_saturate");
    return dispose(w);
}
static int cache_line_layout(void) {
    nc_tun_writer *w=NULL;CHECK(!nc_tun_writer_create(128,&w),"layout_create");
    const void *worker[]={&w->head,&w->waiting,&w->write_blocked};
    const void *owner[]={&w->head_cache,&w->tail,&w->stop,&w->error,&w->resume,
        &w->running,&w->need_kick,&w->reserved};
    for (size_t i=0;i<sizeof worker/sizeof worker[0];++i)
        for (size_t j=0;j<sizeof owner/sizeof owner[0];++j)
            CHECK((uintptr_t)worker[i]/64!=(uintptr_t)owner[j]/64,"worker_owner_lines_separated");
    CHECK((uintptr_t)&w->head_cache/64!=(uintptr_t)&w->stats.delivered/64,"cache_worker_counter_lines_separated");
    return dispose(w);
}
int main(void) {
    const unsigned resumes[]={1,8,32};
    for (unsigned i=0;i<3;++i) for (unsigned wrap=0;wrap<2;++wrap)
        if (cache_has_room(resumes[i],wrap) || full_and_resume(resumes[i],wrap) ||
            try_full_without_arm(resumes[i],wrap)) return 1;
    for (unsigned i=0;i<3;++i) for (unsigned wrap=0;wrap<2;++wrap)
        for (unsigned reserve=0;reserve<2;++reserve) {
            if (try_finishes_old_arm(resumes[i],wrap,reserve)) return 1;
            for (unsigned refresh=0;refresh<2;++refresh)
                if (try_one_free(resumes[i],wrap,reserve,refresh)) return 1;
        }
    for (unsigned wrap=0;wrap<2;++wrap) if (threshold_snapshot(wrap) || idle_and_counters(wrap)) return 1;
    if (refreshed_waiter_does_not_stick() || high_water_and_saturation() || cache_line_layout()) return 1;
    puts("PASS head_cache free_no_reads_or_rmw commit full try_no_arm one_free old_arm resume1_8_32 wrap exact_spill idle error counters saturation high_water refreshed_waiter cache_lines");return 0;
}
