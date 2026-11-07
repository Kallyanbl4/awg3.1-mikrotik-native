#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "matched_window.h"
#ifdef NC_MATCHED_WINDOW_DIAG
#include <errno.h>
#include <inttypes.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#define SECOND UINT64_C(1000000000)
#define SLOT_NS UINT64_C(125000000)

static void add(nc_mw_role *r,uint64_t *to,uint64_t value) {
    if (value>UINT64_MAX-*to) { *to=UINT64_MAX;r->quality|=NC_MW_Q_SATURATED; }
    else *to+=value;
}
static bool running(const nc_mw_role *r) {
    return r && r->begun && !r->finished && r->shared &&
        r->shared->initialized && r->shared->config.enabled;
}
static bool budget(nc_mw_role *r) {
    if (r->probe_stopped) return false;
    if (r->probe_calls>=NC_MW_ROLE_PROBE_CAP) {
        r->quality|=NC_MW_Q_BUDGET;r->probe_stopped=true;return false;
    }
    ++r->probe_calls;return true;
}
static bool timespec_ns(struct timespec value,uint64_t *out) {
    if (value.tv_sec<0 || value.tv_nsec<0 || value.tv_nsec>=1000000000L ||
        (uint64_t)value.tv_sec>(UINT64_MAX-(uint64_t)value.tv_nsec)/SECOND) return false;
    *out=(uint64_t)value.tv_sec*SECOND+(uint64_t)value.tv_nsec;return true;
}
static bool timeval_ns(struct timeval value,uint64_t *out) {
    if (value.tv_sec<0 || value.tv_usec<0 || value.tv_usec>=1000000 ||
        (uint64_t)value.tv_sec>(UINT64_MAX-(uint64_t)value.tv_usec*1000)/SECOND) return false;
    *out=(uint64_t)value.tv_sec*SECOND+(uint64_t)value.tv_usec*1000;return true;
}
static bool clock_ns(nc_mw_role *r,clockid_t id,uint64_t *out) {
    struct timespec value;
    if (!budget(r)) return false;
    if (clock_gettime(id,&value)<0) {
        r->quality|=NC_MW_Q_PROBE;r->probe_stopped=true;return false;
    }
    if (!timespec_ns(value,out)) {
        r->quality|=NC_MW_Q_CLOCK;r->probe_stopped=true;return false;
    }
    uint64_t *previous=id==CLOCK_MONOTONIC ? &r->last_probe_wall : &r->last_cpu;
    bool *seen=id==CLOCK_MONOTONIC ? &r->clock_seen : &r->cpu_seen;
    if (*seen && *out<*previous) {
        r->quality|=NC_MW_Q_CLOCK;r->probe_stopped=true;return false;
    }
    *seen=true;*previous=*out;return true;
}
static bool resolution(nc_mw_role *r,clockid_t id,uint64_t *out) {
    struct timespec value;
    if (!budget(r)) return false;
    if (clock_getres(id,&value)<0) {
        r->quality|=NC_MW_Q_PROBE;r->probe_stopped=true;return false;
    }
    if (!timespec_ns(value,out) || !*out) {
        r->quality|=NC_MW_Q_CLOCK;r->probe_stopped=true;return false;
    }
    return true;
}
static bool usage(nc_mw_role *r,uint64_t *user,uint64_t *system) {
    struct rusage value;
    if (!budget(r)) return false;
    if (getrusage(RUSAGE_THREAD,&value)<0) {
        r->quality|=NC_MW_Q_PROBE;r->probe_stopped=true;return false;
    }
    if (!timeval_ns(value.ru_utime,user) || !timeval_ns(value.ru_stime,system)) {
        r->quality|=NC_MW_Q_CLOCK;r->probe_stopped=true;return false;
    }
    return true;
}
static void empty_probe(nc_mw_role *r) {
    if (r->empty_samples>=NC_MW_EMPTY_CAP || r->probe_stopped) return;
    nc_mw_sample *s=&r->empty[r->empty_samples++];uint64_t a=0,b=0;
    bool first=clock_ns(r,CLOCK_MONOTONIC,&s->wall_before);
    bool second=clock_ns(r,CLOCK_THREAD_CPUTIME_ID,&a);
    __asm__ __volatile__("" ::: "memory");
    bool third=clock_ns(r,CLOCK_THREAD_CPUTIME_ID,&b);
    bool fourth=clock_ns(r,CLOCK_MONOTONIC,&s->wall_after);
    s->valid=first && second && third && fourth && b>=a && s->wall_after>=s->wall_before;
    if (s->valid) s->cpu_ns=b-a;
}
static void edge(nc_mw_role *r,unsigned index,uint64_t due) {
    nc_mw_edge *e=&r->edges[index];
    bool a=clock_ns(r,CLOCK_MONOTONIC,&e->wall_before);
    bool b=clock_ns(r,CLOCK_THREAD_CPUTIME_ID,&e->cpu_ns);
    bool c=usage(r,&e->user_ns,&e->system_ns);
    bool d=clock_ns(r,CLOCK_MONOTONIC,&e->wall_after);
    e->valid=a && b && c && d && e->wall_after>=e->wall_before;
    if (!e->valid) return;
    if (e->wall_before<due || e->wall_after-due>NC_MW_MAX_LATENESS_NS)
        r->quality|=NC_MW_Q_LATE;
    if (e->wall_after-e->wall_before>NC_MW_MAX_BRACKET_NS)
        r->quality|=NC_MW_Q_BRACKET;
}
static void expire(nc_mw_role *r) {
    if (!r->armed) return;
    add(r,&r->metrics[r->armed_site].not_reached,1);r->armed=false;
}
static void flush(nc_mw_role *r,uint64_t now) {
    const nc_mw_shared *s=r->shared;
    bool inside=r->last_wall>=s->start_ns && now<s->end_ns;
    bool before=now<s->start_ns,after=r->last_wall>=s->end_ns;
    nc_mw_event activity=r->id==NC_MW_OWNER ? NC_MW_ACCEPTED : NC_MW_DELIVERED;
    for (unsigned i=0;i<NC_MW_EVENT_COUNT;++i) {
        uint64_t *to=inside ? &r->window[i] : before ? &r->pre[i] :
            after ? &r->post[i] : &r->uncertain[i];
        add(r,to,r->batch[i]);
        if (inside) add(r,&r->other[i],r->batch_other[i]);
        else add(r,&r->uncertain_other[i],r->batch_other[i]);
        if (i==(unsigned)activity && r->batch[i]) {
            uint64_t left=s->start_ns-SECOND;
            if (r->last_wall>=left && now<left+12*SECOND &&
                (r->last_wall-left)/SECOND==(now-left)/SECOND)
                add(r,&r->bins[(now-left)/SECOND],r->batch[i]);
            else add(r,&r->uncertain_activity,r->batch[i]);
        }
        r->batch[i]=r->batch_other[i]=0;
    }
}
static unsigned popcount(unsigned mask) {
    unsigned n=0;for (;mask;mask&=mask-1)++n;return n;
}
static uint64_t percentile(uint64_t *values,unsigned count,unsigned numerator,unsigned denominator) {
    for (unsigned i=1;i<count;++i) {
        uint64_t x=values[i];unsigned j=i;
        while (j && values[j-1]>x) { values[j]=values[j-1];--j; }values[j]=x;
    }
    unsigned position=(count*numerator+denominator-1)/denominator;
    return values[position ? position-1 : 0];
}
static void qualify(nc_mw_role *r) {
    uint64_t values[NC_MW_LEAF_CAP],empties[NC_MW_EMPTY_CAP];unsigned n=0;
    for (unsigned i=0;i<r->empty_samples;++i)
        if (r->empty[i].valid)empties[n++]=r->empty[i].cpu_ns;
    if (n!=NC_MW_EMPTY_CAP) return;
    uint64_t floor=percentile(empties,n,95,100);
    if (r->nominal_resolution>floor)floor=r->nominal_resolution;
    for (unsigned site=0;site<NC_MW_SITE_COUNT;++site) {
        for (unsigned outcome=0;outcome<=NC_MW_OUTCOME_COUNT;++outcome) {
            unsigned count=0,zero=0,mask=0;
            for (unsigned i=0;i<r->leaf_samples;++i) {
                const nc_mw_sample *s=&r->samples[i];
                if (!s->valid || (unsigned)s->site!=site ||
                    (outcome<NC_MW_OUTCOME_COUNT && (unsigned)s->outcome!=outcome))continue;
                values[count++]=s->cpu_ns;zero+=!s->cpu_ns;mask|=1u<<s->bin;
            }
            bool good=count>=8 && popcount(mask)>=5 && zero*4<=count &&
                floor<=UINT64_MAX/4 && percentile(values,count,1,2)>4*floor;
            if (outcome==NC_MW_OUTCOME_COUNT)r->metrics[site].usable=good;
            else r->metrics[site].outcome_usable[outcome]=good;
        }
    }
}

bool nc_mw_init(nc_mw_shared *s,const nc_mw_config *c) {
    int saved=errno;bool good=false;
    if (!s || !c || !c->enabled || s->initialized || !c->server_port)goto done;
    uint8_t remote=0,local=0,token=0;
    for (unsigned i=0;i<4;++i) { remote|=c->remote[i];local|=c->local[i]; }
    for (unsigned i=0;i<16;++i)token|=c->token[i];
    if (!remote || !local || !token || !memcmp(c->remote,c->local,4))goto done;
    atomic_init(&s->published,0);
    if (!atomic_is_lock_free(&s->published))goto done;
    s->config=*c;s->initialized=true;good=true;
done:errno=saved;return good;
}
bool nc_mw_role_begin(nc_mw_role *r,const nc_mw_shared *s,nc_mw_role_id id) {
    int saved=errno;bool good=false;
    if (!r || !s || !s->initialized || !s->config.enabled || r->begun ||
        (id!=NC_MW_OWNER && id!=NC_MW_WORKER))goto done;
    r->shared=s;r->id=id;r->begun=true;r->last_slot=-1;r->next_eligible_unit=NC_MW_LEAF_STRIDE;
    uint64_t mono_resolution=0;
    if (!resolution(r,CLOCK_MONOTONIC,&mono_resolution) ||
        !resolution(r,CLOCK_THREAD_CPUTIME_ID,&r->nominal_resolution))goto done;
    if (r->nominal_resolution>1000) { r->quality|=NC_MW_Q_CLOCK;r->probe_stopped=true;goto done; }
    for (unsigned i=0;i<8 && !r->probe_stopped;++i)empty_probe(r);
    good=!r->probe_stopped;
done:errno=saved;return good;
}
static unsigned be16(const uint8_t *p) { return (unsigned)p[0]*256u+p[1]; }
nc_mw_tag nc_mw_accept(nc_mw_shared *s,nc_mw_role *r,nc_span ip) {
    int saved=errno;nc_mw_tag result={0};
    if (!running(r) || !s || s!=r->shared || r->done)goto done;
    if (r->id!=NC_MW_OWNER) { r->quality|=NC_MW_Q_TOKEN;goto done; }
    const uint8_t *p=ip.data;
    if (!p || ip.len<20 || p[0]>>4!=4 || p[9]!=17 ||
        memcmp(p+12,s->config.remote,4) || memcmp(p+16,s->config.local,4))goto done;
    size_t ihl=(p[0]&15u)*4u,total=be16(p+2);
    if ((be16(p+6)&0x3fffu) || ihl<20 || total<ihl || total>ip.len || total-ihl<8)goto unknown;
    const uint8_t *udp=p+ihl;
    if (be16(udp)!=s->config.server_port)goto done;
    if (be16(udp+4)<8 || be16(udp+4)!=total-ihl || !be16(udp+2))goto unknown;
    if (atomic_load_explicit(&s->published,memory_order_acquire)) {
        if (be16(udp+2)!=s->client_port)goto unknown;
    } else {
        uint64_t anchor=0;
        if (!clock_ns(r,CLOCK_MONOTONIC,&anchor)) { result=(nc_mw_tag){.match=NC_MW_UNCERTAIN};goto done; }
        if (anchor>UINT64_MAX-16*SECOND) {
            r->quality|=NC_MW_Q_CLOCK;result=(nc_mw_tag){.match=NC_MW_UNCERTAIN};goto done;
        }
        s->anchor_ns=anchor;s->start_ns=anchor+NC_MW_DELAY_NS;
        s->end_ns=s->start_ns+NC_MW_LENGTH_NS;s->client_port=(uint16_t)be16(udp+2);
        atomic_store_explicit(&s->published,1,memory_order_release);
        r->last_wall=anchor;r->synced=true;
    }
    result=(nc_mw_tag){.epoch=1,.match=NC_MW_MATCHED};goto done;
unknown:r->quality|=NC_MW_Q_FLOW;result=(nc_mw_tag){.epoch=1,.match=NC_MW_UNCERTAIN};
done:errno=saved;return result;
}
void nc_mw_step(nc_mw_shared *s,nc_mw_role *r) {
    int saved=errno;
    if (!running(r) || !s || r->shared!=s || r->done ||
        !atomic_load_explicit(&s->published,memory_order_acquire))goto done;
    if (!r->synced) { r->synced=true;r->last_wall=s->anchor_ns; }
    if (r->units==UINT64_MAX) { r->quality|=NC_MW_Q_SATURATED;r->probe_stopped=true;goto done; }
    ++r->units;
    if (r->armed && r->units>=r->eligible_until)expire(r);
    if (r->units%NC_MW_CHECKPOINT_STRIDE==0 && !r->probe_stopped) {
        if (r->checkpoints>=NC_MW_CHECKPOINT_CAP) {
            r->quality|=NC_MW_Q_BUDGET;r->probe_stopped=true;expire(r);goto done;
        }
        ++r->checkpoints;uint64_t now=0;
        if (!clock_ns(r,CLOCK_MONOTONIC,&now))goto done;
        flush(r,now);r->last_wall=now;
        if (r->phase==NC_MW_PRE && now>=s->start_ns) {
            edge(r,0,s->start_ns);r->phase=NC_MW_ACTIVE;
        }
        if (r->phase==NC_MW_ACTIVE && now>=s->end_ns) {
            edge(r,1,s->end_ns);r->phase=NC_MW_CLOSED;expire(r);
        }
        if (now>=s->end_ns+SECOND) { r->done=true;expire(r);goto done; }
        if (r->armed) {
            uint64_t due=s->start_ns+(uint64_t)r->armed_bin*SECOND+(uint64_t)r->armed_slot*SLOT_NS;
            if (now>=due+SLOT_NS)expire(r);
        }
        /* Exactly one empty bracket in each of bins0..7. No catchup. */
        if (now>=s->start_ns && now<s->start_ns+8*SECOND) {
            unsigned bin=(unsigned)((now-s->start_ns)/SECOND);
            if (!(r->empty_bins&(1u<<bin))) { r->empty_bins|=(uint16_t)(1u<<bin);empty_probe(r); }
        }
    }
    if (r->units>=r->next_eligible_unit) {
        r->next_eligible_unit=r->units>UINT64_MAX-NC_MW_LEAF_STRIDE ? UINT64_MAX : r->units+NC_MW_LEAF_STRIDE;
        if (!r->probe_stopped && r->phase==NC_MW_ACTIVE &&
            r->last_wall>=s->start_ns && r->last_wall<s->end_ns) {
            unsigned slot=(unsigned)((r->last_wall-s->start_ns)/SLOT_NS);
            unsigned bin=slot/NC_MW_SLOTS,within=slot%NC_MW_SLOTS;
            if (!(r->seen_slots[bin]&(1u<<within))) {
                expire(r);
                if ((int)slot>r->last_slot+1)add(r,&r->missed_slots,(uint64_t)((int)slot-r->last_slot-1));
                r->last_slot=(int)slot;r->seen_slots[bin]|=(uint16_t)(1u<<within);
                r->armed=true;r->armed_bin=(uint8_t)bin;r->armed_slot=(uint8_t)within;
                r->armed_site=(nc_mw_site)((r->id==NC_MW_OWNER ? NC_MW_ENGINE : NC_MW_WRITE)+slot%3);
                r->eligible_until=r->next_eligible_unit;
            }
        }
    }
done:errno=saved;
}
nc_mw_token nc_mw_enter(nc_mw_role *r,nc_mw_site site,nc_mw_tag tag) {
    int saved=errno;nc_mw_token t={0};
    if (!running(r) || r->done || (unsigned)site>=NC_MW_SITE_COUNT ||
        !atomic_load_explicit(&r->shared->published,memory_order_acquire))goto done;
    if (r->active_serial || r->serial==UINT32_MAX) { r->quality|=NC_MW_Q_TOKEN;goto done; }
    t.owner=r;t.serial=++r->serial;t.site=site;t.tag=tag;r->active_serial=t.serial;
    add(r,&r->metrics[site].calls,1);
    if (r->armed && r->armed_site==site && !r->probe_stopped && r->leaf_samples<NC_MW_LEAF_CAP) {
        t.selected=true;t.bin=r->armed_bin;t.slot=r->armed_slot;r->armed=false;
        bool a=clock_ns(r,CLOCK_MONOTONIC,&t.wall_before);
        bool b=clock_ns(r,CLOCK_THREAD_CPUTIME_ID,&t.cpu_before);
        t.before_ok=a && b;
    }
done:errno=saved;return t;
}
void nc_mw_leave(nc_mw_role *r,nc_mw_token t,nc_mw_outcome outcome) {
    int saved=errno;
    if (!running(r))goto done;
    if (!t.owner && !t.serial)goto done; /* inactive or rejected nested token */
    if (t.owner!=r || !t.serial || t.serial!=r->active_serial ||
        (unsigned)t.site>=NC_MW_SITE_COUNT || (unsigned)outcome>=NC_MW_OUTCOME_COUNT) {
        r->quality|=NC_MW_Q_TOKEN;goto done;
    }
    r->active_serial=0;nc_mw_metric *m=&r->metrics[t.site];add(r,&m->outcomes[outcome],1);
    if (t.selected && r->leaf_samples<NC_MW_LEAF_CAP) {
        nc_mw_sample *s=&r->samples[r->leaf_samples++];
        s->wall_before=t.wall_before;s->site=t.site;s->outcome=outcome;s->bin=t.bin;s->tag=t.tag;
        uint64_t end=0;bool a=clock_ns(r,CLOCK_THREAD_CPUTIME_ID,&end);
        bool b=clock_ns(r,CLOCK_MONOTONIC,&s->wall_after);
        s->valid=t.before_ok && a && b && end>=t.cpu_before && s->wall_after>=s->wall_before;
        uint64_t slot_start=r->shared->start_ns+(uint64_t)t.bin*SECOND+(uint64_t)t.slot*SLOT_NS;
        if (s->valid && (s->wall_before<slot_start || s->wall_after>=slot_start+SLOT_NS ||
                         s->wall_before<r->shared->start_ns || s->wall_after>=r->shared->end_ns)) {
            s->valid=false;add(r,&m->cross_edge,1);
        }
        if (!s->valid) { add(r,&m->failed,1);goto done; }
        s->cpu_ns=end-t.cpu_before;add(r,&m->samples,1);add(r,&m->cpu_ns,s->cpu_ns);
        add(r,&m->wall_ns,s->wall_after-s->wall_before);add(r,&m->zero_cpu,!s->cpu_ns);
        add(r,&m->sample_outcomes[outcome],1);add(r,&m->cpu_outcomes[outcome],s->cpu_ns);
        m->bin_mask|=(uint16_t)(1u<<t.bin);
    }
done:errno=saved;
}
void nc_mw_count(nc_mw_role *r,nc_mw_event event,nc_mw_tag tag,uint64_t amount) {
    int saved=errno;
    if (!running(r) || r->done || (unsigned)event>=NC_MW_EVENT_COUNT)goto done;
    if (tag.match==NC_MW_MATCHED && tag.epoch==1)add(r,&r->batch[event],amount);
    else if (tag.match==NC_MW_UNCERTAIN)add(r,&r->uncertain[event],amount);
    else add(r,&r->batch_other[event],amount);
done:errno=saved;
}
void nc_mw_finish(nc_mw_role *r) {
    int saved=errno;
    if (!running(r))goto done;
    expire(r);
    if (r->active_serial) { r->quality|=NC_MW_Q_TOKEN;r->active_serial=0; }
    for (unsigned i=0;i<NC_MW_EVENT_COUNT;++i) {
        add(r,&r->uncertain[i],r->batch[i]);add(r,&r->uncertain_other[i],r->batch_other[i]);
        r->batch[i]=r->batch_other[i]=0;
    }
    if (!r->edges[0].valid || !r->edges[1].valid)r->quality|=NC_MW_Q_INCOMPLETE;
    else {
        const nc_mw_edge *a=&r->edges[0],*b=&r->edges[1];
        if (b->wall_after<a->wall_before || b->cpu_ns<a->cpu_ns ||
            b->user_ns<a->user_ns || b->system_ns<a->system_ns)r->quality|=NC_MW_Q_CLOCK;
        else {
            uint64_t wall=b->wall_after-a->wall_before,u=b->user_ns-a->user_ns,sys=b->system_ns-a->system_ns;
            if (sys>UINT64_MAX-u || wall>UINT64_MAX-50000000 ||
                u+sys>wall+50000000 || b->cpu_ns-a->cpu_ns>wall+50000000)r->quality|=NC_MW_Q_CLOCK;
        }
    }
    for (unsigned i=0;i<NC_MW_BINS+2;++i)if (!r->bins[i])r->quality|=NC_MW_Q_COVERAGE;
    qualify(r);
    if (r->quality) for (unsigned i=0;i<NC_MW_SITE_COUNT;++i) {
        r->metrics[i].usable=false;
        for (unsigned j=0;j<NC_MW_OUTCOME_COUNT;++j)r->metrics[i].outcome_usable[j]=false;
    }
    r->finished=true;
done:errno=saved;
}
static void report_role(FILE *f,const char *name,const nc_mw_role *r) {
    fprintf(f,"matched_window_role role=%s finished=1 quality=%u probes=%" PRIu64
            " checkpoints=%" PRIu64 " units=%" PRIu64 " leaf_attempts=%" PRIu64
            " empty_attempts=%" PRIu64 " missed_slots=%" PRIu64 " nominal_cpu_resolution_ns=%" PRIu64
            " uncertain_activity=%" PRIu64 "\n",
            name,r->quality,r->probe_calls,r->checkpoints,r->units,r->leaf_samples,
            r->empty_samples,r->missed_slots,r->nominal_resolution,r->uncertain_activity);
    for (unsigned i=0;i<2;++i) {
        const nc_mw_edge *e=&r->edges[i];
        fprintf(f,"matched_window_edge role=%s edge=%u valid=%u wall_before_ns=%" PRIu64
                " wall_after_ns=%" PRIu64 " cpu_ns=%" PRIu64 " user_ns=%" PRIu64 " system_ns=%" PRIu64 "\n",
                name,i,(unsigned)e->valid,e->wall_before,e->wall_after,e->cpu_ns,e->user_ns,e->system_ns);
    }
    for (unsigned i=0;i<NC_MW_EVENT_COUNT;++i)
        fprintf(f,"matched_window_count role=%s event=%u window=%" PRIu64 " other=%" PRIu64
                " uncertain=%" PRIu64 " other_unwindowed=%" PRIu64 " pre=%" PRIu64 " post=%" PRIu64 "\n",
                name,i,r->window[i],r->other[i],r->uncertain[i],r->uncertain_other[i],r->pre[i],r->post[i]);
    for (unsigned i=0;i<NC_MW_BINS+2;++i)
        fprintf(f,"matched_window_bin role=%s bin=%u selected=%" PRIu64 "\n",name,i,r->bins[i]);
    for (unsigned i=0;i<NC_MW_SITE_COUNT;++i) {
        const nc_mw_metric *m=&r->metrics[i];
        fprintf(f,"matched_window_metric role=%s site=%u calls_armed=%" PRIu64 " samples=%" PRIu64
                " cpu_ns=%" PRIu64 " wall_ns=%" PRIu64 " failed=%" PRIu64 " zero=%" PRIu64
                " not_reached=%" PRIu64 " cross_edge=%" PRIu64 " bin_mask=%u usable=%u population=all_role_operations\n",
                name,i,m->calls,m->samples,m->cpu_ns,m->wall_ns,m->failed,m->zero_cpu,
                m->not_reached,m->cross_edge,(unsigned)m->bin_mask,(unsigned)m->usable);
        for (unsigned j=0;j<NC_MW_OUTCOME_COUNT;++j)
            fprintf(f,"matched_window_outcome role=%s site=%u outcome=%u calls_armed=%" PRIu64
                    " samples=%" PRIu64 " cpu_ns=%" PRIu64 " usable=%u population=all_role_operations\n",
                    name,i,j,m->outcomes[j],m->sample_outcomes[j],m->cpu_outcomes[j],(unsigned)m->outcome_usable[j]);
    }
    for (unsigned empty=0;empty<2;++empty) {
        uint64_t count=empty ? r->empty_samples : r->leaf_samples;
        const nc_mw_sample *samples=empty ? r->empty : r->samples;
        for (unsigned i=0;i<count;++i) {
            const nc_mw_sample *s=&samples[i];
            fprintf(f,"matched_window_sample role=%s empty=%u index=%u valid=%u site=%u outcome=%u bin=%u match=%u epoch=%u"
                    " wall_before_ns=%" PRIu64 " wall_after_ns=%" PRIu64 " cpu_ns=%" PRIu64 "\n",
                    name,empty,i,(unsigned)s->valid,(unsigned)s->site,(unsigned)s->outcome,(unsigned)s->bin,
                    (unsigned)s->tag.match,(unsigned)s->tag.epoch,
                    s->wall_before,s->wall_after,s->cpu_ns);
        }
    }
}
void nc_mw_report(FILE *f,const nc_mw_shared *s,const nc_mw_role *owner,const nc_mw_role *worker) {
    int saved=errno;
    /* Caller has completed both joins before inspecting role64 or calling here. */
    if (!f || !s || !owner || !worker || !s->initialized ||
        !owner->finished || !worker->finished || owner->id!=NC_MW_OWNER || worker->id!=NC_MW_WORKER ||
        owner->shared!=s || worker->shared!=s)goto done;
    fprintf(f,"matched_window schema=1 scope=native_internal10s published=%u anchor_ns=%" PRIu64
            " intended_start_ns=%" PRIu64 " intended_end_ns=%" PRIu64 " remote_ipv4=%u.%u.%u.%u"
            " local_ipv4=%u.%u.%u.%u server_port=%u client_port=%u token=",
            atomic_load_explicit(&s->published,memory_order_acquire),s->anchor_ns,s->start_ns,s->end_ns,
            s->config.remote[0],s->config.remote[1],s->config.remote[2],s->config.remote[3],
            s->config.local[0],s->config.local[1],s->config.local[2],s->config.local[3],
            (unsigned)s->config.server_port,(unsigned)s->client_port);
    for (unsigned i=0;i<16;++i)fprintf(f,"%02x",s->config.token[i]);
    fputs(" sample_cpu=unscaled_total syscall_system_cpu=unavailable counters=checkpoint_batches\n",f);
    report_role(f,"owner",owner);report_role(f,"worker",worker);
done:errno=saved;
}
#endif
