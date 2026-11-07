#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "pipeline_profile.h"
#ifdef NC_PIPELINE_PROFILE
#include <errno.h>
#include <inttypes.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static void add(nc_pipeline_profile *p,uint64_t *value,uint64_t amount) {
    if (amount>UINT64_MAX-*value) {*value=UINT64_MAX;p->saturated=true;}
    else *value+=amount;
}
static bool timeval_ns(const struct timeval *v,uint64_t *out) {
    if (v->tv_sec<0 || v->tv_usec<0 || v->tv_usec>=1000000 ||
        (uint64_t)v->tv_sec>(UINT64_MAX-(uint64_t)v->tv_usec*1000)/1000000000) return false;
    *out=(uint64_t)v->tv_sec*1000000000+(uint64_t)v->tv_usec*1000;return true;
}
static bool wall(nc_pipeline_profile *p,uint64_t *out) {
    struct timespec v;
    if (clock_gettime(CLOCK_MONOTONIC,&v)<0) {add(p,&p->probe_failures,1);return false;}
    if (v.tv_sec<0 || v.tv_nsec<0 || v.tv_nsec>=1000000000L ||
        (uint64_t)v.tv_sec>(UINT64_MAX-(uint64_t)v.tv_nsec)/1000000000) {add(p,&p->invalid,1);return false;}
    *out=(uint64_t)v.tv_sec*1000000000+(uint64_t)v.tv_nsec;return true;
}
static nc_pipeline_stamp snapshot(nc_pipeline_profile *p,bool end) {
    nc_pipeline_stamp s={0};struct rusage r;
    if (end) s.wall_ok=wall(p,&s.wall);
    if (getrusage(RUSAGE_THREAD,&r)<0) add(p,&p->probe_failures,1);
    else if (timeval_ns(&r.ru_utime,&s.user) && timeval_ns(&r.ru_stime,&s.system)) s.cpu_ok=true;
    else add(p,&p->invalid,1);
    if (!end) s.wall_ok=wall(p,&s.wall);
    return s;
}
#if !NC_PIPELINE_PROFILE_COLD_ONLY
static _Thread_local nc_pipeline_profile *bound_profile;
nc_pipeline_profile *nc_pipeline_bind(nc_pipeline_profile *p) {
    nc_pipeline_profile *previous=bound_profile;bound_profile=p;return previous;
}
nc_pipeline_profile *nc_pipeline_current(void) { return bound_profile; }
static bool selected(bool *seen,uint16_t *until) {
    if (!*seen) {*seen=true;*until=NC_PIPELINE_STRIDE;return true;}
    if (--*until) return false;
    *until=NC_PIPELINE_STRIDE;return true;
}
#endif
void nc_pipeline_begin(nc_pipeline_profile *p) {
    int saved=errno;
    if (p) {memset(p,0,sizeof *p);p->begun=true;p->begin=snapshot(p,false);}
    errno=saved;
}
#if !NC_PIPELINE_PROFILE_COLD_ONLY
nc_pipeline_token nc_pipeline_enter(nc_pipeline_profile *p,nc_pipeline_site site) {
    int saved=errno;nc_pipeline_token t={0};
    if (!p || !p->begun || p->finished) goto done;
    if ((unsigned)site>=NC_PIPELINE_STAGE_COUNT || p->active_serial || p->serial==UINT64_MAX) {add(p,&p->invalid,1);goto done;}
    t.owner=p;t.serial=++p->serial;t.site=site;p->active_serial=t.serial;
    add(p,&p->stages[site].calls,1);
    t.first=!p->seen[site];t.selected=selected(&p->seen[site],&p->until[site]);
    if (t.selected) t.before=snapshot(p,false);
done:errno=saved;return t;
}
static void record(nc_pipeline_profile *p,nc_pipeline_metric *m,nc_pipeline_stamp a,nc_pipeline_stamp b) {
    add(p,&m->samples,1);
    if (!a.wall_ok || !b.wall_ok || !a.cpu_ok || !b.cpu_ok) {add(p,&m->failed,1);return;}
    if (b.wall<a.wall || b.user<a.user || b.system<a.system) {add(p,&p->invalid,1);add(p,&m->failed,1);return;}
    uint64_t w=b.wall-a.wall,u=b.user-a.user,s=b.system-a.system;
    if (s>UINT64_MAX-u) {add(p,&p->invalid,1);add(p,&m->failed,1);return;}
    add(p,&m->wall_ns,w);add(p,&m->user_ns,u);add(p,&m->system_ns,s);add(p,&m->cpu_ns,u+s);
    if (!u && !s) add(p,&m->zero_cpu,1);
    if (w>m->max_wall_ns) m->max_wall_ns=w;
    if (u+s>m->max_cpu_ns) m->max_cpu_ns=u+s;
}
void nc_pipeline_leave(nc_pipeline_profile *p,nc_pipeline_token t) {
    int saved=errno;
    if (p && p->begun && !p->finished) {
        if (t.owner!=p || !t.serial || t.serial!=p->active_serial || (unsigned)t.site>=NC_PIPELINE_STAGE_COUNT) add(p,&p->invalid,1);
        else {
            if (t.selected) {
                nc_pipeline_metric *m=t.first ? &p->first[t.site] : &p->stages[t.site];
                if (t.first) m->calls=1;
                record(p,m,t.before,snapshot(p,true));
            }
            p->active_serial=0;
        }
    }
    errno=saved;
}
#endif
void nc_pipeline_finish(nc_pipeline_profile *p) {
    int saved=errno;
    if (p && p->begun && !p->finished) {
        if (p->active_serial) {add(p,&p->invalid,1);p->active_serial=0;}
        p->end=snapshot(p,true);p->finished=true;
    }
    errno=saved;
}
#if !NC_PIPELINE_PROFILE_COLD_ONLY
void nc_pipeline_count(nc_pipeline_profile *p,nc_pipeline_counter counter,uint64_t amount) {
    int saved=errno;
    if (p && (unsigned)counter<NC_PIPELINE_COUNTER_COUNT) add(p,&p->counters[counter],amount);
    errno=saved;
}
void nc_pipeline_queue_publish(nc_pipeline_profile *p,nc_pipeline_queue_stamp *s) {
    int saved=errno;
    if (p && s) {*s=(nc_pipeline_queue_stamp){0};s->first=!p->queue_seen;s->selected=selected(&p->queue_seen,&p->queue_until);if (s->selected) s->valid=wall(p,&s->wall);}
    errno=saved;
}
void nc_pipeline_queue_first_write(nc_pipeline_profile *p,nc_pipeline_queue_stamp *s) {
    int saved=errno;
    if (p && s) {
        add(p,&p->queue.calls,1);
        if (s->selected) {
            nc_pipeline_metric *m=s->first ? &p->queue_first : &p->queue;
            if (s->first) m->calls=1;
            uint64_t end=0;bool ok=wall(p,&end);add(p,&m->samples,1);
            if (!s->valid || !ok) add(p,&m->failed,1);
            else if (end<s->wall) {add(p,&m->failed,1);add(p,&p->invalid,1);}
            else {uint64_t delta=end-s->wall;add(p,&m->wall_ns,delta);if (delta>m->max_wall_ns) m->max_wall_ns=delta;}
        }
        *s=(nc_pipeline_queue_stamp){0};
    }
    errno=saved;
}
#endif
void nc_pipeline_report(FILE *f,const char *role,const nc_pipeline_profile *p) {
    int saved=errno;
#if NC_PIPELINE_PROFILE_COLD_ONLY
    if (f && role && p && (!strcmp(role,"owner") || !strcmp(role,"worker"))) {
        bool wall_ok=p->begun && p->finished && p->begin.wall_ok && p->end.wall_ok && p->end.wall>=p->begin.wall;
        uint64_t w=wall_ok ? p->end.wall-p->begin.wall : 0,u=0,s=0;
        bool cpu_ok=wall_ok && w>0 && p->begin.cpu_ok && p->end.cpu_ok &&
            p->end.user>=p->begin.user && p->end.system>=p->begin.system &&
            !p->probe_failures && !p->invalid && !p->saturated;
        if (cpu_ok) {
            u=p->end.user-p->begin.user;s=p->end.system-p->begin.system;
            if (s>UINT64_MAX-u) cpu_ok=false;
            else {
                uint64_t cpu=u+s;
                /* Compare excess rather than overflowing wall+allowance. */
                if (cpu>w && cpu-w>UINT64_C(50000000)) cpu_ok=false;
            }
        }
        fprintf(f,"pipeline_cold_cpu schema=1 role=%s scope=thread_lifetime finished=%u wall_ok=%u cpu_ok=%u begin_ns=%" PRIu64 " end_ns=%" PRIu64 " wall_ns=%" PRIu64 " user_ns=%" PRIu64 " system_ns=%" PRIu64 " probe_failures=%" PRIu64 " invalid=%" PRIu64 " saturated=%u\n",
            role,(unsigned)p->finished,(unsigned)wall_ok,(unsigned)cpu_ok,
            p->begin.wall_ok?p->begin.wall:0,p->end.wall_ok?p->end.wall:0,w,
            cpu_ok?u:0,cpu_ok?s:0,p->probe_failures,p->invalid,(unsigned)p->saturated);
    }
#else
    if (f && role && p) {
        bool wall_ok=p->begun && p->finished && p->begin.wall_ok && p->end.wall_ok && p->end.wall>=p->begin.wall;
        bool cpu_ok=p->begun && p->finished && p->begin.cpu_ok && p->end.cpu_ok && p->end.user>=p->begin.user && p->end.system>=p->begin.system;
        fprintf(f,"pipeline_profile role=%s scope=lifetime stride=257 finished=%u wall_ok=%u cpu_ok=%u wall_ns=%" PRIu64 " user_ns=%" PRIu64 " system_ns=%" PRIu64 " probe_failures=%" PRIu64 " invalid=%" PRIu64 " saturated=%u\n",
            role,(unsigned)p->finished,(unsigned)wall_ok,(unsigned)cpu_ok,wall_ok?p->end.wall-p->begin.wall:0,cpu_ok?p->end.user-p->begin.user:0,cpu_ok?p->end.system-p->begin.system:0,p->probe_failures,p->invalid,(unsigned)p->saturated);
        static const char *names[]={"poll","receive","engine","tun_read","tun_write","send","enqueue","worker_write","wait_idle","wait_writable","transport_encrypt","transport_decrypt","engine_decode","engine_encode","ip_validate","sender_send","queue_first_write"};
        for (unsigned i=0;i<=NC_PIPELINE_STAGE_COUNT;++i) for (unsigned first=0;first<2;++first) {
            const nc_pipeline_metric *m=i==NC_PIPELINE_STAGE_COUNT ? (first ? &p->queue_first : &p->queue) : (first ? &p->first[i] : &p->stages[i]);
            fprintf(f,"pipeline_profile role=%s stage=%s scope=%s cpu_measured=%u calls=%" PRIu64 " samples=%" PRIu64 " failed=%" PRIu64 " zero_cpu=%" PRIu64 " wall_ns=%" PRIu64 " max_wall_ns=%" PRIu64 " user_ns=%" PRIu64 " system_ns=%" PRIu64 " cpu_ns=%" PRIu64 " max_cpu_ns=%" PRIu64 "\n",
                role,names[i],first ? "first" : "steady",(unsigned)(i!=NC_PIPELINE_STAGE_COUNT),m->calls,m->samples,m->failed,m->zero_cpu,m->wall_ns,m->max_wall_ns,m->user_ns,m->system_ns,m->cpu_ns,m->max_cpu_ns);
        }
        fprintf(f,"pipeline_profile role=%s enqueued_bytes=%" PRIu64 " kick_calls=%" PRIu64 " kick_writes=%" PRIu64 " capacity_ready_writes=%" PRIu64 " ack_calls=%" PRIu64 "\n",role,p->counters[0],p->counters[1],p->counters[2],p->counters[3],p->counters[4]);
        fprintf(f,"pipeline_profile role=%s udp_rx_packets=%" PRIu64 " tun_read_packets=%" PRIu64 " udp_sent_packets=%" PRIu64 " tun_written_packets=%" PRIu64 " enqueued_packets=%" PRIu64 "\n",role,p->counters[NC_PIPELINE_UDP_RX_PACKETS],p->counters[NC_PIPELINE_TUN_READ_PACKETS],p->counters[NC_PIPELINE_UDP_SENT_PACKETS],p->counters[NC_PIPELINE_TUN_WRITTEN_PACKETS],p->counters[NC_PIPELINE_ENQUEUED_PACKETS]);
    }
#endif
    errno=saved;
}
#endif
