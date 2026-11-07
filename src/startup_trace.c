#define _POSIX_C_SOURCE 200809L
#include "startup_trace.h"
#ifdef NC_STARTUP_TRACE
#include <errno.h>
#include <inttypes.h>
#include <string.h>
#include <time.h>
static unsigned be16(const uint8_t *p){return (unsigned)p[0]*256u+p[1];}
bool nc_startup_classify(nc_span ip,nc_startup_identity *out) {
    if(!ip.data || !out || ip.len<28 || ip.len>65535)return false;
    const uint8_t *p=ip.data;size_t ihl=(size_t)(p[0]&15u)*4u;
    if(p[0]>>4!=4 || ihl<20 || ihl>ip.len || ip.len-ihl<8 || be16(p+2)!=ip.len ||
       (be16(p+6)&0xbfffu) || p[9]!=1)return false;
    const uint8_t *icmp=p+ihl;
    if((icmp[0]!=0 && icmp[0]!=8) || icmp[1]!=0)return false;
    *out=(nc_startup_identity){(uint32_t)ip.len,(uint16_t)be16(icmp+4),(uint16_t)be16(icmp+6),icmp[0]};return true;
}
static void probe_error(nc_startup_trace *t){if(t->probe_errors<UINT32_MAX)++t->probe_errors;}
static bool now(nc_startup_trace *t,uint64_t *ns) {
    struct timespec v;
    if(clock_gettime(CLOCK_MONOTONIC,&v)<0 || v.tv_sec<0 || v.tv_nsec<0 || v.tv_nsec>=1000000000L ||
       (uint64_t)v.tv_sec>(UINT64_MAX-(uint64_t)v.tv_nsec)/1000000000){probe_error(t);return false;}
    *ns=(uint64_t)v.tv_sec*1000000000+(uint64_t)v.tv_nsec;return true;
}
void nc_startup_trace_begin(nc_startup_trace *t) {
    int saved=errno;
    if(t){memset(t,0,sizeof *t);t->begun=now(t,&t->begin_ns);t->last_ns=t->begin_ns;}
    errno=saved;
}
static void append(nc_startup_trace *t,nc_startup_stage stage,const nc_startup_identity *ip,int status,size_t queued) {
    if(!t || !t->begun || t->finished || t->expired)return;
    uint64_t ns;
    if(!now(t,&ns))return;
    if(ns<t->last_ns){probe_error(t);return;}
    t->last_ns=ns;
    if(ns-t->begin_ns>=UINT64_C(60000000000)){t->expired=true;return;}
    if(t->count==128){t->overflow=true;return;}
    nc_startup_trace_row row={.mono_ns=ns,.status=status,.queued=queued>UINT32_MAX ? UINT32_MAX : (uint32_t)queued,.stage=(uint8_t)stage};
    if(ip){row.len=ip->len;row.id=ip->id;row.seq=ip->seq;row.type=ip->type;}
    t->rows[t->count++]=row;
}
void nc_startup_trace_event(nc_startup_trace *t,nc_startup_stage stage,int status,size_t queued) {
    int saved=errno;append(t,stage,NULL,status,queued);errno=saved;
}
void nc_startup_trace_packet(nc_startup_trace *t,nc_startup_stage stage,nc_span ip,int status,size_t queued) {
    int saved=errno;nc_startup_identity id;
    if(nc_startup_classify(ip,&id))append(t,stage,&id,status,queued);
    errno=saved;
}
bool nc_startup_trace_finish(nc_startup_trace *t,bool joined) {
    int saved=errno;bool ok=t && joined;
    if(ok)t->finished=true;
    errno=saved;return ok;
}
bool nc_startup_trace_report(FILE *f,const nc_startup_trace *t) {
    int saved=errno;bool ok=false;
    if(!f || !t || !t->finished)goto done;
    if(fprintf(f,"NC31_STARTUP_V1 count=%" PRIu32 " begun=%u expired=%u overflow=%u probe_errors=%" PRIu32 " begin_ns=%" PRIu64 "\n",
        t->count,(unsigned)t->begun,(unsigned)t->expired,(unsigned)t->overflow,t->probe_errors,t->begin_ns)<0)goto done;
    for(uint32_t i=0;i<t->count;++i){const nc_startup_trace_row *r=&t->rows[i];
        if(fprintf(f,"startup_event index=%" PRIu32 " ns=%" PRIu64 " stage=%u status=%" PRId32 " queued=%" PRIu32 " len=%" PRIu32 " type=%u id=%u seq=%u\n",
            i,r->mono_ns,(unsigned)r->stage,r->status,r->queued,r->len,(unsigned)r->type,(unsigned)r->id,(unsigned)r->seq)<0)goto done;
    }
    ok=fprintf(f,"NC31_STARTUP_END_V1 count=%" PRIu32 "\n",t->count)>=0 && !ferror(f);
done:errno=saved;return ok;
}
#endif
