#include "io.h"
#include <string.h>

static void increment(uint64_t *value) {
    if (*value!=UINT64_MAX) ++*value;
}
static uint16_t be16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0]<<8|p[1]);
}
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}
static bool after(uint32_t a,uint32_t b) {
    uint32_t distance=a-b;
    return distance!=0 && distance<UINT32_C(0x80000000);
}
void nc_tcp_diag_histogram(uint64_t histogram[NC_TCP_DIAG_BUCKETS],size_t count) {
    if (!histogram || !count) return;
    unsigned bucket=count==1 ? 0 : count==2 ? 1 : count<=4 ? 2 :
        count<=8 ? 3 : count<=16 ? 4 : 5;
    increment(&histogram[bucket]);
}
static bool tcp_diag_receive(nc_tcp_rx_diag *diag,const uint8_t *ip,size_t length,
        bool *old) {
    *old=false;
    if (!diag || !ip || length<20 || (ip[0]>>4)!=4 || ip[9]!=6 ||
        be16(ip+2)!=length || (be16(ip+6)&0x3fff)) return false;
    size_t ip_length=(size_t)(ip[0]&15)*4;
    if (ip_length<20 || ip_length>length || length-ip_length<20) return false;
    const uint8_t *tcp=ip+ip_length;
    size_t tcp_length=(size_t)(tcp[12]>>4)*4;
    if (tcp_length<20 || tcp_length>=length-ip_length) return false;
    uint32_t sequence=be32(tcp+4);
    uint32_t end=sequence+(uint32_t)(length-ip_length-tcp_length);
    uint8_t tuple[12];
    memcpy(tuple,ip+12,8);memcpy(tuple+8,tcp,4);
    nc_tcp_diag_flow *flow=NULL,*oldest=&diag->flows[0];
    for (unsigned i=0;i<NC_TCP_DIAG_FLOWS;++i) {
        nc_tcp_diag_flow *candidate=&diag->flows[i];
        if (candidate->used && !memcmp(candidate->tuple,tuple,sizeof tuple)) {
            flow=candidate;break;
        }
        if (!candidate->used || (oldest->used && candidate->age>oldest->age))
            oldest=candidate;
    }
    unsigned previous_age=flow ? flow->age : NC_TCP_DIAG_FLOWS;
    if (!flow) {
        flow=oldest;memcpy(flow->tuple,tuple,sizeof tuple);
        flow->used=true;flow->expected=end;increment(&diag->new_flow);
    } else {
        uint32_t expected=flow->expected;
        if (sequence==expected) increment(&diag->in_order);
        else if (after(sequence,expected)) increment(&diag->gap);
        else if (!after(end,expected)) { increment(&diag->old);*old=true; }
        else increment(&diag->overlap);
        if (after(end,expected)) flow->expected=end;
    }
    /* Small bounded ranks avoid an ever-growing timestamp and remain valid
     * after arbitrarily long runs, including repeated use of one flow. */
    for (unsigned i=0;i<NC_TCP_DIAG_FLOWS;++i) {
        nc_tcp_diag_flow *other=&diag->flows[i];
        if (other!=flow && other->used && other->age<previous_age &&
            other->age<NC_TCP_DIAG_FLOWS-1)
            ++other->age;
    }
    flow->age=0;
    return true;
}
bool nc_tcp_diag_receive(nc_tcp_rx_diag *diag,const uint8_t *ip,size_t length) {
    bool old;
    return tcp_diag_receive(diag,ip,length,&old);
}

void nc_wg_diag_service(nc_wg_rx_diag *diag,uint64_t now_us,bool time_valid) {
    if (!diag) return;
    if (diag->service==UINT64_MAX) {
        /* No stale service identifier may become equal after wrap. Earlier
         * overtakers are then unknown, just as after ordinary eviction. */
        diag->next=diag->count=0;
        if (diag->started) {diag->evicted=true;diag->evicted_max=diag->max_seen;}
        diag->service=0;
    }
    ++diag->service;diag->now_us=now_us;diag->time_valid=time_valid;
}
static void wg_late(nc_wg_rx_diag *diag,uint64_t counter,bool tcp,bool old) {
    increment(&diag->late);
    uint64_t distance=diag->max_seen-counter;
    unsigned dist=distance==1 ? 0 : distance==2 ? 1 : distance<=4 ? 2 :
        distance<=8 ? 3 : distance<=16 ? 4 : 5;
    increment(&diag->dist[dist]);
    unsigned delay=NC_WG_DIAG_DELAY_BUCKETS-1;
    /* An overtaker already evicted was earlier than every retained entry.
     * Do not silently substitute a more recent timestamp for that arrival. */
    if (!diag->evicted || diag->evicted_max<=counter) {
        unsigned first=(diag->next+NC_WG_DIAG_RING-diag->count)%NC_WG_DIAG_RING;
        for (unsigned i=0;i<diag->count;++i) {
            const nc_wg_diag_arrival *entry=&diag->ring[(first+i)%NC_WG_DIAG_RING];
            if (entry->counter<=counter) continue;
            if (entry->service==diag->service) increment(&diag->same);
            if (diag->time_valid && entry->time_valid && diag->now_us>=entry->arrival_us) {
                uint64_t us=diag->now_us-entry->arrival_us;
                delay=us<50 ? 0 : us<200 ? 1 : us<500 ? 2 :
                    us<1000 ? 3 : us<2000 ? 4 : 5;
            }
            break;
        }
    }
    increment(&diag->delay[delay]);
    if (tcp) {
        increment(&diag->late_tcp);
        if (old) increment(&diag->late_tcp_old);
    }
}
bool nc_wg_diag_receive(nc_wg_rx_diag *diag,const nc_rx_result *result,
        const uint8_t *ip,size_t length,nc_tcp_rx_diag *tcp) {
    if (!diag || !result || !result->transport) return false;
    bool old;
    bool data=tcp_diag_receive(tcp,ip,length,&old);
    if (!length) increment(&diag->keepalive);
    if (!diag->started || diag->epoch!=result->epoch) {
        if (diag->started) increment(&diag->epochs);
        diag->started=true;diag->epoch=result->epoch;diag->max_seen=result->counter;
        diag->next=diag->count=0;diag->evicted=false;diag->evicted_max=0;
    } else if (result->counter>diag->max_seen) {
        /* Difference avoids overflow at UINT64_MAX. */
        increment(result->counter-diag->max_seen==1 ? &diag->in_order : &diag->ahead);
        diag->max_seen=result->counter;
    } else if (result->counter<diag->max_seen) {
        wg_late(diag,result->counter,data,old);
    }
    nc_wg_diag_arrival *entry=&diag->ring[diag->next];
    if (diag->count==NC_WG_DIAG_RING) {
        if (!diag->evicted || entry->counter>diag->evicted_max)
            diag->evicted_max=entry->counter;
        diag->evicted=true;
    } else ++diag->count;
    *entry=(nc_wg_diag_arrival){result->counter,diag->now_us,diag->service,diag->time_valid};
    diag->next=(diag->next+1)%NC_WG_DIAG_RING;
    return data;
}
