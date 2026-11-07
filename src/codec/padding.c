#include "nc/padding.h"

static void grow(nc_udp_window *w, uint16_t s4, size_t len, size_t overhead) {
    if (!w) return;
    size_t n;
    if (!nc_add_size(s4,overhead,&n) || !nc_add_size(n,len,&n) || n > NC_UDP_WINDOW_MAX)
        n = NC_UDP_WINDOW_MAX;
    if (w->bytes > NC_UDP_WINDOW_MAX) w->bytes = NC_UDP_WINDOW_MAX;
    if (w->bytes < n) w->bytes = (uint32_t)n;
}
void nc_window_tx(nc_udp_window *w, uint16_t s4, size_t ip_len) { grow(w,s4,ip_len,32); }
void nc_window_rx(nc_udp_window *w, uint16_t s4, size_t len) { grow(w,s4,len,16); }

static nc_status trailer(nc_crypto *c, bool enabled, nc_udp_window w, size_t base, size_t *extra) {
    if (!enabled || base >= w.bytes) return NC_OK;
    uint32_t n;
    nc_status status = nc_pick_range(c,(nc_range){0,w.bytes-(uint32_t)base-1},&n);
    if (status == NC_OK) *extra = n;
    return status;
}
nc_status nc_padding_size(nc_crypto *c, const nc_settings *s, nc_udp_window w, size_t ip_len, size_t *extra) {
    if (extra) *extra = 0;
    if (!extra || !c || !s || !s->mtu || w.bytes > NC_UDP_WINDOW_MAX ||
        s->cpa.lo > s->cpa.hi || s->cpa.hi > UINT16_MAX) return NC_INVALID;
    size_t overhead, maximum, base;
    if (!nc_add_size(s->s[3],32,&overhead) || !nc_add_size(overhead,s->mtu,&maximum) ||
        maximum > NC_UDP_WINDOW_MAX || ip_len > s->mtu ||
        !nc_add_size(overhead,ip_len,&base)) return NC_LIMIT;
    if (s->cpa.hi) {
        if (base > w.bytes) return NC_OK;
        uint32_t n;
        nc_status status = nc_pick_range(c,s->cpa,&n);
        if (status != NC_OK) return status;
        size_t space = w.bytes-base;
        *extra = n < space ? n : space;
        return NC_OK;
    }
    if (s->random_trailers) return trailer(c,true,w,base,extra);
    size_t aligned;
    if (!nc_add_size(ip_len,15,&aligned)) return NC_LIMIT;
    aligned &= ~(size_t)15;
    if (aligned > s->mtu) aligned = s->mtu;
    *extra = aligned-ip_len;
    return NC_OK;
}
nc_status nc_trailer_size(nc_crypto *c, bool enabled, nc_udp_window w, size_t base, size_t *extra) {
    if (extra) *extra = 0;
    if (!extra || !c || w.bytes > NC_UDP_WINDOW_MAX) return NC_INVALID;
    if (base > NC_UDP_WINDOW_MAX) return NC_LIMIT;
    return trailer(c,enabled,w,base,extra);
}
