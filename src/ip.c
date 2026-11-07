#include "nc/ip.h"

static size_t be16(const uint8_t *p) { return (size_t)p[0]*256+p[1]; }

bool nc_ip_is_ipv4_udp(nc_span ip) {
    return ip.data && ip.len>=20 && (ip.data[0]>>4)==4 && ip.data[9]==17;
}

static bool cidrs_valid(const nc_cidr *cidrs, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if ((cidrs[i].family != 4 && cidrs[i].family != 6) ||
            cidrs[i].prefix > (cidrs[i].family == 4 ? 32 : 128)) return false;
    }
    return true;
}
static bool settings_valid(const nc_settings *s) {
    return s && s->mtu && s->address_count <= 8 && s->allowed_count <= 64 &&
        (uint32_t)s->s[3]+32+s->mtu <= 65507 &&
        cidrs_valid(s->addresses,s->address_count) && cidrs_valid(s->allowed,s->allowed_count);
}
static bool in_cidrs(const uint8_t *ip, unsigned family, const nc_cidr *cidrs, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const nc_cidr *c = &cidrs[i];
        if (c->family != family) continue;
        unsigned bytes = c->prefix/8, bits = c->prefix%8, j = 0;
        while (j < bytes && ip[j] == c->addr[j]) ++j;
        if (j != bytes) continue;
        if (!bits || !((ip[bytes]^c->addr[bytes]) & (0xffu << (8-bits)))) return true;
    }
    return false;
}

/* Only walk explicit extension lengths; fragmented upper layers and ESP stay
 * opaque. Every iteration advances at least 8 bytes within the IP total length. */
static bool extensions_valid(const uint8_t *p, size_t total) {
    uint8_t next = p[6]; size_t at = 40;
    while (next == 0 || next == 43 || next == 60 || next == 44 || next == 51) {
        if (total-at < 8) return false;
        size_t n = next == 44 ? 8 : next == 51 ? ((size_t)p[at+1]+2)*4 : ((size_t)p[at+1]+1)*8;
        if (n > total-at || (next == 51 && n < 12)) return false;
        if (next == 0 || next == 60) {
            size_t opt = at+2, end = at+n;
            while (opt < end) {
                uint8_t type = p[opt++];
                if (!type) continue; /* Pad1. */
                if (type == 0xc2 || opt == end) return false; /* Jumbo unsupported. */
                size_t bytes = p[opt++];
                if (bytes > end-opt) return false;
                opt += bytes;
            }
        }
        if (next == 44 && (be16(p+at+2) & 0xfff8)) return true;
        next = p[at]; at += n;
    }
    return true;
}

nc_status nc_ip_validate(nc_span packet, const nc_settings *s, bool outbound, size_t *ip_len) {
    if (ip_len) *ip_len = 0;
    if (!ip_len || !settings_valid(s) || (!packet.data && packet.len)) return NC_INVALID;
    if (!packet.len || packet.len > 65507u-s->s[3]-32u) return NC_DROP;
    const uint8_t *p = packet.data, *src, *dst; unsigned family = p[0]>>4; size_t total;
    if (family == 4) {
        if (packet.len < 20) return NC_DROP;
        size_t ihl = (p[0]&15u)*4u; total = be16(p+2);
        if (ihl < 20 || ihl > total || total > packet.len) return NC_DROP;
        src = p+12; dst = p+16;
    } else if (family == 6) {
        if (packet.len < 40) return NC_DROP;
        total = 40+be16(p+4);
        if (total > packet.len || !extensions_valid(p,total)) return NC_DROP;
        src = p+8; dst = p+24;
    } else return NC_DROP;
    if (total > s->mtu || !in_cidrs(outbound ? dst : src,family,s->allowed,s->allowed_count) ||
        !in_cidrs(outbound ? src : dst,family,s->addresses,s->address_count)) return NC_DROP;
    *ip_len = total;
    return NC_OK;
}
nc_status nc_ip_unpad(nc_span padded, const nc_settings *s, size_t *ip_len, bool *keepalive) {
    if (ip_len) *ip_len = 0;
    if (keepalive) *keepalive = false;
    if (!ip_len || !keepalive || !settings_valid(s) || (!padded.data && padded.len)) return NC_INVALID;
    if (padded.len > 65507u-s->s[3]-32u) return NC_DROP;
    if (!padded.len || !padded.data[0]) {
        for (size_t i = 0; i < padded.len; ++i) if (padded.data[i]) return NC_DROP;
        *keepalive = true;
        return NC_OK;
    }
    return nc_ip_validate(padded,s,false,ip_len);
}
