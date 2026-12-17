#include "nc/ip.h"

static size_t be16(const uint8_t *p) { return (size_t)p[0]*256+p[1]; }

bool nc_ip_is_ipv4_udp(nc_span ip) {
    return ip.data && ip.len>=20 && (ip.data[0]>>4)==4 && ip.data[9]==17;
}

bool nc_ip_is_tcp(nc_span ip) {
    if (!ip.data || !ip.len) return false;
    const uint8_t *p=ip.data;
    if ((p[0]>>4)==4) return ip.len>=20 && p[9]==6;
    if ((p[0]>>4)!=6 || ip.len<40) return false;
    uint8_t next=p[6];size_t at=40;
    while (next==0 || next==43 || next==60 || next==44 || next==51) {
        if (ip.len-at<8) return false;
        size_t n=next==44 ? 8 : next==51 ? ((size_t)p[at+1]+2)*4 : ((size_t)p[at+1]+1)*8;
        if (n>ip.len-at || (next==51 && n<12)) return false;
        /* A later fragment names its next header, but its payload does not
         * begin with that header. Never walk into those opaque bytes. */
        if (next==44 && (be16(p+at+2)&0xfff8)) return p[at]==6;
        next=p[at];at+=n;
    }
    return next==6;
}

bool nc_ip_tcp_has_payload(nc_span ip) {
    if (!ip.data || !ip.len) return false;
    const uint8_t *p=ip.data;
    size_t at,total;
    if ((p[0]>>4)==4) {
        if (ip.len<20 || p[9]!=6) return false;
        at=(p[0]&15u)*4u;total=be16(p+2);
        /* Later fragments do not start with TCP; a first fragment with MF
         * cannot establish the complete segment's payload length either. */
        if (total!=ip.len || at<20 || at>total || (be16(p+6)&0x3fff)) return false;
    } else if ((p[0]>>4)==6) {
        if (ip.len<40) return false;
        total=40+be16(p+4);at=40;
        if (total!=ip.len) return false;
        uint8_t next=p[6];
        while (next==0 || next==43 || next==60 || next==44 || next==51) {
            if (total-at<8) return false;
            size_t n=next==44 ? 8 : next==51 ? ((size_t)p[at+1]+2)*4 : ((size_t)p[at+1]+1)*8;
            if (n>total-at || (next==51 && n<12)) return false;
            /* Only an atomic fragment contains an entire TCP segment. */
            if (next==44 && (be16(p+at+2)&0xfff9)) return false;
            next=p[at];at+=n;
        }
        if (next!=6) return false;
    } else return false;
    if (total-at<20) return false;
    size_t tcp=(p[at+12]>>4)*4u;
    return tcp>=20 && tcp<total-at;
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
    if (family == 4) {
        uint32_t v = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
                     ((uint32_t)ip[2] << 8) | ip[3];
        for (size_t i = 0; i < count; ++i) {
            const nc_cidr *c = &cidrs[i];
            if (c->family != 4) continue;
            if (c->prefix == 0) return true;
            uint32_t a = ((uint32_t)c->addr[0] << 24) | ((uint32_t)c->addr[1] << 16) |
                         ((uint32_t)c->addr[2] << 8) | c->addr[3];
            uint32_t mask = ~UINT32_C(0) << (32u - c->prefix);
            if (((v ^ a) & mask) == 0) return true;
        }
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        const nc_cidr *c = &cidrs[i];
        if (c->family != family) continue;
        unsigned bytes = c->prefix >> 3, bits = c->prefix & 7u, j = 0;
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

static nc_status ip_validate_inner(nc_span packet, const nc_settings *s, bool outbound, size_t *ip_len) {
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
nc_status nc_ip_validate(nc_span packet, const nc_settings *s, bool outbound, size_t *ip_len) {
    if (ip_len) *ip_len = 0;
    if (!ip_len || !settings_valid(s) || (!packet.data && packet.len)) return NC_INVALID;
    return ip_validate_inner(packet,s,outbound,ip_len);
}
nc_status nc_ip_validate_trusted(nc_span packet, const nc_settings *s, bool outbound, size_t *ip_len) {
    if (ip_len) *ip_len = 0;
    if (!ip_len || !s || (!packet.data && packet.len)) return NC_INVALID;
    return ip_validate_inner(packet,s,outbound,ip_len);
}
static nc_status ip_unpad_inner(nc_span padded, const nc_settings *s, size_t *ip_len, bool *keepalive) {
    if (padded.len > 65507u-s->s[3]-32u) return NC_DROP;
    if (!padded.len || !padded.data[0]) {
        for (size_t i = 0; i < padded.len; ++i) if (padded.data[i]) return NC_DROP;
        *keepalive = true;
        return NC_OK;
    }
    return ip_validate_inner(padded,s,false,ip_len);
}
nc_status nc_ip_unpad(nc_span padded, const nc_settings *s, size_t *ip_len, bool *keepalive) {
    if (ip_len) *ip_len = 0;
    if (keepalive) *keepalive = false;
    if (!ip_len || !keepalive || !settings_valid(s) || (!padded.data && padded.len)) return NC_INVALID;
    return ip_unpad_inner(padded,s,ip_len,keepalive);
}
nc_status nc_ip_unpad_trusted(nc_span padded, const nc_settings *s, size_t *ip_len, bool *keepalive) {
    if (ip_len) *ip_len = 0;
    if (keepalive) *keepalive = false;
    if (!ip_len || !keepalive || !s || (!padded.data && padded.len)) return NC_INVALID;
    return ip_unpad_inner(padded,s,ip_len,keepalive);
}
