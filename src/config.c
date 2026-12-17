#include "nc/config.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#ifdef NC_TESTING
#include "support.h"
#define malloc nc_test_parser_malloc
#define calloc nc_test_parser_calloc
#define free nc_test_parser_free
#endif

struct nc_config { nc_settings settings; };

static bool equal(nc_span s, const char *literal) {
    size_t n = strlen(literal);
    return s.len == n && !memcmp(s.data,literal,n);
}

static bool space(uint8_t b) { return b == ' ' || b == '\t' || b == '\r'; }
static nc_span trim(nc_span s) {
    while (s.len && space(s.data[0])) { ++s.data; --s.len; }
    while (s.len && space(s.data[s.len-1])) --s.len;
    return s;
}

static bool decimal(nc_span s, uint32_t max, uint32_t *out) {
    if (!s.len || !s.data) return false;
    uint32_t n = 0;
    for (size_t i = 0; i < s.len; ++i) {
        if (s.data[i] < '0' || s.data[i] > '9') return false;
        uint32_t d = s.data[i] - '0';
        if (n > max / 10 || (n == max / 10 && d > max % 10)) return false;
        n = n * 10 + d;
    }
    *out = n;
    return true;
}

nc_status nc_range_parse(nc_span text, uint32_t max, nc_range *out) {
    if (!out || !text.data || !text.len) return NC_INVALID;
    const uint8_t *dash = memchr(text.data,'-',text.len);
    nc_range r;
    nc_span lo = text;
    if (dash) lo.len = (size_t)(dash-text.data);
    if (!decimal(lo,max,&r.lo)) return NC_INVALID;
    r.hi = r.lo;
    if (dash && !decimal((nc_span){dash+1,text.len-lo.len-1},max,&r.hi)) return NC_INVALID;
    if (r.lo > r.hi) return NC_INVALID;
    *out = r;
    return NC_OK;
}

nc_status nc_pick_range(nc_crypto *c, nc_range r, uint32_t *out) {
    if (!out || r.lo > r.hi) return NC_INVALID;
    if (r.lo == r.hi) { *out = r.lo; return NC_OK; }
    if (!c) return NC_INVALID;
    const uint64_t domain = UINT64_C(1) << 32;
    uint64_t width = (uint64_t)r.hi-r.lo+1, limit = domain-domain%width;
    for (;;) {
        uint8_t bytes[4];
        nc_status status = nc_random(c,bytes,sizeof bytes,false);
        uint32_t n = status == NC_OK ? nc_load_le32(bytes) : 0;
        nc_wipe(bytes,sizeof bytes);
        if (status != NC_OK) return status;
        if (n < limit) { *out = r.lo + (uint32_t)(n%width); return NC_OK; }
    }
}

enum { INTERFACE = 1, PEER = 2 };
enum { KEY, LIST, U16, U32, RANGE, BOOLEAN, CPS, ENDPOINT, META };
enum {
    F_SK,F_ADDRESS,F_PORT,F_MTU,F_DNS,F_JC,F_JMIN,F_JMAX,
    F_S1,F_S2,F_S3,F_S4,F_H1,F_H2,F_H3,F_H4,F_HP,F_CPA,
    F_REKEY_AFTER,F_REKEY_TIMEOUT,F_REJECT_AFTER,F_KEEPALIVE_TIMEOUT,F_MAX_ATTEMPTS,
    F_RANDOM,F_COOKIES,F_I1,F_I2,F_I3,F_I4,F_I5,
    F_PK,F_PSK,F_ALLOWED,F_ENDPOINT,F_KEEPALIVE,F_COUNT
};
typedef struct { const char *name; unsigned section, kind; size_t offset; uint32_t max; } field;
#define FIELD(name,section,kind,member,max) {name,section,kind,offsetof(nc_settings,member),max}
static const field fields[F_COUNT] = {
    FIELD("PrivateKey",INTERFACE,KEY,sk,0),
    FIELD("Address",INTERFACE,LIST,addresses,8),
    FIELD("ListenPort",INTERFACE,U16,listen_port,UINT16_MAX),
    FIELD("MTU",INTERFACE,U16,mtu,UINT16_MAX),
    FIELD("DNS",INTERFACE,META,mtu,0),
    FIELD("Jc",INTERFACE,U32,jc,UINT32_MAX),
    FIELD("Jmin",INTERFACE,U32,jmin,65507),
    FIELD("Jmax",INTERFACE,U32,jmax,65507),
    FIELD("S1",INTERFACE,U16,s[0],UINT16_MAX),
    FIELD("S2",INTERFACE,U16,s[1],UINT16_MAX),
    FIELD("S3",INTERFACE,U16,s[2],UINT16_MAX),
    FIELD("S4",INTERFACE,U16,s[3],UINT16_MAX),
    FIELD("H1",INTERFACE,RANGE,h[0],UINT32_MAX),
    FIELD("H2",INTERFACE,RANGE,h[1],UINT32_MAX),
    FIELD("H3",INTERFACE,RANGE,h[2],UINT32_MAX),
    FIELD("H4",INTERFACE,RANGE,h[3],UINT32_MAX),
    FIELD("HeaderProtectionKey",INTERFACE,KEY,hp_key,0),
    FIELD("ContentPaddingAddition",INTERFACE,RANGE,cpa,UINT16_MAX),
    FIELD("RekeyAfterTime",INTERFACE,RANGE,timers[NC_REKEY_AFTER],UINT16_MAX),
    FIELD("RekeyTimeout",INTERFACE,RANGE,timers[NC_REKEY_TIMEOUT],UINT16_MAX),
    FIELD("RejectAfterTime",INTERFACE,RANGE,timers[NC_REJECT_AFTER],UINT16_MAX),
    FIELD("KeepaliveTimeout",INTERFACE,RANGE,timers[NC_KEEPALIVE_TIMEOUT],UINT16_MAX),
    FIELD("MaxHandshakeAttempts",INTERFACE,RANGE,timers[NC_MAX_ATTEMPTS],UINT16_MAX),
    FIELD("RandomTrailers",INTERFACE,BOOLEAN,random_trailers,0),
    FIELD("DisableCookies",INTERFACE,BOOLEAN,disable_cookies,0),
    FIELD("I1",INTERFACE,CPS,cps[0],0), FIELD("I2",INTERFACE,CPS,cps[1],0),
    FIELD("I3",INTERFACE,CPS,cps[2],0), FIELD("I4",INTERFACE,CPS,cps[3],0),
    FIELD("I5",INTERFACE,CPS,cps[4],0),
    FIELD("PublicKey",PEER,KEY,server_pk,0),
    FIELD("PresharedKey",PEER,KEY,psk,0),
    FIELD("AllowedIPs",PEER,LIST,allowed,64),
    FIELD("Endpoint",PEER,ENDPOINT,endpoint,0),
    FIELD("PersistentKeepalive",PEER,U16,persistent_keepalive,UINT16_MAX),
};
#undef FIELD

static bool zero_key(const uint8_t key[32]) {
    uint8_t any = 0;
    for (size_t i = 0; i < 32; ++i) any |= key[i];
    return any == 0;
}
static int base64(uint8_t b) {
    if (b >= 'A' && b <= 'Z') return b-'A';
    if (b >= 'a' && b <= 'z') return b-'a'+26;
    if (b >= '0' && b <= '9') return b-'0'+52;
    if (b == '+') return 62;
    if (b == '/') return 63;
    return -1;
}
static bool key32(nc_span s, uint8_t out[32]) {
    if (s.len != 44 || s.data[43] != '=') return false;
    uint32_t acc = 0; unsigned bits = 0; size_t written = 0; bool valid = true;
    for (size_t i = 0; i < 43; ++i) {
        int d = base64(s.data[i]);
        if (d < 0) { valid = false; break; }
        acc = (acc << 6) | (unsigned)d; bits += 6;
        if (bits >= 8) { bits -= 8; out[written++] = (uint8_t)(acc >> bits); }
    }
    valid = valid && written == 32 && (acc & 3) == 0;
    nc_wipe(&acc,sizeof acc);
    return valid;
}

static bool ip(nc_span s, int family, uint8_t *out) {
    char text[INET6_ADDRSTRLEN];
    if (!s.len || s.len >= sizeof text) return false;
    memcpy(text,s.data,s.len); text[s.len] = 0;
    return inet_pton(family,text,out) == 1;
}

static nc_status cidrs(nc_span s, nc_cidr *out, size_t cap, size_t *count) {
    size_t n = 0;
    if (!s.len) return NC_INVALID;
    for (;;) {
        const uint8_t *comma = memchr(s.data,',',s.len);
        nc_span item = trim((nc_span){s.data,comma ? (size_t)(comma-s.data) : s.len});
        const uint8_t *slash = memchr(item.data,'/',item.len);
        if (!slash) return NC_INVALID;
        nc_span address = {item.data,(size_t)(slash-item.data)};
        bool ipv6 = memchr(address.data,':',address.len) != NULL;
        uint32_t prefix;
        if (!decimal((nc_span){slash+1,item.len-address.len-1},ipv6 ? 128 : 32,&prefix)) return NC_INVALID;
        nc_cidr parsed = {0};
        parsed.family = ipv6 ? 6 : 4; parsed.prefix = (uint8_t)prefix;
        if (!ip(address,ipv6 ? AF_INET6 : AF_INET,parsed.addr)) return NC_INVALID;
        if (n == cap) return NC_LIMIT;
        out[n++] = parsed;
        if (!comma) break;
        size_t used = (size_t)(comma-s.data)+1;
        s.data += used; s.len -= used;
        if (!s.len) return NC_INVALID;
    }
    *count = n;
    return NC_OK;
}

static bool ascii_alnum(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

/* Strict RFC 1035/1123 DNS hostname. Rejects numeric-only final labels so
 * malformed numeric IPv4 strings like 256.0.0.1 stay NC_INVALID. */
static bool valid_hostname(nc_span host) {
    if (!host.len || host.len > 253) return false;
    size_t len = host.len;
    if (host.data[len-1] == '.') {
        --len;
        if (!len) return false;
    }
    size_t label_start = 0;
    bool last_all_digits = false;
    for (size_t i = 0; i <= len; ++i) {
        if (i == len || host.data[i] == '.') {
            size_t label_len = i - label_start;
            if (!label_len || label_len > 63) return false;
            if (!ascii_alnum(host.data[label_start]) || !ascii_alnum(host.data[i-1])) return false;
            bool digits = true;
            for (size_t j = label_start; j < i; ++j) {
                uint8_t ch = host.data[j];
                if (ch < '0' || ch > '9') digits = false;
                if (!ascii_alnum(ch) && ch != '-') return false;
            }
            last_all_digits = digits;
            label_start = i + 1;
        }
    }
    return !last_all_digits;
}

static nc_status endpoint(nc_span s, nc_settings *dst, const char **reason) {
    const uint8_t *colon = memchr(s.data,':',s.len);
    if (!colon) return NC_INVALID;
    if (s.data[0] == '[') { *reason = "unsupported"; return NC_INVALID; }
    nc_span host = {s.data,(size_t)(colon-s.data)};
    nc_range ports = {0};
    if (nc_range_parse((nc_span){colon+1,s.len-host.len-1},UINT16_MAX,&ports) != NC_OK || !ports.lo)
        return NC_INVALID;
    nc_endpoint parsed = {0};
    parsed.port = (uint16_t)ports.lo;
    if (ip(host,AF_INET,parsed.ipv4)) {
        dst->endpoint = parsed;
        dst->endpoint_ports = ports;
        dst->endpoint_host[0] = '\0';
        return NC_OK;
    }
    if (!valid_hostname(host)) return NC_INVALID;
    dst->endpoint = parsed;
    dst->endpoint_ports = ports;
    memcpy(dst->endpoint_host,host.data,host.len);
    dst->endpoint_host[host.len] = '\0';
    return NC_OK;
}

static nc_status set(nc_settings *s, size_t id, nc_span value, const char **reason) {
    const field *f = &fields[id];
    void *dst = (uint8_t *)s + f->offset;
    uint32_t n;
    switch (f->kind) {
    case KEY:
        if (!key32(value,dst) || ((id == F_SK || id == F_PK) && zero_key(dst))) return NC_INVALID;
        return NC_OK;
    case LIST:
        return cidrs(value,dst,f->max,id == F_ADDRESS ? &s->address_count : &s->allowed_count);
    case U16: case U32:
        if (!decimal(value,f->max,&n)) return NC_INVALID;
        if (f->kind == U16) *(uint16_t *)dst = (uint16_t)n;
        else *(uint32_t *)dst = n;
        return NC_OK;
    case RANGE: return nc_range_parse(value,f->max,dst);
    case BOOLEAN:
        if (equal(value,"on") || equal(value,"true")) *(bool *)dst = true;
        else if (equal(value,"off") || equal(value,"false")) *(bool *)dst = false;
        else return NC_INVALID;
        return NC_OK;
    case CPS: {
        nc_cps *p = NULL;
        nc_status status = nc_cps_compile(value,&p);
        if (status == NC_OK) *(const nc_cps **)dst = p;
        return status;
    }
    case ENDPOINT: return endpoint(value,s,reason);
    case META: return NC_OK;
    default: return NC_INVALID;
    }
}

static nc_status fail(nc_config_error *err, nc_status status, size_t line,
                      const char *field_name, const char *reason) {
    if (err) *err = (nc_config_error){line,field_name,reason};
    return status;
}

static nc_status validate(nc_settings *s, const size_t lines[F_COUNT], nc_config_error *err) {
    const size_t required[] = {F_SK,F_ADDRESS,F_PK,F_ALLOWED,F_ENDPOINT};
    for (size_t i = 0; i < sizeof required / sizeof required[0]; ++i)
        if (!lines[required[i]]) return fail(err,NC_INVALID,0,fields[required[i]].name,"missing");
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = i+1; j < 4; ++j)
            if (s->h[i].lo <= s->h[j].hi && s->h[j].lo <= s->h[i].hi)
                return fail(err,NC_INVALID,lines[F_H1+i],fields[F_H1+i].name,"overlap");
    s->header_protection = !zero_key(s->hp_key);
    if (s->header_protection)
        for (size_t i = 0; i < 4; ++i)
            if (s->s[i] < 12) return fail(err,NC_INVALID,lines[F_S1+i] ? lines[F_S1+i] : lines[F_HP],
                                         fields[F_S1+i].name,"hp_nonce");
    if (s->jc && s->jmin > s->jmax) return fail(err,NC_INVALID,lines[F_JMIN],"Jmin","range");
    bool ipv6 = false;
    for (size_t i = 0; i < s->address_count; ++i) ipv6 |= s->addresses[i].family == 6;
    for (size_t i = 0; i < s->allowed_count; ++i) ipv6 |= s->allowed[i].family == 6;
    if (s->mtu < (ipv6 ? 1280 : 68)) return fail(err,NC_INVALID,lines[F_MTU],"MTU","minimum");
    const uint16_t sizes[] = {148,92,64};
    for (size_t i = 0; i < 3; ++i)
        if ((uint32_t)s->s[i]+sizes[i] > 65507)
            return fail(err,NC_LIMIT,lines[F_S1+i],fields[F_S1+i].name,"udp_capacity");
    if ((uint32_t)s->s[3]+32+s->mtu > 65507) return fail(err,NC_LIMIT,lines[F_MTU],"MTU","udp_capacity");
    return NC_OK;
}

nc_status nc_config_parse(nc_span text, nc_config **out, nc_config_error *err) {
    if (err) *err = (nc_config_error){0};
    if (out) *out = NULL;
    if (!out || (!text.data && text.len)) return fail(err,NC_INVALID,0,"file","invalid");
    if (text.len > 65536) return fail(err,NC_LIMIT,0,"file","limit");
    nc_config *c = calloc(1,sizeof *c);
    if (!c) return fail(err,NC_NOMEM,0,"file","nomem");
    uint8_t *copy = malloc(text.len+1);
    if (!copy) {
        nc_config_free(c);
        return fail(err,NC_NOMEM,0,"file","nomem");
    }
    if (text.len) memcpy(copy,text.data,text.len);
    copy[text.len] = 0;
    c->settings.mtu = 1280;
    for (size_t i = 0; i < 4; ++i) c->settings.h[i] = (nc_range){i+1,i+1};
    size_t lines[F_COUNT] = {0}, offset = 0, line = 0;
    bool sections[3] = {false}; unsigned section = 0;
    nc_status status = NC_OK;
    while (offset < text.len) {
        ++line;
        const uint8_t *nl = memchr(copy+offset,'\n',text.len-offset);
        size_t len = nl ? (size_t)(nl-copy-offset) : text.len-offset;
        nc_span item = {copy+offset,len}; offset += len+(nl != NULL);
        if (len > 4096) { status = fail(err,NC_LIMIT,line,"line","limit"); break; }
        if (memchr(item.data,0,item.len)) { status = fail(err,NC_INVALID,line,"line","syntax"); break; }
        item = trim(item);
        if (!item.len || item.data[0] == '#' || item.data[0] == ';') continue;
        if (item.data[0] == '[') {
            const char *name;
            if (equal(item,"[Interface]")) { section = INTERFACE; name = "Interface"; }
            else if (equal(item,"[Peer]")) { section = PEER; name = "Peer"; }
            else { status = fail(err,NC_INVALID,line,"section","unknown"); break; }
            if (sections[section]) { status = fail(err,NC_INVALID,line,name,"duplicate"); break; }
            sections[section] = true; continue;
        }
        if (!section) { status = fail(err,NC_INVALID,line,"section","missing"); break; }
        const uint8_t *eq = memchr(item.data,'=',item.len);
        if (!eq) { status = fail(err,NC_INVALID,line,"line","syntax"); break; }
        nc_span name = trim((nc_span){item.data,(size_t)(eq-item.data)});
        nc_span value = trim((nc_span){eq+1,item.len-(size_t)(eq-item.data)-1});
        size_t id = 0;
        while (id < F_COUNT && !equal(name,fields[id].name)) ++id;
        if (id == F_COUNT) { status = fail(err,NC_INVALID,line,"key","unknown"); break; }
        if (fields[id].section != section) { status = fail(err,NC_INVALID,line,fields[id].name,"section"); break; }
        if (lines[id]) { status = fail(err,NC_INVALID,line,fields[id].name,"duplicate"); break; }
        lines[id] = line;
        const char *reason = "invalid";
        status = set(&c->settings,id,value,&reason);
        if (status != NC_OK) {
            if (status == NC_LIMIT) reason = "limit";
            if (status == NC_NOMEM) reason = "nomem";
            fail(err,status,line,fields[id].name,reason); break;
        }
    }
    if (status == NC_OK && !sections[INTERFACE]) status = fail(err,NC_INVALID,0,"Interface","missing");
    if (status == NC_OK && !sections[PEER]) status = fail(err,NC_INVALID,0,"Peer","missing");
    if (status == NC_OK) status = validate(&c->settings,lines,err);
    nc_wipe(copy,text.len+1); free(copy);
    if (status != NC_OK) { nc_config_free(c); return status; }
    *out = c;
    return NC_OK;
}

const nc_settings *nc_config_view(const nc_config *c) { return c ? &c->settings : NULL; }
nc_status nc_config_set_endpoint(nc_config *c, nc_endpoint ep) {
    if (!c || !ep.port) return NC_INVALID;
    if ((ep.ipv4[0] | ep.ipv4[1] | ep.ipv4[2] | ep.ipv4[3]) == 0) return NC_INVALID;
    nc_range ports = c->settings.endpoint_ports;
    if (ports.hi && (ep.port < ports.lo || ep.port > ports.hi)) return NC_INVALID;
    c->settings.endpoint = ep;
    return NC_OK;
}
void nc_config_free(nc_config *c) {
    if (!c) return;
    for (size_t i = 0; i < 5; ++i) nc_cps_free((nc_cps *)c->settings.cps[i]);
    nc_wipe(c,sizeof *c); free(c);
}
