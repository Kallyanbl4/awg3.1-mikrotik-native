#include "cps_internal.h"
#include "nc/crypto.h"
#include <stdlib.h>
#include <string.h>

#ifdef NC_TESTING
#include "support.h"
#define calloc nc_test_parser_calloc
#define free nc_test_parser_free
#endif

static bool space(uint8_t b) { return b == ' ' || b == '\t' || b == '\r' || b == '\n'; }
static nc_span trim(nc_span s) {
    while (s.len && space(s.data[0])) { ++s.data; --s.len; }
    while (s.len && space(s.data[s.len-1])) --s.len;
    return s;
}
static bool equal(nc_span s, const char *literal) {
    size_t n = strlen(literal);
    return s.len == n && !memcmp(s.data,literal,n);
}
static int hex(uint8_t b) {
    if (b >= '0' && b <= '9') return b-'0';
    if (b >= 'a' && b <= 'f') return b-'a'+10;
    if (b >= 'A' && b <= 'F') return b-'A'+10;
    return -1;
}
static bool decimal(nc_span s, uint32_t *out) {
    if (!s.len) return false;
    uint32_t n = 0;
    for (size_t i = 0; i < s.len; ++i) {
        if (s.data[i] < '0' || s.data[i] > '9') return false;
        uint32_t d = s.data[i]-'0';
        if (n > UINT32_MAX/10 || (n == UINT32_MAX/10 && d > UINT32_MAX%10)) return false;
        n = n*10+d;
    }
    *out = n;
    return true;
}

static nc_status token(nc_span tag, nc_cps_node *node, nc_span *literal) {
    tag = trim(tag);
    size_t key_len = 0;
    while (key_len < tag.len && !space(tag.data[key_len])) ++key_len;
    nc_span key = {tag.data,key_len}, arg = trim((nc_span){tag.data+key_len,tag.len-key_len});
    *node = (nc_cps_node){0}; *literal = (nc_span){0};
    if (equal(key,"t")) {
        if (arg.len) return NC_INVALID;
        node->kind = NC_CPS_TIMESTAMP; node->length = 4;
    } else if (equal(key,"b")) {
        if (arg.len >= 2 && arg.data[0] == '0' && arg.data[1] == 'x') { arg.data += 2; arg.len -= 2; }
        if (!arg.len || arg.len%2) return NC_INVALID;
        for (size_t i = 0; i < arg.len; ++i) if (hex(arg.data[i]) < 0) return NC_INVALID;
        node->kind = NC_CPS_BYTES; node->length = (uint32_t)(arg.len/2); *literal = arg;
    } else {
        if (equal(key,"r")) node->kind = NC_CPS_RANDOM;
        else if (equal(key,"rc")) node->kind = NC_CPS_CHARS;
        else if (equal(key,"rd")) node->kind = NC_CPS_DIGITS;
        else return NC_INVALID;
        if (!decimal(arg,&node->length)) return NC_INVALID;
    }
    return NC_OK;
}

static nc_status scan(nc_span text, nc_cps *p, size_t *length, size_t *count, size_t *literals) {
    size_t len = 0, nodes = 0, bytes = 0;
    while ((text = trim(text)).len) {
        if (text.data[0] != '<') return NC_INVALID;
        const uint8_t *end = memchr(text.data+1,'>',text.len-1);
        if (!end) return NC_INVALID;
        size_t tag_len = (size_t)(end-text.data)-1;
        nc_cps_node node; nc_span literal;
        nc_status status = token((nc_span){text.data+1,tag_len},&node,&literal);
        if (status != NC_OK) return status;
        if (node.length > 65507-len) return NC_LIMIT;
        if (node.length) {
            if (p) {
                if (nodes >= p->count || len+node.length > p->length) return NC_INVALID;
                uint8_t *pool = (uint8_t *)(p->nodes+p->count);
                if (literal.len) {
                    if (bytes+node.length > p->literals) return NC_INVALID;
                    node.offset = (uint32_t)bytes;
                    for (size_t i = 0; i < node.length; ++i)
                        pool[bytes+i] = (uint8_t)((hex(literal.data[2*i]) << 4) | hex(literal.data[2*i+1]));
                }
                p->nodes[nodes] = node;
            }
            ++nodes;
            if (literal.len) bytes += node.length;
            len += node.length;
        }
        size_t consumed = tag_len+2;
        text.data += consumed; text.len -= consumed;
    }
    *length = len; *count = nodes; *literals = bytes;
    return NC_OK;
}

nc_status nc_cps_compile(nc_span text, nc_cps **out) {
    if (out) *out = NULL;
    if (!out || (!text.data && text.len)) return NC_INVALID;
    if (text.len > 65536) return NC_LIMIT;
    text = trim(text);
    if (!text.len) return NC_OK;
    size_t len, nodes, bytes;
    nc_status status = scan(text,NULL,&len,&nodes,&bytes);
    if (status != NC_OK) return status;
    /* Each retained node emits at least one byte; arithmetic is UDP-bounded. */
    size_t size = sizeof(nc_cps)+nodes*sizeof(nc_cps_node)+bytes;
    nc_cps *p = calloc(1,size);
    if (!p) return NC_NOMEM;
    p->length = len; p->count = nodes; p->literals = bytes;
    status = scan(text,p,&len,&nodes,&bytes);
    if (status != NC_OK || p->length != len || p->count != nodes || p->literals != bytes) {
        nc_cps_free(p);
        return status == NC_OK ? NC_INVALID : status;
    }
    *out = p;
    return NC_OK;
}
size_t nc_cps_length(const nc_cps *p) { return p ? p->length : 0; }
void nc_cps_free(nc_cps *p) {
    if (!p) return;
    size_t size = sizeof *p+p->count*sizeof(nc_cps_node)+p->literals;
    nc_wipe(p,size); free(p);
}

nc_status nc_cps_emit(const nc_cps *p, nc_crypto *c, nc_time now, nc_buf *out) {
    if (out) out->len = 0;
    if (!p || !c || !out || (!out->data && out->cap)) return NC_INVALID;
    if (p->length > out->cap) return NC_LIMIT;
    static const char chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const char digits[] = "0123456789";
    const uint8_t *literals = (const uint8_t *)(p->nodes+p->count);
    size_t offset = 0;
    for (size_t i = 0; i < p->count; ++i) {
        const nc_cps_node *node = &p->nodes[i];
        uint8_t *dst = out->data+offset;
        if (node->kind == NC_CPS_BYTES) {
            memcpy(dst,literals+node->offset,node->length);
        } else if (node->kind == NC_CPS_TIMESTAMP) {
            uint32_t t = (uint32_t)now.unix_sec;
            dst[0] = (uint8_t)(t >> 24); dst[1] = (uint8_t)(t >> 16);
            dst[2] = (uint8_t)(t >> 8); dst[3] = (uint8_t)t;
        } else {
            nc_status status = nc_random(c,dst,node->length,false);
            if (status != NC_OK) { nc_wipe(out->data,p->length); return status; }
            if (node->kind == NC_CPS_CHARS || node->kind == NC_CPS_DIGITS) {
                const char *alphabet = node->kind == NC_CPS_CHARS ? chars : digits;
                unsigned width = node->kind == NC_CPS_CHARS ? 52 : 10;
                for (size_t j = 0; j < node->length; ++j) dst[j] = (uint8_t)alphabet[dst[j]%width];
            }
        }
        offset += node->length;
    }
    out->len = p->length;
    return NC_OK;
}
