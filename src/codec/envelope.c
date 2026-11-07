#include "envelope_internal.h"
#include <string.h>

/* Pinned AWG-Go receive.go classification order: init, response, cookie, data. */
static const size_t protected_bytes[4] = {148, 92, 64, 16};
static const size_t minimum_body[4] = {148, 92, 64, 32};
enum { UDP_PAYLOAD_MAX = 65507 };

static bool valid_kind(nc_kind kind) { return kind >= NC_INIT && kind <= NC_TRANSPORT; }
static bool addressable(nc_span span) {
    return span.len <= UINTPTR_MAX - (uintptr_t)span.data;
}
static bool overlaps(nc_span a, nc_span b) {
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return a.len && b.len && (x <= y ? y-x < a.len : x-y < b.len);
}
static nc_status output_check(const nc_settings *s, nc_span input, nc_buf *out, size_t needed) {
    if (needed > out->cap) return NC_LIMIT;
    nc_span dest = {out->data,needed};
    if (!addressable(input) || !addressable(dest)) return NC_LIMIT;
    if (overlaps(input,dest) || overlaps((nc_span){(const uint8_t *)s,sizeof *s},dest)) return NC_INVALID;
    return NC_OK;
}
static nc_status finish(nc_status status, nc_buf *out, size_t needed) {
    if (status == NC_OK) out->len = needed;
    else { nc_wipe(out->data,needed); out->len = 0; }
    return status;
}

nc_status nc_header_pick(nc_crypto *c, const nc_settings *s, nc_kind kind, uint32_t *h) {
    if (!c || !s || !valid_kind(kind) || !h) return NC_INVALID;
    return nc_pick_range(c,s->h[kind-NC_INIT],h);
}
nc_status nc_envelope_encode(nc_crypto *c, const nc_settings *s, nc_kind kind,
                             nc_span body, size_t trailer_len, nc_buf *wire) {
    if (!wire) return NC_INVALID;
    wire->len = 0;
    if (!c || !s || !valid_kind(kind) || (!body.data && body.len) || (!wire->data && wire->cap)) return NC_INVALID;
    unsigned i = (unsigned)(kind-NC_INIT);
    size_t prefix = s->s[i], needed, core;
    if (!nc_add_size(prefix,body.len,&core) || !nc_add_size(core,trailer_len,&needed) ||
        needed > UDP_PAYLOAD_MAX) return NC_LIMIT;
    if ((kind == NC_TRANSPORT ? body.len < minimum_body[i] : body.len != minimum_body[i]) ||
        (trailer_len && (kind == NC_TRANSPORT || !s->random_trailers)) ||
        (s->header_protection && prefix < 12)) return NC_INVALID;
    nc_status status = output_check(s,body,wire,needed);
    if (status != NC_OK) return status;
    status = nc_random(c,wire->data,prefix,false);
    if (status != NC_OK) return finish(status,wire,needed);
    memcpy(wire->data+prefix,body.data,body.len);
    if (s->header_protection) {
        nc_buf part = {wire->data+prefix,protected_bytes[i],0};
        status = nc_chacha_xor(c,s->hp_key,wire->data,0,
                              (nc_span){part.data,protected_bytes[i]},&part);
        if (status != NC_OK) return finish(status,wire,needed);
    }
    status = nc_random(c,wire->data+core,trailer_len,false);
    return finish(status,wire,needed);
}
/* Both entry points use this classifier, including overlapping H ranges and
 * fixed handshake lengths/trailers. Probe bytes also restore transport HP. */
static nc_status classify(nc_crypto *c,const nc_settings *s,nc_span wire,
                           unsigned *selected,uint8_t stream[16]) {
    if (wire.len > UDP_PAYLOAD_MAX || !addressable(wire)) return NC_LIMIT;
    if (s->header_protection)
        for (unsigned i = 0; i < 4; ++i) if (s->s[i] < 12) return NC_INVALID;
    if (wire.len < 32) return NC_DROP;
    if (s->header_protection) {
        nc_buf probe = {stream,16,0};
        nc_status status = nc_chacha_xor(c,s->hp_key,wire.data,0,(nc_span){stream,16},&probe);
        if (status != NC_OK) return status;
    }
    uint32_t mask = nc_load_le32(stream);
    for (unsigned i = 0; i < 4; ++i) {
        size_t prefix = s->s[i], minimum;
        if (!nc_add_size(prefix,minimum_body[i],&minimum)) return NC_LIMIT;
        if (wire.len < minimum || (i < 3 && !s->random_trailers && wire.len != minimum)) continue;
        uint32_t h = nc_load_le32(wire.data+prefix)^mask;
        if (h < s->h[i].lo || h > s->h[i].hi) continue;
        *selected = i;
        return NC_OK;
    }
    return NC_DROP;
}
static nc_status decode(nc_crypto *c,const nc_settings *s,nc_span wire,
                         nc_kind *kind,nc_buf *body,nc_span *cipher_tag,bool split) {
    if (cipher_tag) *cipher_tag = (nc_span){0};
    if (!body) return NC_INVALID;
    body->len = 0;
    if (!c || !s || !kind || (split && !cipher_tag) ||
        (!wire.data && wire.len) || (!body->data && body->cap)) return NC_INVALID;
    uint8_t stream[16] = {0}; unsigned i = 0;
    nc_status status = classify(c,s,wire,&i,stream);
    if (status != NC_OK) goto cleanup;
    size_t prefix = s->s[i];
    size_t needed = i == 3 ? (split ? 16 : wire.len-prefix) : minimum_body[i];
    status = output_check(s,wire,body,needed);
    if (status != NC_OK) goto cleanup;
    memcpy(body->data,wire.data+prefix,needed);
    if (s->header_protection) {
        if (i == 3) {
            /* Classification and header share offset0 of the HP stream. */
            for (size_t j = 0; j < sizeof stream; ++j) body->data[j] ^= stream[j];
        } else {
            nc_buf part = {body->data,protected_bytes[i],0};
            status = nc_chacha_xor(c,s->hp_key,wire.data,0,
                                  (nc_span){wire.data+prefix,protected_bytes[i]},&part);
            if (status != NC_OK) { finish(status,body,needed); goto cleanup; }
        }
    }
    if (split && i == 3) *cipher_tag = (nc_span){wire.data+prefix+16,wire.len-prefix-16};
    *kind = (nc_kind)(NC_INIT+i);
    status = finish(NC_OK,body,needed);
cleanup:
    nc_wipe(stream,sizeof stream);
    return status;
}
nc_status nc_envelope_decode(nc_crypto *c,const nc_settings *s,nc_span wire,
                             nc_kind *kind,nc_buf *body) {
    return decode(c,s,wire,kind,body,NULL,false);
}
nc_status nc_envelope_decode_split(nc_crypto *c,const nc_settings *s,nc_span wire,
                                    nc_kind *kind,nc_buf *header,nc_span *cipher_tag) {
    return decode(c,s,wire,kind,header,cipher_tag,true);
}
