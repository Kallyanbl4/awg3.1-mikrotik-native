#include "config_line.h"
#include "nc/crypto.h"
#include <string.h>
#include <stdlib.h>

#ifdef NC_TESTING
#include "support.h"
#define malloc nc_test_parser_malloc
#define free nc_test_parser_free
#endif

/* awg1 wire dictionary: immutable, including byte order and whitespace.
 * Changing any byte requires a new prefix (awg2). Frequent substrings are
 * last, so RFC 1951's backwards 32768-byte window can reach them cheaply.
 * tools/config_line.py reads these C string literals as the single source. */
static const uint8_t nc_config_line_dictionary[] =
    "DNS = \nListenPort = 0\nMTU = 1280\n"
    "HeaderProtectionKey = \nContentPaddingAddition = 0-32\n"
    "RekeyAfterTime = 120\nRekeyTimeout = 5\nRejectAfterTime = 180\n"
    "KeepaliveTimeout = 10\nMaxHandshakeAttempts = 18\n"
    "RandomTrailers = false\nDisableCookies = false\n"
    "I1 = <b 0x><rc 12><r 80><t>\nI2 = \nI3 = <rd 4>\nI4 = \nI5 = \n"
    "Jc = 3\nJmin = 40\nJmax = 70\n"
    "S1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\n"
    "H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"
    "PersistentKeepalive = 25\nPresharedKey = \n"
    "[Peer]\nPublicKey = \nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = :51820\n"
    "[Interface]\nPrivateKey = \nAddress = /32\n"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";

enum { MAX_BITS = 15, DICTIONARY_SIZE = sizeof nc_config_line_dictionary - 1 };
_Static_assert(DICTIONARY_SIZE <= 32768, "deflate dictionary window");

typedef struct {
    uint16_t count[MAX_BITS + 1], symbol[288];
    bool empty;
} nc_line_tree;

typedef struct {
    uint8_t packed[65536], lengths[320];
    nc_line_tree literal, distance, code;
    size_t packed_len, pos, end, written;
    uint32_t bits;
    unsigned available;
    size_t output_limit, window;
    bool use_dictionary;
    nc_status status;
    const char *reason;
} nc_line_work;

static bool fail(nc_line_work *w, const char *reason) {
    w->reason = reason;
    return false;
}

/* Read at most 16 bits, least significant bit first. There is no read-ahead
 * beyond the byte containing the requested bits, including at end-of-block. */
static bool take(nc_line_work *w, unsigned n, uint32_t *value) {
    while (w->available < n) {
        if (w->pos == w->end) return fail(w, "truncated");
        w->bits |= (uint32_t)w->packed[w->pos++] << w->available;
        w->available += 8;
    }
    *value = w->bits & ((UINT32_C(1) << n) - 1);
    w->bits >>= n;
    w->available -= n;
    return true;
}

static int digit(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static bool unpack(nc_line_work *w, nc_span text) {
    for (size_t i = 0; i < text.len; ++i) {
        if (text.data[i] == '=') return fail(w, "base64_padding");
        if (digit(text.data[i]) < 0) return fail(w, "base64_character");
    }
    if (text.len % 4 == 1) return fail(w, "base64_length");
    uint32_t acc = 0;
    unsigned bits = 0;
    for (size_t i = 0; i < text.len; ++i) {
        acc = (acc << 6) | (unsigned)digit(text.data[i]);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            /* NC_CONFIG_LINE_MAX bounds this to at most 65534 bytes. */
            w->packed[w->packed_len++] = (uint8_t)(acc >> bits);
        }
    }
    bool canonical = (acc & ((UINT32_C(1) << bits) - 1)) == 0;
    nc_wipe(&acc, sizeof acc);
    if (!canonical) return fail(w, "base64_tail");
    return true;
}

enum { CODE_TREE, LITERAL_TREE, DISTANCE_TREE };

/* Canonical trees, sorted by length and then symbol. RFC 1951 permits an
 * incomplete literal/distance alphabet only for a single one-bit code.
 * An empty distance alphabet is valid for an all-literal block, but cannot
 * be used by a match. The code-length alphabet must always be complete. */
static bool tree(nc_line_work *w, nc_line_tree *t, const uint8_t *lengths,
                 unsigned n, unsigned kind) {
    memset(t, 0, sizeof *t);
    unsigned maximum = 0;
    for (unsigned i = 0; i < n; ++i) {
        if (lengths[i] > MAX_BITS) return fail(w, "tree_symbols");
        ++t->count[lengths[i]];
        if (lengths[i] > maximum) maximum = lengths[i];
    }
    if (!maximum) {
        t->empty = true;
        return kind == DISTANCE_TREE || fail(w, "tree_empty");
    }
    int left = 1;
    for (unsigned i = 1; i <= MAX_BITS; ++i) {
        left = (left << 1) - t->count[i];
        if (left < 0) return fail(w, "tree_oversubscribed");
    }
    if (left && (kind == CODE_TREE || maximum != 1))
        return fail(w, "tree_incomplete");
    /* No temporary array of positions: at most 15 * 288 operations per tree. */
    unsigned at = 0;
    for (unsigned len = 1; len <= MAX_BITS; ++len)
        for (unsigned i = 0; i < n; ++i)
            if (lengths[i] == len) t->symbol[at++] = (uint16_t)i;
    return true;
}

static bool symbol(nc_line_work *w, const nc_line_tree *t, uint32_t *value) {
    if (t->empty) return fail(w, "tree_empty");
    uint32_t code = 0, first = 0, index = 0, bit;
    for (unsigned len = 1; len <= MAX_BITS; ++len) {
        if (!take(w, 1, &bit)) return false;
        code |= bit;
        uint32_t count = t->count[len];
        if (code >= first && code - first < count) {
            *value = t->symbol[index + code - first];
            return true;
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    return fail(w, "symbol");
}

static bool fixed(nc_line_work *w) {
    for (unsigned i = 0; i < 288; ++i)
        w->lengths[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
    if (!tree(w, &w->literal, w->lengths, 288, LITERAL_TREE)) return false;
    memset(w->lengths, 5, 32);
    return tree(w, &w->distance, w->lengths, 32, DISTANCE_TREE);
}

static bool dynamic(nc_line_work *w) {
    static const uint8_t order[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };
    uint32_t nlit, ndist, ncode, v;
    if (!take(w, 5, &nlit) || !take(w, 5, &ndist) || !take(w, 4, &ncode))
        return false;
    nlit += 257; ++ndist; ncode += 4;
    if (nlit > 286) return fail(w, "tree_symbols");
    memset(w->lengths, 0, 19);
    for (unsigned i = 0; i < ncode; ++i) {
        if (!take(w, 3, &v)) return false;
        w->lengths[order[i]] = (uint8_t)v;
    }
    if (!tree(w, &w->code, w->lengths, 19, CODE_TREE)) return false;
    unsigned at = 0, total = nlit + ndist;
    while (at < total) {
        if (!symbol(w, &w->code, &v)) return false;
        if (v < 16) {
            w->lengths[at++] = (uint8_t)v;
            continue;
        }
        unsigned repeat;
        uint8_t length = 0;
        if (v == 16) {
            if (!at) return fail(w, "tree_repeat");
            length = w->lengths[at - 1];
            if (!take(w, 2, &v)) return false;
            repeat = 3 + v;
        } else if (v == 17) {
            if (!take(w, 3, &v)) return false;
            repeat = 3 + v;
        } else { /* 18: zero repeated 11..138 times. */
            if (!take(w, 7, &v)) return false;
            repeat = 11 + v;
        }
        if (repeat > total - at) return fail(w, "tree_repeat");
        memset(w->lengths + at, length, repeat);
        at += repeat;
    }
    if (!w->lengths[256]) return fail(w, "tree_eob");
    return tree(w, &w->literal, w->lengths, nlit, LITERAL_TREE) &&
           tree(w, &w->distance, w->lengths + nlit, ndist, DISTANCE_TREE);
}

static bool room(nc_line_work *w, const nc_buf *out, size_t n) {
    if (n > w->output_limit - w->written) {
        w->status = NC_LIMIT;
        return fail(w, "output_limit");
    }
    if (n > out->cap - w->written) {
        w->status = NC_LIMIT;
        return fail(w, "output_capacity");
    }
    return true;
}

static bool stored(nc_line_work *w, nc_buf *out) {
    uint32_t len, inverse;
    w->bits = 0; w->available = 0;
    if (!take(w, 16, &len) || !take(w, 16, &inverse)) return false;
    if ((len ^ inverse) != 65535) return fail(w, "stored_length");
    if (len > w->end - w->pos) return fail(w, "truncated");
    if (!room(w, out, len)) return false;
    if (len) memcpy(out->data + w->written, w->packed + w->pos, len);
    w->written += len; w->pos += len;
    return true;
}

static bool compressed(nc_line_work *w, nc_buf *out) {
    static const uint16_t length_base[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t length_bits[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t distance_base[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t distance_bits[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    uint32_t v, extra;
    for (;;) {
        if (!symbol(w, &w->literal, &v)) return false;
        if (v == 256) return true;
        if (v < 256) {
            if (!room(w, out, 1)) return false;
            out->data[w->written++] = (uint8_t)v;
            continue;
        }
        if (v > 285) return fail(w, "symbol");
        unsigned index = v - 257;
        if (!take(w, length_bits[index], &extra)) return false;
        size_t length = length_base[index] + extra;
        if (!symbol(w, &w->distance, &v)) return false;
        if (v > 29) return fail(w, "symbol");
        if (!take(w, distance_bits[v], &extra)) return false;
        size_t distance = distance_base[v] + extra;
        if (distance > w->window ||
            (distance > w->written && (!w->use_dictionary || distance - w->written > DICTIONARY_SIZE)))
            return fail(w, "distance");
        if (!room(w, out, length)) return false;
        /* Output doubles as the history window; bytewise copy handles overlap
         * and matches starting in the dictionary then continuing into output. */
        for (size_t i = 0; i < length; ++i) {
            uint8_t b = distance > w->written
                ? nc_config_line_dictionary[DICTIONARY_SIZE - (distance - w->written)]
                : out->data[w->written - distance];
            out->data[w->written++] = b;
        }
    }
}

static uint32_t crc32(nc_span text) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < text.len; ++i) {
        crc ^= text.data[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (UINT32_C(0xedb88320) & (0u - (crc & 1)));
    }
    return ~crc;
}

/* Both wrappers use the same bounded RFC 1951 reader. The wrapper chooses
 * its output ceiling, history window, dictionary policy and checksum. */
static bool inflate(nc_line_work *w, nc_buf *out) {
    uint32_t final = 0, type;
    do {
        if (!take(w, 1, &final) || !take(w, 2, &type)) return false;
        if (type == 0) { if (!stored(w, out)) return false; }
        else if (type == 1 || type == 2) {
            if (!(type == 1 ? fixed(w) : dynamic(w)) || !compressed(w, out)) return false;
        } else return fail(w, "block_type");
    } while (!final);
    if (w->pos != w->end) return fail(w, "trailing_data");
    out->len = w->written;
    return true;
}

/* The JSON reader retains spans, never an allocated node graph. Its only
 * scratch index is a fixed array of key spans, reused for each schema object.
 * Sorting that index bounds duplicate detection to O(n log n), including
 * adversarial objects with many unknown keys. */
#define NC_CONFIG_JSON_MAX 262144u
#define NC_JSON_KEYS (NC_CONFIG_JSON_MAX / 5u + 1u)
typedef struct { uint32_t begin, end; } nc_json_token;
typedef struct {
    nc_line_work line;
    uint8_t json[NC_CONFIG_JSON_MAX], inner[NC_CONFIG_JSON_MAX];
    nc_json_token keys[NC_JSON_KEYS];
} nc_vpn_work;
typedef struct {
    nc_line_work *w;
    nc_span text;
    size_t pos;
} nc_json_reader;

static bool json_space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static void json_ws(nc_json_reader *j) {
    while (j->pos < j->text.len && json_space(j->text.data[j->pos])) ++j->pos;
}
static bool json_bad(nc_json_reader *j) { return fail(j->w, "json"); }
static int hex_digit(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool json_u16(nc_json_reader *j, uint32_t *cp) {
    if (j->text.len - j->pos < 4) return json_bad(j);
    *cp = 0;
    for (unsigned i = 0; i < 4; ++i) {
        int d = hex_digit(j->text.data[j->pos++]);
        if (d < 0) return json_bad(j);
        *cp = (*cp << 4) | (unsigned)d;
    }
    return true;
}
/* Consume one decoded Unicode scalar. Both escaped surrogate pairs and
 * literal UTF-8 are checked; overlong encodings and lone surrogates fail. */
static bool json_char(nc_json_reader *j, uint32_t *cp) {
    if (j->pos == j->text.len) return json_bad(j);
    uint8_t c = j->text.data[j->pos++];
    if (c < 0x20) return json_bad(j);
    if (c == '\\') {
        if (j->pos == j->text.len) return json_bad(j);
        c = j->text.data[j->pos++];
        switch (c) {
        case '"': case '\\': case '/': *cp = c; return true;
        case 'b': *cp = '\b'; return true;
        case 'f': *cp = '\f'; return true;
        case 'n': *cp = '\n'; return true;
        case 'r': *cp = '\r'; return true;
        case 't': *cp = '\t'; return true;
        case 'u': {
            if (!json_u16(j, cp)) return false;
            if (*cp >= 0xdc00 && *cp <= 0xdfff) return json_bad(j);
            if (*cp >= 0xd800 && *cp <= 0xdbff) {
                uint32_t low;
                if (j->text.len - j->pos < 2 || j->text.data[j->pos] != '\\' ||
                    j->text.data[j->pos + 1] != 'u') return json_bad(j);
                j->pos += 2;
                if (!json_u16(j, &low) || low < 0xdc00 || low > 0xdfff) return json_bad(j);
                *cp = 0x10000 + ((*cp - 0xd800) << 10) + low - 0xdc00;
            }
            return true;
        }
        default: return json_bad(j);
        }
    }
    if (c < 0x80) { *cp = c; return true; }
    unsigned tail;
    uint32_t minimum;
    if (c >= 0xc2 && c <= 0xdf) { tail = 1; *cp = c & 31; minimum = 0x80; }
    else if (c >= 0xe0 && c <= 0xef) { tail = 2; *cp = c & 15; minimum = 0x800; }
    else if (c >= 0xf0 && c <= 0xf4) { tail = 3; *cp = c & 7; minimum = 0x10000; }
    else return json_bad(j);
    if (tail > j->text.len - j->pos) return json_bad(j);
    for (unsigned i = 0; i < tail; ++i) {
        c = j->text.data[j->pos++];
        if ((c & 0xc0) != 0x80) return json_bad(j);
        *cp = (*cp << 6) | (c & 63);
    }
    if (*cp < minimum || *cp > 0x10ffff || (*cp >= 0xd800 && *cp <= 0xdfff))
        return json_bad(j);
    return true;
}
static bool json_string(nc_json_reader *j, nc_json_token *token) {
    size_t begin = j->pos;
    if (j->pos == j->text.len || j->text.data[j->pos++] != '"') return json_bad(j);
    while (j->pos < j->text.len && j->text.data[j->pos] != '"') {
        uint32_t cp;
        if (!json_char(j, &cp)) return false;
    }
    if (j->pos == j->text.len) return json_bad(j);
    ++j->pos;
    if (token) *token = (nc_json_token){(uint32_t)begin, (uint32_t)j->pos};
    return true;
}
static bool json_value(nc_json_reader *j, unsigned depth, nc_json_token *token) {
    json_ws(j);
    size_t begin = j->pos;
    if (begin == j->text.len) return json_bad(j);
    uint8_t c = j->text.data[j->pos];
    if (c == '"') {
        if (!json_string(j, NULL)) return false;
    } else if (c == '{' || c == '[') {
        if (depth == 16) return fail(j->w, "json_depth");
        bool object = c == '{';
        uint8_t close = object ? '}' : ']';
        ++j->pos; json_ws(j);
        if (j->pos < j->text.len && j->text.data[j->pos] == close) ++j->pos;
        else for (;;) {
            if (object) {
                if (!json_string(j, NULL)) return false;
                json_ws(j);
                if (j->pos == j->text.len || j->text.data[j->pos++] != ':') return json_bad(j);
            }
            if (!json_value(j, depth + 1, NULL)) return false;
            json_ws(j);
            if (j->pos == j->text.len) return json_bad(j);
            c = j->text.data[j->pos++];
            if (c == close) break;
            if (c != ',') return json_bad(j);
            json_ws(j);
        }
    } else if (c == 't' || c == 'f' || c == 'n') {
        const char *literal = c == 't' ? "true" : c == 'f' ? "false" : "null";
        size_t len = strlen(literal);
        if (len > j->text.len - j->pos || memcmp(j->text.data + j->pos, literal, len)) return json_bad(j);
        j->pos += len;
    } else {
        if (c == '-') ++j->pos;
        if (j->pos == j->text.len) return json_bad(j);
        c = j->text.data[j->pos++];
        if (c != '0') {
            if (c < '1' || c > '9') return json_bad(j);
            while (j->pos < j->text.len && j->text.data[j->pos] >= '0' && j->text.data[j->pos] <= '9') ++j->pos;
        }
        if (j->pos < j->text.len && j->text.data[j->pos] == '.') {
            size_t digits = ++j->pos;
            while (j->pos < j->text.len && j->text.data[j->pos] >= '0' && j->text.data[j->pos] <= '9') ++j->pos;
            if (j->pos == digits) return json_bad(j);
        }
        if (j->pos < j->text.len && (j->text.data[j->pos] == 'e' || j->text.data[j->pos] == 'E')) {
            ++j->pos;
            if (j->pos < j->text.len && (j->text.data[j->pos] == '+' || j->text.data[j->pos] == '-')) ++j->pos;
            size_t digits = j->pos;
            while (j->pos < j->text.len && j->text.data[j->pos] >= '0' && j->text.data[j->pos] <= '9') ++j->pos;
            if (j->pos == digits) return json_bad(j);
        }
    }
    if (token) *token = (nc_json_token){(uint32_t)begin, (uint32_t)j->pos};
    return true;
}
static bool json_document(nc_json_reader *j, nc_json_token *root) {
    if (!json_value(j, 0, root)) return false;
    json_ws(j);
    return j->pos == j->text.len || json_bad(j);
}
static int json_key_compare(nc_json_reader j, nc_json_token a, nc_json_token b) {
    nc_json_reader other = j;
    j.pos = a.begin + 1; other.pos = b.begin + 1;
    while (j.pos < a.end - 1 && other.pos < b.end - 1) {
        uint32_t x = 0, y = 0;
        (void)json_char(&j, &x); (void)json_char(&other, &y);
        if (x != y) return x < y ? -1 : 1;
    }
    return j.pos == a.end - 1 ? (other.pos == b.end - 1 ? 0 : -1) : 1;
}
static void json_key_sift(nc_json_reader j, nc_json_token *keys, size_t root, size_t n) {
    while (root < n / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < n && json_key_compare(j, keys[child], keys[child + 1]) < 0) ++child;
        if (json_key_compare(j, keys[root], keys[child]) >= 0) break;
        nc_json_token tmp = keys[root]; keys[root] = keys[child]; keys[child] = tmp;
        root = child;
    }
}
static bool json_unique(nc_json_reader j, nc_json_token *keys, size_t n) {
    for (size_t i = n / 2; i > 0; --i) json_key_sift(j, keys, i - 1, n);
    for (size_t i = n; i > 1; --i) {
        nc_json_token tmp = keys[0]; keys[0] = keys[i - 1]; keys[i - 1] = tmp;
        json_key_sift(j, keys, 0, i - 1);
    }
    for (size_t i = 1; i < n; ++i)
        if (!json_key_compare(j, keys[i - 1], keys[i])) return fail(j.w, "json_duplicate");
    return true;
}
static bool json_key_is(nc_json_reader j, nc_json_token key, const char *name, bool normalize) {
    j.pos = key.begin + 1;
    size_t at = 0;
    while (j.pos < key.end - 1) {
        uint32_t cp = 0;
        (void)json_char(&j, &cp);
        if (normalize) {
            if (cp == '_' || cp == '-') continue;
            if (cp >= 'A' && cp <= 'Z') cp += 'a' - 'A';
        }
        if (!name[at] || cp != (uint8_t)name[at++]) return false;
    }
    return !name[at];
}
static bool json_credential(nc_json_reader j, nc_json_token key) {
    static const char *const names[] = {
        "user", "username", "login", "sshuser", "sshusername", "sshlogin",
        "password", "sshpassword", "passphrase", "sshpassphrase", "privatekey",
        "sshkey", "sshprivatekey", "keypassword", "privatekeypassword"
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i)
        if (json_key_is(j, key, names[i], true)) return true;
    return false;
}
static bool json_object(nc_vpn_work *v, nc_json_reader j, nc_json_token object,
                        const char *const *names, nc_json_token *values, size_t count,
                        bool credentials) {
    if (!object.end || j.text.data[object.begin] != '{') return json_bad(&j);
    memset(values, 0, count * sizeof *values);
    j.pos = object.begin + 1; json_ws(&j);
    size_t keys = 0;
    bool server_access = false;
    while (j.pos < object.end && j.text.data[j.pos] != '}') {
        nc_json_token key, value;
        if (!json_string(&j, &key)) return false;
        json_ws(&j);
        if (j.pos == j.text.len || j.text.data[j.pos++] != ':') return json_bad(&j);
        if (!json_value(&j, 0, &value)) return false;
        if (keys == NC_JSON_KEYS) return fail(j.w, "json");
        v->keys[keys++] = key;
        for (size_t i = 0; i < count; ++i)
            if (json_key_is(j, key, names[i], false)) values[i] = value;
        if (credentials && json_credential(j, key)) {
            uint8_t type = j.text.data[value.begin];
            if (!(type == 'n' || (type == '"' && value.end == value.begin + 2))) server_access = true;
        }
        json_ws(&j);
        if (j.pos == j.text.len) return json_bad(&j);
        if (j.text.data[j.pos] == '}') break;
        if (j.text.data[j.pos++] != ',') return json_bad(&j);
        json_ws(&j);
    }
    if (!json_unique(j, v->keys, keys)) return false;
    if (server_access) return fail(j.w, "server_access");
    return true;
}
static bool json_decode_string(nc_json_reader j, nc_json_token token, nc_buf *out, size_t limit) {
    if (!token.end || j.text.data[token.begin] != '"') return json_bad(&j);
    j.pos = token.begin + 1;
    out->len = 0;
    while (j.pos < token.end - 1) {
        uint32_t cp;
        if (!json_char(&j, &cp)) return false;
        size_t bytes = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        if (bytes > limit - out->len) { j.w->status = NC_LIMIT; return fail(j.w, "output_limit"); }
        if (bytes > out->cap - out->len) { j.w->status = NC_LIMIT; return fail(j.w, "output_capacity"); }
        if (bytes == 1) out->data[out->len++] = (uint8_t)cp;
        else {
            out->data[out->len++] = (uint8_t)((bytes == 2 ? 0xc0 : bytes == 3 ? 0xe0 : 0xf0) | (cp >> (6 * (bytes - 1))));
            for (size_t i = bytes - 1; i > 0; --i)
                out->data[out->len++] = (uint8_t)(0x80 | ((cp >> (6 * (i - 1))) & 63));
        }
    }
    return true;
}
static bool config_placeholders(nc_line_work *w, nc_span text) {
    size_t pos = 0;
    while (pos < text.len) {
        size_t end = pos;
        while (end < text.len && text.data[end] != '\n') ++end;
        nc_span line = {text.data + pos, end - pos};
        pos = end + (end < text.len);
        if (!memchr(line.data, '$', line.len)) continue;
        size_t at = 0;
        while (at < line.len && (line.data[at] == ' ' || line.data[at] == '\t' || line.data[at] == '\r')) ++at;
        if (line.len - at < 3 || memcmp(line.data + at, "DNS", 3)) return fail(w, "config_placeholder");
        at += 3;
        while (at < line.len && (line.data[at] == ' ' || line.data[at] == '\t' || line.data[at] == '\r')) ++at;
        if (at == line.len || line.data[at++] != '=') return fail(w, "config_placeholder");
        while (at < line.len) {
            if (line.data[at++] != '$') continue;
            size_t length = 0;
            if (line.len - at >= 11 && !memcmp(line.data + at, "PRIMARY_DNS", 11)) length = 11;
            else if (line.len - at >= 13 && !memcmp(line.data + at, "SECONDARY_DNS", 13)) length = 13;
            if (!length) return fail(w, "config_placeholder");
            at += length;
            if (at < line.len) {
                uint8_t c = line.data[at];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')
                    return fail(w, "config_placeholder");
            }
        }
    }
    return true;
}
static bool vpn_config(nc_vpn_work *v, nc_span json, nc_buf *out) {
    nc_json_reader j = {&v->line, json, 0};
    nc_json_token root, fields[3];
    static const char *const root_names[] = {"containers", "defaultContainer"};
    static const char *const container_names[] = {"container", "awg", "wireguard"};
    static const char *const protocol_names[] = {"last_config"};
    static const char *const inner_names[] = {"config"};
    if (!json_document(&j, &root) || !json_object(v, j, root, root_names, fields, 2, true)) return false;
    nc_json_token containers = fields[0], default_container = fields[1];
    if (default_container.end && json.data[default_container.begin] != '"') return fail(j.w, "json");
    if (!containers.end || json.data[containers.begin] != '[') return fail(j.w, "no_awg_container");
    nc_json_token first_awg = {0}, first_wg = {0}, preferred = {0};
    j.pos = containers.begin + 1; json_ws(&j);
    while (j.pos < containers.end && json.data[j.pos] != ']') {
        nc_json_token entry;
        if (!json_value(&j, 0, &entry)) return false;
        if (json.data[entry.begin] == '{') {
            if (!json_object(v, j, entry, container_names, fields, 3, false)) return false;
            nc_json_token name = fields[0], awg = fields[1], wg = fields[2], unused[1];
            if (awg.end && !json_object(v, j, awg, protocol_names, unused, 1, false)) return false;
            if (wg.end && !json_object(v, j, wg, protocol_names, unused, 1, false)) return false;
            if (awg.end && !first_awg.end) first_awg = awg;
            if (wg.end && !first_wg.end) first_wg = wg;
            if (!preferred.end && default_container.end && name.end && json.data[name.begin] == '"' &&
                !json_key_compare(j, default_container, name)) preferred = awg.end ? awg : wg;
        }
        json_ws(&j);
        if (j.pos < containers.end && json.data[j.pos] == ',') { ++j.pos; json_ws(&j); }
        else break;
    }
    nc_json_token selected = preferred.end ? preferred : first_awg.end ? first_awg : first_wg;
    if (!selected.end) return fail(j.w, "no_awg_container");
    if (!json_object(v, j, selected, protocol_names, fields, 1, false)) return false;
    if (!fields[0].end || json.data[fields[0].begin] != '"') return fail(j.w, "last_config");
    nc_buf inner = {v->inner, sizeof v->inner, 0};
    if (!json_decode_string(j, fields[0], &inner, NC_CONFIG_JSON_MAX)) return false;
    j = (nc_json_reader){&v->line, {inner.data, inner.len}, 0};
    if (!json_document(&j, &root) || !json_object(v, j, root, inner_names, fields, 1, false)) return false;
    if (!fields[0].end || j.text.data[fields[0].begin] != '"') return fail(j.w, "config_missing");
    if (!json_decode_string(j, fields[0], out, NC_CONFIG_TEXT_MAX)) return false;
    return config_placeholders(j.w, (nc_span){out->data, out->len});
}
static uint32_t load_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static uint32_t adler32(nc_span text) {
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < text.len; ++i) {
        a = (a + text.data[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}
static bool vpn_decode(nc_vpn_work *v, nc_buf *out) {
    nc_line_work *w = &v->line;
    size_t first = 0;
    while (first < w->packed_len && json_space(w->packed[first])) ++first;
    if (first < w->packed_len && w->packed[first] == '{')
        return vpn_config(v, (nc_span){w->packed, w->packed_len}, out);
    /* Qt qCompress is a big-endian size followed by RFC 1950 zlib. */
    if (w->packed_len < 10) return fail(w, "truncated");
    uint32_t length = load_be32(w->packed);
    if (length > NC_CONFIG_JSON_MAX) { w->status = NC_LIMIT; return fail(w, "output_limit"); }
    uint8_t cmf = w->packed[4], flg = w->packed[5];
    if ((cmf & 15) != 8 || (cmf >> 4) > 7 || (((unsigned)cmf << 8) | flg) % 31 || (flg & 32))
        return fail(w, "zlib_header");
    w->window = (size_t)1 << ((cmf >> 4) + 8);
    w->output_limit = NC_CONFIG_JSON_MAX;
    w->pos = 6; w->end = w->packed_len - 4;
    nc_buf json = {v->json, sizeof v->json, 0};
    if (!inflate(w, &json)) return false;
    if (adler32((nc_span){json.data, json.len}) != load_be32(w->packed + w->end)) return fail(w, "adler");
    if (json.len != length) return fail(w, "length");
    return vpn_config(v, (nc_span){json.data, json.len}, out);
}

nc_status nc_config_line_decode(nc_span line, nc_buf *out,
                                nc_config_line_error *error) {
    const char *reason = "argument";
    nc_status status = NC_INVALID;
    nc_line_work *w = NULL;
    size_t allocation = 0;
    bool vpn = false;
    if (!out) goto done;
    out->len = 0;
    if ((!out->data && out->cap) || (!line.data && line.len)) goto done;
    if (!line.len) { reason = "empty"; goto done; }
    if (line.len > NC_CONFIG_LINE_MAX) { reason = "line_limit"; status = NC_LIMIT; goto done; }
    if (line.len >= 6 && !memcmp(line.data, "vpn://", 6)) vpn = true;
    else if (line.len < 5 || memcmp(line.data, "awg1:", 5)) { reason = "prefix"; goto done; }
    allocation = vpn ? sizeof(nc_vpn_work) : sizeof *w;
    w = malloc(allocation);
    if (!w) { status = NC_NOMEM; reason = "nomem"; goto done; }
    /* Large scratch arrays need no initialization: every read is bounded by
     * a produced length. The whole allocation, including spare bytes, is wiped. */
    w->packed_len = w->pos = w->end = w->written = 0;
    w->bits = 0; w->available = 0;
    w->status = NC_INVALID; w->reason = "argument";
    w->output_limit = NC_CONFIG_TEXT_MAX; w->window = 32768;
    w->use_dictionary = !vpn;
    nc_span encoded = {line.data + (vpn ? 6 : 5), line.len - (vpn ? 6 : 5)};
    if (vpn) {
        size_t padding = 0;
        while (encoded.len && encoded.data[encoded.len - 1] == '=') { --encoded.len; ++padding; }
        if (padding && (padding > 2 || (encoded.len + padding) % 4 || encoded.len % 4 < 2)) {
            w->reason = "base64_padding"; goto decoded;
        }
    }
    if (!unpack(w, encoded)) goto decoded;
    if (vpn) {
        if (vpn_decode((nc_vpn_work *)w, out)) status = NC_OK;
    } else {
        if (w->packed_len < 4) { w->reason = "truncated"; goto decoded; }
        w->end = w->packed_len - 4;
        if (!inflate(w, out)) goto decoded;
        if (crc32((nc_span){out->data, out->len}) != load_be32(w->packed + w->end)) {
            w->reason = "crc"; goto decoded;
        }
        status = NC_OK;
    }
decoded:
    if (status != NC_OK) {
        status = w->status; reason = w->reason;
        if (out && out->data) nc_wipe(out->data, vpn ? out->len : w->written);
        if (out) out->len = 0;
    }
done:
    if (w) { nc_wipe(w, allocation); free(w); }
    if (error) error->reason = status == NC_OK ? NULL : reason;
    return status;
}
