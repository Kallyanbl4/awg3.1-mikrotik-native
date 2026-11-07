#include "support.h"
#include "../src/config_line.h"
#include "config_line_fixtures.h"
#include "config_vpn_fixtures.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static nc_span text_span(const char *s) {
    return (nc_span){(const uint8_t *)s,strlen(s)};
}

/* A small independent wire writer makes malformed RFC 1951 cases readable.
 * It is test code, not a second production compressor/decompressor. */
typedef struct { uint8_t data[2048]; size_t bits; } bit_writer;
static void bits(bit_writer *w,unsigned value,unsigned n) {
    NC_ASSERT(n <= 16 && w->bits+n <= sizeof w->data*8);
    for (unsigned i=0;i<n;++i,++w->bits)
        if (value & (1u<<i)) w->data[w->bits/8] |= (uint8_t)(1u<<(w->bits%8));
}
static unsigned reverse(unsigned value,unsigned n) {
    unsigned out=0;
    for (unsigned i=0;i<n;++i) { out=(out<<1)|(value&1u); value>>=1; }
    return out;
}
static void fixed_symbol(bit_writer *w,unsigned symbol) {
    unsigned code,n;
    if (symbol<=143) { code=0x30+symbol; n=8; }
    else if (symbol<=255) { code=0x190+symbol-144; n=9; }
    else if (symbol<=279) { code=symbol-256; n=7; }
    else { NC_ASSERT(symbol<=287); code=0xc0+symbol-280; n=8; }
    bits(w,reverse(code,n),n);
}
static size_t base64_line(const uint8_t *raw,size_t len,char *line,size_t cap) {
    static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t needed=5+(len/3)*4+(len%3 ? len%3+1 : 0);
    NC_ASSERT(needed<cap);
    memcpy(line,"awg1:",5);
    size_t at=5; unsigned acc=0,nbits=0;
    for (size_t i=0;i<len;++i) {
        acc=(acc<<8)|raw[i]; nbits+=8;
        while (nbits>=6) { nbits-=6; line[at++]=alphabet[(acc>>nbits)&63]; }
    }
    if (nbits) line[at++]=alphabet[(acc<<(6-nbits))&63];
    line[at]=0; NC_ASSERT(at==needed); return at;
}
static void checksum(const uint8_t *text,size_t len,uint8_t out[4]) {
    uint32_t crc=UINT32_MAX;
    for (size_t i=0;i<len;++i) {
        crc^=text[i];
        for (unsigned bit=0;bit<8;++bit) crc=(crc>>1)^((crc&1) ? UINT32_C(0xedb88320) : 0);
    }
    crc=~crc;
    for (unsigned i=0;i<4;++i) out[i]=(uint8_t)(crc>>(24-i*8));
}
static void refuse(nc_span line,nc_status wanted,const char *reason) {
    uint8_t bytes[NC_CONFIG_TEXT_MAX+2]; memset(bytes,0xa5,sizeof bytes);
    nc_buf out={bytes+1,NC_CONFIG_TEXT_MAX,77}; nc_config_line_error error={0};
    NC_ASSERT(nc_config_line_decode(line,&out,&error)==wanted);
    NC_ASSERT(!out.len && error.reason && !strcmp(error.reason,reason));
    NC_ASSERT(bytes[0]==0xa5 && bytes[sizeof bytes-1]==0xa5);
}
static void refuse_raw(const uint8_t *raw,size_t len,const char *reason) {
    uint8_t payload[4096]; char line[8192]; NC_ASSERT(len+4<=sizeof payload);
    if (len) memcpy(payload,raw,len);
    memset(payload+len,0,4);
    size_t n=base64_line(payload,len+4,line,sizeof line);
    refuse((nc_span){(const uint8_t *)line,n},NC_INVALID,reason);
}
static void refuse_bits(const bit_writer *w,const char *reason) {
    refuse_raw(w->data,(w->bits+7)/8,reason);
}

static void golden_profiles_and_block_types(void) {
    uint8_t bytes[NC_CONFIG_TEXT_MAX+2];
    for (size_t i=0;i<nc_config_line_fixture_count;++i) {
        const nc_config_line_fixture *f=&nc_config_line_fixtures[i];
        memset(bytes,0xa5,sizeof bytes);
        nc_buf out={bytes+1,NC_CONFIG_TEXT_MAX,99}; nc_config_line_error error={"old"};
        NC_ASSERT(nc_config_line_decode(text_span(f->line),&out,&error)==NC_OK);
        NC_ASSERT(out.len==strlen(f->text) && !memcmp(out.data,f->text,out.len));
        NC_ASSERT(!error.reason && bytes[0]==0xa5 && bytes[sizeof bytes-1]==0xa5);
        nc_config *config=NULL; nc_config_error parse_error={0};
        NC_ASSERT(nc_config_parse((nc_span){out.data,out.len},&config,&parse_error)==NC_OK);
        NC_ASSERT(config); nc_config_free(config); nc_wipe(bytes,sizeof bytes);
    }
}

static void strict_base64_and_prefix_reasons(void) {
    refuse(text_span(""),NC_INVALID,"empty");
    refuse(text_span("awg2:AAAA"),NC_INVALID,"prefix");
    refuse(text_span("awg1:AA+AAAAA"),NC_INVALID,"base64_character");
    refuse(text_span("awg1:AAAAAA="),NC_INVALID,"base64_padding");
    refuse(text_span("awg1:A"),NC_INVALID,"base64_length");
    refuse(text_span("awg1:AB"),NC_INVALID,"base64_tail");
    refuse(text_span("awg1:AAB"),NC_INVALID,"base64_tail");
    refuse(text_span("awg1:AAAAAAA\n"),NC_INVALID,"base64_character");
    char *large=malloc(NC_CONFIG_LINE_MAX+2); NC_ASSERT(large);
    memset(large,'A',NC_CONFIG_LINE_MAX+1); memcpy(large,"awg1:",5);
    refuse((nc_span){(const uint8_t *)large,NC_CONFIG_LINE_MAX+1},NC_LIMIT,"line_limit");
    free(large);
    uint8_t output[1]; nc_buf out={output,sizeof output,0}; nc_config_line_error error={0};
    NC_ASSERT(nc_config_line_decode((nc_span){NULL,1},&out,&error)==NC_INVALID);
    NC_ASSERT(error.reason && !strcmp(error.reason,"argument"));
    NC_ASSERT(nc_config_line_decode(text_span("awg1:AAAA"),NULL,&error)==NC_INVALID);
    NC_ASSERT(error.reason && !strcmp(error.reason,"argument"));
}

static void raw_block_and_truncation_reasons(void) {
    static const uint8_t reserved[]={7};
    static const uint8_t stored_mismatch[]={1,1,0,0,0,'A'};
    static const uint8_t stored_truncated[]={1,1,0};
    static const uint8_t trailing[]={1,0,0,255,255,42};
    refuse_raw(NULL,0,"truncated");
    refuse_raw(reserved,sizeof reserved,"block_type");
    refuse_raw(stored_mismatch,sizeof stored_mismatch,"stored_length");
    refuse_raw(stored_truncated,sizeof stored_truncated,"truncated");
    refuse_raw(trailing,sizeof trailing,"trailing_data");
    bit_writer w={0}; bits(&w,3,3); fixed_symbol(&w,'A'); fixed_symbol(&w,256);
    refuse_bits(&w,"crc");
}

static void code_length_header(bit_writer *w,unsigned hlit,unsigned hdist,
                               unsigned hclen,const uint8_t *lengths) {
    bits(w,5,3); bits(w,hlit,5); bits(w,hdist,5); bits(w,hclen,4);
    for (unsigned i=0;i<hclen+4;++i) bits(w,lengths[i],3);
}
/* Complete four-symbol code-length alphabet for lengths 0..3. */
static void dynamic_lengths(bit_writer *w,const uint8_t *lit,unsigned nl,
                            const uint8_t *dist,unsigned nd) {
    static const uint8_t cl[]={0,0,0,2,0,0,0,0,0,0,0,0,0,2,0,2,0,2};
    NC_ASSERT(nl>=257 && nl<=286 && nd>=1 && nd<=32);
    code_length_header(w,nl-257,nd-1,14,cl);
    for (unsigned i=0;i<nl;++i) bits(w,reverse(lit[i],2),2);
    for (unsigned i=0;i<nd;++i) bits(w,reverse(dist[i],2),2);
}
static void invalid_huffman_trees_have_distinct_reasons(void) {
    bit_writer w={0};
    const uint8_t over[]={1,1,1,0}; code_length_header(&w,0,0,0,over);
    refuse_bits(&w,"tree_oversubscribed");
    memset(&w,0,sizeof w); const uint8_t incomplete[]={1,0,0,0};
    code_length_header(&w,0,0,0,incomplete); refuse_bits(&w,"tree_incomplete");
    memset(&w,0,sizeof w); const uint8_t empty[]={0,0,0,0};
    code_length_header(&w,0,0,0,empty); refuse_bits(&w,"tree_empty");
    memset(&w,0,sizeof w); const uint8_t repeat[]={1,0,0,1};
    code_length_header(&w,0,0,0,repeat); bits(&w,1,1); bits(&w,0,2);
    refuse_bits(&w,"tree_repeat");
    memset(&w,0,sizeof w); const uint8_t repeat_overflow[]={0,0,1,1};
    code_length_header(&w,0,0,0,repeat_overflow);
    bits(&w,1,1); bits(&w,127,7); bits(&w,1,1); bits(&w,127,7);
    refuse_bits(&w,"tree_repeat");
    memset(&w,0,sizeof w); bits(&w,5,3); bits(&w,30,5); bits(&w,0,5); bits(&w,0,4);
    refuse_bits(&w,"tree_symbols");
    uint8_t lit[257]={0},dist[2]={0};
    lit['A']=2; lit[256]=2;
    memset(&w,0,sizeof w); dynamic_lengths(&w,lit,257,dist,1);
    refuse_bits(&w,"tree_incomplete");
    lit['A']=1; lit['B']=1; lit[256]=1;
    memset(&w,0,sizeof w); dynamic_lengths(&w,lit,257,dist,1);
    refuse_bits(&w,"tree_oversubscribed");
    lit[256]=0;
    memset(&w,0,sizeof w); dynamic_lengths(&w,lit,257,dist,1);
    refuse_bits(&w,"tree_eob");
    memset(lit,0,sizeof lit); lit[256]=1; dist[0]=2; dist[1]=2;
    memset(&w,0,sizeof w); dynamic_lengths(&w,lit,257,dist,2);
    refuse_bits(&w,"tree_incomplete");
}

static void reserved_symbols_and_dictionary_distance(void) {
    bit_writer w={0}; bits(&w,3,3); fixed_symbol(&w,286); refuse_bits(&w,"symbol");
    memset(&w,0,sizeof w); bits(&w,3,3); fixed_symbol(&w,257);
    bits(&w,reverse(30,5),5); refuse_bits(&w,"symbol");
    memset(&w,0,sizeof w); bits(&w,3,3); fixed_symbol(&w,257);
    bits(&w,reverse(29,5),5); bits(&w,8191,13); refuse_bits(&w,"distance");
}

static void valid_empty_dynamic_and_multiple_blocks(void) {
    uint8_t lit[257]={0},dist[1]={0}; lit[256]=1;
    bit_writer w={0}; dynamic_lengths(&w,lit,257,dist,1); bits(&w,0,1);
    uint8_t payload[4096]; size_t len=(w.bits+7)/8;
    memcpy(payload,w.data,len); memset(payload+len,0,4);
    char line[8192]; base64_line(payload,len+4,line,sizeof line);
    uint8_t output[8]; nc_buf out={output,sizeof output,0}; nc_config_line_error error={0};
    NC_ASSERT(nc_config_line_decode(text_span(line),&out,&error)==NC_OK && !out.len);
    /* Nonfinal stored block followed by a final fixed EOB block, both empty. */
    static const uint8_t blocks[]={0,0,0,255,255,3,0,0,0,0,0};
    base64_line(blocks,sizeof blocks,line,sizeof line);
    NC_ASSERT(nc_config_line_decode(text_span(line),&out,&error)==NC_OK && !out.len);
}

static void dictionary_overlap_and_full_window_distances(void) {
    bit_writer w={0}; bits(&w,3,3); fixed_symbol(&w,285);
    bits(&w,reverse(1,5),5); fixed_symbol(&w,256);
    uint8_t expected[32771];
    /* The immutable awg1 dictionary ends with "=\n". This match starts in
     * those two dictionary bytes and continues by overlapping its output. */
    for (size_t i=0;i<258;++i) expected[i]=(uint8_t)(i%2 ? '\n' : '=');
    uint8_t payload[4096]; size_t len=(w.bits+7)/8;
    memcpy(payload,w.data,len); checksum(expected,258,payload+len);
    char line[8192]; base64_line(payload,len+4,line,sizeof line);
    uint8_t output[32773]; memset(output,0xa5,sizeof output);
    nc_buf out={output+1,sizeof output-2,0}; nc_config_line_error error={0};
    NC_ASSERT(nc_config_line_decode(text_span(line),&out,&error)==NC_OK);
    NC_ASSERT(out.len==258 && !memcmp(out.data,expected,out.len));
    NC_ASSERT(output[0]==0xa5 && output[sizeof output-1]==0xa5);
    memset(&w,0,sizeof w); bits(&w,3,3); fixed_symbol(&w,'A');
    for (unsigned i=0;i<127;++i) { fixed_symbol(&w,285); bits(&w,0,5); }
    fixed_symbol(&w,'A'); /* 32768 bytes are now present in output. */
    fixed_symbol(&w,257); bits(&w,reverse(29,5),5); bits(&w,8191,13);
    fixed_symbol(&w,256);
    memset(expected,'A',sizeof expected); len=(w.bits+7)/8;
    memcpy(payload,w.data,len); checksum(expected,sizeof expected,payload+len);
    base64_line(payload,len+4,line,sizeof line);
    NC_ASSERT(nc_config_line_decode(text_span(line),&out,&error)==NC_OK);
    NC_ASSERT(out.len==sizeof expected && !memcmp(out.data,expected,out.len));
    NC_ASSERT(output[0]==0xa5 && output[sizeof output-1]==0xa5);
    nc_wipe(expected,sizeof expected); nc_wipe(output,sizeof output);
}

static void output_limits_and_wipe_before_failure(void) {
    bit_writer w={0}; bits(&w,3,3); fixed_symbol(&w,'A');
    for (unsigned i=0;i<254;++i) { fixed_symbol(&w,285); bits(&w,0,5); }
    fixed_symbol(&w,258); bits(&w,0,5); fixed_symbol(&w,256);
    uint8_t payload[4096]; size_t len=(w.bits+7)/8;
    memcpy(payload,w.data,len); memset(payload+len,0,4);
    char line[8192]; size_t n=base64_line(payload,len+4,line,sizeof line);
    uint8_t output[NC_CONFIG_TEXT_MAX+2]; memset(output,0xa5,sizeof output);
    nc_buf out={output+1,NC_CONFIG_TEXT_MAX,0}; nc_config_line_error error={0};
    NC_ASSERT(nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error)==NC_LIMIT);
    NC_ASSERT(!out.len && error.reason && !strcmp(error.reason,"output_limit"));
    NC_ASSERT(output[0]==0xa5 && output[sizeof output-1]==0xa5);
    /* All bytes already emitted before the over-limit match must be wiped. */
    for (size_t i=1;i<=65533;++i) NC_ASSERT(!output[i]);
    memset(&w,0,sizeof w); bits(&w,3,3); fixed_symbol(&w,'A'); fixed_symbol(&w,'B'); fixed_symbol(&w,256);
    len=(w.bits+7)/8; memcpy(payload,w.data,len); memset(payload+len,0,4);
    n=base64_line(payload,len+4,line,sizeof line);
    uint8_t guarded[]={0xa5,0xa5,0xa5}; out=(nc_buf){guarded+1,1,0};
    NC_ASSERT(nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error)==NC_LIMIT);
    NC_ASSERT(!out.len && error.reason && !strcmp(error.reason,"output_capacity"));
    NC_ASSERT(guarded[0]==0xa5 && !guarded[1] && guarded[2]==0xa5);
    static const uint8_t bad_crc[]={1,3,0,252,255,'a','b','c',0,0,0,0};
    n=base64_line(bad_crc,sizeof bad_crc,line,sizeof line); memset(guarded,0xa5,sizeof guarded);
    uint8_t partial[5]={0xa5,0xa5,0xa5,0xa5,0xa5}; out=(nc_buf){partial+1,3,0};
    NC_ASSERT(nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error)==NC_INVALID);
    NC_ASSERT(!out.len && !strcmp(error.reason,"crc"));
    NC_ASSERT(partial[0]==0xa5 && !partial[1] && !partial[2] && !partial[3] && partial[4]==0xa5);
}

static void every_truncation_and_bit_flip_is_bounded(void) {
    const nc_config_line_fixture *f=&nc_config_line_fixtures[0];
    size_t len=strlen(f->line); char *line=malloc(len+1); NC_ASSERT(line);
    memcpy(line,f->line,len+1); uint8_t output[NC_CONFIG_TEXT_MAX];
    for (size_t i=0;i<len;++i) {
        nc_buf out={output,sizeof output,0}; nc_config_line_error error={0};
        NC_ASSERT(nc_config_line_decode((nc_span){(const uint8_t *)line,i},&out,&error)!=NC_OK);
        NC_ASSERT(!out.len && error.reason);
    }
    for (size_t i=0;i<len;++i) for (unsigned bit=0;bit<8;++bit) {
        line[i]=(char)((uint8_t)line[i]^(uint8_t)(1u<<bit));
        nc_buf out={output,sizeof output,0}; nc_config_line_error error={0};
        nc_status status=nc_config_line_decode((nc_span){(const uint8_t *)line,len},&out,&error);
        /* RFC 1951 padding bits have no meaning. A change confined to those
         * bits may succeed, but must reproduce the exact CRC-checked text. */
        if (status==NC_OK) NC_ASSERT(out.len==strlen(f->text) && !memcmp(out.data,f->text,out.len));
        else NC_ASSERT(!out.len && error.reason);
        line[i]=(char)((uint8_t)line[i]^(uint8_t)(1u<<bit));
    }
    nc_wipe(output,sizeof output); free(line);
}

static uint32_t random_word(uint32_t *state) {
    uint32_t n=*state; n^=n<<13; n^=n>>17; n^=n<<5; *state=n; return n;
}
static void random_inputs_100000_fixed_seed(void) {
    uint32_t seed=UINT32_C(0x029a5f17);
    uint8_t raw[192],output[NC_CONFIG_TEXT_MAX+2]; char line[300];
    for (unsigned iteration=0;iteration<100000;++iteration) {
        size_t len=random_word(&seed)%sizeof raw;
        for (size_t i=0;i<len;++i) raw[i]=(uint8_t)random_word(&seed);
        size_t n=base64_line(raw,len,line,sizeof line);
        bool valid=iteration%8==1;
        if (valid) {
            /* Grammar-valid streams exercise much deeper than random headers. */
            len%=96; bit_writer w={0}; bits(&w,3,3);
            for (size_t i=0;i<len;++i) fixed_symbol(&w,raw[i]);
            fixed_symbol(&w,256); size_t packed=(w.bits+7)/8;
            checksum(raw,len,w.data+packed);
            n=base64_line(w.data,packed+4,line,sizeof line);
        } else if (iteration%4==0) {
            n=random_word(&seed)%sizeof line;
            for (size_t i=0;i<n;++i) line[i]=(char)random_word(&seed);
        }
        size_t cap=iteration%3 ? NC_CONFIG_TEXT_MAX : random_word(&seed)%1024;
        output[0]=0xa5; output[cap+1]=0xa5;
        nc_buf out={output+1,cap,0}; nc_config_line_error error={0};
        nc_status status=nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error);
        NC_ASSERT(output[0]==0xa5 && output[cap+1]==0xa5 && out.len<=cap && out.len<=NC_CONFIG_TEXT_MAX);
        if (valid && len<=cap) NC_ASSERT(status==NC_OK && out.len==len && !memcmp(out.data,raw,len));
        if (status!=NC_OK) NC_ASSERT(!out.len && error.reason);
    }
    nc_wipe(output,sizeof output); nc_wipe(raw,sizeof raw); nc_wipe(line,sizeof line);
}


static size_t base64_vpn(const uint8_t *raw,size_t len,char *line,size_t cap) {
    size_t n=base64_line(raw,len,line,cap);
    NC_ASSERT(n+2<=cap);
    memmove(line+6,line+5,n-5+1); memcpy(line,"vpn://",6); return n+1;
}
static size_t fixture_vpn_payload(const char *line,uint8_t *raw,size_t cap) {
    static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    NC_ASSERT(!memcmp(line,"vpn://",6));
    unsigned acc=0,bits_left=0; size_t n=0;
    for (const char *p=line+6;*p && *p!='=';++p) {
        const char *found=strchr(alphabet,*p); NC_ASSERT(found);
        acc=(acc<<6)|(unsigned)(found-alphabet); bits_left+=6;
        if (bits_left>=8) {
            bits_left-=8; NC_ASSERT(n<cap); raw[n++]=(uint8_t)(acc>>bits_left);
        }
    }
    return n;
}
static void vpn_python_golden_profiles(void) {
    uint8_t *bytes=malloc(NC_CONFIG_TEXT_MAX+2); NC_ASSERT(bytes);
    for (size_t i=0;i<nc_config_vpn_fixture_count;++i) {
        const nc_config_vpn_fixture *f=&nc_config_vpn_fixtures[i];
        memset(bytes,0xa5,NC_CONFIG_TEXT_MAX+2);
        nc_buf out={bytes+1,NC_CONFIG_TEXT_MAX,99}; nc_config_line_error error={"old"};
        if (nc_config_line_decode(text_span(f->line),&out,&error)!=NC_OK) {
            fprintf(stderr,"vpn fixture=%s reason=%s\n",f->name,error.reason ? error.reason : "none");
            NC_ASSERT(false);
        }
        NC_ASSERT(out.len==strlen(f->text) && !memcmp(out.data,f->text,out.len));
        NC_ASSERT(!error.reason && bytes[0]==0xa5 && bytes[NC_CONFIG_TEXT_MAX+1]==0xa5);
        nc_config *config=NULL; nc_config_error parse_error={0};
        NC_ASSERT(nc_config_parse((nc_span){out.data,out.len},&config,&parse_error)==NC_OK);
        NC_ASSERT(config); nc_config_free(config);
    }
    nc_wipe(bytes,NC_CONFIG_TEXT_MAX+2); free(bytes);
}
static void vpn_symbolic_failure_fixtures(void) {
    uint8_t *bytes=malloc(NC_CONFIG_TEXT_MAX+2); NC_ASSERT(bytes);
    for (size_t i=0;i<nc_config_vpn_failure_count;++i) {
        const nc_config_vpn_failure *f=&nc_config_vpn_failures[i];
        memset(bytes,0xa5,NC_CONFIG_TEXT_MAX+2);
        nc_buf out={bytes+1,NC_CONFIG_TEXT_MAX,99}; nc_config_line_error error={"old"};
        nc_status status=nc_config_line_decode(text_span(f->line),&out,&error);
        if (status!=f->status || !error.reason || strcmp(error.reason,f->reason)) {
            fprintf(stderr,"vpn fixture=%s status=%u reason=%s expected=%s\n",f->name,(unsigned)status,error.reason ? error.reason : "none",f->reason);
            NC_ASSERT(false);
        }
        NC_ASSERT(!out.len && bytes[0]==0xa5 && bytes[NC_CONFIG_TEXT_MAX+1]==0xa5);
    }
    nc_wipe(bytes,NC_CONFIG_TEXT_MAX+2); free(bytes);
}
static void vpn_base64_limits_and_capacity(void) {
    refuse(text_span("vpn://A"),NC_INVALID,"base64_length");
    refuse(text_span("vpn://AB"),NC_INVALID,"base64_tail");
    refuse(text_span("vpn://AAB"),NC_INVALID,"base64_tail");
    refuse(text_span("vpn://AA+_"),NC_INVALID,"base64_character");
    refuse(text_span("vpn://e30==="),NC_INVALID,"base64_padding");
    refuse(text_span("vpn://e=30"),NC_INVALID,"base64_padding");
    char *large=malloc(NC_CONFIG_LINE_MAX+2); NC_ASSERT(large);
    memset(large,'A',NC_CONFIG_LINE_MAX+1); memcpy(large,"vpn://",6);
    refuse((nc_span){(const uint8_t *)large,NC_CONFIG_LINE_MAX+1},NC_LIMIT,"line_limit");
    nc_wipe(large,NC_CONFIG_LINE_MAX+2); free(large);
    uint8_t guarded[3]={0xa5,0xa5,0xa5}; nc_buf out={guarded+1,1,0}; nc_config_line_error error={0};
    NC_ASSERT(nc_config_line_decode(text_span(nc_config_vpn_fixtures[0].line),&out,&error)==NC_LIMIT);
    NC_ASSERT(!out.len && error.reason && !strcmp(error.reason,"output_capacity"));
    NC_ASSERT(guarded[0]==0xa5 && !guarded[1] && guarded[2]==0xa5);
}
static void vpn_every_truncation_and_compressed_bit_flip(void) {
    const nc_config_vpn_fixture *f=&nc_config_vpn_fixtures[0];
    size_t len=strlen(f->line); char *line=malloc(len+5); NC_ASSERT(line);
    uint8_t *output=malloc(NC_CONFIG_TEXT_MAX+2); NC_ASSERT(output);
    uint8_t raw[4096]; size_t raw_len=fixture_vpn_payload(f->line,raw,sizeof raw);
    memcpy(line,f->line,len+1);
    for (size_t i=0;i<len;++i) {
        nc_buf out={output+1,NC_CONFIG_TEXT_MAX,0}; nc_config_line_error error={0};
        NC_ASSERT(nc_config_line_decode((nc_span){(const uint8_t *)line,i},&out,&error)!=NC_OK);
        NC_ASSERT(!out.len && error.reason);
    }
    for (size_t i=0;i<raw_len;++i) {
        size_t n=base64_vpn(raw,i,line,len+5);
        nc_buf out={output+1,NC_CONFIG_TEXT_MAX,0}; nc_config_line_error error={0};
        NC_ASSERT(nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error)!=NC_OK);
        NC_ASSERT(!out.len && error.reason);
    }
    for (size_t i=0;i<raw_len;++i) for (unsigned bit=0;bit<8;++bit) {
        raw[i]^=(uint8_t)(1u<<bit);
        size_t n=base64_vpn(raw,raw_len,line,len+5);
        output[0]=0xa5; output[NC_CONFIG_TEXT_MAX+1]=0xa5;
        nc_buf out={output+1,NC_CONFIG_TEXT_MAX,0}; nc_config_line_error error={0};
        nc_status status=nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error);
        /* Ignored RFC 1951 padding bits can change without changing the text. */
        if (status==NC_OK) NC_ASSERT(out.len==strlen(f->text) && !memcmp(out.data,f->text,out.len));
        else NC_ASSERT(!out.len && error.reason);
        NC_ASSERT(output[0]==0xa5 && output[NC_CONFIG_TEXT_MAX+1]==0xa5);
        raw[i]^=(uint8_t)(1u<<bit);
    }
    nc_wipe(output,NC_CONFIG_TEXT_MAX+2); nc_wipe(raw,sizeof raw); nc_wipe(line,len+5); free(output); free(line);
}
static void vpn_random_inputs_100000_fixed_seed(void) {
    uint32_t seed=UINT32_C(0x032b13a7);
    uint8_t raw[512]; char line[4096];
    uint8_t *output=malloc(NC_CONFIG_TEXT_MAX+2); NC_ASSERT(output);
    for (unsigned iteration=0;iteration<100000;++iteration) {
        size_t len=random_word(&seed)%sizeof raw;
        for (size_t i=0;i<len;++i) raw[i]=(uint8_t)random_word(&seed);
        size_t n;
        if (iteration%4==0) {
            /* Arbitrary bytes, with and without a candidate top-level object. */
            if (len && iteration%8==0) raw[0]='{';
            n=base64_vpn(raw,len,line,sizeof line);
        } else if (iteration%4==1) {
            /* Deep paths: mutate grammar-valid compressed or raw fixtures. */
            size_t index=random_word(&seed)%nc_config_vpn_fixture_count;
            const char *value=nc_config_vpn_fixtures[index].line;
            if (strlen(value)>=sizeof line) value=nc_config_vpn_fixtures[0].line;
            n=strlen(value); memcpy(line,value,n+1);
            for (unsigned j=0;j<1+iteration%5;++j) {
                size_t at=6+random_word(&seed)%(n-6);
                line[at]^=(char)(1u<<(random_word(&seed)%8));
            }
        } else if (iteration%4==2) {
            const nc_config_vpn_failure *f=&nc_config_vpn_failures[random_word(&seed)%nc_config_vpn_failure_count];
            n=strlen(f->line); NC_ASSERT(n<sizeof line); memcpy(line,f->line,n+1);
            if (iteration%16==2) n=random_word(&seed)%(n+1);
        } else {
            /* A root object with random UTF-8, escapes, number and nesting bytes. */
            static const char alphabet[]="{}[],:\\\"0123456789eE+-truefalsnuxabcdef \t\n\r";
            if (!len) len=1;
            raw[0]='{';
            for (size_t i=1;i<len;++i) raw[i]=(uint8_t)alphabet[random_word(&seed)%(sizeof alphabet-1)];
            n=base64_vpn(raw,len,line,sizeof line);
        }
        size_t cap=iteration%3 ? NC_CONFIG_TEXT_MAX : random_word(&seed)%1024;
        output[0]=0xa5; output[cap+1]=0xa5;
        nc_buf out={output+1,cap,0}; nc_config_line_error error={0};
        nc_status status=nc_config_line_decode((nc_span){(const uint8_t *)line,n},&out,&error);
        NC_ASSERT(output[0]==0xa5 && output[cap+1]==0xa5 && out.len<=cap && out.len<=NC_CONFIG_TEXT_MAX);
        if (status!=NC_OK) NC_ASSERT(!out.len && error.reason);
    }
    nc_wipe(output,NC_CONFIG_TEXT_MAX+2); nc_wipe(raw,sizeof raw); nc_wipe(line,sizeof line); free(output);
}

static void decoder_single_allocation_fault_and_wipe(void) {
    const char *lines[]={nc_config_line_fixtures[0].line,
                         nc_config_vpn_fixtures[0].line,
                         nc_config_vpn_fixtures[1].line};
    uint8_t *output=malloc(NC_CONFIG_TEXT_MAX); NC_ASSERT(output);
    for (size_t i=0;i<sizeof lines/sizeof lines[0];++i) {
        nc_test_parser_fault(1);
        nc_buf out={output,NC_CONFIG_TEXT_MAX,99}; nc_config_line_error error={0};
        NC_ASSERT(nc_config_line_decode(text_span(lines[i]),&out,&error)==NC_NOMEM);
        NC_ASSERT(!out.len && error.reason && !strcmp(error.reason,"nomem"));
        NC_ASSERT(!nc_test_parser_live());
        /* Fault at allocation two must remain unhit: there is one work block.
         * The test allocator verifies every byte is wiped before every free. */
        nc_test_parser_fault(2);
        NC_ASSERT(nc_config_line_decode(text_span(lines[i]),&out,&error)==NC_OK);
        NC_ASSERT(out.len && !error.reason && !nc_test_parser_live());
        nc_test_parser_fault(0);
    }
    for (size_t i=0;i<nc_config_vpn_failure_count;++i) {
        const nc_config_vpn_failure *f=&nc_config_vpn_failures[i];
        if (strcmp(f->reason,"config_placeholder")) continue;
        memset(output,0xa5,NC_CONFIG_TEXT_MAX);
        nc_buf out={output,NC_CONFIG_TEXT_MAX,0}; nc_config_line_error error={0};
        NC_ASSERT(nc_config_line_decode(text_span(f->line),&out,&error)==NC_INVALID);
        NC_ASSERT(!out.len && !output[0] && !nc_test_parser_live());
    }
    nc_test_parser_fault(0); nc_wipe(output,NC_CONFIG_TEXT_MAX); free(output);
}

const nc_test_case nc_config_line_tests[]={
    {"config_line","decoder_single_allocation_fault_and_wipe",decoder_single_allocation_fault_and_wipe},
    {"config_line","vpn_python_golden_profiles",vpn_python_golden_profiles},
    {"config_line","vpn_symbolic_failure_fixtures",vpn_symbolic_failure_fixtures},
    {"config_line","vpn_base64_limits_and_capacity",vpn_base64_limits_and_capacity},
    {"config_line","vpn_every_truncation_and_compressed_bit_flip",vpn_every_truncation_and_compressed_bit_flip},
    {"config_line","vpn_random_inputs_100000_fixed_seed",vpn_random_inputs_100000_fixed_seed},
    {"config_line","golden_profiles_and_block_types",golden_profiles_and_block_types},
    {"config_line","strict_base64_and_prefix_reasons",strict_base64_and_prefix_reasons},
    {"config_line","raw_block_and_truncation_reasons",raw_block_and_truncation_reasons},
    {"config_line","invalid_huffman_trees_have_distinct_reasons",invalid_huffman_trees_have_distinct_reasons},
    {"config_line","reserved_symbols_and_dictionary_distance",reserved_symbols_and_dictionary_distance},
    {"config_line","valid_empty_dynamic_and_multiple_blocks",valid_empty_dynamic_and_multiple_blocks},
    {"config_line","dictionary_overlap_and_full_window_distances",dictionary_overlap_and_full_window_distances},
    {"config_line","output_limits_and_wipe_before_failure",output_limits_and_wipe_before_failure},
    {"config_line","every_truncation_and_bit_flip_is_bounded",every_truncation_and_bit_flip_is_bounded},
    {"config_line","random_inputs_100000_fixed_seed",random_inputs_100000_fixed_seed},
};
const size_t nc_config_line_test_count=sizeof nc_config_line_tests/sizeof nc_config_line_tests[0];
