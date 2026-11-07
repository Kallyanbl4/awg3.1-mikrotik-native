#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "udp_namespace_diag.h"
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct nc_udpns_word { const char *bytes; size_t length; };
static const char *const nc_udpns_names[NC_UDPNS_COUNT]={
    "RcvbufErrors","InErrors","InCsumErrors","MemErrors","InDatagrams","NoPorts"
};
static bool nc_udpns_space(char c) { return c==' ' || c=='\t'; }
static bool nc_udpns_word_next(const char **at,const char *end,struct nc_udpns_word *word) {
    const char *p=*at;
    while(p<end && nc_udpns_space(*p))++p;
    if(p==end) { *at=p; return false; }
    word->bytes=p;
    while(p<end && !nc_udpns_space(*p))++p;
    word->length=(size_t)(p-word->bytes);*at=p;return true;
}
static bool nc_udpns_name(struct nc_udpns_word word) {
    if(!word.length || word.length>63)return false;
    for(size_t i=0;i<word.length;++i) {
        unsigned char c=(unsigned char)word.bytes[i];
        if((c>='A' && c<='Z') || (c>='a' && c<='z'))continue;
        if(i && ((c>='0' && c<='9') || c=='_'))continue;
        return false;
    }
    return true;
}
static bool nc_udpns_equal(struct nc_udpns_word a,struct nc_udpns_word b) {
    return a.length==b.length && !memcmp(a.bytes,b.bytes,a.length);
}
static bool nc_udpns_uint(struct nc_udpns_word word,uint64_t *out) {
    if(!word.length)return false;
    uint64_t value=0;
    for(size_t i=0;i<word.length;++i) {
        unsigned char c=(unsigned char)word.bytes[i];
        if(c<'0' || c>'9')return false;
        unsigned digit=(unsigned)(c-'0');
        if(value>(UINT64_MAX-digit)/10u)return false;
        value=value*10u+digit;
    }
    *out=value;return true;
}
int nc_udpns_parse(const char *text,size_t length,nc_udpns_snapshot *out) {
    int saved=errno;int result=-1;
    if(!out)goto done;
    memset(out,0,sizeof *out);
    if(!text || !length) { out->error_mask=NC_UDPNS_ERR_PARSE;goto done; }
    if(length>NC_UDPNS_TEXT_MAX || text[length-1]!='\n') {
        out->error_mask=NC_UDPNS_ERR_TRUNC;goto done;
    }
    for(size_t i=0;i<length;++i) {
        unsigned char c=(unsigned char)text[i];
        if(c!='\n' && c!='\t' && (c<32 || c>126))goto malformed;
    }
    struct nc_udpns_word names[NC_UDPNS_COLUMN_MAX];size_t columns=0;
    uint64_t values[NC_UDPNS_COUNT]={0};uint32_t mask=0;unsigned stage=0;
    const char *at=text,*end=text+length;
    while(at<end) {
        const char *line=at;
        while(at<end && *at!='\n')++at;
        const char *line_end=at;++at;
        while(line<line_end && nc_udpns_space(*line))++line;
        bool udp=(size_t)(line_end-line)>=4 && !memcmp(line,"Udp:",4);
        if(!udp) { if(stage==1)goto malformed;continue; }
        if(stage==2)goto malformed;
        line+=4;
        if(line==line_end || !nc_udpns_space(*line))goto malformed;
        struct nc_udpns_word word;
        if(stage==0) {
            while(nc_udpns_word_next(&line,line_end,&word)) {
                if(columns==NC_UDPNS_COLUMN_MAX || !nc_udpns_name(word))goto malformed;
                for(size_t n=0;n<columns;++n)if(nc_udpns_equal(word,names[n]))goto malformed;
                names[columns++]=word;
            }
            if(!columns)goto malformed;
            stage=1;
        } else {
            size_t column=0;
            while(nc_udpns_word_next(&line,line_end,&word)) {
                uint64_t value;
                if(column==columns || !nc_udpns_uint(word,&value))goto malformed;
                for(unsigned i=0;i<NC_UDPNS_COUNT;++i) {
                    struct nc_udpns_word known={nc_udpns_names[i],strlen(nc_udpns_names[i])};
                    if(nc_udpns_equal(names[column],known)) { values[i]=value;mask|=1u<<i; }
                }
                ++column;
            }
            if(column!=columns)goto malformed;
            stage=2;
        }
    }
    if(stage!=2)goto malformed;
    memcpy(out->values,values,sizeof values);out->present_mask=mask;result=0;goto done;
malformed:
    out->error_mask=NC_UDPNS_ERR_PARSE;
done:
    errno=saved;return result;
}
static bool nc_udpns_namespace(uint64_t *inode) {
    struct stat info;
    if(stat("/proc/self/ns/net",&info)<0 || !info.st_ino)return false;
    *inode=(uint64_t)info.st_ino;return true;
}
static bool nc_udpns_clock(uint64_t *ns) {
    struct timespec time;
    if(clock_gettime(CLOCK_MONOTONIC,&time)<0 || time.tv_sec<0 || time.tv_nsec<0 ||
       time.tv_nsec>=1000000000L ||
       (uint64_t)time.tv_sec>(UINT64_MAX-(uint64_t)time.tv_nsec)/UINT64_C(1000000000))return false;
    *ns=(uint64_t)time.tv_sec*UINT64_C(1000000000)+(uint64_t)time.tv_nsec;return true;
}
int nc_udpns_read(nc_udpns_snapshot *out) {
    int saved=errno;int result=-1;
    if(!out)goto done;
    memset(out,0,sizeof *out);
    uint64_t before=0,after=0,ns=0;uint32_t errors=0;
    bool before_ok=nc_udpns_namespace(&before);
    char text[NC_UDPNS_TEXT_MAX+1];size_t used=0;bool complete=false;
    int fd=open("/proc/self/net/snmp",O_RDONLY|O_CLOEXEC);
    if(fd<0)errors|=NC_UDPNS_ERR_READ;
    else {
        for(unsigned attempt=0;attempt<NC_UDPNS_READ_ATTEMPTS;++attempt) {
            size_t left=sizeof text-used;
            ssize_t n=read(fd,text+used,left);
            if(n<0) {
                if(errno==EINTR)continue;
                errors|=NC_UDPNS_ERR_READ;break;
            }
            if(!n) { complete=true;break; }
            if((size_t)n>left) { errors|=NC_UDPNS_ERR_READ;break; }
            used+=(size_t)n;
            if(used>NC_UDPNS_TEXT_MAX) { errors|=NC_UDPNS_ERR_TRUNC;break; }
        }
        if(close(fd)<0)errors|=NC_UDPNS_ERR_READ;
        if(!complete && !(errors&(NC_UDPNS_ERR_READ|NC_UDPNS_ERR_TRUNC)))errors|=NC_UDPNS_ERR_READ;
    }
    bool after_ok=nc_udpns_namespace(&after);
    if(!before_ok || !after_ok || before!=after)errors|=NC_UDPNS_ERR_NAMESPACE;
    if(!nc_udpns_clock(&ns))errors|=NC_UDPNS_ERR_CLOCK;
    if(!(errors&(NC_UDPNS_ERR_READ|NC_UDPNS_ERR_TRUNC))) {
        (void)nc_udpns_parse(text,used,out);errors|=out->error_mask;
    }
    out->error_mask=errors;
    if(!(errors&NC_UDPNS_ERR_NAMESPACE))out->namespace_inode=before;
    if(!(errors&NC_UDPNS_ERR_CLOCK))out->monotonic_ns=ns;
    result=errors ? -1 : 0;
done:
    errno=saved;return result;
}
