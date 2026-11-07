/* Diagnostic-only syscall JSON. Publication occurs after observer finish. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "syscall_writer_contract.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(NC_SYSCALL_SITE_COUNT==6 && NC_SYSCALL_DIAG_BINS==6,
               "fixed syscall report schema required");

typedef struct {
    int fd;
    size_t used,total;
    nc_status status;
    char bytes[8192];
} json_writer;

static void flush(json_writer *w) {
    size_t offset=0;
    while (w->status==NC_OK && offset<w->used) {
        ssize_t n=write(w->fd,w->bytes+offset,w->used-offset);
        /* No retry after an error, including EINTR; positive partial writes
         * advance within this single bounded file publication. */
        if (n<=0) { w->status=NC_SYS;break; }
        offset+=(size_t)n;
    }
    if (w->status==NC_OK) w->used=0;
}
static void append(json_writer *w,const char *data,size_t bytes) {
    if (w->status!=NC_OK) return;
    if (bytes>NC_SYSCALL_DIAG_JSON_LIMIT-w->total) { w->status=NC_LIMIT;return; }
    w->total+=bytes;
    while (bytes && w->status==NC_OK) {
        size_t n=sizeof w->bytes-w->used;
        if (n>bytes) n=bytes;
        memcpy(w->bytes+w->used,data,n);w->used+=n;data+=n;bytes-=n;
        if (w->used==sizeof w->bytes) flush(w);
    }
}
static void text(json_writer *w,const char *literal) { append(w,literal,strlen(literal)); }
/* Fixed literals or strict validated public ASCII/hex binding strings only. */
static void quoted(json_writer *w,const char *literal) { text(w,"\"");text(w,literal);text(w,"\""); }
static void key(json_writer *w,bool *first,const char *name) {
    if (!*first) text(w,",");
    *first=false;quoted(w,name);text(w,":");
}
static void unsigned_number(json_writer *w,uint64_t number) {
    char buffer[32];int n=snprintf(buffer,sizeof buffer,"%"PRIu64,number);
    if (n<=0 || (size_t)n>=sizeof buffer) { w->status=NC_SYS;return; }
    append(w,buffer,(size_t)n);
}
static void ufield(json_writer *w,bool *first,const char *name,uint64_t value) { key(w,first,name);unsigned_number(w,value); }
static void bfield(json_writer *w,bool *first,const char *name,bool value) { key(w,first,name);text(w,value?"true":"false"); }

static void bracket_json(json_writer *w,const nc_syscall_bracket *r) {
    bool first=true;text(w,"{");
    ufield(w,&first,"attempts",r->attempts);ufield(w,&first,"valid",r->valid);
    ufield(w,&first,"failed",r->failed);ufield(w,&first,"zero_cpu",r->zero_cpu);
    ufield(w,&first,"zero_wall",r->zero_wall);
    ufield(w,&first,"cpu_sum_ns",r->cpu_sum_ns);ufield(w,&first,"cpu_max_ns",r->cpu_max_ns);
    ufield(w,&first,"user_sum_ns",r->user_sum_ns);ufield(w,&first,"user_max_ns",r->user_max_ns);
    ufield(w,&first,"system_sum_ns",r->system_sum_ns);ufield(w,&first,"system_max_ns",r->system_max_ns);
    ufield(w,&first,"wall_sum_ns",r->wall_sum_ns);ufield(w,&first,"wall_max_ns",r->wall_max_ns);
    key(w,&first,"cpu_bins");text(w,"[");
    for(unsigned i=0;i<NC_SYSCALL_DIAG_BINS;++i){if(i)text(w,",");unsigned_number(w,r->cpu_bins[i]);}
    text(w,"]");key(w,&first,"wall_bins");text(w,"[");
    for(unsigned i=0;i<NC_SYSCALL_DIAG_BINS;++i){if(i)text(w,",");unsigned_number(w,r->wall_bins[i]);}
    text(w,"]}");
}
static void bucket_json(json_writer *w,const nc_syscall_sample_bucket *r) {
    bool first=true;text(w,"{");
    ufield(w,&first,"pair_attempts",r->pair_attempts);ufield(w,&first,"pair_valid",r->pair_valid);
    ufield(w,&first,"pair_failed",r->pair_failed);ufield(w,&first,"real_first",r->real_first);
    ufield(w,&first,"noop_first",r->noop_first);key(w,&first,"real");bracket_json(w,&r->real);
    key(w,&first,"noop");bracket_json(w,&r->noop);text(w,"}");
}
static void channel_json(json_writer *w,const nc_syscall_channel *r,unsigned site) {
    static const char *const sites[]={"udp_recv","tun_write","tun_read","poll_zero","poll_wait","udp_send"};
    bool first=true;text(w,"{");key(w,&first,"site");quoted(w,sites[site]);
    ufield(w,&first,"calls",r->calls);ufield(w,&first,"positive",r->positive);
    ufield(w,&first,"zero",r->zero);ufield(w,&first,"negative",r->negative);
    ufield(w,&first,"negative_eintr",r->negative_eintr);ufield(w,&first,"negative_eagain",r->negative_eagain);
    ufield(w,&first,"negative_other",r->negative_other);key(w,&first,"cold");bucket_json(w,&r->cold);
    key(w,&first,"steady");bucket_json(w,&r->steady);text(w,"}");
}
static void binding_json(json_writer *w,const nc_syscall_binding *r) {
    bool first=true;text(w,"{");
    key(w,&first,"source_commit");quoted(w,r->source_commit);
    key(w,&first,"input_digest");quoted(w,r->input_digest);
    key(w,&first,"executable_sha256");quoted(w,r->executable_sha256);
    key(w,&first,"manifest_sha256");quoted(w,r->manifest_sha256);
    key(w,&first,"run_id");quoted(w,r->run_id);
    key(w,&first,"native_run_id");quoted(w,r->native_run_id);text(w,"}");
}
static void report_json(json_writer *w,const nc_syscall_report *r,const nc_syscall_binding *binding) {
    bool first=true;text(w,"{");ufield(w,&first,"schema",r->schema);
    key(w,&first,"kind");quoted(w,NC_SYSCALL_WRITER_KIND);ufield(w,&first,"stride",r->stride);
    ufield(w,&first,"report_capacity",NC_SYSCALL_DIAG_JSON_LIMIT);
    bfield(w,&first,"pc",false);bfield(w,&first,"affinity",false);
    key(w,&first,"binding");binding_json(w,binding);
    key(w,&first,"quality");text(w,"{");bool quality_first=true;
    bfield(w,&quality_first,"begun",r->begun);bfield(w,&quality_first,"finished",r->finished);
    bfield(w,&quality_first,"lifetime_wall_valid",r->lifetime_wall_valid);
    bfield(w,&quality_first,"thread_usage_valid",r->thread_usage_valid);
    bfield(w,&quality_first,"saturated",r->saturated);
    ufield(w,&quality_first,"invalid_site",r->invalid_site);ufield(w,&quality_first,"nested_entry",r->nested_entry);
    ufield(w,&quality_first,"invalid_token",r->invalid_token);ufield(w,&quality_first,"probe_failures",r->probe_failures);
    ufield(w,&quality_first,"invalid_delta",r->invalid_delta);ufield(w,&quality_first,"counter_saturations",r->counter_saturations);
    text(w,"}");key(w,&first,"lifetime");text(w,"{");bool lifetime_first=true;
    ufield(w,&lifetime_first,"begin_mono_ns",r->begin_mono_ns);ufield(w,&lifetime_first,"end_mono_ns",r->end_mono_ns);
    ufield(w,&lifetime_first,"thread_user_ns",r->thread_user_ns);ufield(w,&lifetime_first,"thread_system_ns",r->thread_system_ns);
    text(w,"}");key(w,&first,"channels");text(w,"[");
    for(unsigned i=0;i<NC_SYSCALL_SITE_COUNT;++i){if(i)text(w,",");channel_json(w,&r->channels[i],i);}
    text(w,"]}\n");
}
static bool fixed_hex(const char *s,size_t digits) {
    for(size_t i=0;i<digits;++i)if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return false;
    return s[digits]==0;
}
static bool alnum_ascii(char c) {
    return (c>='0'&&c<='9')||(c>='A'&&c<='Z')||(c>='a'&&c<='z');
}
static bool public_id(const char *s) {
    if(!alnum_ascii(s[0]))return false;
    for(size_t i=1;i<=NC_SYSCALL_WRITER_ID_CAP;++i){
        if(!s[i])return true;
        if(i==NC_SYSCALL_WRITER_ID_CAP||(!alnum_ascii(s[i])&&s[i]!='_'&&s[i]!='.'&&s[i]!='-'))return false;
    }
    return false;
}
static bool valid_binding(const nc_syscall_binding *r) {
    return fixed_hex(r->source_commit,40)&&fixed_hex(r->input_digest,64)&&
           fixed_hex(r->executable_sha256,64)&&fixed_hex(r->manifest_sha256,64)&&
           public_id(r->run_id)&&public_id(r->native_run_id);
}
static bool valid_report(const nc_syscall_report *r) {
    return r->schema==NC_SYSCALL_DIAG_SCHEMA&&r->stride==NC_SYSCALL_DIAG_STRIDE&&
           r->begun&&r->finished&&(!r->lifetime_wall_valid||r->end_mono_ns>=r->begin_mono_ns);
}
static bool same_inode(const struct stat *a,const struct stat *b,nlink_t links) {
    return S_ISREG(b->st_mode) && a->st_dev==b->st_dev && a->st_ino==b->st_ino &&
           a->st_uid==b->st_uid && a->st_gid==b->st_gid && b->st_uid==geteuid() && b->st_nlink==links;
}
static bool file_matches(int dirfd,const char *name,int fd,const struct stat *identity,nlink_t links,off_t bytes) {
    struct stat opened,path;
    return fstat(fd,&opened)==0 && fstatat(dirfd,name,&path,AT_SYMLINK_NOFOLLOW)==0 &&
           same_inode(identity,&opened,links) && same_inode(identity,&path,links) &&
           (opened.st_mode&07777)==0600 && (path.st_mode&07777)==0600 &&
           opened.st_size==bytes && path.st_size==bytes;
}
static nc_status absent(int dirfd,const char *name) {
    struct stat st;
    if (fstatat(dirfd,name,&st,AT_SYMLINK_NOFOLLOW)==0) return NC_AGAIN;
    return errno==ENOENT ? NC_OK:NC_SYS;
}

nc_status nc_syscall_diag_write_report(const nc_syscall_report *r,int dirfd,const nc_syscall_binding *binding) {
    if (!r || !binding || dirfd<0 || !valid_report(r) || !valid_binding(binding)) return NC_INVALID;
    struct stat directory;
    if (fstat(dirfd,&directory)<0 || !S_ISDIR(directory.st_mode) || directory.st_uid!=geteuid() ||
        (directory.st_mode&07777)!=0700 || !directory.st_nlink) return NC_INVALID;
    nc_status status=absent(dirfd,NC_SYSCALL_WRITER_TEMP);
    if (status!=NC_OK) return status;
    status=absent(dirfd,NC_SYSCALL_WRITER_FINAL);if (status!=NC_OK) return status;
    int fd=openat(dirfd,NC_SYSCALL_WRITER_TEMP,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return errno==EEXIST ? NC_AGAIN:NC_SYS;
    struct stat identity;bool identified=false,published=false;
    status=NC_SYS;
    if (fstat(fd,&identity)<0 || !S_ISREG(identity.st_mode) || identity.st_uid!=geteuid() || identity.st_nlink!=1 || identity.st_size!=0) goto done;
    identified=true;
    if (fchmod(fd,0600)<0 || !file_matches(dirfd,NC_SYSCALL_WRITER_TEMP,fd,&identity,1,0)) goto done;
    json_writer writer={.fd=fd,.status=NC_OK};
    report_json(&writer,r,binding);flush(&writer);
    if (writer.status!=NC_OK) { status=writer.status;goto done; }
    if (!writer.total || writer.total>NC_SYSCALL_DIAG_JSON_LIMIT || fsync(fd)<0 ||
        !file_matches(dirfd,NC_SYSCALL_WRITER_TEMP,fd,&identity,1,(off_t)writer.total)) goto done;
    if (linkat(dirfd,NC_SYSCALL_WRITER_TEMP,dirfd,NC_SYSCALL_WRITER_FINAL,0)<0) {
        status=errno==EEXIST ? NC_AGAIN:NC_SYS;goto done;
    }
    published=true;
    if (!file_matches(dirfd,NC_SYSCALL_WRITER_TEMP,fd,&identity,2,(off_t)writer.total) ||
        !file_matches(dirfd,NC_SYSCALL_WRITER_FINAL,fd,&identity,2,(off_t)writer.total)) goto done;
    if (unlinkat(dirfd,NC_SYSCALL_WRITER_TEMP,0)<0) goto done;
    if (!file_matches(dirfd,NC_SYSCALL_WRITER_FINAL,fd,&identity,1,(off_t)writer.total) || fsync(dirfd)<0 ||
        !file_matches(dirfd,NC_SYSCALL_WRITER_FINAL,fd,&identity,1,(off_t)writer.total)) goto done;
    status=NC_OK;
done:
    if (!published && identified) {
        struct stat current;
        /* Never remove a replacement or an inode with foreign hardlinks. The
         * caller owns this private directory and permits no concurrent writer. */
        if (fstatat(dirfd,NC_SYSCALL_WRITER_TEMP,&current,AT_SYMLINK_NOFOLLOW)==0 && same_inode(&identity,&current,1)) {
            if (unlinkat(dirfd,NC_SYSCALL_WRITER_TEMP,0)<0 || fsync(dirfd)<0) status=NC_SYS;
        } else status=NC_SYS;
    }
    /* After link publication no failure branch removes or rewrites FINAL. */
    if (close(fd)<0) status=NC_SYS;
    return status;
}
