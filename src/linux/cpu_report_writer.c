/* Diagnostic-only explicit-field writer. Call after sampler teardown. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "writer_contract.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
    if (bytes>NC_CPU_REPORT_CAP-w->total) { w->status=NC_LIMIT;return; }
    w->total+=bytes;
    while (bytes && w->status==NC_OK) {
        size_t n=sizeof w->bytes-w->used;
        if (n>bytes) n=bytes;
        memcpy(w->bytes+w->used,data,n);w->used+=n;data+=n;bytes-=n;
        if (w->used==sizeof w->bytes) flush(w);
    }
}
static void text(json_writer *w,const char *literal) { append(w,literal,strlen(literal)); }
/* Only fixed ASCII literals use this function. All arbitrary bytes use hex. */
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
static void signed_number(json_writer *w,int64_t number) {
    char buffer[32];int n=snprintf(buffer,sizeof buffer,"%"PRId64,number);
    if (n<=0 || (size_t)n>=sizeof buffer) { w->status=NC_SYS;return; }
    append(w,buffer,(size_t)n);
}
static void ufield(json_writer *w,bool *first,const char *name,uint64_t value) { key(w,first,name);unsigned_number(w,value); }
static void ifield(json_writer *w,bool *first,const char *name,int64_t value) { key(w,first,name);signed_number(w,value); }
static void bfield(json_writer *w,bool *first,const char *name,bool value) { key(w,first,name);text(w,value?"true":"false"); }
static void hex_bytes(json_writer *w,const unsigned char *bytes,size_t count) {
    static const char digits[]="0123456789abcdef";
    for (size_t i=0;i<count && w->status==NC_OK;++i) {
        char pair[2]={digits[bytes[i]>>4],digits[bytes[i]&15]};append(w,pair,sizeof pair);
    }
}
static void hex_word(json_writer *w,uint32_t value) {
    static const char digits[]="0123456789abcdef";char result[8];
    for (unsigned i=0;i<8;++i) result[i]=digits[(value>>(28-4*i))&15];
    append(w,result,sizeof result);
}
static void usage_json(json_writer *w,const nc_cpu_usage *r) {
    bool first=true;text(w,"{");
    bfield(w,&first,"available",r->available);ifield(w,&first,"error",r->error);
    ufield(w,&first,"user_us",r->user_us);ufield(w,&first,"system_us",r->system_us);
    ufield(w,&first,"nvcsw",r->nvcsw);ufield(w,&first,"nivcsw",r->nivcsw);text(w,"}");
}
static void endpoint_json(json_writer *w,const nc_endpoint *e) {
    text(w,"{\"ipv4\":\"");hex_bytes(w,e->ipv4,sizeof e->ipv4);
    text(w,"\",\"port\":");unsigned_number(w,e->port);text(w,"}");
}
static void checkpoint_json(json_writer *w,const nc_cpu_checkpoint *r) {
    bool first=true;text(w,"{");
    ufield(w,&first,"before_ns",r->before_ns);ufield(w,&first,"after_ns",r->after_ns);
    ufield(w,&first,"generation",r->generation);ifield(w,&first,"fd",r->fd);
    key(w,&first,"local");endpoint_json(w,&r->local);
    bfield(w,&first,"peer_available",r->peer_available);key(w,&first,"peer");
    if (r->peer_available) endpoint_json(w,&r->peer);else text(w,"null");
    bfield(w,&first,"incoming_cpu_available",r->incoming_cpu_available);
    ifield(w,&first,"incoming_cpu",r->incoming_cpu);ifield(w,&first,"incoming_cpu_error",r->incoming_cpu_error);
    bfield(w,&first,"executing_cpu_available",r->executing_cpu_available);
    ifield(w,&first,"executing_cpu",r->executing_cpu);ifield(w,&first,"executing_cpu_error",r->executing_cpu_error);
    bfield(w,&first,"cookie_available",r->cookie_available);ufield(w,&first,"cookie",r->cookie);
    ifield(w,&first,"cookie_error",r->cookie_error);
    key(w,&first,"process");usage_json(w,&r->process);key(w,&first,"thread");usage_json(w,&r->thread);
    ufield(w,&first,"sample_index",r->sample_index);text(w,"}");
}
static void report_json(json_writer *w,const nc_cpu_diag_report *r,const nc_cpu_io_notes *notes) {
    bool first=true;text(w,"{");ufield(w,&first,"schema",r->schema);
    key(w,&first,"kind");quoted(w,NC_CPU_WRITER_KIND);
    ufield(w,&first,"hertz",r->hertz);ufield(w,&first,"capacity",r->capacity);
    ufield(w,&first,"checkpoint_capacity",NC_CPU_CHECKPOINT_CAP);
    ufield(w,&first,"proc_capacity",NC_CPU_PROC_CAP);ufield(w,&first,"report_capacity",NC_CPU_REPORT_CAP);
    ufield(w,&first,"sample_count",r->sample_count);ufield(w,&first,"checkpoint_count",r->checkpoint_count);
    ufield(w,&first,"signals_received",r->signals_received);bfield(w,&first,"overflow",r->overflow);
    bfield(w,&first,"checkpoint_overflow",r->checkpoint_overflow);bfield(w,&first,"pc_supported",r->pc_supported);
    key(w,&first,"restoration");text(w,"{");bool restore_first=true;
    bfield(w,&restore_first,"handler_restored",r->handler_restored);
    bfield(w,&restore_first,"timer_restored",r->timer_restored);bfield(w,&restore_first,"mask_restored",r->mask_restored);
    bfield(w,&restore_first,"pending_at_entry",r->pending_at_entry);bfield(w,&restore_first,"pending_at_exit",r->pending_at_exit);text(w,"}");
    ifield(w,&first,"pid",r->pid);ifield(w,&first,"tid",r->tid);
    ufield(w,&first,"begin_ns",r->begin_ns);ufield(w,&first,"end_ns",r->end_ns);
    key(w,&first,"process");text(w,"[");usage_json(w,&r->process[0]);text(w,",");usage_json(w,&r->process[1]);text(w,"]");
    key(w,&first,"thread");text(w,"[");usage_json(w,&r->thread[0]);text(w,",");usage_json(w,&r->thread[1]);text(w,"]");
    key(w,&first,"proc");text(w,"[");
    for (unsigned i=0;i<4 && w->status==NC_OK;++i) {
        if (i) text(w,",");
        const nc_cpu_proc *p=&r->proc[i];bool f=true;text(w,"{");
        key(w,&f,"path");quoted(w,i<2?"/proc/interrupts":"/proc/softirqs");
        key(w,&f,"phase");quoted(w,(i&1)?"after":"before");
        bfield(w,&f,"available",p->available);bfield(w,&f,"truncated",p->truncated);
        ifield(w,&f,"error",p->error);ufield(w,&f,"bytes",p->bytes);
        key(w,&f,"raw_hex");text(w,"\"");hex_bytes(w,p->raw,p->bytes);text(w,"\"}");
    }
    text(w,"]");key(w,&first,"samples");text(w,"[");
    for (uint32_t i=0;i<r->sample_count && w->status==NC_OK;++i) {
        if (i) text(w,",");
        text(w,"\"");hex_word(w,r->samples[i].pc);hex_word(w,r->samples[i].cpsr);text(w,"\"");
    }
    text(w,"]");key(w,&first,"checkpoints");text(w,"[");
    for (uint32_t i=0;i<r->checkpoint_count && w->status==NC_OK;++i) {
        if (i) text(w,",");checkpoint_json(w,&r->checkpoints[i]);
    }
    text(w,"]");key(w,&first,"io_notes");text(w,"{\"returned_eintr\":[");
    for (unsigned i=0;i<6;++i) { if (i) text(w,",");unsigned_number(w,notes->returned_eintr[i]); }
    text(w,"]");bool io_first=false;bfield(w,&io_first,"saturated",notes->saturated);
    ufield(w,&io_first,"checkpoint_failures",notes->checkpoint_failures);text(w,"}}\n");
}

static bool valid_report(const nc_cpu_diag_report *r) {
    if (r->schema!=1 || r->hertz!=NC_CPU_HZ || r->capacity!=NC_CPU_PC_CAP ||
        r->sample_count>NC_CPU_PC_CAP || r->checkpoint_count>NC_CPU_CHECKPOINT_CAP || r->end_ns<r->begin_ns) return false;
    for (unsigned i=0;i<4;++i) if (r->proc[i].bytes>NC_CPU_PROC_CAP) return false;
    for (uint32_t i=0;i<r->checkpoint_count;++i) {
        const nc_cpu_checkpoint *p=&r->checkpoints[i];
        if (p->sample_index>r->sample_count || p->after_ns<p->before_ns) return false;
    }
    return true;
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

nc_status nc_cpu_diag_write_report(const nc_cpu_diag_report *r,int dirfd,const nc_cpu_io_notes *notes) {
    if (!r || !notes || dirfd<0 || !valid_report(r)) return NC_INVALID;
    struct stat directory;
    if (fstat(dirfd,&directory)<0 || !S_ISDIR(directory.st_mode) || directory.st_uid!=geteuid() ||
        (directory.st_mode&07777)!=0700 || !directory.st_nlink) return NC_INVALID;
    nc_status status=absent(dirfd,NC_CPU_WRITER_TEMP);
    if (status!=NC_OK) return status;
    status=absent(dirfd,NC_CPU_WRITER_FINAL);if (status!=NC_OK) return status;
    int fd=openat(dirfd,NC_CPU_WRITER_TEMP,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return errno==EEXIST ? NC_AGAIN:NC_SYS;
    struct stat identity;bool identified=false,published=false;
    status=NC_SYS;
    if (fstat(fd,&identity)<0 || !S_ISREG(identity.st_mode) || identity.st_uid!=geteuid() || identity.st_nlink!=1 || identity.st_size!=0) goto done;
    identified=true;
    if (fchmod(fd,0600)<0 || !file_matches(dirfd,NC_CPU_WRITER_TEMP,fd,&identity,1,0)) goto done;
    json_writer writer={.fd=fd,.status=NC_OK};
    report_json(&writer,r,notes);flush(&writer);
    if (writer.status!=NC_OK) { status=writer.status;goto done; }
    if (!writer.total || writer.total>NC_CPU_REPORT_CAP || fsync(fd)<0 ||
        !file_matches(dirfd,NC_CPU_WRITER_TEMP,fd,&identity,1,(off_t)writer.total)) goto done;
    if (linkat(dirfd,NC_CPU_WRITER_TEMP,dirfd,NC_CPU_WRITER_FINAL,0)<0) {
        status=errno==EEXIST ? NC_AGAIN:NC_SYS;goto done;
    }
    published=true;
    if (!file_matches(dirfd,NC_CPU_WRITER_TEMP,fd,&identity,2,(off_t)writer.total) ||
        !file_matches(dirfd,NC_CPU_WRITER_FINAL,fd,&identity,2,(off_t)writer.total)) goto done;
    if (unlinkat(dirfd,NC_CPU_WRITER_TEMP,0)<0) goto done;
    if (!file_matches(dirfd,NC_CPU_WRITER_FINAL,fd,&identity,1,(off_t)writer.total) || fsync(dirfd)<0 ||
        !file_matches(dirfd,NC_CPU_WRITER_FINAL,fd,&identity,1,(off_t)writer.total)) goto done;
    status=NC_OK;
done:
    if (!published && identified) {
        struct stat current;
        /* Never remove a replacement or an inode with foreign hardlinks. The
         * caller owns this private directory and permits no concurrent writer. */
        if (fstatat(dirfd,NC_CPU_WRITER_TEMP,&current,AT_SYMLINK_NOFOLLOW)==0 && same_inode(&identity,&current,1)) {
            if (unlinkat(dirfd,NC_CPU_WRITER_TEMP,0)<0 || fsync(dirfd)<0) status=NC_SYS;
        } else status=NC_SYS;
    }
    /* After link publication no failure branch removes or rewrites FINAL. */
    if (close(fd)<0) status=NC_SYS;
    return status;
}
