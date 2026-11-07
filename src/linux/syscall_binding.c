/* Fixed public bootstrap claims; artifact/capture authenticates their bytes. */
#ifdef NC_SYSCALL_ATTRIBUTION_DIAG
#include "syscall_binding_contract.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool same_file(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&
        a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size&&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static bool own_leaf(const struct stat *value) {
    return S_ISREG(value->st_mode)&&(value->st_mode&07777)==0400&&value->st_uid==geteuid()&&value->st_gid==getegid()&&value->st_nlink==1&&value->st_size>0&&(uint64_t)value->st_size<=NC_SYSCALL_BINDING_LIMIT;
}
static bool field(const unsigned char **cursor,const unsigned char *end,const char *key,char *out,size_t capacity) {
    size_t prefix=strlen(key);
    if ((size_t)(end-*cursor)<prefix||memcmp(*cursor,key,prefix)) return false;
    const unsigned char *value=*cursor+prefix,*lf=memchr(value,'\n',(size_t)(end-value));
    if (!lf||lf==value||(size_t)(lf-value)>=capacity) return false;
    memcpy(out,value,(size_t)(lf-value));out[lf-value]=0;*cursor=lf+1;return true;
}
static bool hex(const char *value,size_t size) {
    if (strlen(value)!=size) return false;
    for (size_t i=0;i<size;++i) if (!((value[i]>='0'&&value[i]<='9')||(value[i]>='a'&&value[i]<='f'))) return false;
    return true;
}
static bool identifier(const char *value) {
    size_t size=strlen(value);
    if (!size||size>NC_SYSCALL_WRITER_ID_CAP) return false;
    for (size_t i=0;i<size;++i) {
        unsigned char c=(unsigned char)value[i];bool alnum=(c>='0'&&c<='9')||(c>='A'&&c<='Z')||(c>='a'&&c<='z');
        if (!alnum&&(!i||(c!='_'&&c!='.'&&c!='-'))) return false;
    }
    return true;
}
nc_status nc_syscall_diag_read_binding(int borrowed_dirfd,nc_syscall_binding *out) {
    int saved=errno,fd=-1;nc_status status=NC_SYS;struct stat directory,before,opened,after,named;
    nc_syscall_binding parsed;unsigned char bytes[NC_SYSCALL_BINDING_LIMIT+1];size_t used=0;
    if (!out) { errno=saved;return NC_INVALID; }
    memset(out,0,sizeof *out);memset(&parsed,0,sizeof parsed);
    if (fstat(borrowed_dirfd,&directory)<0||!S_ISDIR(directory.st_mode)||(directory.st_mode&07777)!=0700||directory.st_uid!=geteuid()||!directory.st_nlink) goto done;
    if (fstatat(borrowed_dirfd,NC_SYSCALL_BINDING_LEAF,&before,AT_SYMLINK_NOFOLLOW)<0||!own_leaf(&before)) goto done;
    fd=openat(borrowed_dirfd,NC_SYSCALL_BINDING_LEAF,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0||fstat(fd,&opened)<0||!own_leaf(&opened)||!same_file(&before,&opened)) goto done;
    size_t wanted=(size_t)opened.st_size;
    while (used<wanted) {
        ssize_t count=read(fd,bytes+used,wanted-used);
        if (count<=0||(size_t)count>wanted-used) goto done;
        used+=(size_t)count;
    }
    unsigned char extra;
    if (read(fd,&extra,1)!=0||fstat(fd,&after)<0||fstatat(borrowed_dirfd,NC_SYSCALL_BINDING_LEAF,&named,AT_SYMLINK_NOFOLLOW)<0||!same_file(&opened,&after)||!same_file(&after,&named)) goto done;
    if (memchr(bytes,0,used)||memchr(bytes,'\r',used)) goto done;
    size_t header=sizeof(NC_SYSCALL_BINDING_HEADER)-1;
    if (used<header||memcmp(bytes,NC_SYSCALL_BINDING_HEADER,header)) goto done;
    const unsigned char *cursor=bytes+header,*end=bytes+used;
    if (!field(&cursor,end,"run_id=",parsed.run_id,sizeof parsed.run_id)||
        !field(&cursor,end,"native_run_id=",parsed.native_run_id,sizeof parsed.native_run_id)||
        !field(&cursor,end,"source_commit=",parsed.source_commit,sizeof parsed.source_commit)||
        !field(&cursor,end,"input_digest=",parsed.input_digest,sizeof parsed.input_digest)||
        !field(&cursor,end,"executable_sha256=",parsed.executable_sha256,sizeof parsed.executable_sha256)||
        !field(&cursor,end,"manifest_sha256=",parsed.manifest_sha256,sizeof parsed.manifest_sha256)||cursor!=end) goto done;
    if (!identifier(parsed.run_id)||!identifier(parsed.native_run_id)||!hex(parsed.source_commit,40)||!hex(parsed.input_digest,64)||!hex(parsed.executable_sha256,64)||!hex(parsed.manifest_sha256,64)) goto done;
    if (fstat(fd,&after)<0||fstatat(borrowed_dirfd,NC_SYSCALL_BINDING_LEAF,&named,AT_SYMLINK_NOFOLLOW)<0||!same_file(&opened,&after)||!same_file(&after,&named)) goto done;
    status=NC_OK;
done:
    if (fd>=0&&close(fd)<0) status=NC_SYS;
    if (status==NC_OK) memcpy(out,&parsed,sizeof *out);
    errno=saved;return status;
}
#endif
