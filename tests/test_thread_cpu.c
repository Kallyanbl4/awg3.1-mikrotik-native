#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "support.h"
#include "linux_syscalls.h"
#define NC_LINUX_INTERNAL
#include "../src/linux/io.h"
#include <inttypes.h>
#include <pthread.h>
#include <sys/syscall.h>
#undef close

static const struct rusage known_usage={
    .ru_utime={2,345678},.ru_stime={1,987654},.ru_nvcsw=123,.ru_nivcsw=45
};
static void capture_known_failure_and_errno(void) {
    nc_test_linux_reset();nc_test_getrusage_config(&known_usage,0);
    nc_test_priority_config(-1,0,0);
    nc_thread_cpu usage={0};errno=EINTR;nc_thread_cpu_capture(&usage);
    NC_ASSERT(errno==EINTR && nc_test_getrusage_calls()==1);
    NC_ASSERT(usage.user_us==2345678 && usage.sys_us==1987654 && usage.vcsw==123 && usage.ivcsw==45 && !usage.errors && usage.nice==-1 && usage.sched==SCHED_OTHER);
    nc_test_getrusage_config(&known_usage,EACCES);nc_thread_cpu_capture(&usage);
    NC_ASSERT(errno==EINTR && usage.user_us==2345678 && usage.sys_us==1987654 && usage.errors==1);
    nc_test_getrusage_config(&known_usage,0);nc_thread_cpu_capture(&usage);
    NC_ASSERT(usage.user_us==4691356 && usage.sys_us==3975308 && usage.vcsw==246 && usage.ivcsw==90 && usage.errors==1);
    usage=(nc_thread_cpu){.user_us=UINT64_MAX,.sys_us=UINT64_MAX,.vcsw=UINT64_MAX,.ivcsw=UINT64_MAX,.errors=UINT64_MAX};
    nc_thread_cpu_capture(&usage);
    NC_ASSERT(usage.user_us==UINT64_MAX && usage.sys_us==UINT64_MAX && usage.vcsw==UINT64_MAX && usage.ivcsw==UINT64_MAX);
    nc_test_getrusage_config(NULL,EACCES);nc_thread_cpu_capture(&usage);NC_ASSERT(usage.errors==UINT64_MAX);
    nc_test_getrusage_config(&known_usage,0);nc_test_priority_config(9,0,EACCES);
    usage=(nc_thread_cpu){.nice=7};nc_thread_cpu_capture(&usage);
    NC_ASSERT(errno==EINTR && usage.errors==1 && usage.nice==7 && usage.user_us==2345678);
    nc_test_priority_config(0,0,0);nc_test_sched_config(SCHED_IDLE,0,0);
    usage=(nc_thread_cpu){0};nc_thread_cpu_capture(&usage);
    NC_ASSERT(errno==EINTR && usage.sched==SCHED_IDLE && !usage.errors);
    nc_test_sched_config(SCHED_OTHER,0,ENOSYS);nc_thread_cpu_capture(&usage);
    NC_ASSERT(errno==EINTR && usage.sched==SCHED_IDLE && usage.errors==1);
    usage.errors=UINT64_MAX;nc_thread_cpu_capture(&usage);NC_ASSERT(usage.errors==UINT64_MAX);
}
static void nice_sets_exact_signed_values_and_reports_kernel_errors(void) {
    nc_test_linux_reset();nc_test_priority_config(9,0,0);
    const int values[]={8,-10,-5,-1,0,19,18,-20};
    for (size_t i=0;i<sizeof values/sizeof values[0];++i) {
        NC_ASSERT(!nc_thread_nice_set(values[i]) && nc_test_priority_snapshot(NULL,0)==i+1);
        int actual=99;NC_ASSERT(!nc_thread_nice_get(&actual) && actual==values[i]);
    }
    nc_test_priority_call notes[8];NC_ASSERT(nc_test_priority_snapshot(notes,8)==8);
    for (size_t i=0;i<8;++i) NC_ASSERT(notes[i].value==values[i] && !notes[i].error);
    NC_ASSERT(nc_thread_nice_set(20)<0 && errno==EINVAL && nc_test_priority_snapshot(NULL,0)==8);
    NC_ASSERT(nc_thread_nice_set(-21)<0 && errno==EINVAL && nc_test_priority_snapshot(NULL,0)==8);
    for (unsigned i=0;i<2;++i) {
        int error=i ? EPERM : EACCES;nc_test_priority_config(0,error,0);
        NC_ASSERT(nc_thread_nice_set(-5)<0 && errno==error && nc_test_priority_snapshot(NULL,0)==1);
    }
    nc_test_priority_config(0,0,EIO);int value=17;
    NC_ASSERT(nc_thread_nice_get(&value)<0 && errno==EIO && value==17);
    /* Setting an exact value no longer needs a successful priority getter. */
    NC_ASSERT(!nc_thread_nice_set(-5) && nc_test_priority_snapshot(NULL,0)==1);
    /* A negative nice, including -1, is a valid successful getter result. */
    nc_test_priority_config(-1,0,0);
    errno=EINTR;NC_ASSERT(!nc_thread_nice_get(&value) && value==-1);
}
static void sched_idle_calls_kernel_boundary_and_preserves_getter_errors(void) {
    nc_test_linux_reset();
    int actual=-1;NC_ASSERT(!nc_thread_sched_get(&actual) && actual==SCHED_OTHER);
    NC_ASSERT(!nc_thread_sched_set_idle());
    NC_ASSERT(!nc_thread_sched_get(&actual) && actual==SCHED_IDLE);
    nc_test_sched_call note;NC_ASSERT(nc_test_sched_snapshot(&note,1)==1);
    NC_ASSERT(note.pid==0 && note.policy==SCHED_IDLE && !note.priority && !note.error &&
        note.previous==SCHED_OTHER && note.tid==syscall(SYS_gettid) &&
        pthread_equal(note.thread,pthread_self()));
    const int errors[]={EPERM,EINVAL,ENOSYS};
    for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i) {
        nc_test_sched_config(SCHED_OTHER,errors[i],0);
        NC_ASSERT(nc_thread_sched_set_idle()<0 && errno==errors[i]);
        NC_ASSERT(nc_test_sched_snapshot(&note,1)==1 && note.error==errors[i]);
        NC_ASSERT(!nc_thread_sched_get(&actual) && actual==SCHED_OTHER);
    }
    nc_test_sched_config(SCHED_OTHER,0,ENOSYS);actual=SCHED_IDLE;
    NC_ASSERT(nc_thread_sched_get(&actual)<0 && errno==ENOSYS && actual==SCHED_IDLE);
}
static void thread_cpu_loop(unsigned mode,bool failed) {
    nc_test_linux_reset();nc_test_priority_config(7,0,0);
    if (mode) nc_test_sender_sockets(true); /* Real borrowed worker fd, no traffic. */
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}}};
    if (mode==1) {
        plan.tun_writer_mode=NC_TUN_WRITER_THREAD;plan.tun_writers=2;
        plan.udp_sender_mode=NC_UDP_SENDER_THREAD;
    }
    if (mode==2) plan.udp_rx_reader=NC_UDP_RX_THREAD;
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    /* The owner reports its existing received-message total; no new hot count. */
    io->tunnel.udp_rx_messages=17;
    int original_tun=io->tun,tun_pair[2]={-1,-1};
    if (mode==1) {
        NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,tun_pair));
        io->tun=tun_pair[0];
    }
    nc_crypto *crypto=NULL;nc_engine *engine=NULL;nc_time now={1000,1700000000,0};
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK && nc_engine_new(crypto,&settings,now,&engine)==NC_OK);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    nc_test_getrusage_config(&known_usage,failed ? EACCES : 0);
    nc_test_poll_script(0,NULL);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engine);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[65536];rewind(capture);size_t count=fread(log,1,sizeof log-1,capture);log[count]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    if (result) fprintf(stderr,"thread_cpu fixture mode=%u failure=%u result=%d log:\n%s",mode,(unsigned)failed,result,log);
    NC_ASSERT(result==0);
    const char *line=strstr(log,"thread_cpu role=");NC_ASSERT(line);
    const char *names[]={"owner","writer","writer2","sender","rx"};
    const char *fields[]={"user_us","sys_us","vcsw","ivcsw","packets","errors"};
    const uint64_t values[]={2345678,1987654,123,45};
    const char *cursor=line;
    for (unsigned role=0;role<5;++role) {
        const char *row=cursor;char prefix[64];int length=snprintf(prefix,sizeof prefix,"thread_cpu role=%s",names[role]);
        NC_ASSERT(length>0 && !strncmp(cursor,prefix,(size_t)length));cursor+=length;
        bool enabled=role==0 || (mode==1 && role>=1 && role<=3) || (mode==2 && role==4);
        for (unsigned field=0;field<6;++field) {
            uint64_t want=field==5 ? enabled && failed :
                field==4 ? (role==0 || (mode==2 && role==4) ? 17 : 0) :
                enabled && !failed ? values[field] : 0;
            char expected[96];length=snprintf(expected,sizeof expected," %s=%" PRIu64,fields[field],want);
            NC_ASSERT(length>0 && !strncmp(cursor,expected,(size_t)length));cursor+=length;
        }
        char nice[48];length=snprintf(nice,sizeof nice," nice=%d sched=other",enabled ? 7 : 0);
        NC_ASSERT(length>0 && !strncmp(cursor,nice,(size_t)length));cursor+=length;
        NC_ASSERT(*cursor=='\n' && (size_t)(cursor+1-row)<960);++cursor;
    }
    unsigned calls=mode==1 ? 4 : mode==2 ? 2 : 1;
    NC_ASSERT(!strstr(cursor,"thread_cpu role=") && nc_test_getrusage_calls()==calls && !nc_test_priority_snapshot(NULL,0));
    NC_ASSERT(!nc_test_sched_snapshot(NULL,0) && nc_test_sched_get_calls()==calls);
    nc_engine_free(engine);nc_crypto_free(crypto);
    io->tun=original_tun;
    if (mode==1) NC_ASSERT(!close(tun_pair[0]) && !close(tun_pair[1]));
    nc_linux_close(io);
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void maximum_rows_fit_within_960_bytes(void) {
    FILE *capture=tmpfile();NC_ASSERT(capture);
    const char *names[]={"owner","writer","writer2","sender","rx"};
    const char *fields[]={"user_us","sys_us","vcsw","ivcsw","packets","errors"};
    for (unsigned role=0;role<5;++role)
        nc_test_thread_cpu_row(capture,names[role],UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX,INT_MIN);
    rewind(capture);char row[960];
    for (unsigned role=0;role<5;++role) {
        NC_ASSERT(fgets(row,sizeof row,capture) && strlen(row)<960);
        char expected[96];int length=snprintf(expected,sizeof expected,"thread_cpu role=%s",names[role]);
        NC_ASSERT(length>0 && !strncmp(row,expected,(size_t)length));const char *cursor=row+length;
        for (unsigned field=0;field<6;++field) {
            length=snprintf(expected,sizeof expected," %s=%" PRIu64,fields[field],UINT64_MAX);
            NC_ASSERT(length>0 && !strncmp(cursor,expected,(size_t)length));cursor+=length;
        }
        length=snprintf(expected,sizeof expected," nice=%d sched=other\n",INT_MIN);
        NC_ASSERT(length>0 && !strcmp(cursor,expected));
    }
    NC_ASSERT(!fgets(row,sizeof row,capture) && feof(capture) && !ferror(capture) && !fclose(capture));
}
static void inline_owner_and_disabled_workers(void) { thread_cpu_loop(0,false); }
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
/* The real workers borrow fixture descriptors; no IP traffic or scheduling
 * permission is required. The independent journal retains each kernel TID. */
static void thread_sched_runtime(unsigned mask,bool affinity,unsigned failure_role,int failure_errno) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    if (failure_role) nc_test_sched_fail_call(1,failure_errno);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writers=2,.udp_sender_mode=NC_UDP_SENDER_THREAD,
        .udp_rx_reader=NC_UDP_RX_THREAD,.sched_writer_idle=!!(mask&1),.sched_writer2_idle=!!(mask&2),
        .sched_sender_idle=!!(mask&4),.sched_rx_idle=!!(mask&8)};
    if (affinity) {
        plan.cpu_affinity=true;plan.cpu_owner=0;
        plan.cpu_writer_set=plan.cpu_writer2_set=plan.cpu_sender_set=plan.cpu_rx_set=true;
        plan.cpu_writer=1;plan.cpu_writer2=2;plan.cpu_sender=3;plan.cpu_rx=4;
    }
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    NC_ASSERT(!nc_test_sched_snapshot(NULL,0));
    int original_tun=io->tun,pair[2];
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));io->tun=pair[0];
    nc_crypto *crypto=NULL;nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK &&
        nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    nc_test_getrusage_config(&known_usage,0);nc_test_poll_ready(0,0);nc_test_poll_script(0,NULL);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engine);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[65536];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    if (result!=(failure_role ? 1 : 0)) fprintf(stderr,"thread_sched result=%d log:\n%s",result,log);
    NC_ASSERT(result==(failure_role ? 1 : 0));
    NC_ASSERT(nc_tun_writer_joined(io->tun_writer) && nc_tun_writer_joined(io->tun_writer2) &&
        nc_udp_sender_joined(io->udp_sender) && nc_rx_worker_joined(io->tunnel.rx_worker));
    const char *names[]={"writer","writer2","sender","rx"};
    unsigned expected=0;for (unsigned role=0;role<4;++role) expected+=!!(mask&(1u<<role));
    nc_test_sched_call notes[4];size_t count=nc_test_sched_snapshot(notes,4);NC_ASSERT(count==expected);
    nc_test_affinity_call pins[8];size_t pin_count=nc_test_affinity_snapshot(pins,8);NC_ASSERT(pin_count<=8);
    const unsigned order[]={3,0,1,2};unsigned next=0;
    for (unsigned i=0;i<4;++i) {
        unsigned role=order[i];if (!(mask&(1u<<role))) continue;
        nc_test_sched_call *note=&notes[next++];
        NC_ASSERT(note->pid==0 && note->tid>0 && note->tid!=syscall(SYS_gettid) &&
            !pthread_equal(note->thread,pthread_self()) && note->policy==SCHED_IDLE &&
            !note->priority && note->previous==SCHED_OTHER && note->error==(failure_role ? failure_errno : 0));
        if (affinity) {
            bool found=false;
            for (size_t p=0;p<pin_count;++p) if (pthread_equal(pins[p].thread,note->thread)) {
                NC_ASSERT(!strcmp(pins[p].name,"sched_setaffinity") && pins[p].cpu==role+1 &&
                    !pins[p].error && p<note->affinity_calls);found=true;
            }
            NC_ASSERT(found);
        }
        for (unsigned prior=0;prior+1<next;++prior) NC_ASSERT(notes[prior].tid!=note->tid);
    }
    if (failure_role) {
        char field[80],error[32];
        NC_ASSERT(snprintf(field,sizeof field,"field=thread_sched_%s ",names[failure_role-1])>0 &&
            snprintf(error,sizeof error,"errno=%d\n",failure_errno)>0);
        const char *line=strstr(log,field);NC_ASSERT(line);
        const char *end=strchr(line,'\n'),*actual=strstr(line,error);NC_ASSERT(end && actual && actual<end);
    } else {
        NC_ASSERT(strstr(log,"thread_cpu role=owner ") && strstr(log,"nice=0 sched=other\n"));
        for (unsigned role=0;role<4;++role) {
            char prefix[64];NC_ASSERT(snprintf(prefix,sizeof prefix,"thread_cpu role=%s ",names[role])>0);
            const char *row=strstr(log,prefix);NC_ASSERT(row);
            const char *end=strchr(row,'\n');NC_ASSERT(end && (size_t)(end+1-row)<960);
            const char *actual=strstr(row,mask&(1u<<role) ? " sched=idle\n" : " sched=other\n");
            NC_ASSERT(actual && actual<end);
        }
        NC_ASSERT(nc_test_sched_get_calls()==5);
    }
    NC_ASSERT(!nc_test_priority_snapshot(NULL,0));
    nc_engine_free(engine);nc_crypto_free(crypto);io->tun=original_tun;nc_linux_close(io);
    NC_ASSERT(!close(pair[0]) && !close(pair[1]));
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void sched_roles_apply_once_to_own_tids_after_affinity(void) {
    for (unsigned affinity=0;affinity<2;++affinity) {
        thread_sched_runtime(0,affinity!=0,0,0);
        for (unsigned role=0;role<4;++role) thread_sched_runtime(1u<<role,affinity!=0,0,0);
        thread_sched_runtime(15,affinity!=0,0,0);
    }
}
static void sched_failures_abort_startup_and_name_role_and_errno(void) {
    const int errors[]={EPERM,EINVAL,ENOSYS};
    for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i) for (unsigned role=0;role<4;++role)
        thread_sched_runtime(1u<<role,false,role+1,errors[i]);
    thread_sched_runtime(15,false,0,0);
}
static void sched_rebind_case(bool rx,bool configured,int failure_errno,bool owner_nice) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writers=2,.sched_writer2_idle=true,
        .udp_sender_mode=rx ? NC_UDP_SENDER_INLINE : NC_UDP_SENDER_THREAD,
        .udp_rx_reader=rx ? NC_UDP_RX_THREAD : NC_UDP_RX_INLINE,
        .sched_sender_idle=!rx && configured,.sched_rx_idle=rx && configured,
        .nice_owner_set=owner_nice,.nice_owner=5};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    int pair[2];NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer,pair[0]));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer2,pair[0]));
    if (rx) NC_ASSERT(nc_udp_reader_start(io,&io->tunnel)==NC_OK);
    else NC_ASSERT(!nc_udp_sender_start(io->udp_sender,io->tunnel.udp,false,settings.endpoint));
    if (owner_nice) {
        NC_ASSERT(configured && !failure_errno && !nc_thread_nice_set(5));
        /* A fresh IDLE worker inherits nice=5. Restoring the original nice=0
         * is ineffective for IDLE and can fail as a forbidden priority raise. */
        nc_test_priority_fail_value(0,EPERM);
    }
    size_t priority_before=nc_test_priority_snapshot(NULL,0);
    unsigned before=1+(unsigned)configured;NC_ASSERT(nc_test_sched_snapshot(NULL,0)==before);
    if (failure_errno) nc_test_sched_fail_call(before+1,failure_errno);
    int old_udp=io->tunnel.udp;uint64_t generation=io->tunnel.generation;
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    nc_status result=nc_udp_rebind(io,&io->tunnel);int error=errno;
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[4096];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    NC_ASSERT(result==(failure_errno ? NC_SYS : NC_OK));
    if (owner_nice) NC_ASSERT(nc_test_priority_snapshot(NULL,0)==priority_before);
    if (failure_errno) NC_ASSERT(error==failure_errno &&
        strstr(log,rx ? "field=thread_sched_rx " : "field=thread_sched_sender "));
    NC_ASSERT(io->tunnel.udp!=old_udp && io->tunnel.generation==generation+1);
    if (rx) NC_ASSERT(nc_udp_reader_stop(&io->tunnel)==NC_OK && nc_rx_worker_joined(io->tunnel.rx_worker));
    else NC_ASSERT(!nc_udp_sender_stop(io->udp_sender) && nc_udp_sender_joined(io->udp_sender));
    NC_ASSERT(!nc_tun_writer_stop(io->tun_writer) && !nc_tun_writer_stop(io->tun_writer2));
    nc_test_sched_call notes[3];NC_ASSERT(nc_test_sched_snapshot(notes,3)==1+2*(unsigned)configured);
    NC_ASSERT(notes[0].previous==SCHED_OTHER && notes[0].policy==SCHED_IDLE && !notes[0].error);
    if (configured) NC_ASSERT(notes[1].previous==SCHED_OTHER && notes[2].previous==SCHED_OTHER &&
        notes[1].tid!=notes[2].tid && !notes[1].error && notes[2].error==failure_errno &&
        notes[1].policy==SCHED_IDLE && notes[2].policy==SCHED_IDLE);
    int actual=-1;NC_ASSERT(!nc_thread_sched_get(&actual) && actual==SCHED_OTHER);
    nc_thread_cpu usage;
    if (rx) NC_ASSERT(!nc_rx_worker_cpu(io->tunnel.rx_worker,&usage));
    else {
        nc_udp_sender_stats stats;NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats));usage=stats.cpu;
    }
    NC_ASSERT(usage.sched==(configured && !failure_errno ? SCHED_IDLE : SCHED_OTHER));
    if (owner_nice) NC_ASSERT(usage.nice==5);
    nc_tun_writer_stats writer;NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer,&writer));
    NC_ASSERT(writer.cpu.sched==SCHED_OTHER);
    NC_ASSERT(!nc_tun_writer_statistics(io->tun_writer2,&writer));
    NC_ASSERT(writer.cpu.sched==SCHED_IDLE);
    nc_linux_close(io);NC_ASSERT(!close(pair[0]) && !close(pair[1]));
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void sched_sender_and_rx_rebind_reapply_only_their_own_policy(void) {
    for (unsigned rx=0;rx<2;++rx) {
        sched_rebind_case(rx!=0,false,0,false);sched_rebind_case(rx!=0,true,0,false);
    }
}
static void sched_idle_rebind_does_not_raise_inherited_nice(void) {
    sched_rebind_case(false,true,0,true);sched_rebind_case(true,true,0,true);
}
static void sched_sender_and_rx_rebind_failures_are_explicit(void) {
    const int errors[]={EPERM,EINVAL,ENOSYS};
    for (unsigned rx=0;rx<2;++rx) for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i)
        sched_rebind_case(rx!=0,true,errors[i],false);
}
/* All three real workers share the owner's syscall doubles but borrow real
 * descriptors; no packet or IP network capability is needed here. */
static void thread_nice_runtime(unsigned affinity,unsigned failure_role,int failure_errno) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    const int values[]={-5,-10,-1,19};
    if (failure_role) nc_test_priority_fail_value(values[failure_role-1],failure_errno);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writers=2,.udp_sender_mode=NC_UDP_SENDER_THREAD,
        .nice_owner_set=true,.nice_writer_set=true,.nice_writer2_set=true,.nice_sender_set=true,
        .nice_owner=-5,.nice_writer=-10,.nice_writer2=-1,.nice_sender=19};
    if (affinity==1) {
        plan.cpu_affinity=true;plan.cpu_owner=0;
        plan.cpu_writer_set=plan.cpu_writer2_set=plan.cpu_sender_set=true;
        plan.cpu_writer=1;plan.cpu_writer2=2;plan.cpu_sender=3;
    }
    if (affinity>=2) {
        plan.cpu_affinity_auto=true;plan.udp_connect=true;
        plan.cpu_affinity_owner_only=affinity==3 || affinity==4;
        plan.cpu_affinity_others_excl=affinity==4;
        plan.cpu_affinity_pack=affinity==5;
    }
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    NC_ASSERT(!nc_test_priority_snapshot(NULL,0));
    int original_tun=io->tun,tun_pair[2];
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,tun_pair));
    io->tun=tun_pair[0];
    nc_crypto *crypto=NULL;nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK &&
        nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    nc_test_getrusage_config(&known_usage,0);nc_test_poll_ready(0,0);nc_test_poll_script(0,NULL);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engine);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[65536];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    if (result!=(failure_role ? 1 : 0))
        fprintf(stderr,"thread_nice fixture affinity=%u failure=%u result=%d log:\n%s",affinity,failure_role,result,log);
    NC_ASSERT(result==(failure_role ? 1 : 0));
    NC_ASSERT(nc_tun_writer_joined(io->tun_writer) && nc_tun_writer_joined(io->tun_writer2) &&
        nc_udp_sender_joined(io->udp_sender));
    nc_test_priority_call notes[4];size_t count=nc_test_priority_snapshot(notes,4);
    size_t expected=failure_role>=2 ? failure_role-1 : 4;
    NC_ASSERT(count==expected);
    pthread_t owner=pthread_self();long owner_tid=syscall(SYS_gettid);
    /* Workers acknowledge startup in order. Apply owner nice only after their
     * creation so a lower worker nice need not undo inheritance from owner. */
    const unsigned order[]={1,2,3,0};
    nc_test_affinity_call pinned[8];size_t pins=nc_test_affinity_snapshot(pinned,8);
    NC_ASSERT(pins<=8);
    for (size_t i=0;i<count;++i) {
        unsigned role=order[i];bool failed=failure_role==role+1;
        NC_ASSERT(notes[i].which==PRIO_PROCESS && notes[i].tid>0 && notes[i].who==notes[i].tid &&
            notes[i].value==values[role] && notes[i].error==(failed ? failure_errno : 0));
        NC_ASSERT((bool)pthread_equal(notes[i].thread,owner)==(role==0));
        if (!role) NC_ASSERT(notes[i].tid==owner_tid);
        if (affinity==1) {
            bool found=false;
            for (size_t j=0;j<pins;++j)
                if (!strcmp(pinned[j].name,"sched_setaffinity") && pthread_equal(pinned[j].thread,notes[i].thread)) {
                    NC_ASSERT(pinned[j].cpu==role && !pinned[j].error);found=true;
                }
            NC_ASSERT(found);
        }
    }
    const char *names[]={"owner","writer","writer2","sender"};
    if (failure_role) {
        const char *fields[]={"field=thread_nice_owner","field=thread_nice_writer ",
            "field=thread_nice_writer2 ","field=thread_nice_sender "};
        const char *stages[]={"field=thread_nice_owner","field=TUN_writer_start",
            "field=TUN_writer","field=UDP_sender_start"};
        NC_ASSERT(strstr(log,fields[failure_role-1]) && strstr(log,stages[failure_role-1]));
    } else for (unsigned role=0;role<4;++role) {
        char prefix[64],nice[32];
        NC_ASSERT(snprintf(prefix,sizeof prefix,"thread_cpu role=%s ",names[role])>0);
        const char *row=strstr(log,prefix);NC_ASSERT(row);
        const char *end=strchr(row,'\n');NC_ASSERT(end && (size_t)(end+1-row)<960);
        NC_ASSERT(snprintf(nice,sizeof nice," nice=%d sched=other\n",values[role])>0);
        const char *actual=strstr(row,nice);NC_ASSERT(actual && actual<end);
    }
    nc_engine_free(engine);nc_crypto_free(crypto);io->tun=original_tun;
    NC_ASSERT(!close(tun_pair[0]) && !close(tun_pair[1]));
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void nice_roles_apply_to_own_tids_with_and_without_affinity(void) {
    for (unsigned affinity=0;affinity<6;++affinity) thread_nice_runtime(affinity,0,0);
}
static void nice_failures_abort_startup_and_join_workers(void) {
    for (unsigned i=0;i<2;++i) for (unsigned role=1;role<=4;++role)
        thread_nice_runtime(0,role,i ? EPERM : EACCES);
    thread_nice_runtime(0,0,0); /* Each failure releases ownership for a fresh run. */
}
static void nice_initial_getter_failure_precedes_network_setup(void) {
    nc_test_linux_reset();nc_test_priority_config(0,0,EIO);
    nc_settings settings;nc_test_settings(&settings);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.nice_owner_set=true,.nice_owner=-5};
    nc_linux *io=NULL;
    NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_SYS && !io && errno==EIO);
    NC_ASSERT(!nc_test_journal_count && !nc_test_priority_snapshot(NULL,0) && !nc_test_open_fds());
}
static void nice_worker_rebind_case(int initial,bool explicit_sender,int failure_errno,bool rx) {
    nc_test_linux_reset();nc_test_priority_config(initial,0,0);nc_test_sender_sockets(true);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},
        .udp_sender_mode=rx ? NC_UDP_SENDER_INLINE : NC_UDP_SENDER_THREAD,
        .udp_rx_reader=rx ? NC_UDP_RX_THREAD : NC_UDP_RX_INLINE,
        .nice_owner_set=true,.nice_owner=-5,.nice_sender_set=explicit_sender,.nice_sender=-10};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    int expected=explicit_sender ? -10 : initial;
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    if (rx) NC_ASSERT(nc_udp_reader_start(io,&io->tunnel)==NC_OK);
    else NC_ASSERT(!nc_udp_sender_start(io->udp_sender,io->tunnel.udp,false,settings.endpoint));
    NC_ASSERT(!nc_thread_nice_set(plan.nice_owner));
    if (failure_errno) nc_test_priority_fail_value(expected,failure_errno);
    int old_udp=io->tunnel.udp;uint64_t generation=io->tunnel.generation;
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    nc_status result=nc_udp_rebind(io,&io->tunnel);int error=errno;
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[4096];rewind(capture);size_t count=fread(log,1,sizeof log-1,capture);log[count]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    NC_ASSERT(result==(failure_errno ? NC_SYS : NC_OK));
    if (failure_errno) NC_ASSERT(error==failure_errno &&
        strstr(log,rx ? "field=thread_nice_rx" : "field=thread_nice_sender"));
    NC_ASSERT(io->tunnel.udp!=old_udp && io->tunnel.generation==generation+1);
    if (rx) NC_ASSERT(nc_udp_reader_stop(&io->tunnel)==NC_OK && nc_rx_worker_joined(io->tunnel.rx_worker));
    else NC_ASSERT(!nc_udp_sender_stop(io->udp_sender) && nc_udp_sender_joined(io->udp_sender));
    nc_test_priority_call notes[3];NC_ASSERT(nc_test_priority_snapshot(notes,3)==3);
    NC_ASSERT(notes[0].value==expected && !notes[0].error && notes[0].previous==initial);
    NC_ASSERT(notes[1].value==-5 && !notes[1].error && notes[1].previous==initial &&
        pthread_equal(notes[1].thread,pthread_self()));
    /* The fresh worker really inherits -5 in the fixture; preserving its
     * own configured/fallback nice must undo that, including nonzero baselines. */
    NC_ASSERT(notes[2].previous==-5 && notes[2].value==expected && notes[2].error==failure_errno &&
        !pthread_equal(notes[2].thread,pthread_self()) && notes[2].tid!=notes[0].tid);
    int actual=99;NC_ASSERT(!nc_thread_nice_get(&actual) && actual==-5);
    nc_thread_cpu usage;
    if (rx) NC_ASSERT(!nc_rx_worker_cpu(io->tunnel.rx_worker,&usage));
    else {
        nc_udp_sender_stats stats;NC_ASSERT(!nc_udp_sender_statistics(io->udp_sender,&stats));
        usage=stats.cpu;
    }
    NC_ASSERT(usage.nice==(failure_errno ? -5 : expected));
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void nice_sender_rebind_restores_original_or_explicit_priority(void) {
    const int initial[]={7,-1,-20,19};
    for (unsigned i=0;i<sizeof initial/sizeof initial[0];++i)
        for (unsigned explicit_sender=0;explicit_sender<2;++explicit_sender)
            nice_worker_rebind_case(initial[i],explicit_sender,0,false);
}
static void nice_sender_rebind_reset_failures_are_explicit(void) {
    for (unsigned explicit_sender=0;explicit_sender<2;++explicit_sender) {
        nice_worker_rebind_case(7,explicit_sender,EACCES,false);
        nice_worker_rebind_case(7,explicit_sender,EPERM,false);
    }
}
static void nice_rx_rebind_restores_original_and_reports_reset_failures(void) {
    nice_worker_rebind_case(7,false,0,true);
    nice_worker_rebind_case(-1,false,0,true);
    nice_worker_rebind_case(-20,false,0,true);
    nice_worker_rebind_case(7,false,EACCES,true);
    nice_worker_rebind_case(7,false,EPERM,true);
}
static void nice_direct_tx_restart_case(int initial,int owner,bool rebind,bool pinned,int failure) {
    nc_test_linux_reset();nc_test_priority_config(initial,0,0);nc_test_sender_sockets(true);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .nice_owner_set=true,.nice_owner=owner,.tx_encrypt_workers=2,
        .cpu_affinity=pinned,.cpu_owner=0,.cpu_encrypt_set=pinned,.cpu_encrypt=1,
        .cpu_encrypt2_set=pinned,.cpu_encrypt2=2};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK);
    nc_linux_tunnel *t=&io->tunnel;
    nc_crypto *crypto=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    NC_ASSERT(nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&t->engine)==NC_OK);
    NC_ASSERT(!nc_tx_encrypt_start_direct(t->tx_encrypt,t->udp,false,settings.endpoint,false,false));
    NC_ASSERT(!nc_thread_nice_set(owner));
    if (failure) nc_test_priority_fail_value(initial,failure);
    int fd=t->udp;
    nc_status status=rebind ? nc_udp_rebind(io,t) : nc_udp_restart_handshake(io,t);
    NC_ASSERT(status==(failure ? NC_SYS : NC_OK));
    if (failure) NC_ASSERT(errno==failure && nc_tx_encrypt_joined(t->tx_encrypt));
    else NC_ASSERT(!nc_tx_encrypt_joined(t->tx_encrypt));
    NC_ASSERT(t->generation==(uint64_t)rebind && (t->udp!=fd)==rebind);
    NC_ASSERT(!nc_tx_encrypt_stop(t->tx_encrypt));
    nc_tx_encrypt_stats stats;
    NC_ASSERT(!nc_tx_encrypt_statistics(t->tx_encrypt,&stats));
    if (!failure) NC_ASSERT(stats.cpu[0].nice==initial && stats.cpu[1].nice==initial);
    int actual;NC_ASSERT(!nc_thread_nice_get(&actual) && actual==owner);
    nc_engine_free(t->engine);t->engine=NULL;nc_crypto_free(crypto);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
static void nice_direct_tx_restarts_preserve_worker_priority(void) {
    for (unsigned rebind=0;rebind<2;++rebind) {
        nice_direct_tx_restart_case(0,-10,rebind,true,0);
        nice_direct_tx_restart_case(-20,5,rebind,false,0);
        nice_direct_tx_restart_case(-1,5,rebind,false,EACCES);
        nice_direct_tx_restart_case(7,-5,rebind,true,EPERM);
    }
}
static nc_linux *auto_pack_open(unsigned writers,bool sender) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_test_affinity_config(15,0,UINT_MAX,0,0);
    /* The normal double adds CPU1023; this case models precisely four CPUs. */
    nc_cpu_mask mask={0};mask.words[0]=15;
    nc_test_affinity_mask_config(&mask,sizeof mask);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},
        .router_gateway4={4,{172,31,32,1}},.udp_connect=true,
        .cpu_affinity_auto=true,.cpu_affinity_pack=true,
        .tun_writer_mode=writers ? NC_TUN_WRITER_THREAD : NC_TUN_WRITER_INLINE,
        .tun_writers=writers,.udp_sender_mode=sender ? NC_UDP_SENDER_THREAD : NC_UDP_SENDER_INLINE};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    NC_ASSERT(io->cpu_affinity_auto && io->cpu_affinity_pack && !io->cpu_affinity);
    NC_ASSERT(!memcmp(&io->cpu_original,&mask,sizeof mask));
    return io;
}
static void auto_pack_observe(nc_linux *io,int incoming,uint64_t ms) {
    nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
    ++io->tunnel.udp_rx_messages;nc_linux_affinity_auto_check(io,&io->tunnel,ms);
}
static void direct_tx_restart_mask_case(unsigned workers,bool rebind,bool owner_only,bool exclude,bool pack,bool fail_last) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_test_affinity_config(15,0,UINT_MAX,0,0); /* Includes CPU1023 outside the CLI range. */
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=rebind ? 0 : 51900;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .udp_connect=true,.tx_encrypt_workers=workers,.cpu_affinity_auto=true,.cpu_affinity_pack=pack,
        .cpu_affinity_owner_only=owner_only,.cpu_affinity_others_excl=exclude};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK);
    nc_linux_tunnel *t=&io->tunnel;
    nc_crypto *crypto=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK);
    NC_ASSERT(nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&t->engine)==NC_OK);
    NC_ASSERT(!nc_tx_encrypt_start_direct(t->tx_encrypt,t->udp,true,settings.endpoint,false,false));
    /* Before auto first pins the owner, the inherited mask is already correct. */
    size_t initial=nc_test_affinity_snapshot(NULL,0);
    NC_ASSERT((rebind ? nc_udp_rebind(io,t) : nc_udp_restart_handshake(io,t))==NC_OK);
    NC_ASSERT(nc_test_affinity_snapshot(NULL,0)==initial);
    auto_pack_observe(io,2,1000);
    NC_ASSERT(io->cpu_owner_active && io->affinity_owner_cpu==3 && !io->cpu_auto_disabled);
    bool others=!owner_only || exclude;
    nc_cpu_mask expected=io->cpu_original;
    if (others) expected.words[0]&=~8UL;
    nc_test_affinity_call calls[24];size_t before=nc_test_affinity_snapshot(calls,24);
    NC_ASSERT(before==initial+1+(others ? workers : 0u));
    if (fail_last) nc_test_affinity_mask_fail(workers,EACCES);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    NC_ASSERT((rebind ? nc_udp_rebind(io,t) : nc_udp_restart_handshake(io,t))==NC_OK);
    if (fail_last) {
        /* The owner is back on its original mask. No more pin attempts or
         * warnings are needed, even when new workers inherit it again. */
        NC_ASSERT(io->cpu_auto_disabled && !io->cpu_owner_active);
        NC_ASSERT(nc_udp_rebind(io,t)==NC_OK);
    }
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[512];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    const char *warning=strstr(log,"io_diag affinity_auto_disabled=1");
    NC_ASSERT(fail_last ? warning && !strstr(warning+1,"io_diag affinity_auto_disabled=1") : !warning);
    size_t count=nc_test_affinity_snapshot(calls,24);
    NC_ASSERT(count==before+workers+(fail_last ? workers+1 : 0) && count<=24 &&
        !nc_tx_encrypt_joined(t->tx_encrypt));
    for (unsigned i=0;i<workers;++i) {
        const nc_test_affinity_call *call=&calls[before+i];
        NC_ASSERT(call->tid>0 && (!i || call->tid!=calls[before].tid) &&
            call->mask_bytes==sizeof expected && !memcmp(call->mask,&expected,sizeof expected));
        NC_ASSERT(call->error==(fail_last && i+1==workers ? EACCES : 0));
        if (others) for (unsigned j=0;j<workers;++j) NC_ASSERT(call->tid!=calls[before-1-j].tid);
        if (fail_last) {
            const nc_test_affinity_call *rollback=&calls[before+workers+i];
            NC_ASSERT(rollback->tid==call->tid && !rollback->error &&
                !memcmp(rollback->mask,&io->cpu_original,sizeof io->cpu_original));
        }
    }
    NC_ASSERT(io->cpu_auto_disabled==fail_last && io->cpu_owner_active==!fail_last &&
        io->cpu_encrypt_mask_active==(others && !fail_last));
    /* The same incoming CPU is no reason to relocate, even five seconds later. */
    auto_pack_observe(io,2,6000);
    NC_ASSERT(nc_test_affinity_snapshot(NULL,0)==count && io->affinity_auto_moves==1);
    NC_ASSERT(!nc_tx_encrypt_stop(t->tx_encrypt));
    nc_engine_free(t->engine);t->engine=NULL;nc_crypto_free(crypto);
    nc_linux_close(io);NC_ASSERT(!nc_test_open_fds());
}
static void auto_direct_tx_restarts_reapply_current_mask(void) {
    for (unsigned workers=1;workers<=2;++workers) for (unsigned rebind=0;rebind<2;++rebind)
        for (unsigned failure=0;failure<2;++failure) {
            direct_tx_restart_mask_case(workers,rebind,false,false,false,failure);
            direct_tx_restart_mask_case(workers,rebind,false,false,true,failure);
            direct_tx_restart_mask_case(workers,rebind,true,false,false,failure);
            direct_tx_restart_mask_case(workers,rebind,true,true,false,failure);
        }
}
static void auto_pack_live_workers_share_one_cpu_and_move_together(void) {
    for (unsigned writers=0;writers<=2;++writers) for (unsigned sender=0;sender<2;++sender) {
        nc_linux *io=auto_pack_open(writers,sender!=0);
        sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
        NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
        int pair[2];NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
        if (writers) NC_ASSERT(!nc_tun_writer_start(io->tun_writer,pair[0]));
        if (writers==2) NC_ASSERT(!nc_tun_writer_start(io->tun_writer2,pair[0]));
        if (sender) NC_ASSERT(!nc_udp_sender_start(io->udp_sender,pair[0],true,io->tunnel.udp_endpoint));
        auto_pack_observe(io,2,1000);
        NC_ASSERT(!io->cpu_auto_disabled && io->affinity_auto_moves==1 && io->affinity_owner_cpu==3);
        NC_ASSERT(io->affinity_writer_cpu==(writers ? 0 : -1) &&
            io->affinity_writer2_cpu==(writers==2 ? 0 : -1) &&
            io->affinity_sender_cpu==(sender ? (writers ? 0 : 3) : -1));
        nc_test_affinity_call notes[32];size_t first=nc_test_affinity_snapshot(notes,32);
        NC_ASSERT(first==2+writers+sender && !strcmp(notes[1].name,"sched_setaffinity_tid") &&
            !notes[1].tid && notes[1].cpu==3);
        for (size_t i=2;i<first;++i) {
            NC_ASSERT(!strcmp(notes[i].name,"sched_setaffinity_tid") && notes[i].tid>0 &&
                notes[i].cpu==(writers ? 0u : 3u) && !notes[i].error);
            for (size_t j=2;j<i;++j) NC_ASSERT(notes[i].tid!=notes[j].tid);
        }
        int incoming=writers ? 0 : 3;
        auto_pack_observe(io,incoming,6000);
        NC_ASSERT(io->cpu_auto_collision && io->affinity_auto_moves==1 &&
            nc_test_affinity_snapshot(NULL,0)==first);
        auto_pack_observe(io,incoming,11000);
        int owner=writers ? 1 : 0,helper=writers ? 2 : 0;
        NC_ASSERT(!io->cpu_auto_disabled && io->affinity_auto_moves==2 && io->affinity_owner_cpu==owner &&
            io->affinity_writer_cpu==(writers ? helper : -1) &&
            io->affinity_writer2_cpu==(writers==2 ? helper : -1) &&
            io->affinity_sender_cpu==(sender ? helper : -1));
        size_t moved=nc_test_affinity_snapshot(notes,32);NC_ASSERT(moved==2*first-1);
        for (size_t i=1;i<first;++i) NC_ASSERT(notes[first+i-1].tid==notes[i].tid &&
            notes[first+i-1].cpu==(unsigned)(i==1 ? owner : helper) && !notes[first+i-1].error);
        auto_pack_observe(io,-1,16000);
        NC_ASSERT(!io->cpu_auto_disabled && !io->cpu_owner_active && io->affinity_owner_cpu==-1 &&
            io->affinity_writer_cpu==-1 && io->affinity_writer2_cpu==-1 && io->affinity_sender_cpu==-1);
        size_t restored=nc_test_affinity_snapshot(notes,32);NC_ASSERT(restored==moved+first-1);
        for (size_t i=moved;i<restored;++i) NC_ASSERT(!notes[i].error &&
            notes[i].mask_bytes==sizeof io->cpu_original &&
            !memcmp(notes[i].mask,&io->cpu_original,sizeof io->cpu_original));
        nc_linux_close(io);NC_ASSERT(!close(pair[0]) && !close(pair[1]));
        NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
    }
}
static void auto_pack_failure_disables_once_and_restores_all_live_roles(void) {
    nc_linux *io=auto_pack_open(2,true);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    int pair[2];NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    NC_ASSERT(!nc_tun_writer_start(io->tun_writer,pair[0]) && !nc_tun_writer_start(io->tun_writer2,pair[0]) &&
        !nc_udp_sender_start(io->udp_sender,pair[0],true,io->tunnel.udp_endpoint));
    auto_pack_observe(io,2,1000);
    nc_test_affinity_call notes[32];size_t first=nc_test_affinity_snapshot(notes,32);NC_ASSERT(first==5);
    long tids[]={notes[2].tid,notes[3].tid,notes[4].tid};
    nc_test_affinity_config(15,0,2,EACCES,0);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    auto_pack_observe(io,0,6000);auto_pack_observe(io,0,11000);
    unsigned queries=nc_test_calls("getsockopt");auto_pack_observe(io,0,16000);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[1024];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    const char *warning=strstr(log,"io_diag affinity_auto_disabled=1 errno=13\n");
    NC_ASSERT(warning && !strstr(warning+1,"io_diag affinity_auto_disabled=1"));
    NC_ASSERT(nc_test_calls("getsockopt")==queries && io->cpu_auto_disabled && !io->cpu_owner_active &&
        io->affinity_auto_moves==1 && io->affinity_owner_cpu==-1 && io->affinity_writer_cpu==-1 &&
        io->affinity_writer2_cpu==-1 && io->affinity_sender_cpu==-1);
    size_t count=nc_test_affinity_snapshot(notes,32);NC_ASSERT(count<=32);
    for (unsigned role=0;role<3;++role) {
        bool restored=false;
        for (size_t i=first;i<count;++i) if (!strcmp(notes[i].name,"sched_restoreaffinity_tid") && notes[i].tid==tids[role]) {
            NC_ASSERT(!notes[i].error && notes[i].mask_bytes==sizeof io->cpu_original &&
                !memcmp(notes[i].mask,&io->cpu_original,sizeof io->cpu_original));restored=true;
        }
        NC_ASSERT(restored);
    }
    nc_linux_close(io);NC_ASSERT(!close(pair[0]) && !close(pair[1]));
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void auto_pack_final_row_reports_mode_cpus_and_restores_owner_on_exit(void) {
    nc_linux *io=auto_pack_open(2,true);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_crypto *crypto=NULL;nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK &&
        nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    int original_tun=io->tun,pair[2];
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));io->tun=pair[0];
    int incoming=2;nc_test_socket_option(SO_INCOMING_CPU,&incoming,sizeof incoming,0);
    uint8_t byte=1;nc_test_rx((nc_span){&byte,1},settings.endpoint,0);
    nc_test_poll_ready(POLLIN|POLLOUT,0);nc_test_poll_script(2,NULL);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engine);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[65536];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    if (result) fprintf(stderr,"auto-pack final row result=%d log:\n%s",result,log);
    NC_ASSERT(!result && strstr(log," affinity_mode=auto-pack\n") &&
        strstr(log," affinity_incoming_cpu=2 affinity_owner_cpu=3 affinity_writer_cpu=0") &&
        strstr(log," affinity_writer2_cpu=0") && strstr(log," affinity_sender_cpu=0"));
    NC_ASSERT(io->affinity_auto_moves==1 && !io->cpu_owner_active && !io->cpu_auto_disabled);
    nc_test_affinity_call notes[16];size_t count=nc_test_affinity_snapshot(notes,16);NC_ASSERT(count==6);
    NC_ASSERT(!strcmp(notes[count-1].name,"sched_restoreaffinity") && !notes[count-1].error &&
        !memcmp(notes[count-1].mask,&io->cpu_original,sizeof io->cpu_original));
    nc_engine_free(engine);nc_crypto_free(crypto);io->tun=original_tun;nc_linux_close(io);
    NC_ASSERT(!close(pair[0]) && !close(pair[1]));
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
/* Burner counters are read only after its successful join. The scheduling
 * doubles retain real thread identities without changing the host scheduler. */
static void idle_burner_runtime(bool enabled,unsigned failure_kind,int failure_errno) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .tun_writer_mode=NC_TUN_WRITER_THREAD,.tun_writers=2,.udp_sender_mode=NC_UDP_SENDER_THREAD,
        .udp_rx_reader=NC_UDP_RX_THREAD,.cpu_affinity=true,.cpu_owner=3,
        .cpu_writer_set=true,.cpu_writer=0,.cpu_writer2_set=true,.cpu_writer2=2,
        .cpu_sender_set=true,.cpu_sender=0,.cpu_rx_set=true,.cpu_rx=2,
        .diag_idle_burner=enabled,.diag_idle_burner_cpu=1};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    NC_ASSERT(!io->idle_burner && !nc_test_calls("pthread_create") && !nc_test_sched_snapshot(NULL,0));
    if (failure_kind==1) nc_test_affinity_config(UINT64_MAX,0,1,failure_errno,0);
    if (failure_kind==2) nc_test_sched_config(SCHED_OTHER,failure_errno,0);
    if (failure_kind==3) nc_test_syscall_fail("pthread_create",failure_errno,5);
    int original_tun=io->tun,pair[2];
    NC_ASSERT(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));io->tun=pair[0];
    nc_crypto *crypto=NULL;nc_engine *engine=NULL;
    NC_ASSERT(nc_crypto_new(&crypto)==NC_OK &&
        nc_engine_new(crypto,&settings,(nc_time){1000,1700000000,0},&engine)==NC_OK);
    sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGTERM);sigaddset(&blocked,SIGINT);
    NC_ASSERT(!pthread_sigmask(SIG_BLOCK,&blocked,&old));
    nc_test_getrusage_config(&known_usage,0);nc_test_poll_ready(0,0);nc_test_poll_script(0,NULL);
    FILE *capture=tmpfile();int saved=dup(STDERR_FILENO);NC_ASSERT(capture && saved>=0);
    NC_ASSERT(!fflush(stderr) && dup2(fileno(capture),STDERR_FILENO)>=0);
    int result=nc_linux_run(io,engine);
    NC_ASSERT(!fflush(stderr) && dup2(saved,STDERR_FILENO)>=0 && !close(saved));
    char log[65536];rewind(capture);size_t length=fread(log,1,sizeof log-1,capture);log[length]=0;
    NC_ASSERT(!ferror(capture) && feof(capture) && !fclose(capture));
    if (result!=(failure_kind ? 1 : 0)) fprintf(stderr,"burner result=%d log:\n%s",result,log);
    NC_ASSERT(result==(failure_kind ? 1 : 0));
    NC_ASSERT(!io->idle_burner && nc_tun_writer_joined(io->tun_writer) &&
        nc_tun_writer_joined(io->tun_writer2) && nc_udp_sender_joined(io->udp_sender) &&
        nc_rx_worker_joined(io->tunnel.rx_worker));
    NC_ASSERT(nc_test_calls("pthread_create")==4+(unsigned)enabled);
    nc_test_sched_call sched;
    size_t sched_count=nc_test_sched_snapshot(&sched,1);
    NC_ASSERT(sched_count==(enabled && failure_kind!=1 && failure_kind!=3 ? 1u : 0u));
    nc_test_affinity_call pins[12];size_t pin_count=nc_test_affinity_snapshot(pins,12);
    NC_ASSERT(pin_count<=12);
    unsigned burner_pins=0;
    for (size_t i=0;i<pin_count;++i) if (!strcmp(pins[i].name,"sched_setaffinity") && pins[i].cpu==1) {
        ++burner_pins;NC_ASSERT(enabled && failure_kind!=3);
        NC_ASSERT(pins[i].error==(failure_kind==1 ? failure_errno : 0));
        if (sched_count) NC_ASSERT(pthread_equal(pins[i].thread,sched.thread) && i<sched.affinity_calls);
        /* Owner, RX, both writers and sender must already be placed. */
        NC_ASSERT(i==6 && !pthread_equal(pins[i].thread,pthread_self()));
    }
    NC_ASSERT(burner_pins==(enabled && failure_kind!=3 ? 1u : 0u));
    if (sched_count) NC_ASSERT(sched.pid==0 && sched.policy==SCHED_IDLE && !sched.priority &&
        sched.previous==SCHED_OTHER && sched.tid!=syscall(SYS_gettid) &&
        sched.error==(failure_kind==2 ? failure_errno : 0));
    if (failure_kind) {
        const char *row=strstr(log,"error field=diag_idle_burner ");NC_ASSERT(row);
        const char *end=strchr(row,'\n');char expected[32];
        NC_ASSERT(snprintf(expected,sizeof expected,"errno=%d",failure_errno)>0);
        const char *actual=strstr(row,expected);NC_ASSERT(end && actual && actual<end);
    } else if (enabled) {
        const char *row=strstr(log,"thread_cpu role=burner ");NC_ASSERT(row);
        const char *end=strchr(row,'\n'),*policy=strstr(row," sched=idle\n");
        NC_ASSERT(end && policy && policy<end && (size_t)(end+1-row)<960);
        NC_ASSERT(strstr(row," user_us=2345678 sys_us=1987654 vcsw=123 ivcsw=45 packets=0 errors=0 nice=0 sched=idle\n"));
        row=strstr(log,"io_diag burner_iterations=");NC_ASSERT(row);
        uint64_t iterations=UINT64_MAX;
        NC_ASSERT(sscanf(row,"io_diag burner_iterations=%" SCNu64,&iterations)==1 &&
            iterations==io->burner_iterations && !(iterations%4096));
        end=strchr(row,'\n');NC_ASSERT(end && (size_t)(end+1-row)<960);
        NC_ASSERT(io->burner_cpu.user_us==2345678 && io->burner_cpu.sched==SCHED_IDLE);
    } else {
        NC_ASSERT(!strstr(log,"thread_cpu role=burner ") && !strstr(log,"burner_iterations=") &&
            !strstr(log,"diag_idle_burner") && !io->burner_iterations && !io->burner_cpu.user_us);
        NC_ASSERT(nc_test_getrusage_calls()==5 && nc_test_sched_get_calls()==5);
    }
    nc_engine_free(engine);nc_crypto_free(crypto);io->tun=original_tun;nc_linux_close(io);
    NC_ASSERT(!close(pair[0]) && !close(pair[1]));
    NC_ASSERT(!nc_test_open_fds() && !pthread_sigmask(SIG_SETMASK,&old,NULL));
}
static void idle_burner_is_opt_in_starts_last_and_reports_after_join(void) {
    idle_burner_runtime(false,0,0);idle_burner_runtime(true,0,0);
}
static void idle_burner_failures_abort_and_join_workers(void) {
    const int errors[]={EPERM,EINVAL,ENOSYS};
    for (unsigned i=0;i<sizeof errors/sizeof errors[0];++i) idle_burner_runtime(true,2,errors[i]);
    idle_burner_runtime(true,1,EACCES);idle_burner_runtime(true,3,EAGAIN);
}
static void idle_burner_stop_restart_rebind_and_close_join(void) {
    nc_test_linux_reset();nc_test_sender_sockets(true);
    nc_settings settings;nc_test_settings(&settings);settings.listen_port=0;
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .cpu_affinity=true,.cpu_owner=3,.diag_idle_burner=true,.diag_idle_burner_cpu=1};
    nc_linux *io=NULL;NC_ASSERT(nc_linux_open(&settings,&plan,&io)==NC_OK && io);
    nc_test_getrusage_config(&known_usage,0);
    NC_ASSERT(!nc_diag_idle_burner_stop(io) && !nc_test_getrusage_calls());
    NC_ASSERT(!nc_diag_idle_burner_start(io) && io->idle_burner && !nc_test_getrusage_calls());
    NC_ASSERT(!nc_diag_idle_burner_start(io) && nc_test_calls("pthread_create")==1 &&
        nc_test_sched_snapshot(NULL,0)==1);
    void *first=io->idle_burner;uint64_t generation=io->tunnel.generation;
    NC_ASSERT(nc_udp_rebind(io,&io->tunnel)==NC_OK && io->tunnel.generation==generation+1 && io->idle_burner==first &&
        nc_test_calls("pthread_create")==1 && nc_test_sched_snapshot(NULL,0)==1 && !nc_test_getrusage_calls());
    NC_ASSERT(!nc_diag_idle_burner_stop(io) && !io->idle_burner && nc_test_getrusage_calls()==1);
    NC_ASSERT(io->burner_cpu.user_us==2345678 && io->burner_cpu.sys_us==1987654 &&
        io->burner_cpu.sched==SCHED_IDLE && !(io->burner_iterations%4096));
    uint64_t first_iterations=io->burner_iterations;
    NC_ASSERT(!nc_diag_idle_burner_stop(io) && nc_test_getrusage_calls()==1);
    NC_ASSERT(!nc_diag_idle_burner_start(io) && io->idle_burner && nc_test_calls("pthread_create")==2);
    NC_ASSERT(!nc_diag_idle_burner_stop(io) && !io->idle_burner && nc_test_getrusage_calls()==2);
    NC_ASSERT(io->burner_cpu.user_us==4691356 && io->burner_cpu.sys_us==3975308 &&
        io->burner_cpu.vcsw==246 && io->burner_cpu.ivcsw==90 && io->burner_iterations>=first_iterations &&
        !(io->burner_iterations%4096));
    NC_ASSERT(!nc_diag_idle_burner_start(io) && io->idle_burner && nc_test_calls("pthread_create")==3);
    nc_linux_close(io);
    NC_ASSERT(nc_test_getrusage_calls()==3 && !nc_test_open_fds());
}
static void idle_burner_netplan_requires_placement_and_cpu_range(void) {
    nc_settings settings;nc_test_settings(&settings);
    nc_netplan plan={.route_count=1,.tun_routes={{4,{10,10,31,1},32}},.router_gateway4={4,{172,31,32,1}},
        .diag_idle_burner=true,.diag_idle_burner_cpu=1};
    NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_INVALID);
    plan.cpu_affinity=true;plan.cpu_owner=3;NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_OK);
    plan.diag_idle_burner_cpu=64;NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_INVALID);
    plan.diag_idle_burner_cpu=0;NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_OK);
    plan.diag_idle_burner_cpu=63;NC_ASSERT(nc_netplan_validate(&settings,&plan)==NC_OK);
}
static void both_writers_and_sender_report(void) { thread_cpu_loop(1,false); }
static void rx_worker_report(void) { thread_cpu_loop(2,false); }
static void worker_capture_errors_are_nonfatal(void) { thread_cpu_loop(1,true); }
#endif
const nc_test_case nc_thread_cpu_tests[]={
    {"thread_cpu","capture_known_failure_and_errno",capture_known_failure_and_errno},
    {"thread_cpu","nice_sets_exact_signed_values_and_reports_kernel_errors",nice_sets_exact_signed_values_and_reports_kernel_errors},
    {"thread_cpu","sched_idle_calls_kernel_boundary_and_preserves_getter_errors",sched_idle_calls_kernel_boundary_and_preserves_getter_errors},
    {"thread_cpu","maximum_rows_fit_within_960_bytes",maximum_rows_fit_within_960_bytes},
    {"thread_cpu","inline_owner_and_disabled_workers",inline_owner_and_disabled_workers},
#if !defined(NC_PIPELINE_PROFILE) && !defined(NC_MATCHED_WINDOW_DIAG) && !defined(NC_CPU_ATTRIBUTION_DIAG) && !defined(NC_SYSCALL_ATTRIBUTION_DIAG)
    {"thread_cpu","sched_roles_apply_once_to_own_tids_after_affinity",sched_roles_apply_once_to_own_tids_after_affinity},
    {"thread_cpu","sched_failures_abort_startup_and_name_role_and_errno",sched_failures_abort_startup_and_name_role_and_errno},
    {"thread_cpu","sched_sender_and_rx_rebind_reapply_only_their_own_policy",sched_sender_and_rx_rebind_reapply_only_their_own_policy},
    {"thread_cpu","sched_idle_rebind_does_not_raise_inherited_nice",sched_idle_rebind_does_not_raise_inherited_nice},
    {"thread_cpu","sched_sender_and_rx_rebind_failures_are_explicit",sched_sender_and_rx_rebind_failures_are_explicit},
    {"thread_cpu","nice_roles_apply_to_own_tids_with_and_without_affinity",nice_roles_apply_to_own_tids_with_and_without_affinity},
    {"thread_cpu","nice_failures_abort_startup_and_join_workers",nice_failures_abort_startup_and_join_workers},
    {"thread_cpu","nice_initial_getter_failure_precedes_network_setup",nice_initial_getter_failure_precedes_network_setup},
    {"thread_cpu","nice_sender_rebind_restores_original_or_explicit_priority",nice_sender_rebind_restores_original_or_explicit_priority},
    {"thread_cpu","nice_sender_rebind_reset_failures_are_explicit",nice_sender_rebind_reset_failures_are_explicit},
    {"thread_cpu","nice_rx_rebind_restores_original_and_reports_reset_failures",nice_rx_rebind_restores_original_and_reports_reset_failures},
    {"thread_cpu","nice_direct_tx_restarts_preserve_worker_priority",nice_direct_tx_restarts_preserve_worker_priority},
    {"thread_cpu","auto_direct_tx_restarts_reapply_current_mask",auto_direct_tx_restarts_reapply_current_mask},
    {"thread_cpu","auto_pack_live_workers_share_one_cpu_and_move_together",auto_pack_live_workers_share_one_cpu_and_move_together},
    {"thread_cpu","auto_pack_failure_disables_once_and_restores_all_live_roles",auto_pack_failure_disables_once_and_restores_all_live_roles},
    {"thread_cpu","auto_pack_final_row_reports_mode_cpus_and_restores_owner_on_exit",auto_pack_final_row_reports_mode_cpus_and_restores_owner_on_exit},
    {"thread_cpu","idle_burner_is_opt_in_starts_last_and_reports_after_join",idle_burner_is_opt_in_starts_last_and_reports_after_join},
    {"thread_cpu","idle_burner_failures_abort_and_join_workers",idle_burner_failures_abort_and_join_workers},
    {"thread_cpu","idle_burner_stop_restart_rebind_and_close_join",idle_burner_stop_restart_rebind_and_close_join},
    {"thread_cpu","idle_burner_netplan_requires_placement_and_cpu_range",idle_burner_netplan_requires_placement_and_cpu_range},
    {"thread_cpu","both_writers_and_sender_report",both_writers_and_sender_report},
    {"thread_cpu","rx_worker_report",rx_worker_report},
    {"thread_cpu","worker_capture_errors_are_nonfatal",worker_capture_errors_are_nonfatal},
#endif
};
const size_t nc_thread_cpu_test_count=sizeof nc_thread_cpu_tests/sizeof nc_thread_cpu_tests[0];
