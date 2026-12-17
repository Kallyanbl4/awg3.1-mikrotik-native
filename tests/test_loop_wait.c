#include "support.h"
#include "linux_syscalls.h"
#include "../src/linux/loop_wait.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>

static int socket_fd(void) {return nc_test_socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK,0);}
static int wait_empty(struct nc_loop_wait *w,struct pollfd *fds,nfds_t count,uint64_t generation) {
    nc_test_epoll_events(NULL,0);return nc_loop_wait(w,fds,count,7,generation);
}
static const nc_test_call *ctl(unsigned index) {
    for (size_t i=0;i<nc_test_journal_count;++i) if (!strcmp(nc_test_journal[i].name,"epoll_ctl")) {
        if (!index--) return &nc_test_journal[i];
    }
    NC_ASSERT(false);return NULL;
}
static void unchanged_set_and_events_mod_only(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(nc_loop_wait_init(&w)==0);
    int fd=socket_fd();struct pollfd p={fd,POLLIN,37};
    NC_ASSERT(wait_empty(&w,&p,1,1)==0 && !p.revents && w.ctl_count==1);
    NC_ASSERT(ctl(0)->arg==EPOLL_CTL_ADD && ctl(0)->flags==EPOLLIN);
    NC_ASSERT(wait_empty(&w,&p,1,1)==0 && w.ctl_count==1);
    p.events=POLLIN|POLLOUT;
    NC_ASSERT(wait_empty(&w,&p,1,1)==0 && w.ctl_count==2);
    NC_ASSERT(ctl(1)->arg==EPOLL_CTL_MOD && ctl(1)->flags==(EPOLLIN|EPOLLOUT));
    NC_ASSERT(!w.errors && !nc_test_calls("poll"));
    nc_loop_wait_close(&w);nc_test_close(fd);NC_ASSERT(!nc_test_open_fds());
}
static void disable_replace_swap_and_shrink(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int a=socket_fd(),b=socket_fd(),c=socket_fd();struct pollfd p[]={{a,POLLIN,0},{b,POLLOUT,0}};
    NC_ASSERT(!wait_empty(&w,p,2,1));p[0].fd=b;p[1].fd=a;
    NC_ASSERT(!wait_empty(&w,p,2,1) && w.ctl_count==6);
    NC_ASSERT(ctl(2)->arg==EPOLL_CTL_DEL && ctl(2)->fd==a);
    NC_ASSERT(ctl(3)->arg==EPOLL_CTL_DEL && ctl(3)->fd==b);
    NC_ASSERT(ctl(4)->arg==EPOLL_CTL_ADD && ctl(4)->fd==b && ctl(4)->oif==0);
    NC_ASSERT(ctl(5)->arg==EPOLL_CTL_ADD && ctl(5)->fd==a && ctl(5)->oif==1);
    p[0].fd=c;NC_ASSERT(!wait_empty(&w,p,2,1) && w.ctl_count==8);
    NC_ASSERT(ctl(6)->arg==EPOLL_CTL_DEL && ctl(6)->fd==b);
    NC_ASSERT(ctl(7)->arg==EPOLL_CTL_ADD && ctl(7)->fd==c);
    p[0].fd=-1;NC_ASSERT(!wait_empty(&w,p,2,1) && w.ctl_count==9 && ctl(8)->arg==EPOLL_CTL_DEL);
    NC_ASSERT(!wait_empty(&w,NULL,0,1) && w.ctl_count==10 && ctl(9)->fd==a);
    nc_loop_wait_close(&w);nc_test_close(a);nc_test_close(b);nc_test_close(c);
}
static void generation_same_number_registers_new_socket(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int fd=socket_fd();struct pollfd p={fd,POLLIN,0};NC_ASSERT(!wait_empty(&w,&p,1,1));
    nc_test_close(fd);int replacement=socket_fd();NC_ASSERT(replacement==fd);
    const struct epoll_event ready={.events=EPOLLIN,.data.u32=0};nc_test_epoll_events(&ready,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,2)==1 && p.revents==POLLIN && w.ctl_count==2);
    NC_ASSERT(ctl(1)->arg==EPOLL_CTL_ADD && ctl(1)->fd==fd && !w.errors);
    nc_loop_wait_close(&w);nc_test_close(fd);
}
static void generation_live_fds_add_falls_back_to_mod(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int a=socket_fd(),b=socket_fd();struct pollfd p[]={{a,POLLIN,0},{b,0,0}};
    NC_ASSERT(!wait_empty(&w,p,2,7));
    NC_ASSERT(!wait_empty(&w,p,2,8) && w.ctl_count==6 && !w.errors);
    NC_ASSERT(ctl(2)->arg==EPOLL_CTL_ADD && ctl(3)->arg==EPOLL_CTL_MOD && ctl(3)->oif==0);
    NC_ASSERT(ctl(4)->arg==EPOLL_CTL_ADD && ctl(5)->arg==EPOLL_CTL_MOD && ctl(5)->oif==1);
    NC_ASSERT(!wait_empty(&w,p,2,8) && w.ctl_count==6);
    nc_loop_wait_close(&w);nc_test_close(a);nc_test_close(b);
}
static void closed_and_missing_del_are_recovered(void) {
    const int errors[]={ENOENT,EBADF};
    for (unsigned i=0;i<2;++i) {
        nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
        int a=socket_fd(),b=socket_fd();struct pollfd p={a,POLLIN,0};NC_ASSERT(!wait_empty(&w,&p,1,1));
        nc_test_close(a);p.fd=b;nc_test_syscall_fail("epoll_ctl",errors[i],1);
        NC_ASSERT(!wait_empty(&w,&p,1,2) && !w.errors && w.ctl_count==3);
        NC_ASSERT(ctl(1)->arg==EPOLL_CTL_DEL && ctl(2)->arg==EPOLL_CTL_ADD);
        nc_test_syscall_fail(NULL,0,0);nc_loop_wait_close(&w);nc_test_close(b);
    }
}
static void zero_events_still_delivers_error_and_hangup(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int fd=socket_fd();struct pollfd p={fd,0,0};nc_test_poll_fault(POLLERR|POLLHUP);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,1)==1 && p.revents==(POLLERR|POLLHUP));
    NC_ASSERT(ctl(0)->arg==EPOLL_CTL_ADD && ctl(0)->flags==0);
    nc_loop_wait_close(&w);nc_test_close(fd);
}
static void events_map_by_index_and_count_distinct_slots(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int a=socket_fd(),b=socket_fd();struct pollfd p[]={{a,POLLIN|POLLOUT,99},{-1,POLLIN,99},{b,POLLPRI,99}};
    const struct epoll_event ready[]={
        {.events=EPOLLPRI|EPOLLHUP,.data.u32=2},
        {.events=EPOLLIN,.data.u32=0},{.events=EPOLLOUT|EPOLLERR,.data.u32=0}};
    nc_test_epoll_events(ready,3);
    NC_ASSERT(nc_loop_wait(&w,p,3,11,1)==2);
    NC_ASSERT(p[0].revents==(POLLIN|POLLOUT|POLLERR) && !p[1].revents && p[2].revents==(POLLPRI|POLLHUP));
    NC_ASSERT(!wait_empty(&w,p,3,1) && !p[0].revents && !p[1].revents && !p[2].revents);
    nc_loop_wait_close(&w);nc_test_close(a);nc_test_close(b);
}
static void timeout_and_eintr_preserve_poll_contract(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    NC_ASSERT(nc_loop_wait(&w,NULL,0,123,0)==0);
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].arg==123);
    int fd=socket_fd();struct pollfd p={fd,POLLIN,123};
    nc_test_syscall_fail("epoll_wait",EINTR,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,-1,0)==-1 && errno==EINTR && !p.revents && !w.errors);
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].arg==-1);
    nc_test_syscall_fail(NULL,0,0);NC_ASSERT(!wait_empty(&w,&p,1,0) && w.ctl_count==1);
    nc_loop_wait_close(&w);nc_test_close(fd);
}
static void create_ctl_and_wait_errors_are_explicit(void) {
    nc_test_linux_reset();struct nc_loop_wait w;nc_test_syscall_fail("epoll_create1",EMFILE,1);
    NC_ASSERT(nc_loop_wait_init(&w)==-1 && errno==EMFILE && w.epfd==-1 && w.errors==1);
    nc_loop_wait_close(&w);NC_ASSERT(!nc_test_open_fds());
    nc_test_syscall_fail(NULL,0,0);NC_ASSERT(!nc_loop_wait_init(&w));
    int fd=socket_fd();struct pollfd p={fd,POLLIN,41};nc_test_syscall_fail("epoll_ctl",ENOSPC,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,1)==-1 && errno==ENOSPC && !p.revents && w.errors==1);
    NC_ASSERT(!nc_test_calls("epoll_wait"));
    nc_test_syscall_fail(NULL,0,0);NC_ASSERT(!wait_empty(&w,&p,1,1));
    p.events=POLLOUT;nc_test_syscall_fail("epoll_ctl",EIO,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,1)==-1 && errno==EIO && w.errors==2);
    nc_test_syscall_fail(NULL,0,0);NC_ASSERT(!wait_empty(&w,&p,1,1));
    nc_test_syscall_fail("epoll_wait",EBADF,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,1)==-1 && errno==EBADF && w.errors==3);
    nc_test_syscall_fail(NULL,0,0);p.fd=-1;nc_test_syscall_fail("epoll_ctl",EIO,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,1)==-1 && errno==EIO && w.errors==4);
    nc_test_syscall_fail(NULL,0,0);NC_ASSERT(!wait_empty(&w,&p,1,1));
    errno=EAGAIN;uint64_t calls=w.ctl_count;nc_loop_wait_close(&w);
    NC_ASSERT(errno==EAGAIN && w.epfd==-1 && w.ctl_count==calls && w.errors==4);
    nc_loop_wait_close(&w);nc_test_close(fd);NC_ASSERT(!nc_test_open_fds());
}
static void generation_fallback_mod_failure_is_explicit(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int fd=socket_fd();struct pollfd p={fd,POLLIN,0};NC_ASSERT(!wait_empty(&w,&p,1,1));
    nc_test_syscall_fail("epoll_ctl",EIO,2);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,2)==-1 && errno==EIO && w.ctl_count==3 && w.errors==1);
    nc_test_syscall_fail(NULL,0,0);NC_ASSERT(!wait_empty(&w,&p,1,2) && w.ctl_count==5);
    nc_loop_wait_close(&w);nc_test_close(fd);
}
static void failed_generation_refresh_keeps_removed_slots_tracked(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int a=socket_fd(),b=socket_fd();struct pollfd p[]={{a,POLLIN,0},{b,POLLIN,0}};
    NC_ASSERT(!wait_empty(&w,p,2,1));nc_test_syscall_fail("epoll_ctl",EIO,2);
    NC_ASSERT(nc_loop_wait(&w,p,2,0,2)==-1 && errno==EIO && w.generation==1);
    nc_test_syscall_fail(NULL,0,0);
    NC_ASSERT(!wait_empty(&w,p,1,2) && w.generation==2 && w.ctl_count==7);
    NC_ASSERT(ctl(4)->arg==EPOLL_CTL_DEL && ctl(4)->fd==b);
    NC_ASSERT(ctl(5)->arg==EPOLL_CTL_ADD && ctl(6)->arg==EPOLL_CTL_MOD);
    nc_loop_wait_close(&w);nc_test_close(a);nc_test_close(b);
}
static void invalid_and_duplicate_inputs_fail_before_control(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int fd=socket_fd();struct pollfd p[]={{fd,POLLIN,7},{fd,POLLOUT,7}};
    NC_ASSERT(nc_loop_wait(&w,p,2,0,1)==-1 && errno==EINVAL && !p[0].revents && !p[1].revents);
    NC_ASSERT(!w.ctl_count && !nc_test_calls("epoll_wait"));
    struct pollfd many[NC_LOOP_WAIT_MAX+1];memset(many,0,sizeof many);
    NC_ASSERT(nc_loop_wait(&w,many,NC_LOOP_WAIT_MAX+1,0,1)==-1 && errno==EINVAL);
    NC_ASSERT(nc_loop_wait(&w,NULL,1,0,1)==-1 && errno==EINVAL);
    nc_loop_wait_close(&w);nc_test_close(fd);
}
static void ring_slots_deliver_and_retire_on_fallback(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int rx=socket_fd(),udp=socket_fd(),monitor=socket_fd();
    struct pollfd p[11];
    for (unsigned i=0;i<11;++i) p[i]=(struct pollfd){-1,0,0};
    p[0]=(struct pollfd){rx,POLLIN,0};
    p[9]=(struct pollfd){udp,POLLOUT,0};p[10]=(struct pollfd){monitor,POLLIN,0};
    const struct epoll_event ready[]={
        {.events=EPOLLOUT,.data.u32=9},{.events=EPOLLIN,.data.u32=10}};
    nc_test_epoll_events(ready,2);
    NC_ASSERT(nc_loop_wait(&w,p,11,0,1)==2 && p[9].revents==POLLOUT && p[10].revents==POLLIN);
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].flags==11);
    p[0]=(struct pollfd){udp,POLLIN,0};
    NC_ASSERT(!wait_empty(&w,p,3,1));
    NC_ASSERT(nc_test_journal[nc_test_journal_count-1].flags==9);
    NC_ASSERT(!w.slots[9].registered && !w.slots[10].registered);
    nc_loop_wait_close(&w);nc_test_close(rx);nc_test_close(udp);nc_test_close(monitor);
    NC_ASSERT(!nc_test_open_fds());
}
static void counters_saturate_and_untrusted_index_is_rejected(void) {
    nc_test_linux_reset();struct nc_loop_wait w;NC_ASSERT(!nc_loop_wait_init(&w));
    int fd=socket_fd();struct pollfd p={fd,POLLIN,0};w.ctl_count=w.errors=UINT64_MAX;
    const struct epoll_event event={.events=EPOLLIN,.data.u32=7};nc_test_epoll_events(&event,1);
    NC_ASSERT(nc_loop_wait(&w,&p,1,0,1)==-1 && errno==EIO);
    NC_ASSERT(w.ctl_count==UINT64_MAX && w.errors==UINT64_MAX);
    nc_loop_wait_close(&w);nc_test_close(fd);
}
typedef struct {
    struct nc_loop_wait *wait;
    const struct pollfd *fds;
    unsigned count,controls,waits,calls;
    size_t boundary;
} before_wait_context;
static void observe_before_wait(void *context) {
    before_wait_context *c=context;
    NC_ASSERT(nc_test_calls("epoll_ctl")==c->controls && nc_test_calls("epoll_wait")==c->waits);
    NC_ASSERT(nc_test_journal_count && !strcmp(nc_test_journal[nc_test_journal_count-1].name,"epoll_ctl"));
    NC_ASSERT(c->wait->generation_set && c->wait->generation==1);
    for (unsigned i=0;i<c->count;++i) {
        NC_ASSERT(c->wait->slots[i].registered && c->wait->slots[i].fd==c->fds[i].fd &&
            c->wait->slots[i].events==c->fds[i].events);
    }
    c->boundary=nc_test_journal_count;++c->calls;errno=EDOM;
}
static void before_wait_observes_completed_control_and_skips_control_failure(void) {
    nc_test_linux_reset();struct nc_loop_wait w;memset(&w,0xff,sizeof w);
    NC_ASSERT(!nc_loop_wait_init(&w) && !w.before_wait && !w.wait_context);
    int a=socket_fd(),b=socket_fd();struct pollfd p[]={{a,POLLIN,0},{b,POLLOUT,0}};
    before_wait_context context={.wait=&w,.fds=p,.count=2,.controls=2};
    w.before_wait=observe_before_wait;w.wait_context=&context;
    errno=EAGAIN;
    NC_ASSERT(!wait_empty(&w,p,2,1) && context.calls==1 && errno==EAGAIN);
    NC_ASSERT(!strcmp(nc_test_journal[context.boundary].name,"epoll_wait"));
    p[1].events=POLLIN;context.controls=3;context.waits=1;
    NC_ASSERT(!wait_empty(&w,p,2,1) && context.calls==2);
    NC_ASSERT(!strcmp(nc_test_journal[context.boundary].name,"epoll_wait"));
    p[0].events=POLLOUT;nc_test_syscall_fail("epoll_ctl",ENOSPC,1);
    NC_ASSERT(nc_loop_wait(&w,p,2,0,1)==-1 && errno==ENOSPC && context.calls==2 && nc_test_calls("epoll_wait")==2);
    nc_test_syscall_fail(NULL,0,0);context.controls=5;context.waits=2;
    nc_test_syscall_fail("epoll_wait",EINTR,1);
    NC_ASSERT(nc_loop_wait(&w,p,2,0,1)==-1 && errno==EINTR && context.calls==3);
    NC_ASSERT(!strcmp(nc_test_journal[context.boundary].name,"epoll_wait"));
    nc_test_syscall_fail(NULL,0,0);nc_loop_wait_close(&w);nc_test_close(a);nc_test_close(b);
    NC_ASSERT(!nc_test_open_fds());
}
const nc_test_case nc_loop_wait_tests[]={
    {"loop_wait","before_wait_observes_completed_control_and_skips_control_failure",before_wait_observes_completed_control_and_skips_control_failure},
    {"loop_wait","unchanged_set_and_events_mod_only",unchanged_set_and_events_mod_only},
    {"loop_wait","disable_replace_swap_and_shrink",disable_replace_swap_and_shrink},
    {"loop_wait","generation_same_number_registers_new_socket",generation_same_number_registers_new_socket},
    {"loop_wait","generation_live_fds_add_falls_back_to_mod",generation_live_fds_add_falls_back_to_mod},
    {"loop_wait","closed_and_missing_del_are_recovered",closed_and_missing_del_are_recovered},
    {"loop_wait","zero_events_still_delivers_error_and_hangup",zero_events_still_delivers_error_and_hangup},
    {"loop_wait","events_map_by_index_and_count_distinct_slots",events_map_by_index_and_count_distinct_slots},
    {"loop_wait","timeout_and_eintr_preserve_poll_contract",timeout_and_eintr_preserve_poll_contract},
    {"loop_wait","create_ctl_and_wait_errors_are_explicit",create_ctl_and_wait_errors_are_explicit},
    {"loop_wait","generation_fallback_mod_failure_is_explicit",generation_fallback_mod_failure_is_explicit},
    {"loop_wait","failed_generation_refresh_keeps_removed_slots_tracked",failed_generation_refresh_keeps_removed_slots_tracked},
    {"loop_wait","invalid_and_duplicate_inputs_fail_before_control",invalid_and_duplicate_inputs_fail_before_control},
    {"loop_wait","ring_slots_deliver_and_retire_on_fallback",ring_slots_deliver_and_retire_on_fallback},
    {"loop_wait","counters_saturate_and_untrusted_index_is_rejected",counters_saturate_and_untrusted_index_is_rejected},
};
const size_t nc_loop_wait_test_count=sizeof nc_loop_wait_tests/sizeof nc_loop_wait_tests[0];
