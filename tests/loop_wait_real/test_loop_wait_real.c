#include "../../src/linux/loop_wait.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr,"FAIL %s:%d errno=%d\n",__FILE__,__LINE__,errno);exit(1); \
} } while (0)

static void eventfd_levels_and_same_numeric_reopen(void) {
    struct nc_loop_wait wait;
    CHECK(nc_loop_wait_init(&wait)==0);
    CHECK((fcntl(wait.epfd,F_GETFD)&FD_CLOEXEC)!=0);
    int fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);CHECK(fd>=0);
    struct pollfd fds[]={{-1,POLLIN,9},{fd,POLLIN|POLLOUT,9}};
    CHECK(nc_loop_wait(&wait,fds,2,0,1)==1 && !fds[0].revents && fds[1].revents==POLLOUT);
    uint64_t calls=wait.ctl_count;
    CHECK(nc_loop_wait(&wait,fds,2,0,1)==1 && wait.ctl_count==calls);
    uint64_t token=7,result=0;CHECK(write(fd,&token,sizeof token)==sizeof token);
    CHECK(nc_loop_wait(&wait,fds,2,0,1)==1 && fds[1].revents==(POLLIN|POLLOUT));
    CHECK(read(fd,&result,sizeof result)==sizeof result && result==token);
    fds[1].events=POLLIN;
    CHECK(nc_loop_wait(&wait,fds,2,0,1)==0 && !fds[1].revents && wait.ctl_count==calls+1);
    CHECK(close(fd)==0);
    int replacement=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);CHECK(replacement==fd);
    CHECK(write(replacement,&token,sizeof token)==sizeof token);
    CHECK(nc_loop_wait(&wait,fds,2,100,2)==1 && fds[1].revents==POLLIN);
    CHECK(wait.ctl_count>calls+1 && !wait.errors);
    CHECK(read(replacement,&result,sizeof result)==sizeof result && result==token);
    fds[1].fd=-1;
    CHECK(nc_loop_wait(&wait,fds,2,0,2)==0 && !fds[1].revents);
    CHECK(close(replacement)==0);nc_loop_wait_close(&wait);
    puts("PASS loop_wait_real/eventfd_levels_and_same_numeric_reopen");
}

static void pipe_read_write_and_hup(void) {
    struct nc_loop_wait wait;CHECK(nc_loop_wait_init(&wait)==0);
    int pipefd[2];CHECK(pipe2(pipefd,O_NONBLOCK|O_CLOEXEC)==0);
    struct pollfd fds[]={{pipefd[0],POLLIN,0},{pipefd[1],POLLOUT,0}};
    CHECK(nc_loop_wait(&wait,fds,2,0,0)==1 && !fds[0].revents && fds[1].revents==POLLOUT);
    uint8_t byte=0x41,copy=0;CHECK(write(pipefd[1],&byte,1)==1);
    CHECK(nc_loop_wait(&wait,fds,2,100,0)==2 && fds[0].revents==POLLIN && fds[1].revents==POLLOUT);
    CHECK(read(pipefd[0],&copy,1)==1 && copy==byte);
    CHECK(close(pipefd[1])==0);fds[1].fd=-1;fds[0].events=0;
    CHECK(nc_loop_wait(&wait,fds,2,100,0)==1 && fds[0].revents==POLLHUP && !fds[1].revents);
    CHECK(close(pipefd[0])==0);nc_loop_wait_close(&wait);
    puts("PASS loop_wait_real/pipe_read_write_and_hup");
}

static void socketpair_read_write_and_hup(void) {
    int pair[2]={-1,-1};
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)<0 &&
        (errno==EPERM || errno==EACCES)) {
        puts("SKIP loop_wait_real/socketpair_read_write_and_hup: sandbox denied socketpair; eventfd and pipe passed");
        return;
    }
    CHECK(pair[0]>=0 && pair[1]>=0);
    struct nc_loop_wait wait;CHECK(nc_loop_wait_init(&wait)==0);
    struct pollfd fds[]={{pair[0],POLLIN|POLLOUT,0},{pair[1],POLLIN,0}};
    CHECK(nc_loop_wait(&wait,fds,2,0,0)==1 && fds[0].revents==POLLOUT && !fds[1].revents);
    uint8_t byte=0x51,copy=0;CHECK(write(pair[1],&byte,1)==1);
    CHECK(nc_loop_wait(&wait,fds,2,100,0)==1 && fds[0].revents==(POLLIN|POLLOUT));
    CHECK(read(pair[0],&copy,1)==1 && copy==byte);
    CHECK(close(pair[1])==0);fds[1].fd=-1;fds[0].events=0;
    CHECK(nc_loop_wait(&wait,fds,2,100,0)==1 && (fds[0].revents&POLLHUP));
    CHECK(close(pair[0])==0);nc_loop_wait_close(&wait);
    puts("PASS loop_wait_real/socketpair_read_write_and_hup");
}

static void signalfd_sigterm(void) {
    sigset_t set,old;CHECK(sigemptyset(&set)==0 && sigaddset(&set,SIGTERM)==0);
    CHECK(sigprocmask(SIG_BLOCK,&set,&old)==0);
    int fd=signalfd(-1,&set,SFD_NONBLOCK|SFD_CLOEXEC);CHECK(fd>=0);
    struct nc_loop_wait wait;CHECK(nc_loop_wait_init(&wait)==0);
    struct pollfd fds[]={{fd,POLLIN,0}};
    CHECK(kill(getpid(),SIGTERM)==0);
    CHECK(nc_loop_wait(&wait,fds,1,100,0)==1 && fds[0].revents==POLLIN);
    struct signalfd_siginfo signal;
    CHECK(read(fd,&signal,sizeof signal)==sizeof signal && signal.ssi_signo==SIGTERM);
    CHECK(nc_loop_wait(&wait,fds,1,0,0)==0 && !fds[0].revents);
    nc_loop_wait_close(&wait);CHECK(close(fd)==0 && sigprocmask(SIG_SETMASK,&old,NULL)==0);
    puts("PASS loop_wait_real/signalfd_sigterm");
}

int main(void) {
    eventfd_levels_and_same_numeric_reopen();
    pipe_read_write_and_hup();
    socketpair_read_write_and_hup();
    signalfd_sigterm();
    puts("PASS loop_wait_real tests");
    return 0;
}
