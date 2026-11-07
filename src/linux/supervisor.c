#include "supervisor.h"

#include <errno.h>
#include <signal.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <stdbool.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const int managed_signals[] = {SIGTERM, SIGINT, SIGCHLD};
static volatile sig_atomic_t stop_requested;

static void notify(int signal_number) {
    if (signal_number != SIGCHLD) stop_requested = 1;
}

static int report(FILE *err, const char *reason) {
    fprintf(err, "error field=profiles line=0 code=SYS reason=%s\n", reason);
    return 1;
}

int nc_profile_ready(int fd) {
    ssize_t written;
    do written = write(fd, "R", 1); while (written < 0 && errno == EINTR);
    close(fd);
    return written == 1 ? 0 : -1;
}

static size_t reap(pid_t *children, size_t count) {
    size_t alive = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!children[i]) continue;
        pid_t result;
        do result = waitpid(children[i], NULL, WNOHANG); while (result < 0 && errno == EINTR);
        if (result == children[i] || (result < 0 && errno == ECHILD)) children[i] = 0;
        else ++alive;
    }
    return alive;
}

/* Signals stay blocked while examining child state. pselect atomically
 * unblocks them for the wait, including a child exit just before the wait. */
static int wait_event(int fd, const sigset_t *mask, const struct timespec *deadline) {
    struct timespec left, *timeout = NULL;
    if (deadline) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return -1;
        left.tv_sec = deadline->tv_sec - now.tv_sec;
        left.tv_nsec = deadline->tv_nsec - now.tv_nsec;
        if (left.tv_nsec < 0) {
            --left.tv_sec;
            left.tv_nsec += 1000000000L;
        }
        if (left.tv_sec < 0) return 0;
        timeout = &left;
    }
    fd_set ready;
    FD_ZERO(&ready);
    if (fd >= 0) FD_SET(fd, &ready);
    return pselect(fd + 1, fd >= 0 ? &ready : NULL, NULL, NULL, timeout, mask);
}

static bool stop_children(pid_t *children, size_t count, const sigset_t *mask) {
    reap(children, count);
    for (size_t i = 0; i < count; ++i)
        if (children[i]) kill(children[i], SIGTERM);

    struct timespec deadline;
    bool clock_ok = clock_gettime(CLOCK_MONOTONIC, &deadline) == 0;
    if (clock_ok) deadline.tv_sec += 5;
    while (reap(children, count) && clock_ok) {
        if (wait_event(-1, mask, &deadline) < 0 && errno == EINTR) continue;
        break;
    }

    if (!reap(children, count)) return true;
    for (size_t i = 0; i < count; ++i)
        if (children[i]) kill(children[i], SIGKILL);
    for (size_t i = 0; i < count; ++i) {
        if (!children[i]) continue;
        while (waitpid(children[i], NULL, 0) < 0 && errno == EINTR) {}
    }
    return false;
}

int nc_supervise_profiles(size_t count, nc_profile_worker worker, void *context, FILE *err) {
    if (!worker || !err || count < 2 || count > NC_PROFILE_LIMIT) return 1;

    sigset_t managed, saved_mask, wait_mask;
    sigemptyset(&managed);
    for (size_t i = 0; i < 3; ++i) sigaddset(&managed, managed_signals[i]);
    if (sigprocmask(SIG_BLOCK, &managed, &saved_mask) < 0) return report(err, "signal_mask");

    wait_mask = saved_mask;
    for (size_t i = 0; i < 3; ++i) sigdelset(&wait_mask, managed_signals[i]);
    struct sigaction action = {.sa_handler = notify}, saved_action[3];
    sigemptyset(&action.sa_mask);

    int code = 1, ready = -1;
    size_t handlers = 0, started = 0;
    pid_t children[NC_PROFILE_LIMIT] = {0};
    stop_requested = 0;
    for (; handlers < 3; ++handlers) {
        if (sigaction(managed_signals[handlers], &action, &saved_action[handlers]) < 0) {
            report(err, "signal_handler");
            goto done;
        }
    }

    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) < 0) {
        report(err, "clock");
        goto done;
    }
    deadline.tv_sec += 20;
#ifdef __linux__
    const pid_t parent = getpid();
#endif
    for (size_t i = 0; i < count; ++i) {
        int pipe_fds[2];
        if (pipe(pipe_fds) < 0) {
            report(err, "readiness_pipe");
            goto done;
        }
        ready = pipe_fds[0];
        if (ready >= FD_SETSIZE) {
            close(pipe_fds[1]);
            report(err, "readiness_fd");
            goto done;
        }

        pid_t child = fork();
        if (child == 0) {
            close(ready);
#ifdef __linux__
            /* The supervisor can die between fork and prctl. Check the
             * parent after arming the signal and before opening resources. */
            if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGTERM, 0L, 0L, 0L) < 0 ||
                getppid() != parent) _exit(1);
#endif
            /* TERM/INT remain blocked for the worker's own signalfd, even
             * during startup. Parent handlers are never used by workers. */
            action.sa_handler = SIG_DFL;
            for (size_t j = 0; j < 3; ++j)
                if (sigaction(managed_signals[j], &action, NULL) < 0) _exit(1);
            _exit(worker(i, pipe_fds[1], context));
        }
        close(pipe_fds[1]);
        if (child < 0) {
            report(err, "fork");
            goto done;
        }
        children[started++] = child;

        for (;;) {
            int event = wait_event(ready, &wait_mask, &deadline);
            int wait_error = errno;
            if (stop_requested) { code = 0; goto done; }
            if (reap(children, started) != started) {
                report(err, "worker_startup");
                goto done;
            }
            if (event < 0 && wait_error == EINTR) continue;
            if (event <= 0) {
                report(err, event == 0 ? "readiness_timeout" : "readiness_wait");
                goto done;
            }
            char mark;
            ssize_t bytes;
            do bytes = read(ready, &mark, 1); while (bytes < 0 && errno == EINTR);
            if (bytes != 1 || mark != 'R') {
                report(err, "worker_readiness");
                goto done;
            }
            close(ready);
            ready = -1;
            break;
        }
    }

    for (;;) {
        int event = wait_event(-1, &wait_mask, NULL);
        int wait_error = errno;
        if (stop_requested) { code = 0; break; }
        if (reap(children, started) != started) {
            report(err, "worker_exit");
            break;
        }
        if (event < 0 && wait_error != EINTR) {
            report(err, "worker_wait");
            break;
        }
    }

done:
    if (started && !stop_children(children, started, &wait_mask)) code = report(err, "worker_stop_timeout");
    if (ready >= 0) close(ready);
    while (handlers) {
        --handlers;
        if (sigaction(managed_signals[handlers], &saved_action[handlers], NULL) < 0)
            code = report(err, "restore_handler");
    }
    if (sigprocmask(SIG_SETMASK, &saved_mask, NULL) < 0) code = report(err, "restore_mask");
    return code;
}
