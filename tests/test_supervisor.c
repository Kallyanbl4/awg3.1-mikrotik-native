#include "../src/linux/supervisor.h"
#include "support.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    int events;
    bool fail_second;
} scenario;

static int worker(size_t index, int ready_fd, void *context) {
    const scenario *test = context;
    pid_t self = getpid();
    if (index == 1 && test->fail_second) {
        if (write(test->events, &self, sizeof self) != sizeof self) return 1;
        return 7;
    }
    if (nc_profile_ready(ready_fd) < 0 ||
        write(test->events, &self, sizeof self) != sizeof self) return 1;

    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    int signal_number;
    return sigwait(&stop, &signal_number) != 0 || signal_number != SIGTERM;
}

enum supervisor_end { CLEAN_STOP, STARTUP_FAILURE, PARENT_DEATH };

static void check_supervisor(enum supervisor_end end) {
    int events[2];
    NC_ASSERT(pipe(events) == 0);
    pid_t supervisor = fork();
    NC_ASSERT(supervisor >= 0);
    if (!supervisor) {
        close(events[0]);
        scenario test = {events[1], end == STARTUP_FAILURE};
        _exit(nc_supervise_profiles(2, worker, &test, stderr));
    }

    close(events[1]);
    pid_t children[2] = {0};
    size_t received = 0;
    struct pollfd event = {.fd=events[0],.events=POLLIN};
    while (received < 2 && poll(&event, 1, 8000) > 0 &&
           read(events[0], &children[received], sizeof *children) == sizeof *children)
        ++received;
    if (received == 2 && end != STARTUP_FAILURE)
        kill(supervisor, end == PARENT_DEATH ? SIGKILL : SIGTERM);
    bool closed = received == 2 && poll(&event, 1, 8000) > 0 &&
                  read(events[0], children, sizeof *children) == 0;
    close(events[0]);
    if (!closed) {
        for (size_t i = 0; i < received; ++i) kill(children[i], SIGKILL);
        kill(supervisor, SIGKILL);
    }

    int status;
    pid_t result;
    do result = waitpid(supervisor, &status, 0); while (result < 0 && errno == EINTR);
    NC_ASSERT(result == supervisor);
    if (end == PARENT_DEATH) {
        NC_ASSERT(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        for (size_t i = 0; i < received; ++i) {
            do result = waitpid(children[i], &status, 0); while (result < 0 && errno == EINTR);
            NC_ASSERT(result == children[i] && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
    } else {
        NC_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == (end == STARTUP_FAILURE ? 1 : 0));
        for (size_t i = 0; i < received; ++i)
            NC_ASSERT(kill(children[i], 0) < 0 && errno == ESRCH);
    }
    NC_ASSERT(closed);
}

static void clean_stop(void) { check_supervisor(CLEAN_STOP); }
static void rollback_partial_start(void) { check_supervisor(STARTUP_FAILURE); }

#ifdef __linux__
static void workers_stop_after_parent_death(void) {
    int old;
    NC_ASSERT(prctl(PR_GET_CHILD_SUBREAPER, &old, 0L, 0L, 0L) == 0);
    NC_ASSERT(prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L) == 0);
    check_supervisor(PARENT_DEATH);
    NC_ASSERT(prctl(PR_SET_CHILD_SUBREAPER, (unsigned long)old, 0L, 0L, 0L) == 0);
}
#endif

const nc_test_case nc_supervisor_tests[] = {
    {"supervisor", "clean_stop", clean_stop},
    {"supervisor", "rollback_partial_start", rollback_partial_start},
#ifdef __linux__
    {"supervisor", "workers_stop_after_parent_death", workers_stop_after_parent_death},
#endif
};
const size_t nc_supervisor_test_count = sizeof nc_supervisor_tests / sizeof *nc_supervisor_tests;
