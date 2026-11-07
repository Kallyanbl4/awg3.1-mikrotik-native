#ifndef NC_LINUX_SUPERVISOR_H
#define NC_LINUX_SUPERVISOR_H

#include <stddef.h>
#include <stdio.h>

enum { NC_PROFILE_LIMIT = 8 };
typedef int (*nc_profile_worker)(size_t index, int ready_fd, void *context);

/* Call from the single-threaded launcher. Run prevalidated profiles in separate child processes. Each child must report
 * readiness after acquiring its Linux resources, before serving traffic. */
int nc_supervise_profiles(size_t count, nc_profile_worker worker, void *context, FILE *err);
int nc_profile_ready(int fd);

#endif
