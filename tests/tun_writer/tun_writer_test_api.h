#ifndef TUN_WRITER_TEST_API_H
#define TUN_WRITER_TEST_API_H
/* Test-local declarations: no production header or implementation dependency.
 * Undefined weak symbols deliberately produce a runtime semantic RED. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct nc_tun_writer nc_tun_writer;
#define TW_WEAK __attribute__((weak))
int nc_tun_writer_create(size_t mtu,nc_tun_writer **out) TW_WEAK;
int nc_tun_writer_set_resume(nc_tun_writer *w,unsigned resume) TW_WEAK;
int nc_tun_writer_start(nc_tun_writer *w,int fd) TW_WEAK;
int nc_tun_writer_enqueue(nc_tun_writer *w,const uint8_t *bytes,size_t len) TW_WEAK;
int nc_tun_writer_kick(nc_tun_writer *w) TW_WEAK;
int nc_tun_writer_ready_fd(const nc_tun_writer *w) TW_WEAK;
/* Acknowledge drains notification, then reports the sticky worker errno. */
int nc_tun_writer_acknowledge(nc_tun_writer *w) TW_WEAK;
bool nc_tun_writer_idle(const nc_tun_writer *w) TW_WEAK;
int nc_tun_writer_error(const nc_tun_writer *w) TW_WEAK;
int nc_tun_writer_stop(nc_tun_writer *w) TW_WEAK;
bool nc_tun_writer_joined(const nc_tun_writer *w) TW_WEAK;
int nc_tun_writer_destroy(nc_tun_writer *w) TW_WEAK;
#undef TW_WEAK

/* Capacity includes the head packet retained across a blocked write.
 * start borrows a NONBLOCK fd; stop cancels and joins, never closes that fd.
 * destroy on a running object refuses EBUSY; joined ownership is recoverable.
 * Queue creation reserves MTU slots once:64 slots, stack128KiB+guard4KiB.
 * This opaque test proves behavior, not allocation/stack internals. */
#define TW_TEST_CAPACITY 64u
#endif
