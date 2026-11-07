/* Fixed public-claim leaf parser. SHA verification belongs to external
 * artifact/capture admission; this API does not attest the running image. */
#ifndef NC_SYSCALL_BINDING_CONTRACT_H
#define NC_SYSCALL_BINDING_CONTRACT_H
#include "syscall_writer_contract.h"
#define NC_SYSCALL_BINDING_LEAF "syscall-binding.v1"
#define NC_SYSCALL_BINDING_LIMIT 1024u
#define NC_SYSCALL_BINDING_HEADER "NC_SYSCALL_BINDING_V1\n"
/* Borrowed directory FD: own euid directory, mode0700, nonzero nlink.
 * Fixed leaf only; nofollow+cloexec; own euid/gid regular mode0400,nlink1;
 * held/path dev+ino+mode+owner+size+nlink match before/after complete bounded
 * read; no truncation, substitution or metadata change accepted.
 * Exactly seven ordered LF-terminated lines, header above then
 * run_id=, native_run_id=, source_commit=, input_digest=,
 * executable_sha256=, manifest_sha256=. No CR,NUL,trailing bytes or duplicates.
 * Values follow the strict writer binding grammar. No crypto, config, argv,
 * environment or configurable paths. Runtime UID0/GID0 checked externally.
 * Any failure returns non-OK and zeros all output bytes; errno preserved on
 * all paths; directory FD remains open. No mutation/foreign-object cleanup.
 */
nc_status nc_syscall_diag_read_binding(int borrowed_dirfd,nc_syscall_binding *out);
#endif
