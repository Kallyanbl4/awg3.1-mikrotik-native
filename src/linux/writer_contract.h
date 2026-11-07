/* Source-only diagnostic writer contract. Operational directory is owned/private. */
#ifndef NC_CPU_WRITER_CONTRACT_H
#define NC_CPU_WRITER_CONTRACT_H
#include "cpu_attribution_contract.h"
#define NC_CPU_WRITER_DIRECTORY "/cpu-attribution"
#define NC_CPU_WRITER_MANIFEST "cpu-attribution-manifest.json"
#define NC_CPU_WRITER_TEMP "cpu-attribution-output.tmp"
#define NC_CPU_WRITER_FINAL "cpu-attribution-output"
#define NC_CPU_WRITER_KIND "nc31-cpu-attribution-v1"
typedef struct {
    /* poll, signalfd, recvmmsg, sendto, tun_read, tun_write; only returned EINTR. */
    uint64_t returned_eintr[6];
    bool saturated;
    uint32_t checkpoint_failures;
} nc_cpu_io_notes;
/* Call only after collector finish/teardown, in normal context. dirfd is borrowed
 * and remains open. No arbitrary pathname/config input; only these fixed leaves.
 * NC_OK requires explicit-field JSON <= NC_CPU_REPORT_CAP, temp O_EXCL|NOFOLLOW
 * mode0600, verified own regular inode/nlink1, complete bounded write+fsync,
 * linkat no-replace to FINAL, unlink own TEMP, directory fsync. No overwrite or
 * retry/adoption. Any failure is non-OK, including after publication; an already
 * linked FINAL is never removed/rewritten to disguise a failed durable commit.
 * Existing TEMP/FINAL (including symlink/hardlink) are precommit refusals and
 * remain unchanged. Reject NULL/bad directory, wrong schema/hertz/capacity,
 * counts/proc bytes/sample indices out of bounds, and backwards time brackets
 * before creating TEMP. Do not serialize struct padding or pointers.
 * Manifest/package/run binding belongs to caller/artifact audit, not writer.
 * Successful serialization is neither observer quality nor performance PASS. */
nc_status nc_cpu_diag_write_report(const nc_cpu_diag_report *report, int dirfd,
                                   const nc_cpu_io_notes *notes);
#endif
