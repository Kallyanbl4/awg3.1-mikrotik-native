/* New syscall-only writer contract; no implementation or field authority. */
#ifndef NC_SYSCALL_WRITER_CONTRACT_H
#define NC_SYSCALL_WRITER_CONTRACT_H
#include "syscall_attribution_contract.h"
#define NC_SYSCALL_WRITER_DIRECTORY "/syscall-attribution"
#define NC_SYSCALL_WRITER_MANIFEST "syscall-attribution-manifest.json"
#define NC_SYSCALL_WRITER_TEMP "syscall-attribution-output.tmp"
#define NC_SYSCALL_WRITER_FINAL "syscall-attribution-output"
#define NC_SYSCALL_WRITER_KIND "nc31-syscall-attribution-v1"
#define NC_SYSCALL_WRITER_ID_CAP 128u
typedef struct {
    char source_commit[41],input_digest[65],executable_sha256[65],manifest_sha256[65];
    char run_id[NC_SYSCALL_WRITER_ID_CAP+1],native_run_id[NC_SYSCALL_WRITER_ID_CAP+1];
} nc_syscall_binding;
/* Call only in normal context after finish/deactivation, outside measured sites.
 * dirfd borrowed, sole publisher, canonical own directory validated by caller.
 * Fixed leaves only; dir fstat must be directory/euid owner/0700/nonzero nlink.
 * Actual package/runtime euid=0, directory UID0/GID0/0700 and manifest UID0/GID0/
 * 0400 + exact binding bytes are caller/artifact-admission checks. The writer
 * does not parse or hash the manifest; it never creates/changes that file.
 *
 * Strict public binding: NUL-terminated exact40/64 lowercase hex strings in
 * fixed arrays; IDs length1..128, [A-Za-z0-9] then [A-Za-z0-9_.-]. No arbitrary
 * path/config/payload/address/PC/key strings, struct padding or pointer dumps.
 * Require schema1/stride257/begun+finished. A true lifetime_wall_valid requires
 * end>=begin. Unavailable/saturated raw report values remain explicitly tagged,
 * not rejected as performance failures or silently rewritten to measured zero.
 * No arithmetic consistency test that becomes invalid under saturation.
 *
 * Closed JSON top keys (10): schema,kind,stride,report_capacity,pc,affinity,
 * binding,quality,lifetime,channels. pc=false,affinity=false,capacity=65536.
 * binding has six fields named exactly as this struct. quality has begun,
 * finished,lifetime_wall_valid,thread_usage_valid,saturated,invalid_site,
 * nested_entry,invalid_token,probe_failures,invalid_delta,counter_saturations.
 * lifetime has begin_mono_ns,end_mono_ns,thread_user_ns,thread_system_ns.
 * channels is six rows in enum order; site names udp_recv,tun_write,tun_read,
 * poll_zero,poll_wait,udp_send, plus all seven channel counters,cold,steady.
 * Bucket has five pair counters,real,noop; bracket has thirteen scalar counters,
 * cpu_bins[6],wall_bins[6], using exact names from observer header. No hertz,
 * samples,proc/checkpoints,CPU percentage or adjusted/noop-subtracted totals.
 *
 * NC_OK requires JSON nonempty<=65536; temp O_EXCL|NOFOLLOW|CLOEXEC0600;
 * held/path regular inode/euid/gid/size/mode/nlink identity before/after write;
 * complete bounded positive partial writes, no retry on zero/error/EINTR;
 * fsync(file), linkat no-replace, verify both nlink2, unlink own temp,
 * verify final nlink1,fsync(dir),verify again,close(fd). Any failure non-OK,
 * including after publication. Existing temp/final regular/symlink/hardlink
 * untouched. Precommit cleanup unlinks only SAME held inode with nlink1;
 * foreign replacement/hardlink untouched. After link no failure removes or
 * rewrites FINAL (or disguises a failed durable publication as success).
 * Success is serialization/publication only, not observer quality or PASS.
 */
nc_status nc_syscall_diag_write_report(const nc_syscall_report *report,int dirfd,
                                      const nc_syscall_binding *binding);
#endif
