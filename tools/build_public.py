"""Локальная сборка закреплённых зависимостей, C-тестов и release-образов.

Python 3.12+, Zig версии из deps/lock.json, Git, make и Perl должны быть в PATH.
SOURCE_DATE_EPOCH позволяет повторить дату исходной release-сборки.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import uuid

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.deps import (ROOT, TARGETS, extract_archive, fetch_all, load_lock,
                        private_dir, write_private)
from tools.oracle import load_vectors, render_c_header, fixture_lock
from tools.release_elf import audit_release_elf


SOURCES = ("src/base.c", "src/memset.c", "src/replay.c", "src/crypto/openssl.c", "src/crypto/cookie_sodium.c", "tests/runner.c", "tests/support.c", "tests/test_base.c", "tests/test_wipe.c",
           "tests/test_crypto_base.c", "tests/crypto_faults.c", "tests/test_aead.c",
           "tests/test_cookie_aead.c", "tests/test_header_stream.c", "tests/test_replay.c",
           "src/wg/core.c", "src/wg/adapter.c", "src/wg/cookie.c", "tests/wg_support.c", "tests/test_noise.c", "tests/test_wg_cookie.c",
           "src/config.c", "src/config_line.c", "src/codec/cps.c", "tests/test_config.c", "tests/test_config_line.c", "tests/test_cps_parse.c",
           "src/codec/envelope.c", "tests/test_envelope.c",
           "src/codec/prelude.c", "tests/test_cps_emit.c", "tests/test_prelude.c",
           "src/ip.c", "src/codec/padding.c", "tests/test_ip.c", "tests/test_padding.c",
           "src/engine.c", "src/scheduler.c", "src/queue.c", "src/stats.c",
           "tests/engine_support.c", "tests/test_engine.c", "tests/test_scheduler.c", "tests/test_queue.c", "tests/test_state_failures.c",
           "src/linux/io.c", "src/linux/check_connect.c", "src/linux/rx_worker.c", "src/linux/rx_decrypt.c", "src/linux/tx_encrypt.c", "src/linux/tun_writer.c", "src/linux/udp_sender.c", "src/linux/packet8.c", "src/linux/packet8_path.c", "src/linux/pipeline_profile.c", "src/linux/matched_window.c", "src/linux/netlink.c", "src/linux/loop.c", "src/linux/loop_wait.c", "src/linux/supervisor.c", "src/main.c",
           "tests/linux_syscalls.c", "tests/test_thread_cpu.c", "tests/test_check_connect.c", "tests/test_loop_wait.c", "tests/test_io.c", "tests/test_tun_writer2_io.c", "tests/test_clock_counter.c", "tests/test_udp_sender.c", "tests/test_packet8.c", "tests/test_packet8_path.c", "tests/test_netplan.c", "tests/test_cli.c", "tests/test_supervisor.c",
           "src/linux/tcp_diag.c", "tests/test_tcp_writer_diag.c", "tests/test_tcp_order_diag.c", "tests/test_tcp_diag_flags.c", "tests/test_tcp_diag_output.c",
           "tests/test_multi_config.c", "tests/test_multi_io.c", "tests/test_multi_loop.c", "tests/test_multi_report.c",
           "src/linux/rx_reorder.c", "tests/test_rx_reorder.c", "tests/test_rx_reorder_flags.c", "tests/test_rx_reorder_io.c", "tests/test_rx_reorder_reservation_io.c",
           "tests/test_rx_decrypt.c", "tests/test_tx_encrypt.c")


FIXTURE_HEADER = "build/tests/fixtures.h"


ARMV7_CFLAGS = ["-march=armv7-a", "-mfpu=vfpv3-d16",
                "-mcpu=generic+v7a+vfp3d16-neon-d32"]
ARMV7_OPENSSL_FLAGS = ["-D__ARM_MAX_ARCH__=7"]


RELEASE_OPENSSL_PREFIX = "/usr"


RELEASE_OPENSSL_DIR = "/etc/ssl"


RELEASE_LINK_FLAGS = ["-O2", "-ffunction-sections", "-fdata-sections", "-static",
                      "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_GNU_SOURCE"]


UPSTREAM_DEFAULT_PROVIDER_SHA256 = "81a6dd350877065f0adf13681cd145f52d3a6eae5f0db7321b6f5be8f3c3dc29"
RELEASE_DEFAULT_PROVIDER_SHA256 = "0bd83b62fcee1d704eb2b87f728020ff3ee7f9f78696cfe07a43f60e75ce8057"
UPSTREAM_BUILD_INFO_SHA256 = "71449df12e0bb956cb8785bb370489a5d7fbce4b1b786980585244d6faef51a4"
RELEASE_BUILD_INFO_SHA256 = "abea70d5447e338c5170df134114b9bd3bf290af9bc741167f7f489fd609c30f"
TEST_RAND_REGISTRATION = b'    { PROV_NAMES_TEST_RAND, "provider=default", ossl_test_rng_functions },\n'
BUILD_INFO_COMPILER = b"my $cflags = join(' ', @ARGV);"
RELEASE_BUILD_INFO_COMPILER = b"my $cflags = 'zig cc; optimized static release (flags in candidate manifest)';"


def harden_default_provider(source: bytes, expected_sha256: str = UPSTREAM_DEFAULT_PROVIDER_SHA256) -> bytes:
    if (type(source) is not bytes or type(expected_sha256) is not str
            or hashlib.sha256(source).hexdigest() != expected_sha256):
        raise ValueError("pinned OpenSSL default provider source mismatch")
    if source.count(TEST_RAND_REGISTRATION) != 1:
        raise ValueError("OpenSSL TEST-RAND registration changed")
    hardened = source.replace(TEST_RAND_REGISTRATION, b"")
    if b"PROV_NAMES_TEST_RAND" in hardened:
        raise ValueError("other TEST-RAND registrations require review")
    if (expected_sha256 == UPSTREAM_DEFAULT_PROVIDER_SHA256
            and hashlib.sha256(hardened).hexdigest() != RELEASE_DEFAULT_PROVIDER_SHA256):
        raise ValueError("OpenSSL release provider patch hash mismatch")
    return hardened


def harden_build_info(source: bytes, expected_sha256: str = UPSTREAM_BUILD_INFO_SHA256) -> bytes:
    """Keep OpenSSL's release metadata independent of absolute work paths."""
    if (type(source) is not bytes or type(expected_sha256) is not str
            or hashlib.sha256(source).hexdigest() != expected_sha256):
        raise ValueError("pinned OpenSSL build-info source mismatch")
    if source.count(BUILD_INFO_COMPILER) != 1:
        raise ValueError("OpenSSL build-info compiler source changed")
    hardened = source.replace(BUILD_INFO_COMPILER, RELEASE_BUILD_INFO_COMPILER)
    if (expected_sha256 == UPSTREAM_BUILD_INFO_SHA256
            and hashlib.sha256(hardened).hexdigest() != RELEASE_BUILD_INFO_SHA256):
        raise ValueError("OpenSSL release build-info patch hash mismatch")
    return hardened


def compiler_env(target: str) -> dict:
    env = os.environ.copy()
    for name in ("CC", "CXX", "CFLAGS", "CPPFLAGS", "LDFLAGS", "LIBRARY_PATH",
                 "CPATH", "C_INCLUDE_PATH", "PKG_CONFIG_PATH", "CROSS_COMPILE"):
        env.pop(name, None)
    env.update(CC=str(ROOT / "tools/zig-cc.sh"), AR="zig ar", RANLIB="zig ranlib",
               NC_ZIG_TARGET=target, LC_ALL="C")
    return env


def executable_record(executable: str) -> dict:
    path = Path(shutil.which(executable) or executable).resolve(strict=True)
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def artifact_hashes(paths: list[Path], root: Path) -> dict:
    result = {}
    for path in paths:
        if path.is_symlink():
            raise ValueError("build artifact symlinks are forbidden")
        members = sorted(path.rglob("*")) if path.is_dir() else [path]
        for member in members:
            if member.is_symlink():
                raise ValueError("build artifact symlinks are forbidden")
            if member.is_file():
                result[str(member.relative_to(root))] = hashlib.sha256(member.read_bytes()).hexdigest()
    return result


def _read_private_regular(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("manifest is not a regular file")
        return stream.read()


def _write_private_atomic(path: Path, blob: bytes) -> None:
    """Replace only a regular manifest; never truncate through a symlink."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("manifest path is not a regular file")
    except FileNotFoundError:
        pass
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def build_libraries(records: dict, profile: str, work: Path, env: dict, log: Path,
                    *, release_hardened: bool = False) -> dict:
    if release_hardened and (not isinstance(env.get("SOURCE_DATE_EPOCH"), str)
                             or not re.fullmatch(r"[0-9]{1,12}", env["SOURCE_DATE_EPOCH"])):
        raise ValueError("release libraries require fixed SOURCE_DATE_EPOCH")
    build = records["openssl"]["build"]
    target = build["profiles"][profile]
    libdir = private_dir(work / "libs")
    flags = list(build["cflags"])
    if profile == "armv7":
        flags.extend(ARMV7_CFLAGS)
    if release_hardened:
        # OpenSSL and libsodium embed source paths in assertion/error strings.
        # Normalize a disposable build root while preserving the source cache.
        flags.append("-ffile-prefix-map=" + str(libdir) + "=/nc-build")
    compiler = "zig"
    version = subprocess.check_output([compiler, "--version" if compiler == "gcc" else "version"], text=True)
    if compiler == "zig" and version.strip() != build["compiler_version"]:
        raise ValueError("Zig version does not match lock")
    stamp = {"cache_schema": 2, "compiler": executable_record(compiler), "version": version,
             "wrapper": hashlib.sha256((ROOT / "tools/zig-cc.sh").read_bytes()).hexdigest(),
             "profile": profile, "build": build, "flags": flags,
             "sodium_build": records["libsodium"]["build"],
             "sources": {name: records[name]["archive_sha256"] for name in ("openssl", "libsodium")}}
    if profile == "armv7":
        stamp["openssl_configure_flags"] = list(ARMV7_OPENSSL_FLAGS)
    if release_hardened:
        stamp.update(release_test_rand_removed=True,
                     release_patch_source_sha256=UPSTREAM_DEFAULT_PROVIDER_SHA256,
                     release_patch_output_sha256=RELEASE_DEFAULT_PROVIDER_SHA256,
                     release_build_info_source_sha256=UPSTREAM_BUILD_INFO_SHA256,
                     release_build_info_output_sha256=RELEASE_BUILD_INFO_SHA256,
                     release_openssl_prefix=RELEASE_OPENSSL_PREFIX,
                     release_openssl_dir=RELEASE_OPENSSL_DIR,
                     release_scripts=artifact_hashes(
                         [ROOT / name for name in ("tools/build_public.py", "tools/deps.py")], ROOT),
                     source_date_epoch=env["SOURCE_DATE_EPOCH"],
                     release_environment=env)
    saved = libdir / "manifest.json"
    outputs = [libdir / "openssl/libcrypto.a", libdir / "sodium/lib/libsodium.a",
               libdir / "openssl/include", libdir / "sodium/include"]
    if saved.exists() or saved.is_symlink():
        previous = json.loads(_read_private_regular(saved))
        if previous.get("inputs") == stamp and all(path.exists() for path in outputs):
            if artifact_hashes(outputs, libdir) != previous["outputs"]:
                raise ValueError("compiled library cache digest mismatch")
            return previous
    # Work only on disposable copies, never in the verified dependency trees.
    for name in ("openssl", "libsodium"):
        source = libdir / (name + "-source")
        if source.exists():
            shutil.rmtree(source)
        extract_archive(Path(records[name]["archive"]), source)
        source = next(source.iterdir())
        if name == "openssl" and release_hardened:
            provider = source / "providers/defltprov.c"
            hardened = harden_default_provider(provider.read_bytes())
            write_private(provider, hardened)
            build_info = source / "util/mkbuildinf.pl"
            write_private(build_info, harden_build_info(build_info.read_bytes()))
        prefix = libdir / ("openssl" if name == "openssl" else "sodium")
        if prefix.exists():
            shutil.rmtree(prefix)
        private_dir(prefix)
        environment = {**env, "CFLAGS": " ".join(flags), "LDFLAGS": " ".join(build["ldflags"])}
        if name == "openssl":
            run_command(["perl", "Configure", target["configure"], *build["options"],
                         "--prefix=" + (RELEASE_OPENSSL_PREFIX if release_hardened else str(prefix)),
                         *(["--openssldir=" + RELEASE_OPENSSL_DIR] if release_hardened else []),
                         *flags, *(ARMV7_OPENSSL_FLAGS if profile == "armv7" else [])], log, cwd=source, env=environment)
            run_command(["make", "-j4", "build_libs"], log, cwd=source, env=environment)
            # No libssl or tools are exported to the test link path.
            shutil.copyfile(source / "libcrypto.a", prefix / "libcrypto.a")
            shutil.copytree(source / "include", prefix / "include")
        else:
            host = records[name]["build"]["hosts"][profile]
            run_command([str(source / "configure"), "--host=" + host,
                         *records[name]["build"]["options"], "--prefix=" + str(prefix)],
                        log, cwd=source, env=environment)
            run_command(["make", "-j4"], log, cwd=source, env=environment)
            run_command(["make", "install"], log, cwd=source, env=environment)
    manifest = {"inputs": stamp, "outputs": artifact_hashes(outputs, libdir)}
    if release_hardened:
        _write_private_atomic(saved, json.dumps(manifest, indent=2).encode() + b"\n")
    else:
        write_private(saved, json.dumps(manifest, indent=2).encode() + b"\n")
    return manifest


def _seal_release_link_output(path: Path) -> bytes:
    """Make a completed linker output private and read those exact inode bytes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        visible = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or before.st_nlink != 1 or before.st_size == 0
                or (before.st_dev, before.st_ino) != (visible.st_dev, visible.st_ino)):
            raise ValueError("release linker output ownership or inode mismatch")
        os.fchmod(fd, 0o700)
        sealed = os.fstat(fd)
        visible = path.lstat()
        fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        if (stat.S_IMODE(sealed.st_mode) != 0o700
                or any(getattr(sealed, field) != getattr(visible, field) for field in fields)):
            raise ValueError("release linker output changed while sealing")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read()
        after = os.fstat(fd)
        visible = path.lstat()
        if (len(raw) != sealed.st_size
                or any(getattr(sealed, field) != getattr(after, field)
                       or getattr(sealed, field) != getattr(visible, field)
                       for field in fields)):
            raise ValueError("release linker output changed while reading")
        return raw
    finally:
        os.close(fd)


def link_release_candidate(work: Path, libraries: Path, env: dict, target: str, log: Path) -> tuple[Path, dict]:
    if target not in TARGETS or env.get("NC_ZIG_TARGET") != TARGETS[target][0]:
        raise ValueError("release target/compiler mismatch")
    sources = [str(ROOT / path) for path in SOURCES if path.startswith("src/")]
    base = [env["CC"], *RELEASE_LINK_FLAGS,
            '-DNC_BUILD_TARGET="' + TARGETS[target][0] + '"',
            "-I" + str(ROOT / "include"), "-I" + str(libraries / "openssl/include"),
            "-I" + str(libraries / "sodium/include"), *sources,
            str(libraries / "openssl/libcrypto.a"), str(libraries / "sodium/lib/libsodium.a"),
            "-pthread", "-Wl,--gc-sections"]
    debug = work / "awg-native-c.debug"
    run_command([*base, "-o", str(debug)], log, env=env, timeout=600)
    debug_bytes = _seal_release_link_output(debug)
    debug_audit = audit_release_elf(debug_bytes, target)
    if b"TEST-RAND" in debug_bytes or b"ossl_test_rng_functions" in debug_bytes:
        raise ValueError("test-only OpenSSL RNG linked into release candidate")
    binary = work / "awg-native-c"
    # Zig 0.16 objcopy --strip-all is unavailable for this ELF; a second
    # identical link with -s keeps the private debug artifact for inspection.
    run_command([*base[:5], "-s", *base[5:], "-o", str(binary)], log, env=env, timeout=600)
    raw = _seal_release_link_output(binary)
    release_audit = audit_release_elf(raw, target)
    if b"TEST-RAND" in raw or b"ossl_test_rng_functions" in raw:
        raise ValueError("test-only OpenSSL RNG linked into stripped release candidate")
    return binary, {"debug": debug_audit, "stripped": release_audit}


def render_unit_fixtures() -> bytes:
    """Derive the exact public unit header without reading generated output."""
    vectors = load_vectors(ROOT / "tests/fixtures/crypto.json")
    names = {"blake2s-abc", "blake2s-mac128", "hmac1", "x25519-rfc7748", "x25519-zero",
             "chacha20-rfc8439", "chachapoly-rfc8439", "transport-direction",
             "transport-empty-0", "transport-empty-1", "transport-empty-4294967295",
             "transport-empty-4294967296", "transport-empty-18446744073709543423",
             "xchacha-cookie", "xchachapoly-sodium", "xchacha-empty"}
    hp_names = {"hp-kind-1", "hp-kind-2", "hp-kind-3", "hp-kind-4",
                "envelope-kind-1", "envelope-kind-2", "envelope-kind-3", "envelope-kind-4",
                "framing-branch-order"}
    hp_names |= {f"framing-{s}-{k}-{str(t).lower()}-{e}" for s in (0, 11, 12, 41, 97)
                 for k in range(1, 5) for t in (False, True) for e in range(3)}
    hp_names |= {"cps-0", "cps-1", "cps-2", "junk-0-0", "junk-80-80", "junk-80-84"}
    hp_names |= {"padding-task10-choices", "padding-task10-window", "trailers-task10-choices"}
    hp_names.add("padding-task21-window-lifecycle")
    vectors += [v for v in load_vectors(ROOT / "tests/fixtures/codec.json") if v["name"] in hp_names]
    names |= hp_names
    replay_names = {"replay-jump32", "replay-limit", "replay-reorder", "replay-reset",
                    "replay-ring-clear", "replay-window", "replay-reorder132",
                    "replay-boundaries", "replay-reset-stale", "replay-seeded"}
    vectors += [v for v in load_vectors(ROOT / "tests/fixtures/replay.json") if v["name"] in replay_names]
    names |= replay_names
    timer_names = {"timers-callsite-ranges", "timers-callsite-retries", "timers-callsite-strict-refresh"}
    vectors += [v for v in load_vectors(ROOT / "tests/fixtures/timers.json") if v["name"] in timer_names]
    names |= timer_names
    noise = load_vectors(ROOT / "tests/fixtures/noise.json")
    vectors += noise
    names |= {"noise-psk", "noise-zero-psk", "noise-cookie", "noise-timestamps"}
    if names != {v["name"] for v in vectors if v["name"] in names}:
        raise ValueError("required test fixture missing")
    ini = bytearray(render_c_header([v for v in vectors if v["name"] in names]))
    # Only these public synthetic INI fixtures are embedded, never host configs.
    ini += b"\n#ifndef NC_TEST_INI_FIXTURES_H\n#define NC_TEST_INI_FIXTURES_H\n"
    for profile_name in ("plain-wg", "awg2", "awg31"):
        data = (ROOT / "tests/fixtures" / (profile_name + ".ini")).read_bytes()
        symbol = "nc_test_ini_" + profile_name.replace("-", "_")
        ini += ("\nstatic const uint8_t " + symbol + "_bytes[] = {" +
                ",".join(str(b) for b in data) + "};\n#define " + symbol +
                " ((nc_span){" + symbol + "_bytes," + str(len(data)) + "})\n").encode()
    ini += b"#endif\n"
    return bytes(ini)


def emit_unit_fixtures() -> Path:
    """Emit public vectors under the caller's fixture lock, then freeze inputs."""
    header = ROOT / FIXTURE_HEADER
    write_private(header, render_unit_fixtures())
    return header


def release_compiler_env(target: str, epoch: int, *, work_root: Path | None = None) -> dict:
    """Allow only fixed release inputs into Configure, make, and Zig."""
    if target not in (record[0] for record in TARGETS.values()) or epoch < 0:
        raise ValueError("invalid release compiler target or epoch")
    zig = Path(shutil.which("zig") or "").resolve(strict=True)
    task_root = private_dir(work_root if work_root is not None else ROOT / "build/public/release")
    home = private_dir(task_root / "home")
    temp = private_dir(task_root / "tmp")
    return {"PATH": os.pathsep.join(dict.fromkeys((str(zig.parent), "/usr/bin", "/bin",
                                                  "/usr/sbin", "/sbin"))),
            "HOME": str(home), "TMPDIR": str(temp), "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
            "CC": str(ROOT / "tools/zig-cc.sh"), "AR": "zig ar", "RANLIB": "zig ranlib",
            "NC_ZIG_TARGET": target, "SOURCE_DATE_EPOCH": str(epoch)}


def link_tests(work: Path, env: dict, log: Path) -> Path:
    binary = work / "nc-tests"
    libs = work / "libs"
    flags = ["-O2", "-ffunction-sections", "-fdata-sections", "-static"]
    run_command([env["CC"], *flags, "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-DNC_TESTING", "-D_GNU_SOURCE", "-I" + str(ROOT / "include"), "-I" + str(ROOT / "tests"),
                 "-I" + str(ROOT / "build/tests"),
                 "-I" + str(libs / "openssl/include"), "-I" + str(libs / "sodium/include"),
                 *[str(ROOT / path) for path in SOURCES], str(libs / "openssl/libcrypto.a"),
                 str(libs / "sodium/lib/libsodium.a"), "-pthread", "-Wl,--gc-sections",
                 "-o", str(binary)], log, env=env)
    check_test_elf(binary, env["NC_ZIG_TARGET"])
    return binary


def check_requirements() -> dict:
    """Fail before downloads or compilation when the local toolchain is absent."""
    if sys.version_info < (3, 12):
        raise ValueError("требуется Python 3.12 или новее")
    records = load_lock(ROOT / "deps/lock.json")
    version = records["openssl"]["build"]["compiler_version"]
    if not shutil.which("zig"):
        raise ValueError("требуется Zig " + version + " в PATH для клиента, C-тестов и зависимостей")
    actual = subprocess.check_output(["zig", "version"], text=True).strip()
    if actual != version:
        raise ValueError("требуется Zig " + version + "; в PATH найдена версия " + actual)
    missing = [name for name in ("git", "make", "perl") if not shutil.which(name)]
    if missing:
        raise ValueError("в PATH отсутствуют инструменты: " + ", ".join(missing))
    return records


def run_command(command: list[str], log: Path, *, cwd=None, env=None,
                timeout=1800) -> subprocess.CompletedProcess:
    """Keep compiler output in a local log, with an explicit failure location."""
    with log.open("ab") as stream:
        result = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode:
        raise ValueError("команда сборки завершилась с кодом " + str(result.returncode) +
                         "; журнал: " + str(log))
    return result


def source_date_epoch() -> int:
    """Preserve the original source timestamp even in an export without history."""
    value = os.environ.get("SOURCE_DATE_EPOCH")
    marker = ROOT / ".public-export.json"
    if value is None and marker.exists():
        record = json.loads(marker.read_text())
        if (not isinstance(record, dict) or set(record) != {"source_date_epoch"}
                or type(record["source_date_epoch"]) is not int):
            raise ValueError("неверный формат .public-export.json")
        value = str(record["source_date_epoch"])
    if value is None:
        result = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%ct"],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        value = result.stdout.strip() if result.returncode == 0 else "0"
    if re.fullmatch(r"[0-9]{1,12}", value) is None:
        raise ValueError("SOURCE_DATE_EPOCH должен быть неотрицательным целым числом")
    return int(value)


def check_test_elf(binary: Path, target: str) -> None:
    """Tests use the upstream RNG provider, so only inspect their static ELF layout."""
    blob = binary.read_bytes()
    elf_class, machine = {"x86_64-linux-musl": (2, 62),
                          "aarch64-linux-musl": (2, 183),
                          "arm-linux-musleabihf": (1, 40)}[target]
    if (len(blob) < 64 or blob[:6] != b"\x7fELF" + bytes((elf_class, 1))
            or struct.unpack_from("<H", blob, 18)[0] != machine):
        raise ValueError("неверная архитектура ELF C-тестов")
    if elf_class == 2:
        offset = struct.unpack_from("<Q", blob, 32)[0]
        size, count = struct.unpack_from("<HH", blob, 54)
    else:
        offset = struct.unpack_from("<I", blob, 28)[0]
        size, count = struct.unpack_from("<HH", blob, 42)
    if size < 4 or offset + size * count > len(blob):
        raise ValueError("повреждён ELF C-тестов")
    if any(struct.unpack_from("<I", blob, offset + index * size)[0] in (2, 3)
           for index in range(count)):
        raise ValueError("C-тесты должны быть статическим musl ELF без interpreter")


def test() -> Path:
    check_requirements()
    if platform.system() != "Linux":
        raise ValueError("локальный запуск C-тестов поддерживает Linux; нужен Zig из deps/lock.json")
    profiles = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64",
                "arm64": "arm64", "armv7l": "armv7"}
    profile = profiles.get(platform.machine().lower())
    if profile is None:
        raise ValueError("неподдерживаемая архитектура хоста для C-тестов: " + platform.machine())
    records = fetch_all(ROOT / "deps/lock.json", ROOT / "build/deps")
    work = private_dir(ROOT / "build/public/test" / profile)
    log = work / "build.log"
    with fixture_lock(ROOT):
        emit_unit_fixtures()
        env = compiler_env(TARGETS[profile][0])
        build_libraries(records, profile, work, env, log)
        binary = link_tests(work, env, log)
        # All syscalls exercised by these unit suites use their test boundary.
        subprocess.run([str(binary), "--all"], cwd=ROOT, env=env, check=True)
    return binary


def release(target: str) -> Path:
    check_requirements()
    profile = {"arm": "armv7", "arm64": "arm64"}[target]
    epoch = source_date_epoch()
    records = fetch_all(ROOT / "deps/lock.json", ROOT / "build/deps")
    work = private_dir(ROOT / "build/public/release" / profile)
    library_work = private_dir(work / "library-work")
    log = work / "build.log"
    env = release_compiler_env(TARGETS[profile][0], epoch, work_root=work)
    build_libraries(records, profile, library_work, env, log, release_hardened=True)
    binary, _ = link_release_candidate(work, library_work / "libs", env, profile, log)
    from tools.image import pack_image
    from tools.archive_tool import convert_bytes, inspect_bytes
    created = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    archive = convert_bytes(pack_image(binary.read_bytes(), profile, created))
    compressed = gzip.compress(archive, mtime=0)
    inspect_bytes(compressed)
    dist = private_dir(ROOT / "dist")
    output = dist / ("awg-native-" + target + ".tar.gz")
    _write_private_atomic(output, compressed)
    # Update both published targets when they are present, never unrelated files.
    names = ("awg-native-arm.tar.gz", "awg-native-arm64.tar.gz")
    sums = "".join(hashlib.sha256((dist / name).read_bytes()).hexdigest() + "  " + name + "\n"
                   for name in names if (dist / name).is_file())
    _write_private_atomic(dist / "SHA256SUMS", sums.encode("ascii"))
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    parser_release = subparsers.add_parser("release", help="собрать архив контейнера локально")
    parser_release.add_argument("--target", choices=("arm", "arm64"), required=True)
    subparsers.add_parser("test", help="собрать и запустить C-тесты на текущем Linux-хосте")
    args = parser.parse_args()
    try:
        output = release(args.target) if args.command == "release" else test()
        print(str(output.relative_to(ROOT)))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, "ошибка сборки: " + str(error) + "\n")


if __name__ == "__main__":
    main()
