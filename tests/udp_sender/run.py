"""Linux-only real UDP sender stress on private loopback sockets."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile


def run(argv, timeout):
    process = subprocess.Popen(argv, start_new_session=True)
    try:
        code = process.wait(timeout=timeout)
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        raise
    if code:
        raise subprocess.CalledProcessError(code, argv)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc-json", required=True)
    parser.add_argument("--transport", choices=("ipv4", "unix"), default="ipv4")
    sanitizers = parser.add_mutually_exclusive_group()
    sanitizers.add_argument("--ubsan", action="store_true")
    sanitizers.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required; no VM, VPN or external networking is used")
    try:
        compiler = json.loads(args.cc_json)
    except json.JSONDecodeError:
        parser.error("cc-json must be a nonempty argv array")
    if (not isinstance(compiler, list) or not compiler or
            not all(isinstance(item, str) and item for item in compiler)):
        parser.error("cc-json must be a nonempty argv array")
    root = Path(__file__).resolve().parents[2]
    flags = ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
             "-I", str(root / "include")]
    if args.ubsan:
        flags += ["-fsanitize=undefined", "-fno-sanitize-recover=all"]
    if args.sanitize:
        flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                  "-fno-omit-frame-pointer"]
    with tempfile.TemporaryDirectory(prefix="nc31-udp-sender-") as directory:
        binary = Path(directory) / "udp-sender-native"
        run([*compiler, *flags,
             str(root / "tests/udp_sender/test_udp_sender_native.c"),
             str(root / "src/linux/udp_sender.c"), "-o", str(binary)], 60)
        run([str(binary), "off", args.transport], 30)
        # AF_UNIX may ignore UDP_SEGMENT ancillary data and merge the iovecs
        # into one datagram. Only IPv4 can establish actual UDP GSO behavior.
        if args.transport == "ipv4":
            run([str(binary), "on", args.transport], 30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
