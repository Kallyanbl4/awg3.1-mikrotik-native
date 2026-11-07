"""Unprivileged Linux epoll contract tests with real local descriptors."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cc-json', default='["cc"]')
    parser.add_argument('--ubsan', action='store_true')
    args = parser.parse_args()
    if sys.platform != 'linux':
        parser.error('Linux required; no VM, remote work, or network access')
    cc = json.loads(args.cc_json)
    if not isinstance(cc, list) or not cc or not all(type(x) is str and x for x in cc):
        parser.error('compiler argv required')
    root = Path(__file__).resolve().parents[2]
    flags = ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-D_GNU_SOURCE']
    if args.ubsan:
        flags += ['-fsanitize=undefined', '-fno-sanitize-recover=all']
    with tempfile.TemporaryDirectory(prefix='nc31-loop-wait-') as tmp:
        binary = Path(tmp) / 'loop-wait-real'
        subprocess.run([*cc, *flags, str(root / 'tests/loop_wait_real/test_loop_wait_real.c'),
                        str(root / 'src/linux/loop_wait.c'), '-o', str(binary)],
                       check=True, timeout=60)
        subprocess.run([str(binary)], check=True, timeout=15)


if __name__ == '__main__':
    main()
