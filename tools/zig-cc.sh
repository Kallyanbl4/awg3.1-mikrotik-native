#!/bin/sh
set -eu
: "${NC_ZIG_TARGET:?NC_ZIG_TARGET must be explicit}"
set -- -target "$NC_ZIG_TARGET" "$@"
exec zig cc "$@"
