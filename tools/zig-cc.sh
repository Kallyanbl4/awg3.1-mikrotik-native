#!/bin/sh
set -eu
: "${NC_ZIG_TARGET:?NC_ZIG_TARGET must be explicit}"
case "$NC_ZIG_TARGET" in
    arm-linux-musleabihf)
        # Zig 0.16 maps -march alone to an unknown CPU during codegen. The
        # generic feature spelling selects the ISA without Cortex tuning.
        # For CPP stdin, explicit C avoids a separate raw-Clang argument path.
        nc_arm_cpp=no
        nc_arm_stdin=no
        nc_arm_language=no
        for nc_arm_argument do
            case "$nc_arm_argument" in
                -E|-M|-MM) nc_arm_cpp=yes ;;
                -) nc_arm_stdin=yes ;;
                -x|-x?*) nc_arm_language=yes ;;
            esac
        done
        if [ "$nc_arm_cpp" = yes ] && [ "$nc_arm_stdin" = yes ] && [ "$nc_arm_language" = no ]; then
            set -- -x c "$@"
        fi
        # ARMv7-A, VFP D0-D15, and no compiler-generated NEON.
        set -- -target "$NC_ZIG_TARGET" -march=armv7-a -mfpu=vfpv3-d16 \
            -mcpu=generic+v7a+vfp3d16-neon-d32 "$@" ;;
    *)
        set -- -target "$NC_ZIG_TARGET" "$@" ;;
esac
exec zig cc "$@"
