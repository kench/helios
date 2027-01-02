#!/bin/sh
# Checks that each file is a dynamically linked arm64 ELF file that needs only what every OpenWrt
# has: musl (libc.so) and libgcc_s.so.1. A static Helios couldn't load its PKCS#11 module.
#
#   check-binary.sh FILE...
set -eu

for file in "$@"; do
    readelf -h "$file" | grep -q 'Machine: *AArch64' || {
        echo "check-binary.sh: $file isn't for arm64" >&2
        exit 1
    }
    needed=$(readelf -d "$file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
    case " $(echo "$needed" | tr '\n' ' ')" in
    *" libc.so "*) ;;
    *)
        echo "check-binary.sh: $file is static" >&2
        exit 1
        ;;
    esac
    for library in $needed; do
        case "$library" in
        libc.so | libgcc_s.so.1) ;;
        *)
            echo "check-binary.sh: $file needs $library" >&2
            exit 1
            ;;
        esac
    done
done
