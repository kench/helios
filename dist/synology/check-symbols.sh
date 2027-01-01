#!/bin/sh
# Checks that ELF files would load on DSM: each needs only glibc's libraries and libgcc_s, and
# each symbol it takes from them (other than weak ones) is one DSM's copies export, with the
# same version. DSM's libraries are the DSM toolchain's sysroot (dsm-toolchain.sh).
#
#   check-symbols.sh SYSROOT FILE...
#
# A library being glibc 2.36 isn't enough: DSM's is built without arc4random, which Debian 12's
# has, and a program linked with -z now that refers to it doesn't load at all (0.30.0). Needs
# objdump (binutils).
set -eu
export LC_ALL=C

sysroot=$1
shift

allowed="libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 ld-linux-x86-64.so.2 libgcc_s.so.1"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# What DSM's libraries export: name@version (and the bare name for unversioned ones), one per
# line. objdump -T prints a version as "GLIBC_2.2.5", or in parentheses when it isn't the
# default one.
for lib in $allowed; do
    path=$sysroot/lib/$lib
    if [ ! -e "$path" ]; then
        echo "check-symbols.sh: $path is missing" >&2
        exit 1
    fi
    objdump -T "$path" | awk '
        /\*UND\*/ || !/^[0-9a-f]+ / { next }
        {
            name = $NF
            version = $(NF - 1)
            gsub(/[()]/, "", version)
            if (version ~ /^[0-9a-f]+$/) print name
            else print name "@" version
        }'
done | sort -u >"$work/exported"
if [ ! -s "$work/exported" ]; then
    echo "check-symbols.sh: read no symbols from $sysroot/lib" >&2
    exit 1
fi

status=0
for f in "$@"; do
    for lib in $(objdump -p "$f" | awk '/NEEDED/ {print $2}'); do
        case " $allowed " in
        *" $lib "*) ;;
        *) echo "check-symbols.sh: $f needs $lib, which DSM may not have" >&2; status=1 ;;
        esac
    done
    # Undefined, not weak: name@version, or the bare name when it has no version.
    objdump -T "$f" | awk '
        !/\*UND\*/ { next }
        {
            und = 0
            weak = 0
            for (i = 2; i <= NF; i++) {
                if ($i == "*UND*") { und = i; break }
                if ($i == "w") weak = 1
            }
            if (weak) next
            name = $NF
            # After *UND*: the size, then the version if there is one, then the name.
            if (NF - und >= 3) {
                version = $(NF - 1)
                gsub(/[()]/, "", version)
                print name "@" version
            } else {
                print name
            }
        }' | sort -u >"$work/needed"
    missing=$(comm -23 "$work/needed" "$work/exported")
    if [ -n "$missing" ]; then
        echo "check-symbols.sh: $f needs symbols DSM's libraries don't export:" >&2
        echo "$missing" | sed 's/^/  /' >&2
        status=1
    else
        echo "$f: $(wc -l <"$work/needed" | tr -d ' ') symbols, all in DSM's libraries"
    fi
done
exit $status
