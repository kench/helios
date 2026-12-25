#!/bin/sh
# Bundles programs and libraries from this Debian 12 system for the Synology package: Debian 12's
# glibc (2.36) is DSM 7.2's, so they run there as they are. Every library they load that isn't
# glibc's own is copied beside them and found through RUNPATH, so nothing loads DSM's copies.
#
#   bundle.sh OUT DIR:FILE...
#
# Each FILE goes to OUT/DIR (bin, lib or modules, for example bin:/usr/bin/ffmpeg); the
# libraries they need go to OUT/lib, each Debian package's licence to OUT/copyright/<package>,
# and the packages and versions to OUT/VERSIONS. Needs ldd, dpkg and patchelf.
set -eu

out=$1
shift

# glibc's own libraries: DSM has them, and they must be the system's.
glibc() {
    case "$1" in
    libc.so.6 | libm.so.6 | libdl.so.2 | libpthread.so.0 | librt.so.1 | libresolv.so.2 | \
        libutil.so.1 | libanl.so.1 | libnss_*.so.2 | ld-linux-x86-64.so.2) return 0 ;;
    *) return 1 ;;
    esac
}

# The Debian package that installed FILE. With merged /usr, dpkg may know it as /lib/... while
# ldd says /usr/lib/... (or the reverse).
package_of() {
    real=$(readlink -f "$1")
    pkg=$(dpkg -S "$1" "$real" "${real#/usr}" "/usr${real#/usr}" 2>/dev/null | cut -d: -f1 | head -1)
    if [ -z "$pkg" ]; then
        echo "bundle.sh: no Debian package owns $1" >&2
        exit 1
    fi
    # Multi-arch packages are listed as name:arch.
    echo "${pkg%%:*}"
}

mkdir -p "$out/lib" "$out/copyright"
packages=$(mktemp)
for item in "$@"; do
    dir=${item%%:*}
    file=${item#*:}
    mkdir -p "$out/$dir"
    cp -L "$file" "$out/$dir/"
    package_of "$file" >>"$packages"
    ldd "$file" | awk '/=> \// {print $3}' | while read -r lib; do
        glibc "$(basename "$lib")" && continue
        [ -e "$out/lib/$(basename "$lib")" ] || cp -L "$lib" "$out/lib/"
        package_of "$lib" >>"$packages"
    done
done

sort -u "$packages" | while read -r pkg; do
    cp "/usr/share/doc/$pkg/copyright" "$out/copyright/$pkg"
done
# shellcheck disable=SC2016 # dpkg-query's format, not the shell's
sort -u "$packages" | xargs dpkg-query -W -f '${Package} ${Version}\n' >"$out/VERSIONS"
rm -f "$packages"

# Libraries find each other in lib; programs and modules find them in ../lib. $ORIGIN is the
# dynamic loader's, not the shell's.
# shellcheck disable=SC2016
for f in "$out"/lib/*; do
    patchelf --set-rpath '$ORIGIN' "$f"
done
for f in "$out"/*/*; do
    case "$f" in "$out"/lib/* | "$out"/copyright/*) continue ;; esac
    # shellcheck disable=SC2016
    patchelf --set-rpath '$ORIGIN/../lib' "$f"
done

# Everything must load from the bundle or from glibc.
status=0
for f in "$out"/*/*; do
    case "$f" in "$out"/copyright/*) continue ;; esac
    ldd "$f" | awk '/=>/ {print $1, $3}' | while read -r name path; do
        glibc "$name" && continue
        case "$path" in
        "$out"/* | "$(cd "$out" && pwd)"/*) ;;
        *) echo "bundle.sh: $f loads $name from $path, outside the bundle" >&2; exit 1 ;;
        esac
    done || status=1
done
exit $status
