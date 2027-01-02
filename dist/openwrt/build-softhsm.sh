#!/bin/sh
# Builds SoftHSM2 for OpenWrt (aarch64, musl) from vendor/, with OpenSSL (from vendor/ too) and
# libstdc++ linked in, as OpenWrt's package feed has no SoftHSM. Uses OpenWrt's toolchain
# (toolchain.sh), which must be in OPENWRT_TOOLCHAIN.
#
#   OPENWRT_TOOLCHAIN=DIR build-softhsm.sh OUT
#
# Writes OUT/libsofthsm2.so, OUT/VERSIONS and OUT/copyright/. Helios makes the token itself
# (`helios provision init-token`), so softhsm2-util isn't packaged. The submodules must be
# checked out first:
#   git submodule update --init --depth 1 --checkout vendor/openssl vendor/SoftHSMv2
# Needs make, perl, autoconf, automake, libtool and pkg-config.
set -eu

out=$1
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
vendor=$repo/vendor
jobs=$(nproc)
toolchain=$(cd "${OPENWRT_TOOLCHAIN:?set OPENWRT_TOOLCHAIN (toolchain.sh)}" && pwd)
host=aarch64-openwrt-linux-musl
PATH=$toolchain/bin:$PATH
STAGING_DIR=$toolchain
# Only what's built here: none of the build system's libraries.
PKG_CONFIG_LIBDIR=/nonexistent
export PATH STAGING_DIR PKG_CONFIG_LIBDIR

for project in openssl SoftHSMv2; do
    if [ ! -e "$vendor/$project/.git" ]; then
        echo "build-softhsm.sh: vendor/$project isn't checked out" >&2
        exit 1
    fi
done
mkdir -p "$out/copyright"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cflags="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC"
version_of() {
    echo "$("$repo/dist/synology/vendor-version.sh" "$1") ($(git -C "$vendor/$1" rev-parse --short=12 HEAD))"
}

echo "== OpenSSL $(version_of openssl)"
ssl=$work/ssl
mkdir "$work/openssl"
(
    cd "$work/openssl"
    # Its config folder doesn't exist on the router, so it never reads the system's openssl.cnf.
    # shellcheck disable=SC2086 # cflags is a list of options
    "$vendor/openssl/Configure" linux-aarch64 --cross-compile-prefix="$host-" --prefix="$ssl" \
        --libdir=lib --openssldir=/usr/lib/helios/openssl no-shared no-module no-engine \
        no-tests no-docs no-apps $cflags >/dev/null
    make -s -j"$jobs" build_libs
    make -s install_dev >/dev/null
)

echo "== SoftHSM2 $(version_of SoftHSMv2)"
cp -R "$vendor/SoftHSMv2" "$work/softhsm"
(
    cd "$work/softhsm"
    sh ./autogen.sh
    # libgcc_s stays shared, as libtool names it for C++ libraries; OpenWrt always has it.
    ./configure --host="$host" --prefix=/usr/lib/helios --sysconfdir=/etc/helios \
        --localstatedir=/etc/helios --with-crypto-backend=openssl --with-openssl="$ssl" \
        --disable-gost --disable-p11-kit --disable-static \
        CC="$host-gcc" CXX="$host-g++" CFLAGS="$cflags" CXXFLAGS="$cflags" \
        LDFLAGS="-Wl,-z,relro -Wl,-z,now -Wl,--exclude-libs,ALL -static-libstdc++"
    sed -i 's/^postdeps="-lstdc++ /postdeps="-l:libstdc++.a /' libtool
    grep -q '^postdeps="-l:libstdc++.a ' libtool \
        || { echo "build-softhsm.sh: libtool's postdeps aren't as expected" >&2; exit 1; }
    make -s -j"$jobs" -C src/lib
)
cp "$work/softhsm/src/lib/.libs/libsofthsm2.so" "$out/libsofthsm2.so"
"$host-strip" "$out/libsofthsm2.so"
cp "$vendor/SoftHSMv2/LICENSE" "$out/copyright/SoftHSMv2"
cp "$vendor/openssl/LICENSE.txt" "$out/copyright/openssl"
{
    echo "SoftHSM2 $(version_of SoftHSMv2)"
    echo "OpenSSL $(version_of openssl)"
} >"$out/VERSIONS"
