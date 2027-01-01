#!/bin/sh
# Builds the programs the Synology package bundles from the sources in vendor/ (git submodules,
# pinned to their releases): FFmpeg (with x264 and SRT), nginx with its RTMP module, and SoftHSM2,
# all with OpenSSL 3.5 LTS built from vendor/ too and linked statically. It builds with
# Synology's DSM 7.2 toolchain (dsm-toolchain.sh): its GCC, and a sysroot with DSM's own glibc
# and libstdc++, so the results only use what DSM's libraries have. They need only glibc and
# libgcc_s, and check-symbols.sh checks each against the sysroot. Run it on x86_64 Linux with
# glibc 2.36 or newer (Debian 12): the toolchain's programs run there, so configure's tests do.
#
#   DSM_TOOLCHAIN=DIR/x86_64-pc-linux-gnu build-sources.sh OUT
#
# Writes OUT/ffmpeg (bin/ffmpeg, bin/ffprobe), OUT/nginx (bin/nginx, with the RTMP module built
# in) and OUT/softhsm2 (lib/libsofthsm2.so, bin/softhsm2-util), each with copyright/<project> and
# VERSIONS, the layout build-spk.sh packs. The submodules must be checked out first:
#   git submodule update --init --depth 1 --checkout vendor/openssl vendor/nginx \
#       vendor/nginx-rtmp-module vendor/SoftHSMv2 vendor/FFmpeg vendor/x264 vendor/srt
# Needs make, perl, autoconf, automake, libtool, pkg-config, cmake, nasm and objdump (the
# compilers are the toolchain's).
set -eu

out=$1
here=$(cd "$(dirname "$0")" && pwd)
vendor=$(cd "$here/../../vendor" && pwd)
jobs=$(nproc)

# The DSM toolchain: everything is compiled and linked with it, never with the build system's
# compilers, whose libstdc++ and glibc headers are Debian's (0.30.0's libsofthsm2.so took
# arc4random from Debian's libstdc++, and didn't load on DSM).
toolchain=${DSM_TOOLCHAIN:?set DSM_TOOLCHAIN to the DSM toolchain (dsm-toolchain.sh)}
toolchain=$(cd "$toolchain" && pwd)
host=x86_64-pc-linux-gnu
sysroot=$toolchain/$host/sys-root
if [ ! -x "$toolchain/bin/$host-gcc" ] || [ ! -d "$sysroot" ]; then
    echo "build-sources.sh: $toolchain isn't the DSM toolchain" >&2
    exit 1
fi
PATH=$toolchain/bin:$PATH
CC=$host-gcc
CXX=$host-g++
AR=$host-ar
RANLIB=$host-ranlib
NM=$host-nm
STRIP=$host-strip
export PATH CC CXX AR RANLIB NM STRIP
# Only the .pc files of what's built here: none of the build system's libraries.
export PKG_CONFIG_LIBDIR=/nonexistent

# Where the package's files are on the NAS. OpenSSL's directory doesn't exist there, so it never
# reads DSM's openssl.cnf (or anything else) at start.
target=/var/packages/helios/target

for project in openssl nginx nginx-rtmp-module SoftHSMv2 FFmpeg x264 srt; do
    if [ ! -e "$vendor/$project/.git" ]; then
        echo "build-sources.sh: vendor/$project isn't checked out" >&2
        exit 1
    fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
out=$(cd "$out" && pwd)

# Hardening as Debian builds its packages (dpkg-buildflags), for all of them.
cflags="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC"
ldflags="-Wl,-z,relro -Wl,-z,now"

# A project's version (vendor-version.sh) and its commit.
version_of() {
    echo "$("$here/vendor-version.sh" "$1") ($(git -C "$vendor/$1" rev-parse --short=12 HEAD))"
}

# OpenSSL: static libcrypto and libssl only, position-independent (they go into
# libsofthsm2.so), with the providers built in (no-module) and no engines. SRT (so FFmpeg),
# nginx and SoftHSM2 link it.
echo "== OpenSSL $(version_of openssl)"
ssl=$work/openssl
mkdir -p "$work/openssl-build"
(
    cd "$work/openssl-build"
    "$vendor/openssl/Configure" linux-x86_64 --prefix="$ssl" --libdir=lib \
        --openssldir="$target/openssl" no-shared no-module no-engine no-tests no-docs \
        no-apps "$cflags"
    make -s -j"$jobs" build_libs
    make -s install_dev
)

# x264 and SRT, as static libraries for FFmpeg (in $deps).
deps=$work/deps
echo "== x264 $(version_of x264)"
cp -R "$vendor/x264" "$work/x264"
(
    cd "$work/x264"
    ./configure --prefix="$deps" --host="$host" --cross-prefix="$host-" \
        --enable-static --enable-pic --disable-cli --disable-opencl \
        --disable-lavf --disable-swscale --disable-ffms --disable-gpac --disable-lsmash \
        --extra-cflags="$cflags" --extra-ldflags="$ldflags"
    make -s -j"$jobs"
    make -s install-lib-static
)

echo "== SRT $(version_of srt)"
cmake -S "$vendor/srt" -B "$work/srt-build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" -DCMAKE_AR="$(command -v "$AR")" \
    -DCMAKE_RANLIB="$(command -v "$RANLIB")" \
    -DCMAKE_INSTALL_PREFIX="$deps" -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_C_FLAGS="$cflags" -DCMAKE_CXX_FLAGS="$cflags" \
    -DENABLE_SHARED=OFF -DENABLE_STATIC=ON -DENABLE_APPS=OFF -DENABLE_ENCRYPTION=ON \
    -DUSE_ENCLIB=openssl-evp -DOPENSSL_ROOT_DIR="$ssl" -DOPENSSL_USE_STATIC_LIBS=ON \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON
cmake --build "$work/srt-build" -j "$jobs"
cmake --install "$work/srt-build"
# SRT is C++: FFmpeg (C) links it with srt.pc's libraries, so libstdc++ comes in as its static
# library (the toolchain's, built for DSM's glibc; DSM has no libstdc++ for packages to rely on).
sed -i 's/-lstdc++/-l:libstdc++.a/g' "$deps/lib/pkgconfig/srt.pc"
grep -q -- '-l:libstdc++.a' "$deps/lib/pkgconfig/srt.pc" \
    || { echo "build-sources.sh: srt.pc doesn't name libstdc++" >&2; exit 1; }

# FFmpeg, static, with every built-in component (formats, codecs, filters, lavfi's test sources)
# and, from outside, only x264 (libx264) and SRT (the srt protocol). --disable-autodetect keeps
# out anything else this system has (zlib, ALSA, X11, VAAPI, ...). GPL for x264, version 3 for
# OpenSSL's Apache licence (as helios-packages' FFmpeg for the boards).
echo "== FFmpeg $(version_of FFmpeg)"
# A copy with a VERSION file, which ffmpeg -version then reports: in a shallow checkout (no tags)
# it would report the commit.
cp -R "$vendor/FFmpeg" "$work/ffmpeg"
"$here/vendor-version.sh" FFmpeg >"$work/ffmpeg/VERSION"
mkdir -p "$work/ffmpeg-build"
(
    cd "$work/ffmpeg-build"
    PKG_CONFIG_LIBDIR="$deps/lib/pkgconfig:$ssl/lib/pkgconfig" "$work/ffmpeg/configure" \
        --prefix="$work/ffmpeg-install" --pkg-config-flags=--static \
        --enable-cross-compile --cross-prefix="$host-" --arch=x86_64 --target-os=linux \
        --pkg-config=pkg-config \
        --disable-autodetect --disable-shared --enable-static --enable-pic \
        --enable-gpl --enable-version3 --enable-libx264 --enable-libsrt \
        --disable-ffplay --disable-doc --disable-debug \
        --extra-cflags="$cflags -I$deps/include" \
        --extra-ldflags="$ldflags -L$deps/lib -L$ssl/lib" --extra-libs="-ldl -lpthread -lm"
    make -s -j"$jobs"
    make -s install
)
mkdir -p "$out/ffmpeg/bin"
cp "$work/ffmpeg-install/bin/ffmpeg" "$work/ffmpeg-install/bin/ffprobe" "$out/ffmpeg/bin/"
"$STRIP" "$out/ffmpeg/bin/ffmpeg" "$out/ffmpeg/bin/ffprobe"

# nginx with the RTMP module compiled in. The HTTP server stays for the RTMP statistics page
# (nginx.conf.in); rewrite, gzip and auth_basic go, so it needs neither PCRE, zlib nor libcrypt.
echo "== nginx $(version_of nginx), nginx-rtmp-module $(version_of nginx-rtmp-module)"
cp -R "$vendor/nginx" "$work/nginx"
(
    cd "$work/nginx"
    ./auto/configure \
        --with-cc="$CC" \
        --prefix="$target/nginx" \
        --sbin-path="$target/nginx/bin/nginx" \
        --error-log-path=stderr \
        --http-log-path=/dev/null \
        --without-http_rewrite_module --without-http_gzip_module --without-pcre \
        --without-http_auth_basic_module \
        --with-threads \
        --add-module="$vendor/nginx-rtmp-module" \
        --with-cc-opt="$cflags -I$ssl/include" \
        --with-ld-opt="$ldflags -L$ssl/lib"
    make -s -j"$jobs"
)
mkdir -p "$out/nginx/bin"
cp "$work/nginx/objs/nginx" "$out/nginx/bin/nginx"
"$STRIP" "$out/nginx/bin/nginx"

# SoftHSM2 with the OpenSSL backend and the file object store (the token in var/tokens). The
# OpenSSL in libsofthsm2.so stays private to it (--exclude-libs), so nothing that loads the
# module sees its symbols. libstdc++ is linked in too (the toolchain's), as DSM has none for
# packages to rely on:
# libtool links C++ libraries with -nostdlib and its own list of runtime libraries (postdeps),
# ignoring -static-libstdc++, so the list names the static library instead.
echo "== SoftHSM2 $(version_of SoftHSMv2)"
cp -R "$vendor/SoftHSMv2" "$work/softhsm"
(
    cd "$work/softhsm"
    sh ./autogen.sh
    ./configure --host="$host" --prefix="$target/softhsm2" --libdir="$target/softhsm2/lib" \
        --sysconfdir=/var/packages/helios/etc --localstatedir=/var/packages/helios/var \
        --with-crypto-backend=openssl --with-openssl="$ssl" \
        --disable-gost --disable-p11-kit --disable-static \
        CFLAGS="$cflags" CXXFLAGS="$cflags" \
        LDFLAGS="$ldflags -Wl,--exclude-libs,ALL -static-libstdc++ -static-libgcc" \
        LIBS="-ldl -pthread"
    # softhsm2-util's default module: the package's lib/libsofthsm2.so (helios.toml's
    # pkcs11_module), not configure's lib/softhsm/libsofthsm2.so. Its default config is already
    # the package's etc/softhsm2.conf (--sysconfdir).
    sed -i "s|^#define DEFAULT_PKCS11_LIB .*|#define DEFAULT_PKCS11_LIB \"$target/softhsm2/lib/libsofthsm2.so\"|" \
        config.h
    grep -qF "#define DEFAULT_PKCS11_LIB \"$target/softhsm2/lib/libsofthsm2.so\"" config.h \
        || { echo "build-sources.sh: config.h has no DEFAULT_PKCS11_LIB" >&2; exit 1; }
    sed -i 's/^postdeps="-lstdc++ /postdeps="-l:libstdc++.a /' libtool
    grep -q '^postdeps="-l:libstdc++.a ' libtool \
        || { echo "build-sources.sh: libtool's postdeps aren't as expected" >&2; exit 1; }
    make -s -j"$jobs"
    make -s install DESTDIR="$work/softhsm-install"
)
mkdir -p "$out/softhsm2/bin" "$out/softhsm2/lib"
cp "$work/softhsm-install$target/softhsm2/lib/softhsm/libsofthsm2.so" "$out/softhsm2/lib/"
cp "$work/softhsm-install$target/softhsm2/bin/softhsm2-util" "$out/softhsm2/bin/"
"$STRIP" --strip-unneeded "$out/softhsm2/lib/libsofthsm2.so"
"$STRIP" "$out/softhsm2/bin/softhsm2-util"

# Licences and versions.
mkdir -p "$out/ffmpeg/copyright" "$out/nginx/copyright" "$out/softhsm2/copyright"
cp "$vendor/FFmpeg/COPYING.GPLv3" "$out/ffmpeg/copyright/ffmpeg"
cp "$vendor/FFmpeg/LICENSE.md" "$out/ffmpeg/copyright/ffmpeg-LICENSE.md"
cp "$vendor/x264/COPYING" "$out/ffmpeg/copyright/x264"
cp "$vendor/srt/LICENSE" "$out/ffmpeg/copyright/srt"
cp "$vendor/openssl/LICENSE.txt" "$out/ffmpeg/copyright/openssl"
cp "$vendor/openssl/LICENSE.txt" "$out/nginx/copyright/openssl"
cp "$vendor/openssl/LICENSE.txt" "$out/softhsm2/copyright/openssl"
cp "$vendor/nginx/LICENSE" "$out/nginx/copyright/nginx"
cp "$vendor/nginx-rtmp-module/LICENSE" "$out/nginx/copyright/nginx-rtmp-module"
cp "$vendor/SoftHSMv2/LICENSE" "$out/softhsm2/copyright/softhsm2"
{
    echo "ffmpeg $(version_of FFmpeg) (vendor/FFmpeg, GPL version 3)"
    echo "x264 $(version_of x264) (vendor/x264, static)"
    echo "srt $(version_of srt) (vendor/srt, static)"
    echo "openssl $(version_of openssl) (vendor/openssl, static)"
} >"$out/ffmpeg/VERSIONS"
{
    echo "nginx $(version_of nginx) (vendor/nginx)"
    echo "nginx-rtmp-module $(version_of nginx-rtmp-module) (vendor/nginx-rtmp-module)"
    echo "openssl $(version_of openssl) (vendor/openssl, static)"
} >"$out/nginx/VERSIONS"
{
    echo "softhsm2 $(version_of SoftHSMv2) (vendor/SoftHSMv2)"
    echo "openssl $(version_of openssl) (vendor/openssl, static)"
} >"$out/softhsm2/VERSIONS"

# Each must need only glibc and libgcc_s, and only the symbols DSM's copies export.
"$here/check-symbols.sh" "$sysroot" "$out/ffmpeg/bin/ffmpeg" "$out/ffmpeg/bin/ffprobe" \
    "$out/nginx/bin/nginx" "$out/softhsm2/bin/softhsm2-util" "$out/softhsm2/lib/libsofthsm2.so"
