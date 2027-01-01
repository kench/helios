#!/bin/sh
# Fetches and unpacks Synology's DSM 7.2 toolchain for the geminilake platform (DS220+): GCC
# 12.2.0 and a sysroot with DSM 7.2's own glibc 2.36, libstdc++ and headers, from Synology's
# download site. build-sources.sh builds the package's programs with it, so they only use what
# DSM's libraries have; check-symbols.sh checks the package against its sysroot.
#
#   dsm-toolchain.sh DIR
#
# Unpacks into DIR/x86_64-pc-linux-gnu (the compilers in its bin/, the sysroot in
# x86_64-pc-linux-gnu/sys-root) and does nothing if that's there already. Needs curl (or wget),
# sha256sum and xz.
#
# One toolchain for both NAS models: the geminilake and v1000 (DS1621+) toolchains of DSM 7.2
# build 72806 have the same compilers, libraries and headers, and differ only in
# syno_autoconf.h, the kernel's configuration (compared 2027-01-01). DSM's glibc 2.36 is built
# without arc4random, arc4random_buf and arc4random_uniform, which upstream glibc has from 2.36:
# Debian 12's GCC uses arc4random in libstdc++, and 0.30.0's libsofthsm2.so, built on Debian 12,
# couldn't be loaded on DSM.
set -eu

dir=$1

# DSM 7.2 build 72806 (DSM 7.2.2), as the NAS run; a new DSM build's toolchain is a new pin here.
url="https://global.synologydownload.com/download/ToolChain/toolchain/7.2-72806/Intel%20x86%20Linux%204.4.302%20%28GeminiLake%29/geminilake-gcc1220_glibc236_x86_64-GPL.txz"
size=124965336
sha256=9ffb02cbaa206fe822f437d78058e10755f03c5b974e0be3a5b61b44f49c8ee0

root=$dir/x86_64-pc-linux-gnu
if [ -x "$root/bin/x86_64-pc-linux-gnu-gcc" ]; then
    exit 0
fi

mkdir -p "$dir"
archive=$dir/geminilake-toolchain.txz
if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 4 -o "$archive" "$url"
else
    wget -q -O "$archive" "$url"
fi
got=$(wc -c <"$archive" | tr -d ' ')
if [ "$got" != "$size" ]; then
    echo "dsm-toolchain.sh: the toolchain is $got bytes, not $size" >&2
    exit 1
fi
echo "$sha256  $archive" | sha256sum -c --quiet - || {
    echo "dsm-toolchain.sh: the toolchain's SHA-256 isn't the pinned one" >&2
    exit 1
}
tar -xJf "$archive" -C "$dir"
rm -f "$archive"
"$root/bin/x86_64-pc-linux-gnu-gcc" --version | head -1
