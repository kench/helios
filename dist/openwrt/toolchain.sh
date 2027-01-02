#!/bin/sh
# Fetches and unpacks OpenWrt 23.05.4's toolchain for aarch64_cortex-a53 (GCC 12.3.0, musl
# 1.2.4), the release the GL.iNet Mudi 7's firmware is built from (LLD 19). OpenWrt publishes
# toolchains by target, and none for the Mudi's (sdx75, GL.iNet's own): mediatek/filogic's has
# the same architecture, compiler and libc.
#
#   toolchain.sh DIR
#
# Unpacks into DIR (the compilers in DIR/bin) and does nothing if that's there already. Needs
# curl, sha256sum and xz.
set -eu

dir=$1
name=openwrt-toolchain-23.05.4-mediatek-filogic_gcc-12.3.0_musl.Linux-x86_64
url=https://downloads.openwrt.org/releases/23.05.4/targets/mediatek/filogic/$name.tar.xz
sha256=a3611bfd9863dac18492f06932853a3e6ce151fac6a4662aae87fa7dde50d55c

if [ -x "$dir/bin/aarch64-openwrt-linux-musl-gcc" ]; then
    exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 4 -o "$work/toolchain.tar.xz" "$url"
echo "$sha256  $work/toolchain.tar.xz" | sha256sum -c --quiet - || {
    echo "toolchain.sh: the toolchain's SHA-256 isn't the pinned one" >&2
    exit 1
}
mkdir -p "$dir"
tar -xJf "$work/toolchain.tar.xz" -C "$dir" --strip-components=2 \
    "$name/toolchain-aarch64_cortex-a53_gcc-12.3.0_musl"
"$dir/bin/aarch64-openwrt-linux-musl-gcc" --version | head -1
