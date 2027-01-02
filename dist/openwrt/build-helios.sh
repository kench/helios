#!/bin/sh
# Builds Helios for OpenWrt (aarch64, musl) with OpenWrt's toolchain (toolchain.sh), which must be
# in OPENWRT_TOOLCHAIN. The arguments replace `build --release`, so the tests can be built too.
#
#   OPENWRT_TOOLCHAIN=DIR build-helios.sh [CARGO ARGUMENTS...]
#
# Not cargo-zigbuild, as for the other packages: with zig the musl binary is always static, and a
# static musl program can't load a PKCS#11 module ("Dynamic loading not supported").
set -eu

toolchain=$(cd "${OPENWRT_TOOLCHAIN:?set OPENWRT_TOOLCHAIN (toolchain.sh)}" && pwd)
host=aarch64-openwrt-linux-musl
PATH=$toolchain/bin:$PATH
# OpenWrt's GCC warns when it isn't set.
STAGING_DIR=$toolchain
CC_aarch64_unknown_linux_musl=$host-gcc
CXX_aarch64_unknown_linux_musl=$host-g++
AR_aarch64_unknown_linux_musl=$host-gcc-ar
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$host-gcc
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=-crt-static"
export PATH STAGING_DIR CC_aarch64_unknown_linux_musl CXX_aarch64_unknown_linux_musl \
    AR_aarch64_unknown_linux_musl CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS

if [ $# -eq 0 ]; then
    set -- build --release
fi
cargo "$@" --locked --target aarch64-unknown-linux-musl --features module-net
