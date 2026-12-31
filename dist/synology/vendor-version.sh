#!/bin/sh
# Prints the version of a vendored project (vendor/PROJECT, a git submodule), read from its
# sources: shallow submodules have no tags. build-sources.sh and .github/scripts/sbom.sh use it.
#
#   vendor-version.sh PROJECT    (a folder in vendor/: openssl, nginx, nginx-rtmp-module,
#                                 SoftHSMv2, FFmpeg, x264 or srt)
set -eu

vendor=$(cd "$(dirname "$0")/../../vendor" && pwd)
case "$1" in
openssl) v=$(sed -n 's/^\(MAJOR\|MINOR\|PATCH\)=//p' "$vendor/openssl/VERSION.dat" | paste -sd.) ;;
nginx) v=$(sed -n 's/^#define NGINX_VERSION *"\(.*\)"/\1/p' "$vendor/nginx/src/core/nginx.h") ;;
# Its header still says 1.1.4 (releases since didn't change it), and it's pinned to a commit
# after its last release, so it's named by the commit: git<date>.<commit>.
nginx-rtmp-module)
    v=$(git -C "$vendor/nginx-rtmp-module" log -1 --format='git%cd.%h' --date=format:%Y%m%d \
        --abbrev=12)
    ;;
SoftHSMv2)
    v=$(sed -n 's/^define(\[SOFTHSM_VERSION_\(MAJOR\|MINOR\|FIX\)\], \[\(.*\)\])/\2/p' \
        "$vendor/SoftHSMv2/configure.ac" | paste -sd.)
    ;;
FFmpeg) v=$(cat "$vendor/FFmpeg/RELEASE") ;;
# No releases: its stable branch, named by its API build and the commit, 0.<build>.git<date>.<commit>.
x264)
    build=$(sed -n 's/^#define X264_BUILD *\([0-9]*\)/\1/p' "$vendor/x264/x264.h")
    v=$(git -C "$vendor/x264" log -1 --format="0.$build.git%cd.%h" --date=format:%Y%m%d --abbrev=12)
    ;;
srt) v=$(sed -n 's/^set *(SRT_VERSION \([0-9.]*\))/\1/p' "$vendor/srt/CMakeLists.txt") ;;
*) echo "vendor-version.sh: unknown project $1" >&2; exit 1 ;;
esac
if [ -z "$v" ]; then
    echo "vendor-version.sh: no version found in vendor/$1" >&2
    exit 1
fi
echo "$v"
