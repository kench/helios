#!/bin/sh
# Builds the Synology package (DSM 7.2, x86_64) from a Helios binary and the programs that
# build-sources.sh built, packed as Synology's pkgscripts-ng does (include/pkg_util.sh): package.tgz is
# an xz tar of the package's files, INFO gets their size as extractsize, and the .spk is a plain
# tar of INFO, package.tgz, scripts/, conf/, the icons and LICENSE.
#
#   build-spk.sh VERSION HELIOS COMPONENTS OUT
#
# VERSION is the package's (for example 0.24.0-1: Helios's version, then the package's build);
# HELIOS the x86_64 binary; COMPONENTS build-sources.sh's folder (softhsm2, ffmpeg, nginx); OUT
# where helios-VERSION-x86_64.spk is written. Needs xz, and rsvg-convert for the icons.
set -eu

version=$1
helios=$2
components=$3
out=$4
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

case "$version" in
*[!0-9.-]* | "" | -* | *-) echo "build-spk.sh: bad version $version" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=$work/target
spk=$work/spk
mkdir -p "$target/bin" "$target/share" "$target/port_conf" "$spk"

# The package's files: /var/packages/helios/target on the NAS.
cp "$helios" "$target/bin/helios"
cp "$here/bin/helios-supervise" "$target/bin/"
chmod 0755 "$target/bin/helios" "$target/bin/helios-supervise"
for component in softhsm2 ffmpeg nginx; do
    cp -R "$components/$component" "$target/$component"
done
cp "$here/helios.toml" "$here/nginx.conf.in" "$target/share/"
cp "$here/port_conf/helios.sc" "$target/port_conf/"
cp "$here/README.md" "$target/share/README.md"
cp "$repo/LICENSE" "$target/share/LICENSE"

tar_opts="--owner=0 --group=0 --numeric-owner --sort=name"
# shellcheck disable=SC2086 # tar_opts is a list of options
(cd "$target" && tar $tar_opts -cJf "$spk/package.tgz" -- *)
extractsize=$(du -sk "$target" | cut -f1)

sed "s/@VERSION@/$version/" "$here/INFO.in" >"$spk/INFO"
echo "extractsize=\"$extractsize\"" >>"$spk/INFO"
cp -R "$here/scripts" "$here/conf" "$spk/"
chmod 0755 "$spk"/scripts/*
cp "$repo/LICENSE" "$spk/LICENSE"
rsvg-convert -w 64 -h 64 "$here/icon.svg" -o "$spk/PACKAGE_ICON.PNG"
rsvg-convert -w 256 -h 256 "$here/icon.svg" -o "$spk/PACKAGE_ICON_256.PNG"

mkdir -p "$out"
name="helios-$version-x86_64.spk"
# shellcheck disable=SC2086
tar $tar_opts -cf "$out/$name" -C "$spk" INFO package.tgz scripts conf LICENSE \
    PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG
echo "$out/$name: $(du -h "$out/$name" | cut -f1), $extractsize KB unpacked"
