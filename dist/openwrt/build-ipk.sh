#!/bin/sh
# Builds the OpenWrt package (.ipk) of Helios for aarch64_cortex-a53, as OpenWrt's ipkg-build
# does: a gzipped tar of debian-binary, control.tar.gz and data.tar.gz.
#
#   build-ipk.sh VERSION HELIOS SOFTHSM OUT
#
# VERSION is the package's (for example 0.31.0-1: Helios's version, then the package's build);
# HELIOS the binary (build-helios.sh); SOFTHSM build-softhsm.sh's folder; OUT where
# helios_VERSION_aarch64_cortex-a53.ipk is written.
set -eu

version=$1
helios=$2
softhsm=$3
out=$4
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
arch=aarch64_cortex-a53

case "$version" in
*[!0-9.-]* | "" | -* | *-) echo "build-ipk.sh: bad version $version" >&2; exit 1 ;;
esac
"$here/check-binary.sh" "$helios" "$softhsm/libsofthsm2.so"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
data=$work/data
lib=$data/usr/lib/helios
mkdir -p "$lib" "$data/etc/init.d" "$data/etc/helios" "$data/lib/upgrade/keep.d" "$work/control"
install -m 0755 "$helios" "$lib/helios"
install -m 0755 "$here/files/helios-run" "$repo/dist/synology/bin/helios-supervise" "$lib/"
install -m 0644 "$softhsm/libsofthsm2.so" "$softhsm/VERSIONS" "$lib/"
cp -R "$softhsm/copyright" "$lib/copyright"
install -m 0644 "$repo/LICENSE" "$lib/copyright/helios"
install -m 0755 "$here/files/helios.init" "$data/etc/init.d/helios"
install -m 0644 "$here/files/helios.toml" "$data/etc/helios/helios.toml.template"
install -m 0644 "$here/files/softhsm2.conf" "$data/etc/helios/softhsm2.conf"
install -m 0644 "$here/files/keep" "$data/lib/upgrade/keep.d/helios"

cat >"$work/control/control" <<EOF
Package: helios
Version: $version
Depends: libc, libgcc1
Section: net
Architecture: $arch
Installed-Size: $(du -sb "$data" | cut -f1)
Require-User: helios:helios
License: CC0-1.0
Description: Helios on-device agent: reports this router's network interfaces and addresses.
EOF
echo /etc/helios/softhsm2.conf >"$work/control/conffiles"
for script in postinst prerm; do
    # shellcheck disable=SC2016 # expanded on the router
    printf '#!/bin/sh\n[ -n "$IPKG_INSTROOT" ] || [ -f /lib/functions.sh ] || exit 0\n. "$IPKG_INSTROOT/lib/functions.sh"\ndefault_%s "$0" "$@"\n' \
        "$script" >"$work/control/$script"
    chmod 0755 "$work/control/$script"
done

# Reproducible: fixed owners, order and times.
pack() {
    tar --format=gnu --owner=0 --group=0 --numeric-owner --sort=name \
        --mtime="@${SOURCE_DATE_EPOCH:-0}" -cf - -C "$1" "$2" | gzip -n -9
}
mkdir "$work/ipk"
pack "$work/control" . >"$work/ipk/control.tar.gz"
pack "$data" . >"$work/ipk/data.tar.gz"
echo 2.0 >"$work/ipk/debian-binary"
mkdir -p "$out"
pack "$work/ipk" . >"$out/helios_${version}_$arch.ipk"
