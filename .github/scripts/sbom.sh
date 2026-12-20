#!/bin/sh
# Writes sbom.cdx.json: the CycloneDX SBOM of Helios and every crate it depends on, for all
# features and all targets (so the file is the same on any build host). Run it from the
# repository's root after changing Cargo.toml or Cargo.lock, and commit the result; the SBOM
# workflow checks it is current.
#
# Needs cargo-cyclonedx (the version in .github/workflows/sbom.yml) and jq. The output is
# reproducible: the random serial number, the timestamp and this checkout's path are left out.
set -eu

cargo cyclonedx --quiet --all-features --target all --spec-version 1.6 --format json \
    --override-filename sbom.cdx.tmp
trap 'rm -f sbom.cdx.tmp.json' EXIT

# Cargo's package IDs leave out the crate's name when the folder has the same name
# (`path+file:///x/helios#0.22.0`, but `path+file:///x/other#helios@0.22.0`): write the long form.
root="path+file://$(pwd)"
jq --arg root "$root" '
    .metadata.component.name as $name
    | del(.serialNumber, .metadata.timestamp)
    | walk(if type == "string" and startswith($root)
           then .[($root | length):]
               | "path+file://." + (if test("^#[^@ ]+@") then . else "#\($name)@" + .[1:] end)
           else . end)
' sbom.cdx.tmp.json >sbom.cdx.json

if grep -qF "$(pwd)" sbom.cdx.json; then
    echo "sbom.cdx.json still names this checkout's path" >&2
    exit 1
fi
