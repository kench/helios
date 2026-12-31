#!/bin/sh
# Writes sbom.cdx.json: the CycloneDX SBOM of Helios and every crate it depends on, for all
# features and all targets (so the file is the same on any build host), and the C projects
# vendored for the Synology package (vendor/, built by dist/synology/build-sources.sh). Run it
# from the repository's root after changing Cargo.toml, Cargo.lock or a submodule in vendor/, and
# commit the result; the SBOM workflow checks it is current.
#
# Needs cargo-cyclonedx (the version in .github/workflows/sbom.yml), jq, and the vendor/
# submodules checked out (their versions are read from their sources):
#   git submodule update --init --depth 1 --checkout vendor/openssl vendor/nginx \
#       vendor/nginx-rtmp-module vendor/SoftHSMv2 vendor/FFmpeg vendor/x264 vendor/srt
# The output is reproducible: the random serial number, the timestamp and this checkout's path
# are left out.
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
' sbom.cdx.tmp.json >sbom.cdx.rust.json
trap 'rm -f sbom.cdx.tmp.json sbom.cdx.rust.json' EXIT

# The vendored projects: folder, name, GitHub repository, licence, CPE vendor and product (for
# vulnerability databases; - for none), and what it is.
vendored='openssl|openssl|openssl/openssl|Apache-2.0|openssl:openssl|TLS and cryptography library, linked statically into SRT, nginx and SoftHSM2
FFmpeg|ffmpeg|FFmpeg/FFmpeg|GPL-3.0-or-later|ffmpeg:ffmpeg|Encoder and muxer for streams, built with x264 and SRT (GPL version 3)
x264|x264|code.videolan.org/videolan/x264|GPL-2.0-or-later|-|H.264 encoder library, linked statically into FFmpeg
srt|srt|Haivision/srt|MPL-2.0|-|SRT transport library, linked statically into FFmpeg
nginx|nginx|nginx/nginx|BSD-2-Clause|f5:nginx|HTTP and RTMP server for RTMP ingest, built with nginx-rtmp-module
nginx-rtmp-module|nginx-rtmp-module|arut/nginx-rtmp-module|BSD-2-Clause|-|RTMP module, compiled into nginx
SoftHSMv2|softhsm2|softhsm/SoftHSMv2|BSD-2-Clause|opendnssec:softhsm|PKCS#11 token that holds the device key'
components=$(echo "$vendored" | while IFS='|' read -r dir name repo licence cpe description; do
    # The commit the repository pins, which the checkout must be at.
    commit=$(git ls-files -s "vendor/$dir" | awk '{print $2}')
    if [ -z "$commit" ] || [ ! -e "vendor/$dir/.git" ]; then
        echo "sbom.sh: vendor/$dir isn't checked out (see the top of this script)" >&2
        exit 1
    fi
    if [ "$(git -C "vendor/$dir" rev-parse HEAD)" != "$commit" ]; then
        echo "sbom.sh: vendor/$dir is checked out at another commit than the one pinned" >&2
        exit 1
    fi
    version=$(dist/synology/vendor-version.sh "$dir")
    jq -n --arg name "$name" --arg version "$version" --arg commit "$commit" --arg repo "$repo" \
        --arg licence "$licence" --arg cpe "$cpe" --arg description "$description" --arg dir "$dir" '{
            type: "library",
            "bom-ref": "vendor/\($dir)@\($commit)",
            name: $name,
            version: $version,
            description: $description,
            scope: "required",
            licenses: [{license: {id: $licence}}],
            purl: (if $repo | contains(".") then
                "pkg:generic/\($name)@\($version)?vcs_url=git%2Bhttps://\($repo)%40\($commit)"
            else "pkg:github/\($repo)@\($commit)" end),
            externalReferences: [{type: "vcs",
                url: (if $repo | contains(".") then "https://\($repo)" else "https://github.com/\($repo)" end)}],
            properties: [
                {name: "helios:vendor-path", value: "vendor/\($dir)"},
                {name: "helios:commit", value: $commit},
                {name: "helios:distribution", value: "synology"}
            ]
        } + (if $cpe == "-" then {} else
            {cpe: "cpe:2.3:a:\($cpe):\($version):*:*:*:*:*:*:*"} end)'
done | jq -s .)

# Helios's Synology package bundles FFmpeg, nginx and SoftHSM2: FFmpeg is built with x264 and SRT,
# nginx with the RTMP module, and SRT, nginx and SoftHSM2 with OpenSSL.
jq --argjson vendored "$components" '
    ($vendored | map({key: .name, value: ."bom-ref"}) | from_entries) as $ref
    | .components += $vendored
    | .dependencies = [.dependencies[]
        | if .ref == $root_ref then .dependsOn += [$ref.ffmpeg, $ref.nginx, $ref.softhsm2] else . end]
      + [{ref: $ref.ffmpeg, dependsOn: [$ref.x264, $ref.srt]},
         {ref: $ref.srt, dependsOn: [$ref.openssl]},
         {ref: $ref.x264, dependsOn: []},
         {ref: $ref.nginx, dependsOn: [$ref."nginx-rtmp-module", $ref.openssl]},
         {ref: $ref.softhsm2, dependsOn: [$ref.openssl]},
         {ref: $ref."nginx-rtmp-module", dependsOn: []},
         {ref: $ref.openssl, dependsOn: []}]
' --arg root_ref "$(jq -r '.metadata.component."bom-ref"' sbom.cdx.rust.json)" \
    sbom.cdx.rust.json >sbom.cdx.json

if grep -qF "$(pwd)" sbom.cdx.json; then
    echo "sbom.cdx.json still names this checkout's path" >&2
    exit 1
fi
