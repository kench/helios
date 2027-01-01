# Helios for Synology NAS

A DSM 7.2 package (`.spk`) of the Helios agent for x86_64 Synology NAS (built for the DS220+ and
DS1621+), with the modules a NAS runs: `ptz` (PTZ cameras on the LAN), `web` (the console), `stream`
(streams from cameras' RTMP, copied to SRT), `net`, read-only (its network interfaces and
addresses, for the Control API; Wi-Fi commands are refused), and `synology` (the DSM version,
build and update, model and platform, from DSM's files; on without a config section, and the
Control API's GetDevice returns it). It isn't signed by Synology; it runs as its
own unprivileged user (`helios`), which DSM 7 allows for packages from other publishers.

The Synology workflow (`.github/workflows/synology.yml`) builds Helios for x86_64 against glibc
2.36, and FFmpeg, nginx with its RTMP module, and SoftHSM2 from source (`build-sources.sh`,
below) with Synology's DSM 7.2 toolchain. `build-spk.sh` packs them. Each program needs only
glibc and `libgcc_s`, which DSM has, and `check-symbols.sh` checks every program in the package
against DSM's own copies of them.

## The DSM toolchain

`dsm-toolchain.sh` fetches Synology's toolchain for DSM 7.2 build 72806 (DSM 7.2.2) and the
geminilake platform, pinned by size and SHA-256: GCC 12.2.0, and a sysroot with DSM's glibc,
libstdc++ and headers. The toolchains for geminilake (DS220+) and v1000 (DS1621+) have the same
compilers, libraries and headers (they differ only in the kernel's configuration header), so one
builds for both. A new DSM build's toolchain is a new pin in the script.

It matters because DSM's glibc isn't quite upstream's: it's 2.36, but built without
`arc4random`, `arc4random_buf` and `arc4random_uniform`. 0.30.0 built the programs on Debian 12,
whose GCC's libstdc++ uses `arc4random`: its `libsofthsm2.so`, linked with `-z now`, didn't load
on DSM, so Helios couldn't open its token and didn't start. The toolchain's libstdc++ was built
against DSM's glibc and doesn't use it; `check-symbols.sh` would catch another such symbol.

## Vendored sources

The programs are built from git submodules in `vendor/`, each pinned to a release (or, for the
two projects without recent releases, a commit), with OpenSSL built from `vendor/` too and linked
statically into SRT, nginx and SoftHSM2:

| Submodule | Pinned to | Tracks | In |
| --- | --- | --- | --- |
| `vendor/openssl` | `openssl-3.5.10` (3.5 LTS) | `openssl-3.5` | SRT, nginx, SoftHSM2 |
| `vendor/FFmpeg` | `n9.0.3` (the boards' FFmpeg line) | `release/9.0` | `ffmpeg/` |
| `vendor/x264` | `stable` at `b35605a` (x264 has no releases) | `stable` | FFmpeg |
| `vendor/srt` | `v1.5.7` | `master` | FFmpeg |
| `vendor/nginx` | `release-1.30.9` (stable) | `stable-1.30` | `nginx/` |
| `vendor/nginx-rtmp-module` | `master` at `6c7719d` (v1.2.2 and four fixes; no release since 2021) | `master` | nginx |
| `vendor/SoftHSMv2` | `2.7.0` | `main` | `softhsm2/` |

- **FFmpeg** has every built-in format, codec and filter (lavfi's test sources, the native AAC
  encoder, `scale`, MPEG-TS, `tee`, `segment`), plus x264 and SRT; nothing else is detected from
  the build system. It's GPL version 3 (x264 is GPL; version 3 for OpenSSL's Apache licence), as
  helios-packages' FFmpeg for the boards. There's no `libx265`: use profiles with
  `video = "copy"` or `libx264` on a NAS.
- **nginx** has the RTMP module built in, and only what Helios uses: the RTMP server, and the
  HTTP server for its statistics page (no rewrite, gzip or auth_basic, so no PCRE, zlib or
  libcrypt).
- **SoftHSM2** uses OpenSSL and the file object store; its copies of OpenSSL and libstdc++ (the
  DSM toolchain's) are private to `libsofthsm2.so`.

Each program's licences are in the package (`<program>/copyright/`) and its versions in
`<program>/VERSIONS`. The corresponding source of each, FFmpeg's GPL included, is this
repository at the release's tag with its `vendor/` submodules.

`.gitmodules` marks them `update = none`, so clones and other checkouts (CI's included) skip
them. To build by hand on x86_64 Debian 12 (about 8 minutes on 8 cores, most of it FFmpeg; the
toolchain is 125 MB to download, 486 MB unpacked):

```sh
git submodule update --init --depth 1 --checkout vendor/openssl vendor/nginx \
    vendor/nginx-rtmp-module vendor/SoftHSMv2 vendor/FFmpeg vendor/x264 vendor/srt
dist/synology/dsm-toolchain.sh /opt/dsm
DSM_TOOLCHAIN=/opt/dsm/x86_64-pc-linux-gnu dist/synology/build-sources.sh components
```

To update one, check out the new release's tag in it and commit the submodule, for example:

```sh
git -C vendor/openssl fetch --depth 1 origin tag openssl-3.5.11
git -C vendor/openssl checkout openssl-3.5.11
git add vendor/openssl
.github/scripts/sbom.sh   # the SBOM lists each one's version and commit
git add sbom.cdx.json
```

Dependabot doesn't update them: it would follow the branch's tip, not its releases. Watch the
projects' security announcements instead (OpenSSL, FFmpeg, SRT, nginx, SoftHSM2), and release
Helios after an update.

## Install

Package Center > Manual Install, and choose the `.spk`. DSM warns that the package isn't from
Synology.

Helios doesn't start until the NAS is provisioned (below): starting it before says what's missing.

## Updates

Each Helios release (a `v*` tag, `release.yml`) also publishes its package, numbered
`<version>-1`, to a package source in the Helios APT repository. Add it once on each NAS:

1. Package Center > Settings > Package Sources > Add: name `Helios`, location
   `https://d3uw6813xlr5jy.cloudfront.net/synology/packages.json`.
2. To install releases by itself: Package Center > Settings > Auto-update, for Helios (or all
   packages).
3. If Package Center lists the update but won't install it, set Settings > General > Trust
   Level to "Any publisher": the package isn't Synology's. (The DS220+ installed from the test
   source without changing it.)

Package Center then shows newer releases under Installed, and installs them by itself when
auto-update is on. An update keeps the package's `etc` and `var`, so the NAS stays provisioned.
A test build from the Synology workflow (`<version>-<run number>`) is installed by hand as
above.

How DSM uses the source (`catalog.py` writes it; Synology doesn't document it, so this is what
DSM 7.2.2 did on a DS220+ on 2026-12-25): it asks for `packages.json` with a GET, its details in
the query string (`arch=geminilake`, `build`, `major`, `unique`, ...), lists the package with the
catalog's icon, offers the update when the catalog's version is newer than the installed one,
and downloads `link` (with `mode=upgrade` and the old `pkg_version` in its query string).

## Where things are

| Path | What | On upgrade and uninstall |
| --- | --- | --- |
| `/var/packages/helios/target` | The package's files: `bin/helios`, `bin/helios-supervise`, `softhsm2/`, `ffmpeg/`, `nginx/`, `share/` | Replaced; removed |
| `/var/packages/helios/etc` | `helios.toml` (made by provisioning from `helios.toml.template`), `softhsm2.conf`, `amazon-root-cas.pem` | Kept |
| `/var/packages/helios/var` | `tokens/` (the device's key), `ptz/cameras.json`, `stream/`, `rtmp/`, `log/`, `run/` | Kept |

Uninstalling keeps `etc` and `var`, so a reinstalled package is the same device. To retire the
NAS as a device, remove them after uninstalling, and deregister it.

## Services

`start-stop-status` runs each under `helios-supervise`, which restarts it when it exits (as
systemd does on the boards) and stops at exit status 78, a configuration error:

- `helios`: the agent, always.
- `stream`: `helios stream-daemon`, when `[modules.stream]` is enabled.
- `rtmp`: nginx's RTMP server, when `[modules.stream.rtmp_ingest]` is enabled too.

Logs are in `/var/packages/helios/var/log/<service>.log`, rotated past 5 MB; DSM's own log of the
package's actions is `/var/log/packages/helios.log`.

## Ports

The package adds two entries to DSM's firewall (Control Panel > Security > Firewall): "Helios
console" (TCP 8080) and "Helios RTMP ingest" (TCP 1935). Allow them only from the LAN.

## Provisioning

helios-provisioning's `prepare-nas.sh` provisions a NAS over SSH, from macOS or Linux. Unlike
the other devices, a NAS makes its own key: the package's Helios creates the token, the device
key and its certification request (`helios provision init-token`, `device-key`), and after AWS
IoT signs the request, stores the certificate (`import-certificate`) and checks the identity
(`verify`). The request is the only part of the identity that leaves the NAS. The resulting
`/var/packages/helios/etc/helios.toml` is the template with the device's values.

DSM gives each port Synology's MAC address at boot, while the ports' Realtek chips report a
placeholder (`00:e0:4c:68:00:02`) as permanent, and Linux 4.4 has no `IFLA_PERM_ADDRESS`. So
the config names the ports and uses the addresses DSM assigned:

```toml
[bootstrap]
interfaces = ["eth0", "eth1"]
mac_addresses = "assigned"
```

To run Helios's commands by hand, run them as the package user with the package's SoftHSM
config:

```sh
sudo -u helios env SOFTHSM2_CONF=/var/packages/helios/etc/softhsm2.conf \
    /var/packages/helios/target/bin/helios --config /var/packages/helios/etc/helios.toml ...
```

## Not on a NAS

- The boards' host services (Wi-Fi, firewall, routes, power): DSM manages the NAS, and the
  package has no root. The net module only reports (`modules.net.read_only`). Reboot and power-off from the Control API don't apply.
- `helios-<name>.local`: DSM runs its own mDNS; open the console at the NAS's address.
- Hardware encoding: use profiles with `video = "copy"`.
- The console's files aren't bundled yet, so the console reports them missing.
