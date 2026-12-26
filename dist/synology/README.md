# Helios for Synology NAS

A DSM 7.2 package (`.spk`) of the Helios agent for x86_64 Synology NAS (built for the DS220+ and
DS1621+), with the modules a NAS runs: `ptz` (PTZ cameras on the LAN), `web` (the console), `stream`
(streams from cameras' RTMP, copied to SRT), `net`, read-only (its network interfaces and
addresses, for the Control API; Wi-Fi commands are refused), and `synology` (the DSM version,
build and update, model and platform, from DSM's files; on without a config section, and the
Control API's GetDevice returns it). It isn't signed by Synology; it runs as its
own unprivileged user (`helios`), which DSM 7 allows for packages from other publishers.

The Synology workflow (`.github/workflows/synology.yml`) builds it: Helios for x86_64 at glibc
2.36 (DSM 7.2's), and SoftHSM2, FFmpeg and nginx with its RTMP module from Debian 12, which has the
same glibc (`bundle.sh`); `build-spk.sh` packs them.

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
