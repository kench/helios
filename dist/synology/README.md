# Helios for Synology NAS

A DSM 7.2 package (`.spk`) of the Helios agent for x86_64 Synology NAS (built for the DS220+ and
DS1621+), with the modules a NAS runs: `ptz` (PTZ cameras on the LAN), `web` (the console) and
`stream` (streams from cameras' RTMP, copied to SRT). It isn't signed by Synology; it runs as its
own unprivileged user (`helios`), which DSM 7 allows for packages from other publishers.

The Synology workflow (`.github/workflows/synology.yml`) builds it: Helios for x86_64 at glibc
2.36 (DSM 7.2's), and SoftHSM2, FFmpeg and nginx with its RTMP module from Debian 12, which has the
same glibc (`bundle.sh`); `build-spk.sh` packs them.

## Install

Package Center > Manual Install, and choose the `.spk`. DSM warns that the package isn't from
Synology. To upgrade, install a newer `.spk` the same way.

Helios doesn't start until the NAS is provisioned (below): starting it before says what's missing.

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

Not automated yet (helios-provisioning). A NAS is provisioned like a board: a token with the
device key in `/var/packages/helios/var/tokens`, its registration with the bootstrap service, and
`/var/packages/helios/etc/helios.toml` made from the template, with the Amazon root CAs beside it.
Run Helios's commands as the package user, with the package's SoftHSM config:

```sh
sudo -u helios env SOFTHSM2_CONF=/var/packages/helios/etc/softhsm2.conf \
    /var/packages/helios/target/bin/helios --config /var/packages/helios/etc/helios.toml ...
```

## Not on a NAS

- The boards' host modules (net, Wi-Fi, firewall, routes, power): DSM manages the NAS, and the
  package has no root. Reboot and power-off from the Control API don't apply.
- `helios-<name>.local`: DSM runs its own mDNS; open the console at the NAS's address.
- Hardware encoding: use profiles with `video = "copy"`.
- The console's files aren't bundled yet, so the console reports them missing.
