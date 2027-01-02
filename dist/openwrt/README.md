# Helios for OpenWrt

An OpenWrt 23.05 package (`.ipk`) of the Helios agent for the GL.iNet Mudi 7 (GL-E5800,
`aarch64_cortex-a53`), with one module: `net`, read-only (the router's network interfaces,
addresses and each uplink's public IPv4). The design is LLD 19. It's installed by hand; there's no
package feed.

**Status:** a Mudi 7 was provisioned with 0.31.0-2 on 2027-01-02. It connects, and reports its
interfaces and the public address over cellular. Not tested yet: two uplinks at once, and a
firmware upgrade.

## Build

The OpenWrt workflow (`.github/workflows/openwrt.yml`) builds it as the `helios-openwrt-ipk`
artifact. By hand, on x86_64 Linux:

```sh
git submodule update --init contract
git submodule update --init --depth 1 --checkout vendor/openssl vendor/SoftHSMv2
rustup target add aarch64-unknown-linux-musl
dist/openwrt/toolchain.sh /opt/openwrt
export OPENWRT_TOOLCHAIN=/opt/openwrt
dist/openwrt/build-helios.sh
dist/openwrt/build-softhsm.sh softhsm
dist/openwrt/build-ipk.sh 0.31.0-1 target/aarch64-unknown-linux-musl/release/helios softhsm ipk
```

- **Toolchain:** OpenWrt's own, pinned by SHA-256. `cargo zigbuild`, which the other packages use,
  always makes a static musl binary, and that can't load SoftHSM2.
- **SoftHSM2:** OpenWrt has no package for it, so it's built from `vendor/` with OpenSSL and
  libstdc++ linked in.
- `check-binary.sh` checks that both files are dynamic and need only musl and `libgcc_s`.

## Files on the router

| Path | What |
| --- | --- |
| `/usr/lib/helios/` | `helios`, `libsofthsm2.so`, `helios-run`, `helios-supervise` |
| `/etc/helios/` | `helios.toml` (made from `helios.toml.template`), `softhsm2.conf`, `amazon-root-cas.pem`, and `token/`, which holds the device's private key |
| `/run/helios/` | A tmpfs: the token's working copy |
| `/var/log/helios/helios.log` | The log, in RAM, rotated at 5 MB |
| `/lib/upgrade/keep.d/helios` | What a firmware upgrade keeps |

The service runs as the `helios` user. Its init script starts `helios-supervise` (shared with the
Synology package), which restarts Helios, except after exit status 78 (a wrong PIN or a
configuration error). Until `/etc/helios/helios.toml` exists, the service doesn't start.

## Look at the router first

This needs no identity. It only adds the package's files and the `helios` user, and enables the
service, which doesn't start without a config:

The router has no `sftp-server`, so copy the package with `scp -O` (the older protocol):

```sh
scp -O helios_*_aarch64_cortex-a53.ipk root@192.168.8.1:/tmp/
```

Then, on the router:

```sh
opkg install /tmp/helios_*.ipk
/usr/lib/helios/helios --version
/usr/lib/helios/helios net list
```

`net list` uses the default settings, not `helios.toml`'s, so it also lists the kernel's tunnel
devices and says `truncated`. Check that the modem's interface in use (such as `rmnet_data0`) has
the kind `cellular`, and that each uplink in use has an IPv4 default route in `default_routes`: the public address check goes by
that. `opkg remove helios` takes it off again, and leaves `/etc/helios` if it holds a token.

## Provision

helios-provisioning's `prepare-mudi.sh` does it from a Mac or a Linux computer, over SSH: the
router makes its own key, `helios.toml` is made from the package's template, and the device is
registered with the `router` role. That repository's `mudi/README.md` is the procedure.
