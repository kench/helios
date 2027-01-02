# AGENTS.md

Helios is the on-device agent (Rust). [`README.md`](README.md) covers building, running and
releases, and [`docs/modules.md`](docs/modules.md) covers the modules.

The design is in Notion, under "Embedded Hardware Development Notes". Start with "Helios -
Project Status and Handoff", then read the High-Level Design and the LLD for your area:
- LLD 1: identity;
- LLD 2: messaging;
- LLD 3: net;
- LLD 4: stream;
- LLD 5: usb;
- LLD 8: barcode;
- LLD 14: ticket check-in (checkin);
- LLD 9: display;
- LLD 10: gps;
- LLD 19: OpenWrt (the GL.iNet Mudi 7).

## Layout

```
src/identity/     PKCS#11 token, rustls signer, PINs, bootstrap client, identity manager
src/credentials/  AWS credentials (AWS IoT credentials provider)
src/mqtt/         connection manager, envelopes, shadows
src/router/       commands; CommandTransport (custom topics, AWS IoT commands); the built-in
                  `helios` and `power` commands (power.rs: reboot and power-off)
src/clock/        clock checks
src/modules/      barcode, checkin, display, usb, stream, net, gps; the Module trait and the supervisor
src/provision/    `helios provision`
src/cli/          the CLI's subcommands, including the root helpers that systemd path units
                  start (`power-apply`, Wi-Fi, check-in log)
src/service.rs    wires it all together
contract/         submodule: helios-contract (API model, test vectors)
dist/             example config, systemd units, Debian scripts, nginx/nftables/iproute2 files;
                  synology/ is the Synology package, openwrt/ the OpenWrt one (GL.iNet Mudi 7)
vendor/           submodules for the Synology package (OpenSSL, FFmpeg, x264, SRT, nginx,
                  nginx-rtmp-module, SoftHSM2; the OpenWrt package uses OpenSSL and SoftHSM2),
                  built from source; skipped by checkouts (dist/synology/README.md)
tests/            integration tests; stream-e2e/ is the stream harness
```

## Before you push

Run the checks in the README's "Build and test" section locally, and get them passing first.
Keep PRs few, and batch related changes into one. Avoid fix-up pushes, since every push reruns
CI.

Stream module changes also need `tests/stream-e2e/` (`setup.sh`, then `external.sh` and
`helios.sh`; no root needed), with the result in the PR.

## Rules

- **Commits:** Conventional Commits for commits and PR titles, and squash merges.
- **`unsafe`:** denied. The approved exceptions are:
  - `adjtimex` (read-only) in `src/clock/kernel.rs`;
  - `AsyncFd::register_with_interest` in `src/modules/usb/uevent.rs` and `mounts.rs`;
  - the V4L2 enumerate ioctls in `src/modules/stream/v4l2.rs`.

  Anything else needs the owner's OK. Prefer safe crates such as `rustix`.
- **Code:** `unwrap_used` is denied. Document errors and panics on public items, and keep line
  coverage at 90% or more.
- **Secrets:** never log or print PINs or passphrases, and never pass them as process arguments.
- **Modules:** each is a Cargo feature, off by default. The release package's `FEATURES` are in
  `release.yml`. A module implements `Module` (`src/modules/mod.rs`).
- **Privileges:** Helios runs unprivileged. Anything that needs root goes through a narrow
  helper: Helios leaves a request file in its runtime directory, and a systemd path unit starts
  the root service (`dist/systemd/helios-power.*` and `helios-wifi.*`). The scanner gets the
  same units from helios-provisioning's `scanner/autorun.sh`.
- **Streams:** they run in the stream daemon. Helios's `stream` module is only a client
  (`client.rs`, protocol in `control.rs`), so anything that must survive a Helios restart goes
  in the daemon.
- **SBOM:** `sbom.cdx.json` (CycloneDX) lists Helios and every crate it depends on, for all
  features and targets, and the C projects in `vendor/` (in the Synology package). A PR that
  changes `Cargo.lock`, `Cargo.toml` (a version bump too) or a submodule in `vendor/`
  regenerates it with `.github/scripts/sbom.sh` (needs `cargo-cyclonedx` at the version in
  `sbom.yml`, `jq`, and the `vendor/` submodules checked out); the SBOM workflow fails
  otherwise. On Dependabot PRs the workflow commits it itself.
- **Never commit:** licensed fonts (Roobert TW Bold, loaded from the device at run time) or
  anything from INIT's vendor software.
- **Ask the owner first:** before pushing tags or changing repository settings. An OK for a
  release covers that one tag. Tag the release PR's merge commit on `origin/main` only after
  checking:
  - its version matches the tag;
  - CI passed on it;
  - the tag doesn't exist yet.

  Then push only that tag and watch the workflow. Never move a tag.
- **Scanner builds:** they go on its USB drive (`helios/bin/helios`). For a live test, also copy
  them to `/run/helios/bin` on the scanner.
