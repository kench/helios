# Helios modules

Each module is a Cargo feature, off by default, and is turned on in its `[modules.<name>]`
section of `helios.toml` (see [`dist/helios.toml`](../dist/helios.toml) for every setting). A
module runs under the supervisor, which restarts it with backoff. Its state is in the `helios`
shadow's `modules`.

| Module | Feature | Design | Where |
| --- | --- | --- | --- |
| [barcode](#barcode) | `module-barcode` | LLD 8 | scanner |
| [checkin](#checkin) | `module-checkin` (needs `module-barcode`, `module-display`) | LLD 14 | scanner |
| [display](#display) | `module-display` | LLD 9 | scanner |
| [usb](#usb) | `module-usb` | LLD 5 | all |
| [stream](#stream) | `module-stream` (needs `module-usb`) | LLD 4 | boards |
| [net](#net) | `module-net` | LLD 3 | boards |
| [gps](#gps) | `module-gps` | LLD 10 | boards |
| [ptz](#ptz) | `module-ptz` | helios-contract `Camera` | boards |
| [web](#web) | `module-web` | LLD 13 | boards |

## barcode

Scans from the scanner's barcode engine (a Code CR8200 behind an FTDI FT231X, `0403:6015`), read
only: Helios never writes to the engine and never touches the PIC32 lines that power it. Since
0.20.0.

- **Port:** `device = "auto"` finds the FT231X in sysfs (`usb_path` picks one if there are
  several), or names a path such as `/dev/ttyUSB0`. It's opened raw at `baud` (115200), 8N1, with
  exclusive access.
- **Scans:** the engine sends each code's text with nothing around it, so a scan ends after
  `frame_gap_ms` (50) of quiet, or at a `terminator` if one is set. Longer than `max_scan_bytes`
  is cut off (`truncated`). The same code again within `repeat_window_ms` (2000) is counted, not
  reported, and at most `max_scans_per_s` (10) are reported a second.
- **Event `barcode.scanned`:** `data` (the text, or base64 when it isn't UTF-8, with `encoding`),
  `length`, `truncated`, `sha256` and `at`. `report = "hash"` leaves out the text and
  `"none"` sends no event. Tickets and IDs can hold personal data. Scan text is never logged.
- **Shadow `barcode`:** the port (`engine.device`, `usb_path`, `present`), `error` (`NOT_FOUND`,
  `AMBIGUOUS`, `OPEN_FAILED`, `LOST`) and counters (`scans`, `repeats`, `dropped`, `truncated`,
  `last_scan_at`). Port changes go at once, counters at most once a minute.
- **Commands:** `barcode.status`.
- **Needs:** the `dialout` group.

## checkin

SOBA ticket check-in: each scan of a Bevy ticket (`<event>:<ticket>`, such as `1048:77047`) is
recorded in SOBA's DynamoDB table `BarcodeScans` and looked up in `BevyTickets`,
`TwitchAccountsBevyTickets` and `TwitchAccounts`, and the screen shows the result. Since 0.20.0.

- **Needs:** `[modules.barcode]` and `[modules.display]`, and AWS credentials for a role that may
  use those tables: the scanner's `helios-scanner-role-alias` (helios-cloud's `ScannerAccess`).
  DynamoDB is called directly, signed with SigV4, at `dynamodb.<region>.amazonaws.com`.
- **Events:** only tickets for `events` are checked in; `checkin.events` (`{"events": [1048]}`)
  replaces the list until Helios restarts.
- **Recording:** a conditional put keeps a ticket's first scan. A ticket SOBA's tables don't have
  is recorded too (it may be in Bevy already). Another event's ticket, or a code that isn't a
  Bevy ticket, isn't.
- **Screen** (`result`, for `display_s`): the Twitch display name (or the Bevy purchaser name),
  the ticket type, Twitch Partner or Affiliate, and Twitch Staff (`user_type = "staff"`). A
  rescan is a warning with the first scan's time. Also: ticket not found, another event, not a
  ticket, saved but not checked (offline), and check-in isn't set up (for example access denied).
- **Offline:** scans that can't reach DynamoDB wait in memory (`offline_queue`) and are written
  every 30 s, keeping their scan time. After a restart, the queue comes back from the scan log.
- **Scan log** (`csv_dir`, the USB drive's `checkins/`): one CSV per day and event
  (`2026-11-29-1048.csv`), one line per scan, synced to the drive at once: `scan_time`,
  `scan_time_unix`, `event_id`, `ticket_id`, `barcode`, `result`. No names or Twitch details.
  On the scanner only root can write the drive, so `csv_helper` names the socket of the root
  helper, `helios checkin-log serve --dir <csv_dir> --socket <path> --socket-gid <helios>`,
  which `autorun.sh` runs. It only appends six-field lines to `<date>-<event>.csv` files under
  its folder, syncing each one.
- **Privacy:** names and Twitch details are only shown, never logged, published or kept. The
  `checkin` shadow and the log have counts and ticket numbers only.
- **Commands:** `checkin.status`, `checkin.events`.

## display

Screens on the scanner's framebuffer, drawn from templates compiled into Helios: `status`,
`message`, `result` (outcome `accepted`, `rejected` or, for `display.show` only, `warning`),
`blank` and `test`.

- **Idle screen:** `status` shows the clock (in `time_zone`), the thing name, the MQTT
  connection and the device's address. `display.idle` sets a different one until Helios
  restarts; then `idle_template` applies again.
- **Commands:** `display.show` (`template`, `fields`, `duration_s`), `display.clear`,
  `display.idle` and `display.status`. `display.idle` (AWS IoT command `helios-display-idle-v1`)
  takes `{"idle": {"set": {"<template>": {fields}}}}` or `{"idle": {"configured": {}}}` and
  answers `{"status": ...}`; anything outside the model (helios-contract `model/device.smithy`)
  is `INVALID_MESSAGE` and changes nothing.
- **Shadow:** reported-only.
- **Fonts:** Noto Sans (`assets/fonts`, SIL Open Font License). `bold_font` can name a font file
  on the device for bold text, for licensed fonts that mustn't be compiled in.
- **Behaviour:** it redraws only the rows that change, and shows "Helios stopped" on shutdown.
- **Needs:** the `video` group, and the kernel's console detached from the framebuffer.

## usb

USB devices arriving and leaving, from the kernel's uevents and sysfs.

- **Events:** `usb.attached`, `usb.changed` and `usb.detached` on `helios/<thing>/evt/usb`.
  Devices already present at start appear only in the shadow.
- **Shadow and command:** the `usb` shadow, and `usb.status`.
- **Settings:** `settle_ms` (quiet time before a device is announced), `hubs`, `ignore`, and
  `max_events_per_port` (for flapping ports).

## stream

Video streams through an encoder to SRT listeners, either directly or bonded over several
uplinks by `srtla_send`.

**Sources**
- **USB cameras,** from the usb module.
- **RTMP cameras** such as the Osmo Pocket 3, through nginx's RTMP module in
  `helios-rtmp.service` (keys `ingest`, `ingest-1`, …). The daemon answers nginx's publish hook
  and reads its statistics page, so after a restart it picks up cameras already publishing.
- **A generated test pattern.**

**Encoders** (a profile's `encoder`)
- **`ffmpeg`** (the default): a fixed bitrate. With a Rockchip encoder, MPP decodes RTMP input
  and RGA scales it.
- **`belacoder` or `ceracoder`** (GStreamer): these send over SRT themselves. With
  `bitrate_mode = "adaptive"`, the bitrate follows the link between `min_bitrate_kbps` and the
  stream's bitrate. A new bitrate arrives by SIGHUP, without a restart.
- **The ceiling for RTMP cameras:** the camera's own video bitrate times
  `source_ceiling_percent` (100% by default), so the encoder never sends more than the source
  carries.

**The daemon**
- Streams run in `helios stream-daemon` (`helios-stream.service`, user `helios-stream`), so they
  keep going while Helios restarts or upgrades.
- Helios's `stream` module is a client over `/run/helios-stream/control.sock` (JSON-RPC lines).
  The connection that says `hello` last is the client. Any other connection may only ask for a
  `report`, which leaves Helios connected.
- **Locally:** `helios stream inputs` and `helios stream profiles` print the shadow's `inputs` and
  `profiles` (below) as the daemon last reported them, as root or the `helios` user. They don't
  connect while an upgrade's restart is pending, since the old daemon would take the connection
  for Helios's.
- The daemon saves each stream's overrides (live or stopped, a bitrate, and what
  `stream.update` set) in `/var/lib/helios-stream/overrides.json`, and applies them at startup
  with `stream.update`'s checks; overrides `helios.toml` no longer allows are dropped and logged.
  It saves only what commands set, never effective values. After an upgrade, it restarts itself
  only once no stream is live.

**Commands and events**
- Commands: `stream.start`, `stream.stop` (each takes only `stream_id`), `stream.update` and
  `stream.status`. From the cloud
  they are AWS IoT commands (`helios-stream-start-v1`, `-stop-v1`, `-update-v1`; helios-contract
  `model/device.smithy`). `start`, `stop` and `update` answer `{"status": ...}` with the stream as
  it is after the command.
- `stream.update` changes any of source, profile, destination, bitrate, source ceiling and
  recording at once. Each is `{"set": value}` or `{"configured": {}}` (back to `helios.toml`'s);
  a `null` is never a setting. Every setting is checked first (against the new profile, if one is
  given); if any is refused, nothing changes and the answer lists every refusal in `refused`. A
  new source, profile or destination restarts a running stream once.
- A destination from the cloud is sealed to the device's key (AAD `stream.destination
  <stream_id>`). Helios's `stream` module opens it and passes the URL to the daemon; it refuses
  a plain URL from the cloud. A destination keeps the output's latency and the stream's
  `streamid` unless the URL gives them. It runs as output `stream:<id>`, and an `srtla://`
  destination gets its own sender over the output's uplinks (or `srtla_uplinks`).
- Writes are commands only, and the `stream` shadow is reported-only (Notion: *Helios - State
  Management: Tenets and Practices*). No module reads desired state, and Helios doesn't subscribe
  to shadow deltas. A stream's overrides are kept in `overrides.json` in the state directory.
  0.17.0 and 0.18.0 also converted 0.16.0's `desired.json`; later releases don't, so upgrade
  through one of them first.
- Events: `stream.connected`, `stream.live`, `stream.disconnected` and `stream.metrics`.
- **Metrics** (LLD 15; `metrics`, on by default, and `metrics_interval_s`, 5 to 60, default
  10). While a stream is live the daemon samples it every second and sends one
  `stream.metrics` window per interval: the minimum, average and maximum of the encoder's
  figures (ffmpeg's progress; belacoder and ceracoder report only their kind), the RTMP source's
  bitrate, and for an `srtla` output srtla_send's figures per link, with the link's interface
  counters (`tx_bytes`, `tx_dropped` from `/sys/class/net`, as the change in the window; a
  counter that goes backwards is sent as `reset`), Wi-Fi signal and shaping rate. Links are named
  by interface, never by address, at most 6 (the least connected left out first) and the message
  stays under 5 KB. A session ID (ULID) runs from going live to stopping, through encoder
  restarts; windows are numbered from 0 and the last is `final`. Offline, at most 60 windows wait
  in Helios's queue (and the daemon's buffer), oldest dropped first, so other events aren't
  pushed out. The shape is helios-contract's `StreamMetricsEvent`. `stream.stats` and
  `stats_interval_s` are gone (a `helios.toml` that still sets `stats_interval_s` loads, with a
  warning).
- ffmpeg's arguments come only from the local profiles.

**The `stream` shadow** reports each stream and each bonded output, with per-link statistics. It
also lists what the Control API can offer:
- `profiles`;
- `inputs`: the USB cameras (with their capture formats), USB audio devices, the RTMP keys (with
  each publisher's codec, size and bitrate) and the test pattern.

Keys that disappear are set to `null`. If a report would come near AWS IoT's 8 KB limit, the
cameras' formats are left out.

Each stream's `overrides` shows what `stream.update` set (`null`: `helios.toml`'s), and
`bitrate_override_kbps` its bitrate override.

**Recordings** (LLD 4, section 16). A stream with `record = true` (or `record` set by
`stream.update`) is recorded as sent, with no second encode: ffmpeg's `tee` muxer, or a `tee` into
`splitmuxsink` behind a leaky queue for belacoder and ceracoder. Segments are MPEG-TS,
`segment_s` long (10 minutes by default), at `<dir>/<stream>/<UTC start>-<n>.ts`, each starting
on a keyframe. A recording that fails never stops the stream. Switching `record` restarts the
encoder (a few seconds' gap).
- Only when `dir` is a mounted filesystem (`require_mountpoint`), so a missing SSD can't fill
  the SD card.
- Every minute, above `max_usage_percent` the oldest closed segments (any stream) are deleted.
- The shadow shows each stream's `recording` (`off`, `idle`, `recording`, `unavailable`,
  `disk_full`, `error`; its files, newest segment and start) and a top-level `recording` (mounted,
  total and free bytes, segments, oldest).
- Retrieval is over SSH for now: `scp` from `dir` (files are `0644`; the folder is group
  `helios`). To join segments into one MP4 without re-encoding: list them in order
  (`file '<path>'` lines) and run `ffmpeg -f concat -safe 0 -i list.txt -c copy -tag:v hvc1
  out.mp4`. Each encoder run (a start, restart or `record` switch) gets a new name prefix and
  starts its timestamps again; the concat demuxer joins runs end to end.

**Uplinks.** An output's `uplinks` (and `srtla_uplinks`) take three kinds of entry:

| Entry | Matches |
| --- | --- |
| `net:ethernet`, `net:wifi` | the board's own ports of that kind (PCIe or platform, not USB), whatever they're called |
| `usb:ethernet`, `usb:cellular`, `usb:wifi` | USB network devices in that category, from the usb module |
| an interface name, such as `enP4p65s0` | that interface |

They're resolved again on every reconcile, so a port that gets a cable or a USB modem that's
plugged in joins the bond once it has an address, and leaves when it loses it. Bridges, tunnels,
WireGuard and `veth` have no device, so `net:*` never matches them. `srtla_uplinks` defaults to
all five kinds.

**Bonding and standby.** By default, every uplink with a source route bonds. With
`srtla_standby = true` (LLD 3, 3.5.1), only one of the uplinks that share a public address
bonds, chosen by kind (Ethernet, then cellular, then Wi-Fi), then metric, then name. The others
wait in the output's `standby`. Either way, a working link stays bonded until its replacement
has registered.

Standby is off because a link joining from standby waits out srtla_send's 5 s startup grace,
which is longer than SRT's peer timeout. Losing the bonded uplink outright then drops the stream
for a few seconds. With every uplink bonded, nothing drops when a cable is pulled, at the same
bitrate (measured on the Orange Pi, 2026-11-24).

**End-to-end tests:** `tests/stream-e2e/` runs without root.
1. `setup.sh` builds pinned nginx-rtmp, `srtla_send`, `srtla_rec` and irl-srt-server.
2. `external.sh` checks those pieces together.
3. `helios.sh` runs the daemon with the real ffmpeg through `srtla_rec`. It stops Helios
   mid-stream, drops and restores an uplink, takes RTMP cameras through to the player, and
   restarts the daemon while cameras are publishing.

## net

The network interfaces, read-only over rtnetlink. Needs no extra permissions and no `unsafe`.

**The `net` shadow**, keyed by interface name, has for each one:

| What | Fields |
| --- | --- |
| Identity | `kind` (`ethernet`, `wifi`, `cellular`, `virtual`, `other`), `mac`, `permanent_mac`, `driver`, `usb_port` |
| Link | `oper_state`, `carrier`, `admin_up`, `mtu`, `speed_mbps`, `since` |
| Addresses | `ipv4` (`a.b.c.d/n`), `ipv6` (address, prefix, scope, flags), `default_routes` |
| Routing | `source_route`: `{table, rule}` when `helios-routes` gives the interface its own table; `rule` is true once each address has its `from` rule |
| Public address | `public_ipv4`: `{address, checked_at}`, from the bootstrap API's egress echo, for each interface with `rule: true`, or with `public_address_via = "interface"`, each with an IPv4 default route (`public_address_check`) |
| Wi-Fi | `wifi`, the network it's joined to (`null` for an access point): `ssid`, `bssid`, `frequency_mhz`, `signal_dbm` (in 5 dB steps), from nl80211 |
| Shaping | `shaping`, on each interface a rule matches: `rate_kbps` (the rate applied now), `state` (`applied`, `foreign_qdisc`, `failed` with `error`), `queue` (`cake`, `htb`), `control` and `stream`'s `sent_bytes`, `backlog_bytes`, `drops`, and for an automatic rule `auto`: `start_kbps`, `min_kbps`, `max_kbps`, `phase` (`fast_start`, `tracking`), `signal` (`srtla`, `none`), `delay_ms`, `baseline_ms` |

- **Public address checks:** at start, when the uplink's address or route changes, and about
  every 15 minutes. After a failure, the last address stays, with `error` and `failed_at`.
  Public addresses go only to the shadow, never to the log. A check leaves through its uplink by
  the source routes `helios-routes` sets up. Where something else does the routing (OpenWrt),
  `public_address_via = "interface"` binds it to the interface instead (Linux 5.7 or later).
- **Modems:** `cellular` by driver or `DEVTYPE`, or for one built into the SoC (Qualcomm), by its
  link kind, `rmnet`.
- **Changes:** reported after 1 s of quiet (5 s at most), with a `net.changed` event.
- **Limits:** loopback and `exclude` (default `veth*`) are left out. At most 16 interfaces and 8
  addresses per family are reported; beyond that the report is `truncated`.
- **Locally:** `helios net list` prints the same snapshot. `tests/net.rs` checks it in a user
  network namespace.

### Wi-Fi networks (LLD 3, 10)

- **Commands:** `net.wifi.set` (`ssid`, `passphrase` or none for an open network, `hidden`),
  `net.wifi.remove` and `net.wifi.list`. The Control API's `SetWifiNetwork` and
  `DeleteWifiNetwork` send the first two.
- **Locally:** `helios wifi add|remove|list`. The passphrase is prompted for or read with
  `--passphrase-file`.
- **Storage:** `/var/lib/helios/wifi/networks.json` (0600), at most 16 networks.
- **Applying:** `helios-wifi.path` starts `helios-wifi.service` (root), which writes netplan or
  NetworkManager keyfiles and records the result. The net shadow's `wifi` shows the networks
  (never passphrases) and that result.
- **Sealed passphrases:** from the Control API, the passphrase arrives sealed to the device,
  because AWS keeps command executions. The sealing is HPKE (RFC 9180): DHKEM(P-256,
  HKDF-SHA256), AES-128-GCM, with `info` set to `helios secret v1 <thing>` and the AAD to
  `wifi.passphrase <ssid>`. The ECDH runs in the token with a non-extractable `helios-secrets`
  key, whose public half is in the `helios` shadow's `secrets_key`. A value Helios can't open
  fails with `SECRET_UNREADABLE`.

Passphrases are never logged or reported.

### Uplink shaping (LLD 3, 11)

A full uplink queues in the modem or router, where everything waits behind the stream, so
commands time out. Shaping each uplink a little below its real upload rate keeps the queue on
the board, where Helios's own traffic goes first.

- **Rules:** in order, the first matching an interface applies: `[[modules.net.shaping]]` in
  `helios.toml` (`match`, `rate_kbps`), or the Control API's (`PutUplinkShaping`, as
  `net.shaping.set`), saved in `/var/lib/helios/net/shaping.json` until `ResetUplinkShaping`.
  The shadow's top-level `shaping` is `{rules, source, delay_threshold_ms,
  delay_threshold_source}` (`config` or `control`).
- **Automatic rules** (`auto = true`; LLD 3, 11.11): `helios-routes.service` sets the rate once a
  second from the delay the uplink adds under load: srtla_send's round trip above its minimum,
  less the wait in Helios's own queue (CAKE's stream tins; 5 ms assumed for HTB). The stream
  daemon writes each link's figures, by interface, to `/run/helios-stream/uplinks.json`.
  - **Cut:** the delay above `shaping_delay_ms` (default 30; the Control API's
    `delayThresholdMs` wins) two updates in a row, and not falling, cuts the rate to 90% of the
    link's estimated rate: what was sent over one plus the delay's growth a second. Then 2 s
    with no raise.
  - **Raise:** low delay with the link busy (75% of the rate) or Helios's queue dropping
    doubles the rate each second until the first cut (fast start), then adds 5% a second.
    Below the start rate, low delay alone adds 5% a second, up to the start: srtla_send moves
    the stream off a link that's been cut, so it might never look busy again.
  - **Idle:** 30 s under 50% drifts it back to the start rate, and fast start begins again.
  - **Start:** `rate_kbps`, or (`start_from_stream`, or no rate) the rate at which the encoder
    cap leaves the streams bonding the uplink their full bitrate: their bitrate and audio
    (`stream_kbps` in `uplinks.json`) over 85%, 3092 kbit/s for 2500 with AAC. Within
    `min_kbps` and `max_kbps` (defaults 500 and 100,000).
  - **No signal:** no srtla link on the uplink for 10 s holds the start rate.
  - The rate changes in place (CAKE's rate, or HTB's classes), with no packets lost, and the
    status in `/run/helios-routes/shaping.json` has each uplink's applied rate.
  - **The encoder follows:** a stream whose bonded uplinks are all shaped has its video capped at
    85% of their rates, less its audio's 128 kbit/s (none for `audio = "none"`), and at least
    100 kbit/s (the stream daemon reads `shaping_status`, by default that status file), and
    reports `bitrate_cap_kbps` with `bitrate_cap_reason = "shaping"`. The cap only lowers the
    stream's own bitrate. belacoder and ceracoder take a move of 5% or more on SIGHUP, at most
    once a second. ffmpeg restarts for it, so it moves down after 10 s at least 15% below, and
    back up after 60 s, a quarter at a time and at most once a minute.
- **Queues:** `helios-routes.service` puts CAKE (`diffserv4`, the tin chosen by the firewall
  mark) on each matching uplink, or HTB with fq_codel where the kernel has no CAKE, as root
  qdisc `4845:`. A root qdisc someone else added is left alone (`foreign_qdisc`). It checks the
  saved rules every 5 s and takes its queues off when it stops.
- **Classes:** `dist/nftables/helios.nft` marks everything the `helios` user sends with 4 (the
  low byte); the streams, as `helios-stream`, are unmarked. Only what leaves is shaped.
- **Locally:** `helios net routes --once` prints each matched uplink's state. `tests/net.rs`
  checks both queues against a real kernel in CI (as root, in a network namespace).

## gps

The position, from gpsd.

- **The `gps` shadow** has the full fix. It's updated at once when the fix is gained or lost,
  every 25 m (at most every 10 s) while moving, and once an hour while still.
- **Fix quality (LLD 18):** each fix is `good` or `poor` (`fix.quality`). A `good` fix has at
  least `min_strong_satellites` (4) satellites at `min_signal_dbhz` (25 dB-Hz) or more, at least
  half of its satellites that strong, and HDOP at most `max_hdop` (2). A receiver that doesn't
  report signals or HDOP gives `poor` fixes.
- **What counts as moving:** a `good` fix, more than 25 m and more than twice the fixes' error
  estimates from the last report, on a track that's straight over the last minute: at least
  25 m from where it was a minute ago, and at least half the way it travelled. A fix that wanders
  back and forth behind a window (multipath) stays on the hourly schedule, and a real move is
  reported about a minute after it starts.
- **`device`:** names a receiver for gpsd to open through its control socket, at start and
  whenever gpsd loses it. Use it for USB serial bridges that gpsd's hotplug rules don't know.
- **Network position (`[modules.gps.network]`, LLD 18):** off by default. When on, while there's no
  `good` fix and MQTT is connected, at most every 15 minutes, the module sends the Wi-Fi access
  points NetworkManager has seen (`nmcli … --rescan no`) and, with `bluetooth = true`, the
  Bluetooth devices it hears (`bluetoothctl`), as `gps.network_scan` for the cloud to look up.
  Only fixed addresses are sent (no locally administered Wi-Fi address, no random private
  Bluetooth address, none of the device's own), never a network's name, no `_nomap` network, at
  most 20 of each, strongest first. Nothing logs an address.
- **Needs:** gpsd running. The package's `gpsd.socket` drop-in opens its control socket to Helios.
  The network position needs NetworkManager and, for Bluetooth, BlueZ; both let any user read
  what they need.

## ptz

PTZ cameras on the board's LAN that take VISCA over IP (BirdDog's X and P series, Sony and
others; UDP port 52381 by default): the Control API's cameras (`ListCameras`, `PutCamera`,
`DeleteCamera`, `RecallCameraPreset`, `SaveCameraPreset`, `HomeCamera`).

- **Cameras:** at most 16, kept in `/var/lib/helios/ptz/cameras.json` (0600; `store` names another
  absolute path, as the Synology package does) and reported in the
  `ptz` shadow as `cameras`, by ID: `{name?, address, port}`. `ptz.camera.set` adds or replaces
  one without contacting it; `ptz.camera.remove` removes one.
- **Local only:** a camera's address must be private or link-local IPv4, or unique local IPv6
  (`fc00::/7`), or it's refused (`not_local`), so the board never sends camera commands beyond
  its LAN. IPv6 link-local needs a zone, which the contract doesn't take.
- **Moves:** `ptz.preset.recall` and `ptz.home` answer once the camera has acknowledged the
  command (the move itself takes seconds more); `ptz.preset.save` answers once the camera has
  saved it. Each command goes from a socket of its own, connected to the camera, and is sent once
  more after 500 ms with no reply. No reply in 2 s (6 s for a save) is `no_answer`; a VISCA error
  is `camera_error`. A refusal changes nothing.
- **Not yet:** continuous pan, tilt and zoom. The on-device console lists the cameras
  (`GET .../cameras`) but doesn't add, remove or move them yet.

## web

The Helios console served by the board, for phones and laptops on the same network with no
internet (LLD 13). It serves the helios-console package's files and a local Control API: the
cloud's `/v1/control/...` paths and JSON, for this one device. Since 0.19.0, in the boards'
package (`--features module-web`).

- **Sign-in:** the device password (`[modules.web] password_hash`, an Argon2id hash from
  `helios web hash-password`; one per board, made at provisioning). Sessions are in memory (12
  hours idle, 7 days at most); wrong passwords slow that address down (1 s doubling to a
  minute). Writes need the console's `X-Helios-Request: 1` header from the same origin.
- **Reads** come from the modules' latest reports (`ShadowHandle::latest`), mapped as the cloud
  maps the shadows; helios-contract's report vectors check both.
- **Changes** are the cloud's commands, through the router (`RouterHandle::dispatch`), so the
  modules check and apply them the same way. They're marked `local`: only a local command may
  carry a destination in plain text (offline there may be no key to seal it to).
- **Where:** plain HTTP on port 8080 (`listen`); Helios's firewall lets only private and
  link-local addresses reach it. The board's hostname is `helios-<name>`, so it's
  `http://helios-<name>.local:8080/`; provisioning installs the Avahi service file
  (`/usr/share/helios/avahi/helios-console.service`) for DNS-SD browsers.
- **Audit:** every sign-in and change is logged (target `helios::audit`), never a body.
- **Shadow `web`:** its name, address, and whether the console's files are installed.

## Built-in commands

Not modules: Helios always answers these, on every device.

- **`helios.ping`:** the Helios version, the uptime and the MQTT session number.
- **`power.reboot` and `power.poweroff`** (AWS IoT commands `helios-power-reboot-v1` and
  `helios-power-poweroff-v1`; the Control API's `RebootDevice` and `PowerOffDevice`):
  `{"force": bool}`. Without `force`, they refuse (`accepted: false`, with `live_streams`) while
  any stream in the `stream` shadow is wanted live or running. Otherwise Helios answers at once
  (`accepted`, `action`, `at`) and leaves a request in `/run/helios/power/request`; root's
  `helios-power.path` starts `helios-power.service`, whose `helios power-apply` removes it,
  checks it's from this boot and fresh, waits until `at` (5 s), syncs and runs `systemctl reboot`
  or `systemctl poweroff`. A command while one is on its way gets that one's answer. Without
  `helios-power.path` nothing happens, and after a minute Helios takes power commands again.
