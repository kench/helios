//! The network position's scan (LLD 18, section 5.1): while the device has no `good` GPS fix,
//! every [`NetworkSettings::interval_s`] (15 minutes by default, never more often), the gps
//! module lists the Wi-Fi access points NetworkManager has seen and, if asked, scans for
//! Bluetooth devices, and sends what's left after filtering as the `gps.network_scan` event
//! (helios-contract v0.23.0). The cloud looks it up with BeaconDB.
//!
//! Only fixed addresses are sent: no network whose name ends in `_nomap` (the opt-out
//! convention), no locally administered Wi-Fi address (hotspots, extra networks), no random
//! private Bluetooth address (phones, watches), none of the device's own interfaces, and never a
//! network's name. At most the 20 strongest of each, strongest first.
//!
//! **A scan locates the device as precisely as a fix**: nothing here logs an address.
//!
//! Wi-Fi comes from `nmcli … dev wifi list --rescan no`: NetworkManager's own recent results,
//! which any user may read (a rescan needs a privilege Helios doesn't have). Bluetooth comes from
//! `bluetoothctl --timeout <s> scan on`, then `bluetoothctl info` for each device heard, for its
//! address type. BlueZ's D-Bus policy lets any user do that, and NetworkManager lets any user read
//! its results but not ask for a rescan from a service (checked on the Raspberry Pi 5,
//! 2027-01-01: BlueZ 5.82, NetworkManager 1.52.1).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The event's type, on `helios/<thing>/evt/gps`.
pub(crate) const EVENT: &str = "gps.network_scan";
/// The most entries of each kind in one scan.
pub(crate) const MAX_ENTRIES: usize = 20;
/// How long after the module starts the first scan waits: time for the GPS to get a fix.
pub(crate) const FIRST_SCAN: Duration = Duration::from_secs(60);
/// The most Bluetooth devices looked up with `bluetoothctl info` in one scan.
pub(crate) const MAX_BLUETOOTH_LOOKUPS: usize = 40;
/// How long `nmcli` and each `bluetoothctl info` may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// The shortest interval: the contract's "at most every 15 minutes".
const MIN_INTERVAL_S: u64 = 900;

/// `[modules.gps.network]`: off unless provisioning turns it on (owner, 2027-01-01: the
/// Raspberry Pi and Orange Pi devices, with Bluetooth).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkSettings {
    pub(crate) enabled: bool,
    /// Also scan for Bluetooth devices.
    pub(crate) bluetooth: bool,
    /// Seconds between scans while there's no `good` fix: 900 (15 minutes) or more.
    pub(crate) interval_s: u64,
    /// How long a Bluetooth scan listens, seconds.
    pub(crate) bluetooth_scan_s: u64,
    nmcli: PathBuf,
    bluetoothctl: PathBuf,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bluetooth: false,
            interval_s: MIN_INTERVAL_S,
            bluetooth_scan_s: 20,
            nmcli: "/usr/bin/nmcli".into(),
            bluetoothctl: "/usr/bin/bluetoothctl".into(),
        }
    }
}

impl NetworkSettings {
    pub(crate) fn check(&self) -> Result<(), String> {
        if !(MIN_INTERVAL_S..=86_400).contains(&self.interval_s) {
            return Err(format!(
                "modules.gps.network.interval_s must be from {MIN_INTERVAL_S} to 86400"
            ));
        }
        if !(5..=60).contains(&self.bluetooth_scan_s) {
            return Err("modules.gps.network.bluetooth_scan_s must be from 5 to 60".into());
        }
        if !self.nmcli.is_absolute() || !self.bluetoothctl.is_absolute() {
            return Err("modules.gps.network.nmcli and bluetoothctl must be absolute paths".into());
        }
        Ok(())
    }

    pub(crate) fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_s)
    }
}

/// The `gps.network_scan` payload (helios-contract's `NetworkScanEvent`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkScanEvent {
    pub(crate) scanned_at: String,
    pub(crate) wifi: Vec<WifiAccessPoint>,
    pub(crate) bluetooth: Vec<BluetoothBeacon>,
}

/// One access point, as sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WifiAccessPoint {
    pub(crate) bssid: String,
    pub(crate) signal_dbm: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) frequency_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) channel: Option<u32>,
}

/// One Bluetooth device, as sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BluetoothBeacon {
    pub(crate) address: String,
    pub(crate) signal_dbm: i32,
}

/// An access point as `nmcli` lists it, before filtering.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct HeardAccessPoint {
    pub(crate) bssid: String,
    pub(crate) signal_dbm: i32,
    pub(crate) frequency_mhz: Option<u32>,
    pub(crate) channel: Option<u32>,
    pub(crate) ssid: String,
}

/// A Bluetooth address's type, from `bluetoothctl info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressType {
    Public,
    Random,
}

/// Whether `address` is a lowercase or uppercase colon-separated MAC address.
fn is_mac(address: &str) -> bool {
    let parts: Vec<&str> = address.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

fn first_byte(address: &str) -> u8 {
    u8::from_str_radix(&address[..2], 16).unwrap_or(0)
}

/// Splits one line of `nmcli -t -e yes` output on its unescaped colons, unescaping `\:` and `\\`.
fn terse_fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    fields.last_mut().expect("one field").push(next);
                }
            }
            ':' => fields.push(String::new()),
            other => fields.last_mut().expect("one field").push(other),
        }
    }
    fields
}

/// The access points in `nmcli -t -e yes -f BSSID,SIGNAL,FREQ,CHAN,SSID dev wifi list` output.
/// nmcli gives signal as a percentage; NetworkManager makes it from dBm as 2 × (dBm + 100), so
/// it's turned back the same way. Lines it can't read are skipped.
pub(crate) fn parse_nmcli(text: &str) -> Vec<HeardAccessPoint> {
    text.lines()
        .filter_map(|line| {
            let mut fields = terse_fields(line.trim_end_matches('\r'));
            if fields.len() < 5 {
                return None;
            }
            // The SSID is last and may itself hold colons (escaped, so already joined).
            let ssid = fields.split_off(4).join(":");
            let bssid = fields[0].to_ascii_lowercase();
            if !is_mac(&bssid) {
                return None;
            }
            let percent: i32 = fields[1].trim().parse().ok()?;
            let frequency_mhz = fields[2]
                .split_whitespace()
                .next()
                .and_then(|f| f.parse().ok());
            let channel = fields[3].trim().parse().ok();
            Some(HeardAccessPoint {
                bssid,
                signal_dbm: (percent.clamp(0, 100) / 2 - 100).clamp(-127, 0),
                frequency_mhz,
                channel,
                ssid,
            })
        })
        .collect()
}

/// Removes terminal colour codes and carriage returns from `bluetoothctl`'s output.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ ... final byte in @..~
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
        } else if c != '\r' && c != '\u{1}' && c != '\u{2}' {
            out.push(c);
        }
    }
    out
}

/// The strongest signal heard from each device in `bluetoothctl … scan on` output: its `RSSI:`
/// lines, as `RSSI: -70` or `RSSI: 0xffffffba (-70)`. Devices with no RSSI line aren't here.
pub(crate) fn parse_bluetooth_scan(text: &str) -> BTreeMap<String, i32> {
    let mut heard = BTreeMap::new();
    for line in plain(text).lines() {
        let Some(at) = line.find("Device ") else {
            continue;
        };
        let rest = &line[at + "Device ".len()..];
        let Some(address) = rest.get(..17).filter(|a| is_mac(a)) else {
            continue;
        };
        let Some(rssi_at) = rest.find("RSSI: ") else {
            continue;
        };
        let value = &rest[rssi_at + "RSSI: ".len()..];
        let number = match (value.find('('), value.find(')')) {
            (Some(open), Some(close)) if open < close => &value[open + 1..close],
            _ => value.split_whitespace().next().unwrap_or_default(),
        };
        if let Ok(rssi) = number.trim().parse::<i32>() {
            let rssi = rssi.clamp(-127, 0);
            heard
                .entry(address.to_ascii_lowercase())
                .and_modify(|best: &mut i32| *best = (*best).max(rssi))
                .or_insert(rssi);
        }
    }
    heard
}

/// The address type in `bluetoothctl info <address>` output: `Device <address> (public)`.
pub(crate) fn parse_address_type(text: &str) -> Option<AddressType> {
    let text = plain(text);
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("Device "))?;
    if line.contains("(public)") {
        Some(AddressType::Public)
    } else if line.contains("(random)") {
        Some(AddressType::Random)
    } else {
        None
    }
}

/// Keeps the 20 strongest of `entries`, each address once (its strongest), strongest first.
fn strongest<T: Clone>(
    entries: impl IntoIterator<Item = T>,
    address: impl Fn(&T) -> &str,
    signal: impl Fn(&T) -> i32,
) -> Vec<T> {
    let mut best: BTreeMap<String, T> = BTreeMap::new();
    for entry in entries {
        let key = address(&entry).to_owned();
        match best.get(&key) {
            Some(kept) if signal(kept) >= signal(&entry) => {}
            _ => {
                best.insert(key, entry);
            }
        }
    }
    let mut kept: Vec<T> = best.into_values().collect();
    // Stable, so equal signals stay in address order.
    kept.sort_by_key(|entry| std::cmp::Reverse(signal(entry)));
    kept.truncate(MAX_ENTRIES);
    kept
}

/// What of `heard` may be sent: fixed addresses only, not `_nomap`, not the device's own.
pub(crate) fn wifi_entries(heard: &[HeardAccessPoint], own: &[String]) -> Vec<WifiAccessPoint> {
    let allowed = heard.iter().filter(|point| {
        !point.ssid.ends_with("_nomap")
            && first_byte(&point.bssid) & 0x02 == 0
            && !own.contains(&point.bssid)
    });
    strongest(
        allowed.map(|point| WifiAccessPoint {
            bssid: point.bssid.clone(),
            signal_dbm: point.signal_dbm,
            frequency_mhz: point.frequency_mhz.filter(|f| (2400..=7125).contains(f)),
            channel: point.channel.filter(|c| (1..=233).contains(c)),
        }),
        |point| point.bssid.as_str(),
        |point| point.signal_dbm,
    )
}

/// What of `heard` (address, signal, type) may be sent: public addresses, and random static ones
/// (their two top bits set); never a random private address, or one whose type isn't known.
pub(crate) fn bluetooth_entries(
    heard: &[(String, i32, Option<AddressType>)],
    own: &[String],
) -> Vec<BluetoothBeacon> {
    let allowed = heard.iter().filter(|(address, _, kind)| {
        let fixed = match kind {
            Some(AddressType::Public) => true,
            Some(AddressType::Random) => first_byte(address) & 0xc0 == 0xc0,
            None => false,
        };
        fixed && is_mac(address) && !own.contains(address)
    });
    strongest(
        allowed.map(|(address, signal, _)| BluetoothBeacon {
            address: address.to_ascii_lowercase(),
            signal_dbm: *signal,
        }),
        |beacon| beacon.address.as_str(),
        |beacon| beacon.signal_dbm,
    )
}

/// The device's own network interfaces' addresses, from `<sysfs>/class/net/*/address`.
pub(crate) fn own_addresses(sysfs: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(sysfs.join("class/net")) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path().join("address")).ok())
        .map(|address| address.trim().to_ascii_lowercase())
        .filter(|address| is_mac(address))
        .collect()
}

/// Runs a program and returns its standard output. Injectable, so tests don't run nmcli.
pub(crate) trait Commands: Send + Sync {
    /// `program` with `args`, for at most `timeout`.
    fn output<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>;
}

/// The real programs.
#[derive(Debug, Default)]
pub(crate) struct SystemCommands;

impl Commands for SystemCommands {
    fn output<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let child = tokio::process::Command::new(program)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .output();
            match tokio::time::timeout(timeout, child).await {
                Err(_) => Err(format!(
                    "{} took over {}s",
                    program.display(),
                    timeout.as_secs()
                )),
                Ok(Err(error)) => Err(format!("can't run {}: {error}", program.display())),
                // bluetoothctl's scan ends on its own timeout with a non-zero status: its output
                // is still what was heard.
                Ok(Ok(output)) => Ok(String::from_utf8_lossy(&output.stdout).into_owned()),
            }
        })
    }
}

/// One scan: Wi-Fi, then Bluetooth if `settings` asks for it. `None` when nothing is left to
/// send (or neither scan worked), so no event goes out.
pub(crate) async fn scan(
    settings: &NetworkSettings,
    commands: &dyn Commands,
    sysfs: &Path,
    now: std::time::SystemTime,
) -> Option<NetworkScanEvent> {
    let own = own_addresses(sysfs);
    let wifi_args: Vec<String> = [
        "-t",
        "-e",
        "yes",
        "-f",
        "BSSID,SIGNAL,FREQ,CHAN,SSID",
        "dev",
        "wifi",
        "list",
        "--rescan",
        "no",
    ]
    .map(String::from)
    .to_vec();
    let wifi = match commands
        .output(&settings.nmcli, &wifi_args, COMMAND_TIMEOUT)
        .await
    {
        Ok(text) => wifi_entries(&parse_nmcli(&text), &own),
        Err(error) => {
            tracing::warn!(%error, "can't list Wi-Fi access points for the network position");
            Vec::new()
        }
    };
    let bluetooth = if settings.bluetooth {
        bluetooth(settings, commands, &own).await
    } else {
        Vec::new()
    };
    if wifi.is_empty() && bluetooth.is_empty() {
        tracing::info!("network scan found nothing to send");
        return None;
    }
    Some(NetworkScanEvent {
        scanned_at: crate::mqtt::envelope::timestamp(now),
        wifi,
        bluetooth,
    })
}

async fn bluetooth(
    settings: &NetworkSettings,
    commands: &dyn Commands,
    own: &[String],
) -> Vec<BluetoothBeacon> {
    let listen = Duration::from_secs(settings.bluetooth_scan_s);
    let scan_args = vec![
        "--timeout".to_owned(),
        settings.bluetooth_scan_s.to_string(),
        "scan".to_owned(),
        "on".to_owned(),
    ];
    let heard = match commands
        .output(&settings.bluetoothctl, &scan_args, listen + COMMAND_TIMEOUT)
        .await
    {
        Ok(text) => parse_bluetooth_scan(&text),
        Err(error) => {
            tracing::warn!(%error, "can't scan for Bluetooth devices for the network position");
            return Vec::new();
        }
    };
    let mut strongest_first: Vec<(String, i32)> = heard.into_iter().collect();
    strongest_first.sort_by_key(|(_, signal)| std::cmp::Reverse(*signal));
    strongest_first.truncate(MAX_BLUETOOTH_LOOKUPS);
    let mut typed = Vec::with_capacity(strongest_first.len());
    for (address, signal) in strongest_first {
        let args = vec!["info".to_owned(), address.to_ascii_uppercase()];
        let kind = commands
            .output(&settings.bluetoothctl, &args, COMMAND_TIMEOUT)
            .await
            .ok()
            .and_then(|text| parse_address_type(&text));
        typed.push((address, signal, kind));
    }
    bluetooth_entries(&typed, own)
}

#[cfg(test)]
pub(crate) mod tests;
