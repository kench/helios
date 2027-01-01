use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

use super::*;

// Every address here is made up, from the documentation range (00:00:5e:00:53:xx, RFC 7042),
// or a locally administered one; never a real scan.

/// `nmcli -t -e yes -f BSSID,SIGNAL,FREQ,CHAN,SSID dev wifi list` output, made up.
const NMCLI: &str = "00\\:00\\:5E\\:00\\:53\\:01:75:2437 MHz:6:home\n\
00\\:00\\:5E\\:00\\:53\\:02:50:5180 MHz:36:office\\:5G\n\
02\\:00\\:5E\\:00\\:53\\:03:99:2412 MHz:1:phone hotspot\n\
00\\:00\\:5E\\:00\\:53\\:04:80:2462 MHz:11:cafe_nomap\n\
00\\:00\\:5E\\:00\\:53\\:05:40:5745 MHz:149:\n\
00\\:00\\:5E\\:00\\:53\\:01:60:2437 MHz:6:home\n\
garbage\n";

#[test]
fn reads_nmcli_and_turns_percent_into_dbm() {
    let heard = parse_nmcli(NMCLI);
    assert_eq!(heard.len(), 6, "{heard:?}");
    assert_eq!(
        heard[0],
        HeardAccessPoint {
            bssid: "00:00:5e:00:53:01".into(),
            signal_dbm: -63,
            frequency_mhz: Some(2437),
            channel: Some(6),
            ssid: "home".into(),
        }
    );
    assert_eq!(
        heard[1].ssid, "office:5G",
        "escaped colons stay in the name"
    );
    assert_eq!(heard[1].signal_dbm, -75);
    assert_eq!(heard[4].ssid, "", "a hidden network");
}

#[test]
fn sends_only_fixed_addresses_strongest_first_without_names() {
    let own = vec!["00:00:5e:00:53:05".to_owned()];
    let wifi = wifi_entries(&parse_nmcli(NMCLI), &own);
    assert_eq!(
        wifi,
        vec![
            WifiAccessPoint {
                bssid: "00:00:5e:00:53:01".into(),
                signal_dbm: -63,
                frequency_mhz: Some(2437),
                channel: Some(6),
            },
            WifiAccessPoint {
                bssid: "00:00:5e:00:53:02".into(),
                signal_dbm: -75,
                frequency_mhz: Some(5180),
                channel: Some(36),
            },
        ],
        "no hotspot, no _nomap, not the device's own, each once at its strongest"
    );
    let json = serde_json::to_string(&wifi).unwrap();
    assert!(
        !json.contains("home") && !json.contains("\"ssid\""),
        "{json}"
    );
}

#[test]
fn keeps_the_twenty_strongest() {
    let heard: Vec<HeardAccessPoint> = (0..30)
        .map(|i| HeardAccessPoint {
            bssid: format!("00:00:5e:00:54:{i:02x}"),
            signal_dbm: -40 - i,
            frequency_mhz: Some(9999),
            channel: Some(0),
            ssid: String::new(),
        })
        .collect();
    let wifi = wifi_entries(&heard, &[]);
    assert_eq!(wifi.len(), MAX_ENTRIES);
    assert_eq!(wifi[0].signal_dbm, -40);
    assert_eq!(wifi[19].signal_dbm, -59);
    assert_eq!(
        (wifi[0].frequency_mhz, wifi[0].channel),
        (None, None),
        "out of range: left out"
    );
}

/// `bluetoothctl --timeout 20 scan on` output, made up, with its colour codes.
const SCAN: &str = "Discovery started\r\n\
\u{1b}[0;92m[CHG]\u{1b}[0m Controller 2C:CF:67:00:00:01 Discovering: yes\r\n\
\u{1b}[0;92m[NEW]\u{1b}[0m Device 00:00:5E:00:53:A1 Kitchen speaker\r\n\
\u{1b}[0;93m[CHG]\u{1b}[0m Device 00:00:5E:00:53:A1 RSSI: 0xffffffc4 (-60)\r\n\
\u{1b}[0;93m[CHG]\u{1b}[0m Device 00:00:5E:00:53:A1 RSSI: -55\r\n\
\u{1b}[0;93m[CHG]\u{1b}[0m Device C0:00:5E:00:53:A2 RSSI: -75\r\n\
\u{1b}[0;93m[CHG]\u{1b}[0m Device 4A:00:5E:00:53:A3 RSSI: -50\r\n\
\u{1b}[0;93m[CHG]\u{1b}[0m Device 00:00:5E:00:53:A4 ManufacturerData.Key: 0x004c\r\n";

#[test]
fn reads_the_strongest_signal_each_device_gave() {
    let heard = parse_bluetooth_scan(SCAN);
    assert_eq!(
        heard,
        BTreeMap::from([
            ("00:00:5e:00:53:a1".to_owned(), -55),
            ("4a:00:5e:00:53:a3".to_owned(), -50),
            ("c0:00:5e:00:53:a2".to_owned(), -75),
        ]),
        "a device with no RSSI isn't here"
    );
}

#[test]
fn reads_address_types() {
    assert_eq!(
        parse_address_type("Device 00:00:5E:00:53:A1 (public)\n\tName: Kitchen speaker\n"),
        Some(AddressType::Public)
    );
    assert_eq!(
        parse_address_type("\u{1b}[0mDevice C0:00:5E:00:53:A2 (random)\r\n"),
        Some(AddressType::Random)
    );
    assert_eq!(
        parse_address_type("Device 00:00:5E:00:53:A9 not available\n"),
        None
    );
}

#[test]
fn sends_public_and_static_bluetooth_addresses_only() {
    let heard = vec![
        (
            "00:00:5e:00:53:a1".to_owned(),
            -55,
            Some(AddressType::Public),
        ),
        (
            "c0:00:5e:00:53:a2".to_owned(),
            -75,
            Some(AddressType::Random),
        ),
        // Random private (resolvable, top bits 01): a phone.
        (
            "4a:00:5e:00:53:a3".to_owned(),
            -50,
            Some(AddressType::Random),
        ),
        ("00:00:5e:00:53:a4".to_owned(), -65, None),
        (
            "00:00:5e:00:53:a5".to_owned(),
            -45,
            Some(AddressType::Public),
        ),
    ];
    let own = vec!["00:00:5e:00:53:a5".to_owned()];
    assert_eq!(
        bluetooth_entries(&heard, &own),
        vec![
            BluetoothBeacon {
                address: "00:00:5e:00:53:a1".into(),
                signal_dbm: -55
            },
            BluetoothBeacon {
                address: "c0:00:5e:00:53:a2".into(),
                signal_dbm: -75
            },
        ]
    );
}

#[test]
fn reads_the_devices_own_addresses() {
    let dir = tempfile::tempdir().unwrap();
    for (name, address) in [
        ("eth0", "00:00:5E:00:53:05\n"),
        ("lo", "00:00:00:00:00:00\n"),
    ] {
        std::fs::create_dir_all(dir.path().join("class/net").join(name)).unwrap();
        std::fs::write(
            dir.path().join("class/net").join(name).join("address"),
            address,
        )
        .unwrap();
    }
    std::fs::create_dir_all(dir.path().join("class/net/tun0")).unwrap();
    let mut own = own_addresses(dir.path());
    own.sort();
    assert_eq!(own, vec!["00:00:00:00:00:00", "00:00:5e:00:53:05"]);
    assert_eq!(
        own_addresses(Path::new("/nonexistent")),
        Vec::<String>::new()
    );
}

#[test]
fn checks_its_settings() {
    assert_eq!(NetworkSettings::default().check(), Ok(()));
    assert!(
        !NetworkSettings::default().enabled,
        "off unless provisioning turns it on"
    );
    for bad in [
        "interval_s = 60",
        "interval_s = 100000",
        "bluetooth_scan_s = 1",
        "nmcli = \"nmcli\"",
    ] {
        let settings: NetworkSettings = toml::from_str(bad).unwrap();
        assert!(settings.check().is_err(), "{bad}");
    }
    let on: NetworkSettings = toml::from_str("enabled = true\nbluetooth = true").unwrap();
    assert!(on.enabled && on.bluetooth);
    assert_eq!(on.interval(), Duration::from_secs(900));
    assert!(toml::from_str::<NetworkSettings>("ssid = true").is_err());
}

/// Commands that answer from a table, and record what ran.
#[derive(Default)]
pub(crate) struct FakeCommands {
    pub(crate) answers: BTreeMap<String, Result<String, String>>,
    pub(crate) ran: Mutex<Vec<String>>,
}

impl FakeCommands {
    pub(crate) fn answer(mut self, command: &str, output: &str) -> Self {
        self.answers
            .insert(command.to_owned(), Ok(output.to_owned()));
        self
    }
}

impl Commands for FakeCommands {
    fn output<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
        _timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
    {
        let line = format!("{} {}", program.display(), args.join(" "));
        self.ran.lock().unwrap().push(line.clone());
        let answer = self
            .answers
            .get(&line)
            .cloned()
            .unwrap_or_else(|| Err(format!("no answer for {line}")));
        Box::pin(async move { answer })
    }
}

fn info(address: &str, kind: &str) -> String {
    format!("Device {address} ({kind})\n")
}

pub(crate) fn fake() -> FakeCommands {
    FakeCommands::default()
        .answer(
            "/usr/bin/nmcli -t -e yes -f BSSID,SIGNAL,FREQ,CHAN,SSID dev wifi list --rescan no",
            NMCLI,
        )
        .answer("/usr/bin/bluetoothctl --timeout 20 scan on", SCAN)
        .answer(
            "/usr/bin/bluetoothctl info 00:00:5E:00:53:A1",
            &info("00:00:5E:00:53:A1", "public"),
        )
        .answer(
            "/usr/bin/bluetoothctl info C0:00:5E:00:53:A2",
            &info("C0:00:5E:00:53:A2", "random"),
        )
        .answer(
            "/usr/bin/bluetoothctl info 4A:00:5E:00:53:A3",
            &info("4A:00:5E:00:53:A3", "random"),
        )
}

#[tokio::test]
async fn scans_wifi_and_bluetooth() {
    let settings: NetworkSettings = toml::from_str("enabled = true\nbluetooth = true").unwrap();
    let commands = fake();
    let now = SystemTime::UNIX_EPOCH + Duration::from_millis(1_798_833_604_800);
    let event = scan(&settings, &commands, Path::new("/nonexistent"), now)
        .await
        .expect("a scan");
    assert_eq!(event.scanned_at, "2027-01-01T20:00:04.800Z");
    assert_eq!(event.wifi.len(), 3);
    assert_eq!(event.bluetooth.len(), 2);
    let ran = commands.ran.lock().unwrap();
    assert_eq!(
        ran.len(),
        5,
        "nmcli, the scan, and info for the three heard: {ran:?}"
    );
    assert!(check(&serde_json::to_value(&event).unwrap()).is_ok());
}

#[tokio::test]
async fn skips_bluetooth_unless_asked_and_sends_nothing_when_nothing_is_left() {
    let settings: NetworkSettings = toml::from_str("enabled = true").unwrap();
    let commands = fake();
    let event = scan(
        &settings,
        &commands,
        Path::new("/nonexistent"),
        SystemTime::UNIX_EPOCH,
    )
    .await
    .unwrap();
    assert_eq!(event.bluetooth, vec![]);
    assert_eq!(commands.ran.lock().unwrap().len(), 1);

    let broken = FakeCommands::default();
    let on: NetworkSettings = toml::from_str("enabled = true\nbluetooth = true").unwrap();
    assert_eq!(
        scan(
            &on,
            &broken,
            Path::new("/nonexistent"),
            SystemTime::UNIX_EPOCH
        )
        .await,
        None,
        "neither nmcli nor bluetoothctl answered"
    );
}

/// The contract's rules for a scan payload (helios-contract v0.23.0, `NetworkScanEvent`).
fn check(payload: &Value) -> Result<(), String> {
    let event: NetworkScanEvent =
        serde_json::from_value(payload.clone()).map_err(|error| error.to_string())?;
    if !event.scanned_at.ends_with('Z') || chrono_like_rfc3339(&event.scanned_at).is_none() {
        return Err("scanned_at isn't a UTC time".into());
    }
    let mac = |a: &str| {
        a.len() == 17
            && a.split(':')
                .all(|p| p.len() == 2 && p.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))
    };
    let mut seen = std::collections::HashSet::new();
    let mut previous = 0;
    for (i, point) in event.wifi.iter().enumerate() {
        if !mac(&point.bssid) || u8::from_str_radix(&point.bssid[..2], 16).unwrap() & 2 != 0 {
            return Err(format!("bad bssid {}", point.bssid));
        }
        if !(-127..=0).contains(&point.signal_dbm) || (i > 0 && point.signal_dbm > previous) {
            return Err("signal".into());
        }
        if point
            .frequency_mhz
            .is_some_and(|f| !(2400..=7125).contains(&f))
            || point.channel.is_some_and(|c| !(1..=233).contains(&c))
        {
            return Err("range".into());
        }
        previous = point.signal_dbm;
        if !seen.insert(point.bssid.clone()) {
            return Err("twice".into());
        }
    }
    for (i, beacon) in event.bluetooth.iter().enumerate() {
        if !mac(&beacon.address) || !(-127..=0).contains(&beacon.signal_dbm) {
            return Err("beacon".into());
        }
        if i > 0 && beacon.signal_dbm > event.bluetooth[i - 1].signal_dbm {
            return Err("order".into());
        }
        if !seen.insert(beacon.address.clone()) {
            return Err("twice".into());
        }
    }
    if event.wifi.len() > MAX_ENTRIES || event.bluetooth.len() > MAX_ENTRIES {
        return Err("too many".into());
    }
    Ok(())
}

/// Whether `text` reads as an RFC 3339 time (as `Instant::parse` would in the cloud).
fn chrono_like_rfc3339(text: &str) -> Option<()> {
    let bytes = text.as_bytes();
    (bytes.len() >= 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':')
        .then_some(())
}

#[test]
fn judges_every_contract_vector_as_the_contract_does() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("contract/test-vectors/gps-events-v1.json");
    let text = std::fs::read_to_string(&path).expect("the contract's vectors (git submodule)");
    let vectors: Value = serde_json::from_str(&text).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let message = &case["message"];
        // Cases about the envelope or topic, which the MQTT manager sets, not this module.
        if !case["topic"].as_str().unwrap().ends_with("/evt/gps")
            || !message["correlation_id"].is_null()
        {
            continue;
        }
        assert_eq!(message["type"], json!(EVENT), "{name}");
        let verdict = check(&message["payload"]);
        if case["valid"] == true {
            assert_eq!(verdict, Ok(()), "{name}");
            let typed: NetworkScanEvent =
                serde_json::from_value(message["payload"].clone()).unwrap();
            assert_eq!(
                serde_json::to_value(&typed).unwrap(),
                message["payload"],
                "{name}"
            );
        } else {
            assert!(verdict.is_err(), "{name}: accepted");
        }
    }
}
