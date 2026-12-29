//! `stream.metrics` tests: the window maths, counters and their resets, links that come and go,
//! the link and size trim, and the contract's vectors (helios-contract
//! `test-vectors/stream-events-v1.json`), checked with a port of the contract's reference rules
//! (`scripts/check_event_vectors.py`).

use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::time::Instant;

use super::*;
use crate::modules::stream::ffmpeg::Progress;

// --- The contract's rules -----------------------------------------------------------------------

fn require(condition: bool, why: impl Into<String>) -> Result<(), String> {
    if condition { Ok(()) } else { Err(why.into()) }
}

fn members(value: &Value, allowed: &[&str], required: &[&str]) -> Result<(), String> {
    let object = value.as_object().ok_or("not an object")?;
    for key in object.keys() {
        require(
            allowed.contains(&key.as_str()),
            format!("unknown member {key}"),
        )?;
    }
    for name in required {
        require(object.contains_key(*name), format!("{name} is required"))?;
    }
    Ok(())
}

fn integer(value: &Value, low: Option<i64>, high: Option<i64>) -> Result<(), String> {
    let number = value
        .as_i64()
        .ok_or_else(|| format!("{value} is not an integer"))?;
    require(
        low.is_none_or(|low| number >= low),
        format!("{number} too low"),
    )?;
    require(
        high.is_none_or(|high| number <= high),
        format!("{number} too high"),
    )
}

fn pattern(value: &Value, ok: impl Fn(&str) -> bool) -> Result<(), String> {
    let text = value.as_str().ok_or("not a string")?;
    require(ok(text), format!("{text:?} doesn't match"))
}

fn ulid(text: &str) -> bool {
    text.len() == 26
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)))
}

fn name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn thing(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b))
}

fn date_time(value: &Value) -> Result<(), String> {
    let text = value.as_str().ok_or("not a string")?;
    require(
        text.ends_with('Z') && text.len() >= 20 && text.as_bytes()[10] == b'T',
        format!("{text} is not an RFC 3339 UTC time"),
    )
}

fn metric_range(value: &Value) -> Result<(), String> {
    members(value, &["min", "avg", "max"], &["min", "avg", "max"])?;
    let figure = |key: &str| value[key].as_f64().ok_or(format!("{key} is not a number"));
    let (min, avg, max) = (figure("min")?, figure("avg")?, figure("max")?);
    require(min <= avg && avg <= max, "not min <= avg <= max")
}

fn optional(
    value: &Value,
    key: &str,
    check: impl Fn(&Value) -> Result<(), String>,
) -> Result<(), String> {
    value.get(key).map_or(Ok(()), check)
}

fn link(value: &Value) -> Result<(), String> {
    members(
        value,
        &[
            "interface",
            "kind",
            "connected_s",
            "weak_s",
            "timed_out",
            "rtt_ms",
            "rtt_min_ms",
            "bitrate_kbps",
            "window",
            "in_flight",
            "naks",
            "cc_loss_permille",
            "tx_bytes",
            "tx_dropped",
            "reset",
            "wifi_signal_dbm",
            "shaping_rate_kbps",
        ],
        &["interface", "kind", "connected_s"],
    )?;
    pattern(&value["interface"], |text| {
        (1..=15).contains(&text.len()) && !text.contains('/') && !text.contains(char::is_whitespace)
    })?;
    pattern(&value["kind"], |text| !text.is_empty())?;
    integer(&value["connected_s"], Some(0), Some(60))?;
    optional(value, "weak_s", |v| integer(v, Some(0), Some(60)))?;
    for key in [
        "timed_out",
        "rtt_min_ms",
        "naks",
        "tx_bytes",
        "tx_dropped",
        "shaping_rate_kbps",
    ] {
        optional(value, key, |v| integer(v, Some(0), None))?;
    }
    for key in [
        "rtt_ms",
        "bitrate_kbps",
        "window",
        "in_flight",
        "cc_loss_permille",
    ] {
        optional(value, key, metric_range)?;
    }
    optional(value, "reset", |v| require(v.is_boolean(), "not a boolean"))?;
    optional(value, "wifi_signal_dbm", |v| integer(v, None, None))
}

fn output(value: &Value) -> Result<(), String> {
    members(
        value,
        &[
            "id",
            "transport",
            "state",
            "negotiated_latency_ms",
            "active_links",
            "total_links",
            "links",
        ],
        &["id", "transport", "state", "links"],
    )?;
    pattern(&value["id"], name)?;
    pattern(&value["transport"], |t| ["srt", "srtla"].contains(&t))?;
    pattern(&value["state"], |s| {
        ["starting", "up", "degraded", "down", "no_uplinks"].contains(&s)
    })?;
    optional(value, "negotiated_latency_ms", |v| {
        integer(v, Some(0), None)
    })?;
    optional(value, "total_links", |v| integer(v, Some(0), None))?;
    optional(value, "active_links", |counts| {
        members(counts, &["min", "max"], &["min", "max"])?;
        integer(&counts["min"], Some(0), None)?;
        integer(&counts["max"], counts["min"].as_i64(), None)
    })?;
    let links = value["links"].as_array().ok_or("links is not a list")?;
    require(links.len() <= 6, format!("{} links", links.len()))?;
    let mut interfaces = Vec::new();
    for entry in links {
        link(entry)?;
        interfaces.push(entry["interface"].clone());
    }
    let count = interfaces.len();
    interfaces.dedup_by(|a, b| a == b);
    interfaces.sort_by_key(ToString::to_string);
    interfaces.dedup();
    require(interfaces.len() == count, "a link is listed twice")
}

fn payload(value: &Value) -> Result<(), String> {
    members(
        value,
        &[
            "stream_id",
            "session_id",
            "seq",
            "window",
            "final",
            "encoder",
            "source_kbps",
            "output",
        ],
        &["stream_id", "session_id", "seq", "window", "output"],
    )?;
    pattern(&value["stream_id"], name)?;
    pattern(&value["session_id"], ulid)?;
    integer(&value["seq"], Some(0), None)?;
    let window = &value["window"];
    members(
        window,
        &["start", "duration_ms", "samples"],
        &["start", "duration_ms", "samples"],
    )?;
    date_time(&window["start"])?;
    integer(&window["duration_ms"], Some(1000), Some(60_000))?;
    integer(&window["samples"], Some(0), Some(60))?;
    optional(value, "final", |v| require(v.is_boolean(), "not a boolean"))?;
    optional(value, "encoder", |encoder| {
        members(
            encoder,
            &[
                "kind",
                "fps",
                "bitrate_kbps",
                "drop_frames",
                "dup_frames",
                "speed",
            ],
            &["kind"],
        )?;
        pattern(&encoder["kind"], |kind| !kind.is_empty())?;
        for key in ["fps", "bitrate_kbps", "speed"] {
            optional(encoder, key, metric_range)?;
        }
        for key in ["drop_frames", "dup_frames"] {
            optional(encoder, key, |v| integer(v, Some(0), None))?;
        }
        Ok(())
    })?;
    optional(value, "source_kbps", metric_range)?;
    output(&value["output"])
}

/// The reference rules for one message: its topic and envelope, the payload, and the 5 KB
/// budget.
pub(crate) fn check_message(topic: &str, envelope: &Value) -> Result<(), String> {
    let required = ["v", "id", "ts", "thing", "module", "type", "payload"];
    let allowed = [
        "v",
        "id",
        "correlation_id",
        "ts",
        "thing",
        "module",
        "type",
        "payload",
    ];
    members(envelope, &allowed, &required)?;
    // Helios's envelope always has it: a command's ID on a response, null on an event.
    require(
        envelope.get("correlation_id").is_none_or(Value::is_null),
        "an event has no correlation_id",
    )?;
    require(envelope["v"] == 1, "unknown envelope version")?;
    pattern(&envelope["id"], ulid)?;
    date_time(&envelope["ts"])?;
    pattern(&envelope["thing"], thing)?;
    let parts: Vec<&str> = topic.split('/').collect();
    require(
        parts.len() == 4 && parts[0] == "helios" && parts[2] == "evt",
        "not an event topic",
    )?;
    require(
        envelope["thing"] == parts[1],
        "the topic's thing isn't the envelope's",
    )?;
    require(
        envelope["module"] == parts[3],
        "the topic's module isn't the envelope's",
    )?;
    require(
        envelope["module"] == "stream" && envelope["type"] == EVENT,
        "unknown event",
    )?;
    payload(&envelope["payload"])?;
    let size = envelope.to_string().len();
    require(
        size <= 5 * 1024,
        format!("{size} bytes, over the 5 KB budget"),
    )
}

/// Every number as a float, so `2400` and `2400.0` compare equal, and without `final` and
/// `reset` at their default (`false`), which Helios leaves out.
fn normalize(value: &Value) -> Value {
    match value {
        Value::Number(number) => json!(number.as_f64()),
        Value::Array(items) => Value::Array(items.iter().map(normalize).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, value)| {
                    !(matches!(key.as_str(), "final" | "reset") && **value == false)
                })
                .map(|(key, value)| (key.clone(), normalize(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn vectors() -> Vec<Value> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("contract/test-vectors/stream-events-v1.json");
    let text = std::fs::read_to_string(&path).expect("the contract's vectors (git submodule)");
    let vectors: Value = serde_json::from_str(&text).expect("vectors parse");
    vectors["cases"].as_array().expect("cases").clone()
}

#[test]
fn every_contract_vector_is_judged_as_the_contract_says() {
    let cases = vectors();
    assert_eq!(cases.len(), 23);
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let topic = case["topic"].as_str().expect("topic");
        let message = &case["message"];
        let verdict = check_message(topic, message);
        if case["valid"] == true {
            assert_eq!(verdict, Ok(()), "{name}");
            let typed: StreamMetricsEvent =
                serde_json::from_value(message["payload"].clone()).expect(name);
            let back = serde_json::to_value(&typed).expect("serializes");
            assert_eq!(normalize(&back), normalize(&message["payload"]), "{name}");
        } else {
            assert!(verdict.is_err(), "{name}: accepted");
        }
    }
}

#[test]
fn the_types_refuse_what_the_contract_does_not_have() {
    let case = vectors()
        .into_iter()
        .find(|case| case["name"] == "a link's address")
        .expect("the address case");
    let typed = serde_json::from_value::<StreamMetricsEvent>(case["message"]["payload"].clone());
    assert!(typed.is_err(), "a link's ip deserialized");
    let negative = serde_json::from_value::<StreamMetricsEvent>(json!({
        "stream_id": "s", "session_id": "01JDA0000000000000000000S1", "seq": -1,
        "window": {"start": "2026-12-28T20:00:00.000Z", "duration_ms": 1000, "samples": 0},
        "output": {"id": "o", "transport": "srt", "state": "up", "links": []},
    }));
    assert!(negative.is_err());
}

// --- Accumulators -------------------------------------------------------------------------------

#[test]
fn a_range_has_the_minimum_average_and_maximum_of_its_samples() {
    let mut range = Range::default();
    assert_eq!(range.get(), None);
    for value in [
        Some(1.0),
        None,
        Some(2.0),
        Some(f64::NAN),
        Some(3.0),
        Some(6.0),
    ] {
        range.add(value);
    }
    assert_eq!(
        range.get(),
        Some(MetricRange {
            min: 1.0,
            avg: 3.0,
            max: 6.0
        })
    );
    // Rounded to two decimals, and the average never leaves the range.
    let mut thirds = Range::default();
    for value in [0.1, 0.1, 0.1] {
        thirds.add(Some(value));
    }
    let got = thirds.get().expect("samples");
    assert!(got.min <= got.avg && got.avg <= got.max, "{got:?}");
    let mut odd = Range::default();
    for value in [1.0, 2.0, 2.0] {
        odd.add(Some(value));
    }
    assert!((odd.get().expect("samples").avg - 1.67).abs() < 1e-9);
}

#[test]
fn a_counter_reports_its_change_and_its_resets() {
    let mut counter = Counter::default();
    assert_eq!(counter.take(), (None, false));
    counter.add(Some(100)); // the baseline
    counter.add(Some(130));
    counter.add(None);
    counter.add(Some(150));
    assert_eq!(counter.take(), (Some(50), false));
    // The next window starts from the last value.
    counter.add(Some(160));
    assert_eq!(counter.take(), (Some(10), false));
    // It went backwards: restarted, so what it shows is the count since.
    counter.add(Some(165));
    counter.add(Some(4));
    counter.add(Some(9));
    assert_eq!(counter.take(), (Some(9), true));
    counter.add(Some(9));
    assert_eq!(counter.take(), (Some(0), false));
}

// --- Sessions -----------------------------------------------------------------------------------

fn link_sample(interface: &str, naks: u64, tx: u64) -> LinkSample {
    LinkSample {
        interface: interface.into(),
        kind: if interface.starts_with('w') {
            "wifi".into()
        } else {
            "ethernet".into()
        },
        connected: true,
        timed_out: false,
        weak: false,
        window: Some(60.0),
        in_flight: Some(20.0),
        rtt_ms: Some(40.0),
        rtt_min_ms: Some(31.0),
        nak_count: Some(naks),
        bitrate_kbps: Some(3000.0),
        cc_loss_permille: Some(1.0),
        tx_bytes: Some(tx),
        tx_dropped: Some(0),
        wifi_signal_dbm: interface.starts_with('w').then_some(-61),
        shaping_rate_kbps: Some(8000),
    }
}

fn srtla_output(links: Vec<LinkSample>) -> OutputSample {
    OutputSample {
        active_links: Some(links.len() as u64),
        total_links: Some(2),
        negotiated_latency_ms: Some(2000),
        links,
    }
}

fn bond(state: &'static str) -> OutputInfo {
    OutputInfo {
        id: "bond".into(),
        transport: "srtla",
        state,
    }
}

fn progress(fps: f64, drop_frames: u64) -> Progress {
    Progress {
        fps: Some(fps),
        bitrate_kbps: Some(6000.0),
        drop_frames: Some(drop_frames),
        dup_frames: Some(0),
        speed: Some(1.0),
        ..Progress::default()
    }
}

#[test]
fn a_window_follows_links_that_come_and_go() {
    let start = Instant::now();
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut session = Session::new("pocket", start, wall);
    assert!(ulid(session.id()), "{}", session.id());
    for second in 0..10u64 {
        let mut links = Vec::new();
        // eth0 goes after 3 s; wlan0 joins at 5 s, its NAKs reset at 8 s.
        if second < 3 {
            links.push(link_sample("eth0", 10 + second, 1000 * second));
        }
        if second >= 5 {
            let naks = if second < 8 { 5 + second } else { second - 7 };
            let mut sample = link_sample("wlan0", naks, 500 * second);
            sample.weak = second == 9;
            sample.timed_out = second == 6 || second == 7;
            sample.rtt_ms = Some(f64::from(u32::try_from(second).expect("small")) * 10.0);
            links.push(sample);
        }
        let encoder = progress(
            29.0 + f64::from(u32::try_from(second % 3).expect("small")),
            0,
        );
        session.add(&Sample {
            encoder: Some(("ffmpeg", Some(&encoder))),
            source_kbps: Some(3000.0),
            output: Some(srtla_output(links)),
        });
    }
    let now = start + Duration::from_secs(10);
    assert!(session.due(now, Duration::from_secs(10)));
    assert!(!session.due(now, Duration::from_secs(11)));
    let event = session.flush(now, wall + Duration::from_secs(10), bond("up"), false);
    assert_eq!(event.seq, 0);
    assert!(!event.last);
    assert_eq!(event.window.duration_ms, 10_000);
    assert_eq!(event.window.samples, 10);
    assert_eq!(event.window.start, "2027-01-15T08:00:00.000Z");
    let encoder = event.encoder.as_ref().expect("encoder");
    assert_eq!(
        encoder.fps,
        Some(MetricRange {
            min: 29.0,
            avg: 29.9,
            max: 31.0
        })
    );
    assert_eq!(encoder.drop_frames, Some(0));
    assert_eq!(
        event.output.active_links,
        Some(LinkCountRange { min: 0, max: 1 })
    );
    assert_eq!(event.output.total_links, Some(2));
    assert_eq!(event.output.negotiated_latency_ms, Some(2000));
    let links = &event.output.links;
    // The most connected first.
    assert_eq!(links[0].interface, "eth0");
    assert_eq!(links[0].connected_s, 3);
    assert_eq!(links[0].naks, Some(2));
    assert_eq!(links[0].tx_bytes, Some(2000));
    assert!(!links[0].reset);
    let wlan = &links[1];
    assert_eq!(wlan.interface, "wlan0");
    assert_eq!(wlan.kind, "wifi");
    assert_eq!(wlan.connected_s, 3, "5, 8 and 9: timed out at 6 and 7");
    assert_eq!(wlan.timed_out, Some(1));
    assert_eq!(wlan.weak_s, Some(1));
    assert!(wlan.reset);
    assert_eq!(wlan.naks, Some(2));
    assert_eq!(wlan.tx_bytes, Some(2000));
    assert_eq!(
        wlan.rtt_ms,
        Some(MetricRange {
            min: 50.0,
            avg: 70.0,
            max: 90.0
        })
    );
    assert_eq!(wlan.wifi_signal_dbm, Some(-61));
    assert_eq!(wlan.shaping_rate_kbps, Some(8000));
    assert_eq!(wlan.rtt_min_ms, Some(31));

    // The next window: eth0 is gone, wlan0 counts on from its last values.
    let encoder = progress(30.0, 0);
    session.add(&Sample {
        encoder: Some(("ffmpeg", Some(&encoder))),
        source_kbps: None,
        output: Some(srtla_output(vec![link_sample("wlan0", 4, 5000)])),
    });
    let later = now + Duration::from_secs(10);
    let event = session.flush(later, wall + Duration::from_secs(20), bond("up"), false);
    assert_eq!(event.seq, 1);
    assert_eq!(event.window.start, "2027-01-15T08:00:10.000Z");
    assert_eq!(event.source_kbps, None);
    assert_eq!(event.output.links.len(), 1);
    assert_eq!(event.output.links[0].naks, Some(2));
    assert_eq!(event.output.links[0].tx_bytes, Some(500));
    assert!(!event.output.links[0].reset);
}

#[test]
fn an_encoder_restart_counts_its_frames_from_zero_and_a_last_window_is_final() {
    let start = Instant::now();
    let mut session = Session::new("pocket", start, SystemTime::now());
    for drop_frames in [10, 12] {
        let encoder = progress(30.0, drop_frames);
        session.add(&Sample {
            encoder: Some(("ffmpeg", Some(&encoder))),
            ..Sample::default()
        });
    }
    // Restarting: no progress yet.
    session.add(&Sample {
        encoder: Some(("ffmpeg", None)),
        ..Sample::default()
    });
    let encoder = progress(30.0, 1);
    session.add(&Sample {
        encoder: Some(("ffmpeg", Some(&encoder))),
        ..Sample::default()
    });
    let direct = OutputInfo {
        id: "main".into(),
        transport: "srt",
        state: "up",
    };
    let event = session.flush(
        start + Duration::from_secs(4),
        SystemTime::now(),
        direct.clone(),
        false,
    );
    assert_eq!(event.window.samples, 3);
    assert_eq!(
        event.encoder.as_ref().expect("encoder").drop_frames,
        Some(1)
    );
    assert!(event.output.links.is_empty());
    assert_eq!(event.output.active_links, None);

    // A GStreamer encoder reports no figures: just its kind. Stopping at once still sends a
    // window of at least a second.
    session.add(&Sample {
        encoder: Some(("belacoder", None)),
        ..Sample::default()
    });
    let event = session.flush(
        start + Duration::from_millis(4200),
        SystemTime::now(),
        direct,
        true,
    );
    assert!(event.last);
    assert_eq!(event.seq, 1);
    assert_eq!(event.window.samples, 0);
    assert_eq!(event.window.duration_ms, 1000);
    let encoder = event.encoder.expect("encoder");
    assert_eq!(encoder.kind, "belacoder");
    assert_eq!(encoder.fps, None);
    assert_eq!(encoder.drop_frames, None);
    let value = serde_json::to_value(&encoder).expect("serializes");
    assert_eq!(value, json!({"kind": "belacoder"}));
}

/// A window with `count` links whose names and figures are as long as they get.
fn full_window(count: usize) -> StreamMetricsEvent {
    let start = Instant::now();
    let mut session = Session::new("a-stream-name-that-is-long", start, SystemTime::now());
    for second in 0..60u64 {
        let links = (0..count)
            .map(|index| {
                let mut sample = link_sample(&format!("wlx00c0ca9{index:05}"), second, second);
                sample.kind = "cellular".into();
                sample.weak = second % 2 == 0;
                sample.timed_out = second % 7 == 0;
                // Seconds past the link's index: links connected for different lengths.
                sample.connected = second as usize >= index;
                sample.rtt_ms = Some(123.456 + f64::from(u32::try_from(second).expect("small")));
                sample.wifi_signal_dbm = Some(-61);
                sample
            })
            .collect();
        let encoder = progress(29.97, second);
        session.add(&Sample {
            encoder: Some(("ceracoder", Some(&encoder))),
            source_kbps: Some(12_345.678),
            output: Some(OutputSample {
                active_links: Some(count as u64),
                total_links: Some(count as u64),
                negotiated_latency_ms: Some(2000),
                links,
            }),
        });
    }
    session.flush(
        start + Duration::from_secs(60),
        SystemTime::now(),
        OutputInfo {
            id: "an-output-name".into(),
            transport: "srtla",
            state: "degraded",
        },
        true,
    )
}

#[test]
fn keeps_six_links_and_the_message_under_5_kb() {
    let event = full_window(8);
    let links: Vec<&str> = event
        .output
        .links
        .iter()
        .map(|link| link.interface.as_str())
        .collect();
    // The two connected least (the last to connect) are left out.
    assert_eq!(links.len(), MAX_LINKS);
    assert_eq!(links[0], "wlx00c0ca900000");
    assert!(!links.contains(&"wlx00c0ca900006") && !links.contains(&"wlx00c0ca900007"));

    // As sent, in the envelope with the longest thing name, it passes the contract's rules.
    let thing = format!("t-{}", "X".repeat(126));
    let envelope = Envelope::event(
        &thing,
        "stream",
        EVENT,
        serde_json::to_value(&event).expect("serializes"),
        SystemTime::now(),
    );
    let bytes = envelope.to_bytes();
    assert!(bytes.len() <= 5 * 1024, "{} bytes", bytes.len());
    let message: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(message["correlation_id"], Value::Null);
    let topic = format!("helios/{thing}/evt/stream");
    assert_eq!(check_message(&topic, &message), Ok(()));
    let typed: StreamMetricsEvent =
        serde_json::from_value(message["payload"].clone()).expect("deserializes");
    assert_eq!(typed, event);

    // The payload's budget leaves room for the envelope.
    let budget = budget();
    assert!((4500..5 * 1024).contains(&budget), "{budget}");
}

#[test]
fn a_tight_budget_leaves_out_the_least_connected_links_first() {
    let mut event = full_window(4);
    assert_eq!(event.output.links.len(), 4);
    let one_link = {
        let mut copy = event.clone();
        copy.output.links.truncate(1);
        size(&copy)
    };
    trim(&mut event, one_link);
    assert_eq!(event.output.links.len(), 1);
    assert_eq!(event.output.links[0].interface, "wlx00c0ca900000");
    trim(&mut event, 10);
    assert!(event.output.links.is_empty());
}
