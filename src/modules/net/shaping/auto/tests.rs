use std::time::{Duration, Instant, SystemTime};

use super::{Controller, Link, Phase, Sample, Signal, Signals};
use crate::modules::net::shaping::Rule;

fn automatic(rate_kbps: Option<u32>) -> Rule {
    Rule {
        pattern: "wwan0".into(),
        rate_kbps,
        auto: true,
        start_from_stream: false,
        min_kbps: None,
        max_kbps: None,
    }
}

/// A link of `capacity` kbit/s with a deep modem buffer, fed by a stream of `offered` kbit/s
/// through Helios's queue at the controller's rate: the second-by-second figures a real one
/// would give, roughly.
struct Link1 {
    capacity: f64,
    offered: f64,
    /// What waits in the modem, kbit.
    modem_kbit: f64,
    sent_bytes: u64,
    drops: u64,
    jitter: f64,
}

impl Link1 {
    fn new(capacity: f64, offered: f64) -> Self {
        Self {
            capacity,
            offered,
            modem_kbit: 0.0,
            sent_bytes: 0,
            drops: 0,
            jitter: 0.0,
        }
    }

    /// One second at `rate`.
    fn second(&mut self, rate: u32, tick: u32) -> Sample {
        let rate = f64::from(rate);
        let through_helios = self.offered.min(rate);
        if self.offered > rate {
            self.drops += 10;
        }
        self.modem_kbit = (self.modem_kbit + through_helios - self.capacity).max(0.0);
        // In whole bytes.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bytes = (through_helios * 1000.0 / 8.0) as u64;
        self.sent_bytes += bytes;
        let queue_ms = self.modem_kbit / self.capacity * 1000.0;
        let jitter = if tick.is_multiple_of(2) {
            self.jitter
        } else {
            0.0
        };
        Sample {
            link: Some(Link {
                rtt_ms: 50.0 + queue_ms + jitter,
                rtt_min_ms: 50.0,
                bitrate_kbps: through_helios,
            }),
            own_delay_ms: if self.offered > rate { 20.0 } else { 1.0 },
            sent_bytes: self.sent_bytes,
            drops: self.drops,
            stream_kbps: Some(3000),
        }
    }
}

/// Runs `seconds` updates; the rates applied, one a second.
fn run(
    controller: &mut Controller,
    link: &mut Link1,
    start: Instant,
    from: u32,
    seconds: u32,
) -> Vec<u32> {
    let mut rates = Vec::new();
    for tick in from..from + seconds {
        let sample = link.second(controller.rate(), tick);
        let now = start + Duration::from_secs(u64::from(tick));
        rates.push(controller.step(&sample, 30, now));
    }
    rates
}

#[test]
fn the_start_rate_is_the_rules_or_the_streams() {
    let mut rule = automatic(Some(4000));
    assert_eq!(Controller::new(&rule, Some(3000)).rate(), 4000);
    rule.start_from_stream = true;
    // 3000 over the cap's 85%.
    assert_eq!(Controller::new(&rule, Some(3000)).rate(), 3530);
    // With no stream yet, the rule's rate.
    assert_eq!(Controller::new(&rule, None).rate(), 4000);
    // No rate in helios.toml: the streams', or the minimum.
    let bare = automatic(None);
    assert_eq!(Controller::new(&bare, Some(2000)).rate(), 2353);
    assert_eq!(Controller::new(&bare, None).rate(), 500);
    let status = Controller::new(&bare, None).status();
    assert_eq!((status.min_kbps, status.max_kbps), (500, 100_000));
    assert_eq!(status.phase, Phase::FastStart);
    assert_eq!(status.signal, Signal::None);
}

#[test]
fn a_stream_starting_later_moves_the_start_before_any_signal() {
    let rule = automatic(None);
    let mut controller = Controller::new(&rule, None);
    let now = Instant::now();
    let sample = Sample {
        stream_kbps: Some(4000),
        ..Sample::default()
    };
    assert_eq!(controller.step(&sample, 30, now), 4706);
    assert_eq!(controller.status().start_kbps, 4706);
}

#[test]
fn a_streams_bitrate_after_the_signal_still_moves_the_start_in_fast_start() {
    // As a stream's own srtla:// destination does it: the sender's links first, the encoder
    // (and so the stream's bitrate) a few seconds later.
    let mut rule = automatic(Some(500));
    rule.start_from_stream = true;
    let mut controller = Controller::new(&rule, None);
    let start = Instant::now();
    let link = Link {
        rtt_ms: 50.0,
        rtt_min_ms: 50.0,
        bitrate_kbps: 0.0,
    };
    let quiet = Sample {
        link: Some(link),
        ..Sample::default()
    };
    controller.step(&quiet, 30, start);
    let streaming = Sample {
        link: Some(link),
        // rpi5test: 2500 kbit/s of video and 128 of AAC.
        stream_kbps: Some(2628),
        ..Sample::default()
    };
    let rate = controller.step(&streaming, 30, start + Duration::from_secs(1));
    // The cap at 3092 is 85% of it less the audio: the stream's 2500, uncapped.
    assert_eq!(controller.status().start_kbps, 3092);
    assert!(rate >= 3092, "{rate}");
    assert_eq!(controller.status().phase, Phase::FastStart);
}

#[test]
fn a_quiet_link_climbs_back_to_the_start_after_a_cut() {
    // The Raspberry Pi's eth0, bonded with wlan0: cut to its minimum in the first seconds, then
    // srtla_send sent it only part of the stream, so it never looked busy (50 to 75% of its
    // rate) and stayed at 500 kbit/s with no delay.
    let mut controller = Controller::new(&automatic(Some(3000)), None);
    let start = Instant::now();
    let mut link = Link1::new(300.0, 6000.0);
    let cut = run(&mut controller, &mut link, start, 0, 10);
    assert_eq!(*cut.last().expect("rates"), 500, "{cut:?}");
    assert_eq!(controller.status().phase, Phase::Tracking);
    // The link is fine again, and srtla_send gives it 350 kbit/s.
    link.capacity = 5000.0;
    link.offered = 350.0;
    link.modem_kbit = 0.0;
    let back = run(&mut controller, &mut link, start, 10, 120);
    assert!(back.iter().all(|rate| *rate <= 3000), "{back:?}");
    assert_eq!(*back.last().expect("rates"), 3000, "{back:?}");
}

#[test]
fn fast_start_finds_a_link_well_above_the_start() {
    // A 20 Mbit/s link, 12 Mbit/s offered, starting at 1000.
    let mut controller = Controller::new(&automatic(Some(1000)), None);
    let mut link = Link1::new(20_000.0, 12_000.0);
    let rates = run(&mut controller, &mut link, Instant::now(), 0, 8);
    // Doubling: 1000, 2000, 4000, 8000, 16000 within a few seconds.
    assert!(rates[5] >= 12_000, "{rates:?}");
    // Then it stops climbing: the link isn't busy at that rate.
    let later = run(&mut controller, &mut link, Instant::now(), 8, 10);
    assert!(later.iter().all(|rate| *rate <= 32_000), "{later:?}");
    assert!(link.modem_kbit < 1.0);
}

#[test]
fn a_stream_below_the_link_settles_a_little_above_it() {
    let mut controller = Controller::new(&automatic(Some(3750)), None);
    let mut link = Link1::new(20_000.0, 3000.0);
    let start = Instant::now();
    let rates = run(&mut controller, &mut link, start, 0, 25);
    let last = *rates.last().unwrap_or(&0);
    assert!((3000..=8000).contains(&last), "{rates:?}");
    assert_ne!(last, 100_000);
}

/// Every one of the last `n` rates is within `range`.
fn settles(rates: &[u32], n: usize, range: std::ops::RangeInclusive<u32>) -> bool {
    rates[rates.len() - n..]
        .iter()
        .all(|rate| range.contains(rate))
}

#[test]
fn the_rate_follows_the_link_down_and_back_up() {
    let mut controller = Controller::new(&automatic(Some(6000)), None);
    let mut link = Link1::new(5000.0, 6000.0);
    let start = Instant::now();
    // Around 90% of the link, probing a little above it.
    let rates = run(&mut controller, &mut link, start, 0, 30);
    assert!(settles(&rates, 15, 4000..=5300), "{rates:?}");
    assert_eq!(controller.status().phase, Phase::Tracking);
    // The link drops to 2 Mbit/s: one cut, not a spiral below it.
    link.capacity = 2000.0;
    let rates = run(&mut controller, &mut link, start, 30, 30);
    assert!(settles(&rates, 25, 1500..=2200), "{rates:?}");
    // And recovers to 4.
    link.capacity = 4000.0;
    let rates = run(&mut controller, &mut link, start, 60, 60);
    assert!(settles(&rates, 20, 3200..=4400), "{rates:?}");
}

#[test]
fn the_boards_own_queue_raises_the_rate() {
    // Helios's queue is full and dropping (own delay 20 ms, counted out), the link beyond is
    // fine: the rate goes up.
    let mut controller = Controller::new(&automatic(Some(2000)), None);
    let mut link = Link1::new(50_000.0, 6000.0);
    let rates = run(&mut controller, &mut link, Instant::now(), 0, 5);
    assert!(rates[4] > 2000, "{rates:?}");
}

#[test]
fn jitter_alone_doesnt_cut_the_rate() {
    let mut controller = Controller::new(&automatic(Some(4000)), None);
    controller.phase = Phase::Tracking;
    let mut link = Link1::new(20_000.0, 3500.0);
    // 40 ms on every other update: never two of three.
    link.jitter = 40.0;
    let rates = run(&mut controller, &mut link, Instant::now(), 0, 20);
    assert!(rates.iter().all(|rate| *rate >= 4000), "{rates:?}");
}

#[test]
fn bounds_hold() {
    let mut rule = automatic(Some(3000));
    rule.min_kbps = Some(2500);
    rule.max_kbps = Some(3500);
    let mut controller = Controller::new(&rule, None);
    let mut link = Link1::new(1000.0, 6000.0);
    let rates = run(&mut controller, &mut link, Instant::now(), 0, 20);
    assert!(
        rates.iter().all(|rate| (2500..=3500).contains(rate)),
        "{rates:?}"
    );
    let mut link = Link1::new(100_000.0, 60_000.0);
    let rates = run(&mut controller, &mut link, Instant::now(), 20, 20);
    assert_eq!(rates.last(), Some(&3500));
}

#[test]
fn an_idle_link_drifts_back_to_the_start() {
    let mut controller = Controller::new(&automatic(Some(3000)), None);
    let mut link = Link1::new(5000.0, 8000.0);
    let start = Instant::now();
    run(&mut controller, &mut link, start, 0, 10);
    assert_ne!(controller.rate(), 3000);
    link.offered = 0.0;
    link.modem_kbit = 0.0;
    run(&mut controller, &mut link, start, 10, 90);
    assert_eq!(controller.rate(), 3000);
    assert_eq!(controller.status().phase, Phase::FastStart);
}

#[test]
fn no_signal_holds_then_goes_back_to_the_start() {
    let mut controller = Controller::new(&automatic(Some(3000)), None);
    let mut link = Link1::new(10_000.0, 8000.0);
    let start = Instant::now();
    run(&mut controller, &mut link, start, 0, 6);
    let reached = controller.rate();
    assert!(reached > 3000);
    let none = Sample::default();
    let soon = controller.step(&none, 30, start + Duration::from_secs(8));
    assert_eq!(soon, reached);
    let later = controller.step(&none, 30, start + Duration::from_secs(20));
    assert_eq!(later, 3000);
    assert_eq!(controller.status().signal, Signal::None);
    assert_eq!(controller.status().delay_ms, None);
}

#[test]
fn the_status_reports_delay_and_baseline() {
    let mut controller = Controller::new(&automatic(Some(3000)), None);
    let now = Instant::now();
    let sample = Sample {
        link: Some(Link {
            rtt_ms: 72.4,
            rtt_min_ms: 48.0,
            bitrate_kbps: 1000.0,
        }),
        own_delay_ms: 2.0,
        ..Sample::default()
    };
    controller.step(&sample, 30, now);
    let status = controller.status();
    assert_eq!(status.signal, Signal::Srtla);
    assert_eq!(status.delay_ms, Some(22));
    assert_eq!(status.baseline_ms, Some(48));
    assert_eq!(
        serde_json::to_value(&status).unwrap_or_default(),
        serde_json::json!({
            "start_kbps": 3000, "min_kbps": 500, "max_kbps": 100_000,
            "phase": "fast_start", "signal": "srtla", "delay_ms": 22, "baseline_ms": 48,
        })
    );
}

#[test]
fn stale_or_missing_signals_are_none() {
    let dir = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
    let path = dir.path().join("uplinks.json");
    let now = SystemTime::now();
    assert_eq!(Signals::read(&path, now), Signals::default());
    let at = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let body = serde_json::json!({
        "at": at,
        "links": {"wwan0": {"rtt_ms": 80.0, "rtt_min_ms": 50.0, "bitrate_kbps": 2400.0}},
        "stream_kbps": {"wwan0": 3000},
    });
    std::fs::write(&path, body.to_string()).unwrap_or_else(|error| panic!("{error}"));
    let read = Signals::read(&path, now);
    assert_eq!(read.links["wwan0"].rtt_ms, 80.0);
    assert_eq!(read.stream_kbps["wwan0"], 3000);
    assert_eq!(
        Signals::read(&path, now + Duration::from_secs(6)),
        Signals::default()
    );
}
