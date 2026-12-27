//! Automatic shaping rates (LLD 3, section 11.11): each uplink an `auto` rule matches gets a rate
//! that follows the link, from the delay it adds under load.
//!
//! - The signal: srtla_send's per-link round trip (`rtt_ms`) above its minimum (`rtt_min_ms`),
//!   less the time packets wait in Helios's own queue (CAKE's stream tins' average delay, or 5 ms
//!   for HTB's fq_codel). The stream daemon writes them, by interface, to [`super::SIGNALS`].
//! - Once a second: delay above the threshold in two updates in a row, and not falling, cuts the
//!   rate to 90% of the link's estimated rate, then holds it for 2 s. The estimate: what was sent,
//!   over one plus how fast the delay grew (seconds a second), since the modem's queue grows by
//!   what's sent beyond what the link carries; or what was sent, when the delay didn't grow. A
//!   delay that's falling means the queue is draining: the rate is already below the link's, and
//!   cutting again would undershoot it. Low delay with the
//!   link busy (above 75% of the rate) or Helios's queue dropping raises it, doubling each second
//!   until the first cut (fast start), 5% a second after; 30 s with the link idle (under 50%)
//!   drifts it back to the start rate and fast start begins again. Below the start rate, low
//!   delay alone raises a tracking link 5% a second, up to the start: srtla_send moves the
//!   stream off a link that's been cut, so the link might never look busy again.
//! - The start: the rule's rate, or (`start_from_stream`, or no rate in `helios.toml`) the rate
//!   at which the stream daemon's encoder cap leaves the streams using the uplink their full
//!   bitrate: what they send with their audio, divided by the cap's 85%.
//! - With no signal for [`NO_SIGNAL_HOLD`], the uplink holds its start rate.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use super::Rule;

/// How old the stream daemon's figures may be.
pub(crate) const STALE: Duration = Duration::from_secs(5);
/// How long the rate stays put with no signal before it goes back to the start rate.
pub(crate) const NO_SIGNAL_HOLD: Duration = Duration::from_secs(10);
/// No raise for this long after a cut.
const HOLD: Duration = Duration::from_secs(2);
/// How long the link must be idle before the rate drifts back.
const IDLE: Duration = Duration::from_secs(30);
/// The delay assumed in HTB's fq_codel leaves (their target), ms.
pub(crate) const HTB_OWN_DELAY_MS: f64 = 5.0;

/// The controller's phase, as the report names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    FastStart,
    Tracking,
}

/// What drives the rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Signal {
    Srtla,
    None,
}

/// An automatic uplink's controller, for the status file and the `net` shadow
/// (`UplinkShapingAuto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Status {
    pub(crate) start_kbps: u32,
    pub(crate) min_kbps: u32,
    pub(crate) max_kbps: u32,
    pub(crate) phase: Phase,
    pub(crate) signal: Signal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) delay_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) baseline_ms: Option<u32>,
}

/// One uplink's figures from srtla_send.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
pub(crate) struct Link {
    pub(crate) rtt_ms: f64,
    pub(crate) rtt_min_ms: f64,
    /// What srtla_send sent on it, kbit/s.
    pub(crate) bitrate_kbps: f64,
}

/// The stream daemon's file ([`super::SIGNALS`]).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub(crate) struct Signals {
    /// When it was written, seconds since the epoch.
    pub(crate) at: u64,
    /// By interface: the links srtla_send has connected.
    #[serde(default)]
    pub(crate) links: BTreeMap<String, Link>,
    /// By interface: the bitrate of the live streams whose bond uses it, kbit/s.
    #[serde(default)]
    pub(crate) stream_kbps: BTreeMap<String, u32>,
}

impl Signals {
    /// Reads `path`; empty when it's missing, doesn't parse or is older than [`STALE`].
    pub(crate) fn read(path: &Path, now: SystemTime) -> Self {
        let Some(signals) = std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
        else {
            return Self::default();
        };
        let written = SystemTime::UNIX_EPOCH + Duration::from_secs(signals.at);
        // Written in the future (the clock moved back) counts as fresh.
        let fresh = match now.duration_since(written) {
            Ok(age) => age <= STALE,
            Err(_) => true,
        };
        if fresh { signals } else { Self::default() }
    }
}

/// One second's inputs for one uplink.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Sample {
    pub(crate) link: Option<Link>,
    /// How long packets wait in Helios's own queue, ms.
    pub(crate) own_delay_ms: f64,
    /// The stream class's counters: bytes sent and packets dropped, since the queue was set.
    pub(crate) sent_bytes: u64,
    pub(crate) drops: u64,
    /// The bitrate of the streams using the uplink, kbit/s.
    pub(crate) stream_kbps: Option<u32>,
}

/// One automatic uplink's controller.
#[derive(Debug, Clone)]
pub(crate) struct Controller {
    rule: Rule,
    min: u32,
    max: u32,
    start: u32,
    rate: u32,
    phase: Phase,
    /// Whether the last two updates' delay was above the threshold.
    high: VecDeque<bool>,
    hold_until: Option<Instant>,
    idle_since: Option<Instant>,
    signal_at: Option<Instant>,
    last: Option<(Instant, u64, u64)>,
    delay_ms: Option<f64>,
    baseline_ms: Option<f64>,
}

impl Controller {
    /// A controller for `rule` (automatic), starting now.
    pub(crate) fn new(rule: &Rule, stream_kbps: Option<u32>) -> Self {
        let (min, max) = rule.bounds();
        let start = start_rate(rule, stream_kbps, min, max);
        Self {
            rule: rule.clone(),
            min,
            max,
            start,
            rate: start,
            phase: Phase::FastStart,
            high: VecDeque::new(),
            hold_until: None,
            idle_since: None,
            signal_at: None,
            last: None,
            delay_ms: None,
            baseline_ms: None,
        }
    }

    /// The rule it was made for: a changed rule needs a new controller.
    pub(crate) fn rule(&self) -> &Rule {
        &self.rule
    }

    /// The rate now, kbit/s.
    pub(crate) fn rate(&self) -> u32 {
        self.rate
    }

    /// One update: the rate to apply.
    pub(crate) fn step(&mut self, sample: &Sample, threshold_ms: u32, now: Instant) -> u32 {
        let elapsed = self
            .last
            .map_or(1.0, |(at, ..)| now.duration_since(at).as_secs_f64())
            .max(0.001);
        let (sent_kbps, dropped) = match self.last {
            Some((_, sent, drops)) if sample.sent_bytes >= sent => (
                (sample.sent_bytes - sent) as f64 * 8.0 / 1000.0 / elapsed,
                sample.drops > drops,
            ),
            // The queue was set again: its counters started over.
            _ => (0.0, false),
        };
        let first = self.last.is_none();
        self.last = Some((now, sample.sent_bytes, sample.drops));
        if self.rule.follows_stream()
            && let Some(kbps) = sample.stream_kbps
        {
            let start = start_rate(&self.rule, Some(kbps), self.min, self.max);
            // A stream's encoder starts after its sender's links are up, so its bitrate can
            // come after the signal: in fast start, before any cut, a higher start still
            // counts.
            let early = self.phase == Phase::FastStart && start > self.start;
            if start != self.start && (self.signal_at.is_none() || self.idle(now) || early) {
                self.start = start;
                if self.signal_at.is_none() || (early && self.rate < start) {
                    self.rate = start;
                }
            }
        }
        let Some(link) = sample.link else {
            self.delay_ms = None;
            self.baseline_ms = None;
            self.high.clear();
            if self
                .signal_at
                .is_none_or(|at| now.duration_since(at) >= NO_SIGNAL_HOLD)
            {
                self.signal_at = None;
                self.rate = self.start;
                self.phase = Phase::FastStart;
                self.idle_since = None;
            }
            return self.rate;
        };
        self.signal_at = Some(now);
        let delay = (link.rtt_ms - link.rtt_min_ms - sample.own_delay_ms).max(0.0);
        let previous = self.delay_ms.replace(delay);
        self.baseline_ms = Some(link.rtt_min_ms.max(0.0));
        if first {
            return self.rate;
        }
        let threshold = f64::from(threshold_ms);
        let rate = f64::from(self.rate);
        let load = sent_kbps.max(link.bitrate_kbps) / rate;
        self.high.push_back(delay > threshold);
        while self.high.len() > 2 {
            self.high.pop_front();
        }
        // Two in a row: one high update is radio jitter as often as a queue. Falling by more
        // than 5 ms since the last: draining.
        let rise_ms = previous.map_or(0.0, |before| delay - before);
        let draining = rise_ms < -5.0;
        if self.high.len() == 2 && self.high.iter().all(|high| *high) && !draining {
            let sent = if sent_kbps > 0.0 {
                sent_kbps.min(rate)
            } else {
                rate
            };
            let link_kbps = sent / (1.0 + (rise_ms.max(0.0) / 1000.0 / elapsed));
            self.rate = self.clamp(link_kbps * 0.9);
            self.phase = Phase::Tracking;
            self.hold_until = Some(now + HOLD);
            self.high.clear();
            self.idle_since = None;
            return self.rate;
        }
        if load < 0.5 {
            let since = *self.idle_since.get_or_insert(now);
            if now.duration_since(since) >= IDLE {
                // A tenth of the way back each update.
                let back = rate + (f64::from(self.start) - rate) / 10.0;
                self.rate = self.clamp(back);
                if self.rate.abs_diff(self.start) * 50 <= self.start {
                    self.rate = self.start;
                }
                self.phase = Phase::FastStart;
            }
            return self.rate;
        }
        self.idle_since = None;
        let held = self.hold_until.is_some_and(|until| now < until);
        let busy = load > 0.75 || dropped;
        // A link srtla_send has moved the stream off after a cut: quiet, so it would stay at the
        // cut rate while the other links carry the stream.
        let below_start = self.phase == Phase::Tracking && self.rate < self.start;
        if !held && delay < threshold / 2.0 && (busy || below_start) {
            let raised = match self.phase {
                Phase::FastStart => rate * 2.0_f64.powf(elapsed.min(1.0)),
                Phase::Tracking => rate * (1.0 + 0.05 * elapsed.min(1.0)),
            };
            // Always at least 1 kbit/s up, so slow raises at low rates still move.
            let raised = raised.max(rate + 1.0);
            // Low delay alone goes no further than the start.
            let raised = if busy {
                raised
            } else {
                raised.min(f64::from(self.start))
            };
            self.rate = self.clamp(raised);
        }
        self.rate
    }

    fn idle(&self, now: Instant) -> bool {
        self.idle_since
            .is_some_and(|since| now.duration_since(since) >= IDLE)
    }

    fn clamp(&self, kbps: f64) -> u32 {
        // In range of u32 after the clamp.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let kbps = kbps.round().clamp(f64::from(self.min), f64::from(self.max)) as u32;
        kbps
    }

    /// For the status file and the report.
    pub(crate) fn status(&self) -> Status {
        // Whole milliseconds, for the report.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ms = |value: Option<f64>| value.map(|ms| ms.round().clamp(0.0, 1e9) as u32);
        let signal = if self.delay_ms.is_some() {
            Signal::Srtla
        } else {
            Signal::None
        };
        Status {
            start_kbps: self.start,
            min_kbps: self.min,
            max_kbps: self.max,
            phase: self.phase,
            signal,
            delay_ms: ms(self.delay_ms),
            baseline_ms: ms(self.baseline_ms),
        }
    }
}

/// The share of an uplink's rate the stream daemon's encoder cap gives the streams
/// (`stream::cap::SHARE_PERCENT`; module-net builds without module-stream, so it's repeated).
const STREAM_SHARE_PERCENT: u64 = 85;

/// The start rate: for a rule that follows the streams (when known), what they send (bitrate
/// and audio) over the cap's share, so the cap at the start is their bitrate; else the rule's
/// rate or its minimum; within the bounds.
fn start_rate(rule: &Rule, stream_kbps: Option<u32>, min: u32, max: u32) -> u32 {
    let from_stream = stream_kbps.filter(|_| rule.follows_stream()).map(|kbps| {
        let start = (u64::from(kbps) * 100).div_ceil(STREAM_SHARE_PERCENT);
        u32::try_from(start).unwrap_or(u32::MAX)
    });
    from_stream
        .unwrap_or_else(|| rule.base_kbps())
        .clamp(min, max)
}

#[cfg(test)]
mod tests;
