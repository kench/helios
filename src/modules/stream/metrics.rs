//! `stream.metrics` (LLD 15, section 4): a live stream's figures, sampled every second and sent
//! as one window every `metrics_interval_s` on `helios/<thing>/evt/stream`.
//!
//! A [`Session`] runs from the stream going live to it stopping (an encoder restart inside the
//! live stream keeps it): it has a ULID, and its windows are numbered from 0. Each window holds
//! the minimum, average and maximum of every figure over its samples, and counters as the change
//! during the window; a counter that goes backwards (srtla_send or the interface restarted) is
//! sent as `reset` with the count since. The shapes are the contract's `StreamMetricsEvent`
//! (helios-contract `model/events.smithy`). Links are named by interface, never by address, and
//! the message stays under 5 KB: at most [`MAX_LINKS`] links, the least connected left out first.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::ffmpeg::Progress;
use crate::mqtt::envelope::{Envelope, timestamp};

/// The event's type.
pub(crate) const EVENT: &str = crate::mqtt::queue::METRICS_EVENT;
/// The most links a window lists.
pub(crate) const MAX_LINKS: usize = 6;
/// AWS IoT bills messages in 5 KB steps: a whole message stays within one.
const MESSAGE_BUDGET: usize = 5 * 1024;
/// The longest thing name, for the envelope's share of the budget.
const LONGEST_THING: usize = 128;

// --- The event (helios-contract: StreamMetricsEvent) ------------------------------------------

/// One window of a live stream's figures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StreamMetricsEvent {
    pub stream_id: String,
    pub session_id: String,
    pub seq: u64,
    pub window: MetricsWindow,
    /// The session's last window: the stream stopped.
    #[serde(default, rename = "final", skip_serializing_if = "is_false")]
    pub last: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder: Option<EncoderMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kbps: Option<MetricRange>,
    pub output: OutputMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetricsWindow {
    /// When the window began (the device's clock), RFC 3339 UTC.
    pub start: String,
    pub duration_ms: u32,
    pub samples: u32,
}

/// A figure's minimum, average and maximum over the window's samples.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetricRange {
    pub min: f64,
    pub avg: f64,
    pub max: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EncoderMetrics {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate_kbps: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_frames: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dup_frames: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<MetricRange>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputMetrics {
    pub id: String,
    /// `srt` or `srtla`.
    pub transport: String,
    /// `starting`, `up`, `degraded`, `down` or `no_uplinks`, at the end of the window.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_links: Option<LinkCountRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_links: Option<u32>,
    pub links: Vec<LinkMetrics>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkCountRange {
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkMetrics {
    pub interface: String,
    /// `ethernet`, `wifi`, `cellular`, `virtual` or `other`.
    pub kind: String,
    pub connected_s: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weak_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timed_out: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_min_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate_kbps: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub naks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cc_loss_permille: Option<MetricRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reset: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_signal_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shaping_rate_kbps: Option<u32>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_false(value: &bool) -> bool {
    !*value
}

// --- Samples ----------------------------------------------------------------------------------

/// One second's figures for a link, from srtla_send's `stats.update` and the kernel.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct LinkSample {
    pub interface: String,
    pub kind: String,
    pub connected: bool,
    pub timed_out: bool,
    pub weak: bool,
    pub window: Option<f64>,
    pub in_flight: Option<f64>,
    pub rtt_ms: Option<f64>,
    pub rtt_min_ms: Option<f64>,
    pub nak_count: Option<u64>,
    pub bitrate_kbps: Option<f64>,
    pub cc_loss_permille: Option<f64>,
    /// The interface's `tx_bytes` and `tx_dropped` counters.
    pub tx_bytes: Option<u64>,
    pub tx_dropped: Option<u64>,
    pub wifi_signal_dbm: Option<i32>,
    pub shaping_rate_kbps: Option<u32>,
}

/// One second's figures for an srtla output.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OutputSample {
    pub active_links: Option<u64>,
    pub total_links: Option<u64>,
    pub negotiated_latency_ms: Option<u64>,
    pub links: Vec<LinkSample>,
}

/// One second's figures for a stream.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sample<'a> {
    /// The encoder's name (`ffmpeg`, `belacoder`, `ceracoder`) and its latest progress.
    pub encoder: Option<(&'static str, Option<&'a Progress>)>,
    pub source_kbps: Option<f64>,
    /// The srtla output's figures; `None` for an SRT output or a sender with none yet.
    pub output: Option<OutputSample>,
}

/// The output as the window's end finds it.
#[derive(Debug, Clone)]
pub(crate) struct OutputInfo {
    pub id: String,
    pub transport: &'static str,
    pub state: &'static str,
}

// --- Accumulators ------------------------------------------------------------------------------

/// Minimum, maximum and sum of a figure's samples.
#[derive(Debug, Clone, Copy, Default)]
struct Range {
    min: f64,
    max: f64,
    sum: f64,
    count: u32,
}

impl Range {
    fn add(&mut self, value: Option<f64>) {
        let Some(value) = value.filter(|value| value.is_finite()) else {
            return;
        };
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            self.min = self.min.min(value);
            self.max = self.max.max(value);
        }
        self.sum += value;
        self.count += 1;
    }

    /// The window's range, to two decimals; `None` without samples.
    fn get(&self) -> Option<MetricRange> {
        (self.count > 0).then(|| {
            let avg = (self.sum / f64::from(self.count)).clamp(self.min, self.max);
            MetricRange {
                min: round(self.min),
                avg: round(avg),
                max: round(self.max),
            }
        })
    }
}

fn round(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// A counter that only goes up, reported as its change during the window.
#[derive(Debug, Clone, Copy, Default)]
struct Counter {
    /// The last value seen: the next window's baseline.
    last: Option<u64>,
    delta: u64,
    seen: bool,
    /// The counter went backwards in this window.
    reset: bool,
}

impl Counter {
    fn add(&mut self, value: Option<u64>) {
        let Some(value) = value else {
            return;
        };
        match self.last {
            // Restarted from zero: what it shows now is what it counted since.
            Some(last) if value < last => {
                self.reset = true;
                self.delta = value;
            }
            Some(last) => self.delta += value - last,
            // The first reading is the baseline.
            None => {}
        }
        self.last = Some(value);
        self.seen = true;
    }

    /// The window's change (`None` if the counter wasn't read) and whether it reset; the next
    /// window starts from the last value.
    fn take(&mut self) -> (Option<u64>, bool) {
        let taken = (self.seen.then_some(self.delta), self.reset);
        self.delta = 0;
        self.seen = false;
        self.reset = false;
        taken
    }
}

/// A link's window.
#[derive(Debug, Clone, Default)]
struct LinkWindow {
    kind: String,
    /// Seen in this window.
    seen: bool,
    connected_s: u32,
    weak_s: u32,
    timed_out: u32,
    /// Whether the last sample showed it timed out, to count each time out once.
    was_timed_out: bool,
    rtt_ms: Range,
    rtt_min_ms: Option<f64>,
    bitrate_kbps: Range,
    window: Range,
    in_flight: Range,
    cc_loss_permille: Range,
    naks: Counter,
    tx_bytes: Counter,
    tx_dropped: Counter,
    wifi_signal_dbm: Option<i32>,
    shaping_rate_kbps: Option<u32>,
}

impl LinkWindow {
    fn add(&mut self, sample: &LinkSample) {
        self.seen = true;
        self.kind.clone_from(&sample.kind);
        if sample.connected && !sample.timed_out {
            self.connected_s += 1;
        }
        if sample.weak {
            self.weak_s += 1;
        }
        if sample.timed_out && !self.was_timed_out {
            self.timed_out += 1;
        }
        self.was_timed_out = sample.timed_out;
        self.rtt_ms.add(sample.rtt_ms);
        self.rtt_min_ms = sample.rtt_min_ms.or(self.rtt_min_ms);
        self.bitrate_kbps.add(sample.bitrate_kbps);
        self.window.add(sample.window);
        self.in_flight.add(sample.in_flight);
        self.cc_loss_permille.add(sample.cc_loss_permille);
        self.naks.add(sample.nak_count);
        self.tx_bytes.add(sample.tx_bytes);
        self.tx_dropped.add(sample.tx_dropped);
        self.wifi_signal_dbm = sample.wifi_signal_dbm;
        self.shaping_rate_kbps = sample.shaping_rate_kbps;
    }

    /// The window's figures, and a fresh window that keeps the counters' baselines.
    fn take(&mut self, interface: &str, samples: u32) -> LinkMetrics {
        let (naks, naks_reset) = self.naks.take();
        let (tx_bytes, tx_reset) = self.tx_bytes.take();
        let (tx_dropped, dropped_reset) = self.tx_dropped.take();
        let metrics = LinkMetrics {
            interface: interface.to_owned(),
            kind: if self.kind.is_empty() {
                "other".into()
            } else {
                self.kind.clone()
            },
            connected_s: self.connected_s.min(samples),
            weak_s: Some(self.weak_s.min(samples)),
            timed_out: Some(self.timed_out),
            rtt_ms: self.rtt_ms.get(),
            rtt_min_ms: self.rtt_min_ms.map(whole),
            bitrate_kbps: self.bitrate_kbps.get(),
            window: self.window.get(),
            in_flight: self.in_flight.get(),
            naks,
            cc_loss_permille: self.cc_loss_permille.get(),
            tx_bytes,
            tx_dropped,
            reset: naks_reset || tx_reset || dropped_reset,
            wifi_signal_dbm: self.wifi_signal_dbm,
            shaping_rate_kbps: self.shaping_rate_kbps,
        };
        *self = Self {
            kind: std::mem::take(&mut self.kind),
            was_timed_out: self.was_timed_out,
            naks: self.naks,
            tx_bytes: self.tx_bytes,
            tx_dropped: self.tx_dropped,
            ..Self::default()
        };
        metrics
    }
}

/// A non-negative figure as a whole number.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn whole(value: f64) -> u32 {
    value.round().clamp(0.0, f64::from(u32::MAX)) as u32
}

fn count(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

// --- Sessions ---------------------------------------------------------------------------------

/// A live stream's metrics: its ID, the next window's number and the window being filled.
#[derive(Debug)]
pub(crate) struct Session {
    stream_id: String,
    id: String,
    seq: u64,
    /// When the window began, by the device's clock and by the monotonic one.
    start: SystemTime,
    started: Instant,
    samples: u32,
    encoder_kind: Option<&'static str>,
    fps: Range,
    bitrate_kbps: Range,
    speed: Range,
    drop_frames: Counter,
    dup_frames: Counter,
    /// Whether the encoder reported progress in this window.
    encoder_figures: bool,
    source_kbps: Range,
    active_links: Option<(u32, u32)>,
    total_links: Option<u32>,
    negotiated_latency_ms: Option<u32>,
    links: BTreeMap<String, LinkWindow>,
}

impl Session {
    /// A new session for `stream_id`, its first window starting now.
    pub(crate) fn new(stream_id: &str, now: Instant, wall: SystemTime) -> Self {
        Self {
            stream_id: stream_id.to_owned(),
            id: crate::ulid::new(wall),
            seq: 0,
            start: wall,
            started: now,
            samples: 0,
            encoder_kind: None,
            fps: Range::default(),
            bitrate_kbps: Range::default(),
            speed: Range::default(),
            drop_frames: Counter::default(),
            dup_frames: Counter::default(),
            encoder_figures: false,
            source_kbps: Range::default(),
            active_links: None,
            total_links: None,
            negotiated_latency_ms: None,
            links: BTreeMap::new(),
        }
    }

    /// The session's ID (a ULID).
    #[cfg(test)]
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Adds one second's figures. A second with neither encoder progress nor srtla figures isn't
    /// a sample.
    pub(crate) fn add(&mut self, sample: &Sample<'_>) {
        let mut counted = false;
        if let Some((kind, progress)) = sample.encoder {
            self.encoder_kind = Some(kind);
            if let Some(progress) = progress {
                counted = true;
                self.encoder_figures = true;
                self.fps.add(progress.fps);
                self.bitrate_kbps.add(progress.bitrate_kbps);
                self.speed.add(progress.speed);
                self.drop_frames.add(progress.drop_frames);
                self.dup_frames.add(progress.dup_frames);
            }
        }
        self.source_kbps.add(sample.source_kbps);
        if let Some(output) = &sample.output {
            counted = true;
            if let Some(active) = output.active_links.map(count) {
                self.active_links = Some(match self.active_links {
                    None => (active, active),
                    Some((min, max)) => (min.min(active), max.max(active)),
                });
            }
            self.total_links = output.total_links.map(count).or(self.total_links);
            self.negotiated_latency_ms = output
                .negotiated_latency_ms
                .map(count)
                .or(self.negotiated_latency_ms);
            for link in &output.links {
                self.links
                    .entry(link.interface.clone())
                    .or_default()
                    .add(link);
            }
        }
        if counted {
            self.samples = self.samples.saturating_add(1);
        }
    }

    /// Whether the window has run `interval`.
    pub(crate) fn due(&self, now: Instant, interval: Duration) -> bool {
        now.duration_since(self.started) >= interval
    }

    /// Ends the window (`last`: and the session) and starts the next one: the event to send.
    pub(crate) fn flush(
        &mut self,
        now: Instant,
        wall: SystemTime,
        output: OutputInfo,
        last: bool,
    ) -> StreamMetricsEvent {
        let duration = now.duration_since(self.started).as_millis();
        let duration_ms = u32::try_from(duration)
            .unwrap_or(u32::MAX)
            .clamp(1000, 60_000);
        let samples = self.samples.min(60);
        let encoder = self.encoder_kind.map(|kind| {
            let figures = std::mem::take(&mut self.encoder_figures);
            let drop_frames = self.drop_frames.take().0.filter(|_| figures);
            let dup_frames = self.dup_frames.take().0.filter(|_| figures);
            EncoderMetrics {
                kind: kind.to_owned(),
                fps: self.fps.get(),
                bitrate_kbps: self.bitrate_kbps.get(),
                drop_frames,
                dup_frames,
                speed: self.speed.get(),
            }
        });
        let srtla = output.transport == "srtla";
        let mut links: Vec<LinkMetrics> = Vec::new();
        self.links.retain(|_, link| link.seen);
        for (interface, link) in &mut self.links {
            links.push(link.take(interface, samples));
        }
        let mut event = StreamMetricsEvent {
            stream_id: self.stream_id.clone(),
            session_id: self.id.clone(),
            seq: self.seq,
            window: MetricsWindow {
                start: timestamp(self.start),
                duration_ms,
                samples,
            },
            last,
            encoder,
            source_kbps: self.source_kbps.get(),
            output: OutputMetrics {
                id: output.id,
                transport: output.transport.to_owned(),
                state: output.state.to_owned(),
                negotiated_latency_ms: self.negotiated_latency_ms.filter(|_| srtla),
                active_links: self
                    .active_links
                    .filter(|_| srtla)
                    .map(|(min, max)| LinkCountRange { min, max }),
                total_links: self.total_links.filter(|_| srtla),
                links,
            },
        };
        trim(&mut event, budget());
        self.seq += 1;
        self.start = wall;
        self.started = now;
        self.samples = 0;
        self.fps = Range::default();
        self.bitrate_kbps = Range::default();
        self.speed = Range::default();
        self.source_kbps = Range::default();
        self.active_links = None;
        event
    }
}

/// What the payload may take of [`MESSAGE_BUDGET`]: the envelope around it takes the rest.
pub(crate) fn budget() -> usize {
    let thing = "t".repeat(LONGEST_THING);
    let envelope = Envelope::event(
        &thing,
        super::MODULE,
        EVENT,
        serde_json::Value::Null,
        SystemTime::now(),
    );
    MESSAGE_BUDGET.saturating_sub(envelope.to_bytes().len() - "null".len())
}

/// Keeps at most [`MAX_LINKS`] links, and a payload of at most `budget` bytes: the links
/// connected least are left out first. They're listed most connected first, then by name.
pub(crate) fn trim(event: &mut StreamMetricsEvent, budget: usize) {
    let links = &mut event.output.links;
    links.sort_by(|a, b| {
        b.connected_s
            .cmp(&a.connected_s)
            .then_with(|| a.interface.cmp(&b.interface))
    });
    let mut left_out = links.len().saturating_sub(MAX_LINKS);
    links.truncate(MAX_LINKS);
    while !event.output.links.is_empty() && size(event) > budget {
        event.output.links.pop();
        left_out += 1;
    }
    if left_out > 0 {
        tracing::debug!(stream = %event.stream_id, left_out, "stream.metrics: links left out");
    }
}

fn size(event: &StreamMetricsEvent) -> usize {
    serde_json::to_vec(event).map_or(usize::MAX, |bytes| bytes.len())
}

#[cfg(test)]
pub(super) mod tests;
