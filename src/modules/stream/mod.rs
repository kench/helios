//! The `stream` module (LLD 4): video streams to SRT listeners, run by ffmpeg.
//!
//! Streams read USB cameras (from the usb module, LLD 5), RTMP publishers (`rtmp-ingest`, LLD 4
//! section 4: nginx under systemd, with its publish hook and statistics page in [`rtmp`]) or a
//! test pattern, and go to `direct` SRT outputs or `srtla` ones through `srtla_send` (section 5).
//! Each configured stream is `live` (run whenever its input is there) or `stopped`, from config
//! or `stream.start` / `stream.stop`; `stream.update` changes its source, profile, destination,
//! bitrate, ceiling percentage and recording, checked as `helios.toml` is. Writes are commands
//! only: the `stream` shadow is reported-only (the page "Helios - State Management: Tenets and
//! Practices"). The daemon saves the overrides and gives them back at startup. The module starts
//! ffmpeg when a live stream's input is there, reads its `-progress` output, restarts it with
//! backoff when it exits or stalls, and stops it when the input goes or the stream is stopped.
//!
//! Events on `helios/<thing>/evt/stream`: `stream.connected` (the source became ready),
//! `stream.live`, `stream.disconnected` (with a reason) and, while live, `stream.metrics` (LLD 15:
//! a window of the stream's figures every `metrics_interval_s`; [`metrics`]).
//! Commands: `stream.start`, `stream.stop`, `stream.update` (any settings, whole or not at all;
//! [`update`]) and `stream.status`. `start`, `stop` and `update` answer `{"status": ...}`.

mod addrs;
mod cap;
mod client;
pub(crate) mod control;
pub mod daemon;
mod destination;
#[cfg(test)]
mod e2e;
mod encoder;
mod ffmpeg;
mod inputs;
mod metrics;
mod process;
mod recording;
mod rtmp;
pub(crate) mod settings;
mod srtla;
mod standby;
mod update;
mod v4l2;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::backoff::Backoff;
use crate::modules::usb::{UsbHandle, UsbSnapshot};
use crate::mqtt::envelope::timestamp;
use crate::router::{Outcome, codes};

use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use addrs::Address;
pub use client::StreamClient;
use destination::Destination;
use encoder::{Backend, Signal, Watch};
use ffmpeg::{CameraNodes, Progress};
use process::{Job, JobEvent, JobSpec, Spawner, Tagged};
use rtmp::IngestEvent;
pub use settings::StreamSettings;
use settings::{Output, Profile, Source, Stream};
use srtla::Senders;

/// The module name: commands, events, shadow and config section.
pub const MODULE: &str = "stream";

/// How long ffmpeg gets to stop after SIGTERM.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// No output progress for this long means a stalled job.
const STALL: Duration = Duration::from_secs(10);
/// How long a new job may take to show progress.
const FIRST_PROGRESS: Duration = Duration::from_secs(20);
/// How long a GStreamer encoder may take to connect over SRT (it retries by itself).
const FIRST_CONNECT: Duration = Duration::from_secs(60);
/// This many failures within [`FAILURE_WINDOW`] make a stream `failed`.
const FAILURE_LIMIT: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(600);
/// A job that ran this long resets the restart backoff.
const STABLE_RUN: Duration = Duration::from_secs(300);
/// Log lines kept per stream for `stream.status`.
const LOG_LINES: usize = 20;
/// At most this many `stream.connected` events per stream a minute (a flapping source).
const FLAP_LIMIT: usize = 20;
/// How often `uplinks.json` is written and the shaping cap followed while no sender reports
/// (each sender's statistics do both every second).
const UPLINKS_REFRESH: Duration = Duration::from_secs(30);
/// How often a live stream's figures are sampled for `stream.metrics`.
const METRICS_SAMPLE: Duration = Duration::from_secs(1);
/// Encoder figures go to the shadow at most this often.
const ENCODER_REPORT: Duration = Duration::from_secs(60);
/// A publish the hook accepted this recently stays even if the statistics page doesn't show it
/// yet (nginx asks before it lists the publisher).
const PUBLISH_GRACE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });

/// What a command does to a stream's bitrate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BitrateChange {
    Keep,
    /// Back to the profile's bitrate.
    Profile,
    Override(u32),
}

/// A camera publishing to `rtmp-ingest`.
#[derive(Debug, Clone)]
struct Publisher {
    address: String,
    /// Its video bitrate from the statistics page, smoothed (half the last reading, half the
    /// new one); `None` until nginx has measured one.
    video_kbps: Option<f64>,
    /// When the hook accepted it; `None` if it was found on the statistics page.
    accepted: Option<Instant>,
    /// When it started publishing, for the shadow.
    since: SystemTime,
    /// From the statistics page's metadata, once nginx has it.
    video_codec: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
}

impl Publisher {
    /// Takes the statistics page's description of the stream, keeping what it doesn't give.
    fn describe(&mut self, seen: &rtmp::Seen) {
        if seen.video_codec.is_some() {
            self.video_codec.clone_from(&seen.video_codec);
        }
        self.width = seen.width.or(self.width);
        self.height = seen.height.or(self.height);
    }
}

/// `rtmp-ingest` as the daemon sees it, for the shadow.
#[derive(Debug, Default)]
struct Ingest {
    publishers: BTreeMap<String, Publisher>,
    /// Why the hook or the statistics page last failed; cleared when the page reads again.
    last_error: Option<String>,
}

/// Where a stream is in its life (LLD 4, section 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Stopped,
    WaitingForInput,
    Starting,
    Live,
    Reconnecting,
    Failed,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::WaitingForInput => "waiting_for_input",
            Self::Starting => "starting",
            Self::Live => "live",
            Self::Reconnecting => "reconnecting",
            Self::Failed => "failed",
        }
    }
}

/// The stream module, for the supervisor.
pub struct StreamModule {
    settings: StreamSettings,
    usb: UsbHandle,
    spawner: Arc<dyn Spawner>,
    addresses: Arc<Addresses>,
    formats: Arc<FormatReader>,
    /// Checks the recordings' filesystem and deletes old segments.
    disk: Arc<DiskCheck>,
    /// The net module's view of the uplinks (kinds, metrics, public addresses), from Helios over
    /// the control socket, for standby (LLD 3, section 3.5.1). Empty until Helios sends it.
    uplinks: tokio::sync::watch::Receiver<standby::View>,
    /// The overrides the daemon saved (`{"streams": {"<id>": ...}}`), applied at startup.
    saved: Option<Value>,
}

/// Where uplink addresses come from: rtnetlink, or a fake in tests.
type Addresses = dyn Fn() -> std::io::Result<Vec<Address>> + Send + Sync;

/// The recordings' filesystem: checked for real, or a fake in tests.
type DiskCheck = dyn Fn(&recording::Recording) -> recording::Disk + Send + Sync;

/// How often the recordings' filesystem is checked (and old segments deleted).
const DISK_CHECK: Duration = Duration::from_secs(60);

/// Where a camera's formats come from: V4L2, or a fake in tests.
type FormatReader = dyn Fn(&std::path::Path) -> std::io::Result<Vec<v4l2::Format>> + Send + Sync;

/// The most a report may take of the shadow's 8 KB before the cameras' formats are left out.
const REPORT_BUDGET: usize = 7 * 1024;

/// How often uplink addresses are read again.
const ADDRESS_REFRESH: Duration = Duration::from_secs(5);

impl StreamModule {
    /// The module, following cameras through the usb module's `handle`.
    #[must_use]
    pub fn new(settings: StreamSettings, usb: UsbHandle) -> Self {
        Self {
            settings,
            usb,
            spawner: Arc::new(process::System),
            addresses: Arc::new(addrs::ipv4_addresses),
            formats: Arc::new(v4l2::formats),
            disk: Arc::new(recording::check),
            uplinks: tokio::sync::watch::channel(standby::View::new()).1,
            saved: None,
        }
    }

    /// Starts with the overrides the daemon saved.
    #[must_use]
    pub(crate) fn with_saved(mut self, saved: Option<Value>) -> Self {
        self.saved = saved;
        self
    }

    /// Follows the uplink view the daemon receives from Helios.
    #[must_use]
    pub(crate) fn with_uplinks(
        mut self,
        uplinks: tokio::sync::watch::Receiver<standby::View>,
    ) -> Self {
        self.uplinks = uplinks;
        self
    }

    #[cfg(test)]
    fn with_fakes(
        settings: StreamSettings,
        usb: UsbHandle,
        spawner: Arc<dyn Spawner>,
        addresses: Arc<Addresses>,
    ) -> Self {
        Self {
            settings,
            usb,
            spawner,
            addresses,
            formats: Arc::new(|_| Ok(Vec::new())),
            disk: Arc::new(|_| recording::Disk::default()),
            uplinks: tokio::sync::watch::channel(standby::View::new()).1,
            saved: None,
        }
    }

    #[cfg(test)]
    fn with_formats(mut self, formats: Arc<FormatReader>) -> Self {
        self.formats = formats;
        self
    }

    #[cfg(test)]
    fn with_disk(mut self, disk: Arc<DiskCheck>) -> Self {
        self.disk = disk;
        self
    }
}

impl Module for StreamModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(Streams::new(self).run(ctx))
    }
}

/// A job that's running.
struct Running {
    id: u64,
    job: Box<dyn Job>,
    started: Instant,
    /// When ffmpeg's output time last moved forward, or a GStreamer encoder connected.
    advanced: Option<Instant>,
    out_time_us: Option<i64>,
    backend: Backend,
    watch: Watch,
    /// The run's recording, if it records: its files' name (the UTC start) and when it began.
    recording: Option<(String, SystemTime)>,
}

impl Running {
    /// Whether it's stalled: no progress for too long (ffmpeg), or no SRT connection in time (a
    /// GStreamer encoder, which catches its own stalls once connected).
    fn stalled(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|at| now >= at)
    }

    fn deadline(&self) -> Option<Instant> {
        match (self.backend.reports_progress(), self.advanced) {
            (true, Some(at)) => Some(at + STALL),
            (true, None) => Some(self.started + FIRST_PROGRESS),
            (false, None) => Some(self.started + FIRST_CONNECT),
            (false, Some(_)) => None,
        }
    }
}

/// One stream's state.
struct Entry {
    id: String,
    /// The stream as `helios.toml` defines it.
    configured: Stream,
    /// The stream as it runs: `configured` with `stream.update`'s source, profile and
    /// destination (`output` is then `stream:<id>`, and `streamid` the destination's).
    config: Stream,
    /// A destination set by `stream.update`, and the output it makes.
    destination: Option<(Destination, Output)>,
    /// A `source_ceiling_percent` set by `stream.update`.
    ceiling_override: Option<u32>,
    /// `record` set by `stream.update`.
    record_override: Option<bool>,
    /// Why the last run that should have recorded couldn't.
    record_error: Option<String>,
    /// Whether the stream should be live (`stream.start`, `stream.stop`; reported `desired`).
    desired_live: bool,
    /// The bitrate in use: the override if there is one, else the profile's.
    bitrate_kbps: u32,
    /// A bitrate set by `stream.start` or `stream.update`, which outlasts restarts; `None`
    /// follows the profile, so a changed `bitrate_kbps` in the config applies.
    bitrate_override: Option<u32>,
    /// An adaptive RTMP stream's ceiling from its camera's bitrate, once known.
    source_ceiling: Option<u32>,
    /// A cap below `bitrate_kbps` from the bonded uplinks' shaping rates ([`cap`]), and when it
    /// moves.
    bitrate_cap: Option<u32>,
    cap_follow: cap::Follow,
    /// The camera's video bitrate (smoothed), for the shadow.
    source_kbps: Option<u32>,
    state: State,
    since: SystemTime,
    nodes: Option<CameraNodes>,
    /// The camera, for events and the shadow.
    camera: Value,
    connected: bool,
    connected_at: SystemTime,
    /// Whether this connection's events are suppressed (a flapping source).
    quiet: bool,
    connections: VecDeque<Instant>,
    job: Option<Running>,
    failures: VecDeque<Instant>,
    backoff: Backoff,
    restart_at: Option<Instant>,
    last_error: Option<String>,
    /// Why the stream can't run at all (a missing encoder).
    unusable: Option<String>,
    lines: VecDeque<String>,
    progress: Option<Progress>,
    /// The live session's `stream.metrics` (LLD 15), from going live to stopping.
    metrics: Option<metrics::Session>,
}

impl Entry {
    /// The bitrate the encoder is given: the stream's, or its cap when lower.
    /// The audio's bitrate as the shaping cap counts it: none for a profile without audio.
    fn audio_kbps(&self, settings: &StreamSettings) -> u32 {
        match self.profile(settings) {
            Some(profile) if profile.audio == "none" => 0,
            _ => cap::AUDIO_KBPS,
        }
    }

    fn encoder_kbps(&self) -> u32 {
        self.bitrate_cap
            .map_or(self.bitrate_kbps, |cap| cap.min(self.bitrate_kbps))
    }

    /// Whether the stream should record: `stream.update`'s `record`, else `helios.toml`'s.
    fn record(&self) -> bool {
        self.record_override.unwrap_or(self.configured.record)
    }

    /// The stream's recording, for the shadow.
    fn recording(&self, disk: &recording::Disk) -> Value {
        let run = self.job.as_ref().and_then(|job| job.recording.as_ref());
        let state = if !self.record() {
            "off"
        } else if run.is_some() {
            if disk.full { "disk_full" } else { "recording" }
        } else if self.record_error.is_some() || disk.error.is_some() {
            "error"
        } else if !disk.mounted {
            "unavailable"
        } else if disk.full {
            "disk_full"
        } else {
            "idle"
        };
        let segment = run.and_then(|(name, _)| {
            disk.latest
                .get(&self.id)
                .filter(|latest| latest.starts_with(name.as_str()))
        });
        json!({
            "state": state,
            "files": run.map(|(name, _)| format!("{}/{name}-*.ts", self.id)),
            "segment": segment,
            "since": run.map(|(_, since)| timestamp(*since)),
            "last_error": self.record_error.as_ref().or(disk.error.as_ref()),
        })
    }

    fn set_state(&mut self, state: State) {
        if self.state != state {
            self.state = state;
            self.since = SystemTime::now();
        }
    }

    fn encoder(&self) -> Value {
        self.progress.as_ref().map_or(Value::Null, |p| {
            json!({
                "fps": p.fps, "bitrate_kbps": p.bitrate_kbps, "drop_frames": p.drop_frames,
                "dup_frames": p.dup_frames, "speed": p.speed,
            })
        })
    }

    /// The output it sends to: its destination's, or the configured one.
    fn output<'s>(&'s self, settings: &'s StreamSettings) -> Option<&'s Output> {
        match &self.destination {
            Some((_, output)) => Some(output),
            None => settings.outputs.get(&self.config.output),
        }
    }

    /// Its profile, with the ceiling percentage set by `stream.update`.
    fn profile(&self, settings: &StreamSettings) -> Option<Profile> {
        let mut profile = settings.profiles.get(&self.config.profile)?.clone();
        if let Some(percent) = self.ceiling_override {
            profile.source_ceiling_percent = percent;
        }
        Some(profile)
    }

    /// The destination URL in use, in the Control API's normal form.
    fn destination_url(&self, settings: &StreamSettings) -> Value {
        match &self.destination {
            Some((destination, _)) => json!(destination.url()),
            None => settings
                .outputs
                .get(&self.config.output)
                .map_or(Value::Null, |output| {
                    json!(Destination::of_output(output, &self.config.streamid).url())
                }),
        }
    }

    fn status(&self, settings: &StreamSettings, with_log: bool) -> Value {
        let mut source = source_value(&self.config.source);
        if let (Some(source), Value::Object(camera)) = (source.as_object_mut(), &self.camera) {
            source.extend(camera.clone());
        }
        // Every key, null when not overridden: the shadow only removes a key set to null.
        let overrides = json!({
            "source": (self.config.source != self.configured.source)
                .then(|| source_value(&self.config.source)),
            "profile": (self.config.profile != self.configured.profile)
                .then_some(&self.config.profile),
            "destination": self.destination.as_ref().map(|(destination, _)| destination.url()),
            "source_ceiling_percent": self.ceiling_override,
            "record": self.record_override,
        });
        let mut status = json!({
            "state": self.state.as_str(),
            "since": timestamp(self.since),
            "desired": if self.desired_live { "live" } else { "stopped" },
            "source": source,
            "profile": self.config.profile,
            "bitrate_kbps": self.bitrate_kbps,
            "bitrate_override_kbps": self.bitrate_override,
            "source_kbps": self.source_kbps,
            "bitrate_ceiling_kbps": self.source_ceiling,
            "bitrate_cap_kbps": self.bitrate_cap,
            "bitrate_cap_reason": self.bitrate_cap.map(|_| "shaping"),
            "encoder": self.encoder(),
            "output": self.config.output,
            "destination": self.destination_url(settings),
            "source_ceiling_percent": self.profile(settings).map(|p| p.source_ceiling_percent),
            "last_error": self.last_error.as_ref().or(self.unusable.as_ref()),
            "overrides": overrides,
        });
        if with_log {
            status["log"] = json!(self.lines);
        }
        status
    }
}

/// The module's run: every stream, and what they share.
struct Streams<'a> {
    module: &'a StreamModule,
    entries: Vec<Entry>,
    next_job: u64,
    events_tx: mpsc::UnboundedSender<Tagged>,
    events: mpsc::UnboundedReceiver<Tagged>,
    /// Jobs being stopped, awaited at shutdown.
    stopping: Vec<tokio::task::JoinHandle<()>>,
    reported: Option<(Value, Value, Instant)>,
    senders: Senders,
    sender_stats: mpsc::UnboundedReceiver<(u64, Value)>,
    addresses: Vec<Address>,
    addresses_at: Option<Instant>,
    ingest: Ingest,
    /// ffmpeg's encoders, once listed: a profile set by `stream.update` must find its own.
    encoders: Option<BTreeSet<String>>,
    /// The usb module's latest snapshot, for `inputs`.
    devices: Arc<UsbSnapshot>,
    /// Attached cameras' formats, and the cameras being read.
    formats: inputs::Formats,
    formats_reading: BTreeSet<String>,
    formats_tx: mpsc::UnboundedSender<(String, std::io::Result<Vec<v4l2::Format>>)>,
    formats_rx: mpsc::UnboundedReceiver<(String, std::io::Result<Vec<v4l2::Format>>)>,
    /// Whether the last report left the formats out (logged once, when that starts).
    formats_left_out: bool,
    /// The recordings' filesystem as last checked, when, and whether a check is running.
    disk: recording::Disk,
    disk_at: Option<Instant>,
    disk_checking: bool,
    disk_tx: mpsc::UnboundedSender<recording::Disk>,
    disk_rx: mpsc::UnboundedReceiver<recording::Disk>,
    /// `helios net routes`' status as last read, by interface: the shaping rates.
    shaping: Map<String, Value>,
}

impl<'a> Streams<'a> {
    fn new(module: &'a StreamModule) -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let entries = module
            .settings
            .streams
            .iter()
            .map(|(id, config)| Entry {
                id: id.clone(),
                configured: config.clone(),
                destination: None,
                ceiling_override: None,
                record_override: None,
                record_error: None,
                desired_live: config.desired == "live",
                bitrate_kbps: module
                    .settings
                    .profiles
                    .get(&config.profile)
                    .map_or(0, |profile| profile.bitrate_kbps),
                bitrate_override: None,
                source_ceiling: None,
                bitrate_cap: None,
                cap_follow: cap::Follow::default(),
                source_kbps: None,
                config: config.clone(),
                state: State::Stopped,
                since: SystemTime::now(),
                nodes: None,
                camera: Value::Null,
                connected: false,
                connected_at: SystemTime::now(),
                quiet: false,
                connections: VecDeque::new(),
                job: None,
                failures: VecDeque::new(),
                backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(60)),
                restart_at: None,
                last_error: None,
                unusable: None,
                lines: VecDeque::new(),
                progress: None,
                metrics: None,
            })
            .collect();
        let (stats_tx, sender_stats) = mpsc::unbounded_channel();
        let (formats_tx, formats_rx) = mpsc::unbounded_channel();
        let (disk_tx, disk_rx) = mpsc::unbounded_channel();
        Self {
            module,
            entries,
            next_job: 0,
            events_tx,
            events,
            stopping: Vec::new(),
            reported: None,
            senders: Senders::new(&module.settings, stats_tx),
            sender_stats,
            addresses: Vec::new(),
            addresses_at: None,
            ingest: Ingest::default(),
            encoders: None,
            devices: Arc::default(),
            formats: inputs::Formats::new(),
            formats_reading: BTreeSet::new(),
            formats_tx,
            formats_rx,
            formats_left_out: false,
            disk: recording::Disk::default(),
            disk_at: None,
            disk_checking: false,
            disk_tx,
            disk_rx,
            shaping: Map::new(),
        }
    }

    /// Checks the recordings' filesystem (deleting old segments) off the runtime, every
    /// minute.
    fn check_disk(&mut self, now: Instant) {
        if self.disk_checking || self.disk_at.is_some_and(|at| now < at + DISK_CHECK) {
            return;
        }
        self.disk_checking = true;
        self.disk_at = Some(now);
        let check = Arc::clone(&self.module.disk);
        let settings = self.module.settings.recording.clone();
        let results = self.disk_tx.clone();
        tokio::task::spawn_blocking(move || {
            let _ = results.send(check(&settings));
        });
    }

    /// A check's result. A filesystem that becomes usable again restarts the encoders of
    /// streams that should be recording but aren't (a few seconds' gap in the stream).
    fn disk_checked(&mut self, disk: recording::Disk) {
        self.disk_checking = false;
        let dir = self.module.settings.recording.dir.display().to_string();
        let wanted = self.entries.iter().any(Entry::record);
        if wanted && disk.mounted != self.disk.mounted {
            if disk.mounted {
                tracing::info!(%dir, "recordings: the filesystem is mounted");
            } else {
                tracing::warn!(%dir, "recordings: not a mounted filesystem; not recording");
            }
        }
        if wanted && disk.full && !self.disk.full {
            tracing::warn!(%dir, "recordings: the disk is full and no closed segment is left \
                to delete; new runs won't record");
        }
        if let Some(error) = disk
            .error
            .as_ref()
            .filter(|_| wanted && disk.error != self.disk.error)
        {
            tracing::warn!(%dir, %error, "recordings: can't check the filesystem");
        }
        let usable = disk.usable() && !self.disk.usable();
        self.disk = disk;
        if usable {
            for index in 0..self.entries.len() {
                let entry = &self.entries[index];
                if entry.record()
                    && entry
                        .job
                        .as_ref()
                        .is_some_and(|job| job.recording.is_none())
                {
                    tracing::info!(stream = %entry.id, "restarting the encoder to record");
                    self.stop_job(index);
                }
            }
        }
    }

    /// Reads the formats of each newly attached camera (off the async threads: opening a UVC
    /// device can wake it), and forgets those of cameras gone.
    fn read_formats(&mut self) {
        let mut attached = BTreeSet::new();
        for device in self.devices.values() {
            let Some(node) = inputs::capture_node(device) else {
                continue;
            };
            let key = inputs::format_key(device, node);
            attached.insert(key.clone());
            if self.formats.contains_key(&key) || self.formats_reading.contains(&key) {
                continue;
            }
            self.formats_reading.insert(key.clone());
            let read = Arc::clone(&self.module.formats);
            let path = PathBuf::from("/dev").join(node);
            let results = self.formats_tx.clone();
            tokio::task::spawn_blocking(move || {
                let _ = results.send((key, read(&path)));
            });
        }
        self.formats.retain(|key, _| attached.contains(key));
    }

    fn formats_read(&mut self, key: String, result: std::io::Result<Vec<v4l2::Format>>) {
        self.formats_reading.remove(&key);
        let attached = self.devices.values().any(|device| {
            inputs::capture_node(device).is_some_and(|node| inputs::format_key(device, node) == key)
        });
        if !attached {
            return;
        }
        let formats = match result {
            Ok(formats) => Some(formats),
            Err(error) => {
                tracing::warn!(camera = %key, %error, "couldn't read the camera's formats");
                None
            }
        };
        self.formats.insert(key, formats);
    }

    /// The RTMP keys for `inputs`: `ingest`, every key a stream's configured or current source
    /// takes, and every key publishing.
    fn rtmp_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::from(["ingest".to_owned()]);
        for entry in &self.entries {
            keys.extend(entry.configured.source.rtmp_key());
            keys.extend(entry.config.source.rtmp_key());
        }
        keys.extend(self.ingest.publishers.keys().cloned());
        keys
    }

    /// Whether a stream's input is there: its camera attached, or its RTMP key publishing.
    fn input_ready(&self, entry: &Entry) -> bool {
        match &entry.config.source {
            Source::Test { .. } => true,
            Source::Camera { .. } => entry.nodes.is_some(),
            Source::Rtmp { .. } => entry
                .config
                .source
                .rtmp_key()
                .is_some_and(|key| self.ingest.publishers.contains_key(&key)),
        }
    }

    /// Something from the publish hook or the statistics page.
    fn ingest_event(&mut self, event: IngestEvent) {
        let now = Instant::now();
        match event {
            IngestEvent::Publish {
                key,
                address,
                accept,
            } => {
                let stream = self
                    .entries
                    .iter()
                    .find(|entry| entry.config.source.rtmp_key().as_deref() == Some(key.as_str()));
                let verdict = match stream {
                    None => Err("no stream takes this key"),
                    Some(entry) if entry.unusable.is_some() => Err("its stream can't run"),
                    Some(_) if self.ingest.publishers.contains_key(&key) => {
                        Err("the key is already publishing")
                    }
                    Some(_) => Ok(()),
                };
                match verdict {
                    Ok(()) => {
                        tracing::info!(%key, %address, "RTMP publish accepted");
                        self.ingest.publishers.insert(
                            key,
                            Publisher {
                                address,
                                video_kbps: None,
                                accepted: Some(now),
                                since: SystemTime::now(),
                                video_codec: None,
                                width: None,
                                height: None,
                            },
                        );
                    }
                    Err(why) => tracing::warn!(%key, %address, why, "RTMP publish refused"),
                }
                let _ = accept.send(verdict.is_ok());
            }
            IngestEvent::PublishDone { key } => {
                if self.ingest.publishers.remove(&key).is_some() {
                    tracing::info!(%key, "RTMP publisher stopped");
                }
            }
            IngestEvent::Publishers(Ok(found)) => {
                if self.ingest.last_error.take().is_some() {
                    tracing::info!("rtmp-ingest: nginx's statistics page reads again");
                }
                let recent = |publisher: &Publisher| {
                    publisher
                        .accepted
                        .is_some_and(|at| now.duration_since(at) < PUBLISH_GRACE)
                };
                self.ingest.publishers.retain(|key, publisher| {
                    let keep = found.contains_key(key) || recent(publisher);
                    if !keep {
                        tracing::info!(%key, "RTMP publisher gone (statistics page)");
                    }
                    keep
                });
                for (key, seen) in found {
                    let sample = seen.video_kbps.map(f64::from);
                    if let Some(publisher) = self.ingest.publishers.get_mut(&key) {
                        publisher.describe(&seen);
                        if let Some(sample) = sample {
                            publisher.video_kbps = Some(
                                publisher
                                    .video_kbps
                                    .map_or(sample, |smoothed| (smoothed + sample) / 2.0),
                            );
                        }
                        continue;
                    }
                    let known = self.entries.iter().any(|entry| {
                        entry.config.source.rtmp_key().as_deref() == Some(key.as_str())
                    });
                    if known {
                        tracing::info!(
                            %key, address = %seen.address, "RTMP publisher found (statistics page)"
                        );
                        let connected = Duration::from_millis(seen.connected_ms.unwrap_or(0));
                        let mut publisher = Publisher {
                            address: seen.address.clone(),
                            video_kbps: sample,
                            accepted: None,
                            since: SystemTime::now()
                                .checked_sub(connected)
                                .unwrap_or_else(SystemTime::now),
                            video_codec: None,
                            width: None,
                            height: None,
                        };
                        publisher.describe(&seen);
                        self.ingest.publishers.insert(key, publisher);
                    }
                }
                self.follow_sources();
            }
            IngestEvent::Publishers(Err(error)) | IngestEvent::HookFailed(error) => {
                if self.ingest.last_error.as_ref() != Some(&error) {
                    tracing::warn!(%error, "rtmp-ingest");
                }
                self.ingest.last_error = Some(error);
            }
        }
    }

    /// Writes `<runtime_dir>/uplinks.json` for automatic uplink shaping (LLD 3, section 11.11):
    /// each connected srtla link's figures by interface (`links`), and what the streams set live
    /// whose bond uses each interface send (`stream_kbps`: their own bitrate, not a cap, and
    /// their audio's). Nothing while no sender runs for an srtla output: a configured one, or a stream's
    /// own `srtla://` destination (`stream:<id>`).
    fn write_uplinks(&self) {
        let settings = &self.module.settings;
        if self.senders.is_empty() || !settings.runtime_dir.exists() {
            return;
        }
        let mut stream_kbps: BTreeMap<String, u32> = BTreeMap::new();
        for entry in &self.entries {
            // From the moment it's set live: a stream's own srtla:// destination starts its
            // sender first and its encoder only once the links are up, and the controller's
            // start rate needs the bitrate by then.
            if !entry.desired_live {
                continue;
            }
            // With its audio, as the cap counts it, so the start rate leaves the stream uncapped.
            let sends = entry
                .bitrate_kbps
                .saturating_add(entry.audio_kbps(settings));
            for interface in self.senders.bonded_interfaces(&entry.config.output) {
                let kbps = stream_kbps.entry(interface).or_default();
                *kbps = kbps.saturating_add(sends);
            }
        }
        let at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let body = json!({
            "at": at,
            "links": self.senders.uplink_figures(),
            "stream_kbps": stream_kbps,
        });
        let path = settings.runtime_dir.join("uplinks.json");
        let temporary = path.with_extension("json.tmp");
        let written = std::fs::write(&temporary, format!("{body}\n"))
            .and_then(|()| std::fs::rename(&temporary, &path));
        if let Err(error) = written {
            tracing::debug!(%error, path = %path.display(), "can't write the uplinks' figures");
        }
    }

    /// Each running srtla stream's cap from its bond's shaping rates ([`cap`]), read from
    /// `helios net routes`' status: a reloading encoder takes it at once, ffmpeg slowly, as it
    /// restarts. A stopped stream's cap goes.
    fn follow_shaping(&mut self, now: Instant) {
        let status: Map<String, Value> = std::fs::read(&self.module.settings.shaping_status)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        self.shaping.clone_from(&status);
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            if !entry.desired_live {
                let entry = &mut self.entries[index];
                entry.bitrate_cap = None;
                entry.cap_follow = cap::Follow::default();
                continue;
            }
            let Some(running) = entry.job.as_ref() else {
                continue;
            };
            let reloads = running.backend.reloads();
            let bond = if self.senders.port(&entry.config.output).is_some() {
                self.senders.bonded_interfaces(&entry.config.output)
            } else {
                Vec::new()
            };
            let audio_kbps = entry.audio_kbps(&self.module.settings);
            let target = cap::target(&status, &bond, entry.bitrate_kbps, audio_kbps);
            let (current, bitrate) = (entry.bitrate_cap, entry.bitrate_kbps);
            let entry = &mut self.entries[index];
            let Some(next) =
                entry
                    .cap_follow
                    .decide(current, target, bitrate, reloads, now.into_std())
            else {
                continue;
            };
            entry.bitrate_cap = next;
            tracing::info!(
                stream = %entry.id, cap_kbps = ?next, bitrate_kbps = bitrate,
                "the encoder's bitrate follows the uplinks' shaping"
            );
            if !self.reload_bitrate(index) {
                self.stop_job(index);
            }
        }
    }

    /// Adaptive RTMP streams' ceilings, from their cameras' bitrates: a change of more than 10%
    /// reaches a running encoder as a new range (SIGHUP), so the ceiling doesn't chase noise.
    fn follow_sources(&mut self) {
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            let Some(profile) = entry.profile(&self.module.settings) else {
                continue;
            };
            let source = entry
                .config
                .source
                .rtmp_key()
                .and_then(|key| self.ingest.publishers.get(&key))
                .and_then(|publisher| publisher.video_kbps);
            let Some(source_kbps) = source else {
                continue;
            };
            let target = encoder::source_ceiling(&profile, entry.bitrate_kbps, source_kbps);
            let entry = &mut self.entries[index];
            // Rounded to whole kbps, for the shadow.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let reported = source_kbps.round().clamp(0.0, f64::from(u32::MAX)) as u32;
            entry.source_kbps = Some(reported);
            let Some(target) = target else {
                continue;
            };
            let moved = entry.source_ceiling.is_none_or(|current| {
                u64::from(target.abs_diff(current)) * 10 > u64::from(current)
            });
            if !moved {
                continue;
            }
            tracing::info!(
                stream = %entry.id, source_kbps = reported, ceiling_kbps = target,
                "bitrate ceiling follows the camera"
            );
            entry.source_ceiling = Some(target);
            if entry.job.is_some() {
                self.reload_bitrate(index);
            }
        }
    }

    /// `rtmp_ingest` in the shadow, when it's enabled.
    fn ingest_report(&self) -> Value {
        if !self.module.settings.rtmp_ingest.enabled {
            return Value::Null;
        }
        let publishers: Map<String, Value> = self
            .ingest
            .publishers
            .iter()
            .map(|(key, publisher)| {
                // Rounded to whole kbps, for the shadow.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let kbps = publisher
                    .video_kbps
                    .map(|kbps| kbps.round().clamp(0.0, f64::from(u32::MAX)) as u32);
                (
                    key.clone(),
                    json!({
                        "address": publisher.address,
                        "since": timestamp(publisher.since),
                        "video_codec": publisher.video_codec,
                        "width": publisher.width,
                        "height": publisher.height,
                        "video_kbps": kbps,
                    }),
                )
            })
            .collect();
        json!({
            "state": if self.ingest.last_error.is_some() { "degraded" } else { "ok" },
            "publishers": publishers,
            "last_error": self.ingest.last_error,
        })
    }

    async fn run(mut self, mut ctx: ModuleContext) -> Result<(), ModuleError> {
        let module = self.module;
        let settings = &module.settings;
        if let Some(encoders) = module.spawner.encoders(&settings.ffmpeg).await {
            for entry in &mut self.entries {
                entry.unusable = missing_encoders(settings, &entry.config, &encoders);
            }
            self.encoders = Some(encoders);
        }
        let mut snapshot = module.usb.snapshot();
        let mut refresh = tokio::time::interval(UPLINKS_REFRESH);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sample = tokio::time::interval(METRICS_SAMPLE);
        sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut commands_open = true;
        let (ingest_tx, mut ingest_rx) = mpsc::unbounded_channel();
        let ingest_cancel = ctx.cancel.child_token();
        let ingest_task = settings.rtmp_ingest.enabled.then(|| {
            let ingest = &settings.rtmp_ingest;
            tokio::spawn(rtmp::run(
                ingest.hook_port,
                ingest.stat_url.clone(),
                ingest_tx,
                ingest_cancel.clone(),
            ))
        });
        // The first check before any stream starts, so a stream resuming at once records.
        let check = Arc::clone(&module.disk);
        let recording = settings.recording.clone();
        self.disk = tokio::task::spawn_blocking(move || check(&recording))
            .await
            .unwrap_or_default();
        self.disk_at = Some(Instant::now());
        // The saved overrides apply before the first pass, so a stream saved as stopped doesn't
        // start for a moment.
        if let Some(saved) = &module.saved {
            self.resume(saved, &ctx);
        }
        loop {
            let devices = snapshot.borrow_and_update().clone();
            self.devices = Arc::clone(&devices);
            self.read_formats();
            let now = Instant::now();
            self.check_disk(now);
            self.reconcile_senders(&devices, now);
            for index in 0..self.entries.len() {
                self.reconcile(index, &devices, now, &ctx);
            }
            self.follow_sessions(now, &ctx);
            self.report(&ctx);
            let wake = self.next_wake(now);
            let sampling = self.entries.iter().any(|entry| entry.metrics.is_some());
            tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => break,
                command = ctx.commands.recv(), if commands_open => match command {
                    Some(pending) => {
                        let outcome = self.command(&pending.command.name, &pending.command.args, &ctx);
                        pending.respond(outcome);
                    }
                    None => commands_open = false,
                },
                changed = snapshot.changed() => {
                    if changed.is_err() {
                        return Err(ModuleError("the usb module's snapshot closed".into()));
                    }
                    // A USB network device came or went: read uplink addresses again now.
                    self.addresses_at = None;
                }
                Some(tagged) = self.events.recv() => self.job_event(tagged, &ctx),
                Some(event) = ingest_rx.recv() => self.ingest_event(event),
                Some((key, result)) = self.formats_rx.recv() => self.formats_read(key, result),
                Some(disk) = self.disk_rx.recv() => self.disk_checked(disk),
                Some((job, snapshot)) = self.sender_stats.recv() => {
                    self.senders.stats(job, snapshot, Instant::now());
                    self.write_uplinks();
                    self.follow_shaping(Instant::now());
                }
                _ = refresh.tick() => {
                    self.write_uplinks();
                    self.follow_shaping(Instant::now());
                }
                _ = sample.tick(), if sampling => self.sample_metrics(Instant::now(), &ctx),
                () = tokio::time::sleep_until(wake) => {}
            }
        }
        ingest_cancel.cancel();
        if let Some(task) = ingest_task {
            let _ = task.await;
        }
        self.shutdown(&ctx).await;
        Ok(())
    }

    /// Brings one stream in line with whether it should be live, its camera and its job.
    fn reconcile(
        &mut self,
        index: usize,
        devices: &UsbSnapshot,
        now: Instant,
        ctx: &ModuleContext,
    ) {
        let entry = &mut self.entries[index];
        let (nodes, camera) = resolve(&entry.config.source, devices);
        entry.nodes = nodes;
        if camera != Value::Null {
            entry.camera = camera;
        }
        if !entry.desired_live {
            self.stop_job(index);
            self.disconnect(index, "stopped", ctx);
            self.entries[index].set_state(State::Stopped);
            return;
        }
        if let Some(reason) = self.entries[index].unusable.clone() {
            self.entries[index].last_error = Some(reason);
            self.entries[index].set_state(State::Failed);
            return;
        }
        if self.entries[index].state == State::Failed {
            return;
        }
        let rtmp_key = self.entries[index].config.source.rtmp_key();
        if let Some(publisher) = rtmp_key
            .as_ref()
            .and_then(|key| self.ingest.publishers.get(key))
        {
            self.entries[index].camera = json!({"key": rtmp_key, "publisher": publisher.address});
        }
        if !self.input_ready(&self.entries[index]) {
            self.stop_job(index);
            let reason = if rtmp_key.is_some() {
                "publish_done"
            } else {
                "camera_removed"
            };
            self.disconnect(index, reason, ctx);
            let entry = &mut self.entries[index];
            entry.restart_at = None;
            // The next camera starts from the stream's own ceiling until it's measured.
            entry.source_ceiling = None;
            entry.source_kbps = None;
            entry.set_state(State::WaitingForInput);
            return;
        }
        self.connect(index, ctx);
        let stalled = self.entries[index].job.as_ref().map(|running| {
            (
                running.stalled(now),
                running.backend,
                running.advanced.is_some(),
            )
        });
        match stalled {
            Some((true, backend, advanced)) => {
                let name = backend.name();
                tracing::warn!(stream = %self.entries[index].id, "{name} stalled; restarting it");
                self.stop_job(index);
                let reason = if backend.reports_progress() || advanced {
                    format!("{name} stopped making progress")
                } else {
                    format!("{name} didn't connect over SRT in time")
                };
                self.failed_run(index, reason, now, ctx);
                return;
            }
            Some((false, ..)) => return,
            None => {}
        }
        let entry = &mut self.entries[index];
        if entry.restart_at.is_some_and(|at| at > now) {
            entry.set_state(State::Reconnecting);
            return;
        }
        // An srtla output must carry traffic before ffmpeg can connect through it.
        let output = &entry.config.output;
        if self.senders.port(output).is_some() && !self.senders.state(output, now).carries() {
            let waiting = format!(
                "waiting for output {output}: {}",
                self.senders.state(output, now).as_str()
            );
            let problem = self.senders.problem(output, now);
            let entry = &mut self.entries[index];
            if entry.state != State::Reconnecting {
                entry.set_state(State::Starting);
            }
            match problem {
                // A stuck sender says why, replacing the plain "waiting" note.
                Some(problem) => entry.last_error = Some(format!("{waiting} ({problem})")),
                None => {
                    entry.last_error.get_or_insert(waiting);
                }
            }
            return;
        }
        self.start_job(index, ctx);
    }

    /// The outputs live streams need now, and the senders for them; reads uplink addresses
    /// again every few seconds while any sender is wanted.
    fn reconcile_senders(&mut self, devices: &UsbSnapshot, now: Instant) {
        let wanted: Vec<&str> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.desired_live
                    && entry.unusable.is_none()
                    && entry.state != State::Failed
                    && self.input_ready(entry)
            })
            .map(|entry| entry.config.output.as_str())
            .filter(|output| self.senders.port(output).is_some())
            .collect();
        if !wanted.is_empty()
            && self
                .addresses_at
                .is_none_or(|at| now.duration_since(at) >= ADDRESS_REFRESH)
        {
            match (self.module.addresses)() {
                Ok(addresses) => self.addresses = addresses,
                Err(error) => tracing::warn!(%error, "can't read interface addresses"),
            }
            self.addresses_at = Some(now);
        }
        let wanted: Vec<String> = wanted.into_iter().map(str::to_owned).collect();
        let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
        let view = self.module.uplinks.borrow().clone();
        self.senders.reconcile(
            &wanted,
            devices,
            &self.addresses,
            &view,
            now,
            srtla::Spawning {
                spawner: self.module.spawner.as_ref(),
                events: &self.events_tx,
                next_job: &mut self.next_job,
            },
        );
    }

    fn start_job(&mut self, index: usize, ctx: &ModuleContext) {
        let module = self.module;
        let settings = &module.settings;
        let entry = &self.entries[index];
        let (Some(profile), Some(output)) = (entry.profile(settings), entry.output(settings))
        else {
            return;
        };
        // The run records if the stream should and the filesystem is usable; a recording that
        // can't start never keeps the stream from starting.
        let recording = &settings.recording;
        let mut record_error = None;
        let run = (entry.record() && self.disk.usable())
            .then(|| recording.files(&entry.id, SystemTime::now()))
            .and_then(|(dir, name, pattern)| match std::fs::create_dir_all(&dir) {
                Ok(()) => Some((name, pattern)),
                Err(error) => {
                    record_error = Some(format!("can't create {}: {error}", dir.display()));
                    None
                }
            });
        let target = ffmpeg::Target {
            output,
            streamid: &entry.config.streamid,
            sender_port: self.senders.port(&entry.config.output),
            record: run.as_ref().map(|(_, pattern)| ffmpeg::Record {
                pattern,
                segment_s: recording.segment_s,
            }),
        };
        let url = entry.config.source.rtmp_key().map(|key| {
            format!(
                "rtmp://127.0.0.1:{}/{}/{key}",
                settings.rtmp_ingest.port,
                rtmp::APP
            )
        });
        let input = match (&entry.config.source, entry.nodes.as_ref(), url.as_deref()) {
            (Source::Test { size, fps }, _, _) => encoder::Input::Test { size, fps: *fps },
            (Source::Camera { .. }, Some(nodes), _) => encoder::Input::Camera(nodes),
            (Source::Rtmp { .. }, _, Some(url)) => encoder::Input::Rtmp(url),
            _ => return,
        };
        let range = encoder::Range::new(&profile, entry.encoder_kbps(), entry.source_ceiling);
        let plan = encoder::plan(settings, &entry.id, &profile, target, input, range);
        let backend = profile.encoder;
        if let Err(error) = write_files(&plan.files) {
            let message = format!("can't write {}'s files: {error}", backend.name());
            self.failed_run(index, message, Instant::now(), ctx);
            return;
        }
        let recording = run.map(|(name, _)| (name, SystemTime::now()));
        if let Some(error) = &record_error {
            tracing::warn!(stream = %entry.id, %error, "not recording this run");
        }
        let spec = JobSpec {
            name: entry.id.clone(),
            program: plan.program,
            args: plan.args,
            env: plan.env,
        };
        self.next_job += 1;
        let id = self.next_job;
        let entry = &mut self.entries[index];
        entry.restart_at = None;
        entry.record_error = record_error;
        match module.spawner.spawn(&spec, id, self.events_tx.clone()) {
            Ok(job) => {
                tracing::info!(
                    stream = %entry.id, encoder = backend.name(),
                    recording = recording.as_ref().map(|(name, _)| name.as_str()),
                    "encoder started"
                );
                entry.job = Some(Running {
                    id,
                    job,
                    started: Instant::now(),
                    advanced: None,
                    out_time_us: None,
                    backend,
                    watch: Watch::new(backend),
                    recording,
                });
                entry.progress = None;
                if entry.state != State::Reconnecting {
                    entry.set_state(State::Starting);
                }
            }
            Err(error) => {
                let message = format!("can't start {}: {error}", spec.program.display());
                self.failed_run(index, message, Instant::now(), ctx);
            }
        }
    }

    /// Stops the stream's job, if it has one, without waiting for it.
    fn stop_job(&mut self, index: usize) {
        if let Some(mut running) = self.entries[index].job.take() {
            self.stopping.push(tokio::spawn(
                async move { running.job.stop(STOP_GRACE).await },
            ));
            self.stopping.retain(|task| !task.is_finished());
        }
    }

    /// A run ended badly: back off, or give up after too many failures.
    fn failed_run(&mut self, index: usize, reason: String, now: Instant, ctx: &ModuleContext) {
        let entry = &mut self.entries[index];
        entry.last_error = Some(reason);
        entry.progress = None;
        entry.failures.push_back(now);
        entry
            .failures
            .retain(|at| now.duration_since(*at) < FAILURE_WINDOW);
        if entry.failures.len() >= FAILURE_LIMIT {
            tracing::warn!(stream = %entry.id, "too many failures; stream failed");
            entry.restart_at = None;
            entry.set_state(State::Failed);
            self.disconnect(index, "failed", ctx);
            return;
        }
        let delay = entry.backoff.next_delay();
        entry.restart_at = Some(now + delay);
        entry.set_state(State::Reconnecting);
    }

    fn connect(&mut self, index: usize, ctx: &ModuleContext) {
        let entry = &mut self.entries[index];
        if entry.connected {
            return;
        }
        let now = Instant::now();
        entry.connected = true;
        entry.connected_at = SystemTime::now();
        entry.connections.push_back(now);
        entry
            .connections
            .retain(|at| now.duration_since(*at) < Duration::from_secs(60));
        entry.quiet = entry.connections.len() > FLAP_LIMIT;
        if !entry.quiet {
            let payload = json!({
                "stream_id": entry.id,
                "source": entry.status(&self.module.settings, false)["source"],
            });
            ctx.mqtt.publish_event(MODULE, "stream.connected", payload);
        }
    }

    fn disconnect(&mut self, index: usize, reason: &str, ctx: &ModuleContext) {
        let entry = &mut self.entries[index];
        if !entry.connected {
            return;
        }
        entry.connected = false;
        if !entry.quiet {
            let ran = entry.connected_at.elapsed().unwrap_or_default().as_secs();
            let payload = json!({"stream_id": entry.id, "reason": reason, "connected_s": ran});
            ctx.mqtt
                .publish_event(MODULE, "stream.disconnected", payload);
        }
    }

    fn job_event(&mut self, tagged: Tagged, ctx: &ModuleContext) {
        if self.senders.job_event(&tagged, Instant::now()) {
            return;
        }
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.job.as_ref().is_some_and(|job| job.id == tagged.job))
        else {
            return; // a job already replaced or stopped
        };
        let now = Instant::now();
        match tagged.event {
            JobEvent::Stdout(line) => self.job_line(index, &line, true, now, ctx),
            JobEvent::Stderr(line) => self.job_line(index, &line, false, now, ctx),
            JobEvent::Exited(code) => {
                let entry = &mut self.entries[index];
                let Some(running) = entry.job.take() else {
                    return;
                };
                if now.duration_since(running.started) >= STABLE_RUN {
                    entry.backoff.reset();
                }
                let last = entry.lines.back().cloned();
                let name = running.backend.name();
                let reason = match (code, last) {
                    (_, Some(line)) => format!("{name} exited ({}): {line}", exit_text(code)),
                    (code, None) => format!("{name} exited ({})", exit_text(code)),
                };
                tracing::warn!(stream = %entry.id, %reason, "encoder exited");
                self.failed_run(index, reason, now, ctx);
            }
        }
    }

    /// A line of a stream job's output: ffmpeg's progress (stdout), or log lines, which for a
    /// GStreamer encoder include its SRT connection.
    fn job_line(
        &mut self,
        index: usize,
        line: &str,
        stdout: bool,
        now: Instant,
        ctx: &ModuleContext,
    ) {
        let entry = &mut self.entries[index];
        let Some(running) = entry.job.as_mut() else {
            return;
        };
        let signal = if stdout {
            running.watch.stdout(line)
        } else {
            running.watch.stderr(line)
        };
        let backend = running.backend;
        let advanced = match signal {
            Some(Signal::Progress(progress)) => {
                let moved = progress
                    .out_time_us
                    .is_some_and(|t| Some(t) > running.out_time_us);
                if moved {
                    running.out_time_us = progress.out_time_us;
                    running.advanced = Some(now);
                }
                entry.progress = Some(progress);
                moved
            }
            Some(Signal::Connected) => {
                running.advanced = Some(now);
                true
            }
            None => false,
        };
        // ffmpeg's stdout is its progress; everything else is kept for stream.status.
        if !(stdout && backend.reports_progress()) {
            tracing::debug!(stream = %entry.id, "{}: {line}", backend.name());
            if entry.lines.len() == LOG_LINES {
                entry.lines.pop_front();
            }
            entry.lines.push_back(line.to_owned());
        }
        if advanced && entry.state != State::Live {
            entry.set_state(State::Live);
            entry.last_error = None;
            if !entry.quiet {
                let payload = json!({
                    "stream_id": entry.id, "profile": entry.config.profile,
                    "bitrate_kbps": entry.bitrate_kbps, "output": entry.config.output,
                    "active_links": self.senders.active_links(&entry.config.output),
                });
                ctx.mqtt.publish_event(MODULE, "stream.live", payload);
            }
        }
    }

    fn command(&mut self, name: &str, args: &Value, ctx: &ModuleContext) -> Outcome {
        if name == "update" {
            return self.update(args, ctx);
        }
        let id = args.get("stream_id").and_then(Value::as_str);
        if name == "status" {
            return match id {
                None => Outcome::Ok(self.statuses(true)),
                Some(id) => match self.entries.iter().find(|entry| entry.id == id) {
                    Some(entry) => Outcome::Ok(entry.status(&self.module.settings, true)),
                    None => Outcome::error(codes::INVALID_MESSAGE, format!("no stream {id:?}")),
                },
            };
        }
        if !matches!(name, "start" | "stop") {
            return Outcome::error(
                codes::UNKNOWN_COMMAND,
                format!("unknown stream command {name}"),
            );
        }
        let id = match update::StreamArgs::parse(name, args) {
            Ok(args) => args.stream_id,
            Err(why) => return Outcome::error(codes::INVALID_MESSAGE, why),
        };
        let Some(index) = self.entries.iter().position(|entry| entry.id == id) else {
            return Outcome::error(codes::INVALID_MESSAGE, format!("no stream {id:?}"));
        };
        self.set_live(index, name == "start", BitrateChange::Keep);
        Outcome::Ok(json!({"status": self.entries[index].status(&self.module.settings, false)}))
    }

    /// Live or stopped, from a command or the saved overrides. Starting a failed stream gives it a new
    /// chance; a new bitrate restarts a running job.
    fn set_live(&mut self, index: usize, live: bool, bitrate: BitrateChange) {
        let entry = &mut self.entries[index];
        entry.desired_live = live;
        if live && entry.state == State::Failed && entry.unusable.is_none() {
            entry.failures.clear();
            entry.restart_at = None;
            entry.backoff.reset();
            entry.set_state(State::Stopped);
        }
        let profile_kbps = self
            .module
            .settings
            .profiles
            .get(&entry.config.profile)
            .map_or(entry.bitrate_kbps, |profile| profile.bitrate_kbps);
        entry.bitrate_override = match bitrate {
            BitrateChange::Keep => return,
            BitrateChange::Profile => None,
            BitrateChange::Override(bitrate) => Some(bitrate),
        };
        let bitrate = entry.bitrate_override.unwrap_or(profile_kbps);
        if bitrate != entry.bitrate_kbps {
            entry.bitrate_kbps = bitrate;
            if !self.reload_bitrate(index) {
                self.stop_job(index);
            }
        }
    }

    /// Gives a running GStreamer encoder the stream's new bitrate range (rewritten file, then
    /// SIGHUP); `false` if the job must restart instead (ffmpeg, or no job).
    fn reload_bitrate(&mut self, index: usize) -> bool {
        let settings = &self.module.settings;
        let entry = &self.entries[index];
        let (Some(running), Some(profile), Some(output)) = (
            entry.job.as_ref(),
            entry.profile(settings),
            entry.output(settings),
        ) else {
            return false;
        };
        if !running.backend.reloads() {
            return false;
        }
        let range = encoder::Range::new(&profile, entry.encoder_kbps(), entry.source_ceiling);
        let file = encoder::range_file(
            settings,
            running.backend,
            &entry.id,
            range,
            output.latency_ms,
        );
        match write_files(std::slice::from_ref(&file)) {
            Ok(()) => {
                tracing::info!(
                    stream = %entry.id, min_kbps = range.min_kbps, max_kbps = range.max_kbps,
                    "new bitrate range for {}", running.backend.name()
                );
                running.job.reload();
                true
            }
            Err(error) => {
                tracing::warn!(stream = %entry.id, %error, "can't write the bitrate range; restarting");
                false
            }
        }
    }

    /// After a change of source, profile or destination: the job stops (the next pass starts it
    /// with the new settings) and what came from the old ones is forgotten.
    fn reconfigure(&mut self, index: usize, ctx: &ModuleContext) {
        let settings = &self.module.settings;
        self.stop_job(index);
        self.disconnect(index, "reconfigured", ctx);
        let encoders = self.encoders.as_ref();
        let entry = &mut self.entries[index];
        entry.nodes = None;
        entry.camera = Value::Null;
        entry.source_ceiling = None;
        entry.source_kbps = None;
        entry.progress = None;
        entry.last_error = None;
        entry.restart_at = None;
        entry.failures.clear();
        entry.backoff.reset();
        entry.unusable =
            encoders.and_then(|encoders| missing_encoders(settings, &entry.config, encoders));
        if entry.state == State::Failed {
            entry.set_state(State::Stopped);
        }
        // The bitrate follows the new profile; an override outside its limits goes.
        if let Some(profile) = settings.profiles.get(&entry.config.profile) {
            let limits = profile.min_bitrate_kbps..=profile.max_bitrate_kbps;
            if entry
                .bitrate_override
                .is_some_and(|kbps| profile.video == "copy" || !limits.contains(&kbps))
            {
                entry.bitrate_override = None;
            }
            entry.bitrate_kbps = entry.bitrate_override.unwrap_or(profile.bitrate_kbps);
        }
    }

    /// Checks a stream's new source or profile as `helios.toml`'s are checked, and that ffmpeg
    /// has the profile's encoders and no other stream takes the RTMP key.
    fn check(&self, index: usize, candidate: &Stream) -> Result<(), String> {
        let settings = &self.module.settings;
        let entry = &self.entries[index];
        settings.check_stream(&entry.id, candidate)?;
        if let Some(key) = candidate.source.rtmp_key()
            && let Some(other) = self.entries.iter().find(|other| {
                other.id != entry.id && other.config.source.rtmp_key().as_ref() == Some(&key)
            })
        {
            return Err(format!(
                "{}: stream {} already takes RTMP key {key:?}",
                entry.id, other.id
            ));
        }
        if let Some(missing) = self
            .encoders
            .as_ref()
            .and_then(|encoders| missing_encoders(settings, candidate, encoders))
        {
            return Err(missing);
        }
        Ok(())
    }

    /// The destination `url` asks for: `None` for the configured one (a URL equal to it).
    fn destination_for(
        &self,
        index: usize,
        url: &str,
    ) -> Result<Option<(Destination, Output)>, String> {
        let settings = &self.module.settings;
        let entry = &self.entries[index];
        let destination = Destination::parse(url)?;
        let Some(base) = settings.outputs.get(&entry.configured.output) else {
            return Err(format!("no output {:?}", entry.configured.output));
        };
        if destination.url() == Destination::of_output(base, &entry.configured.streamid).url() {
            return Ok(None);
        }
        let output = destination.output(base, &settings.srtla_uplinks);
        if output.mode == "srtla" && output.uplinks.is_empty() {
            return Err(
                "an srtla:// destination needs uplinks: modules.stream.srtla_uplinks is empty"
                    .into(),
            );
        }
        Ok(Some((destination, output)))
    }

    /// Points the stream at `destination` (`None`: the configured output), with its own sender
    /// if it's SRTLA.
    fn set_destination(&mut self, index: usize, destination: Option<(Destination, Output)>) {
        let settings = &self.module.settings;
        let entry = &mut self.entries[index];
        let name = format!("stream:{}", entry.id);
        let sender = destination
            .as_ref()
            .filter(|(_, output)| output.mode == "srtla")
            .and_then(|(_, output)| {
                Some((output.clone(), settings.stream_sender_port(&entry.id)?))
            });
        match &destination {
            Some((url, _)) => {
                entry.config.output.clone_from(&name);
                entry.config.streamid = url
                    .streamid
                    .clone()
                    .unwrap_or_else(|| entry.configured.streamid.clone());
            }
            None => {
                entry.config.output.clone_from(&entry.configured.output);
                entry.config.streamid.clone_from(&entry.configured.streamid);
            }
        }
        entry.destination = destination;
        self.senders.set_dynamic(&name, sender);
    }

    /// A new ceiling percentage: the ceiling is worked out again from the camera's bitrate, and
    /// a running GStreamer encoder takes it without a restart.
    fn set_ceiling(&mut self, index: usize, percent: Option<u32>) {
        let entry = &mut self.entries[index];
        entry.ceiling_override = percent;
        entry.source_ceiling = None;
        self.follow_sources();
        let entry = &self.entries[index];
        if entry.source_ceiling.is_none() && entry.job.is_some() && !self.reload_bitrate(index) {
            self.stop_job(index);
        }
    }

    /// Starts a live stream's metrics session, and ends one (with its final window) when the
    /// stream stops, loses its input or fails. Reconnecting and starting again inside a live
    /// stream keep the session.
    fn follow_sessions(&mut self, now: Instant, ctx: &ModuleContext) {
        if !self.module.settings.metrics {
            return;
        }
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            let ended = matches!(
                entry.state,
                State::Stopped | State::WaitingForInput | State::Failed
            );
            if entry.metrics.is_none() && entry.state == State::Live {
                let session = metrics::Session::new(&entry.id, now, SystemTime::now());
                self.entries[index].metrics = Some(session);
            } else if ended && entry.metrics.is_some() {
                let output = self.metrics_output(entry, now);
                let entry = &mut self.entries[index];
                if let Some(mut session) = entry.metrics.take() {
                    let event = session.flush(now, SystemTime::now(), output, true);
                    publish_metrics(ctx, &event);
                }
            }
        }
    }

    /// Samples every live session's figures (once a second), and sends the windows that are due.
    fn sample_metrics(&mut self, now: Instant, ctx: &ModuleContext) {
        let interval = self.module.settings.metrics_interval();
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            if entry.metrics.is_none() {
                continue;
            }
            let output = self.metrics_sample(entry, &ctx.sysfs);
            let info = self.metrics_output(entry, now);
            let entry = &mut self.entries[index];
            let encoder = entry
                .job
                .as_ref()
                .map(|running| (running.backend.name(), entry.progress.as_ref()));
            let sample = metrics::Sample {
                encoder,
                source_kbps: entry.source_kbps.map(f64::from),
                output,
            };
            let Some(session) = entry.metrics.as_mut() else {
                continue;
            };
            session.add(&sample);
            if session.due(now, interval) {
                let event = session.flush(now, SystemTime::now(), info, false);
                publish_metrics(ctx, &event);
            }
        }
    }

    /// A stream's srtla output's figures for one sample, with each link's kind, Wi-Fi signal,
    /// shaping rate and the interface's kernel counters.
    fn metrics_sample(
        &self,
        entry: &Entry,
        sysfs: &std::path::Path,
    ) -> Option<metrics::OutputSample> {
        let mut sample = self.senders.sample(&entry.config.output)?;
        let view = self.module.uplinks.borrow();
        for link in &mut sample.links {
            let uplink = view.get(&link.interface);
            link.kind = uplink.map_or_else(|| "other".to_owned(), |uplink| uplink.kind.clone());
            link.wifi_signal_dbm = uplink
                .filter(|uplink| uplink.kind == "wifi")
                .and_then(|uplink| uplink.signal_dbm);
            link.shaping_rate_kbps = self
                .shaping
                .get(&link.interface)
                .filter(|status| status.get("state").and_then(Value::as_str) == Some("applied"))
                .and_then(|status| status.get("rate_kbps")?.as_u64())
                .and_then(|kbps| u32::try_from(kbps).ok());
            link.tx_bytes = interface_counter(sysfs, &link.interface, "tx_bytes");
            link.tx_dropped = interface_counter(sysfs, &link.interface, "tx_dropped");
        }
        Some(sample)
    }

    /// The output a stream sends to, for `stream.metrics`: a stream's own destination is
    /// `destination` (its output's name, `stream:<id>`, isn't a valid output ID there).
    fn metrics_output(&self, entry: &Entry, now: Instant) -> metrics::OutputInfo {
        let name = &entry.config.output;
        let id = if entry.destination.is_some() {
            "destination".to_owned()
        } else {
            name.clone()
        };
        if self.senders.port(name).is_some() {
            let state = match self.senders.state(name, now) {
                srtla::OutputState::Stopped => "down",
                state => state.as_str(),
            };
            return metrics::OutputInfo {
                id,
                transport: "srtla",
                state,
            };
        }
        let state = match entry.state {
            State::Live => "up",
            State::Starting => "starting",
            _ => "down",
        };
        metrics::OutputInfo {
            id,
            transport: "srt",
            state,
        }
    }

    fn statuses(&self, with_log: bool) -> Value {
        Value::Object(
            self.entries
                .iter()
                .map(|entry| {
                    let mut status = entry.status(&self.module.settings, with_log);
                    status["recording"] = entry.recording(&self.disk);
                    (entry.id.clone(), status)
                })
                .collect(),
        )
    }

    /// Reports the shadow: state changes at once, encoder figures at most once a minute.
    fn report(&mut self, ctx: &ModuleContext) {
        let now = Instant::now();
        let streams = self.statuses(false);
        let mut quiet_streams = streams.clone();
        if let Some(streams) = quiet_streams.as_object_mut() {
            for status in streams.values_mut() {
                if let Some(status) = status.as_object_mut() {
                    status.remove("encoder");
                }
            }
        }
        // Encoder and per-link figures change all the time: they wait for the interval.
        let ingest = self.ingest_report();
        let profiles = inputs::profiles(&self.module.settings);
        let keys = self.rtmp_keys();
        let settings = &self.module.settings;
        let mut inputs = inputs::inputs(settings, &self.devices, &self.formats, &keys, true);
        let dir = &settings.recording.dir;
        let mut full = json!({
            "streams": streams, "outputs": self.outputs_report(now, false), "rtmp_ingest": ingest,
            "profiles": profiles, "inputs": inputs, "recording": self.disk.report(dir, true),
        });
        let too_big = full.to_string().len() > REPORT_BUDGET;
        if too_big {
            inputs = inputs::inputs(settings, &self.devices, &self.formats, &keys, false);
            full["inputs"] = inputs.clone();
        }
        if too_big != self.formats_left_out {
            if too_big {
                tracing::warn!(
                    "the stream shadow is near AWS IoT's 8 KB: cameras' formats left out"
                );
            }
            self.formats_left_out = too_big;
        }
        let significant = json!({
            "streams": quiet_streams, "outputs": self.outputs_report(now, true),
            "rtmp_ingest": ingest, "profiles": profiles, "inputs": inputs,
            "recording": self.disk.report(dir, false),
        });
        let due = match &self.reported {
            None => true,
            Some((last_significant, last_full, at)) => {
                *last_significant != significant
                    || (*last_full != full && at.elapsed() >= ENCODER_REPORT)
            }
        };
        if due {
            let reported: Map<String, Value> = full.as_object().cloned().unwrap_or_default();
            ctx.shadows.report(MODULE, reported);
            self.reported = Some((significant, full, Instant::now()));
        }
    }

    /// The senders' report, with `null` for each stream's destination sender that isn't there:
    /// the shadow keeps a nested key until it's set to `null`.
    fn outputs_report(&self, now: Instant, significant: bool) -> Value {
        let mut outputs = self.senders.report(now, significant);
        if let Some(outputs) = outputs.as_object_mut() {
            for entry in &self.entries {
                outputs
                    .entry(format!("stream:{}", entry.id))
                    .or_insert(Value::Null);
            }
        }
        outputs
    }

    /// The next time something needs looking at: a restart, a stall check, or a pending
    /// encoder report.
    fn next_wake(&self, now: Instant) -> Instant {
        let mut wake = now + Duration::from_secs(3600);
        for entry in &self.entries {
            if let Some(at) = entry.restart_at {
                wake = wake.min(at);
            }
            if let Some(at) = entry.job.as_ref().and_then(Running::deadline) {
                wake = wake.min(at);
            }
        }
        if let Some((_, _, at)) = &self.reported {
            wake = wake.min((*at + ENCODER_REPORT).max(now + Duration::from_secs(1)));
        }
        if let Some(at) = self.senders.next_wake() {
            wake = wake.min(at.max(now + Duration::from_millis(100)));
        }
        if let Some(at) = self.addresses_at {
            wake = wake.min(at + ADDRESS_REFRESH);
        }
        if let Some(at) = self.disk_at.filter(|_| !self.disk_checking) {
            wake = wake.min(at + DISK_CHECK);
        }
        wake
    }

    async fn shutdown(&mut self, ctx: &ModuleContext) {
        for index in 0..self.entries.len() {
            self.stop_job(index);
            self.disconnect(index, "stopped", ctx);
            self.entries[index].set_state(State::Stopped);
        }
        self.follow_sessions(Instant::now(), ctx);
        for task in self.stopping.drain(..) {
            let _ = task.await;
        }
        self.senders.shutdown().await;
        self.report(ctx);
    }
}

/// Publishes a `stream.metrics` window.
fn publish_metrics(ctx: &ModuleContext, event: &metrics::StreamMetricsEvent) {
    match serde_json::to_value(event) {
        Ok(payload) => ctx.mqtt.publish_event(MODULE, metrics::EVENT, payload),
        Err(error) => tracing::warn!(%error, "can't encode stream.metrics"),
    }
}

/// An interface's kernel counter (`<sysfs>/class/net/<interface>/statistics/<name>`), if it
/// reads.
fn interface_counter(sysfs: &std::path::Path, interface: &str, name: &str) -> Option<u64> {
    if interface.is_empty() || interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    let path = sysfs
        .join("class/net")
        .join(interface)
        .join("statistics")
        .join(name);
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Writes a job's files (a GStreamer encoder's pipeline and bitrate range), each replaced in
/// one step so a SIGHUP never reads half a file.
fn write_files(files: &[(PathBuf, String)]) -> std::io::Result<()> {
    for (path, contents) in files {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let partial = path.with_extension("partial");
        std::fs::write(&partial, contents)?;
        std::fs::rename(&partial, path)?;
    }
    Ok(())
}

fn exit_text(code: Option<i32>) -> String {
    code.map_or_else(
        || "killed by a signal".into(),
        |code| format!("code {code}"),
    )
}

/// The encoders a stream needs that `encoders` doesn't have, as an error message.
fn missing_encoders(
    settings: &StreamSettings,
    stream: &Stream,
    encoders: &BTreeSet<String>,
) -> Option<String> {
    let profile = settings.profiles.get(&stream.profile)?;
    if profile.encoder != Backend::Ffmpeg {
        return None; // GStreamer elements; a missing one fails the job with its message
    }
    let mut needed = Vec::new();
    if profile.video != "copy" {
        needed.push(profile.video.as_str());
    }
    if profile.audio == "aac" {
        needed.push("aac");
    }
    let missing: Vec<_> = needed
        .into_iter()
        .filter(|name| !encoders.contains(*name))
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "{} has no {} encoder",
            settings.ffmpeg.display(),
            missing.join(" or ")
        )
    })
}

/// A source as the shadow shows it (and as `helios.toml` writes it).
fn source_value(source: &Source) -> Value {
    match source {
        Source::Camera { video, audio } => {
            json!({"type": "camera", "video": video, "audio": audio})
        }
        Source::Rtmp { camera } => json!({"type": "rtmp", "camera": camera}),
        Source::Test { size, fps } => json!({"type": "test", "size": size, "fps": fps}),
    }
}

/// Finds a USB device by `usb:<port>` or `<vid>:<pid>:<serial>`.
fn find<'a>(
    devices: &'a UsbSnapshot,
    selector: &str,
) -> Option<&'a crate::modules::usb::UsbDevice> {
    if let Some(port) = selector.strip_prefix("usb:") {
        return devices.get(port).map(AsRef::as_ref);
    }
    devices
        .values()
        .find(|device| device.payload.get("key").and_then(Value::as_str) == Some(selector))
        .map(AsRef::as_ref)
}

/// A camera source's nodes, if its devices are attached with what it needs, and what to report
/// about the camera.
fn resolve(source: &Source, devices: &UsbSnapshot) -> (Option<CameraNodes>, Value) {
    let Source::Camera { video, audio } = source else {
        return (None, Value::Null);
    };
    let Some(camera) = find(devices, video) else {
        return (None, Value::Null);
    };
    let report = json!({"port": camera.port, "product": camera.payload.get("product")});
    let Some(name) = inputs::capture_node(camera) else {
        return (None, report);
    };
    let audio = match audio {
        None => None,
        Some(selector) => {
            let card = find(devices, selector).and_then(|device| {
                device.payload["nodes"]["alsa"]
                    .as_array()?
                    .iter()
                    .find(|card| card["capture"] == true)?["card"]
                    .as_u64()
            });
            match card {
                Some(card) => Some(format!("hw:{card},0")),
                None => return (None, report),
            }
        }
    };
    let nodes = CameraNodes {
        video: PathBuf::from("/dev").join(name),
        audio,
    };
    (Some(nodes), report)
}

#[cfg(test)]
mod tests;
