//! The `barcode` module (LLD 8): scans from the scanner's barcode engine, read-only.
//!
//! The engine (a Code CR8200 behind an FTDI FT231X, `/dev/ttyUSB0` on the PROXmobil3) sends
//! each read as its decoded text, with nothing around it, and scans without a trigger from
//! the host (as found on the replacement scanner, 2026-11-29). The module finds the port
//! ([`port::find`]), opens it raw with exclusive access, splits the bytes into scans on an idle
//! gap or a terminator ([`framer`]), and for each scan it reports:
//!
//! - a `barcode.scanned` event, with the text (`report = "data"`, the default), only its
//!   length and SHA-256 (`"hash"`), or nothing (`"none"`);
//! - the scan on a local channel ([`BarcodeHandle::subscribe`]) for other parts of Helios,
//!   whatever `report` says;
//! - counts in the `barcode` shadow: at once when the port is found, lost or fails, and at
//!   most once a minute for the counters.
//!
//! The same code again within `repeat_window_ms` is counted, not reported, and at most
//! `max_scans_per_s` are reported a second. The module never writes to the engine: no
//! commands, and nothing at start-up. It never touches the PIC32 lines that power the engine.
//! Scan text never goes in the logs.
//!
//! Commands (`helios/<thing>/cmd/barcode`): `status`, the shadow's content, current.

pub(crate) mod framer;
pub(crate) mod port;

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tokio::time::Instant;

use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use crate::backoff::Backoff;
use crate::mqtt::envelope::timestamp;
use crate::router::{Outcome, codes};
use framer::{Filter, Framer, FramerSettings, Scan, Verdict};
use port::{FindError, Read, Reader};

/// The module name: commands, shadow, events and config section.
pub const MODULE: &str = "barcode";
/// How often the counters may be reported.
const COUNTS_INTERVAL: Duration = Duration::from_secs(60);
/// After the port is lost, how long before it's looked for again.
const LOST_RETRY: Duration = Duration::from_secs(1);
/// Scans waiting for a slow subscriber, at most.
const SUBSCRIBERS_QUEUE: usize = 16;
/// The speeds the engine's port can be set to.
const SPEEDS: [u32; 6] = [9600, 19_200, 38_400, 57_600, 115_200, 230_400];

/// What a scan's event carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportMode {
    /// The text, its length and SHA-256.
    Data,
    /// Only the length and SHA-256.
    Hash,
    /// No event; the shadow's counters only.
    None,
}

impl ReportMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Hash => "hash",
            Self::None => "none",
        }
    }
}

/// `[modules.barcode]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BarcodeSettings {
    pub(crate) enabled: bool,
    /// `"auto"` (the FT231X, found in sysfs) or a path such as `/dev/ttyUSB0`.
    device: String,
    /// With `"auto"`: the USB port the FT231X must be on, such as `2-1.2.3`.
    usb_path: Option<String>,
    baud: u32,
    frame_gap_ms: u64,
    /// `""`, `"\r"`, `"\n"` or `"\r\n"`.
    terminator: String,
    max_scan_bytes: usize,
    repeat_window_ms: u64,
    max_scans_per_s: usize,
    report: ReportMode,
}

impl Default for BarcodeSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            device: "auto".into(),
            usb_path: None,
            baud: 115_200,
            frame_gap_ms: 50,
            terminator: String::new(),
            max_scan_bytes: 8192,
            repeat_window_ms: 2000,
            max_scans_per_s: 10,
            report: ReportMode::Data,
        }
    }
}

impl BarcodeSettings {
    pub(crate) fn check(self) -> Result<Option<Self>, String> {
        if self.device != "auto" {
            let path = std::path::Path::new(&self.device);
            if !path.is_absolute()
                || self
                    .device
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(format!(
                    "modules.barcode.device: {:?} must be \"auto\" or an absolute path such as \
                     /dev/ttyUSB0",
                    self.device
                ));
            }
            if self.usb_path.is_some() {
                return Err("modules.barcode.usb_path only applies with device = \"auto\"".into());
            }
        }
        if let Some(usb_path) = &self.usb_path
            && !crate::sysfs::is_port(usb_path)
        {
            return Err(format!(
                "modules.barcode.usb_path: {usb_path:?} isn't a USB port such as 2-1.2.3"
            ));
        }
        if !SPEEDS.contains(&self.baud) {
            return Err(format!(
                "modules.barcode.baud must be one of {SPEEDS:?}, not {}",
                self.baud
            ));
        }
        range("frame_gap_ms", self.frame_gap_ms, 5, 1000)?;
        range("max_scan_bytes", self.max_scan_bytes as u64, 64, 65_536)?;
        range("repeat_window_ms", self.repeat_window_ms, 0, 60_000)?;
        range("max_scans_per_s", self.max_scans_per_s as u64, 1, 100)?;
        if !["", "\r", "\n", "\r\n"].contains(&self.terminator.as_str()) {
            return Err(
                "modules.barcode.terminator must be \"\", \"\\r\", \"\\n\" or \"\\r\\n\"".into(),
            );
        }
        Ok(self.enabled.then_some(self))
    }

    fn framer(&self) -> FramerSettings {
        FramerSettings {
            gap: Duration::from_millis(self.frame_gap_ms),
            terminator: self.terminator.as_bytes().to_vec(),
            max_bytes: self.max_scan_bytes,
            repeat_window: Duration::from_millis(self.repeat_window_ms),
            max_per_s: self.max_scans_per_s,
        }
    }
}

fn range(name: &str, value: u64, min: u64, max: u64) -> Result<(), String> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "modules.barcode.{name} must be {min} to {max}, not {value}"
        ))
    }
}

/// A reported scan, for other parts of Helios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEvent {
    /// The scan's bytes.
    pub bytes: Vec<u8>,
    /// Whether it was cut off at `max_scan_bytes`.
    pub truncated: bool,
    /// When it ended, by the device's clock.
    pub at: SystemTime,
}

/// Scans as they're reported, for other parts of Helios (the ticket check-in).
#[derive(Debug, Clone)]
pub struct BarcodeHandle {
    scans: broadcast::Sender<ScanEvent>,
}

impl Default for BarcodeHandle {
    fn default() -> Self {
        Self {
            scans: broadcast::channel(SUBSCRIBERS_QUEUE).0,
        }
    }
}

impl BarcodeHandle {
    /// For tests of subscribers: sends `scan` as if the engine had read it.
    #[cfg(all(test, feature = "module-checkin"))]
    pub(crate) fn publish(&self, scan: ScanEvent) {
        let _ = self.scans.send(scan);
    }

    /// Scans from now on. A subscriber that falls more than 16 scans behind misses the oldest.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ScanEvent> {
        self.scans.subscribe()
    }
}

/// The supervised barcode module.
pub struct BarcodeModule {
    settings: BarcodeSettings,
    handle: BarcodeHandle,
    /// Where device nodes are (`/dev`), for a port found in sysfs.
    dev: PathBuf,
    /// The wait before looking for the port again: first, and at most.
    backoff: (Duration, Duration),
}

impl BarcodeModule {
    /// The module, for checked settings, reporting scans to `handle`'s subscribers.
    #[must_use]
    pub fn new(settings: BarcodeSettings, handle: BarcodeHandle) -> Self {
        Self {
            settings,
            handle,
            dev: PathBuf::from("/dev"),
            backoff: (Duration::from_secs(5), Duration::from_secs(60)),
        }
    }
}

impl Module for BarcodeModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(self.watch(ctx))
    }
}

/// Why the engine's port isn't open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PortError {
    code: &'static str,
    message: String,
}

/// What the module knows, as the shadow reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    device: Option<String>,
    usb_path: Option<String>,
    present: bool,
    error: Option<PortError>,
    scans: u64,
    repeats: u64,
    dropped: u64,
    truncated: u64,
    last_scan_at: Option<SystemTime>,
}

impl State {
    /// The parts that are reported at once when they change.
    fn status(&self) -> (Option<&str>, Option<&str>, bool, Option<&PortError>) {
        (
            self.device.as_deref(),
            self.usb_path.as_deref(),
            self.present,
            self.error.as_ref(),
        )
    }

    fn reported(&self, report: ReportMode) -> serde_json::Map<String, Value> {
        let value = json!({
            "engine": {
                "device": self.device,
                "usb_path": self.usb_path,
                "present": self.present,
            },
            "mode": "read-only",
            "report": report.as_str(),
            "scans": self.scans,
            "repeats": self.repeats,
            "dropped": self.dropped,
            "truncated": self.truncated,
            "last_scan_at": self.last_scan_at.map(timestamp),
            "error": self.error.as_ref().map(|error| json!({
                "code": error.code,
                "message": error.message,
            })),
        });
        match value {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        }
    }
}

/// Sends the shadow: status changes at once, counters at most every [`COUNTS_INTERVAL`].
#[derive(Debug, Default)]
struct Reporter {
    sent: Option<State>,
    sent_at: Option<Instant>,
}

impl Reporter {
    /// When the counters are next due, if they changed.
    fn due(&self, state: &State) -> Option<Instant> {
        match (&self.sent, self.sent_at) {
            (Some(sent), Some(at)) if sent != state => Some(at + COUNTS_INTERVAL),
            (None, _) | (_, None) => Some(Instant::now()),
            _ => None,
        }
    }

    fn report(&mut self, state: &State, mode: ReportMode, ctx: &ModuleContext, now: Instant) {
        let status_changed = self
            .sent
            .as_ref()
            .is_none_or(|sent| sent.status() != state.status());
        let counters_due = self.due(state).is_some_and(|due| due <= now);
        if status_changed || counters_due {
            ctx.shadows.report(MODULE, state.reported(mode));
            self.sent = Some(state.clone());
            self.sent_at = Some(now);
        }
    }
}

impl BarcodeModule {
    async fn watch(&self, mut ctx: ModuleContext) -> Result<(), ModuleError> {
        let mode = self.settings.report;
        let mut state = State::default();
        let mut reporter = Reporter::default();
        let mut framer = Framer::new(self.settings.framer());
        let mut filter = Filter::new(&self.settings.framer());
        let mut backoff = Backoff::new(self.backoff.0, self.backoff.1);
        let mut reader: Option<Reader> = None;
        let mut retry_at = Some(Instant::now());
        let mut commands_open = true;
        loop {
            reporter.report(&state, mode, &ctx, Instant::now());
            tokio::select! {
                () = ctx.cancel.cancelled() => return Ok(()),
                command = ctx.commands.recv(), if commands_open => match command {
                    Some(pending) => {
                        let outcome = match pending.command.name.as_str() {
                            "status" => Outcome::Ok(Value::Object(state.reported(mode))),
                            other => Outcome::error(
                                codes::UNKNOWN_COMMAND,
                                format!("barcode has no command {other:?}"),
                            ),
                        };
                        pending.respond(outcome);
                    }
                    None => commands_open = false,
                },
                () = sleep_until(retry_at) => {
                    retry_at = None;
                    match self.connect(&ctx, &mut state) {
                        Ok(opened) => {
                            backoff.reset();
                            reader = Some(opened);
                        }
                        Err(error) => {
                            state.present = false;
                            state.error = Some(error);
                            retry_at = Some(Instant::now() + backoff.next_delay());
                        }
                    }
                }
                read = next_read(reader.as_mut()) => match read {
                    Read::Data(bytes) => {
                        let now = Instant::now();
                        for scan in framer.push(&bytes, now) {
                            self.scanned(&ctx, &mut state, &mut filter, scan, now);
                        }
                    }
                    Read::Lost(why) => {
                        tracing::warn!(device = ?state.device, %why, "lost the barcode engine's port");
                        reader = None;
                        state.present = false;
                        state.error = Some(PortError { code: "LOST", message: why });
                        // Bytes of a scan cut short by the loss are dropped.
                        framer = Framer::new(self.settings.framer());
                        retry_at = Some(Instant::now() + LOST_RETRY);
                    }
                },
                () = sleep_until(framer.deadline()) => {
                    let now = Instant::now();
                    if let Some(scan) = framer.flush(now) {
                        self.scanned(&ctx, &mut state, &mut filter, scan, now);
                    }
                }
                () = sleep_until(reporter.due(&state)) => {}
            }
        }
    }

    /// Finds and opens the port.
    fn connect(&self, ctx: &ModuleContext, state: &mut State) -> Result<Reader, PortError> {
        let path = if self.settings.device == "auto" {
            let found =
                port::find(&ctx.sysfs, self.settings.usb_path.as_deref()).map_err(|error| {
                    state.device = None;
                    state.usb_path = None;
                    match error {
                        FindError::NotFound => PortError {
                            code: "NOT_FOUND",
                            message: "no FTDI FT231X (0403:6015) serial port".into(),
                        },
                        FindError::Ambiguous(names) => PortError {
                            code: "AMBIGUOUS",
                            message: format!(
                                "several FT231X serial ports ({}); set modules.barcode.usb_path",
                                names.join(", ")
                            ),
                        },
                    }
                })?;
            state.usb_path = found.usb_path;
            self.dev.join(found.name)
        } else {
            PathBuf::from(&self.settings.device)
        };
        state.device = Some(path.to_string_lossy().into_owned());
        let opened = port::open(&path, self.settings.baud)
            .and_then(Reader::start)
            .map_err(|error| PortError {
                code: "OPEN_FAILED",
                message: format!("can't open {}: {error}", path.display()),
            });
        match opened {
            Ok(reader) => {
                tracing::info!(device = %path.display(), usb_path = ?state.usb_path, "reading the barcode engine");
                state.present = true;
                state.error = None;
                Ok(reader)
            }
            Err(error) => {
                if state.error.as_ref() != Some(&error) {
                    tracing::warn!(error = %error.message, "can't read the barcode engine");
                }
                Err(error)
            }
        }
    }

    fn scanned(
        &self,
        ctx: &ModuleContext,
        state: &mut State,
        filter: &mut Filter,
        scan: Scan,
        now: Instant,
    ) {
        let at = SystemTime::now();
        match filter.judge(scan, now) {
            Verdict::Repeat => state.repeats += 1,
            Verdict::Dropped => state.dropped += 1,
            Verdict::Report(scan) => {
                state.scans += 1;
                state.truncated += u64::from(scan.truncated);
                state.last_scan_at = Some(at);
                let sha256 = hex(&Sha256::digest(&scan.bytes));
                tracing::debug!(
                    length = scan.bytes.len(),
                    sha256 = &sha256[..12],
                    "barcode scanned"
                );
                if self.settings.report != ReportMode::None {
                    let mut payload = json!({
                        "length": scan.bytes.len(),
                        "truncated": scan.truncated,
                        "sha256": sha256,
                        "at": timestamp(at),
                    });
                    if self.settings.report == ReportMode::Data {
                        let (data, encoding) = match std::str::from_utf8(&scan.bytes) {
                            Ok(text) => (text.to_owned(), "utf8"),
                            Err(_) => (
                                base64::engine::general_purpose::STANDARD.encode(&scan.bytes),
                                "base64",
                            ),
                        };
                        payload["data"] = json!(data);
                        payload["encoding"] = json!(encoding);
                    }
                    ctx.mqtt.publish_event(MODULE, "barcode.scanned", payload);
                }
                let _ = self.handle.scans.send(ScanEvent {
                    bytes: scan.bytes,
                    truncated: scan.truncated,
                    at,
                });
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

async fn next_read(reader: Option<&mut Reader>) -> Read {
    match reader {
        Some(reader) => reader.next().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;
