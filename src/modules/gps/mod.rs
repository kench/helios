//! The device's position, from gpsd, in the `gps` shadow (LLD 10).
//!
//! The module is a gpsd client: it connects to gpsd's TCP port, asks for JSON reports
//! ([`gpsd::WATCH`]) and folds the receivers, fixes and satellites gpsd sends into a [`State`],
//! which it reports on the schedule in [`report`]: at once when gpsd, a receiver or the fix mode
//! changes, every 25 m (at most every 10 s) while moving, and once an hour while still. Each fix
//! is `good` or `poor` by the satellites' signals and HDOP, and only `good` fixes on a straight
//! track count as moving (LLD 18, section 4). A fix gained or lost raises a `gps.fix` event. The full fix is reported, unrounded (owner,
//! 2026-11-22); when it's lost, `last_fix` keeps the last one.
//!
//! When gpsd isn't there (not installed, stopped, restarting), the shadow says
//! `"gpsd": "unavailable"` and the module tries again with backoff, 1 s doubling to 60 s.
//!
//! With `[modules.gps] device` set (owner, 2026-11-22), the module asks gpsd to open that
//! receiver through gpsd's control socket (`+<device>`, as `gpsdctl add` does) each time it
//! connects, and again every minute while gpsd doesn't have it (unplugged and plugged back in:
//! gpsd's hotplug rules don't know every USB serial bridge). The helios package's `gpsd.socket`
//! drop-in lets the `helios` group use the socket.

pub(crate) mod gpsd;
pub(crate) mod report;

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use crate::backoff::Backoff;
use report::{Gate, Mode, Schedule, State};

const MODULE: &str = "gps";
/// gpsd's control socket (Debian's `gpsd.socket`).
const DEFAULT_CONTROL_SOCKET: &str = "/run/gpsd.sock";
/// How often a configured receiver gpsd doesn't have is added again.
const READD: Duration = Duration::from_secs(60);
/// How long after connecting the module checks gpsd has the configured receiver.
const FIRST_CHECK: Duration = Duration::from_secs(2);
/// How long gpsd has to answer a control command.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// gpsd's default address (Debian's `gpsd.socket` listens on it).
const DEFAULT_GPSD: &str = "127.0.0.1:2947";
/// The longest line read from gpsd; a longer one ends the connection.
const MAX_LINE: usize = 64 * 1024;

/// `[modules.gps]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GpsSettings {
    pub(crate) enabled: bool,
    /// gpsd's address, `host:port`.
    gpsd: String,
    /// The receiver gpsd should open, such as a `/dev/serial/by-id/...` path.
    device: Option<std::path::PathBuf>,
    /// gpsd's control socket.
    control_socket: std::path::PathBuf,
    /// The signal, dB-Hz, at which a satellite counts as strong.
    min_signal_dbhz: f64,
    /// How many strong satellites a `good` fix needs.
    min_strong_satellites: u32,
    /// The highest HDOP a `good` fix may have.
    max_hdop: f64,
}

impl Default for GpsSettings {
    fn default() -> Self {
        let gate = Gate::default();
        Self {
            enabled: true,
            gpsd: DEFAULT_GPSD.into(),
            device: None,
            control_socket: DEFAULT_CONTROL_SOCKET.into(),
            min_signal_dbhz: gate.min_signal_dbhz,
            min_strong_satellites: gate.min_strong,
            max_hdop: gate.max_hdop,
        }
    }
}

impl GpsSettings {
    pub(crate) fn check(self) -> Result<Option<Self>, String> {
        self.gpsd.parse::<SocketAddr>().map_err(|_| {
            format!(
                "modules.gps.gpsd: {:?} isn't an IP address and port, such as {DEFAULT_GPSD}",
                self.gpsd
            )
        })?;
        if let Some(device) = &self.device {
            let text = device.to_string_lossy();
            if !device.is_absolute() || text.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!(
                    "modules.gps.device: {text:?} must be an absolute path without spaces, such \
                     as /dev/serial/by-id/usb-..."
                ));
            }
        }
        if !self.control_socket.is_absolute() {
            return Err("modules.gps.control_socket must be an absolute path".into());
        }
        if !(self.min_signal_dbhz.is_finite() && (0.0..=99.0).contains(&self.min_signal_dbhz)) {
            return Err("modules.gps.min_signal_dbhz must be from 0 to 99".into());
        }
        if !(1..=64).contains(&self.min_strong_satellites) {
            return Err("modules.gps.min_strong_satellites must be from 1 to 64".into());
        }
        if !(self.max_hdop.is_finite() && self.max_hdop > 0.0) {
            return Err("modules.gps.max_hdop must be a number above 0".into());
        }
        Ok(self.enabled.then_some(self))
    }

    fn gate(&self) -> Gate {
        Gate {
            min_signal_dbhz: self.min_signal_dbhz,
            min_strong: self.min_strong_satellites,
            max_hdop: self.max_hdop,
        }
    }

    fn address(&self) -> SocketAddr {
        self.gpsd
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 2947)))
    }
}

/// The supervised gps module.
pub struct GpsModule {
    address: SocketAddr,
    backoff: (Duration, Duration),
    /// The receiver to add, and gpsd's control socket.
    device: Option<(String, std::path::PathBuf)>,
    /// How often a configured receiver gpsd doesn't have is added again.
    readd: Duration,
    /// What makes a fix `good`.
    gate: Gate,
}

impl GpsModule {
    /// The module, for checked settings.
    #[must_use]
    pub fn new(settings: &GpsSettings) -> Self {
        Self {
            address: settings.address(),
            backoff: (Duration::from_secs(1), Duration::from_secs(60)),
            readd: READD,
            gate: settings.gate(),
            device: settings.device.as_ref().map(|device| {
                (
                    device.to_string_lossy().into_owned(),
                    settings.control_socket.clone(),
                )
            }),
        }
    }
}

impl Module for GpsModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(self.watch(ctx))
    }
}

/// What the module has reported and knows, across connections.
struct Reporter {
    state: State,
    schedule: Schedule,
    mode: Mode,
}

impl Reporter {
    /// Reports if it's due, and raises `gps.fix` when the mode changed.
    fn publish(&mut self, ctx: &ModuleContext) {
        let mode = self.state.mode();
        if mode != self.mode {
            ctx.mqtt.publish_event(
                MODULE,
                "gps.fix",
                json!({"mode": mode.as_str(), "previous": self.mode.as_str()}),
            );
            self.mode = mode;
        }
        let now = Instant::now();
        self.schedule.observe(&self.state, now);
        if self.schedule.due(&self.state, now) {
            ctx.shadows.report(MODULE, self.state.reported());
            self.schedule.sent(&self.state, now);
        }
    }
}

impl GpsModule {
    async fn watch(&self, ctx: ModuleContext) -> Result<(), ModuleError> {
        let mut reporter = Reporter {
            state: State::new(SystemTime::now(), self.gate),
            schedule: Schedule::default(),
            mode: Mode::None,
        };
        let mut backoff = Backoff::new(self.backoff.0, self.backoff.1);
        let mut warned = false;
        loop {
            let connected = tokio::select! {
                () = ctx.cancel.cancelled() => return Ok(()),
                connected = TcpStream::connect(self.address) => connected,
            };
            match connected {
                Ok(stream) => {
                    backoff.reset();
                    warned = false;
                    tracing::info!(gpsd = %self.address, "connected to gpsd");
                    if session(
                        &ctx,
                        stream,
                        &mut reporter,
                        self.device.as_ref(),
                        self.readd,
                    )
                    .await
                    {
                        return Ok(());
                    }
                    tracing::warn!(gpsd = %self.address, "gpsd closed the connection");
                }
                Err(error) => {
                    if !warned {
                        tracing::warn!(gpsd = %self.address, %error, "can't reach gpsd; retrying");
                        warned = true;
                    }
                }
            }
            reporter.state.set_connected(false, SystemTime::now());
            reporter.publish(&ctx);
            let retry = Instant::now() + backoff.next_delay();
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => return Ok(()),
                    () = tokio::time::sleep_until(retry) => break,
                    () = sleep_until(reporter.schedule.next()) => reporter.publish(&ctx),
                }
            }
        }
    }
}

/// One connection to gpsd. Returns whether it ended because the module was cancelled.
async fn session(
    ctx: &ModuleContext,
    stream: TcpStream,
    reporter: &mut Reporter,
    device: Option<&(String, std::path::PathBuf)>,
    readd: Duration,
) -> bool {
    let (read, mut write) = stream.into_split();
    if write.write_all(gpsd::WATCH.as_bytes()).await.is_err() {
        return false;
    }
    reporter.state.set_connected(true, SystemTime::now());
    reporter.publish(ctx);
    let sysfs = ctx.sysfs.clone();
    let usb_port = move |path: &str| receiver_usb_port(&sysfs, Path::new(path));
    let mut lines = BufReader::new(read);
    let mut line = String::new();
    // gpsd answers an add for a receiver it already has with an error, so the module adds the
    // configured receiver only when gpsd's own list doesn't have it. Each check asks gpsd for
    // that list (`?DEVICES;`) and decides on its answer: gpsd doesn't always say when it loses a
    // receiver (an unplugged USB bridge, seen on the Orange Pi on 2026-11-27, left it with none
    // and no DEVICE message), so what it said earlier can be stale. If gpsd doesn't answer by
    // the next check, that check goes on what it said last.
    let mut readd_at = Instant::now() + FIRST_CHECK.min(readd);
    let mut asked = false;
    loop {
        line.clear();
        tokio::select! {
            () = ctx.cancel.cancelled() => return true,
            () = tokio::time::sleep_until(readd_at), if device.is_some() => {
                readd_at = Instant::now() + readd;
                if asked {
                    ensure_device(ctx, reporter, device).await;
                }
                if write.write_all(gpsd::DEVICES.as_bytes()).await.is_err() {
                    return false;
                }
                asked = true;
            }
            read = read_line(&mut lines, &mut line) => {
                if !read {
                    return false;
                }
                let message = gpsd::parse(&line);
                let listed = matches!(message, gpsd::Message::Devices(_));
                reporter.state.apply(message, SystemTime::now(), &usb_port);
                reporter.publish(ctx);
                if listed && asked {
                    asked = false;
                    ensure_device(ctx, reporter, device).await;
                }
            }
            () = sleep_until(reporter.schedule.next()) => reporter.publish(ctx),
        }
    }
}

/// Adds the configured receiver if gpsd's list (as last heard) doesn't have it, and reports how
/// that went.
async fn ensure_device(
    ctx: &ModuleContext,
    reporter: &mut Reporter,
    device: Option<&(String, std::path::PathBuf)>,
) {
    if let Some((path, socket)) = device {
        let added = if reporter.state.has_receiver(path) {
            Ok(())
        } else {
            add_device(socket, path).await
        };
        reporter.state.set_device(path, added);
        reporter.publish(ctx);
    }
}

/// Asks gpsd to open `device` through its control socket: `+<device>`, answered `OK` or
/// `ERROR` (gpsd's control protocol, as `gpsdctl add` uses it).
async fn add_device(socket: &Path, device: &str) -> Result<(), String> {
    let request = async {
        let mut stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|error| {
                format!(
                    "can't reach gpsd's control socket {}: {error}",
                    socket.display()
                )
            })?;
        stream
            .write_all(format!("+{device}\n").as_bytes())
            .await
            .map_err(|error| format!("can't send to gpsd's control socket: {error}"))?;
        let mut answer = String::new();
        BufReader::new(stream)
            .read_line(&mut answer)
            .await
            .map_err(|error| format!("no answer from gpsd's control socket: {error}"))?;
        // gpsd 3.25 answers in JSON: `{"class":"ACK"}` when it opened the device and
        // `{"class":"ERROR"}` when it didn't or already had it (both seen on the Orange Pi,
        // 2026-11-22). Older gpsd answers `OK` or `ERROR` in plain text.
        match answer.trim() {
            "OK" | r#"{"class":"ACK"}"# | r#"{"class":"OK"}"# => Ok(()),
            other => Err(format!(
                "gpsd couldn't open {device}: it answered {other:?}"
            )),
        }
    };
    let result = tokio::time::timeout(CONTROL_TIMEOUT, request)
        .await
        .unwrap_or_else(|_| Err("gpsd's control socket didn't answer".into()));
    match &result {
        Ok(()) => tracing::info!(device, "gpsd opened the receiver"),
        Err(error) => tracing::warn!(device, %error, "can't add the receiver to gpsd"),
    }
    result
}

/// Reads one line into `line`; false at the end of the stream, on an error, or past
/// [`MAX_LINE`].
async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R, line: &mut String) -> bool {
    use tokio::io::AsyncReadExt;
    let mut limited = reader.take(MAX_LINE as u64);
    match limited.read_line(line).await {
        Ok(0) | Err(_) => false,
        Ok(_) => line.ends_with('\n'),
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// The USB port a receiver's device is on: its path (often a `/dev/serial/by-id` link) to the
/// tty, then the tty's sysfs device.
fn receiver_usb_port(sysfs: &Path, path: &Path) -> Option<String> {
    let tty = std::fs::canonicalize(path).ok()?;
    let name = tty.file_name()?;
    let device = std::fs::canonicalize(sysfs.join("class/tty").join(name).join("device")).ok()?;
    crate::sysfs::usb_port(&device)
}

#[cfg(test)]
mod tests;
