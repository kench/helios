//! The `power` module's commands (helios-contract `PowerReboot` and `PowerPoweroff`): restart or
//! turn off the device, on every device type.
//!
//! - `power.reboot` and `power.poweroff` take `{"force": bool}` (false if left out). Without
//!   `force`, they refuse while a stream is live, wanted live or running, as the `stream`
//!   shadow shows it, and change nothing. Otherwise Helios answers at once and leaves a
//!   [`Request`] for `helios power-apply` (`helios-power.service`, root, started by
//!   `helios-power.path`), which waits until the request's time, about [`DELAY`] after the
//!   answer, so the answer gets out first, then syncs and has systemd restart or power off.
//! - A command that arrives while one is on its way gets that one's answer and changes nothing.
//!
//! Helios runs unprivileged, so it never goes down itself: the request is a file in Helios's
//! runtime directory, a tmpfs that a restart empties, so a request can never outlive the boot it
//! was made in.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::mqtt::envelope::timestamp;
use crate::mqtt::shadow::ShadowHandle;
use crate::router::{Outcome, PendingCommand, codes};

/// The module name.
pub const MODULE: &str = "power";
/// Where Helios leaves its request: `helios.service`'s `RuntimeDirectory` `helios/power`.
pub const REQUEST: &str = "/run/helios/power/request";
/// How long after its answer the device goes down.
pub const DELAY: Duration = Duration::from_secs(5);
/// How long a request stays good after its time: `helios power-apply` ignores an older one.
pub const STALE_AFTER: Duration = Duration::from_secs(60);
/// Stream states that mean a stream is running or about to (the stream daemon's own `BUSY`).
const RUNNING: [&str; 3] = ["starting", "live", "reconnecting"];

/// What the device is about to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Restart.
    Reboot,
    /// Shut down and turn off.
    Poweroff,
}

impl Action {
    /// The contract's name for it: `reboot` or `poweroff`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Poweroff => "poweroff",
        }
    }
}

/// The request Helios leaves for `helios power-apply`. Times are `CLOCK_BOOTTIME`, which no
/// clock change moves, and the boot it was made in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// What to do.
    pub action: Action,
    /// `/proc/sys/kernel/random/boot_id` when it was made, if Helios could read it.
    pub boot_id: Option<String>,
    /// Not before this `CLOCK_BOOTTIME`, in milliseconds.
    pub not_before_ms: u64,
    /// The command it answers, for the logs.
    pub command_id: String,
}

/// The power module's surroundings. Tests change them.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Where the request goes.
    pub request: PathBuf,
    /// How long after the answer the device goes down.
    pub delay: Duration,
    /// This boot's ID.
    pub boot_id: Option<String>,
}

impl Settings {
    /// The real ones, for this boot.
    #[must_use]
    pub fn new(boot_id: Option<String>) -> Self {
        Self {
            request: PathBuf::from(REQUEST),
            delay: DELAY,
            boot_id,
        }
    }
}

/// The action on its way.
#[derive(Debug, Clone, Copy)]
struct Pending {
    action: Action,
    at: SystemTime,
    /// When Helios stops waiting for the device to go down and takes commands again.
    expires: tokio::time::Instant,
}

/// Answers `power` commands from `commands` until the router goes away.
///
/// # Panics
///
/// Panics if called outside a tokio runtime.
#[must_use]
pub fn start(
    mut commands: mpsc::Receiver<PendingCommand>,
    shadows: ShadowHandle,
    settings: Settings,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut pending: Option<Pending> = None;
        while let Some(command) = commands.recv().await {
            let outcome = handle(&command, &shadows, &settings, &mut pending).await;
            command.respond(outcome);
        }
    })
}

async fn handle(
    command: &PendingCommand,
    shadows: &ShadowHandle,
    settings: &Settings,
    pending: &mut Option<Pending>,
) -> Outcome {
    let action = match command.command.name.as_str() {
        "reboot" => Action::Reboot,
        "poweroff" => Action::Poweroff,
        other => {
            return Outcome::error(codes::UNKNOWN_COMMAND, format!("no command power.{other}"));
        }
    };
    let force = match force(&command.command.args) {
        Ok(force) => force,
        Err(why) => return Outcome::error(codes::INVALID_MESSAGE, why),
    };
    if let Some(on_its_way) = *pending {
        if tokio::time::Instant::now() < on_its_way.expires {
            return accepted(on_its_way.action, on_its_way.at);
        }
        tracing::warn!(
            action = on_its_way.action.as_str(),
            "the device didn't go down: is helios-power.path running?"
        );
        *pending = None;
    }
    if !force {
        let live = live_streams(shadows.latest("stream").await.as_ref());
        if !live.is_empty() {
            tracing::info!(action = action.as_str(), streams = ?live, "power command refused: streams are live");
            return Outcome::Ok(json!({"accepted": false, "live_streams": live}));
        }
    }
    let not_before = boottime() + settings.delay;
    let request = Request {
        action,
        boot_id: settings.boot_id.clone(),
        not_before_ms: u64::try_from(not_before.as_millis()).unwrap_or(u64::MAX),
        command_id: command.command.id.clone(),
    };
    if let Err(error) = write_request(&settings.request, &request) {
        tracing::error!(error = %error, path = %settings.request.display(), "can't leave the power request");
        return Outcome::error(
            codes::INTERNAL,
            format!("can't leave the request for helios-power: {error}"),
        );
    }
    let at = SystemTime::now() + settings.delay;
    tracing::warn!(action = action.as_str(), id = %command.command.id, forced = force, "the device goes down in {:?}", settings.delay);
    *pending = Some(Pending {
        action,
        at,
        expires: tokio::time::Instant::now() + settings.delay + STALE_AFTER,
    });
    accepted(action, at)
}

fn accepted(action: Action, at: SystemTime) -> Outcome {
    Outcome::Ok(json!({"accepted": true, "at": timestamp(at), "action": action.as_str()}))
}

/// `force` from the arguments: an object with at most a boolean `force`.
fn force(args: &Value) -> Result<bool, String> {
    let Some(args) = args.as_object() else {
        return Err("the arguments must be an object".to_owned());
    };
    if let Some(unknown) = args.keys().find(|key| key.as_str() != "force") {
        return Err(format!("unknown argument {unknown:?}"));
    }
    match args.get("force") {
        None => Ok(false),
        Some(Value::Bool(force)) => Ok(*force),
        Some(_) => Err("force must be true or false".to_owned()),
    }
}

/// The streams wanted live or running in the `stream` shadow, sorted.
pub(crate) fn live_streams(shadow: Option<&Map<String, Value>>) -> Vec<String> {
    let Some(streams) = shadow
        .and_then(|shadow| shadow.get("streams"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let mut live: Vec<String> = streams
        .iter()
        .filter(|(_, status)| {
            status["desired"] == "live"
                || status["state"]
                    .as_str()
                    .is_some_and(|state| RUNNING.contains(&state))
        })
        .map(|(id, _)| id.clone())
        .collect();
    live.sort();
    live
}

/// Writes `request` to `path` whole: a temporary file in the same directory, then a rename, so
/// `helios-power.path` never sees half of one.
pub(crate) fn write_request(path: &Path, request: &Request) -> std::io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".new");
    let temporary = PathBuf::from(temporary);
    let mut file = std::fs::File::create(&temporary)?;
    serde_json::to_writer(&mut file, request)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

/// `CLOCK_BOOTTIME`: time since boot, suspend included, which no clock change moves.
#[must_use]
pub fn boottime() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(
        u64::try_from(now.tv_sec).unwrap_or(0),
        u32::try_from(now.tv_nsec).unwrap_or(0),
    )
}

#[cfg(test)]
mod tests;
