//! Camera control: PTZ cameras on the device's LAN that take VISCA over IP (helios-contract's
//! `Camera` resource and `ptz` commands).
//!
//! The module keeps the cameras it controls (at most [`MAX_CAMERAS`]) in its store,
//! `/var/lib/helios/ptz/cameras.json`, and reports them in the `ptz` shadow. Commands:
//!
//! - `ptz.camera.set {camera_id, name?, address, port?}` adds or replaces one, without contacting
//!   it. The address must parse as an IP address (`invalid_address`) and be on a local network
//!   (`not_local`: private or link-local IPv4, or unique local IPv6), so Helios never sends a
//!   camera command beyond its LAN.
//! - `ptz.camera.remove {camera_id}` removes one.
//! - `ptz.preset.recall {camera_id, preset}` and `ptz.home {camera_id}` move it, answered once the
//!   camera has acknowledged the command; `ptz.preset.save {camera_id, preset}` answers once it's
//!   done.
//!
//! A refusal (`accepted: false` with a `reason`) changes nothing. Commands run one at a time, in
//! the order they arrive.

pub(crate) mod args;
pub(crate) mod visca;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use crate::mqtt::envelope::timestamp;
use crate::router::{Outcome, PendingCommand, codes};

const MODULE: &str = "ptz";
/// The store Helios writes, unless `modules.ptz.store` names another.
pub(crate) const DEFAULT_STORE: &str = "/var/lib/helios/ptz/cameras.json";
/// At most this many cameras.
pub(crate) const MAX_CAMERAS: usize = 16;

/// `[modules.ptz]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PtzSettings {
    pub(crate) enabled: bool,
    /// The camera store: an absolute path, in a directory only Helios may write (it creates the
    /// directory, 0700). A host without systemd's state directory, such as the Synology package,
    /// names one of its own.
    pub(crate) store: PathBuf,
}

impl Default for PtzSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            store: DEFAULT_STORE.into(),
        }
    }
}

impl PtzSettings {
    /// The settings if the module is enabled.
    ///
    /// # Errors
    ///
    /// When `store` isn't an absolute path.
    pub(crate) fn check(self) -> Result<Option<Self>, String> {
        if !self.store.is_absolute() {
            return Err("modules.ptz.store must be an absolute path".into());
        }
        Ok(self.enabled.then_some(self))
    }
}

/// A camera the module controls, as the store and the shadow have it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Camera {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    pub(crate) address: IpAddr,
    pub(crate) port: u16,
}

/// The store's file.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    cameras: BTreeMap<String, Camera>,
}

/// Whether Helios sends camera commands to `address`: private or link-local IPv4, or unique local
/// IPv6 (`fc00::/7`).
#[must_use]
pub(crate) fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private() || address.is_link_local(),
        IpAddr::V6(address) => address.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// The supervised ptz module.
pub struct PtzModule {
    store: PathBuf,
    timing: visca::Timing,
    /// Where cameras may be: [`is_local`], or anywhere in tests (which use loopback).
    allowed: fn(IpAddr) -> bool,
    /// The next VISCA sequence number.
    sequence: AtomicU32,
}

impl PtzModule {
    /// The module, for checked settings.
    #[must_use]
    pub fn new(settings: &PtzSettings) -> Self {
        Self {
            store: settings.store.clone(),
            timing: visca::Timing::default(),
            allowed: is_local,
            sequence: AtomicU32::new(0),
        }
    }
}

impl Module for PtzModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(self.serve(ctx))
    }
}

impl PtzModule {
    async fn serve(&self, mut ctx: ModuleContext) -> Result<(), ModuleError> {
        let mut cameras =
            load(&self.store).map_err(|error| ModuleError(format!("the camera store: {error}")))?;
        ctx.shadows.report(MODULE, reported(&cameras));
        let mut commands_open = true;
        loop {
            tokio::select! {
                () = ctx.cancel.cancelled() => return Ok(()),
                command = ctx.commands.recv(), if commands_open => match command {
                    Some(command) => {
                        if self.command(command, &mut cameras).await {
                            ctx.shadows.report(MODULE, reported(&cameras));
                        }
                    }
                    None => commands_open = false,
                },
            }
        }
    }

    /// Answers a command. `true` if the cameras changed, so the shadow is reported again.
    async fn command(
        &self,
        mut pending: PendingCommand,
        cameras: &mut BTreeMap<String, Camera>,
    ) -> bool {
        let args = std::mem::take(&mut pending.command.args);
        let (outcome, changed) = match pending.command.name.as_str() {
            "camera.set" => self.set(&args, cameras),
            "camera.remove" => self.remove(&args, cameras),
            "preset.recall" => (self.camera(&args, cameras, Action::Recall).await, false),
            "preset.save" => (self.camera(&args, cameras, Action::Save).await, false),
            "home" => (self.camera(&args, cameras, Action::Home).await, false),
            other => (
                Outcome::error(codes::UNKNOWN_COMMAND, format!("no command {other}")),
                false,
            ),
        };
        pending.respond(outcome);
        changed
    }

    /// `ptz.camera.set`.
    fn set(&self, args: &Value, cameras: &mut BTreeMap<String, Camera>) -> (Outcome, bool) {
        let set = match args::camera_set(args) {
            Ok(set) => set,
            Err(why) => return (Outcome::error(codes::INVALID_MESSAGE, why), false),
        };
        let Ok(address) = set.address.parse::<IpAddr>() else {
            return (refused("invalid_address"), false);
        };
        if !(self.allowed)(address) {
            return (refused("not_local"), false);
        }
        if !cameras.contains_key(&set.camera_id) && cameras.len() >= MAX_CAMERAS {
            return (refused("too_many"), false);
        }
        let camera = Camera {
            name: set.name,
            address,
            port: set.port,
        };
        let mut changed = cameras.clone();
        changed.insert(set.camera_id.clone(), camera);
        if let Err(error) = save(&self.store, &changed) {
            return (store_failed(&error), false);
        }
        *cameras = changed;
        tracing::info!(camera = %set.camera_id, %address, port = set.port, "camera set");
        (Outcome::Ok(json!({"accepted": true})), true)
    }

    /// `ptz.camera.remove`.
    fn remove(&self, args: &Value, cameras: &mut BTreeMap<String, Camera>) -> (Outcome, bool) {
        let command = match args::camera_only(args) {
            Ok(command) => command,
            Err(why) => return (Outcome::error(codes::INVALID_MESSAGE, why), false),
        };
        if !cameras.contains_key(&command.camera_id) {
            return (Outcome::Ok(json!({"removed": false})), false);
        }
        let mut changed = cameras.clone();
        changed.remove(&command.camera_id);
        if let Err(error) = save(&self.store, &changed) {
            return (store_failed(&error), false);
        }
        *cameras = changed;
        tracing::info!(camera = %command.camera_id, "camera removed");
        (Outcome::Ok(json!({"removed": true})), true)
    }

    /// `ptz.preset.recall`, `ptz.preset.save` and `ptz.home`: one VISCA command to the camera.
    async fn camera(
        &self,
        args: &Value,
        cameras: &BTreeMap<String, Camera>,
        action: Action,
    ) -> Outcome {
        let parsed = match action {
            Action::Home => args::camera_only(args),
            Action::Recall | Action::Save => args::preset(args),
        };
        let command = match parsed {
            Ok(command) => command,
            Err(why) => return Outcome::error(codes::INVALID_MESSAGE, why),
        };
        let Some(camera) = cameras.get(&command.camera_id) else {
            return refused("unknown_camera");
        };
        // The store only holds allowed addresses, but check again before sending.
        if !(self.allowed)(camera.address) {
            return refused("not_local");
        }
        let preset = command.preset.unwrap_or(0);
        let (message, wait) = match action {
            Action::Recall => (visca::recall(preset), visca::Wait::Ack),
            Action::Save => (visca::save(preset), visca::Wait::Completion),
            Action::Home => (visca::home(), visca::Wait::Ack),
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let to = SocketAddr::new(camera.address, camera.port);
        match visca::send(to, sequence, &message, wait, self.timing).await {
            Ok(()) => {
                tracing::info!(camera = %command.camera_id, action = action.as_str(), preset = command.preset, "camera command done");
                Outcome::Ok(json!({"accepted": true, "at": timestamp(SystemTime::now())}))
            }
            Err(visca::Failure::NoAnswer) => {
                tracing::warn!(camera = %command.camera_id, %to, action = action.as_str(), "the camera didn't answer");
                refused("no_answer")
            }
            Err(visca::Failure::Camera(code)) => {
                tracing::warn!(camera = %command.camera_id, action = action.as_str(), code = format_args!("{code:02x}"), "the camera refused the command");
                refused("camera_error")
            }
        }
    }
}

/// A VISCA command the module sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Recall,
    Save,
    Home,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Recall => "preset.recall",
            Self::Save => "preset.save",
            Self::Home => "home",
        }
    }
}

/// A refusal: the command was processed, and changed nothing.
fn refused(reason: &str) -> Outcome {
    Outcome::Ok(json!({"accepted": false, "reason": reason}))
}

fn store_failed(error: &io::Error) -> Outcome {
    tracing::warn!(%error, "the camera store can't be written");
    Outcome::error(codes::INTERNAL, format!("the camera store: {error}"))
}

/// The `ptz` shadow's reported state.
fn reported(cameras: &BTreeMap<String, Camera>) -> Map<String, Value> {
    let cameras: Map<String, Value> = cameras
        .iter()
        .map(|(id, camera)| {
            let mut entry = json!({"address": camera.address.to_string(), "port": camera.port});
            if let Some(name) = &camera.name {
                entry["name"] = json!(name);
            }
            (id.clone(), entry)
        })
        .collect();
    let mut reported = Map::new();
    reported.insert("cameras".into(), Value::Object(cameras));
    reported
}

/// The stored cameras; none if there's no store yet. Entries with an ID that isn't a `CameraId`
/// are dropped.
fn load(path: &Path) -> io::Result<BTreeMap<String, Camera>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    };
    let stored: Stored = serde_json::from_str(&text).map_err(io::Error::other)?;
    Ok(stored
        .cameras
        .into_iter()
        .filter(|(id, _)| args::valid_camera_id(id))
        .take(MAX_CAMERAS)
        .collect())
}

/// Writes the store whole: a new file beside it (0600), synced, then renamed over it.
fn save(path: &Path, cameras: &BTreeMap<String, Camera>) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let json = serde_json::to_vec_pretty(&Stored {
        cameras: cameras.clone(),
    })
    .map_err(io::Error::other)?;
    let new = path.with_extension("json.new");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(&json)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(&new, path)
}
