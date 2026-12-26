//! The `synology` module, for the Synology package only (`module-synology`): the NAS's DSM
//! version and model, read from DSM's own files, in the `synology` shadow. The Control API's
//! GetDevice returns it as `synology` (helios-contract's `SynologySystem`, which gives the
//! shadow's layout).
//!
//! It reads, as the package's unprivileged user:
//!
//! - `/etc.defaults/VERSION`: `productversion` (7.2.2), `buildnumber` (72806) and
//!   `smallfixnumber` (11, DSM's "Update 11");
//! - `/etc.defaults/synoinfo.conf`: `upnpmodelname` (DS220+) and `platform_name` (geminilake);
//! - `/proc/sys/kernel/syno_hw_version`, for the model if `synoinfo.conf` doesn't name it.
//!
//! It reads them when it starts and every hour (DSM restarts packages when it updates, so an
//! update shows at once). It changes nothing and takes no commands. Without a DSM version
//! (not a NAS, or the files are unreadable) it reports nothing and tries again an hour later.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use crate::mqtt::envelope::timestamp;
use crate::router::{Outcome, codes};

const MODULE: &str = "synology";
/// How often DSM's files are read again.
const INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The longest value reported (the contract's `SynologyText`).
const MAX_TEXT: usize = 64;

/// `[modules.synology]`. Unlike the other modules it's on when the section is absent: the
/// package's build has it only to run it, and NAS configs written before it have no section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SynologySettings {
    pub(crate) enabled: bool,
}

impl Default for SynologySettings {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl SynologySettings {
    /// The settings if the module is enabled.
    #[must_use]
    pub(crate) fn check(self) -> Option<Self> {
        self.enabled.then_some(self)
    }
}

/// The supervised synology module.
pub struct SynologyModule {
    /// `/`, or a test's folder standing in for it.
    root: PathBuf,
}

impl SynologyModule {
    /// The module, reading the real files.
    #[must_use]
    pub fn new(_settings: &SynologySettings) -> Self {
        Self { root: "/".into() }
    }

    #[cfg(test)]
    fn with_root(root: &Path) -> Self {
        Self { root: root.into() }
    }
}

impl Module for SynologyModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(self.serve(ctx))
    }
}

impl SynologyModule {
    async fn serve(&self, mut ctx: ModuleContext) -> Result<(), ModuleError> {
        let mut warned = false;
        let mut commands_open = true;
        loop {
            match read(&self.root) {
                Some(system) => {
                    warned = false;
                    ctx.shadows
                        .report(MODULE, reported(&system, SystemTime::now()));
                }
                None if !warned => {
                    warned = true;
                    tracing::warn!(
                        "no DSM version in /etc.defaults/VERSION; not reporting the synology \
                         shadow (trying again hourly)"
                    );
                }
                None => {}
            }
            let next = tokio::time::sleep(INTERVAL);
            tokio::pin!(next);
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => return Ok(()),
                    () = &mut next => break,
                    command = ctx.commands.recv(), if commands_open => match command {
                        Some(pending) => {
                            let name = pending.command.name.clone();
                            pending.respond(Outcome::error(
                                codes::UNKNOWN_COMMAND,
                                format!("no command synology.{name}"),
                            ));
                        }
                        None => commands_open = false,
                    },
                }
            }
        }
    }
}

/// What DSM's files say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct System {
    pub(crate) version: String,
    pub(crate) build: Option<u64>,
    pub(crate) update: Option<u64>,
    pub(crate) model: Option<String>,
    pub(crate) platform: Option<String>,
}

/// Reads DSM's files under `root`; `None` without a DSM version.
pub(crate) fn read(root: &Path) -> Option<System> {
    let version_file = std::fs::read_to_string(root.join("etc.defaults/VERSION")).ok()?;
    let version = value(&version_file, "productversion")?;
    let number = |key: &str| value(&version_file, key).and_then(|text| text.parse().ok());
    let synoinfo =
        std::fs::read_to_string(root.join("etc.defaults/synoinfo.conf")).unwrap_or_default();
    let model = value(&synoinfo, "upnpmodelname").or_else(|| {
        std::fs::read_to_string(root.join("proc/sys/kernel/syno_hw_version"))
            .ok()
            .and_then(|text| text_value(text.trim()))
    });
    Some(System {
        version,
        build: number("buildnumber"),
        update: number("smallfixnumber"),
        model,
        platform: value(&synoinfo, "platform_name"),
    })
}

/// `key`'s value in DSM's `key="value"` format, if it's text worth reporting.
fn value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (name, rest) = line.split_once('=')?;
        if name.trim() != key {
            return None;
        }
        let rest = rest.trim();
        let unquoted = rest
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(rest);
        text_value(unquoted)
    })
}

/// `text` if it's 1 to 64 printable ASCII characters.
fn text_value(text: &str) -> Option<String> {
    (!text.is_empty()
        && text.len() <= MAX_TEXT
        && text.chars().all(|c| c.is_ascii_graphic() || c == ' '))
    .then(|| text.to_owned())
}

/// The `synology` shadow's reported state.
pub(crate) fn reported(system: &System, read_at: SystemTime) -> Map<String, Value> {
    let mut dsm = Map::new();
    dsm.insert("version".into(), json!(system.version));
    if let Some(build) = system.build {
        dsm.insert("build".into(), json!(build));
    }
    if let Some(update) = system.update {
        dsm.insert("update".into(), json!(update));
    }
    let mut reported = Map::new();
    reported.insert("dsm".into(), Value::Object(dsm));
    if let Some(model) = &system.model {
        reported.insert("model".into(), json!(model));
    }
    if let Some(platform) = &system.platform {
        reported.insert("platform".into(), json!(platform));
    }
    reported.insert("read_at".into(), json!(timestamp(read_at)));
    reported
}

#[cfg(test)]
mod tests;
