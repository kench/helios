//! Device modules (HLD section 6), each turned on by its `[modules.<name>]` config section, and
//! the framework that runs them (LLD 5, section 14; LLD 8, section 3).
//!
//! - `barcode`: scans from the scanner's barcode engine (LLD 8).
//! - `checkin`: SOBA ticket check-in from the barcode module's scans (LLD 14).
//! - `display`: screens on the scanner's framebuffer (LLD 9).
//! - `usb`: USB devices arriving and leaving, from kernel uevents and sysfs (LLD 5).
//! - `stream`: video streams to SRT listeners through ffmpeg (LLD 4).
//! - `net`: network interfaces, their link state, addresses and default routes (LLD 3).
//! - `gps`: the position, from gpsd (LLD 10).
//! - `ptz`: PTZ cameras on the LAN, over VISCA over IP: presets and home.
//! - `web`: the console, served by the board for phones on the same network (LLD 13).
//! - `synology`: a Synology NAS's DSM version and model (the Synology package only).
//!
//! Each module is behind a Cargo feature (`module-barcode`, `module-checkin`, `module-display`, `module-usb`, `module-stream`,
//! `module-net`, `module-gps`, `module-ptz`, `module-web`, `module-synology`), off by default, so a device's build
//! carries only the modules it uses. In a build without it, the module's config section is
//! reported as unused, like any other unknown section.
//!
//! A module implements [`Module`]. The [`supervisor`] runs each enabled module as its own task,
//! gives every run a fresh [`ModuleContext`], and restarts a module whose run fails, panics or
//! ends without being cancelled, with backoff. Each module's state goes in the `helios` shadow.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::SystemTime;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::mqtt::manager::MqttHandle;
use crate::mqtt::shadow::ShadowHandle;
use crate::router::PendingCommand;

#[cfg(feature = "module-barcode")]
pub mod barcode;
#[cfg(feature = "module-checkin")]
pub mod checkin;
#[cfg(feature = "module-display")]
pub mod display;
#[cfg(feature = "module-gps")]
pub mod gps;
#[cfg(feature = "module-net")]
pub mod net;
#[cfg(feature = "module-ptz")]
pub mod ptz;
#[cfg(feature = "module-stream")]
pub mod stream;
pub mod supervisor;
#[cfg(feature = "module-synology")]
pub mod synology;
#[cfg(feature = "module-usb")]
pub mod usb;
#[cfg(feature = "module-web")]
pub mod web;

/// What a module's run returns.
pub type ModuleFuture<'a> = Pin<Box<dyn Future<Output = Result<(), ModuleError>> + Send + 'a>>;

/// A device module. Futures are boxed so modules can live in a `Vec<Arc<dyn Module>>` without
/// the `async-trait` crate.
pub trait Module: Send + Sync + 'static {
    /// The stable name: the command topic, the shadow's name and the config section.
    fn name(&self) -> &'static str;

    /// Runs until `ctx.cancel` fires, then returns `Ok(())`. Returning an error, panicking or
    /// returning while not cancelled makes the supervisor restart the module with a new context.
    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_>;
}

/// Why a module's run failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ModuleError(pub String);

/// What one run of a module gets. Every run gets a new command channel, so a restarted module
/// starts from a clean queue. Writes to a module are commands; its shadow is reported-only (the
/// page "Helios - State Management: Tenets and Practices").
#[derive(Debug)]
pub struct ModuleContext {
    /// Commands on `helios/<thing>/cmd/<name>` (`RouterHandle::register`).
    pub commands: mpsc::Receiver<PendingCommand>,
    /// For the module's reported state.
    pub shadows: ShadowHandle,
    /// For events (`publish_event`) and the connection's status.
    pub mqtt: MqttHandle,
    /// Normally `/sys`.
    pub sysfs: PathBuf,
    /// Shutdown.
    pub cancel: CancellationToken,
}

/// Where a module is in its life, as the `helios` shadow reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    /// Running.
    Running,
    /// Waiting to start again after a failure.
    Restarting,
    /// Stopped at shutdown.
    Stopped,
}

impl RunState {
    /// The name in the shadow.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Restarting => "restarting",
            Self::Stopped => "stopped",
        }
    }
}

/// One module's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleStatus {
    /// Running, restarting or stopped.
    pub state: RunState,
    /// How many times it has been restarted since Helios started.
    pub restarts: u32,
    /// Why the last run failed.
    pub last_error: Option<String>,
    /// When the state last changed.
    pub since: SystemTime,
}

/// Every supervised module's state, by name.
pub type ModuleStates = BTreeMap<&'static str, ModuleStatus>;
