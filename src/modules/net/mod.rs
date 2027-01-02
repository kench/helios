//! Network interfaces, their link state, addresses and default routes, in the `net` shadow
//! (LLD 3, sections 2 and 7; part 1 of the net module).
//!
//! The module reads the kernel's tables over rtnetlink ([`netlink`]) when it starts, then a
//! thread listens for changes to links, addresses and routes. A change starts a short quiet
//! period; when it ends (or 5 s after the first change, if changes keep coming) the module
//! reads everything again and reports the new snapshot, with a `net.changed` event naming what
//! differs. It also reads everything every minute, in case a change was missed.
//!
//! Reading the tables changes no interface, address or route and needs no capability (Wi-Fi
//! changes are commands, applied by `helios wifi-apply`, [`wifi`]). The change socket is read on its own thread, so registering it with tokio (an `unsafe` operation) isn't
//! needed.

pub(crate) mod cellular;
pub mod egress;
pub(crate) mod netlink;
pub(crate) mod nl80211;
pub(crate) mod routes;
pub(crate) mod shaping;
pub(crate) mod snapshot;
pub(crate) mod wifi;

use std::collections::BTreeMap;
use std::future::pending;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use crate::identity::manager::IdentityState;
use crate::identity::secrets::{Sealed, SecretError, open_sealed};
use crate::mqtt::envelope::timestamp;
use crate::router::{Outcome, PendingCommand, codes};
use cellular::store::{self, Store as CellularStore, StoreError as CellularStoreError};
use cellular::{Credential, CredentialSource, Hotspot};
use netlink::{Kernel, Rtnetlink, Watch};
#[cfg(test)]
use nl80211::NoWireless;
use nl80211::{Nl80211, Wireless};
use shaping::kernel::{QueueKernel, Tc};
use wifi::{Network, Passphrase, Refused, Store, StoreError};

const MODULE: &str = "net";
/// How long the tables must be quiet after a change before they're read.
const QUIET: Duration = Duration::from_secs(1);
/// The longest a change waits to be reported while changes keep coming.
const MAX_DELAY: Duration = Duration::from_secs(5);
/// How often everything is read again, changes or not.
const RESYNC: Duration = Duration::from_secs(60);
/// The step the Wi-Fi signal is reported in, dB.
const SIGNAL_STEP: i64 = 5;

/// The cellular details last read from the configured hotspots, with when (see
/// [`NetModule::cellular`]).
type CellularCache = Arc<std::sync::Mutex<Option<(Instant, Map<String, Value>)>>>;

/// `[modules.net]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetSettings {
    pub(crate) enabled: bool,
    /// Interface names to leave out; a trailing `*` matches a prefix.
    exclude: Vec<String>,
    /// Check each source-routed uplink's public IPv4 address with the bootstrap API's egress
    /// echo (LLD 3, section 3), when Helios has a bootstrap service.
    pub(crate) public_address_check: bool,
    /// How each check leaves through its uplink: `source_route` (with `helios-routes`) or
    /// `interface` (LLD 19, section 6.2).
    pub(crate) public_address_via: egress::Via,
    /// `[[modules.net.shaping]]`: uplink shaping's rules (LLD 3, section 11), in order, until
    /// the Control API sets its own.
    pub(crate) shaping: Vec<shaping::Rule>,
    /// How much delay beyond the device an automatic rule's uplink may add under load before
    /// its rate is cut, ms (section 11.11), until the Control API sets its own.
    pub(crate) shaping_delay_ms: u32,
    /// Report only: refuse the commands that change the device's network (`wifi.set`,
    /// `wifi.remove`, `cellular.set`, `cellular.remove`, `shaping.set`), for a device whose network
    /// something else manages, such as a Synology NAS (DSM). The `*.list` reads still answer.
    pub(crate) read_only: bool,
}

impl Default for NetSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            exclude: vec!["veth*".into()],
            public_address_check: true,
            public_address_via: egress::Via::default(),
            shaping: Vec::new(),
            shaping_delay_ms: shaping::DELAY_MS,
            read_only: false,
        }
    }
}

impl NetSettings {
    pub(crate) fn check(self) -> Result<Option<Self>, String> {
        for pattern in &self.exclude {
            let name = pattern.strip_suffix('*').unwrap_or(pattern);
            if name.is_empty()
                || name.len() > 15
                || name.contains(['*', '/', '\0'])
                || name.chars().any(char::is_whitespace)
            {
                return Err(format!(
                    "modules.net.exclude: {pattern:?} isn't an interface name or a prefix \
                     followed by *"
                ));
            }
        }
        shaping::check(&self.shaping)
            .map_err(|problem| format!("modules.net.shaping: {problem}"))?;
        shaping::check_delay(self.shaping_delay_ms)
            .map_err(|problem| format!("modules.net.shaping_delay_ms: {problem}"))?;
        Ok(self.enabled.then_some(self))
    }

    pub(crate) fn excludes(&self, name: &str) -> bool {
        self.exclude
            .iter()
            .any(|pattern| match pattern.strip_suffix('*') {
                Some(prefix) => name.starts_with(prefix),
                None => name == pattern,
            })
    }
}

/// Reads the kernel's tables and builds the snapshot `helios net list` prints and the module
/// reports (without `since`, which only the module tracks).
///
/// # Errors
///
/// Netlink errors.
pub(crate) fn current(
    kernel: &dyn Kernel,
    wireless: &dyn Wireless,
    sysfs: &std::path::Path,
    settings: &NetSettings,
) -> std::io::Result<snapshot::Snapshot> {
    let tables = netlink::read(kernel)?;
    Ok(snapshot::build_with(&tables, sysfs, settings, wireless))
}

/// The supervised net module.
pub struct NetModule {
    settings: NetSettings,
    kernel: Arc<dyn Kernel>,
    /// What the Wi-Fi interfaces are joined to (section 10.5).
    wireless: Arc<dyn Wireless>,
    /// The Wi-Fi networks Helios wants (section 10).
    wifi: Store,
    /// What `helios wifi-apply` last did.
    wifi_status: PathBuf,
    /// The identity, for opening passphrases sealed to the device.
    identity: Option<tokio::sync::watch::Receiver<IdentityState>>,
    /// The egress echo, for each uplink's public address (section 3); `None` turns it off.
    egress: Option<Arc<dyn egress::Probe>>,
    /// Where the uplink view goes (kinds, metrics, public addresses), for the stream daemon's
    /// standby (section 3.5.1).
    uplink_view: Option<tokio::sync::watch::Sender<Value>>,
    /// The uplinks' queues, for their shaping counters (section 11).
    queues: Arc<dyn QueueKernel>,
    /// Where the Control API's shaping rules are saved.
    shaping_store: PathBuf,
    /// What `helios net routes` last did to each uplink's queue.
    shaping_status: PathBuf,
    /// The hotspots Helios polls, added and removed at runtime like Wi-Fi networks (section 9).
    cellular_store: CellularStore,
    /// The cellular details last read from the stored hotspots, with when, so they are polled at
    /// most once a [`RESYNC`] period rather than on every change (section 9).
    cellular_cache: CellularCache,
}

impl NetModule {
    /// The module, reading the real kernel.
    #[must_use]
    pub fn new(
        settings: NetSettings,
        identity: tokio::sync::watch::Receiver<IdentityState>,
    ) -> Self {
        Self {
            settings,
            kernel: Arc::new(Rtnetlink),
            wireless: Arc::new(Nl80211),
            wifi: Store::new(wifi::STORE),
            wifi_status: wifi::STATUS.into(),
            identity: Some(identity),
            egress: None,
            uplink_view: None,
            queues: Arc::new(Tc),
            shaping_store: shaping::STORE.into(),
            shaping_status: shaping::STATUS.into(),
            cellular_store: CellularStore::new(store::STORE),
            cellular_cache: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Publishes the uplink view to `view` after each reading.
    #[must_use]
    pub fn with_uplink_view(mut self, view: tokio::sync::watch::Sender<Value>) -> Self {
        self.uplink_view = Some(view);
        self
    }

    /// Checks the uplinks' public addresses with `client`, unless the settings turn it off.
    #[must_use]
    pub fn with_egress(mut self, client: egress::EgressClient) -> Self {
        if self.settings.public_address_check {
            self.egress = Some(Arc::new(client));
        }
        self
    }

    #[cfg(test)]
    fn with_kernel(
        settings: NetSettings,
        kernel: Arc<dyn Kernel>,
        wifi_dir: &std::path::Path,
    ) -> Self {
        Self {
            settings,
            kernel,
            wireless: Arc::new(NoWireless),
            wifi: Store::new(wifi_dir.join("networks.json")),
            wifi_status: wifi_dir.join("status.json"),
            identity: None,
            egress: None,
            uplink_view: None,
            queues: Arc::new(Tc),
            shaping_store: wifi_dir.join("shaping.json"),
            shaping_status: wifi_dir.join("shaping-status.json"),
            cellular_store: CellularStore::new(wifi_dir.join("hotspots.json")),
            cellular_cache: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[cfg(test)]
    fn with_queues(mut self, queues: Arc<dyn QueueKernel>) -> Self {
        self.queues = queues;
        self
    }

    #[cfg(test)]
    fn with_wireless(mut self, wireless: Arc<dyn Wireless>) -> Self {
        self.wireless = wireless;
        self
    }

    #[cfg(test)]
    fn with_probe(mut self, probe: Arc<dyn egress::Probe>) -> Self {
        self.egress = Some(probe);
        self
    }

    #[cfg(test)]
    fn with_identity(mut self, identity: tokio::sync::watch::Receiver<IdentityState>) -> Self {
        self.identity = Some(identity);
        self
    }
}

impl Module for NetModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(self.watch(ctx))
    }
}

impl NetModule {
    async fn watch(&self, mut ctx: ModuleContext) -> Result<(), ModuleError> {
        let watch = self
            .kernel
            .watch()
            .map_err(|error| ModuleError(format!("can't listen for network changes: {error}")))?;
        let (changed, mut changes) = mpsc::channel(1);
        std::thread::Builder::new()
            .name("helios-net".into())
            .spawn(move || listen(watch, &changed))
            .map_err(|error| ModuleError(format!("can't start the network listener: {error}")))?;
        let mut reporter = Reporter::default();
        let mut checks = egress::Checks::default();
        // The public-address check in flight: the uplink, its source address and the task.
        let mut running: Option<Running> = None;
        self.refresh(&ctx, &mut reporter, &mut checks).await?;
        let mut first_change: Option<Instant> = None;
        let mut quiet_until = Instant::now();
        let mut resync_at = Instant::now() + RESYNC;
        let mut commands_open = true;
        loop {
            let due = first_change.map(|first| quiet_until.min(first + MAX_DELAY));
            let next_check = match (&self.egress, &running) {
                (Some(_), None) => checks.next().map(|(_, _, at)| at),
                _ => None,
            };
            tokio::select! {
                () = ctx.cancel.cancelled() => {
                    if let Some(check) = running.take() {
                        check.task.abort();
                    }
                    return Ok(());
                }
                () = sleep_until(next_check) => {
                    if let (Some(probe), Some((name, source, _))) = (&self.egress, checks.next()) {
                        let probe = Arc::clone(probe);
                        let interface = (self.settings.public_address_via
                            == egress::Via::Interface)
                            .then(|| name.clone());
                        running = Some(Running {
                            name,
                            source,
                            task: tokio::spawn(async move { probe.check(source, interface).await }),
                        });
                    }
                }
                done = finished(&mut running) => {
                    if let Some(check) = running.take() {
                        let result = done.unwrap_or_else(|error| Err(format!("check failed: {error}")));
                        checks.record(&check.name, check.source, result, Instant::now(), SystemTime::now());
                        self.refresh(&ctx, &mut reporter, &mut checks).await?;
                    }
                }
                command = ctx.commands.recv(), if commands_open => match command {
                    Some(command) => {
                        let changed = self.command(command, &reporter).await;
                        if changed {
                            self.refresh(&ctx, &mut reporter, &mut checks).await?;
                        }
                    }
                    None => commands_open = false,
                },
                change = changes.recv() => {
                    if change.is_none() {
                        return Err(ModuleError("the network change listener stopped".into()));
                    }
                    let now = Instant::now();
                    first_change.get_or_insert(now);
                    quiet_until = now + QUIET;
                }
                () = sleep_until(due) => {
                    first_change = None;
                    self.refresh(&ctx, &mut reporter, &mut checks).await?;
                    resync_at = Instant::now() + RESYNC;
                }
                () = tokio::time::sleep_until(resync_at) => {
                    self.refresh(&ctx, &mut reporter, &mut checks).await?;
                    resync_at = Instant::now() + RESYNC;
                }
            }
        }
    }

    /// Reads everything and reports it if it changed.
    async fn refresh(
        &self,
        ctx: &ModuleContext,
        reporter: &mut Reporter,
        checks: &mut egress::Checks,
    ) -> Result<(), ModuleError> {
        let kernel = Arc::clone(&self.kernel);
        let wireless = Arc::clone(&self.wireless);
        let sysfs: PathBuf = ctx.sysfs.clone();
        let settings = self.settings.clone();
        let (store, status) = (self.wifi.clone(), self.wifi_status.clone());
        let queues = Arc::clone(&self.queues);
        let (shaping_store, shaping_status) =
            (self.shaping_store.clone(), self.shaping_status.clone());
        let (snapshot, wifi, shaping) = tokio::task::spawn_blocking(move || {
            let tables = netlink::read(kernel.as_ref())?;
            let mut snapshot = snapshot::build_with(&tables, &sysfs, &settings, wireless.as_ref());
            let shaping = shaping_report(
                &effective_shaping(&settings.shaping, settings.shaping_delay_ms, &shaping_store),
                &shaping_status,
                queues.as_ref(),
                &tables,
                &mut snapshot.interfaces,
            );
            Ok::<_, std::io::Error>((snapshot, wifi::report(&store, &status), shaping))
        })
        .await
        .map_err(|error| ModuleError(format!("reading the network tables: {error}")))?
        .map_err(|error| ModuleError(format!("reading the network tables: {error}")))?;
        let mut snapshot = snapshot;
        if self.egress.is_some() {
            checks.sync(
                &egress::uplinks(&snapshot.interfaces, self.settings.public_address_via),
                Instant::now(),
            );
            for (name, interface) in &mut snapshot.interfaces {
                interface["public_ipv4"] = checks.report(name);
            }
        }
        let hotspots = self.hotspots(&snapshot.interfaces).await;
        if let Some(view) = &self.uplink_view {
            let current = uplink_view(&snapshot.interfaces);
            view.send_if_modified(|last| {
                let changed = *last != current;
                *last = current;
                changed
            });
        }
        if let Some((reported, event)) =
            reporter.update(snapshot, wifi, shaping, hotspots, SystemTime::now())
        {
            ctx.shadows.report(MODULE, reported);
            if let Some(event) = event {
                ctx.mqtt.publish_event(MODULE, "net.changed", event);
            }
        }
        Ok(())
    }

    /// The stored hotspots for the `net.hotspots` shadow (section 9): each one's configuration
    /// (name, vendor, interface, host, port, whether a credential is set) merged with its latest
    /// cellular reading, so the list is the management view and the signal in one. `null` when the
    /// store can't be read, so a read error doesn't erase the entries. Readings are cached for a
    /// [`RESYNC`] period, so a reporting burst doesn't poll the hotspots on every change.
    async fn hotspots(&self, interfaces: &Map<String, Value>) -> Value {
        let hotspots = match self.cellular_store.load() {
            Ok(hotspots) => hotspots,
            Err(error) => {
                tracing::warn!(%error, "the hotspot store can't be read");
                return Value::Null;
            }
        };
        if hotspots.is_empty() {
            return json!([]);
        }
        let readings = self.cellular_readings(&hotspots, interfaces).await;
        let list: Vec<Value> = hotspots
            .iter()
            .map(|hotspot| {
                let mut entry = hotspot.summary();
                if let (Some(object), Some(Value::Object(reading))) =
                    (entry.as_object_mut(), readings.get(&hotspot.name))
                {
                    for (key, value) in reading {
                        object.insert(key.clone(), value.clone());
                    }
                }
                entry
            })
            .collect();
        json!(list)
    }

    /// The hotspots' cellular readings, keyed by name, read over the LAN and cached for a
    /// [`RESYNC`] period. A hotspot that can't be read is reported as its error, not left out.
    async fn cellular_readings(
        &self,
        hotspots: &[Hotspot],
        interfaces: &Map<String, Value>,
    ) -> Map<String, Value> {
        let fresh = self.cellular_cache.lock().ok().and_then(|cache| {
            cache
                .as_ref()
                .filter(|(at, _)| at.elapsed() < RESYNC)
                .map(|(_, reports)| reports.clone())
        });
        if let Some(reports) = fresh {
            return reports;
        }
        let reports = cellular::collect(hotspots, interfaces).await;
        if let Ok(mut cache) = self.cellular_cache.lock() {
            *cache = Some((Instant::now(), reports.clone()));
        }
        reports
    }

    /// Drops the cached readings, so the next report re-polls (after a hotspot changes).
    fn invalidate_cellular_cache(&self) {
        if let Ok(mut cache) = self.cellular_cache.lock() {
            *cache = None;
        }
    }
}

impl NetModule {
    /// Answers a command. `true` if the Wi-Fi networks changed, so the shadow is reported again.
    async fn command(&self, mut pending: PendingCommand, reporter: &Reporter) -> bool {
        let args = std::mem::take(&mut pending.command.args);
        let name = std::mem::take(&mut pending.command.name);
        if self.settings.read_only
            && matches!(
                name.as_str(),
                "wifi.set" | "wifi.remove" | "cellular.set" | "cellular.remove" | "shaping.set"
            )
        {
            // The Control API passes UNKNOWN_COMMAND on as `unsupported`.
            pending.respond(Outcome::error(
                codes::UNKNOWN_COMMAND,
                format!(
                    "net.{name}: this device's network is read-only here \
                     (modules.net.read_only): the system manages it"
                ),
            ));
            return false;
        }
        let (outcome, changed) = match name.as_str() {
            "wifi.set" => self.wifi_set(args, reporter).await,
            "wifi.remove" => self.wifi_remove(&args),
            "wifi.list" => (self.wifi_list(), false),
            "cellular.set" => self.cellular_set(args).await,
            "cellular.remove" => self.cellular_remove(&args),
            "cellular.list" => (self.cellular_list(), false),
            "shaping.set" => self.shaping_set(&args),
            other => (
                Outcome::error(codes::UNKNOWN_COMMAND, format!("no command {other}")),
                false,
            ),
        };
        pending.respond(outcome);
        changed
    }

    /// `net.wifi.set {ssid, passphrase?, hidden?}`: adds or replaces a network. The passphrase
    /// is a string, or `{"sealed": {"enc", "ct"}}` sealed to the device for this SSID (LLD 3,
    /// section 10.7), as the Control API sends it.
    async fn wifi_set(&self, args: Value, reporter: &Reporter) -> (Outcome, bool) {
        let Value::Object(mut args) = args else {
            return (
                invalid_args("net.wifi.set takes {ssid, passphrase?, hidden?}"),
                false,
            );
        };
        // Take the passphrase out first, so it's wiped whatever happens next.
        let passphrase = args.remove("passphrase");
        let Some(ssid) = args.get("ssid").and_then(Value::as_str).map(str::to_owned) else {
            return (refusal(&Refused::InvalidSsid), false);
        };
        let passphrase = match passphrase {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => match Passphrase::new(text) {
                Ok(passphrase) => Some(passphrase),
                Err(refused) => return (refusal(&refused), false),
            },
            Some(Value::Object(mut wrapper)) => match wrapper.remove("sealed") {
                Some(sealed) if sealed.is_object() => {
                    match self.open_passphrase(&ssid, sealed).await {
                        Ok(passphrase) => Some(passphrase),
                        Err(outcome) => return (outcome, false),
                    }
                }
                _ => return (refusal(&Refused::InvalidPassphrase), false),
            },
            Some(_) => return (refusal(&Refused::InvalidPassphrase), false),
        };
        let hidden = match args.get("hidden") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(hidden)) => *hidden,
            Some(_) => return (invalid_args("hidden must be true or false"), false),
        };
        if !reporter.has_wifi() {
            return (refusal(&Refused::NoAdapter), false);
        }
        let network = Network {
            ssid,
            passphrase,
            hidden,
        };
        let summary = network.summary();
        match self.wifi.set(network) {
            Ok(()) => {
                tracing::info!(ssid = %summary["ssid"], "Wi-Fi network saved");
                (Outcome::Ok(json!({"network": summary})), true)
            }
            Err(StoreError::Refused(refused)) => (refusal(&refused), false),
            Err(StoreError::Io(error)) => (store_failed(&error), false),
        }
    }

    /// Opens a passphrase sealed to the device for `ssid`.
    async fn open_passphrase(&self, ssid: &str, sealed: Value) -> Result<Passphrase, Outcome> {
        let unreadable = |error: &SecretError| {
            tracing::warn!(%error, %ssid, "sealed Wi-Fi passphrase not opened");
            Outcome::error(error.code(), error.to_string())
        };
        let sealed: Sealed = serde_json::from_value(sealed)
            .map_err(|_| unreadable(&SecretError::Malformed("sealed is {enc, ct}")))?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| unreadable(&SecretError::NoKey))?;
        let aad = format!("wifi.passphrase {ssid}");
        let opened = open_sealed(identity, aad.as_bytes(), &sealed)
            .await
            .map_err(|error| unreadable(&error))?;
        let text =
            String::from_utf8(opened.to_vec()).map_err(|_| refusal(&Refused::InvalidPassphrase))?;
        Passphrase::new(text).map_err(|refused| refusal(&refused))
    }

    /// `net.wifi.remove {ssid}`.
    fn wifi_remove(&self, args: &Value) -> (Outcome, bool) {
        let Some(ssid) = args.get("ssid").and_then(Value::as_str) else {
            return (refusal(&Refused::InvalidSsid), false);
        };
        match self.wifi.remove(ssid) {
            Ok(removed) => {
                if removed {
                    tracing::info!(%ssid, "Wi-Fi network removed");
                }
                (Outcome::Ok(json!({"removed": removed})), removed)
            }
            Err(error) => (store_failed(&error), false),
        }
    }

    /// `net.shaping.set {rules: {set: [...]} | {configured: {}}}`: saves the Control API's uplink
    /// shaping rules, or removes them so `helios.toml`'s apply (section 11.10). `helios net
    /// routes` sees the change within seconds. Answers the rules that now apply.
    fn shaping_set(&self, args: &Value) -> (Outcome, bool) {
        let saved = match shaping::parse_set(args) {
            Ok(saved) => saved,
            Err(message) => return (Outcome::error(codes::INVALID_MESSAGE, message), false),
        };
        if let Err(error) = shaping::save(&self.shaping_store, saved.as_ref()) {
            tracing::warn!(%error, "the shaping rules can't be saved");
            return (
                Outcome::error(codes::INTERNAL, format!("the shaping rules: {error}")),
                false,
            );
        }
        let effective = self.effective_shaping();
        tracing::info!(
            rules = effective.rules.len(), source = ?effective.source,
            delay_threshold_ms = effective.delay_threshold_ms, "uplink shaping rules set"
        );
        (Outcome::Ok(shaping::rules_report(&effective)), true)
    }

    /// The shaping rules and threshold that apply; `helios.toml`'s if the saved ones can't be
    /// read.
    fn effective_shaping(&self) -> shaping::Effective {
        effective_shaping(
            &self.settings.shaping,
            self.settings.shaping_delay_ms,
            &self.shaping_store,
        )
    }

    /// `net.wifi.list`: the networks, without passphrases.
    fn wifi_list(&self) -> Outcome {
        match self.wifi.load() {
            Ok(networks) => Outcome::Ok(json!({
                "networks": networks.iter().map(Network::summary).collect::<Vec<_>>(),
            })),
            Err(error) => store_failed(&error),
        }
    }

    /// `net.cellular.set {name, vendor, interface, host?, port?, credential?}`: adds or replaces a
    /// hotspot (section 9). `host` is optional — absent, the hotspot's address is auto-detected
    /// from the interface's default gateway each read. `credential` is `{username?, secret}`
    /// plaintext, or `{username?, sealed: {enc, ct}}` sealed to the device for this hotspot name,
    /// as the Control API sends it; the device stores the opened secret.
    async fn cellular_set(&self, args: Value) -> (Outcome, bool) {
        let Value::Object(mut args) = args else {
            return (
                invalid_args(
                    "net.cellular.set takes {name, vendor, interface, host?, port?, credential?}",
                ),
                false,
            );
        };
        // Take the credential out first, so it's dropped (wiped) whatever happens next.
        let credential = args.remove("credential");
        let Some(name) = args.get("name").and_then(Value::as_str).map(str::to_owned) else {
            return (refusal_hotspot(&store::Refused::InvalidName), false);
        };
        let vendor: cellular::Vendor = match args.get("vendor").cloned().map(serde_json::from_value)
        {
            Some(Ok(vendor)) => vendor,
            _ => {
                return (
                    invalid_args("vendor must be netgear, fujisoft or glinet"),
                    false,
                );
            }
        };
        let Some(interface) = args
            .get("interface")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return (refusal_hotspot(&store::Refused::InvalidInterface), false);
        };
        // host is optional: absent means auto-detect from the interface's gateway at read time.
        let host = match args.get("host") {
            None | Some(Value::Null) => None,
            Some(Value::String(host)) => Some(host.clone()),
            Some(_) => return (refusal_hotspot(&store::Refused::InvalidHost), false),
        };
        let port = match args.get("port") {
            None | Some(Value::Null) => cellular::DEFAULT_PORT,
            Some(value) => match value
                .as_u64()
                .filter(|p| (1..=u64::from(u16::MAX)).contains(p))
            {
                #[allow(clippy::cast_possible_truncation)]
                Some(port) => port as u16,
                None => return (refusal_hotspot(&store::Refused::InvalidPort), false),
            },
        };
        let credential = match credential {
            None | Some(Value::Null) => None,
            Some(value) => match self.open_credential(&name, value).await {
                Ok(credential) => Some(credential),
                Err(outcome) => return (outcome, false),
            },
        };
        let hotspot = Hotspot {
            name,
            vendor,
            interface,
            host,
            port,
            credential,
        };
        let summary = hotspot.summary();
        match self.cellular_store.set(hotspot) {
            Ok(()) => {
                self.invalidate_cellular_cache();
                tracing::info!(name = %summary["name"], "hotspot saved");
                (Outcome::Ok(json!({ "hotspot": summary })), true)
            }
            Err(CellularStoreError::Refused(refused)) => (refusal_hotspot(&refused), false),
            Err(CellularStoreError::Io(error)) => (cellular_store_failed(&error), false),
        }
    }

    /// Resolves a `cellular.set` credential to the plaintext stored on the device, opening a
    /// sealed secret with the device's key (bound to the hotspot name).
    async fn open_credential(&self, name: &str, value: Value) -> Result<Credential, Outcome> {
        let source: CredentialSource = serde_json::from_value(value).map_err(|_| {
            invalid_args("credential is {username?, secret} or {username?, sealed: {enc, ct}}")
        })?;
        let aad = format!("net.cellular.credential {name}");
        source
            .resolve(self.identity.as_ref(), aad.as_bytes())
            .await
            .map_err(|error| {
                tracing::warn!(%error, %name, "hotspot credential not opened");
                Outcome::error(error.code(), error.to_string())
            })
    }

    /// `net.cellular.remove {name}`.
    fn cellular_remove(&self, args: &Value) -> (Outcome, bool) {
        let Some(name) = args.get("name").and_then(Value::as_str) else {
            return (refusal_hotspot(&store::Refused::InvalidName), false);
        };
        match self.cellular_store.remove(name) {
            Ok(removed) => {
                if removed {
                    self.invalidate_cellular_cache();
                    tracing::info!(%name, "hotspot removed");
                }
                (Outcome::Ok(json!({ "removed": removed })), removed)
            }
            Err(error) => (cellular_store_failed(&error), false),
        }
    }

    /// `net.cellular.list`: the hotspots, without secrets.
    fn cellular_list(&self) -> Outcome {
        match self.cellular_store.load() {
            Ok(hotspots) => Outcome::Ok(json!({
                "hotspots": hotspots.iter().map(Hotspot::summary).collect::<Vec<_>>(),
            })),
            Err(error) => cellular_store_failed(&error),
        }
    }
}

fn refusal(refused: &Refused) -> Outcome {
    Outcome::error(refused.code(), refused.to_string())
}

fn refusal_hotspot(refused: &store::Refused) -> Outcome {
    Outcome::error(refused.code(), refused.to_string())
}

fn invalid_args(message: &str) -> Outcome {
    Outcome::error("INVALID_ARGUMENTS", message)
}

fn store_failed(error: &std::io::Error) -> Outcome {
    tracing::warn!(%error, "the Wi-Fi store can't be read or written");
    Outcome::error(codes::INTERNAL, format!("the Wi-Fi store: {error}"))
}

fn cellular_store_failed(error: &std::io::Error) -> Outcome {
    tracing::warn!(%error, "the hotspot store can't be read or written");
    Outcome::error(codes::INTERNAL, format!("the hotspot store: {error}"))
}

/// The shaping rules that apply (`{rules, source}`), and each matched interface's `shaping` added
/// to `interfaces` (not virtual ones, which `helios net routes` doesn't shape).
fn shaping_report(
    effective: &shaping::Effective,
    status: &std::path::Path,
    queues: &dyn QueueKernel,
    tables: &netlink::Tables,
    interfaces: &mut Map<String, Value>,
) -> Value {
    let rules = &effective.rules;
    if !rules.is_empty() {
        let current = queues.queues().unwrap_or_else(|error| {
            tracing::warn!(%error, "can't read the uplinks' queues");
            BTreeMap::new()
        });
        let applied = shaping::status(status);
        for (name, interface) in interfaces.iter_mut() {
            if interface["kind"] == "virtual" {
                continue;
            }
            let queue = tables
                .links
                .iter()
                .find(|link| link.name == *name)
                .and_then(|link| current.get(&link.index));
            if let Some(report) = shaping::report(rules, name, queue, &applied) {
                interface["shaping"] = report;
            }
        }
    }
    shaping::rules_report(effective)
}

/// The shaping rules and threshold that apply; `helios.toml`'s if the saved ones can't be read.
fn effective_shaping(
    configured: &[shaping::Rule],
    configured_delay_ms: u32,
    store: &std::path::Path,
) -> shaping::Effective {
    shaping::effective(configured, configured_delay_ms, store).unwrap_or_else(|error| {
        tracing::warn!(%error, "the saved shaping rules can't be read; using helios.toml's");
        shaping::Effective::configured(configured, configured_delay_ms)
    })
}

/// The listener thread: tells the module about each change, until the module stops listening
/// or the socket fails.
fn listen(mut watch: Box<dyn Watch>, changed: &mpsc::Sender<()>) {
    while !changed.is_closed() {
        match watch.wait() {
            Ok(true) => {
                // A change already waiting covers this one.
                let _ = changed.try_send(());
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%error, "network change socket failed");
                return;
            }
        }
    }
}

/// The view the stream daemon chooses standby uplinks from (section 3.5.1):
/// `{"interfaces": {name: {kind, metric, public_ipv4, signal_dbm}}}`, with `metric` the lowest
/// IPv4 default-route metric, `public_ipv4` only when the latest check found the address (a
/// failing uplink counts as unknown, so its standby is bonded) and `signal_dbm` a Wi-Fi
/// interface's signal, for `stream.metrics` (LLD 15).
fn uplink_view(interfaces: &Map<String, Value>) -> Value {
    let entries: Map<String, Value> = interfaces
        .iter()
        .map(|(name, interface)| {
            let metric = interface["default_routes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|route| route["family"] == "ipv4")
                .filter_map(|route| route["metric"].as_u64())
                .min();
            let public = &interface["public_ipv4"];
            let address = public["address"]
                .as_str()
                .filter(|_| public.get("error").is_none());
            (
                name.clone(),
                json!({
                    "kind": interface["kind"], "metric": metric, "public_ipv4": address,
                    "signal_dbm": interface["wifi"]["signal_dbm"].as_i64(),
                }),
            )
        })
        .collect();
    json!({"interfaces": entries})
}

/// A public-address check in flight.
struct Running {
    name: String,
    source: Ipv4Addr,
    task: tokio::task::JoinHandle<Result<IpAddr, String>>,
}

/// The running check's result, or never when none is running.
async fn finished(
    running: &mut Option<Running>,
) -> Result<Result<IpAddr, String>, tokio::task::JoinError> {
    match running {
        Some(check) => (&mut check.task).await,
        None => pending().await,
    }
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => pending().await,
    }
}

/// What was last reported, and when each interface's `oper_state` last changed.
#[derive(Default)]
struct Reporter {
    last: Option<Map<String, Value>>,
    since: BTreeMap<String, (Value, SystemTime)>,
    warned_truncated: bool,
}

impl Reporter {
    /// The report for `snapshot`, and the event for what changed since the last one, or `None`
    /// if nothing did.
    fn update(
        &mut self,
        snapshot: snapshot::Snapshot,
        wifi: Value,
        shaping: Value,
        hotspots: Value,
        now: SystemTime,
    ) -> Option<(Map<String, Value>, Option<Value>)> {
        if snapshot.truncated && !self.warned_truncated {
            tracing::warn!(
                "more network interfaces or addresses than the net shadow holds; some are left out"
            );
        }
        self.warned_truncated |= snapshot.truncated;
        let mut interfaces = snapshot.interfaces;
        let mut since = BTreeMap::new();
        for (name, interface) in &mut interfaces {
            let state = interface["oper_state"].clone();
            let at = match self.since.get(name) {
                Some((previous, at)) if *previous == state => *at,
                _ => now,
            };
            interface["since"] = json!(timestamp(at));
            since.insert(name.clone(), (state, at));
        }
        self.since = since;
        self.steady_signals(&mut interfaces);
        let mut reported = Map::new();
        reported.insert("interfaces".into(), Value::Object(interfaces));
        reported.insert("truncated".into(), json!(snapshot.truncated));
        reported.insert("wifi".into(), wifi);
        reported.insert("shaping".into(), shaping);
        if !hotspots.is_null() {
            reported.insert("hotspots".into(), hotspots);
        }
        if self.last.as_ref() == Some(&reported) {
            return None;
        }
        let event = self.last.as_ref().and_then(|last| changes(last, &reported));
        self.last = Some(reported.clone());
        Some((reported, event))
    }
}

impl Reporter {
    /// Signal in 5 dB steps that only move when the reading has moved a whole step from the one
    /// last reported for the same access point: it changes all the time, and every change would
    /// rewrite the shadow.
    fn steady_signals(&self, interfaces: &mut Map<String, Value>) {
        for (name, interface) in interfaces.iter_mut() {
            let Some(raw) = interface["wifi"]["signal_dbm"].as_i64() else {
                continue;
            };
            let previous = self
                .last
                .as_ref()
                .and_then(|last| last.get("interfaces"))
                .and_then(|interfaces| interfaces.get(name))
                .map(|before| &before["wifi"])
                .filter(|before| before["bssid"] == interface["wifi"]["bssid"])
                .and_then(|before| before["signal_dbm"].as_i64());
            let steady = match previous {
                Some(previous) if (raw - previous).abs() < SIGNAL_STEP => previous,
                _ => (raw + SIGNAL_STEP / 2).div_euclid(SIGNAL_STEP) * SIGNAL_STEP,
            };
            interface["wifi"]["signal_dbm"] = json!(steady);
        }
    }

    /// Whether the last report had a Wi-Fi interface.
    fn has_wifi(&self) -> bool {
        self.last
            .as_ref()
            .and_then(|last| last.get("interfaces"))
            .and_then(Value::as_object)
            .is_some_and(|interfaces| {
                interfaces
                    .values()
                    .any(|interface| interface["kind"] == "wifi")
            })
    }
}

/// `net.changed`: interfaces added and removed, and the fields that changed on the rest; `None`
/// if no interface changed (only `truncated` did).
fn changes(old: &Map<String, Value>, new: &Map<String, Value>) -> Option<Value> {
    let empty = Map::new();
    let interfaces = |report: &Map<String, Value>| {
        report
            .get("interfaces")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_else(|| empty.clone())
    };
    let (old, new) = (interfaces(old), interfaces(new));
    let added: Vec<&String> = new.keys().filter(|name| !old.contains_key(*name)).collect();
    let removed: Vec<&String> = old.keys().filter(|name| !new.contains_key(*name)).collect();
    let mut changed = Map::new();
    for (name, interface) in &new {
        let (Some(before), Some(after)) = (
            old.get(name).and_then(Value::as_object),
            interface.as_object(),
        ) else {
            continue;
        };
        let mut fields: Vec<&String> = after
            .keys()
            .chain(before.keys().filter(|field| !after.contains_key(*field)))
            // `since` follows `oper_state`, and shaping's counters move all the time.
            .filter(|field| {
                !matches!(field.as_str(), "since" | "shaping")
                    && before.get(*field) != after.get(*field)
            })
            .collect();
        fields.sort();
        if !fields.is_empty() {
            changed.insert(name.clone(), json!(fields));
        }
    }
    (!added.is_empty() || !removed.is_empty() || !changed.is_empty())
        .then(|| json!({"added": added, "removed": removed, "changed": changed}))
}

#[cfg(test)]
mod tests;
