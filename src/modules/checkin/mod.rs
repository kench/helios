//! The `checkin` module (LLD 14): SOBA ticket check-in on the scanner.
//!
//! For each scan from the barcode module ([`BarcodeHandle::subscribe`]), it:
//!
//! 1. reads the Bevy code (`<event>:<ticket>`) and checks the event is one this scanner checks
//!    in (`events`, or the `checkin.events` command);
//! 2. records the scan in DynamoDB `BarcodeScans` with a conditional put that keeps the first
//!    scan of a ticket, even when SOBA's tables don't have the ticket (it may be in Bevy, the
//!    source of authority, already);
//! 3. looks up the ticket (`BevyTickets`), its Twitch account link (`TwitchAccountsBevyTickets`)
//!    and the account (`TwitchAccounts`);
//! 4. adds the scan to the CSV log on the USB drive ([`log`]), then shows the result with a
//!    local `display.show`: the Twitch display name, the ticket type, Twitch Partner or
//!    Affiliate, and Twitch Staff; a warning for a rescan, with the first scan's time.
//!
//! When DynamoDB can't be reached, the scan is queued in memory and in the log, and written
//! every 30 s until it is; after a restart the queue comes back from the log. Names, ticket
//! types and Twitch details are only shown: never logged, published or kept. The `checkin`
//! shadow has counts only.
//!
//! Commands (`helios/<thing>/cmd/checkin`): `status`, and `events` (`{"events": [1048]}`),
//! which replaces the event list until Helios restarts.

pub(crate) mod dynamo;
pub(crate) mod log;
pub(crate) mod screen;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jiff::tz::TimeZone;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tokio::time::Instant;

use super::barcode::{BarcodeHandle, ScanEvent};
use super::{Module, ModuleContext, ModuleError, ModuleFuture};
use crate::mqtt::envelope::timestamp;
use crate::router::{Command, Outcome, RouterHandle, codes};
use dynamo::{CallError, Put, Tables};
use screen::{Shown, Twitch};

/// The module name: commands, shadow and config section.
pub const MODULE: &str = "checkin";
/// How often queued scans are written again.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// At most this many event IDs.
const MAX_EVENTS: usize = 10;

/// `[modules.checkin]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CheckinSettings {
    pub(crate) enabled: bool,
    /// The Bevy event IDs this scanner checks in.
    events: Vec<i64>,
    pub(crate) region: String,
    scans_table: String,
    tickets_table: String,
    registrations_table: String,
    accounts_table: String,
    display_s: u64,
    offline_queue: usize,
    /// The scan log's folder on the USB drive; empty: no log.
    csv_dir: String,
    /// The socket of the root helper that writes the log (`helios checkin-log serve`), when
    /// Helios can't write the drive itself; empty: Helios writes it directly.
    csv_helper: String,
}

impl Default for CheckinSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            events: Vec::new(),
            region: "us-west-2".into(),
            scans_table: "BarcodeScans".into(),
            tickets_table: "BevyTickets".into(),
            registrations_table: "TwitchAccountsBevyTickets".into(),
            accounts_table: "TwitchAccounts".into(),
            display_s: 5,
            offline_queue: 500,
            csv_dir: "/init/efad/mp_sd/checkins".into(),
            csv_helper: String::new(),
        }
    }
}

impl CheckinSettings {
    pub(crate) fn check(self) -> Result<Option<Self>, String> {
        check_events(&self.events).map_err(|error| format!("modules.checkin.events: {error}"))?;
        if self.region.is_empty()
            || !self
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "modules.checkin.region: {:?} isn't an AWS region such as us-west-2",
                self.region
            ));
        }
        for (name, table) in [
            ("scans_table", &self.scans_table),
            ("tickets_table", &self.tickets_table),
            ("registrations_table", &self.registrations_table),
            ("accounts_table", &self.accounts_table),
        ] {
            let valid = (3..=255).contains(&table.len())
                && table
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
            if !valid {
                return Err(format!(
                    "modules.checkin.{name}: {table:?} isn't a DynamoDB table name"
                ));
            }
        }
        if !(1..=60).contains(&self.display_s) {
            return Err("modules.checkin.display_s must be 1 to 60".into());
        }
        if self.offline_queue > 5000 {
            return Err("modules.checkin.offline_queue must be 0 to 5000".into());
        }
        if !self.csv_dir.is_empty() && !std::path::Path::new(&self.csv_dir).is_absolute() {
            return Err("modules.checkin.csv_dir must be an absolute path, or \"\"".into());
        }
        if !self.csv_helper.is_empty() && !std::path::Path::new(&self.csv_helper).is_absolute() {
            return Err("modules.checkin.csv_helper must be an absolute path, or \"\"".into());
        }
        Ok(self.enabled.then_some(self))
    }

    pub(crate) fn tables(&self) -> dynamo::TableNames {
        dynamo::TableNames {
            scans: self.scans_table.clone(),
            tickets: self.tickets_table.clone(),
            registrations: self.registrations_table.clone(),
            accounts: self.accounts_table.clone(),
        }
    }
}

/// 1 to 10 positive event IDs, no repeats.
fn check_events(events: &[i64]) -> Result<(), String> {
    if events.is_empty() || events.len() > MAX_EVENTS {
        return Err(format!("needs 1 to {MAX_EVENTS} Bevy event IDs"));
    }
    if let Some(bad) = events.iter().find(|event| **event <= 0) {
        return Err(format!("{bad} isn't a Bevy event ID"));
    }
    let mut sorted = events.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != events.len() {
        return Err("lists an event twice".into());
    }
    Ok(())
}

/// The supervised check-in module.
pub struct CheckinModule {
    settings: CheckinSettings,
    barcode: BarcodeHandle,
    tables: Arc<dyn Tables>,
    router: RouterHandle,
    time_zone: TimeZone,
    retry_interval: Duration,
}

impl CheckinModule {
    /// The module, for checked settings: scans from `barcode`, the tables through `tables`,
    /// results shown through `router`'s display module, times in `time_zone`.
    #[must_use]
    pub(crate) fn new(
        settings: CheckinSettings,
        barcode: BarcodeHandle,
        tables: Arc<dyn Tables>,
        router: RouterHandle,
        time_zone: TimeZone,
    ) -> Self {
        Self {
            settings,
            barcode,
            tables,
            router,
            time_zone,
            retry_interval: RETRY_INTERVAL,
        }
    }
}

impl Module for CheckinModule {
    fn name(&self) -> &'static str {
        MODULE
    }

    fn run(&self, ctx: ModuleContext) -> ModuleFuture<'_> {
        Box::pin(self.watch(ctx))
    }
}

/// A scan waiting to be recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    event: i64,
    ticket: i64,
    barcode: String,
    scan_time: i64,
}

/// Counts and state, as the shadow reports them.
#[derive(Debug, Default)]
struct State {
    events: Vec<i64>,
    checked_in: u64,
    rescans: u64,
    not_found: u64,
    other_event: u64,
    not_a_ticket: u64,
    recorded_later: u64,
    failed: u64,
    missed: u64,
    queue: VecDeque<Pending>,
    last_check_at: Option<SystemTime>,
    error: Option<String>,
    log_error: Option<String>,
}

impl State {
    fn reported(&self, csv_dir: Option<&std::path::Path>) -> serde_json::Map<String, Value> {
        let value = json!({
            "events": self.events,
            "checked_in": self.checked_in,
            "rescans": self.rescans,
            "not_found": self.not_found,
            "other_event": self.other_event,
            "not_a_ticket": self.not_a_ticket,
            "recorded_later": self.recorded_later,
            "failed": self.failed,
            "missed": self.missed,
            "queued": self.queue.len(),
            "last_check_at": self.last_check_at.map(timestamp),
            "error": self.error,
            "csv": {
                "dir": csv_dir.map(|dir| dir.display().to_string()),
                "error": self.log_error,
            },
        });
        match value {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        }
    }
}

fn unix(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The first 12 hex digits of a ticket's SHA-256, for the log instead of the ticket number.
fn ticket_hash(event: i64, ticket: i64) -> String {
    let digest = Sha256::digest(format!("{event}:{ticket}").as_bytes());
    digest.iter().take(6).fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

impl CheckinModule {
    fn scan_log(&self) -> Option<log::ScanLog> {
        (!self.settings.csv_dir.is_empty()).then(|| {
            let scan_log = log::ScanLog::new(
                PathBuf::from(&self.settings.csv_dir),
                self.time_zone.clone(),
            );
            if self.settings.csv_helper.is_empty() {
                scan_log
            } else {
                scan_log.with_helper(PathBuf::from(&self.settings.csv_helper))
            }
        })
    }

    async fn watch(&self, mut ctx: ModuleContext) -> Result<(), ModuleError> {
        let scan_log = self.scan_log();
        let mut scans = self.barcode.subscribe();
        let mut state = State {
            events: self.settings.events.clone(),
            ..State::default()
        };
        if let Some(scan_log) = &scan_log {
            for queued in scan_log.queued(SystemTime::now()) {
                self.enqueue(
                    &mut state,
                    Pending {
                        event: queued.event,
                        ticket: queued.ticket,
                        barcode: queued.barcode,
                        scan_time: queued.scan_time,
                    },
                );
            }
            if !state.queue.is_empty() {
                tracing::info!(
                    queued = state.queue.len(),
                    "check-in: scans queued in the log"
                );
            }
        }
        let mut retry_at = Instant::now() + self.retry_interval;
        let mut commands_open = true;
        let mut scans_open = true;
        let csv_dir = scan_log.as_ref().map(log::ScanLog::dir);
        ctx.shadows.report(MODULE, state.reported(csv_dir));
        loop {
            tokio::select! {
                () = ctx.cancel.cancelled() => return Ok(()),
                command = ctx.commands.recv(), if commands_open => match command {
                    Some(pending) => {
                        let outcome = self.command(&mut state, &pending.command, csv_dir);
                        pending.respond(outcome);
                    }
                    None => commands_open = false,
                },
                scan = scans.recv(), if scans_open => match scan {
                    Ok(scan) => {
                        let shown = self.check(&mut state, &scan, scan_log.as_ref()).await;
                        self.show(&shown).await;
                    }
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        tracing::warn!(missed, "check-in fell behind the scans");
                        state.missed += missed;
                    }
                    Err(broadcast::error::RecvError::Closed) => scans_open = false,
                },
                () = tokio::time::sleep_until(retry_at) => {
                    retry_at = Instant::now() + self.retry_interval;
                    if state.queue.is_empty() {
                        continue;
                    }
                    self.drain(&mut state, scan_log.as_ref()).await;
                }
            }
            ctx.shadows.report(MODULE, state.reported(csv_dir));
        }
    }

    fn command(
        &self,
        state: &mut State,
        command: &Command,
        csv_dir: Option<&std::path::Path>,
    ) -> Outcome {
        match command.name.as_str() {
            "status" => Outcome::Ok(Value::Object(state.reported(csv_dir))),
            "events" => {
                let events = command
                    .args
                    .get("events")
                    .and_then(Value::as_array)
                    .map(|events| events.iter().map(Value::as_i64).collect::<Option<Vec<_>>>());
                match events {
                    Some(Some(events)) => match check_events(&events) {
                        Ok(()) => {
                            tracing::info!(?events, "check-in events changed");
                            state.events = events;
                            Outcome::Ok(json!({"events": state.events}))
                        }
                        Err(error) => Outcome::error(codes::INVALID_MESSAGE, error),
                    },
                    _ => Outcome::error(
                        codes::INVALID_MESSAGE,
                        "checkin.events needs {\"events\": [<Bevy event ID>, ...]}",
                    ),
                }
            }
            other => Outcome::error(
                codes::UNKNOWN_COMMAND,
                format!("checkin has no command {other:?}"),
            ),
        }
    }

    /// Checks one scan in, logs it, and says what to show.
    async fn check(
        &self,
        state: &mut State,
        scan: &ScanEvent,
        scan_log: Option<&log::ScanLog>,
    ) -> Shown {
        let scan_time = unix(scan.at);
        let code = String::from_utf8_lossy(&scan.bytes).into_owned();
        state.last_check_at = Some(scan.at);
        let (shown, ticket, result) = match screen::parse_code(&scan.bytes) {
            None => {
                state.not_a_ticket += 1;
                tracing::info!(length = scan.bytes.len(), "check-in: not a ticket");
                (
                    Shown::NotATicket { code: code.clone() },
                    None,
                    log::Result::NotATicket,
                )
            }
            Some((event, ticket)) if !state.events.contains(&event) => {
                state.other_event += 1;
                tracing::info!(event, "check-in: a ticket for another event");
                (
                    Shown::OtherEvent { code: code.clone() },
                    Some((event, ticket)),
                    log::Result::OtherEvent,
                )
            }
            Some((event, ticket)) => {
                let (shown, result) = self.record(state, event, ticket, &code, scan_time).await;
                tracing::info!(
                    event,
                    ticket = ticket_hash(event, ticket),
                    result = result.as_str(),
                    "check-in"
                );
                (shown, Some((event, ticket)), result)
            }
        };
        if let Some(scan_log) = scan_log {
            self.log(
                state,
                scan_log,
                &log::Line {
                    scan_time,
                    ticket,
                    barcode: code,
                    result,
                },
            )
            .await;
        }
        shown
    }

    /// Records a ticket's scan and looks up its holder.
    async fn record(
        &self,
        state: &mut State,
        event: i64,
        ticket: i64,
        code: &str,
        scan_time: i64,
    ) -> (Shown, log::Result) {
        let put = match self.tables.put_scan(event, ticket, code, scan_time).await {
            Ok(put) => put,
            Err(CallError::Retry(why)) => {
                tracing::warn!(%why, "check-in: can't reach DynamoDB; the scan is queued");
                self.enqueue(
                    state,
                    Pending {
                        event,
                        ticket,
                        barcode: code.to_owned(),
                        scan_time,
                    },
                );
                return (Shown::Offline, log::Result::Queued);
            }
            Err(CallError::Fatal(error)) => {
                tracing::warn!(%error, "check-in: DynamoDB refused the scan");
                state.failed += 1;
                state.error = Some(error.clone());
                return (Shown::NotSetUp { error }, log::Result::Error);
            }
        };
        state.error = None;
        let first_scan = match put {
            Put::Recorded => None,
            Put::AlreadyScanned => Some(self.tables.first_scan(event, ticket).await.ok().flatten()),
        };
        let result = if first_scan.is_some() {
            state.rescans += 1;
            log::Result::Rescan
        } else {
            state.checked_in += 1;
            log::Result::CheckedIn
        };
        match self.tables.ticket(event, ticket).await {
            Ok(Some(details)) => {
                let twitch = self.twitch(event, ticket).await;
                (
                    Shown::Attendee {
                        first_scan,
                        ticket: details,
                        twitch,
                    },
                    result,
                )
            }
            Ok(None) => {
                // Recorded all the same: Bevy may have the ticket before SOBA's tables do.
                if first_scan.is_some() {
                    state.rescans -= 1;
                } else {
                    state.checked_in -= 1;
                }
                state.not_found += 1;
                (
                    Shown::NotFound {
                        code: code.to_owned(),
                    },
                    log::Result::NotFound,
                )
            }
            Err(_) => (Shown::RecordedNoDetails { first_scan }, result),
        }
    }

    async fn twitch(&self, event: i64, ticket: i64) -> Twitch {
        match self.tables.registration(ticket).await {
            Ok(Some(link)) if link.event_id.is_none_or(|linked| linked == event) => {
                match self.tables.account(link.twitch_id).await {
                    Ok(Some(account)) => Twitch::Found(account),
                    Ok(None) => Twitch::Expired,
                    Err(_) => Twitch::Unavailable,
                }
            }
            Ok(_) => Twitch::NotLinked,
            Err(_) => Twitch::Unavailable,
        }
    }

    fn enqueue(&self, state: &mut State, pending: Pending) {
        if self.settings.offline_queue == 0 {
            return;
        }
        if state
            .queue
            .iter()
            .any(|queued| queued.event == pending.event && queued.ticket == pending.ticket)
        {
            return;
        }
        if state.queue.len() >= self.settings.offline_queue {
            // The log still has it as queued, for the next restart.
            state.queue.pop_front();
        }
        state.queue.push_back(pending);
    }

    /// Writes queued scans, oldest first, until one can't be.
    async fn drain(&self, state: &mut State, scan_log: Option<&log::ScanLog>) {
        while let Some(pending) = state.queue.front().cloned() {
            let result = match self
                .tables
                .put_scan(
                    pending.event,
                    pending.ticket,
                    &pending.barcode,
                    pending.scan_time,
                )
                .await
            {
                Ok(Put::Recorded) => log::Result::CheckedIn,
                Ok(Put::AlreadyScanned) => log::Result::Rescan,
                Err(CallError::Retry(_)) => return,
                Err(CallError::Fatal(error)) => {
                    state.error = Some(error);
                    return;
                }
            };
            state.queue.pop_front();
            state.recorded_later += 1;
            state.error = None;
            tracing::info!(
                event = pending.event,
                ticket = ticket_hash(pending.event, pending.ticket),
                result = result.as_str(),
                "check-in: a queued scan is recorded"
            );
            if let Some(scan_log) = scan_log {
                self.log(
                    state,
                    scan_log,
                    &log::Line {
                        scan_time: pending.scan_time,
                        ticket: Some((pending.event, pending.ticket)),
                        barcode: pending.barcode,
                        result,
                    },
                )
                .await;
            }
        }
    }

    async fn log(&self, state: &mut State, scan_log: &log::ScanLog, line: &log::Line) {
        match scan_log.append(line).await {
            Ok(()) => state.log_error = None,
            Err(error) => {
                if state.log_error.is_none() {
                    tracing::warn!(dir = %scan_log.dir().display(), %error, "check-in: can't write the scan log");
                }
                state.log_error = Some(error.to_string());
            }
        }
    }

    /// Shows the result with a local `display.show`.
    async fn show(&self, shown: &Shown) {
        let args = screen::display_show(shown, &self.time_zone, self.settings.display_s);
        let outcome = self
            .router
            .dispatch(Command {
                id: format!("checkin-{}", crate::ulid::new(SystemTime::now())),
                module: "display".into(),
                name: "show".into(),
                args,
                deadline: None,
                local: true,
            })
            .await;
        if let Outcome::Err { code, message } = outcome {
            tracing::warn!(%code, %message, "check-in: the display didn't show the result");
        }
    }
}

#[cfg(test)]
mod tests;
