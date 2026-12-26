//! Uplink shaping (LLD 3, section 11): each uplink a rule matches sends at most the rule's rate,
//! with Helios's own traffic (MQTT, its HTTPS calls) ahead of the streams, so commands still
//! get through while a stream fills the link.
//!
//! - The rules: `[[modules.net.shaping]]` in `helios.toml`, or the Control API's, which the net
//!   module saves in [`STORE`] (`net.shaping.set`); the saved ones win while they exist.
//! - `helios net routes` (with `CAP_NET_ADMIN`) puts a queue on each matching uplink: CAKE
//!   (`diffserv4`, its tin chosen by the firewall mark), or HTB with fq_codel where the kernel
//!   has no CAKE ([`kernel`]). It only touches root qdiscs with Helios's handle, and removes them
//!   when it stops.
//! - `dist/nftables/helios.nft` marks every packet the `helios` user sends with
//!   [`CONTROL_MARK`] (in the low byte, [`MARK_MASK`]); the streams run as `helios-stream`, so
//!   they're unmarked.
//! - The net module reports the rules and each uplink's queue in the `net` shadow ([`report`]).
//! - Automatic rules (`auto = true`, section 11.11): `helios net routes` sets the rate itself
//!   from the delay the uplink adds under load, as the stream daemon's srtla_send measures it
//!   ([`SIGNALS`]); the controller is [`auto`].

pub(crate) mod auto;
pub(crate) mod kernel;
pub(crate) mod plan;

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Where the net module saves the Control API's rules.
pub(crate) const STORE: &str = "/var/lib/helios/net/shaping.json";
/// Where `helios net routes` writes what it did to each uplink, for the net module's report and
/// the stream daemon's encoder cap.
pub(crate) const STATUS: &str = "/run/helios-routes/shaping.json";
/// Where the stream daemon writes each uplink's srtla_send figures, for automatic rules.
pub(crate) const SIGNALS: &str = "/run/helios-stream/uplinks.json";
/// The most rules.
pub(crate) const MAX_RULES: usize = 16;
/// The lowest and highest rates, kbit/s.
pub(crate) const MIN_RATE_KBPS: u32 = 100;
pub(crate) const MAX_RATE_KBPS: u32 = 1_000_000;
/// An automatic rule's default bounds, kbit/s.
pub(crate) const AUTO_MIN_KBPS: u32 = 500;
pub(crate) const AUTO_MAX_KBPS: u32 = 100_000;
/// The delay threshold's default and limits, ms (`ShapingDelayThresholdMs`).
pub(crate) const DELAY_MS: u32 = 30;
pub(crate) const MIN_DELAY_MS: u32 = 10;
pub(crate) const MAX_DELAY_MS: u32 = 500;
/// The firewall mark of Helios's own traffic: CAKE's Voice tin (`diffserv4`'s tins by mark are
/// 1 Bulk, 2 Best Effort, 3 Video, 4 Voice); HTB's class for it has this minor number too.
pub(crate) const CONTROL_MARK: u32 = 4;
/// The part of the mark that chooses the class.
pub(crate) const MARK_MASK: u32 = 0xff;
/// The major number of Helios's root qdisc handle (`4845:`, "HE").
pub(crate) const HANDLE_MAJOR: u32 = 0x4845;

/// One rule: uplinks whose name matches send at most `rate_kbps`, or with `auto`, a rate the
/// device sets itself between `min_kbps` and `max_kbps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// An interface name, or a prefix ending in `*` (`*` alone matches every uplink).
    #[serde(rename = "match")]
    pub(crate) pattern: String,
    /// kbit/s: the rate, or for an automatic rule the one it starts from. Only an automatic
    /// rule in `helios.toml` may leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rate_kbps: Option<u32>,
    /// Whether the rate is set automatically (section 11.11).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) auto: bool,
    /// Automatic only: start from the streams' bitrate rather than `rate_kbps`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) start_from_stream: bool,
    /// Automatic only: the bounds, kbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_kbps: Option<u32>,
}

impl Rule {
    /// A fixed rule.
    #[cfg(test)]
    pub(crate) fn fixed(pattern: &str, rate_kbps: u32) -> Self {
        Self {
            pattern: pattern.into(),
            rate_kbps: Some(rate_kbps),
            auto: false,
            start_from_stream: false,
            min_kbps: None,
            max_kbps: None,
        }
    }

    /// Why the rule doesn't fit the contract (`ShapingRule`), if it doesn't.
    pub(crate) fn problem(&self) -> Option<String> {
        let (name, star) = match self.pattern.strip_suffix('*') {
            Some(prefix) => (prefix, true),
            None => (self.pattern.as_str(), false),
        };
        let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
        if (!star && name.is_empty()) || self.pattern.len() > 15 || !name.chars().all(allowed) {
            return Some(format!(
                "match {:?} isn't an interface name or a prefix followed by *",
                self.pattern
            ));
        }
        for (field, value) in [
            ("rate_kbps", self.rate_kbps),
            ("min_kbps", self.min_kbps),
            ("max_kbps", self.max_kbps),
        ] {
            if let Some(value) = value
                && !(MIN_RATE_KBPS..=MAX_RATE_KBPS).contains(&value)
            {
                return Some(format!(
                    "{field} {value} isn't {MIN_RATE_KBPS} to {MAX_RATE_KBPS}"
                ));
            }
        }
        if !self.auto {
            if self.rate_kbps.is_none() {
                return Some(format!("{:?} has no rate_kbps", self.pattern));
            }
            if self.start_from_stream || self.min_kbps.is_some() || self.max_kbps.is_some() {
                return Some(format!(
                    "{:?}: start_from_stream, min_kbps and max_kbps need auto = true",
                    self.pattern
                ));
            }
            return None;
        }
        let (low, high) = (
            self.min_kbps.unwrap_or(0),
            self.max_kbps.unwrap_or(u32::MAX),
        );
        if low > high || self.rate_kbps.is_some_and(|rate| rate < low || rate > high) {
            return Some(format!(
                "{:?}: needs min_kbps <= rate_kbps <= max_kbps",
                self.pattern
            ));
        }
        None
    }

    /// Whether it applies to the interface `name`.
    pub(crate) fn matches(&self, name: &str) -> bool {
        match self.pattern.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == self.pattern,
        }
    }

    /// An automatic rule's bounds, defaults filled in: 500 and 100,000 kbit/s, widened to take
    /// `rate_kbps`.
    pub(crate) fn bounds(&self) -> (u32, u32) {
        let rate = self.rate_kbps;
        let low = self
            .min_kbps
            .unwrap_or_else(|| rate.map_or(AUTO_MIN_KBPS, |rate| rate.min(AUTO_MIN_KBPS)));
        let high = self
            .max_kbps
            .unwrap_or_else(|| rate.map_or(AUTO_MAX_KBPS, |rate| rate.max(AUTO_MAX_KBPS)))
            .max(low);
        (low, high)
    }

    /// The rate it holds with nothing else to go on: `rate_kbps`, or an automatic rule's
    /// minimum.
    pub(crate) fn base_kbps(&self) -> u32 {
        self.rate_kbps.unwrap_or_else(|| self.bounds().0)
    }

    /// Whether an automatic rule starts from the streams' bitrate.
    pub(crate) fn follows_stream(&self) -> bool {
        self.auto && (self.start_from_stream || self.rate_kbps.is_none())
    }

    /// As the `net` shadow reports it, with a rate always there: an automatic `helios.toml` rule
    /// with none starts from the streams, and its minimum stands in.
    pub(crate) fn reported(&self) -> Self {
        let mut rule = self.clone();
        if rule.rate_kbps.is_none() {
            rule.rate_kbps = Some(self.base_kbps());
            rule.start_from_stream = true;
        }
        rule
    }
}

/// Checks a list of rules.
///
/// # Errors
///
/// The first problem, for people.
pub(crate) fn check(rules: &[Rule]) -> Result<(), String> {
    if rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} rules, not {}", rules.len()));
    }
    match rules.iter().find_map(Rule::problem) {
        Some(problem) => Err(problem),
        None => Ok(()),
    }
}

/// Checks a delay threshold, ms.
///
/// # Errors
///
/// When it isn't [`MIN_DELAY_MS`] to [`MAX_DELAY_MS`].
pub(crate) fn check_delay(ms: u32) -> Result<(), String> {
    if (MIN_DELAY_MS..=MAX_DELAY_MS).contains(&ms) {
        Ok(())
    } else {
        Err(format!("{ms} isn't {MIN_DELAY_MS} to {MAX_DELAY_MS}"))
    }
}

/// The first rule that matches `name`.
pub(crate) fn rule_for<'a>(rules: &'a [Rule], name: &str) -> Option<&'a Rule> {
    rules.iter().find(|rule| rule.matches(name))
}

/// Where the rules that apply come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Source {
    /// `[[modules.net.shaping]]`.
    Config,
    /// Saved from the Control API.
    Control,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    version: u32,
    rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delay_threshold_ms: Option<u32>,
}

/// What the Control API sets: rules, and optionally the delay threshold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Saved {
    pub(crate) rules: Vec<Rule>,
    pub(crate) delay_threshold_ms: Option<u32>,
}

/// What applies: the rules and the delay threshold, and where each comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Effective {
    pub(crate) rules: Vec<Rule>,
    pub(crate) source: Source,
    pub(crate) delay_threshold_ms: u32,
    pub(crate) delay_source: Source,
}

impl Effective {
    /// `helios.toml`'s alone.
    pub(crate) fn configured(rules: &[Rule], delay_threshold_ms: u32) -> Self {
        Self {
            rules: rules.to_vec(),
            source: Source::Config,
            delay_threshold_ms,
            delay_source: Source::Config,
        }
    }
}

/// The rules and threshold that apply: the saved ones if there are any, else `helios.toml`'s
/// (`configured` and `configured_delay_ms`). A saved file without a threshold leaves
/// `helios.toml`'s.
///
/// # Errors
///
/// When the store exists but can't be read or doesn't parse.
pub(crate) fn effective(
    configured: &[Rule],
    configured_delay_ms: u32,
    store: &Path,
) -> io::Result<Effective> {
    match std::fs::read(store) {
        Ok(bytes) => {
            let file: StoreFile = serde_json::from_slice(&bytes)
                .map_err(|error| invalid(store, &error.to_string()))?;
            check(&file.rules).map_err(|problem| invalid(store, &problem))?;
            let saved_delay = file
                .delay_threshold_ms
                .filter(|ms| (MIN_DELAY_MS..=MAX_DELAY_MS).contains(ms));
            Ok(Effective {
                rules: file.rules,
                source: Source::Control,
                delay_threshold_ms: saved_delay.unwrap_or(configured_delay_ms),
                delay_source: if saved_delay.is_some() {
                    Source::Control
                } else {
                    Source::Config
                },
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(Effective::configured(configured, configured_delay_ms))
        }
        Err(error) => Err(error),
    }
}

/// Saves what the Control API set, or with `None` removes it so `helios.toml`'s applies again.
///
/// # Errors
///
/// When the store can't be written or removed.
pub(crate) fn save(store: &Path, saved: Option<&Saved>) -> io::Result<()> {
    let Some(saved) = saved else {
        return match std::fs::remove_file(store) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    };
    let dir = store
        .parent()
        .ok_or_else(|| io::Error::other("the store has no directory"))?;
    if !dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let file = StoreFile {
        version: 1,
        rules: saved.rules.clone(),
        delay_threshold_ms: saved.delay_threshold_ms,
    };
    let mut bytes = serde_json::to_vec_pretty(&file).map_err(io::Error::from)?;
    bytes.push(b'\n');
    super::wifi::write_private(store, &bytes)
}

fn invalid(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {why}", path.display()),
    )
}

/// `net.shaping.set`'s arguments (`helios-net-shaping-set-v1`): `{"rules": {"set": [...]},
/// "delay_threshold_ms"?}` for the Control API's, or `{"rules": {"configured": {}}}` to go back
/// to `helios.toml`'s (`None`).
///
/// # Errors
///
/// Why the arguments don't fit the contract, for people.
pub(crate) fn parse_set(args: &Value) -> Result<Option<Saved>, String> {
    const USAGE: &str = "net.shaping.set takes {rules: {set: [{match, rate_kbps, ...}]}, \
                         delay_threshold_ms?} or {rules: {configured: {}}}";
    let args = args.as_object().ok_or(USAGE)?;
    if args
        .keys()
        .any(|key| key != "rules" && key != "delay_threshold_ms")
    {
        return Err(USAGE.into());
    }
    let delay = match args.get("delay_threshold_ms") {
        None => None,
        Some(value) => {
            let ms = value
                .as_u64()
                .and_then(|ms| u32::try_from(ms).ok())
                .filter(|ms| (MIN_DELAY_MS..=MAX_DELAY_MS).contains(ms))
                .ok_or_else(|| {
                    format!("delay_threshold_ms isn't {MIN_DELAY_MS} to {MAX_DELAY_MS}")
                })?;
            Some(ms)
        }
    };
    let rules = args.get("rules").and_then(Value::as_object).ok_or(USAGE)?;
    let mut members = rules.iter();
    let (Some((name, value)), None) = (members.next(), members.next()) else {
        return Err(USAGE.into());
    };
    match name.as_str() {
        "configured" if value.is_object() => {
            if delay.is_some() {
                return Err("delay_threshold_ms only goes with rules.set".into());
            }
            Ok(None)
        }
        "set" if value.is_array() => {
            let rules: Vec<Rule> = serde_json::from_value(value.clone())
                .map_err(|error| format!("rules.set: {error}"))?;
            if let Some(rule) = rules.iter().find(|rule| rule.rate_kbps.is_none()) {
                return Err(format!("rules.set: {:?} has no rate_kbps", rule.pattern));
            }
            check(&rules)?;
            Ok(Some(Saved {
                rules,
                delay_threshold_ms: delay,
            }))
        }
        _ => Err(USAGE.into()),
    }
}

/// The rules as the `net` shadow and the command's answer show them: `{"rules": [...],
/// "source", "delay_threshold_ms", "delay_threshold_source"}`.
pub(crate) fn rules_report(effective: &Effective) -> Value {
    let rules: Vec<Rule> = effective.rules.iter().map(Rule::reported).collect();
    json!({
        "rules": rules,
        "source": effective.source,
        "delay_threshold_ms": effective.delay_threshold_ms,
        "delay_threshold_source": effective.delay_source,
    })
}

/// What `helios net routes` did to one uplink, in [`STATUS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Applied {
    /// `applied`, `foreign_qdisc` or `failed`.
    pub(crate) state: String,
    /// Why it failed, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    /// The rate it set, kbit/s, when applied: for the stream daemon's encoder cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rate_kbps: Option<u32>,
    /// An automatic rule's controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auto: Option<auto::Status>,
}

impl Applied {
    /// Applied, at `rate_kbps`.
    pub(crate) fn at_rate(rate_kbps: u32) -> Self {
        Self {
            state: "applied".into(),
            error: None,
            rate_kbps: Some(rate_kbps),
            auto: None,
        }
    }

    pub(crate) fn not(state: &str, error: String) -> Self {
        Self {
            state: state.into(),
            error: Some(error),
            rate_kbps: None,
            auto: None,
        }
    }
}

/// Reads [`STATUS`]; empty when there's none (helios-routes not running, or older).
pub(crate) fn status(path: &Path) -> Map<String, Value> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Each matched interface's `shaping`, for the `net` shadow: the queue Helios has on it (from
/// `queues`, read from the kernel) and its classes' counters, or why there's none; for an
/// automatic rule, its controller (`auto`, from `helios net routes`' status).
pub(crate) fn report(
    rules: &[Rule],
    name: &str,
    queue: Option<&kernel::Queue>,
    status: &Map<String, Value>,
) -> Option<Value> {
    let rule = rule_for(rules, name)?;
    let applied = status.get(name);
    let mut out = Map::new();
    match queue {
        Some(kernel::Queue::Ours {
            kind,
            rate_kbps,
            control,
            stream,
        }) => {
            out.insert(
                "rate_kbps".into(),
                json!(rate_kbps.unwrap_or_else(|| rule.base_kbps())),
            );
            out.insert("state".into(), json!("applied"));
            if let Some(kind) = kind {
                out.insert("queue".into(), json!(kind.name()));
            }
            out.insert("control".into(), control.report());
            out.insert("stream".into(), stream.report());
        }
        Some(kernel::Queue::Foreign(_)) => {
            out.insert("rate_kbps".into(), json!(rule.base_kbps()));
            out.insert("state".into(), json!("foreign_qdisc"));
        }
        Some(kernel::Queue::Default) | None => {
            out.insert("rate_kbps".into(), json!(rule.base_kbps()));
            out.insert("state".into(), json!("failed"));
            let error = applied
                .and_then(|applied| applied.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("not applied yet (is helios-routes.service running?)");
            out.insert("error".into(), json!(error));
        }
    }
    if rule.auto
        && let Some(auto) = applied.and_then(|applied| applied.get("auto"))
        && auto.is_object()
    {
        out.insert("auto".into(), auto.clone());
    }
    Some(Value::Object(out))
}

#[cfg(test)]
pub(crate) mod tests;
