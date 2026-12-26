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

pub(crate) mod kernel;
pub(crate) mod plan;

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Where the net module saves the Control API's rules.
pub(crate) const STORE: &str = "/var/lib/helios/net/shaping.json";
/// Where `helios net routes` writes what it did to each uplink, for the net module's report.
pub(crate) const STATUS: &str = "/run/helios-routes/shaping.json";
/// The most rules.
pub(crate) const MAX_RULES: usize = 16;
/// The lowest and highest rates, kbit/s.
pub(crate) const MIN_RATE_KBPS: u32 = 100;
pub(crate) const MAX_RATE_KBPS: u32 = 1_000_000;
/// The firewall mark of Helios's own traffic: CAKE's Voice tin (`diffserv4`'s tins by mark are
/// 1 Bulk, 2 Best Effort, 3 Video, 4 Voice); HTB's class for it has this minor number too.
pub(crate) const CONTROL_MARK: u32 = 4;
/// The part of the mark that chooses the class.
pub(crate) const MARK_MASK: u32 = 0xff;
/// The major number of Helios's root qdisc handle (`4845:`, "HE").
pub(crate) const HANDLE_MAJOR: u32 = 0x4845;

/// One rule: uplinks whose name matches send at most `rate_kbps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// An interface name, or a prefix ending in `*` (`*` alone matches every uplink).
    #[serde(rename = "match")]
    pub(crate) pattern: String,
    /// kbit/s.
    pub(crate) rate_kbps: u32,
}

impl Rule {
    /// Why the rule doesn't fit the contract (`ShapingMatch`, `ShapingRateKbps`), if it doesn't.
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
        if !(MIN_RATE_KBPS..=MAX_RATE_KBPS).contains(&self.rate_kbps) {
            return Some(format!(
                "rate_kbps {} isn't {MIN_RATE_KBPS} to {MAX_RATE_KBPS}",
                self.rate_kbps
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
}

/// The rules that apply: the saved ones if there are any, else `configured`.
///
/// # Errors
///
/// When the store exists but can't be read or doesn't parse.
pub(crate) fn effective(configured: &[Rule], store: &Path) -> io::Result<(Vec<Rule>, Source)> {
    match std::fs::read(store) {
        Ok(bytes) => {
            let file: StoreFile = serde_json::from_slice(&bytes)
                .map_err(|error| invalid(store, &error.to_string()))?;
            check(&file.rules).map_err(|problem| invalid(store, &problem))?;
            Ok((file.rules, Source::Control))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok((configured.to_vec(), Source::Config))
        }
        Err(error) => Err(error),
    }
}

/// Saves `rules` (the Control API's), or with `None` removes the saved ones so `helios.toml`'s
/// apply again.
///
/// # Errors
///
/// When the store can't be written or removed.
pub(crate) fn save(store: &Path, rules: Option<&[Rule]>) -> io::Result<()> {
    let Some(rules) = rules else {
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
        rules: rules.to_vec(),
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

/// `net.shaping.set`'s arguments (`helios-net-shaping-set-v1`): `{"rules": {"set": [...]}}`
/// for the Control API's rules, or `{"rules": {"configured": {}}}` to go back to `helios.toml`'s
/// (`None`).
///
/// # Errors
///
/// Why the arguments don't fit the contract, for people.
pub(crate) fn parse_set(args: &Value) -> Result<Option<Vec<Rule>>, String> {
    const USAGE: &str =
        "net.shaping.set takes {rules: {set: [{match, rate_kbps}]} or {configured: {}}}";
    let args = args.as_object().ok_or(USAGE)?;
    if args.len() != 1 {
        return Err(USAGE.into());
    }
    let rules = args.get("rules").and_then(Value::as_object).ok_or(USAGE)?;
    let mut members = rules.iter();
    let (Some((name, value)), None) = (members.next(), members.next()) else {
        return Err(USAGE.into());
    };
    match name.as_str() {
        "configured" if value.is_object() => Ok(None),
        "set" if value.is_array() => {
            let rules: Vec<Rule> = serde_json::from_value(value.clone())
                .map_err(|error| format!("rules.set: {error}"))?;
            check(&rules)?;
            Ok(Some(rules))
        }
        _ => Err(USAGE.into()),
    }
}

/// The rules as the `net` shadow and the command's answer show them:
/// `{"rules": [{"match", "rate_kbps"}], "source"}`.
pub(crate) fn rules_report(rules: &[Rule], source: Source) -> Value {
    json!({"rules": rules, "source": source})
}

/// What `helios net routes` did to one uplink, in [`STATUS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Applied {
    /// `applied`, `foreign_qdisc` or `failed`.
    pub(crate) state: String,
    /// Why it failed, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Reads [`STATUS`]; empty when there's none (helios-routes not running, or older).
pub(crate) fn status(path: &Path) -> Map<String, Value> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Each matched interface's `shaping`, for the `net` shadow: the queue Helios has on it (from
/// `queues`, read from the kernel) and its classes' counters, or why there's none.
pub(crate) fn report(
    rules: &[Rule],
    name: &str,
    queue: Option<&kernel::Queue>,
    status: &Map<String, Value>,
) -> Option<Value> {
    let rule = rule_for(rules, name)?;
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
                json!(rate_kbps.unwrap_or(rule.rate_kbps)),
            );
            out.insert("state".into(), json!("applied"));
            if let Some(kind) = kind {
                out.insert("queue".into(), json!(kind.name()));
            }
            out.insert("control".into(), control.report());
            out.insert("stream".into(), stream.report());
        }
        Some(kernel::Queue::Foreign(_)) => {
            out.insert("rate_kbps".into(), json!(rule.rate_kbps));
            out.insert("state".into(), json!("foreign_qdisc"));
        }
        Some(kernel::Queue::Default) | None => {
            out.insert("rate_kbps".into(), json!(rule.rate_kbps));
            out.insert("state".into(), json!("failed"));
            let error = status
                .get(name)
                .and_then(|applied| applied.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("not applied yet (is helios-routes.service running?)");
            out.insert("error".into(), json!(error));
        }
    }
    Some(Value::Object(out))
}

#[cfg(test)]
pub(crate) mod tests;
