//! Reading a Bevy ticket's code, and what the screen shows for each outcome (LLD 14, sections 2
//! and 4), as the display module's `result` template.

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde_json::{Value, json};

use super::dynamo::{Account, Ticket};

/// The result template's limits (the display module checks them too).
const TITLE_MAX: usize = 40;
const BODY_MAX: usize = 160;

/// A Bevy ticket's code, `<event ID>:<last 5 digits of the ticket number>`, such as
/// `1048:77047`: its event and ticket numbers.
pub(crate) fn parse_code(bytes: &[u8]) -> Option<(i64, i64)> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    let (event, ticket) = text.split_once(':')?;
    let number = |part: &str| -> Option<i64> {
        if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok().filter(|n| *n > 0)
    };
    Some((number(event)?, number(ticket)?))
}

/// What the Twitch side said about an attendee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Twitch {
    /// The ticket's account.
    Found(Account),
    /// The ticket isn't linked to a Twitch account.
    NotLinked,
    /// Linked, but the account's row has expired (SOBA keeps Twitch data for 24 hours).
    Expired,
    /// The lookup failed (no connection after the scan was recorded).
    Unavailable,
}

/// What a scan turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shown {
    /// A ticket in SOBA's tables, checked in now or (`first_scan`) before.
    Attendee {
        first_scan: Option<Option<i64>>,
        ticket: Ticket,
        twitch: Twitch,
    },
    /// Recorded, but the ticket details couldn't be read.
    RecordedNoDetails { first_scan: Option<Option<i64>> },
    /// Not in SOBA's tables (it may be in Bevy already): recorded anyway.
    NotFound { code: String },
    /// Another event's ticket: not recorded.
    OtherEvent { code: String },
    /// Not a Bevy code: not recorded.
    NotATicket { code: String },
    /// DynamoDB can't be reached: saved for later.
    Offline,
    /// A setup problem (for example access denied).
    NotSetUp { error: String },
}

/// The `display.show` arguments for `shown`, for `duration_s` seconds.
pub(crate) fn display_show(shown: &Shown, time_zone: &TimeZone, duration_s: u64) -> Value {
    let (outcome, title, lines) = parts(shown, time_zone);
    json!({
        "template": "result",
        "fields": {
            "outcome": outcome,
            "title": clip(&title, TITLE_MAX),
            "body": clip(&lines.join("\n"), BODY_MAX),
        },
        "duration_s": duration_s,
    })
}

fn parts(shown: &Shown, time_zone: &TimeZone) -> (&'static str, String, Vec<String>) {
    let rescan = |first_scan: &Option<Option<i64>>| -> Option<String> {
        first_scan.map(|time| match time {
            Some(time) => format!("Already scanned at {}", clock(time, time_zone)),
            None => "Already scanned".to_owned(),
        })
    };
    match shown {
        Shown::Attendee {
            first_scan,
            ticket,
            twitch,
        } => {
            let account = match twitch {
                Twitch::Found(account) => Some(account),
                _ => None,
            };
            let name = account
                .and_then(|account| account.display_name.clone())
                .or_else(|| ticket.purchaser_name.clone())
                .unwrap_or_else(|| "Checked in".to_owned());
            let mut lines: Vec<String> = rescan(first_scan).into_iter().collect();
            lines.extend(ticket.ticket_type.clone());
            match twitch {
                Twitch::Found(account) => {
                    let statuses = statuses(account);
                    if !statuses.is_empty() {
                        lines.push(statuses.join(" \u{b7} "));
                    }
                }
                Twitch::Expired => lines.push("Twitch details unavailable".to_owned()),
                Twitch::Unavailable => {
                    lines.push("Twitch details unavailable (no connection)".to_owned())
                }
                Twitch::NotLinked => {}
            }
            let outcome = if first_scan.is_some() {
                "warning"
            } else {
                "accepted"
            };
            (outcome, name, lines)
        }
        Shown::RecordedNoDetails { first_scan } => {
            let mut lines: Vec<String> = rescan(first_scan).into_iter().collect();
            lines.push("Ticket details unavailable (no connection)".to_owned());
            let outcome = if first_scan.is_some() {
                "warning"
            } else {
                "accepted"
            };
            (outcome, "Checked in".to_owned(), lines)
        }
        Shown::NotFound { code } => (
            "rejected",
            "Ticket not found".to_owned(),
            vec![
                code.clone(),
                "Recorded: it may not be in SOBA's list yet".to_owned(),
            ],
        ),
        Shown::OtherEvent { code } => (
            "rejected",
            "Ticket for another event".to_owned(),
            vec![code.clone()],
        ),
        Shown::NotATicket { code } => ("rejected", "Not a ticket".to_owned(), vec![code.clone()]),
        Shown::Offline => (
            "warning",
            "Saved, not checked".to_owned(),
            vec!["No connection: the scan is recorded when the scanner is back online".to_owned()],
        ),
        Shown::NotSetUp { error } => (
            "rejected",
            "Check-in isn't set up".to_owned(),
            vec![error.clone()],
        ),
    }
}

/// An account's Twitch statuses: Partner or Affiliate, and Staff.
pub(crate) fn statuses(account: &Account) -> Vec<&'static str> {
    let mut statuses = Vec::new();
    match account.broadcaster_type.as_deref() {
        Some("partner") => statuses.push("Twitch Partner"),
        Some("affiliate") => statuses.push("Twitch Affiliate"),
        _ => {}
    }
    if account.user_type.as_deref() == Some("staff") {
        statuses.push("Twitch Staff");
    }
    statuses
}

/// `time` (Unix seconds) as a local clock time, such as `7:42 PM`.
pub(crate) fn clock(time: i64, time_zone: &TimeZone) -> String {
    Timestamp::from_second(time)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(time_zone.clone())
        .strftime("%-I:%M %p")
        .to_string()
}

/// `text` without control characters (except line breaks), at most `max` characters.
fn clip(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(max)
        .collect()
}
