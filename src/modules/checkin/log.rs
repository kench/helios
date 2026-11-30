//! The scan log on the scanner's USB drive (LLD 14, section 5a): one CSV file per day and event,
//! one appended line per scan, the scan only (no names or Twitch details).
//!
//! The scanner loses power without shutting down, and the drive is FAT, which has no journal.
//! So a line is one `write` of a whole line, synced to the drive before the screen shows the
//! result, and files are only ever appended to. A cut mid-write loses at most that line, and
//! a damaged line is skipped when the files are read back.

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use jiff::Timestamp;
use jiff::tz::TimeZone;

/// The header of every file.
pub(crate) const HEADER: &str = "scan_time,scan_time_unix,event_id,ticket_id,barcode,result";
/// The longest barcode kept in the log, in characters.
const MAX_BARCODE: usize = 200;

/// What became of a scan, as the log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Result {
    CheckedIn,
    Rescan,
    NotFound,
    OtherEvent,
    NotATicket,
    Queued,
    Error,
}

impl Result {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::CheckedIn => "checked_in",
            Self::Rescan => "rescan",
            Self::NotFound => "not_found",
            Self::OtherEvent => "other_event",
            Self::NotATicket => "not_a_ticket",
            Self::Queued => "queued",
            Self::Error => "error",
        }
    }
}

/// One scan's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    /// When it was scanned, in Unix seconds.
    pub(crate) scan_time: i64,
    /// The event and ticket, for a Bevy code.
    pub(crate) ticket: Option<(i64, i64)>,
    pub(crate) barcode: String,
    pub(crate) result: Result,
}

/// A scan the log says is still waiting to be recorded in DynamoDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Queued {
    pub(crate) event: i64,
    pub(crate) ticket: i64,
    pub(crate) barcode: String,
    pub(crate) scan_time: i64,
}

/// The log's folder, and the time zone its dates and times are in.
#[derive(Debug, Clone)]
pub(crate) struct ScanLog {
    dir: PathBuf,
    time_zone: TimeZone,
}

impl ScanLog {
    pub(crate) fn new(dir: PathBuf, time_zone: TimeZone) -> Self {
        Self { dir, time_zone }
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The local date and time of `scan_time`.
    fn local(&self, scan_time: i64) -> jiff::ZonedDateTime {
        Timestamp::from_second(scan_time)
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(self.time_zone.clone())
    }

    /// The file for a line: `<date>-<event>.csv`, or `<date>-other.csv` for codes that aren't
    /// Bevy tickets.
    pub(crate) fn file(&self, line: &Line) -> PathBuf {
        let date = self.local(line.scan_time).strftime("%Y-%m-%d").to_string();
        let name = match line.ticket {
            Some((event, _)) => format!("{date}-{event}.csv"),
            None => format!("{date}-other.csv"),
        };
        self.dir.join(name)
    }

    /// Appends `line` to its file, with a header if the file is new, and syncs it.
    ///
    /// # Errors
    ///
    /// The I/O error if the folder or file can't be written (no drive, read-only, full).
    pub(crate) fn append(&self, line: &Line) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.file(line);
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let mut text = String::new();
        if file.metadata()?.len() == 0 {
            text.push_str(HEADER);
            text.push_str("\r\n");
        }
        text.push_str(&self.format(line));
        text.push_str("\r\n");
        file.write_all(text.as_bytes())?;
        file.sync_all()
    }

    /// The line's CSV text, without its line break.
    pub(crate) fn format(&self, line: &Line) -> String {
        let local = self
            .local(line.scan_time)
            .strftime("%Y-%m-%dT%H:%M:%S%:z")
            .to_string();
        let (event, ticket) = line
            .ticket
            .map_or((String::new(), String::new()), |(e, t)| {
                (e.to_string(), t.to_string())
            });
        let barcode: String = line
            .barcode
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_BARCODE)
            .collect();
        [
            local,
            line.scan_time.to_string(),
            event,
            ticket,
            quote(&barcode),
            line.result.as_str().to_owned(),
        ]
        .join(",")
    }

    /// The scans still queued, from the files of `now`'s day and the day before: each scan's
    /// latest line decides, so one recorded later isn't queued again.
    pub(crate) fn queued(&self, now: SystemTime) -> Vec<Queued> {
        let now = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let dates: Vec<String> = [now - 86_400, now]
            .iter()
            .map(|time| self.local(*time).strftime("%Y-%m-%d").to_string())
            .collect();
        let mut latest: BTreeMap<(i64, i64), (String, String, i64)> = BTreeMap::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.ends_with(".csv")
                            && !name.ends_with("-other.csv")
                            && dates.iter().any(|date| name.starts_with(date.as_str()))
                    })
            })
            .collect();
        files.sort();
        for path in files {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let Some(fields) = parse(line) else {
                    continue;
                };
                let [_, time, event, ticket, barcode, result] = fields.as_slice() else {
                    continue;
                };
                let (Ok(time), Ok(event), Ok(ticket)) = (
                    time.parse::<i64>(),
                    event.parse::<i64>(),
                    ticket.parse::<i64>(),
                ) else {
                    continue;
                };
                latest.insert((event, ticket), (result.clone(), barcode.clone(), time));
            }
        }
        let mut queued: Vec<Queued> = latest
            .into_iter()
            .filter(|(_, (result, _, _))| result == Result::Queued.as_str())
            .map(|((event, ticket), (_, barcode, scan_time))| Queued {
                event,
                ticket,
                barcode,
                scan_time,
            })
            .collect();
        queued.sort_by_key(|scan| scan.scan_time);
        queued
    }
}

/// `field`, quoted when it holds a comma or a quote (RFC 4180).
pub(crate) fn quote(field: &str) -> String {
    if field.contains([',', '"']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

/// The fields of one CSV line, or `None` if it's damaged (an unclosed quote).
pub(crate) fn parse(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.trim_end_matches(['\r', '\n']).chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            (true, '"') => quoted = false,
            (false, '"') if field.is_empty() => quoted = true,
            (false, ',') => fields.push(std::mem::take(&mut field)),
            (_, c) => field.push(c),
        }
    }
    if quoted {
        return None;
    }
    fields.push(field);
    Some(fields)
}
