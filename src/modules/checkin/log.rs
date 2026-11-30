//! The scan log on the scanner's USB drive (LLD 14, section 5a): one CSV file per day and event,
//! one appended line per scan, the scan only (no names or Twitch details).
//!
//! The scanner loses power without shutting down, and the drive is FAT, which has no journal.
//! So a line is one `write` of a whole line, synced to the drive before the screen shows the
//! result, and files are only ever appended to. A cut mid-write loses at most that line, and
//! a damaged line is skipped when the files are read back.
//!
//! On the scanner only root can write the drive (INIT's system mounts it root-only, and the
//! kernel ignores new permissions on a remount), so the lines go through a helper:
//! `helios checkin-log serve`, which `autorun.sh` runs as root. Helios sends each line over a
//! Unix socket ([`ScanLog::with_helper`]); the helper checks the file name and line
//! ([`serve_request`]), appends and syncs it ([`append_line`]), and answers `ok`. Reading the
//! files back needs no helper: they're readable by everyone.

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

/// The longest line the helper takes, in bytes.
const MAX_LINE: usize = 1024;
/// How long Helios waits for the helper's answer.
const HELPER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The log's folder, the time zone its dates and times are in, and the helper's socket if
/// lines go through one.
#[derive(Debug, Clone)]
pub(crate) struct ScanLog {
    dir: PathBuf,
    time_zone: TimeZone,
    helper: Option<PathBuf>,
}

impl ScanLog {
    pub(crate) fn new(dir: PathBuf, time_zone: TimeZone) -> Self {
        Self {
            dir,
            time_zone,
            helper: None,
        }
    }

    /// Lines go through the helper listening on `socket`.
    pub(crate) fn with_helper(mut self, socket: PathBuf) -> Self {
        self.helper = Some(socket);
        self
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

    /// Appends `line` to its file, with a header if the file is new, synced to the drive:
    /// directly, or through the helper.
    ///
    /// # Errors
    ///
    /// The I/O error if the folder or file can't be written (no drive, read-only, full), or
    /// the helper's error.
    pub(crate) async fn append(&self, line: &Line) -> io::Result<()> {
        let path = self.file(line);
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let text = self.format(line);
        match &self.helper {
            None => append_line(&self.dir, &name, &text),
            Some(socket) => tokio::time::timeout(HELPER_TIMEOUT, ask_helper(socket, &name, &text))
                .await
                .unwrap_or_else(|_| Err(io::Error::other("the scan log helper didn't answer"))),
        }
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

/// Appends `text` (one CSV line, without its line break) to `dir/name`, with the header first
/// if the file is new, and syncs the file. Used by Helios directly and by the helper.
///
/// # Errors
///
/// The I/O error if the folder or file can't be written.
pub(crate) fn append_line(dir: &Path, name: &str, text: &str) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(name))?;
    let mut out = String::new();
    if file.metadata()?.len() == 0 {
        out.push_str(HEADER);
        out.push_str("\r\n");
    }
    out.push_str(text);
    out.push_str("\r\n");
    file.write_all(out.as_bytes())?;
    file.sync_all()
}

/// Whether `name` is a log file's name: `<yyyy-mm-dd>-<event>.csv` or `<yyyy-mm-dd>-other.csv`.
pub(crate) fn valid_file_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".csv") else {
        return false;
    };
    let digits =
        |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<&str> = stem.splitn(4, '-').collect();
    let [year, month, day, rest] = parts.as_slice() else {
        return false;
    };
    digits(year, 4)
        && digits(month, 2)
        && digits(day, 2)
        && (*rest == "other"
            || (!rest.is_empty() && rest.len() <= 10 && rest.bytes().all(|b| b.is_ascii_digit())))
}

/// One request to the helper: `{"file": "<name>", "line": "<csv line>"}`. Checks the name and
/// the line (six fields, no line breaks, at most 1 KB), then appends it under `dir`.
///
/// # Errors
///
/// Why the request was refused or the line couldn't be written.
pub(crate) fn serve_request(dir: &Path, request: &str) -> std::result::Result<(), String> {
    let request: serde_json::Value =
        serde_json::from_str(request).map_err(|_| "not a JSON request".to_owned())?;
    let (Some(name), Some(line)) = (request["file"].as_str(), request["line"].as_str()) else {
        return Err("the request needs file and line".to_owned());
    };
    if !valid_file_name(name) {
        return Err(format!("{name:?} isn't a scan log file name"));
    }
    if line.len() > MAX_LINE || line.contains(['\r', '\n']) {
        return Err("the line is too long or has a line break".to_owned());
    }
    if parse(line).is_none_or(|fields| fields.len() != 6) {
        return Err("the line isn't six CSV fields".to_owned());
    }
    append_line(dir, name, line).map_err(|error| error.to_string())
}

/// Sends a line to the helper and waits for its answer.
async fn ask_helper(socket: &Path, name: &str, text: &str) -> io::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut stream = tokio::net::UnixStream::connect(socket).await?;
    let mut request = serde_json::json!({"file": name, "line": text}).to_string();
    request.push('\n');
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).await?;
    match answer.trim_end() {
        "ok" => Ok(()),
        "" => Err(io::Error::other(
            "the scan log helper closed the connection",
        )),
        other => Err(io::Error::other(
            other.strip_prefix("error ").unwrap_or(other).to_owned(),
        )),
    }
}

/// The helper's loop for one connection: a request per line, each answered `ok` or
/// `error <why>`. A line over 4 KB ends the connection.
///
/// # Errors
///
/// The I/O error if the connection fails.
pub(crate) fn serve_connection(
    dir: &Path,
    stream: std::os::unix::net::UnixStream,
) -> io::Result<()> {
    use std::io::{BufRead as _, Read as _};
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = io::BufReader::new(stream.take(64 * 1024));
    let mut request = String::new();
    loop {
        request.clear();
        let read = reader.read_line(&mut request)?;
        if read == 0 {
            return Ok(());
        }
        if read > 4096 || !request.ends_with('\n') {
            writer.write_all(b"error request too long\n")?;
            return Ok(());
        }
        let answer = match serve_request(dir, request.trim_end()) {
            Ok(()) => "ok\n".to_owned(),
            Err(why) => format!("error {why}\n"),
        };
        writer.write_all(answer.as_bytes())?;
    }
}
