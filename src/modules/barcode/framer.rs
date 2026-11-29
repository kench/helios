//! Splitting the engine's bytes into scans, and deciding which scans to report (LLD 8,
//! section 5). Pure: no I/O, and time comes in as arguments.
//!
//! The engine sends each read as its decoded text with nothing around it (confirmed on the
//! replacement scanner, 2026-11-29), so a scan ends when the line has been idle for the gap,
//! or at a terminator if one is configured.

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

/// How the framer splits and filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FramerSettings {
    /// Idle time that ends a scan.
    pub(crate) gap: Duration,
    /// Bytes that end a scan, if any (not part of it).
    pub(crate) terminator: Vec<u8>,
    /// The longest scan kept; the rest, up to the end of the scan, is dropped.
    pub(crate) max_bytes: usize,
    /// An identical scan this soon after the same code was last seen is a repeat. Zero: off.
    pub(crate) repeat_window: Duration,
    /// Reported scans per second, at most.
    pub(crate) max_per_s: usize,
}

/// One scan, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scan {
    /// The scan's bytes, without a terminator, at most `max_bytes`.
    pub(crate) bytes: Vec<u8>,
    /// Whether it was longer than `max_bytes`.
    pub(crate) truncated: bool,
}

/// What became of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// To report.
    Report(Scan),
    /// The same code again, within the repeat window: counted only.
    Repeat,
    /// Over the rate limit: counted only.
    Dropped,
}

/// Splits bytes into scans.
#[derive(Debug)]
pub(crate) struct Framer {
    settings: FramerSettings,
    buffer: Vec<u8>,
    /// The scan in `buffer` went past `max_bytes`.
    truncated: bool,
    /// Bytes have arrived since the last scan ended (`buffer` may still be empty when they
    /// were all past `max_bytes`, or a terminator's first bytes are held).
    pending: bool,
    /// When the last byte arrived.
    last_byte: Option<Instant>,
}

impl Framer {
    pub(crate) fn new(settings: FramerSettings) -> Self {
        Self {
            settings,
            buffer: Vec::new(),
            truncated: false,
            pending: false,
            last_byte: None,
        }
    }

    /// Takes bytes that arrived at `now`. Returns the scans a terminator ended; with no
    /// terminator, scans end only at a gap ([`Self::deadline`], [`Self::flush`]).
    pub(crate) fn push(&mut self, bytes: &[u8], now: Instant) -> Vec<Scan> {
        // A gap that passed before these bytes ends the scan before them, even if the caller
        // didn't flush in time.
        let mut scans: Vec<Scan> = self.flush(now).into_iter().collect();
        self.last_byte = Some(now);
        for &byte in bytes {
            self.pending = true;
            self.append(byte);
            let terminator = &self.settings.terminator;
            if !terminator.is_empty() && self.buffer.ends_with(terminator) {
                let end = self.buffer.len() - terminator.len();
                self.buffer.truncate(end);
                scans.extend(self.take());
            }
        }
        scans
    }

    /// When the scan being read ends if nothing more arrives.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.last_byte
            .filter(|_| self.pending)
            .map(|last| last + self.settings.gap)
    }

    /// Ends the scan being read if the gap has passed by `now`.
    pub(crate) fn flush(&mut self, now: Instant) -> Option<Scan> {
        match self.deadline() {
            Some(deadline) if now >= deadline => self.take(),
            _ => None,
        }
    }

    fn append(&mut self, byte: u8) {
        // Room for a terminator after a full scan, so it's still seen.
        let limit = self.settings.max_bytes + self.settings.terminator.len();
        if self.buffer.len() < limit {
            self.buffer.push(byte);
        } else if !self.settings.terminator.is_empty() {
            // Full: the first `max_bytes` stay, and the last bytes after them slide, so the
            // terminator can still end the scan.
            self.truncated = true;
            self.buffer.remove(self.settings.max_bytes);
            self.buffer.push(byte);
        } else {
            self.truncated = true;
        }
    }

    /// The scan read so far, if it has any bytes, and a fresh start.
    fn take(&mut self) -> Option<Scan> {
        self.pending = false;
        let truncated =
            std::mem::take(&mut self.truncated) || self.buffer.len() > self.settings.max_bytes;
        let mut bytes = std::mem::take(&mut self.buffer);
        bytes.truncate(self.settings.max_bytes);
        (!bytes.is_empty()).then_some(Scan { bytes, truncated })
    }
}

/// Decides which scans to report: repeats and the rate limit.
#[derive(Debug)]
pub(crate) struct Filter {
    repeat_window: Duration,
    max_per_s: usize,
    /// The last code seen (reported or a repeat), and when.
    last: Option<(Vec<u8>, Instant)>,
    /// When the reports of the last second went out.
    reported: VecDeque<Instant>,
}

impl Filter {
    pub(crate) fn new(settings: &FramerSettings) -> Self {
        Self {
            repeat_window: settings.repeat_window,
            max_per_s: settings.max_per_s,
            last: None,
            reported: VecDeque::new(),
        }
    }

    /// What to do with `scan`, read at `now`. A repeat restarts the window, so a code held in
    /// front of the engine is reported once.
    pub(crate) fn judge(&mut self, scan: Scan, now: Instant) -> Verdict {
        let repeat = self.last.as_ref().is_some_and(|(bytes, at)| {
            !self.repeat_window.is_zero()
                && *bytes == scan.bytes
                && now.saturating_duration_since(*at) < self.repeat_window
        });
        if repeat {
            if let Some((_, at)) = &mut self.last {
                *at = now;
            }
            return Verdict::Repeat;
        }
        while self
            .reported
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= Duration::from_secs(1))
        {
            self.reported.pop_front();
        }
        if self.reported.len() >= self.max_per_s {
            return Verdict::Dropped;
        }
        self.reported.push_back(now);
        self.last = Some((scan.bytes.clone(), now));
        Verdict::Report(scan)
    }
}
