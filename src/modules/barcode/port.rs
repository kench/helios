//! Finding and opening the engine's serial port, and reading it (LLD 8, section 4).
//!
//! The engine sits behind an FTDI FT231X USB UART (`0403:6015`). The port is found in sysfs,
//! opened raw at the configured speed with exclusive access (`TIOCEXCL`), and read on a
//! thread of its own that waits with `poll`, so no `unsafe` is needed (registering a raw
//! descriptor with tokio's reactor is an `unsafe fn` since tokio 1.54).

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::termios::{self, ControlModes, OptionalActions, QueueSelector, SpecialCodeIndex};
use tokio::sync::mpsc;

/// The FT231X's USB vendor and product.
const VENDOR: &str = "0403";
const PRODUCT: &str = "6015";
/// How long the reader waits in `poll` before checking whether it should stop.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Reads waiting for the module, at most.
const QUEUE: usize = 64;

/// A port found in sysfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    /// The tty's name, such as `ttyUSB0`.
    pub(crate) name: String,
    /// The USB port it's on, such as `2-1.2.3`.
    pub(crate) usb_path: Option<String>,
}

/// Why no port was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FindError {
    /// No FT231X tty (on `usb_path`, if set).
    NotFound,
    /// More than one, and no `usb_path` to choose: their names.
    Ambiguous(Vec<String>),
}

/// The FT231X ttys under `sysfs`, on `usb_path` if it's set. Exactly one is a match.
pub(crate) fn find(sysfs: &Path, usb_path: Option<&str>) -> Result<Found, FindError> {
    let mut found: Vec<Found> = std::fs::read_dir(sysfs.join("class/tty"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if !name.starts_with("ttyUSB") {
                return None;
            }
            let device = std::fs::canonicalize(entry.path().join("device")).ok()?;
            let usb = device
                .ancestors()
                .find(|dir| dir.join("idVendor").is_file())?;
            let id = |attr| crate::sysfs::read_attr(&usb.join(attr));
            if id("idVendor").as_deref() != Some(VENDOR)
                || id("idProduct").as_deref() != Some(PRODUCT)
            {
                return None;
            }
            let port = crate::sysfs::usb_port(&device);
            if usb_path.is_some_and(|wanted| port.as_deref() != Some(wanted)) {
                return None;
            }
            Some(Found {
                name,
                usb_path: port,
            })
        })
        .collect();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    match found.len() {
        0 => Err(FindError::NotFound),
        1 => Ok(found.remove(0)),
        _ => Err(FindError::Ambiguous(
            found.into_iter().map(|port| port.name).collect(),
        )),
    }
}

/// Opens `path` raw at `baud`, 8N1, no flow control, with exclusive access, and drops bytes
/// that arrived before. Read-write because termios needs it; the module never writes.
pub(crate) fn open(path: &Path, baud: u32) -> std::io::Result<OwnedFd> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    termios::ioctl_tiocexcl(&fd)?;
    let mut settings = termios::tcgetattr(&fd)?;
    settings.make_raw();
    settings.set_speed(baud)?;
    settings.control_modes |= ControlModes::CLOCAL | ControlModes::CREAD;
    settings.control_modes -= ControlModes::CRTSCTS | ControlModes::CSTOPB | ControlModes::PARENB;
    settings.special_codes[SpecialCodeIndex::VMIN] = 0;
    settings.special_codes[SpecialCodeIndex::VTIME] = 0;
    termios::tcsetattr(&fd, OptionalActions::Now, &settings)?;
    termios::tcflush(&fd, QueueSelector::IOFlush)?;
    Ok(fd)
}

/// What the reader saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Read {
    /// Bytes from the engine.
    Data(Vec<u8>),
    /// The port is gone or failed (USB unplugged, an I/O error), and the reader has stopped.
    Lost(String),
}

/// Reads an open port on its own thread. Dropping it stops the thread, which closes the port.
#[derive(Debug)]
pub(crate) struct Reader {
    reads: mpsc::Receiver<Read>,
    stop: Arc<AtomicBool>,
}

impl Reader {
    /// Starts reading `fd`.
    pub(crate) fn start(fd: OwnedFd) -> std::io::Result<Self> {
        let (sender, reads) = mpsc::channel(QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("barcode-port".into())
            .spawn(move || read_loop(&fd, &sender, &stopping))?;
        Ok(Self { reads, stop })
    }

    /// The next read. If the thread has stopped without saying why, the port counts as lost.
    pub(crate) async fn next(&mut self) -> Read {
        self.reads
            .recv()
            .await
            .unwrap_or_else(|| Read::Lost("the port's reader stopped".into()))
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn read_loop(fd: &OwnedFd, sender: &mpsc::Sender<Read>, stop: &AtomicBool) {
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: i64::try_from(POLL_INTERVAL.as_nanos()).unwrap_or(100_000_000),
    };
    let lost = |why: String| {
        let _ = sender.blocking_send(Read::Lost(why));
    };
    let mut buffer = [0_u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => {}
            Err(error) => return lost(format!("poll: {error}")),
        }
        let events = fds[0].revents();
        if events.contains(PollFlags::IN) {
            match rustix::io::read(fd, &mut buffer) {
                Ok(0) => return lost("the port closed".into()),
                Ok(count) => {
                    if sender
                        .blocking_send(Read::Data(buffer[..count].to_vec()))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(error) => return lost(format!("read: {error}")),
            }
        } else if events.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
            return lost("the port hung up".into());
        }
    }
}
