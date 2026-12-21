//! VISCA over IP: Sony's camera control protocol in UDP datagrams, which BirdDog's X and P series
//! PTZ cameras speak (port 52381 by default).
//!
//! Each datagram is an 8-byte header, then a VISCA message: the payload type (`01 00` for a
//! command), the message's length (2 bytes) and a sequence number (4 bytes), all big-endian.
//! The camera answers a command with an ACK (`90 4y FF`) once it has taken it, then a completion
//! (`90 5y FF`) once it's done, or an error (`90 6y ee FF`). Cameras send their replies with the
//! same header (`01 11`) or, some, bare, so both are read.
//!
//! A command is sent from a socket of its own, connected to the camera, so only the camera's
//! datagrams are read. It's sent once more if nothing comes back soon (UDP can lose it), with
//! the same sequence number.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

/// The header's payload type for a VISCA command.
const COMMAND: [u8; 2] = [0x01, 0x00];
/// The header's payload type for a VISCA reply.
const REPLY: [u8; 2] = [0x01, 0x11];
/// The longest datagram read; replies are a few bytes.
const MAX_DATAGRAM: usize = 64;

/// `CAM_Memory Recall`: move to preset `preset`.
#[must_use]
pub(crate) fn recall(preset: u8) -> Vec<u8> {
    vec![0x81, 0x01, 0x04, 0x3f, 0x02, preset, 0xff]
}

/// `CAM_Memory Set`: save the current position as preset `preset`.
#[must_use]
pub(crate) fn save(preset: u8) -> Vec<u8> {
    vec![0x81, 0x01, 0x04, 0x3f, 0x01, preset, 0xff]
}

/// `Pan-tiltDrive Home`.
#[must_use]
pub(crate) fn home() -> Vec<u8> {
    vec![0x81, 0x01, 0x06, 0x04, 0xff]
}

/// `message` as a VISCA over IP command datagram with `sequence`.
///
/// # Panics
///
/// Never for the module's messages, which are a few bytes; a message over 64 KiB would.
#[must_use]
pub(crate) fn datagram(sequence: u32, message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("a VISCA message is a few bytes");
    let mut datagram = Vec::with_capacity(8 + message.len());
    datagram.extend_from_slice(&COMMAND);
    datagram.extend_from_slice(&length.to_be_bytes());
    datagram.extend_from_slice(&sequence.to_be_bytes());
    datagram.extend_from_slice(message);
    datagram
}

/// What a datagram from the camera says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reply {
    /// It took the command.
    Ack,
    /// It finished it.
    Completion,
    /// It refused it, with VISCA's error code (`02` syntax, `03` buffer full, `04` cancelled,
    /// `05` no socket, `41` not executable now).
    Error(u8),
    /// Anything else, which is ignored.
    Other,
}

/// Reads a reply, with or without its header.
#[must_use]
pub(crate) fn reply(datagram: &[u8]) -> Reply {
    let message = match datagram {
        [a, b, _, _, _, _, _, _, rest @ ..] if [*a, *b] == REPLY => rest,
        _ => datagram,
    };
    match message {
        [0x90, y, 0xff] if y & 0xf0 == 0x40 => Reply::Ack,
        [0x90, y, 0xff] if y & 0xf0 == 0x50 => Reply::Completion,
        [0x90, y, code, 0xff] if y & 0xf0 == 0x60 => Reply::Error(*code),
        _ => Reply::Other,
    }
}

/// What a command waits for before it's answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    /// The camera's ACK: it has taken it (a move, which takes seconds more).
    Ack,
    /// Its completion: it's done (a save).
    Completion,
}

/// Why a command didn't go through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Nothing came back in time, or the camera's address can't be reached.
    NoAnswer,
    /// The camera answered with this VISCA error code.
    Camera(u8),
}

/// How long a command waits. Tests shorten it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timing {
    /// When it's sent again if nothing has come back.
    pub(crate) resend: Duration,
    /// How long it waits for an ACK.
    pub(crate) ack: Duration,
    /// How long it waits for a completion.
    pub(crate) completion: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            resend: Duration::from_millis(500),
            ack: Duration::from_secs(2),
            completion: Duration::from_secs(6),
        }
    }
}

/// Sends `message` to the camera at `camera` and waits for `wait`.
///
/// # Errors
///
/// [`Failure::NoAnswer`] if nothing comes back in time or the address can't be reached,
/// [`Failure::Camera`] if the camera answers with an error.
pub(crate) async fn send(
    camera: SocketAddr,
    sequence: u32,
    message: &[u8],
    wait: Wait,
    timing: Timing,
) -> Result<(), Failure> {
    let any: SocketAddr = if camera.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(any).await.map_err(|error| {
        tracing::warn!(%error, "can't open a socket for a camera");
        Failure::NoAnswer
    })?;
    if let Err(error) = socket.connect(camera).await {
        tracing::warn!(%camera, %error, "can't reach the camera");
        return Err(Failure::NoAnswer);
    }
    let datagram = datagram(sequence, message);
    let start = Instant::now();
    let deadline = start
        + match wait {
            Wait::Ack => timing.ack,
            Wait::Completion => timing.completion,
        };
    let mut resend_at = Some(start + timing.resend);
    if let Err(error) = socket.send(&datagram).await {
        tracing::warn!(%camera, %error, "can't send to the camera");
        return Err(Failure::NoAnswer);
    }
    let mut buffer = [0_u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
            () = sleep_until(deadline) => return Err(Failure::NoAnswer),
            () = sleep_until(resend_at.unwrap_or(deadline)), if resend_at.is_some() => {
                resend_at = None;
                // A second failure is the deadline's to report.
                let _ = socket.send(&datagram).await;
            }
            received = socket.recv(&mut buffer) => {
                // A connected UDP socket reports an ICMP "port unreachable" here: no camera
                // listens at that address.
                let Ok(length) = received else {
                    return Err(Failure::NoAnswer);
                };
                match reply(&buffer[..length]) {
                    Reply::Ack => {
                        resend_at = None;
                        if wait == Wait::Ack {
                            return Ok(());
                        }
                    }
                    Reply::Completion => return Ok(()),
                    Reply::Error(code) => return Err(Failure::Camera(code)),
                    Reply::Other => {}
                }
            }
        }
    }
}
