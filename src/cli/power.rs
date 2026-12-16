//! `helios power-apply`: carries out the request the `power` module leaves (as root, from
//! `helios-power.service`, which `helios-power.path` starts when the request appears).
//!
//! It removes the request first, so a failure can't start it again and again, then checks it:
//! made in this boot and not older than [`power::STALE_AFTER`] past its time, which is never more
//! than [`MAX_WAIT`] ahead. It waits until that time, so Helios's answer gets out, syncs the
//! file systems and asks systemd to restart or power off.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use super::Failure;
use crate::router::power::{self, Action, Request};

/// The longest a request may ask to wait: Helios asks for [`power::DELAY`].
const MAX_WAIT: Duration = Duration::from_secs(30);

/// What `power-apply` needs from the system. Tests replace it.
pub(super) struct System<'a> {
    /// This boot's ID.
    pub boot_id: Option<String>,
    /// `CLOCK_BOOTTIME`.
    pub boottime: &'a mut dyn FnMut() -> Duration,
    /// Waits.
    pub sleep: &'a mut dyn FnMut(Duration),
    /// Syncs the file systems, then runs `systemctl <verb>`.
    pub go_down: &'a mut dyn FnMut(Action) -> Result<(), String>,
}

/// `helios power-apply` on this device.
pub(super) fn apply(output: &mut dyn Write) -> Result<(), Failure> {
    let boot_id = std::fs::read_to_string(crate::service::BOOT_ID)
        .ok()
        .map(|id| id.trim().to_owned());
    apply_on(
        Path::new(power::REQUEST),
        System {
            boot_id,
            boottime: &mut power::boottime,
            sleep: &mut std::thread::sleep,
            go_down: &mut go_down,
        },
        output,
    )
}

pub(super) fn apply_on(
    path: &Path,
    system: System<'_>,
    output: &mut dyn Write,
) -> Result<(), Failure> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            writeln!(output, "No power request.")?;
            return Ok(());
        }
        Err(error) => {
            return Err(Failure::error(format!("{}: {error}", path.display())));
        }
    };
    std::fs::remove_file(path)
        .map_err(|error| Failure::error(format!("can't remove {}: {error}", path.display())))?;
    let request: Request = serde_json::from_str(&text)
        .map_err(|error| Failure::error(format!("not a power request: {error}")))?;
    if let (Some(made_in), Some(now)) = (&request.boot_id, &system.boot_id)
        && made_in != now
    {
        return Err(Failure::error(format!(
            "request {} is from another boot: ignored",
            request.command_id
        )));
    }
    let not_before = Duration::from_millis(request.not_before_ms);
    let now = (system.boottime)();
    if now > not_before + power::STALE_AFTER {
        return Err(Failure::error(format!(
            "request {} is {}s old: ignored",
            request.command_id,
            (now - not_before).as_secs()
        )));
    }
    let wait = not_before.saturating_sub(now);
    if wait > MAX_WAIT {
        return Err(Failure::error(format!(
            "request {} asks to wait {}s: ignored",
            request.command_id,
            wait.as_secs()
        )));
    }
    (system.sleep)(wait);
    writeln!(
        output,
        "{} for request {}.",
        match request.action {
            Action::Reboot => "Restarting",
            Action::Poweroff => "Powering off",
        },
        request.command_id
    )?;
    output.flush()?;
    (system.go_down)(request.action).map_err(Failure::error)
}

fn go_down(action: Action) -> Result<(), String> {
    rustix::fs::sync();
    let status = std::process::Command::new("systemctl")
        .arg(action.as_str())
        .status()
        .map_err(|error| format!("can't run systemctl: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("systemctl {} failed: {status}", action.as_str()))
    }
}

#[cfg(test)]
mod tests;
