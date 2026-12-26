//! `helios net`: the network interfaces, their addresses and default routes, as the net module
//! would report them (LLD 3), for checking a device's networking on hardware.

use std::io::{self, Write};
use std::path::Path;

use serde_json::json;

use crate::modules::net::netlink::{Kernel, Rtnetlink};
use crate::modules::net::nl80211::{Nl80211, Wireless};
use crate::modules::net::shaping::kernel::{Kind, Tc};
use crate::modules::net::{NetSettings, current};

#[derive(Debug, clap::Subcommand)]
pub(super) enum Command {
    /// List interfaces, their link state, addresses and default routes, as JSON. Uses the
    /// default settings (veth* left out), and has no `since`: only the module tracks that.
    List,
    /// Keep source routing for bonded uplinks (LLD 3, section 5): a table and a rule per
    /// interface with an IPv4 default route, so traffic from each address leaves through its own
    /// interface, and uplink shaping's queues (section 11). helios-routes.service runs this with
    /// CAP_NET_ADMIN; it removes what it added when it stops.
    Routes {
        /// Reconcile once and exit (print what changed), instead of following changes.
        #[arg(long, conflicts_with = "remove")]
        once: bool,
        /// Remove every rule and route this added, and exit.
        #[arg(long)]
        remove: bool,
        /// Where to look for interfaces' devices (virtual interfaces have none).
        #[arg(long, default_value = "/sys", hide = true)]
        sysfs: std::path::PathBuf,
        /// The queue for shaping: CAKE, falling back to HTB (`auto`), or only one of them.
        #[arg(long, value_enum, default_value = "auto", hide = true)]
        queue: Queue,
    },
}

/// `--queue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum Queue {
    Auto,
    Cake,
    Htb,
}

impl Queue {
    fn kinds(self) -> &'static [Kind] {
        match self {
            Self::Auto => &[Kind::Cake, Kind::Htb],
            Self::Cake => &[Kind::Cake],
            Self::Htb => &[Kind::Htb],
        }
    }
}

pub(super) fn run(
    command: Command,
    config: &Path,
    output: &mut dyn Write,
) -> Result<(), super::Failure> {
    use crate::modules::net::{routes, shaping};
    match command {
        Command::List => {
            list(&Rtnetlink, &Nl80211, Path::new("/sys"), output)?;
            Ok(())
        }
        Command::Routes {
            once,
            remove,
            sysfs,
            queue,
        } => {
            let settings = routes::settings(config).map_err(super::Failure::config)?;
            if remove {
                let shaped = shaping::plan::remove(&Tc)?;
                writeln!(output, "removed {} queues", shaped.applied.len())?;
                let outcome = routes::remove(&routes::kernel::Netlink)?;
                writeln!(output, "removed {} rules and routes", outcome.applied.len())?;
                refused_queue(&shaped)?;
                return refused(&outcome);
            }
            if once {
                let skip = routes::skipper(&settings, &sysfs);
                let outcome = routes::reconcile(&Rtnetlink, &routes::kernel::Netlink, &skip)?;
                for uplink in &outcome.uplinks {
                    writeln!(output, "{} table {}", uplink.name, uplink.table())?;
                }
                writeln!(output, "{} changes", outcome.applied.len())?;
                let shaper = routes::Shaping {
                    queues: &Tc,
                    configured: &settings.shaping,
                    configured_delay_ms: settings.shaping_delay_ms,
                    store: Path::new(shaping::STORE),
                    signals: Path::new(shaping::SIGNALS),
                    kinds: queue.kinds(),
                };
                // Once: automatic rules hold their start rate.
                let mut steering = routes::Steering::default();
                let shaped = routes::shape(&Rtnetlink, &shaper, &skip, &mut steering, None)?;
                writeln!(output, "{} queue changes", shaped.applied.len())?;
                for (name, applied) in &shaped.status {
                    match &applied.error {
                        Some(error) => writeln!(output, "{name} {}: {error}", applied.state)?,
                        None => writeln!(output, "{name} {}", applied.state)?,
                    }
                }
                refused_queue(&shaped)?;
                return refused(&outcome);
            }
            routes::run(&settings, &sysfs, queue.kinds())?;
            Ok(())
        }
    }
}

/// A shaping reconcile's refused changes as a failure.
fn refused_queue(
    outcome: &crate::modules::net::shaping::plan::Outcome,
) -> Result<(), super::Failure> {
    match outcome.failed.first() {
        None => Ok(()),
        Some((change, error)) => Err(super::Failure::error(format!(
            "{} queue changes refused, the first {change:?}: {error}",
            outcome.failed.len()
        ))),
    }
}

/// A reconcile's refused changes as a failure (EPERM: run with CAP_NET_ADMIN).
fn refused(outcome: &crate::modules::net::routes::Outcome) -> Result<(), super::Failure> {
    match outcome.failed.first() {
        None => Ok(()),
        Some((change, error)) => Err(super::Failure::error(format!(
            "{} changes refused, the first {change:?}: {error}",
            outcome.failed.len()
        ))),
    }
}

/// Writes the snapshot of `kernel`'s interfaces, in JSON.
fn list(
    kernel: &dyn Kernel,
    wireless: &dyn Wireless,
    sysfs: &Path,
    output: &mut dyn Write,
) -> io::Result<()> {
    let snapshot = current(kernel, wireless, sysfs, &NetSettings::default())?;
    let document = json!({
        "interfaces": snapshot.interfaces,
        "truncated": snapshot.truncated,
    });
    serde_json::to_writer_pretty(&mut *output, &document).map_err(io::Error::from)?;
    writeln!(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_this_machines_interfaces_as_json() {
        let mut output = Vec::new();
        list(&Rtnetlink, &Nl80211, Path::new("/sys"), &mut output).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let interfaces = document["interfaces"].as_object().unwrap();
        assert!(!interfaces.contains_key("lo"), "loopback is left out");
        assert_eq!(document["truncated"].as_bool(), Some(false));
    }

    #[test]
    fn the_command_writes_the_list() {
        let mut output = Vec::new();
        run(Command::List, Path::new("/nonexistent"), &mut output).unwrap();
        assert!(output.ends_with(b"}\n"));
    }
}
