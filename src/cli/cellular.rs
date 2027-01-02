//! `helios cellular`: the mobile hotspots whose cellular details Helios reads (LLD 3, section 9),
//! set on the device. Unlike Wi-Fi there is no apply step — a hotspot is only read over the LAN,
//! never configured into the OS.
//!
//! The admin password is read from the terminal without echo, or from a file (`--password-file`),
//! never from the command line, where other users could see it.

use std::io;
use std::path::{Path, PathBuf};

use secrecy::ExposeSecret;
use serde_json::json;

use super::{Console, Failure};
use crate::modules::net::cellular::store::{STORE, Store, StoreError};
use crate::modules::net::cellular::{Credential, DEFAULT_PORT, Hotspot, Vendor};

#[derive(Debug, clap::Subcommand)]
pub(super) enum Command {
    /// Add a hotspot, or replace the one with the same name. Asks for the admin password unless
    /// --no-credential or --password-file.
    Add {
        /// The name that identifies the hotspot (it can be moved between interfaces under the
        /// same name).
        name: String,
        /// The vendor adapter: netgear, fujisoft or glinet.
        vendor: String,
        /// The uplink interface that reaches it.
        interface: String,
        /// The hotspot's management address. Omit to auto-detect it from the interface's default
        /// gateway at read time; give it only to override that.
        host: Option<String>,
        /// The management port (default 80, or 22 for GL.iNet over SSH).
        #[arg(long)]
        port: Option<u16>,
        /// The user name, for a device that takes one (e.g. `root` for GL.iNet).
        #[arg(long)]
        username: Option<String>,
        /// Read the admin password from this file's first line instead of asking.
        #[arg(long, conflicts_with = "no_credential")]
        password_file: Option<PathBuf>,
        /// The device needs no credential (e.g. the Fujisoft FS030W).
        #[arg(long)]
        no_credential: bool,
    },
    /// Remove a hotspot.
    Remove {
        /// The name that identifies the hotspot.
        name: String,
    },
    /// List the hotspots (never their credentials), as JSON.
    List,
}

/// `helios cellular …`, on the real store.
pub(super) fn run(command: Command, console: &mut dyn Console) -> Result<(), Failure> {
    run_on(command, &Store::new(STORE), console)
}

fn run_on(command: Command, store: &Store, console: &mut dyn Console) -> Result<(), Failure> {
    match command {
        Command::Add {
            name,
            vendor,
            interface,
            host,
            port,
            username,
            password_file,
            no_credential,
        } => {
            let vendor = parse_vendor(&vendor)?;
            let credential = if no_credential {
                None
            } else {
                let secret = match password_file {
                    Some(path) => first_line(&path)?,
                    None => console
                        .read_secret(&format!("Admin password for {name}: "))?
                        .expose_secret()
                        .to_owned(),
                };
                Some(Credential::new(username, secret))
            };
            let hotspot = Hotspot {
                name: name.clone(),
                vendor,
                interface,
                host,
                port: port.unwrap_or(DEFAULT_PORT),
                credential,
            };
            store.set(hotspot).map_err(|error| match error {
                StoreError::Refused(refused) => Failure::error(refused.to_string()),
                StoreError::Io(error) => store_error(store, &error),
            })?;
            writeln!(console.out(), "Saved {name}.")?;
            Ok(())
        }
        Command::Remove { name } => {
            let removed = store
                .remove(&name)
                .map_err(|error| store_error(store, &error))?;
            if removed {
                writeln!(console.out(), "Removed {name}.")?;
            } else {
                writeln!(console.out(), "There was no hotspot {name}.")?;
            }
            Ok(())
        }
        Command::List => {
            let hotspots = store.load().map_err(|error| store_error(store, &error))?;
            let summaries: Vec<_> = hotspots.iter().map(Hotspot::summary).collect();
            serde_json::to_writer_pretty(console.out(), &json!({ "hotspots": summaries }))
                .map_err(io::Error::from)?;
            writeln!(console.out())?;
            Ok(())
        }
    }
}

/// The vendor named on the command line, or an error listing the choices.
fn parse_vendor(text: &str) -> Result<Vendor, Failure> {
    serde_json::from_value(json!(text)).map_err(|_| {
        Failure::error(format!(
            "unknown vendor {text:?}: use netgear, fujisoft or glinet"
        ))
    })
}

fn first_line(path: &Path) -> Result<String, Failure> {
    let mut text = std::fs::read_to_string(path)
        .map_err(|error| Failure::error(format!("{}: {error}", path.display())))?;
    let line = text.lines().next().unwrap_or_default().to_owned();
    secrecy::zeroize::Zeroize::zeroize(&mut text);
    if line.is_empty() {
        return Err(Failure::error(format!(
            "{}: the first line (the password) is empty",
            path.display()
        )));
    }
    Ok(line)
}

fn store_error(store: &Store, error: &io::Error) -> Failure {
    let hint = if error.kind() == io::ErrorKind::PermissionDenied {
        " (run as root or as the helios user)"
    } else {
        ""
    };
    Failure::error(format!("{}: {error}{hint}", store.path().display()))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::cli::ScriptedConsole;

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Store,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::new(dir.path().join("cellular/hotspots.json"));
            Self { _dir: dir, store }
        }

        fn run(&self, command: Command, secrets: &[&str]) -> (Result<(), Failure>, String) {
            let mut console = ScriptedConsole {
                secrets: secrets.iter().map(|s| (*s).to_owned()).collect(),
                ..ScriptedConsole::default()
            };
            let result = run_on(command, &self.store, &mut console);
            (result, String::from_utf8(console.stdout).unwrap())
        }

        fn list(&self) -> Value {
            let (result, out) = self.run(Command::List, &[]);
            result.unwrap();
            serde_json::from_str(&out).unwrap()
        }
    }

    fn add(name: &str, vendor: &str) -> Command {
        Command::Add {
            name: name.into(),
            vendor: vendor.into(),
            interface: "eth1".into(),
            host: Some("192.168.1.1".into()),
            port: None,
            username: None,
            password_file: None,
            no_credential: false,
        }
    }

    #[test]
    fn adds_a_hotspot_asking_for_its_password() {
        let fixture = Fixture::new();
        let (result, out) = fixture.run(add("home", "netgear"), &["admin-secret"]);
        result.unwrap();
        assert_eq!(out, "Saved home.\n");
        let list = fixture.list();
        assert_eq!(list["hotspots"][0]["name"], json!("home"));
        assert_eq!(list["hotspots"][0]["vendor"], json!("netgear"));
        assert_eq!(list["hotspots"][0]["security"], json!("password"));
        assert!(
            !list.to_string().contains("admin-secret"),
            "the secret is never listed"
        );
    }

    #[test]
    fn a_device_needing_no_credential_takes_none() {
        let fixture = Fixture::new();
        let command = Command::Add {
            name: "fs030w".into(),
            vendor: "fujisoft".into(),
            interface: "eth1".into(),
            host: Some("192.168.1.1".into()),
            port: None,
            username: None,
            password_file: None,
            no_credential: true,
        };
        fixture.run(command, &[]).0.unwrap();
        assert_eq!(fixture.list()["hotspots"][0]["security"], json!("none"));
    }

    #[test]
    fn a_hotspot_without_a_host_is_stored_for_auto_detection() {
        let fixture = Fixture::new();
        let command = Command::Add {
            name: "home".into(),
            vendor: "netgear".into(),
            interface: "eth1".into(),
            host: None,
            port: None,
            username: None,
            password_file: None,
            no_credential: true,
        };
        fixture.run(command, &[]).0.unwrap();
        let stored = fixture.store.load().unwrap();
        assert_eq!(stored[0].host, None, "no host means auto-detect");
        assert!(
            fixture.list()["hotspots"][0].get("host").is_none(),
            "an auto-detected hotspot lists no host"
        );
    }

    #[test]
    fn reads_the_password_from_a_file_and_takes_a_username() {
        let fixture = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw");
        std::fs::write(&file, "root-pw\nignored\n").unwrap();
        let command = Command::Add {
            name: "mudi".into(),
            vendor: "glinet".into(),
            interface: "eth1".into(),
            host: Some("192.168.1.1".into()),
            port: Some(22),
            username: Some("root".into()),
            password_file: Some(file),
            no_credential: false,
        };
        // No secret is scripted: it comes from the file, not the prompt.
        fixture.run(command, &[]).0.unwrap();
        let stored = fixture.store.load().unwrap();
        assert_eq!(stored[0].port, 22);
        let credential = stored[0].credential.as_ref().unwrap();
        assert_eq!(credential.username(), Some("root"));
        assert_eq!(credential.secret(), "root-pw");
    }

    #[test]
    fn an_empty_password_file_is_an_error() {
        let fixture = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw");
        std::fs::write(&file, "\n").unwrap();
        let command = Command::Add {
            name: "home".into(),
            vendor: "netgear".into(),
            interface: "eth1".into(),
            host: Some("192.168.1.1".into()),
            port: None,
            username: None,
            password_file: Some(file),
            no_credential: false,
        };
        assert!(fixture.run(command, &[]).0.is_err());
    }

    #[test]
    fn an_unknown_vendor_is_rejected() {
        let fixture = Fixture::new();
        let (result, _) = fixture.run(add("home", "nokia"), &["pw"]);
        assert!(result.is_err());
    }

    #[test]
    fn removes_a_hotspot_and_reports_an_absent_one() {
        let fixture = Fixture::new();
        fixture.run(add("home", "netgear"), &["pw"]).0.unwrap();
        let (result, out) = fixture.run(
            Command::Remove {
                name: "home".into(),
            },
            &[],
        );
        result.unwrap();
        assert_eq!(out, "Removed home.\n");
        let (result, out) = fixture.run(
            Command::Remove {
                name: "home".into(),
            },
            &[],
        );
        result.unwrap();
        assert_eq!(out, "There was no hotspot home.\n");
        assert_eq!(fixture.list()["hotspots"].as_array().unwrap().len(), 0);
    }
}
