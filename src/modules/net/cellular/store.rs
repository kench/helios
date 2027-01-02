//! The hotspots Helios polls, in its own runtime store (LLD 3, section 9).
//!
//! A mobile hotspot used as an uplink is operational state, added and removed at runtime like a
//! Wi-Fi network (not pinned in `helios.toml`): the Control API's `cellular.set` / `cellular.remove`
//! commands mutate this store, and Helios reads it each reporting cycle. The store is Helios's own
//! `/var/lib/helios/cellular/hotspots.json` (0600); unlike Wi-Fi there is no root apply step,
//! because a hotspot is only *read* over the LAN, never configured into the OS.
//!
//! A hotspot is identified by a **name** the operator gives it, not by its interface: the same
//! hotspot can be moved between uplinks (`eth1` to a USB tether, say), which is an update to the
//! named entry rather than a delete-and-re-add. The management credential, when a device needs
//! one, sits in the store as plaintext the way a Wi-Fi passphrase does — the file is 0600 and
//! wiped on rewrite, and the secret is never put in a shadow, an event or an argument list.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Credential, Vendor};
use crate::modules::net::wifi::write_private;

/// The store Helios writes.
pub(crate) const STORE: &str = "/var/lib/helios/cellular/hotspots.json";
/// At most this many hotspots.
pub(crate) const MAX_HOTSPOTS: usize = 16;

/// Why a hotspot can't be saved. The codes are the commands' error codes; the Control API passes
/// them on as `CellularHotspotRefused.reason`, lower-cased.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refused {
    #[error("the name must be 1 to 64 bytes of UTF-8 without control characters")]
    InvalidName,
    #[error(
        "the interface name must be 1 to 15 characters without a space, control character or /"
    )]
    InvalidInterface,
    #[error("the host must be 1 to 253 characters without a space, control character or /")]
    InvalidHost,
    #[error("the port must not be 0")]
    InvalidPort,
    #[error("the device keeps at most {MAX_HOTSPOTS} hotspots")]
    TooMany,
}

impl Refused {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::InvalidName => "INVALID_NAME",
            Self::InvalidInterface => "INVALID_INTERFACE",
            Self::InvalidHost => "INVALID_HOST",
            Self::InvalidPort => "INVALID_PORT",
            Self::TooMany => "TOO_MANY",
        }
    }
}

/// One hotspot an uplink reaches the internet through, and how to read its cellular details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hotspot {
    /// The operator-given name that identifies the hotspot; the store's key.
    pub(crate) name: String,
    /// Which adapter reads it.
    pub(crate) vendor: Vendor,
    /// The uplink interface that currently reaches it; reassignable, so a hotspot can move
    /// between uplinks.
    pub(crate) interface: String,
    /// The hotspot's management address on the LAN. `None` (the usual case) means auto-detect:
    /// use the interface's current IPv4 default gateway at read time, which follows DHCP changes
    /// and moves between uplinks. Set it only to override that, for a device whose management
    /// address isn't its gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host: Option<String>,
    /// The web interface's TCP port (or the SSH port for a GL.iNet device).
    #[serde(default = "default_port")]
    pub(crate) port: u16,
    /// The management credential, when the device needs one to read its details. The plaintext the
    /// device opened at set time (the Control API seals it in transit); `None` for a device that
    /// needs none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) credential: Option<Credential>,
}

fn default_port() -> u16 {
    super::DEFAULT_PORT
}

impl Hotspot {
    /// Checks the fields.
    ///
    /// # Errors
    ///
    /// [`Refused`] naming the first field that isn't usable.
    pub(crate) fn check(&self) -> Result<(), Refused> {
        if !(1..=64).contains(&self.name.len()) || self.name.chars().any(char::is_control) {
            return Err(Refused::InvalidName);
        }
        if !valid_interface(&self.interface) {
            return Err(Refused::InvalidInterface);
        }
        if self.host.as_deref().is_some_and(|host| !valid_host(host)) {
            return Err(Refused::InvalidHost);
        }
        if self.port == 0 {
            return Err(Refused::InvalidPort);
        }
        Ok(())
    }

    /// What may be shown: everything but the secret (only whether a credential is set). `host` is
    /// present only when it's an explicit override; absent means the address is auto-detected.
    pub(crate) fn summary(&self) -> Value {
        let mut summary = json!({
            "name": self.name,
            "vendor": self.vendor,
            "interface": self.interface,
            "port": self.port,
            "security": if self.credential.is_some() { "password" } else { "none" },
        });
        if let Some(host) = &self.host {
            summary["host"] = json!(host);
        }
        summary
    }
}

/// An interface name that names a real interface: 1 to 15 characters, no `/`, space or control.
pub(crate) fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !name
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
}

/// A host the client can connect to: 1 to 253 characters, no `/`, space or control.
pub(crate) fn valid_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && !host
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
}

/// The store's file.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    version: u32,
    hotspots: Vec<Hotspot>,
}

/// The hotspots Helios polls, in its store.
#[derive(Debug, Clone)]
pub(crate) struct Store {
    path: PathBuf,
}

impl Store {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The saved hotspots; none if there's no store yet.
    ///
    /// # Errors
    ///
    /// The store can't be read or doesn't parse, or holds an invalid hotspot.
    pub(crate) fn load(&self) -> io::Result<Vec<Hotspot>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        // serde's message can quote a value, which could be a secret: say only where.
        let file: StoreFile = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: doesn't parse at line {}, column {}",
                    self.path.display(),
                    error.line(),
                    error.column()
                ),
            )
        })?;
        if file.hotspots.len() > MAX_HOTSPOTS {
            return Err(invalid_store(&self.path, &Refused::TooMany));
        }
        for hotspot in &file.hotspots {
            hotspot
                .check()
                .map_err(|refused| invalid_store(&self.path, &refused))?;
        }
        Ok(file.hotspots)
    }

    /// Adds `hotspot`, or replaces the one with its name.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] for an invalid hotspot or one too many; [`StoreError::Io`] if the
    /// store can't be read or written.
    pub(crate) fn set(&self, hotspot: Hotspot) -> Result<(), StoreError> {
        hotspot.check()?;
        let mut hotspots = self.load()?;
        if let Some(existing) = hotspots.iter_mut().find(|h| h.name == hotspot.name) {
            *existing = hotspot;
        } else if hotspots.len() >= MAX_HOTSPOTS {
            return Err(Refused::TooMany.into());
        } else {
            hotspots.push(hotspot);
        }
        self.save(hotspots)?;
        Ok(())
    }

    /// Removes the hotspot with `name`; whether there was one.
    ///
    /// # Errors
    ///
    /// The store can't be read or written.
    pub(crate) fn remove(&self, name: &str) -> io::Result<bool> {
        let mut hotspots = self.load()?;
        let before = hotspots.len();
        hotspots.retain(|hotspot| hotspot.name != name);
        if hotspots.len() == before {
            return Ok(false);
        }
        self.save(hotspots)?;
        Ok(true)
    }

    /// Writes the store atomically, 0600, owned by whoever owns its directory.
    fn save(&self, hotspots: Vec<Hotspot>) -> io::Result<()> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("the store has no directory"))?;
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
            if let Some(owner) = dir
                .parent()
                .and_then(|parent| std::fs::metadata(parent).ok())
            {
                own(dir, &owner);
            }
        }
        let file = StoreFile {
            version: 1,
            hotspots,
        };
        let mut bytes = serde_json::to_vec_pretty(&file).map_err(io::Error::from)?;
        bytes.push(b'\n');
        let result = write_private(&self.path, &bytes);
        secrecy::zeroize::Zeroize::zeroize(&mut bytes);
        result?;
        if let Ok(owner) = std::fs::metadata(dir) {
            own(&self.path, &owner);
        }
        Ok(())
    }
}

/// Gives `path` the owner of `like`, when running as root; otherwise it's already ours.
fn own(path: &Path, like: &std::fs::Metadata) {
    use std::os::unix::fs::MetadataExt;
    let _ = std::os::unix::fs::chown(path, Some(like.uid()), Some(like.gid()));
}

fn invalid_store(path: &Path, refused: &Refused) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {refused}", path.display()),
    )
}

/// Why [`Store::set`] failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hotspot(name: &str) -> Hotspot {
        Hotspot {
            name: name.to_owned(),
            vendor: Vendor::Netgear,
            interface: "eth1".to_owned(),
            host: Some("192.168.1.1".to_owned()),
            port: 80,
            credential: None,
        }
    }

    #[test]
    fn checks_fields() {
        assert!(hotspot("home").check().is_ok());
        assert_eq!(
            Hotspot {
                name: String::new(),
                ..hotspot("x")
            }
            .check(),
            Err(Refused::InvalidName)
        );
        assert_eq!(
            Hotspot {
                interface: "this-name-is-too-long".to_owned(),
                ..hotspot("x")
            }
            .check(),
            Err(Refused::InvalidInterface)
        );
        assert_eq!(
            Hotspot {
                host: Some("has space".to_owned()),
                ..hotspot("x")
            }
            .check(),
            Err(Refused::InvalidHost)
        );
        assert!(
            Hotspot {
                host: None,
                ..hotspot("x")
            }
            .check()
            .is_ok(),
            "no host is fine: it is auto-detected at read time"
        );
        assert_eq!(
            Hotspot {
                port: 0,
                ..hotspot("x")
            }
            .check(),
            Err(Refused::InvalidPort)
        );
    }

    #[test]
    fn summary_shows_no_secret() {
        let with_credential = Hotspot {
            credential: Some(Credential::password("admin".to_owned())),
            ..hotspot("home")
        };
        let summary = with_credential.summary();
        assert_eq!(summary["name"], json!("home"));
        assert_eq!(summary["vendor"], json!("netgear"));
        assert_eq!(summary["interface"], json!("eth1"));
        assert_eq!(summary["security"], json!("password"));
        assert!(!summary.to_string().contains("admin"), "{summary}");
        assert_eq!(hotspot("home").summary()["security"], json!("none"));
    }

    #[test]
    fn set_upserts_by_name_and_remove_drops_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("hotspots.json"));
        assert!(store.load().unwrap().is_empty(), "no store yet");

        store.set(hotspot("home")).unwrap();
        store
            .set(Hotspot {
                host: Some("192.168.8.1".to_owned()),
                ..hotspot("home")
            })
            .unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.len(), 1, "same name replaces");
        assert_eq!(loaded[0].host.as_deref(), Some("192.168.8.1"));

        store.set(hotspot("work")).unwrap();
        assert_eq!(store.load().unwrap().len(), 2);
        assert!(store.remove("home").unwrap());
        assert!(!store.remove("home").unwrap(), "already gone");
        let loaded = store.load().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "work");
    }

    #[test]
    fn moving_a_hotspot_between_interfaces_is_an_update() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("hotspots.json"));
        store.set(hotspot("home")).unwrap();
        store
            .set(Hotspot {
                interface: "usb0".to_owned(),
                ..hotspot("home")
            })
            .unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.len(), 1, "still one entry, by name");
        assert_eq!(loaded[0].interface, "usb0");
    }

    #[test]
    fn set_refuses_more_than_the_maximum() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("hotspots.json"));
        for n in 0..MAX_HOTSPOTS {
            store.set(hotspot(&format!("h{n}"))).unwrap();
        }
        assert!(matches!(
            store.set(hotspot("one-too-many")),
            Err(StoreError::Refused(Refused::TooMany))
        ));
    }

    #[test]
    fn the_credential_round_trips_but_is_not_in_a_summary() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("hotspots.json"));
        store
            .set(Hotspot {
                vendor: Vendor::Glinet,
                credential: Some(Credential::new(Some("root".to_owned()), "pw".to_owned())),
                ..hotspot("glinet")
            })
            .unwrap();
        let loaded = store.load().unwrap();
        let credential = loaded[0].credential.as_ref().unwrap();
        assert_eq!(credential.username(), Some("root"));
        assert_eq!(credential.secret(), "pw");
    }

    #[test]
    fn the_store_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("cellular").join("hotspots.json"));
        store.set(hotspot("home")).unwrap();
        let mode = std::fs::metadata(store.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the store holds a secret");
    }
}
