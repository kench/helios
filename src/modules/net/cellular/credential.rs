//! A device-agnostic management credential for a hotspot (LLD 3, section 9).
//!
//! Vendors differ in what they need to read their details: a plain password (Fujisoft and NEC
//! web UIs have no user name), a user name and password, or an SSH login (GL.iNet). [`Credential`]
//! holds any of these, and an adapter takes one without learning how the secret was stored.
//!
//! The secret is never shown by `Debug`, never put in a shadow, an event or an argument list, and
//! is wiped from memory when dropped. Today a credential comes from `helios.toml`; a secret
//! sealed to the device (as Wi-Fi passphrases are, LLD 3 section 10.7) will produce the same
//! [`Credential`] once the Control API can set one.

use std::fmt;

use serde::Deserialize;

/// A secret string: redacted in `Debug`, wiped on drop, and compared by value so the settings
/// that hold it stay comparable.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub(crate) struct SecretText(String);

impl SecretText {
    /// Wraps `text`. Secrets from config arrive through `Deserialize`; this is for tests and
    /// programmatic construction.
    #[cfg(test)]
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    /// The secret. Keep the borrow as short as possible, and never log it.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(..)")
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SecretText {}

impl Drop for SecretText {
    fn drop(&mut self) {
        secrecy::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// A management credential for a hotspot. Device-agnostic: an optional user name and a secret
/// (password, passphrase or key material).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credential {
    /// The user name, for devices that take one; `None` for password-only web UIs.
    #[serde(default)]
    username: Option<String>,
    /// The secret.
    secret: SecretText,
}

impl Credential {
    /// A password-only credential (no user name). Credentials from config arrive through
    /// `Deserialize`; this is for tests and programmatic construction.
    #[cfg(test)]
    pub(crate) fn password(secret: String) -> Self {
        Self {
            username: None,
            secret: SecretText::new(secret),
        }
    }

    /// The user name, when the device takes one.
    pub(crate) fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// The secret. Keep the borrow as short as possible, and never log it.
    pub(crate) fn secret(&self) -> &str {
        self.secret.expose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_the_secret() {
        let credential = Credential::password("s3cret".to_owned());
        let shown = format!("{credential:?}");
        assert!(!shown.contains("s3cret"), "secret must not appear: {shown}");
        assert!(shown.contains("SecretText(..)"), "{shown}");
    }

    #[test]
    fn password_credential_has_no_username() {
        let credential = Credential::password("pw".to_owned());
        assert_eq!(credential.username(), None);
        assert_eq!(credential.secret(), "pw");
    }

    #[test]
    fn parses_from_config() {
        let credential: Credential =
            toml::from_str("username = \"admin\"\nsecret = \"pw\"\n").unwrap();
        assert_eq!(credential.username(), Some("admin"));
        assert_eq!(credential.secret(), "pw");

        let password_only: Credential = toml::from_str("secret = \"pw\"\n").unwrap();
        assert_eq!(password_only.username(), None);
    }

    #[test]
    fn equality_compares_the_secret() {
        assert_eq!(
            Credential::password("a".to_owned()),
            Credential::password("a".to_owned())
        );
        assert_ne!(
            Credential::password("a".to_owned()),
            Credential::password("b".to_owned())
        );
    }
}
