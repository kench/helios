//! A device-agnostic management credential for a hotspot (LLD 3, section 9).
//!
//! Vendors differ in what they need to read their details: a plain password (Fujisoft and NEC
//! web UIs have no user name), a user name and password, or an SSH login (GL.iNet). [`Credential`]
//! holds any of these, and an adapter takes one without learning how the secret was stored.
//!
//! The secret is never shown by `Debug`, never put in a shadow, an event or an argument list, and
//! is wiped from memory when dropped.
//!
//! A credential is configured as a [`CredentialSource`], which is either plaintext (from
//! `helios.toml` on a trusted device) or a value sealed to the device, exactly as Wi-Fi
//! passphrases are (LLD 3, section 10.7): the cloud seals the secret to the device's public key so
//! it is never in the clear in transit or at rest, and the device opens it with its own key. Both
//! resolve to the same device-agnostic [`Credential`], so an adapter never learns how the secret
//! was stored. A sealed credential for interface `eth1` is bound to the additional-authenticated
//! data `net.cellular.credential eth1`; helios-cloud must seal with the same string.

use std::fmt;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::identity::manager::IdentityState;
use crate::identity::secrets::{Sealed, SecretError, open_sealed};

/// A secret string: redacted in `Debug`, wiped on drop, and compared by value so the settings
/// that hold it stay comparable. It serializes as its bare string, so the hotspot store holds it
/// the way the Wi-Fi store holds a passphrase (a 0600 file, wiped on rewrite) — never in a shadow,
/// an event or an argument list.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct SecretText(String);

impl SecretText {
    /// Wraps `text`. Plaintext secrets from config arrive through `Deserialize`; this builds one
    /// from the bytes of a sealed secret the device has just opened.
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credential {
    /// The user name, for devices that take one; `None` for password-only web UIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    /// The secret.
    secret: SecretText,
}

impl Credential {
    /// A credential from an optional user name and a secret. The Control API sends credentials
    /// sealed or as plaintext command arguments that resolve through [`CredentialSource`]; this
    /// builds one directly, for `helios cellular` and tests.
    pub(crate) fn new(username: Option<String>, secret: String) -> Self {
        Self {
            username,
            secret: SecretText::new(secret),
        }
    }

    /// A password-only credential (no user name), for tests.
    #[cfg(test)]
    pub(crate) fn password(secret: String) -> Self {
        Self::new(None, secret)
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

/// Where a hotspot's credential comes from in config: in the clear, or sealed to the device. Both
/// resolve to a [`Credential`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(crate) enum CredentialSource {
    /// A secret sealed to the device's key, set the way a Wi-Fi passphrase is.
    Sealed(SealedCredential),
    /// A plaintext credential, for a trusted on-device config.
    Plain(Credential),
}

impl CredentialSource {
    /// Resolves to a device-agnostic [`Credential`], opening a sealed secret with the device's
    /// key. `aad` binds a sealed secret to its purpose.
    ///
    /// # Errors
    /// [`SecretError::NoKey`] if the credential is sealed but the device has no identity or
    /// secrets key yet, or [`open_sealed`]'s errors if the sealed value can't be opened or isn't
    /// UTF-8. A plaintext credential never fails.
    pub(crate) async fn resolve(
        &self,
        identity: Option<&watch::Receiver<IdentityState>>,
        aad: &[u8],
    ) -> Result<Credential, SecretError> {
        match self {
            Self::Plain(credential) => Ok(credential.clone()),
            Self::Sealed(sealed) => sealed.open(identity, aad).await,
        }
    }
}

/// A credential whose secret is sealed to the device, opened at use time (mirrors the Wi-Fi
/// passphrase path).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedCredential {
    /// The user name, for devices that take one; `None` for password-only web UIs.
    #[serde(default)]
    username: Option<String>,
    /// The sealed secret (`{enc, ct}`), as it appears in a command or config.
    sealed: Sealed,
}

impl SealedCredential {
    /// Opens the sealed secret with the device's key.
    async fn open(
        &self,
        identity: Option<&watch::Receiver<IdentityState>>,
        aad: &[u8],
    ) -> Result<Credential, SecretError> {
        let identity = identity.ok_or(SecretError::NoKey)?;
        let opened = open_sealed(identity, aad, &self.sealed).await?;
        credential_from_opened(self.username.clone(), &opened)
    }
}

/// Builds a [`Credential`] from the bytes of a just-opened sealed secret.
fn credential_from_opened(
    username: Option<String>,
    opened: &[u8],
) -> Result<Credential, SecretError> {
    let text = String::from_utf8(opened.to_vec())
        .map_err(|_| SecretError::Malformed("the sealed credential is not UTF-8"))?;
    Ok(Credential {
        username,
        secret: SecretText::new(text),
    })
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

    #[test]
    fn a_source_parses_as_plaintext_or_sealed() {
        let plain: CredentialSource =
            toml::from_str("username = \"admin\"\nsecret = \"pw\"\n").unwrap();
        match plain {
            CredentialSource::Plain(credential) => {
                assert_eq!(credential.username(), Some("admin"));
                assert_eq!(credential.secret(), "pw");
            }
            CredentialSource::Sealed(_) => panic!("expected a plaintext source"),
        }

        let sealed: CredentialSource =
            toml::from_str("sealed = { enc = \"AA\", ct = \"BB\" }\n").unwrap();
        assert!(matches!(sealed, CredentialSource::Sealed(_)));
    }

    #[tokio::test]
    async fn a_plaintext_source_resolves_to_its_credential() {
        let source = CredentialSource::Plain(Credential::password("pw".to_owned()));
        let credential = source
            .resolve(None, b"net.cellular.credential eth1")
            .await
            .unwrap();
        assert_eq!(credential.secret(), "pw");
    }

    #[tokio::test]
    async fn a_sealed_source_without_an_identity_has_no_key() {
        let source: CredentialSource =
            toml::from_str("sealed = { enc = \"AA\", ct = \"BB\" }\n").unwrap();
        let error = source
            .resolve(None, b"net.cellular.credential eth1")
            .await
            .unwrap_err();
        assert_eq!(error, SecretError::NoKey);
    }

    #[test]
    fn opened_bytes_become_a_credential_only_when_utf8() {
        let credential = credential_from_opened(Some("admin".to_owned()), b"pw").unwrap();
        assert_eq!(credential.username(), Some("admin"));
        assert_eq!(credential.secret(), "pw");
        assert!(matches!(
            credential_from_opened(None, &[0xff, 0xfe]),
            Err(SecretError::Malformed(_))
        ));
    }
}
