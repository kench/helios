//! A PKCS#10 certification request for the device key (RFC 2986), signed on the token.
//!
//! The request has the subject `CN=<thing name>`, the key's SubjectPublicKeyInfo, no
//! attributes, and an ECDSA with SHA-256 signature: what AWS IoT's `CreateCertificateFromCsr`
//! needs, and what `openssl req -new` makes with the same key.

use sha2::{Digest as _, Sha256};

/// `id-at-commonName` (2.5.4.3).
const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
/// `ecdsa-with-SHA256` (1.2.840.10045.4.3.2).
const ECDSA_WITH_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// A DER TLV.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(u8::try_from(len).expect("under 0x80"));
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).expect("a usize has at most 8 bytes"));
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(value);
    out
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// `Name` with one RDN: `CN=<common_name>`, as a UTF8String.
fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[&tlv(0x06, &COMMON_NAME), &tlv(0x0c, common_name.as_bytes())]);
    sequence(&[&tlv(0x31, &attribute)])
}

/// The DER `CertificationRequest` for `common_name` and the P-256 key `spki_der`.
///
/// `sign` gets the SHA-256 digest of the `CertificationRequestInfo` and returns the raw
/// signature (`r || s`, 64 bytes), as the token's `CKM_ECDSA` does.
///
/// # Errors
///
/// Whatever `sign` returns, or a message if its signature isn't a P-256 one.
pub fn certification_request<E>(
    common_name: &str,
    spki_der: &[u8],
    sign: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, E>,
) -> Result<Vec<u8>, CsrError<E>> {
    let info = sequence(&[
        &tlv(0x02, &[0]),
        &name(common_name),
        spki_der,
        // attributes [0] IMPLICIT SET OF Attribute: none.
        &[0xa0, 0x00],
    ]);
    let digest: [u8; 32] = Sha256::digest(&info).into();
    let raw = sign(&digest).map_err(CsrError::Sign)?;
    let signature = p256::ecdsa::Signature::from_slice(&raw).map_err(|_| CsrError::BadSignature)?;
    let mut bits = vec![0];
    bits.extend_from_slice(signature.to_der().as_bytes());
    Ok(sequence(&[
        &info,
        &sequence(&[&tlv(0x06, &ECDSA_WITH_SHA256)]),
        &tlv(0x03, &bits),
    ]))
}

/// Why the request couldn't be made.
#[derive(Debug)]
pub enum CsrError<E> {
    /// The signer failed.
    Sign(E),
    /// The signer's output isn't a 64-byte P-256 signature.
    BadSignature,
}

/// PEM with `label` (`CERTIFICATE REQUEST`, `PUBLIC KEY`), 64 characters a line.
#[must_use]
pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;
    use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
    use p256::pkcs8::EncodePublicKey as _;
    use x509_parser::prelude::FromDer as _;

    use super::*;

    #[test]
    fn makes_a_request_that_parses_and_verifies() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let spki = key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();

        let der = certification_request::<()>("t-01KD0EXAMPLE", &spki, |digest| {
            let signature: Signature = key.sign_prehash(digest).unwrap();
            Ok(signature.to_bytes().to_vec())
        })
        .unwrap();

        let (rest, request) =
            x509_parser::certification_request::X509CertificationRequest::from_der(&der).unwrap();
        assert!(rest.is_empty());
        let info = &request.certification_request_info;
        assert_eq!(info.subject.to_string(), "CN=t-01KD0EXAMPLE");
        assert_eq!(info.subject_pki.raw, spki.as_slice());
        assert_eq!(
            request.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );
        let signature = Signature::from_der(&request.signature_value.data).unwrap();
        VerifyingKey::from(&key)
            .verify(info.raw, &signature)
            .expect("the signature covers the request info");
    }

    #[test]
    fn refuses_a_signature_that_isnt_p256() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap();

        let result = certification_request::<()>("t-x", spki.as_bytes(), |_| Ok(vec![1, 2, 3]));

        assert!(matches!(result, Err(CsrError::BadSignature)));
    }

    #[test]
    fn encodes_long_lengths() {
        assert_eq!(tlv(0x04, &[0; 3])[..2], [0x04, 0x03]);
        assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(tlv(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }

    #[test]
    fn writes_pem() {
        let pem = pem("CERTIFICATE REQUEST", &[0; 100]);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        assert!(pem.ends_with("\n-----END CERTIFICATE REQUEST-----\n"));
        assert!(pem.lines().all(|line| line.len() <= 64));
    }
}
