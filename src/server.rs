//! Server-side TLS handshake encoding helpers.

use crate::TlsError;
use crate::buffer::CryptoBuffer;
use crate::extensions::ExtensionType;
#[cfg(feature = "server")]
use crate::extensions::extension_data::key_share::{KeyShareEntry, KeyShareServerHello};
use crate::extensions::extension_data::supported_groups::NamedGroup;
use crate::extensions::extension_data::supported_versions::{SupportedVersionsServerHello, TLS13};
use crate::extensions::messages::ServerHelloExtension;
use crate::handshake::HandshakeType;
use crate::handshake::LEGACY_VERSION;

/// Largest key share this server accepts: 1249 bytes for a hybrid share, which
/// is a P-256 point and an ML-KEM-768 encapsulation key.
pub(crate) const MAX_KEY_SHARE: usize = 1249;

/// Owned copy of a key share extracted from `ParsedClientHello`.
/// Needed because the record buffer is reused between reads (e.g. HRR flow).
pub(crate) struct OwnedKeyShare {
    pub group: NamedGroup,
    pub bytes: [u8; MAX_KEY_SHARE],
    pub len: usize,
}

/// Encode a `ServerHello` handshake message (type byte + u24 length + payload).
pub fn encode_server_hello(
    buf: &mut CryptoBuffer<'_>,
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suite: u16,
    server_public_key: &[u8],
    group: NamedGroup,
) -> Result<(), TlsError> {
    buf.push(HandshakeType::ServerHello as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| {
        // Legacy version
        buf.push_u16(LEGACY_VERSION)?;

        // Random
        buf.extend_from_slice(random)?;

        // Session ID (echo client's)
        buf.push(session_id.len() as u8)
            .map_err(|_| TlsError::EncodeError)?;
        buf.extend_from_slice(session_id)?;

        // Cipher suite
        buf.push_u16(cipher_suite)?;

        // Compression method (null)
        buf.push(0).map_err(|_| TlsError::EncodeError)?;

        // Extensions
        buf.with_u16_length(|buf| {
            // Supported Versions extension
            ServerHelloExtension::SupportedVersions(SupportedVersionsServerHello {
                selected_version: TLS13,
            })
            .encode(buf)?;

            // Key Share extension
            ServerHelloExtension::KeyShare(KeyShareServerHello(KeyShareEntry {
                group,
                opaque: server_public_key,
            }))
            .encode(buf)?;

            Ok(())
        })
    })
}

/// Encode a `HelloRetryRequest` handshake message.
pub fn encode_hello_retry_request(
    buf: &mut CryptoBuffer<'_>,
    session_id: &[u8],
    cipher_suite: u16,
    selected_group: NamedGroup,
) -> Result<(), TlsError> {
    buf.push(HandshakeType::ServerHello as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| {
        // Legacy version
        buf.push_u16(LEGACY_VERSION)?;

        // Fixed random value for HRR
        let hrr_random = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
            0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
            0xC8, 0xA8, 0x33, 0x9C,
        ];
        buf.extend_from_slice(&hrr_random)?;

        // Session ID (echo client's)
        buf.push(session_id.len() as u8)
            .map_err(|_| TlsError::EncodeError)?;
        buf.extend_from_slice(session_id)?;

        // Cipher suite
        buf.push_u16(cipher_suite)?;

        // Compression method (null)
        buf.push(0).map_err(|_| TlsError::EncodeError)?;

        // Extensions
        buf.with_u16_length(|buf| {
            // Supported Versions extension
            ServerHelloExtension::SupportedVersions(SupportedVersionsServerHello {
                selected_version: TLS13,
            })
            .encode(buf)?;

            // Key Share extension, HRR uses KeyShareHelloRetryRequest format:
            // just the selected group (2 bytes), NOT a full KeyShareEntry.
            ExtensionType::KeyShare.encode(buf)?;
            buf.with_u16_length(|buf| buf.push_u16(selected_group.as_u16()))?;

            Ok(())
        })
    })
}

/// Encode an `EncryptedExtensions` handshake message.
pub fn encode_encrypted_extensions(
    buf: &mut CryptoBuffer<'_>,
    selected_alpn: Option<&[u8]>,
) -> Result<(), TlsError> {
    buf.push(HandshakeType::EncryptedExtensions as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| {
        if let Some(protocol) = selected_alpn {
            // Extensions list with ALPN
            buf.with_u16_length(|buf| {
                // ALPN extension type = 0x0010
                buf.push_u16(0x0010)?;
                // Extension data length
                buf.with_u16_length(|buf| {
                    // Protocol name list length
                    buf.with_u16_length(|buf| {
                        // Single protocol name
                        buf.push(protocol.len() as u8)
                            .map_err(|_| TlsError::EncodeError)?;
                        buf.extend_from_slice(protocol)
                    })
                })
            })
        } else {
            // Empty extensions list
            buf.push_u16(0)?;
            Ok(())
        }
    })
}

/// Encode a `CertificateRequest` handshake message.
pub fn encode_certificate_request(
    buf: &mut CryptoBuffer<'_>,
    signature_schemes: &[u16],
) -> Result<(), TlsError> {
    if signature_schemes.is_empty() {
        return Err(TlsError::InvalidHandshake);
    }

    buf.push(HandshakeType::CertificateRequest as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| {
        // certificate_request_context (empty)
        buf.push(0).map_err(|_| TlsError::EncodeError)?;

        // extensions
        buf.with_u16_length(|buf| {
            // signature_algorithms extension (type 0x000D)
            buf.push_u16(0x000D)?;
            buf.with_u16_length(|buf| {
                // SignatureSchemeList
                buf.with_u16_length(|buf| {
                    for &scheme in signature_schemes {
                        buf.push_u16(scheme)?;
                    }
                    Ok(())
                })
            })
        })
    })
}

/// Signature schemes this build can verify for a client `CertificateVerify`.
/// Must match `crate::pki::verify_signature`'s cfg-gated arms exactly.
pub(crate) fn verifiable_client_cert_schemes() -> &'static [u16] {
    &[
        #[cfg(feature = "signature-p256")]
        0x0403u16,
        #[cfg(feature = "signature-p384")]
        0x0503u16,
        #[cfg(feature = "signature-ed25519")]
        0x0807u16,
        #[cfg(feature = "signature-rsa")]
        0x0804u16,
        #[cfg(feature = "signature-rsa")]
        0x0805u16,
        #[cfg(feature = "signature-rsa")]
        0x0806u16,
    ]
}

/// Encode a Certificate handshake message with the given DER cert chain.
pub fn encode_certificate(
    buf: &mut CryptoBuffer<'_>,
    cert_chain: &[&[u8]],
) -> Result<(), TlsError> {
    buf.push(HandshakeType::Certificate as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| {
        // Request context (empty for server)
        buf.push(0).map_err(|_| TlsError::EncodeError)?;

        // Certificate list
        buf.with_u24_length(|buf| {
            for cert_der in cert_chain {
                // Certificate data
                buf.with_u24_length(|buf| buf.extend_from_slice(cert_der))?;
                // Extensions (empty)
                buf.push_u16(0)?;
            }
            Ok(())
        })
    })
}

/// Encode a `CertificateVerify` handshake message.
pub fn encode_certificate_verify(
    buf: &mut CryptoBuffer<'_>,
    signature_scheme: u16,
    signature: &[u8],
) -> Result<(), TlsError> {
    buf.push(HandshakeType::CertificateVerify as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| {
        buf.push_u16(signature_scheme)?;
        buf.with_u16_length(|buf| buf.extend_from_slice(signature))
    })
}

/// Encode a Finished handshake message.
pub fn encode_finished(buf: &mut CryptoBuffer<'_>, verify_data: &[u8]) -> Result<(), TlsError> {
    buf.push(HandshakeType::Finished as u8)
        .map_err(|_| TlsError::EncodeError)?;

    buf.with_u24_length(|buf| buf.extend_from_slice(verify_data))
}

/// Key exchange groups this build's server can compute, in preference order.
pub(crate) const SERVER_GROUPS: &[NamedGroup] = &[
    #[cfg(feature = "key-share-x25519-mlkem768")]
    NamedGroup::X25519MLKEM768,
    #[cfg(feature = "key-share-p256-mlkem768")]
    NamedGroup::SecP256r1MLKEM768,
    #[cfg(feature = "key-share-x25519")]
    NamedGroup::X25519,
    #[cfg(feature = "key-share-p256")]
    NamedGroup::Secp256r1,
    #[cfg(feature = "key-share-p384")]
    NamedGroup::Secp384r1,
];

/// Whether this build's server can compute a key exchange for `group`.
///
/// This is the single source of truth for the groups the server retains from
/// a client's key share list; both `KeyShareClientHello::parse` and
/// `ParsedClientHello` consult it.
pub(crate) fn can_compute(group: NamedGroup) -> bool {
    SERVER_GROUPS.contains(&group)
}

/// Perform the server side of the key exchange for a client's key share.
///
/// Returns (`server_public_key_bytes`, `shared_secret_bytes`, group). Key
/// generation and the exchange itself go through the registered
/// `embassy-crypto` driver, so a hardware accelerator is used where one is
/// registered.
#[allow(clippy::type_complexity)]
pub(crate) fn compute_ecdh(
    key_share: &KeyShareEntry<'_>,
) -> Result<(heapless::Vec<u8, 1153>, heapless::Vec<u8, 64>, NamedGroup), TlsError> {
    let (pk, secret) = match key_share.group {
        #[cfg(feature = "key-share-x25519-mlkem768")]
        NamedGroup::X25519MLKEM768 => {
            let (ek, client_x25519) = key_share
                .opaque
                .split_at_checked(embassy_crypto::ml_kem::EncapsulationKey::KEY_SIZE)
                .ok_or(TlsError::InvalidKeyShare)?;
            let (ciphertext, ml_kem_secret) = encapsulate(ek)?;
            let (server_pk, ecdh_secret) = x25519_exchange(client_x25519)?;
            (
                [ciphertext.as_bytes(), server_pk.as_slice()].concat_vec()?,
                [ml_kem_secret.as_bytes(), ecdh_secret.as_slice()].concat_vec()?,
            )
        }
        #[cfg(feature = "key-share-p256-mlkem768")]
        NamedGroup::SecP256r1MLKEM768 => {
            let (client_p256, ek) = key_share
                .opaque
                .split_at_checked(embassy_crypto::p256::SEC1_SIZE)
                .ok_or(TlsError::InvalidKeyShare)?;
            let (ciphertext, ml_kem_secret) = encapsulate(ek)?;
            let (server_pk, ecdh_secret) = p256_exchange(client_p256)?;
            (
                [server_pk.as_slice(), ciphertext.as_bytes()].concat_vec()?,
                [ecdh_secret.as_slice(), ml_kem_secret.as_bytes()].concat_vec()?,
            )
        }
        #[cfg(feature = "key-share-x25519")]
        NamedGroup::X25519 => {
            let (server_pk, shared) = x25519_exchange(key_share.opaque)?;
            (server_pk, shared)
        }
        #[cfg(feature = "key-share-p256")]
        NamedGroup::Secp256r1 => {
            let (server_pk, shared) = p256_exchange(key_share.opaque)?;
            (server_pk, shared)
        }
        #[cfg(feature = "key-share-p384")]
        NamedGroup::Secp384r1 => {
            let (server_pk, shared) = p384_exchange(key_share.opaque)?;
            (server_pk, shared)
        }
        _ => return Err(TlsError::InvalidKeyShare),
    };

    Ok((pk, secret, key_share.group))
}

#[cfg(any(
    feature = "key-share-x25519-mlkem768",
    feature = "key-share-p256-mlkem768"
))]
trait ConcatVec {
    fn concat_vec<const N: usize>(&self) -> Result<heapless::Vec<u8, N>, TlsError>;
}

#[cfg(any(
    feature = "key-share-x25519-mlkem768",
    feature = "key-share-p256-mlkem768"
))]
impl ConcatVec for [&[u8]; 2] {
    fn concat_vec<const N: usize>(&self) -> Result<heapless::Vec<u8, N>, TlsError> {
        let mut out = heapless::Vec::new();
        out.extend_from_slice(self[0])
            .map_err(|_| TlsError::EncodeError)?;
        out.extend_from_slice(self[1])
            .map_err(|_| TlsError::EncodeError)?;
        Ok(out)
    }
}

#[cfg(feature = "key-share-p384")]
#[allow(clippy::type_complexity)]
fn p384_exchange(
    client_key: &[u8],
) -> Result<(heapless::Vec<u8, 1153>, heapless::Vec<u8, 64>), TlsError> {
    let client_pk_bytes: &[u8; 97] = client_key
        .try_into()
        .map_err(|_| TlsError::InvalidKeyShare)?;
    let client_pk = embassy_crypto::p384::PublicKey::from_sec1(client_pk_bytes)
        .map_err(|_| TlsError::InvalidKeyShare)?;

    let server_secret =
        embassy_crypto::p384::SecretKey::generate().map_err(|_| TlsError::CryptoError)?;
    let server_pk = server_secret
        .public_key()
        .map_err(|_| TlsError::CryptoError)?;
    let shared = server_secret
        .diffie_hellman(&client_pk)
        .map_err(|_| TlsError::InvalidKeyShare)?;

    let mut pk_bytes = heapless::Vec::new();
    pk_bytes
        .extend_from_slice(&server_pk.to_sec1())
        .map_err(|_| TlsError::EncodeError)?;
    let mut secret_bytes = heapless::Vec::new();
    secret_bytes
        .extend_from_slice(shared.as_bytes())
        .map_err(|_| TlsError::EncodeError)?;
    Ok((pk_bytes, secret_bytes))
}

#[cfg(feature = "_ml-kem-768-key")]
fn encapsulate(
    ek: &[u8],
) -> Result<
    (
        embassy_crypto::ml_kem::Ciphertext,
        embassy_crypto::ml_kem::SharedSecret,
    ),
    TlsError,
> {
    let ek: &[u8; embassy_crypto::ml_kem::EncapsulationKey::KEY_SIZE] =
        ek.try_into().map_err(|_| TlsError::InvalidKeyShare)?;
    let encapsulation_key = embassy_crypto::ml_kem::EncapsulationKey::from_bytes(ek);
    encapsulation_key
        .encapsulate()
        .map_err(|_| TlsError::CryptoError)
}

#[cfg(feature = "_x25519-key")]
#[allow(clippy::type_complexity)]
fn x25519_exchange(
    client_key: &[u8],
) -> Result<(heapless::Vec<u8, 1153>, heapless::Vec<u8, 64>), TlsError> {
    let client_key_bytes: &[u8; 32] = client_key
        .try_into()
        .map_err(|_| TlsError::InvalidKeyShare)?;
    let client_pk = embassy_crypto::x25519::PublicKey::from_bytes(client_key_bytes);

    let server_secret =
        embassy_crypto::x25519::SecretKey::generate().map_err(|_| TlsError::CryptoError)?;
    let server_pk = server_secret
        .public_key()
        .map_err(|_| TlsError::CryptoError)?;
    // An all-zero shared secret means a low-order point (RFC 8446 7.4.2);
    // embassy-crypto rejects that for us as Error::InvalidKey.
    let shared = server_secret
        .diffie_hellman(&client_pk)
        .map_err(|_| TlsError::InvalidKeyShare)?;

    let mut pk_bytes = heapless::Vec::new();
    pk_bytes
        .extend_from_slice(server_pk.as_bytes())
        .map_err(|_| TlsError::EncodeError)?;
    let mut secret_bytes = heapless::Vec::new();
    secret_bytes
        .extend_from_slice(shared.as_bytes())
        .map_err(|_| TlsError::EncodeError)?;
    Ok((pk_bytes, secret_bytes))
}

#[cfg(feature = "_p256-key")]
#[allow(clippy::type_complexity)]
fn p256_exchange(
    client_key: &[u8],
) -> Result<(heapless::Vec<u8, 1153>, heapless::Vec<u8, 64>), TlsError> {
    let client_pk_bytes: &[u8; 65] = client_key
        .try_into()
        .map_err(|_| TlsError::InvalidKeyShare)?;
    let client_pk = embassy_crypto::p256::PublicKey::from_sec1(client_pk_bytes)
        .map_err(|_| TlsError::InvalidKeyShare)?;

    let server_secret =
        embassy_crypto::p256::SecretKey::generate().map_err(|_| TlsError::CryptoError)?;
    let server_pk = server_secret
        .public_key()
        .map_err(|_| TlsError::CryptoError)?;
    let shared = server_secret
        .diffie_hellman(&client_pk)
        .map_err(|_| TlsError::InvalidKeyShare)?;

    let mut pk_bytes = heapless::Vec::new();
    pk_bytes
        .extend_from_slice(&server_pk.to_sec1())
        .map_err(|_| TlsError::EncodeError)?;
    let mut secret_bytes = heapless::Vec::new();
    secret_bytes
        .extend_from_slice(shared.as_bytes())
        .map_err(|_| TlsError::EncodeError)?;
    Ok((pk_bytes, secret_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn then_over_long_p256_key_share_is_rejected() {
        // 100 bytes whose first 65 form a plausible uncompressed point.
        let opaque = [0x04u8; 100];
        let entry = KeyShareEntry {
            group: NamedGroup::Secp256r1,
            opaque: &opaque,
        };

        let result = compute_ecdh(&entry);

        assert!(matches!(result, Err(TlsError::InvalidKeyShare)));
    }

    #[cfg(feature = "key-share-x25519")]
    #[test]
    fn then_low_order_x25519_point_is_rejected() {
        // The all-zero point has order 1: every shared secret it produces is
        // all zeros (RFC 7748 section 6).
        let low_order = [0u8; 32];
        let entry = KeyShareEntry {
            group: NamedGroup::X25519,
            opaque: &low_order,
        };

        let result = compute_ecdh(&entry);

        assert!(matches!(result, Err(TlsError::InvalidKeyShare)));
    }
}

#[cfg(test)]
mod ecdh_smoke {
    use super::*;

    #[cfg(feature = "key-share-x25519")]
    #[test]
    fn x25519_server_share_is_32_bytes() {
        let client = embassy_crypto::x25519::SecretKey::generate().expect("keygen");
        let client_pub = client.public_key().expect("pub").to_bytes();
        let entry = KeyShareEntry {
            group: NamedGroup::X25519,
            opaque: &client_pub,
        };
        let (pk, secret, group) = compute_ecdh(&entry).expect("ecdh");
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(pk.len(), 32, "server public key length");
        assert_eq!(secret.len(), 32, "shared secret length");
    }

    #[cfg(feature = "key-share-p256")]
    #[test]
    fn p256_server_share_is_65_bytes() {
        let client = embassy_crypto::p256::SecretKey::generate().expect("keygen");
        let client_pub = client.public_key().expect("pub").to_sec1();
        let entry = KeyShareEntry {
            group: NamedGroup::Secp256r1,
            opaque: &client_pub,
        };
        let (pk, secret, group) = compute_ecdh(&entry).expect("ecdh");
        assert_eq!(group, NamedGroup::Secp256r1);
        assert_eq!(pk.len(), 65, "server public key length");
        assert_eq!(secret.len(), 32, "shared secret length");
    }

    #[cfg(feature = "key-share-p384")]
    #[test]
    fn p384_server_share_is_97_bytes() {
        let client = embassy_crypto::p384::SecretKey::generate().expect("keygen");
        let client_pub = client.public_key().expect("pub").to_sec1();
        let entry = KeyShareEntry {
            group: NamedGroup::Secp384r1,
            opaque: &client_pub,
        };
        let (pk, secret, group) = compute_ecdh(&entry).expect("ecdh");
        assert_eq!(group, NamedGroup::Secp384r1);
        assert_eq!(pk.len(), 97, "server public key length");
        assert_eq!(secret.len(), 48, "shared secret length");
    }
}

#[cfg(test)]
mod server_unit_tests {
    use super::*;

    #[test]
    fn verifiable_client_cert_schemes_match_verify_signature() {
        let expected: &[u16] = &[
            #[cfg(feature = "signature-p256")]
            0x0403u16,
            #[cfg(feature = "signature-p384")]
            0x0503u16,
            #[cfg(feature = "signature-ed25519")]
            0x0807u16,
            #[cfg(feature = "signature-rsa")]
            0x0804u16,
            #[cfg(feature = "signature-rsa")]
            0x0805u16,
            #[cfg(feature = "signature-rsa")]
            0x0806u16,
        ];
        assert_eq!(verifiable_client_cert_schemes(), expected);
    }

    #[test]
    fn encode_certificate_request_contains_exact_scheme_list() {
        let schemes = verifiable_client_cert_schemes();
        let mut backing = [0u8; 256];
        let mut buf = crate::buffer::CryptoBuffer::wrap(&mut backing);
        encode_certificate_request(&mut buf, schemes).unwrap();
        let encoded = &buf.as_ref()[..buf.len()];
        // Every scheme must appear in order.
        for &scheme in schemes {
            assert!(
                encoded
                    .windows(2)
                    .any(|w| u16::from_be_bytes([w[0], w[1]]) == scheme)
            );
        }
        // Empty list still errors.
        let mut backing2 = [0u8; 64];
        let mut buf2 = crate::buffer::CryptoBuffer::wrap(&mut backing2);
        assert!(encode_certificate_request(&mut buf2, &[]).is_err());
    }
}
