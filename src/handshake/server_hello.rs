cfg_select! {
    feature = "x25519" => { use embassy_crypto::x25519::{PublicKey, SecretKey}; }
    feature = "key-share-p384" => { use embassy_crypto::p384::{PublicKey, SecretKey}; }
    _ => { use embassy_crypto::p256::{PublicKey, SecretKey}; }
}
use heapless::Vec;
#[cfg(feature = "mlkem")]
use embassy_crypto::ml_kem::{Ciphertext, DecapsulationKey};

use crate::cipher_suites::CipherSuite;
use crate::extensions::extension_data::key_share::KeyShareEntry;
use crate::extensions::extension_data::supported_groups::NamedGroup;
use crate::extensions::messages::ServerHelloExtension;
use crate::parse_buffer::ParseBuffer;
use crate::{TlsError, unused};

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ServerHello<'a> {
    extensions: Vec<ServerHelloExtension<'a>, 4>,
}

impl<'a> ServerHello<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<ServerHello<'a>, TlsError> {
        let _version = buf.read_u16().map_err(|_| TlsError::InvalidHandshake)?;

        let mut random = [0; 32];
        buf.fill(&mut random)?;

        let session_id_length = buf
            .read_u8()
            .map_err(|_| TlsError::InvalidSessionIdLength)?;

        let session_id = buf
            .slice(session_id_length as usize)
            .map_err(|_| TlsError::InvalidSessionIdLength)?;

        let cipher_suite = CipherSuite::parse(buf).map_err(|_| TlsError::InvalidCipherSuite)?;

        // skip compression method, it's 0.
        buf.read_u8()?;

        let extensions = ServerHelloExtension::parse_vector(buf)?;

        debug!("server cipher_suite {:?}", cipher_suite);
        debug!("server extensions {:?}", extensions);

        unused(session_id);
        Ok(Self { extensions })
    }

    pub fn key_share(&self) -> Option<&KeyShareEntry<'_>> {
        self.extensions.iter().find_map(|e| {
            if let ServerHelloExtension::KeyShare(entry) = e {
                Some(&entry.0)
            } else {
                None
            }
        })
    }

    /// The index of the pre-shared key identity the server selected, or `None` when it selected
    /// none. A selected pre-shared key authenticates the server in place of a certificate.
    pub fn selected_psk_identity(&self) -> Option<u16> {
        self.extensions.iter().find_map(|e| {
            if let ServerHelloExtension::PreSharedKey(psk) = e {
                Some(psk.selected_identity)
            } else {
                None
            }
        })
    }

    /// The ECDH shared secret between our ephemeral key and the server's key share.
    pub fn calculate_shared_secret(
        &self,
        secret: &SecretKey,
        #[cfg(feature = "mlkem")] kem: &DecapsulationKey,
    ) -> Option<Vec<u8, 64>> {
        let server_key_share = self.key_share()?;
        match server_key_share.group {
            #[cfg(not(any(feature = "x25519", feature = "key-share-p384")))]
            NamedGroup::Secp256r1 => {
                let server_public_key =
                    PublicKey::from_sec1(server_key_share.opaque.try_into().ok()?).ok()?;
                let shared = secret.diffie_hellman(&server_public_key).ok()?;
                Vec::from_slice(shared.as_bytes()).ok()
            }
            #[cfg(feature = "key-share-p384")]
            NamedGroup::Secp384r1 => {
                let server_public_key =
                    PublicKey::from_sec1(server_key_share.opaque.try_into().ok()?).ok()?;
                let shared = secret.diffie_hellman(&server_public_key).ok()?;
                Vec::from_slice(shared.as_bytes()).ok()
            }
            #[cfg(all(not(feature = "x25519"), feature = "mlkem"))]
            NamedGroup::SecP256r1MLKEM768 => {
                let server_public_key_bytes: &[u8; 65] =
                    server_key_share.opaque.get(..65)?.try_into().ok()?;
                let server_public_key = PublicKey::from_sec1(server_public_key_bytes).ok()?;
                let pubkey_secret = secret.diffie_hellman(&server_public_key).ok()?;
                let ciphertext = Ciphertext::from_bytes(
                    server_key_share.opaque.get(65..)?.try_into().ok()?,
                );
                let decap_secret = kem.decapsulate(&ciphertext).ok()?;
                let mut hybrid = Vec::new();
                hybrid.extend_from_slice(pubkey_secret.as_bytes()).ok()?; // 32 bytes X coordinate
                hybrid.extend_from_slice(decap_secret.as_bytes()).ok()?;
                Some(hybrid)
            }
            #[cfg(feature = "x25519")]
            NamedGroup::X25519 => {
                let server_public_key =
                    PublicKey::from_bytes(server_key_share.opaque.try_into().ok()?);
                let shared = secret.diffie_hellman(&server_public_key).ok()?;
                Vec::from_slice(shared.as_bytes()).ok()
            }
            #[cfg(all(feature = "x25519", feature = "mlkem"))]
            NamedGroup::X25519MLKEM768 => {
                let server_public_key_bytes: &[u8; 32] =
                    server_key_share.opaque.get(1088..)?.try_into().ok()?;
                let server_public_key = PublicKey::from_bytes(server_public_key_bytes);
                let pubkey_secret = secret.diffie_hellman(&server_public_key).ok()?;
                let ciphertext = Ciphertext::from_bytes(
                    server_key_share.opaque.get(..1088)?.try_into().ok()?,
                );
                let decap_secret = kem.decapsulate(&ciphertext).ok()?;
                let mut hybrid = Vec::new();
                hybrid.extend_from_slice(decap_secret.as_bytes()).ok()?;
                hybrid.extend_from_slice(pubkey_secret.as_bytes()).ok()?;
                Some(hybrid)
            }
            g => {
                warn!("Unknown group: {:?}", g);
                None
            }
        }
    }
}

#[cfg(all(test, feature = "mlkem"))]
mod tests {
    use super::*;
    use crate::extensions::extension_data::key_share::KeyShareServerHello;
    use embassy_crypto::ml_kem::DecapsulationKey;

    /// A key share that is too short for the group, or whose classical half has the
    /// wrong length, is refused rather than panicking on the slice.
    #[test]
    fn invalid_mlkem_key_share_length_returns_none() {
        let secret = SecretKey::generate().unwrap();
        let kem = DecapsulationKey::from_seed(&[7u8; 64]).unwrap();
        #[cfg(feature = "x25519")]
        let group = NamedGroup::X25519MLKEM768;
        #[cfg(not(feature = "x25519"))]
        let group = NamedGroup::SecP256r1MLKEM768;

        let buf = [0u8; 1200];
        for len in [0, 64, 1087, 1119, 1121, 1152, 1154] {
            let mut extensions = Vec::new();
            let entry = KeyShareEntry {
                group,
                opaque: &buf[..len],
            };
            extensions
                .push(ServerHelloExtension::KeyShare(KeyShareServerHello(entry)))
                .unwrap();
            assert!(
                ServerHello { extensions }
                    .calculate_shared_secret(&secret, &kem)
                    .is_none(),
                "key share of {len} bytes must be refused"
            );
        }
    }
}
