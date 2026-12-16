use heapless::Vec;

use crate::cipher_suites::CipherSuite;
use crate::extensions::extension_data::key_share::KeyShareEntry;
use crate::extensions::extension_data::supported_groups::NamedGroup;
use crate::extensions::messages::ServerHelloExtension;
use crate::key_exchange::KeyExchange;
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

    /// The secret shared with the server, or `None` when the client did not offer the group of the
    /// server's key share or the share is missing or malformed.
    pub fn calculate_shared_secret(&self, key_exchange: &KeyExchange) -> Option<Vec<u8, 64>> {
        let share = self.key_share()?;
        let mut secret = Vec::new();
        match share.group {
            #[cfg(feature = "key-share-x25519-mlkem768")]
            NamedGroup::X25519MLKEM768 => {
                let (ciphertext, public_key) = share
                    .opaque
                    .split_at_checked(embassy_crypto::ml_kem::Ciphertext::CIPHERTEXT_SIZE)?;
                let ml_kem = key_exchange.decapsulate(ciphertext)?;
                let x25519 = key_exchange.x25519(public_key)?;
                secret.extend_from_slice(ml_kem.as_bytes()).ok()?;
                secret.extend_from_slice(x25519.as_bytes()).ok()?;
            }
            #[cfg(feature = "key-share-p256-mlkem768")]
            NamedGroup::SecP256r1MLKEM768 => {
                let (public_key, ciphertext) = share
                    .opaque
                    .split_at_checked(embassy_crypto::p256::SEC1_SIZE)?;
                let p256 = key_exchange.p256(public_key)?;
                let ml_kem = key_exchange.decapsulate(ciphertext)?;
                secret.extend_from_slice(p256.as_bytes()).ok()?;
                secret.extend_from_slice(ml_kem.as_bytes()).ok()?;
            }
            #[cfg(feature = "key-share-x25519")]
            NamedGroup::X25519 => {
                let x25519 = key_exchange.x25519(share.opaque)?;
                secret.extend_from_slice(x25519.as_bytes()).ok()?;
            }
            #[cfg(feature = "key-share-p256")]
            NamedGroup::Secp256r1 => {
                let p256 = key_exchange.p256(share.opaque)?;
                secret.extend_from_slice(p256.as_bytes()).ok()?;
            }
            #[cfg(feature = "key-share-p384")]
            NamedGroup::Secp384r1 => {
                let public_key = share.opaque.try_into().ok()?;
                let public_key = embassy_crypto::p384::PublicKey::from_sec1(public_key).ok()?;
                let p384 = key_exchange.p384.diffie_hellman(&public_key).ok()?;
                secret.extend_from_slice(p384.as_bytes()).ok()?;
            }
            group => {
                warn!(
                    "The server selected a group that was not offered: {:?}",
                    group
                );
                return None;
            }
        }
        Some(secret)
    }
}
