#[cfg(feature = "_ml-kem-768-key")]
use embassy_crypto::ml_kem::{self, Ciphertext, DecapsulationKey};
#[cfg(feature = "_p256-key")]
use embassy_crypto::p256;
#[cfg(feature = "key-share-p384")]
use embassy_crypto::p384;
#[cfg(feature = "_x25519-key")]
use embassy_crypto::x25519;

use crate::extensions::extension_data::supported_groups::NamedGroup;

/// The groups the client offers, in order of preference.
pub(crate) const GROUPS: &[NamedGroup] = &[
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

const _: () = core::assert!(
    !GROUPS.is_empty(),
    "enable at least one key exchange group, such as `key-share-p256`"
);

/// The client's ephemeral keys, one for each component of the offered [`GROUPS`].
///
/// A hybrid group and its components can share a key (draft-ietf-tls-hybrid-design, section 3.2).
pub(crate) struct KeyExchange {
    #[cfg(feature = "_ml-kem-768-key")]
    pub(crate) ml_kem: DecapsulationKey,
    #[cfg(feature = "_x25519-key")]
    pub(crate) x25519: x25519::SecretKey,
    #[cfg(feature = "_p256-key")]
    pub(crate) p256: p256::SecretKey,
    #[cfg(feature = "key-share-p384")]
    pub(crate) p384: p384::SecretKey,
}

impl KeyExchange {
    pub fn generate() -> Result<Self, embassy_crypto::Error> {
        Ok(Self {
            #[cfg(feature = "_ml-kem-768-key")]
            ml_kem: DecapsulationKey::generate()?,
            #[cfg(feature = "_x25519-key")]
            x25519: x25519::SecretKey::generate()?,
            #[cfg(feature = "_p256-key")]
            p256: p256::SecretKey::generate()?,
            #[cfg(feature = "key-share-p384")]
            p384: p384::SecretKey::generate()?,
        })
    }

    #[cfg(feature = "_ml-kem-768-key")]
    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Option<ml_kem::SharedSecret> {
        let ciphertext = Ciphertext::from_bytes(ciphertext.try_into().ok()?);
        self.ml_kem.decapsulate(&ciphertext).ok()
    }

    #[cfg(feature = "_x25519-key")]
    pub(crate) fn x25519(&self, public_key: &[u8]) -> Option<x25519::SharedSecret> {
        let public_key = x25519::PublicKey::from_bytes(public_key.try_into().ok()?);
        self.x25519.diffie_hellman(&public_key).ok()
    }

    #[cfg(feature = "_p256-key")]
    pub(crate) fn p256(&self, public_key: &[u8]) -> Option<p256::SharedSecret> {
        let public_key = public_key.try_into().ok()?;
        let public_key = p256::PublicKey::from_sec1(public_key).ok()?;
        self.p256.diffie_hellman(&public_key).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::CryptoBuffer;
    use crate::config::{Aes128GcmSha256, TlsConfig};
    use crate::extensions::ExtensionType;
    use crate::extensions::extension_data::key_share::{KeyShareEntry, KeyShareServerHello};
    use crate::extensions::messages::ServerHelloExtension;
    use crate::handshake::client_hello::ClientHello;
    use crate::handshake::client_hello::tests::extensions;
    use crate::handshake::server_hello::ServerHello;
    use crate::parse_buffer::ParseBuffer;
    use embassy_crypto::ml_kem::{Ciphertext, EncapsulationKey};
    use embassy_crypto::{p256, p384, x25519};

    /// A server's key share and the secret it shares with the client.
    struct ServerShare {
        group: NamedGroup,
        opaque: std::vec::Vec<u8>,
        secret: std::vec::Vec<u8>,
    }

    /// The server's answer to each share in the encoded `hello`, in the client's order.
    fn server_shares(hello: &ClientHello<'_, Aes128GcmSha256>) -> std::vec::Vec<ServerShare> {
        let extensions = extensions(hello);
        let (_, key_share) = extensions
            .iter()
            .find(|(extension, _)| *extension == ExtensionType::KeyShare as u16)
            .unwrap();
        let mut key_share = ParseBuffer::new(key_share);
        let len = key_share.read_u16().unwrap();
        let shares = key_share.read_list::<_, 5>(len.into(), KeyShareEntry::parse);
        shares.unwrap().iter().map(answer).collect()
    }

    fn answer(client: &KeyShareEntry) -> ServerShare {
        let (opaque, secret) = match client.group {
            NamedGroup::X25519MLKEM768 => {
                let (ek, public_key) = client.opaque.split_at(EncapsulationKey::KEY_SIZE);
                let (ciphertext, kem_secret) = encapsulate(ek);
                let (share, ecdh_secret) = x25519(public_key);
                (
                    [ciphertext, share].concat(),
                    [kem_secret, ecdh_secret].concat(),
                )
            }
            NamedGroup::SecP256r1MLKEM768 => {
                let (public_key, ek) = client.opaque.split_at(p256::SEC1_SIZE);
                let (ciphertext, kem_secret) = encapsulate(ek);
                let (share, ecdh_secret) = p256(public_key);
                (
                    [share, ciphertext].concat(),
                    [ecdh_secret, kem_secret].concat(),
                )
            }
            NamedGroup::X25519 => x25519(client.opaque),
            NamedGroup::Secp256r1 => p256(client.opaque),
            NamedGroup::Secp384r1 => {
                let key = p384::SecretKey::generate().unwrap();
                let peer = p384::PublicKey::from_sec1(client.opaque.try_into().unwrap()).unwrap();
                let secret = key.diffie_hellman(&peer).unwrap();
                let share = key.public_key().unwrap().to_sec1();
                (share.to_vec(), secret.as_bytes().to_vec())
            }
            group => panic!("no feature offers {group:?}"),
        };
        ServerShare {
            group: client.group,
            opaque,
            secret,
        }
    }

    fn encapsulate(ek: &[u8]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        let ek = EncapsulationKey::from_bytes(ek.try_into().unwrap());
        let (ciphertext, secret) = ek.encapsulate().unwrap();
        (ciphertext.as_bytes().to_vec(), secret.as_bytes().to_vec())
    }

    fn x25519(peer: &[u8]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        let key = x25519::SecretKey::generate().unwrap();
        let peer = x25519::PublicKey::from_bytes(peer.try_into().unwrap());
        let secret = key.diffie_hellman(&peer).unwrap();
        let share = key.public_key().unwrap();
        (share.as_bytes().to_vec(), secret.as_bytes().to_vec())
    }

    fn p256(peer: &[u8]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        let key = p256::SecretKey::generate().unwrap();
        let peer = p256::PublicKey::from_sec1(peer.try_into().unwrap()).unwrap();
        let secret = key.diffie_hellman(&peer).unwrap();
        let share = key.public_key().unwrap().to_sec1();
        (share.to_vec(), secret.as_bytes().to_vec())
    }

    /// The secret the client calculates from a `ServerHello` with the key share `opaque`.
    fn client_secret(
        client: &KeyExchange,
        group: NamedGroup,
        opaque: &[u8],
    ) -> Option<heapless::Vec<u8, 64>> {
        let mut bytes = [0; 2048];
        let mut buf = CryptoBuffer::wrap(&mut bytes);
        // The version, random, empty session ID, cipher suite and compression method.
        buf.extend_from_slice(&[0x03, 0x03]).unwrap();
        buf.extend_from_slice(&[0; 32]).unwrap();
        buf.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]).unwrap();
        let share = KeyShareServerHello(KeyShareEntry { group, opaque });
        buf.with_u16_length(|buf| ServerHelloExtension::KeyShare(share).encode(buf))
            .unwrap();
        let hello = ServerHello::parse(&mut ParseBuffer::new(buf.as_slice())).unwrap();
        hello.calculate_shared_secret(client)
    }

    #[test]
    fn the_client_and_the_server_agree_on_the_secret_of_each_group() {
        let config = TlsConfig::new();
        let key_exchange = KeyExchange::generate().unwrap();
        let hello = ClientHello::new(&config, &key_exchange).unwrap();
        for server in server_shares(&hello) {
            let secret = client_secret(&key_exchange, server.group, &server.opaque).unwrap();
            assert_eq!(secret.as_slice(), server.secret, "{:?}", server.group);
        }
    }

    #[test]
    fn a_share_of_the_wrong_length_is_refused() {
        let config = TlsConfig::new();
        let key_exchange = KeyExchange::generate().unwrap();
        let hello = ClientHello::new(&config, &key_exchange).unwrap();
        for server in server_shares(&hello) {
            let mut bytes = server.opaque;
            let valid = bytes.len();
            bytes.push(0);
            for len in [0, 31, 64, Ciphertext::CIPHERTEXT_SIZE, valid - 1, valid + 1] {
                let Some(opaque) = bytes.get(..len) else {
                    continue;
                };
                let secret = client_secret(&key_exchange, server.group, opaque);
                assert!(secret.is_none(), "{:?} with {len} bytes", server.group);
            }
        }
    }
}
