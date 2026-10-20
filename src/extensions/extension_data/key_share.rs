use heapless::Vec;

use crate::buffer::CryptoBuffer;
use crate::extensions::extension_data::supported_groups::NamedGroup;
use crate::key_exchange::GROUPS;

use crate::TlsError;
use crate::parse_buffer::{ParseBuffer, ParseError};

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct KeyShareServerHello<'a>(pub KeyShareEntry<'a>);

impl<'a> KeyShareServerHello<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        Ok(KeyShareServerHello(KeyShareEntry::parse(buf)?))
    }

    pub fn encode(&self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        self.0.encode(buf)
    }
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct KeyShareClientHello<'a, const N: usize> {
    pub client_shares: Vec<ClientKeyShare<'a>, N>,
}

impl<'a, const N: usize> KeyShareClientHello<'a, N> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        let len = buf.read_u16()? as usize;
        let mut data = buf.slice(len)?;
        let mut client_shares = Vec::new();
        while !data.is_empty() {
            let group_raw = data.read_u16()?;
            let opaque_len = data.read_u16()? as usize;
            let opaque = data.slice(opaque_len)?;
            if let Some(group) = NamedGroup::of(group_raw) {
                // Drop shares this build cannot compute *before* insertion,
                // so a later usable share is never crowded out of the
                // bounded list (and never silently dropped once usable).
                #[cfg(feature = "server")]
                if !crate::server::can_compute(group) {
                    continue;
                }
                client_shares
                    .push(ClientKeyShare {
                        group,
                        opaque: [opaque.as_slice(), &[]],
                    })
                    .map_err(|_| ParseError::InsufficientSpace)?;
            }
        }
        Ok(KeyShareClientHello { client_shares })
    }

    pub fn encode(&self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.with_u16_length(|buf| {
            for client_share in &self.client_shares {
                client_share.encode(buf)?;
            }
            Ok(())
        })
    }
}

/// A `KeyShareEntry` whose `key_exchange` field is the concatenation of two slices, so that the two
/// keys of a hybrid group need no buffer. The second slice is empty for the other groups.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ClientKeyShare<'a> {
    pub(crate) group: NamedGroup,
    pub(crate) opaque: [&'a [u8]; 2],
}

impl ClientKeyShare<'_> {
    pub fn encode(&self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        self.group.encode(buf)?;

        let [first, second] = self.opaque;
        buf.with_u16_length(|buf| {
            buf.extend_from_slice(first)?;
            buf.extend_from_slice(second)
        })
    }
}

/// How many key shares a `ClientHello` can carry.
///
/// A client offers one share for each enabled key exchange group, so a
/// client-only build pays for exactly those.
///
/// A server has to parse whatever the peer sent rather than what it would have
/// chosen itself, so it also has room for the minimum a real client may offer,
/// and stopping early would mean missing a usable share sitting behind groups
/// the server cannot compute, costing an avoidable `HelloRetryRequest` round
/// trip.
#[cfg(not(feature = "server"))]
pub(crate) const MAX_CLIENT_KEY_SHARES: usize = GROUPS.len();
/// See [`MAX_CLIENT_KEY_SHARES`].
#[cfg(feature = "server")]
pub(crate) const MAX_CLIENT_KEY_SHARES: usize = if GROUPS.len() > 4 { GROUPS.len() } else { 4 };

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct KeyShareEntry<'a> {
    pub(crate) group: NamedGroup,
    pub(crate) opaque: &'a [u8],
}

impl<'a> KeyShareEntry<'a> {
    pub fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        let group = NamedGroup::parse(buf)?;

        let opaque_len = buf.read_u16()?;
        let opaque = buf.slice(opaque_len as usize)?;

        Ok(Self {
            group,
            opaque: opaque.as_slice(),
        })
    }

    pub fn encode(&self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        self.group.encode(buf)?;

        buf.with_u16_length(|buf| buf.extend_from_slice(self.opaque))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Once;

    static INIT: Once = Once::new();

    fn setup() {
        INIT.call_once(|| {
            env_logger::init();
        });
    }

    #[test]
    fn test_parse_empty() {
        setup();
        let buffer = [
            0x00, 0x17, // Secp256r1
            0x00, 0x00, // key_exchange length = 0 bytes
        ];
        let result = KeyShareEntry::parse(&mut ParseBuffer::new(&buffer)).unwrap();

        assert_eq!(NamedGroup::Secp256r1, result.group);
        assert_eq!(0, result.opaque.len());
    }

    #[test]
    fn test_parse() {
        setup();
        let buffer = [
            0x00, 0x17, // Secp256r1
            0x00, 0x02, // key_exchange length = 2 bytes
            0xAA, 0xBB,
        ];
        let result = KeyShareEntry::parse(&mut ParseBuffer::new(&buffer)).unwrap();

        assert_eq!(NamedGroup::Secp256r1, result.group);
        assert_eq!(2, result.opaque.len());
        assert_eq!([0xAA, 0xBB], result.opaque);
    }
}

#[cfg(test)]
mod fragmented_key_share_tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    #[cfg(all(feature = "server", feature = "key-share-x25519"))]
    fn then_a_trailing_usable_share_survives_bounded_insertion() {
        const EXPECTED: usize = 1;
        let groups = [
            NamedGroup::Secp521r1,
            NamedGroup::X448,
            NamedGroup::Ffdhe2048,
            NamedGroup::SecP384r1MLKEM1024,
            NamedGroup::X25519,
        ];
        let mut list = Vec::new();
        for group in groups {
            list.extend_from_slice(&group.as_u16().to_be_bytes());
            list.extend_from_slice(&4u16.to_be_bytes());
            list.extend_from_slice(&[0xAA; 4]);
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&(list.len() as u16).to_be_bytes());
        buf.extend_from_slice(&list);

        let mut parse_buf = ParseBuffer::new(&buf);
        let parsed = KeyShareClientHello::<4>::parse(&mut parse_buf).expect("parses");

        assert_eq!(parsed.client_shares.len(), EXPECTED);
        assert_eq!(parsed.client_shares[0].group, NamedGroup::X25519);
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    /// A client-only build must not pay for the server's parsing headroom.
    #[test]
    #[cfg(not(feature = "server"))]
    fn then_a_client_only_build_holds_its_key_shares() {
        assert_eq!(MAX_CLIENT_KEY_SHARES, GROUPS.len());
    }

    /// A server must parse what the peer sent, not what it would have chosen.
    #[test]
    #[cfg(feature = "server")]
    fn then_a_server_build_holds_four_key_shares() {
        const MINIMUM: usize = 4;
        assert!(MAX_CLIENT_KEY_SHARES >= MINIMUM);
        assert!(MAX_CLIENT_KEY_SHARES >= GROUPS.len());
    }
}
