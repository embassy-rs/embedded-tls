//! Shared test setup: links the software `embassy-crypto` drivers and the operating system
//! random number generator driver.
#![allow(dead_code)]

// A crate that is never named is not linked, so the drivers must be pulled in explicitly.
use embassy_crypto_rand as _;
use embassy_crypto_rustcrypto as _;

/// The bytes a TLS 1.3 record adds to its data with AES-128-GCM: the 5-byte header, the 1-byte
/// inner content type and the 16-byte tag. The flush sweep fails if this is wrong.
pub const RECORD_OVERHEAD: usize = 22;

/// The bytes that a key share adds to the ClientHello when its feature is enabled: the share and
/// its 4-byte entry header.
const fn key_share_len(enabled: bool, share: usize) -> usize {
    if enabled { share + 4 } else { 0 }
}

/// A write buffer that holds the ClientHello of the enabled key shares, and is smaller than the
/// data a test writes, so a write fills a record.
pub const SMALL_WRITE_BUFFER: usize = 512
    + key_share_len(cfg!(feature = "key-share-x25519-mlkem768"), 1216)
    + key_share_len(cfg!(feature = "key-share-p256-mlkem768"), 1249)
    + key_share_len(cfg!(feature = "key-share-x25519"), 32)
    + key_share_len(cfg!(feature = "key-share-p256"), 65)
    + key_share_len(cfg!(feature = "key-share-p384"), 97);
