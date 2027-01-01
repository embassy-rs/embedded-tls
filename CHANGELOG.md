# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

- Added `TlsConfig::with_signature_schemes`. Choose signature schemes the client offers without enabling the signature-rsa feature
- Added `TlsConnection::export_keying_material` behind the `exporter` feature, the TLS 1.3 exporter (RFC 8446 section 7.5), asynch only, for protocols that derive keys from the session such as NTS (RFC 8915).
- Update rsa dependency to 0.10.0
- Fix the client accepting a server `Finished` without server authentication (#215). The client now requires a verified `Certificate` and `CertificateVerify`, in that order, or a pre-shared key it offered.
- A `write` or `flush` that is cancelled or fails part way through a TLS record is completed by the next `write` or `flush`.
- A blocking `read` that fails part way through a record is completed by the next `read`.
- A record that a `write` fills is sent by the next `write` or `flush`. A caller that flushes after its writes is unaffected.
- A `flush` that is cancelled or fails during the transport flush is completed by the next `flush` or `write`, as `FlushPolicy::Strict` requires.
- Fix a record-stream desync when an async record read is cancelled and resumed (e.g. under a read/write `select`): persist the partial record header on the reader, and read only the still-missing body bytes in `advance` instead of a fixed `amount`.
- All crypto (except RSA) and RNG is now done through `embassy-crypto`. You must add dependencies providing implementations yourself. See the [`embassy-crypto` README](https://docs.embassy.dev/embassy-crypto) for details.
- Removed the `CryptoProvider` trait and `UnsecureProvider`. `TlsContext::new` now takes the config and the certificate verifier. The client certificate and key are set with `TlsContext::with_client_cert`. The cipher suite is selected by the `TlsConnection` generic param.
- Added `PrivateKey` for client certificate authentication.
- Renamed the `p384`, `ed25519` and `rsa` features to `signature-p384`, `signature-ed25519` and `signature-rsa`, and added `signature-p256`.
- The `webpki` verifier now uses rustls-webpki 0.103 and checks signatures through `embassy-crypto`. It verifies RSA chains with the `signature-rsa` feature, without `std`, and uses the intermediates the server sends.
- Removed the `alloc` feature. The signature features no longer turn on `rustpki`, as `p384`, `ed25519` and `rsa` did. The `webpki` and `rustpki` features each need at least one of `signature-p256`, `signature-p384`, `signature-ed25519` and `signature-rsa`.
- `signature-p256` is a default feature, and the client offers only the signature schemes of the enabled signature features. `TlsConfig::new` offers the RSA schemes with `signature-rsa`, and `TlsConfig::enable_rsa_signatures` is removed.
- A build with no signature feature can only use a pre-shared key. `open` without one fails with the new `TlsError::MissingPsk`.
- An RSA `CertificateVerify` from the server must use RSASSA-PSS. RFC 9846 section 4.3.3 defines the `rsa_pkcs1` schemes for signatures in certificates only.
- Certificates signed with P-256 and SHA-384, or P-384 and SHA-256, no longer verify. TLS 1.3 has no scheme for these pairs.
- The `webpki` verifier refuses the server's certificate when no server name is set, with the new `TlsError::MissingServerName`.
- A server name that is an IP address is not sent as SNI. The `webpki` verifier checks it against the certificate's IP addresses.
- `webpki`'s `set_hostname_verification` refuses unparseable host names.
- The `webpki` verifier keeps only the server's own certificate after verifying the chain, so `CERT_SIZE` needs to hold that certificate, not the whole chain.
- The `rustpki` verifier accepts only a server certificate the trusted root signed directly, and ignores the rest of the chain. A chain through an intermediate needs the `webpki` verifier, which takes the same generics and constructor.
- The `rustpki` verifier returns `TlsError::DecodeError` for a `CertificateVerify` that claims `rsa_pss_rsae_sha256` for a non-RSA key, rather than panicking.
- `TlsClock::now()` returning `None` means the device does not know the time. Both verifiers then skip the certificate dates, and the `webpki` verifier logs a warning.
- Renamed `NoClock` to `InsecureIgnoreDates`. `NoClock` remains as a deprecated alias.
- Renamed `NoVerify` to `InsecureNoVerify`. `NoVerify` remains as a deprecated alias.
- Added a feature for each key exchange group: `key-share-x25519-mlkem768`, `key-share-p256-mlkem768`, `key-share-x25519`, `key-share-p256` and `key-share-p384`. They can be combined, and the client needs at least one. `key-share-p256` is a default feature: enable a group if `default-features` is off.
- `TlsConfig::with_psk` borrows the identity list for the lifetime of the config, and no longer panics with more than 4 identities.
- A write buffer too small for a handshake message fails with `TlsError::InsufficientSpace`, not `TlsError::EncodeError` or `TlsError::InvalidApplicationData`.
- Removed the `tokio` feature. You can enable the `tokio-1` feature on `embedded-io-adapters` if needed.

## 0.19.0 - 2026-06-01

- Added post-quantum hybrid named groups.
- Add missing implementation to support Client Certificate Authorization (#135)
- Changed edition from 2021 to 2024.
- Add ALPN extension support.
- Move certificate resolution from TlsConfig into CryptoProvider
- Upgrade defmt, embedded-io
- Support RSA signatures
- Add brainpool and ml-dsa signature algorithms
- Add CompressCertificate extension
- Add server chain validation with rust native pki using RustCrypto (rustpki feature)
- Added EcdsaSecp384r1Sha384 and ability to exdend signature schemes
- Introduce a configurable FlushPolicy to control when the TLS layer flushes its underlying transport.

## 0.17.0 - 2024-01-06

- Update to stable rust

## 0.16.3 - 2023-11-04

- Don't block when reading into an empty buffer

## 0.16.2 - 2023-11-02

- Re-add `impl_trait_projections` to support older nightly rustc versions

## 0.16.1 - 2023-10-30

- Corrected recommended read buffer size (16640 bytes instead of 16384)
- Use unwrap macro where possible
- Update to embedded-io 0.6
- Update dependencies

## 0.15.0 - 2023-08-26

- Updated p256 dependency from 0.11 to 0.13.2 (#124)
- Fix reading buffered data in multiple steps (#121, #122)
- Fix error in NewSessionTicket message handling (#120)

## 0.14.1 - 2023-04-29

- Correctly handle transcript of coalesced records, attempt 2.

## 0.14.0 - 2023-04-29

- Refactoring and improving API.
- Support splitting read and write of a connection.
- Properly flush write buffer after handshake.
- Implement BufRead traits for connections.
- Better handling of protocol violations and unsupported features.
- Correctly handle transcript of coalesced records.
