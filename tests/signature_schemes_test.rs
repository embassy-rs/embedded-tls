use embedded_io_adapters::tokio_1::FromTokio;
use embedded_tls::*;
use std::net::SocketAddr;

mod common;
mod tlsserver;

fn rsa_server() -> SocketAddr {
    use tlsserver::*;

    let listener = mio::net::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
        let config = rustls::ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(
                load_certs(&data.join("rsa-server-cert.pem")),
                load_private_key(&data.join("rsa-server-key.pem")),
            )
            .unwrap();
        run_with_config(listener, config);
    });
    addr
}

async fn open(config: &TlsConfig<'_>) -> Result<(), TlsError> {
    let stream = tokio::net::TcpStream::connect(rsa_server()).await.unwrap();
    let mut read_record_buffer = [0; 16640];
    let mut write_record_buffer = [0; 16640];
    let mut tls = TlsConnection::<_, Aes128GcmSha256>::new(
        FromTokio::new(stream),
        &mut read_record_buffer,
        &mut write_record_buffer,
    );
    tls.open(TlsContext::new(config, InsecureNoVerify)).await
}

#[tokio::test]
async fn rsa_offered_by_the_caller_opens_an_rsa_server_with_any_features() {
    let config = TlsConfig::new()
        .with_server_name("localhost")
        .with_signature_schemes(&[SignatureScheme::RsaPssRsaeSha256]);
    open(&config).await.unwrap();
}

#[tokio::test]
#[cfg(all(feature = "signature-p256", not(feature = "signature-rsa")))]
async fn without_rsa_offered_an_rsa_server_refuses() {
    let config = TlsConfig::new().with_server_name("localhost");
    assert!(open(&config).await.is_err());
}
