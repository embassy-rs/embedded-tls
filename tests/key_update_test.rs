use embedded_io_adapters::tokio_1::FromTokio;
use embedded_io_async::{ErrorType, Read, Write};
use embedded_tls::*;
use openssl::ssl;
use std::ffi::{c_int, c_void};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::JoinHandle;
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

static INIT: Once = Once::new();
mod common;

// Not bound by `openssl-sys`.
unsafe extern "C" {
    fn SSL_key_update(ssl: *mut c_void, update_type: c_int) -> c_int;
}

const SSL_KEY_UPDATE_NOT_REQUESTED: c_int = 0;
const SSL_KEY_UPDATE_REQUESTED: c_int = 1;

/// An OpenSSL server that answers two messages, and sends a KeyUpdate of `update_type` before its
/// first answer.
fn setup(update_type: c_int) -> (SocketAddr, JoinHandle<()>) {
    INIT.call_once(|| {
        env_logger::init();
    });

    let mut builder =
        ssl::SslAcceptor::mozilla_intermediate_v5(ssl::SslMethod::tls_server()).unwrap();
    builder
        .set_private_key_file("tests/data/server-key.pem", ssl::SslFiletype::PEM)
        .unwrap();
    builder
        .set_certificate_chain_file("tests/data/server-cert.pem")
        .unwrap();
    builder
        .set_min_proto_version(Some(ssl::SslVersion::TLS1_3))
        .unwrap();
    let acceptor = builder.build();

    let listener = TcpListener::bind("127.0.0.1:0").expect("cannot listen on port");
    let addr = listener
        .local_addr()
        .expect("error retrieving socket address");

    let h = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut conn = acceptor.accept(stream).unwrap();
        let mut buf = [0; 64];

        let len = std::io::Read::read(&mut conn, &mut buf).unwrap();
        assert_eq!(b"ping", &buf[..len]);
        let ssl = conn.ssl() as *const ssl::SslRef as *mut c_void;
        assert_eq!(1, unsafe { SSL_key_update(ssl, update_type) });
        std::io::Write::write_all(&mut conn, b"pong").unwrap();

        let len = std::io::Read::read(&mut conn, &mut buf).unwrap();
        assert_eq!(b"ping2", &buf[..len]);
        std::io::Write::write_all(&mut conn, b"pong2").unwrap();
    });
    (addr, h)
}

/// Adds `written` to the bytes in `pending` and counts the TLS records they complete.
fn count_records(pending: &mut Vec<u8>, written: &[u8], records: &AtomicUsize) {
    pending.extend_from_slice(written);
    while pending.len() >= 5 {
        let len = 5 + u16::from_be_bytes([pending[3], pending[4]]) as usize;
        if pending.len() < len {
            break;
        }
        pending.drain(..len);
        records.fetch_add(1, Ordering::Relaxed);
    }
}

/// An async transport that counts the TLS records the client writes.
struct Counting<T> {
    inner: T,
    pending: Vec<u8>,
    records: &'static AtomicUsize,
}

impl<T: ErrorType> ErrorType for Counting<T> {
    type Error = T::Error;
}

impl<T: Read> Read for Counting<T> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.inner.read(buf).await
    }
}

impl<T: Write> Write for Counting<T> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let written = self.inner.write(buf).await?;
        count_records(&mut self.pending, &buf[..written], self.records);
        Ok(written)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.inner.flush().await
    }
}

/// A blocking transport that both halves of a split connection use, and that counts the TLS
/// records the client writes.
#[derive(Clone)]
struct SharedCounting {
    stream: Arc<std::net::TcpStream>,
    pending: Arc<Mutex<Vec<u8>>>,
    records: &'static AtomicUsize,
}

impl embedded_io::ErrorType for SharedCounting {
    type Error = std::io::Error;
}

impl embedded_io::Read for SharedCounting {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        std::io::Read::read(&mut self.stream.as_ref(), buf)
    }
}

impl embedded_io::Write for SharedCounting {
    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let written = std::io::Write::write(&mut self.stream.as_ref(), buf)?;
        count_records(
            &mut self.pending.lock().unwrap(),
            &buf[..written],
            self.records,
        );
        Ok(written)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        std::io::Write::flush(&mut self.stream.as_ref())
    }
}

/// Opens a connection to a server from `setup(update_type)`, exchanges both messages, and returns
/// the number of records the client wrote for its second message.
async fn exchange(update_type: c_int, records: &'static AtomicUsize) -> usize {
    let (addr, h) = setup(update_type);
    let stream = TcpStream::connect(addr)
        .await
        .expect("error connecting to server");
    let transport = Counting {
        inner: FromTokio::new(stream),
        pending: Vec::new(),
        records,
    };

    let mut read_record_buffer = [0; 16384];
    let mut write_record_buffer = [0; 16384];
    let config = TlsConfig::new().with_server_name("localhost");
    let mut tls: TlsConnection<_, Aes128GcmSha256> =
        TlsConnection::new(transport, &mut read_record_buffer, &mut write_record_buffer);
    tls.open(TlsContext::new(&config, InsecureNoVerify))
        .await
        .expect("error establishing TLS connection");

    let mut rx = [0; 8];
    tls.write_all(b"ping").await.unwrap();
    tls.flush().await.unwrap();
    let len = tls.read(&mut rx).await.unwrap();
    assert_eq!(b"pong", &rx[..len]);

    let before = records.load(Ordering::Relaxed);
    tls.write_all(b"ping2").await.unwrap();
    tls.flush().await.unwrap();
    let written = records.load(Ordering::Relaxed) - before;
    let len = tls.read(&mut rx).await.unwrap();
    assert_eq!(b"pong2", &rx[..len]);

    h.join().unwrap();
    written
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_update_from_the_server_moves_the_read_keys_on() {
    static RECORDS: AtomicUsize = AtomicUsize::new(0);
    let written = timeout(
        Duration::from_secs(120),
        exchange(SSL_KEY_UPDATE_NOT_REQUESTED, &RECORDS),
    )
    .await
    .unwrap();
    assert_eq!(1, written);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_requested_key_update_is_answered_before_the_next_application_data() {
    static RECORDS: AtomicUsize = AtomicUsize::new(0);
    let written = timeout(
        Duration::from_secs(120),
        exchange(SSL_KEY_UPDATE_REQUESTED, &RECORDS),
    )
    .await
    .unwrap();
    assert_eq!(2, written);
}

#[test]
fn a_key_update_requested_through_the_reader_is_answered_by_the_writer() {
    use embedded_io::{Read as _, Write as _};
    use embedded_tls::blocking::*;
    static RECORDS: AtomicUsize = AtomicUsize::new(0);

    let (addr, h) = setup(SSL_KEY_UPDATE_REQUESTED);
    let stream = std::net::TcpStream::connect(addr).expect("error connecting to server");
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    let transport = SharedCounting {
        stream: Arc::new(stream),
        pending: Arc::new(Mutex::new(Vec::new())),
        records: &RECORDS,
    };

    let mut read_record_buffer = [0; 16384];
    let mut write_record_buffer = [0; 16384];
    let config = TlsConfig::new().with_server_name("localhost");
    let mut tls: TlsConnection<_, Aes128GcmSha256> =
        TlsConnection::new(transport, &mut read_record_buffer, &mut write_record_buffer);
    tls.open(TlsContext::new(&config, InsecureNoVerify))
        .expect("error establishing TLS connection");
    let (mut reader, mut writer) = tls.split();

    let mut rx = [0; 8];
    writer.write_all(b"ping").unwrap();
    writer.flush().unwrap();
    let len = reader.read(&mut rx).unwrap();
    assert_eq!(b"pong", &rx[..len]);

    let before = RECORDS.load(Ordering::Relaxed);
    writer.write_all(b"ping2").unwrap();
    writer.flush().unwrap();
    assert_eq!(2, RECORDS.load(Ordering::Relaxed) - before);
    let len = reader.read(&mut rx).unwrap();
    assert_eq!(b"pong2", &rx[..len]);

    h.join().unwrap();
}
