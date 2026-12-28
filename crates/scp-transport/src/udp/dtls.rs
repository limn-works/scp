//! Shared DTLS stream implementation for UDP and CoAP adapters.
//!
//! Provides [`DtlsStream`] wrapping `openssl::ssl::SslStream<ConnectedUdpSocket>`
//! for DTLS-encrypted communication over UDP. Both client-side (adapter) and
//! server-side (listener) DTLS are supported.
//!
//! # Async Integration
//!
//! The OpenSSL DTLS implementation is blocking. Async integration uses
//! `tokio::task::spawn_blocking` for the DTLS handshake (which involves
//! multiple UDP round-trips). Send/recv also use `spawn_blocking` since
//! DTLS operations are fast and constrained devices do not require high
//! throughput (§10.16.3).
//!
//! See ADR-037 in `.docs/adrs/phase-2.md` for the transport binding design.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use openssl::ssl::{ShutdownState, Ssl, SslContext, SslStream};
use tokio::sync::Mutex;
use tracing::debug;

use crate::error::TransportError;

/// Read timeout for the blocking UDP socket during DTLS operations.
///
/// Prevents indefinite blocking on recv if the remote peer disappears.
/// Constrained devices have high-latency links, so 10 seconds is generous.
const DTLS_RECV_TIMEOUT: Duration = Duration::from_secs(10);

/// A connected UDP socket wrapper implementing [`Read`] and [`Write`].
///
/// OpenSSL's `SslStream` requires a type implementing `Read + Write`.
/// A "connected" `std::net::UdpSocket` (via `connect()`) supports `recv()`
/// and `send()` which map naturally to `Read::read` and `Write::write`.
#[derive(Debug)]
pub struct ConnectedUdpSocket {
    socket: UdpSocket,
}

impl ConnectedUdpSocket {
    /// Wraps a connected socket.
    #[must_use]
    pub const fn new(socket: UdpSocket) -> Self {
        Self { socket }
    }
}

impl Read for ConnectedUdpSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(buf)
    }
}

impl Write for ConnectedUdpSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.send(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How long [`RoutedDatagrams`] waits between sends that the shared socket refused
/// because its send buffer was full.
const SEND_RETRY_INTERVAL: Duration = Duration::from_millis(1);

/// How long [`RoutedDatagrams`] retries a send the shared socket keeps refusing before
/// it reports the refusal to OpenSSL.
const SEND_RETRY_LIMIT: Duration = Duration::from_secs(1);

/// One peer's datagrams on a socket that several peers share, implementing
/// [`Read`] and [`Write`] for a server-side DTLS session.
///
/// The listener reads every datagram off its one socket and hands each peer's to
/// that peer's `incoming` queue, so no datagram depends on which socket the kernel
/// chose. Until the handshake completes, a read waits up to the handshake's
/// deadline, and a read past it fails with [`io::ErrorKind::TimedOut`] however often
/// datagrams arrive. After it, a read waits up to `read_wait` for the next datagram
/// and then reports [`io::ErrorKind::WouldBlock`], as a socket read timeout would,
/// and the session reads again. A read fails once
/// the listener drops the queue's sender or [`RoutedDatagrams::close`] ran. A write
/// sends from the shared socket to `peer`.
#[derive(Debug)]
pub struct RoutedDatagrams {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    /// `None` once [`RoutedDatagrams::close`] ran.
    incoming: Option<Receiver<Vec<u8>>>,
    /// The bytes waiting in `incoming`, which the listener's sender adds to.
    queued_bytes: Arc<AtomicUsize>,
    read_wait: Duration,
    /// The handshake's deadline; `None` once the handshake completed.
    deadline: Option<Instant>,
}

impl RoutedDatagrams {
    /// Reads `peer`'s datagrams from `incoming`, whose waiting bytes `queued_bytes`
    /// counts, and writes to `peer` from `socket`, a non-blocking socket other peers'
    /// sessions share. The handshake fails at `handshake_deadline`; after it, a read
    /// waits up to `read_wait`.
    #[must_use]
    pub const fn new(
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        incoming: Receiver<Vec<u8>>,
        queued_bytes: Arc<AtomicUsize>,
        read_wait: Duration,
        handshake_deadline: Instant,
    ) -> Self {
        Self {
            socket,
            peer,
            incoming: Some(incoming),
            queued_bytes,
            read_wait,
            deadline: Some(handshake_deadline),
        }
    }

    /// Stops reading and returns the datagrams that were waiting, oldest first.
    ///
    /// The caller drops the queue's sender first (the listener removes the route), so
    /// no datagram can arrive after this drain and be lost with the receiver.
    pub fn close(&mut self) -> Vec<Vec<u8>> {
        let Some(incoming) = self.incoming.take() else {
            return Vec::new();
        };
        let waiting: Vec<Vec<u8>> = incoming.try_iter().collect();
        drop(incoming);
        let bytes = waiting.iter().map(Vec::len).sum();
        self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
        waiting
    }
}

impl Read for RoutedDatagrams {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(incoming) = &self.incoming else {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "this peer's datagrams are no longer read",
            ));
        };
        let wait = match self.deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the handshake passed its deadline",
                    ));
                }
                left
            }
            None => self.read_wait,
        };
        match incoming.recv_timeout(wait) {
            Ok(datagram) => {
                self.queued_bytes
                    .fetch_sub(datagram.len(), Ordering::AcqRel);
                // As `recv` does, a datagram longer than `buf` loses its tail.
                datagram.as_slice().read(buf)
            }
            Err(RecvTimeoutError::Timeout)
                if self
                    .deadline
                    .is_some_and(|deadline| Instant::now() >= deadline) =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the handshake passed its deadline",
                ))
            }
            // The error kind a socket read timeout reports, so OpenSSL handles both alike.
            Err(RecvTimeoutError::Timeout) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Err(RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the listener no longer routes this peer's datagrams",
            )),
        }
    }
}

impl Write for RoutedDatagrams {
    /// Sends `buf` to the peer. The shared socket is non-blocking, so a full send
    /// buffer refuses the datagram; the write retries for up to [`SEND_RETRY_LIMIT`]
    /// and then returns the refusal.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut waited = Duration::ZERO;
        loop {
            match self.socket.send_to(buf, self.peer) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) && waited < SEND_RETRY_LIMIT =>
                {
                    std::thread::sleep(SEND_RETRY_INTERVAL);
                    waited += SEND_RETRY_INTERVAL;
                }
                sent => return sent,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The datagram path under a [`DtlsStream`]: a client's own connected socket, or a
/// server session's share of the listener's socket.
#[derive(Debug)]
enum DatagramLink {
    Connected(ConnectedUdpSocket),
    Routed(RoutedDatagrams),
}

impl Read for DatagramLink {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Connected(socket) => socket.read(buf),
            Self::Routed(routed) => routed.read(buf),
        }
    }
}

impl Write for DatagramLink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Connected(socket) => socket.write(buf),
            Self::Routed(routed) => routed.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A DTLS-encrypted stream over a connected UDP socket.
///
/// Wraps `openssl::ssl::SslStream<ConnectedUdpSocket>` to provide
/// encrypted datagram send/recv. Created via [`DtlsStream::connect`]
/// (client-side) or [`DtlsStream::accept`] (server-side).
pub struct DtlsStream {
    inner: SslStream<DatagramLink>,
}

impl DtlsStream {
    /// Performs a client-side DTLS handshake to the given relay address.
    ///
    /// Creates a connected UDP socket, wraps it in OpenSSL's DTLS layer,
    /// and performs the handshake. This is a blocking operation.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionFailed`] if the socket cannot be
    /// bound/connected or the DTLS handshake fails.
    pub fn connect(ssl_ctx: &SslContext, relay_addr: SocketAddr) -> Result<Self, TransportError> {
        Self::connect_with_timeout(ssl_ctx, relay_addr, DTLS_RECV_TIMEOUT)
    }

    /// Performs a client-side DTLS handshake with an explicit per-recv read
    /// timeout.
    ///
    /// Identical to [`DtlsStream::connect`] but allows the caller to choose the
    /// blocking UDP socket read timeout instead of the default
    /// [`DTLS_RECV_TIMEOUT`]. Production code uses [`DtlsStream::connect`]
    /// (10 s). The listener's tests use a longer one, so a client on a loaded
    /// runner waits for the listener's answer instead of sending its flight again.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionFailed`] if the socket cannot be
    /// bound/connected or the DTLS handshake fails.
    pub fn connect_with_timeout(
        ssl_ctx: &SslContext,
        relay_addr: SocketAddr,
        recv_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| {
            TransportError::ConnectionFailed(format!("failed to bind UDP socket: {e}"))
        })?;

        socket.connect(relay_addr).map_err(|e| {
            TransportError::ConnectionFailed(format!(
                "failed to connect UDP socket to {relay_addr}: {e}"
            ))
        })?;

        // Set a read timeout to prevent blocking forever during handshake.
        socket.set_read_timeout(Some(recv_timeout)).map_err(|e| {
            TransportError::ConnectionFailed(format!("failed to set read timeout: {e}"))
        })?;

        let connected = DatagramLink::Connected(ConnectedUdpSocket::new(socket));

        let ssl = Ssl::new(ssl_ctx).map_err(|e| {
            TransportError::ConnectionFailed(format!("failed to create SSL object: {e}"))
        })?;

        let stream = ssl
            .connect(connected)
            .map_err(|e| TransportError::ConnectionFailed(format!("DTLS handshake failed: {e}")))?;

        debug!(relay = %relay_addr, "DTLS client handshake complete");

        Ok(Self { inner: stream })
    }

    /// Performs a server-side DTLS accept over `datagrams`, the peer's share of the
    /// listener's socket, and ends the handshake's deadline once it completes. This
    /// is a blocking operation.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionFailed`] if the DTLS accept fails.
    pub fn accept(
        ssl_ctx: &SslContext,
        datagrams: RoutedDatagrams,
    ) -> Result<Self, TransportError> {
        let ssl = Ssl::new(ssl_ctx).map_err(|e| {
            TransportError::ConnectionFailed(format!("failed to create SSL object: {e}"))
        })?;

        let mut stream = ssl
            .accept(DatagramLink::Routed(datagrams))
            .map_err(|e| TransportError::ConnectionFailed(format!("DTLS accept failed: {e}")))?;
        if let DatagramLink::Routed(routed) = stream.get_mut() {
            routed.deadline = None;
        }

        debug!("DTLS server accept complete");

        Ok(Self { inner: stream })
    }

    /// Sends encrypted data over the DTLS stream.
    ///
    /// The data is encrypted by OpenSSL and sent as a DTLS record via the
    /// underlying connected UDP socket.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::SendFailed`] if the write fails.
    pub fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.inner
            .write_all(data)
            .map_err(|e| TransportError::SendFailed(format!("DTLS send failed: {e}")))
    }

    /// Receives and decrypts data from the DTLS stream.
    ///
    /// Reads a single DTLS record, decrypts it, and returns the plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ProtocolError`] if the read fails or the peer
    /// closed the session with a `close_notify` alert.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TransportError> {
        self.recv_within(buf)?.ok_or_else(|| {
            TransportError::ProtocolError(
                "DTLS recv failed: no datagram within the read wait".to_owned(),
            )
        })
    }

    /// Receives and decrypts one record, or returns `None` when no datagram arrived
    /// within the read wait; the session stays usable after `None`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ProtocolError`] if the read fails or the peer
    /// closed the session with a `close_notify` alert.
    pub fn recv_within(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransportError> {
        let n = match self.inner.read(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => {
                return Err(TransportError::ProtocolError(format!(
                    "DTLS recv failed: {e}"
                )));
            }
        };
        // OpenSSL reports a received `close_notify` as a zero-length read, and every
        // later read returns zero at once, so a caller that looped on `Ok(0)` would spin.
        if n == 0 && self.inner.get_shutdown().contains(ShutdownState::RECEIVED) {
            return Err(TransportError::ProtocolError(
                "DTLS session closed by peer".to_owned(),
            ));
        }
        Ok(Some(n))
    }

    /// Stops reading a server session's routed datagrams and returns those that were
    /// waiting; see [`RoutedDatagrams::close`]. A client stream has none.
    pub fn close_routed(&mut self) -> Vec<Vec<u8>> {
        match self.inner.get_mut() {
            DatagramLink::Routed(routed) => routed.close(),
            DatagramLink::Connected(_) => Vec::new(),
        }
    }
}

impl Drop for DtlsStream {
    /// Sends a `close_notify` alert (RFC 6347 §4.1, RFC 5246 §7.2.1), so the peer ends
    /// its session at once instead of blocking in `recv` until [`DTLS_RECV_TIMEOUT`].
    ///
    /// The first `SSL_shutdown` call writes the alert and does not wait for the peer's
    /// reply. Its result is ignored: a session whose peer is gone has nobody to notify.
    fn drop(&mut self) {
        let _ = self.inner.shutdown();
    }
}

/// Async DTLS session wrapping a [`DtlsStream`] for use with tokio.
///
/// All blocking DTLS operations are dispatched to `tokio::task::spawn_blocking`
/// to avoid blocking the async runtime. The inner `DtlsStream` is protected
/// by a `Mutex` for shared access.
///
/// This is appropriate for constrained device transports where throughput
/// is inherently low (§10.16.3).
pub struct AsyncDtlsSession {
    inner: Arc<Mutex<DtlsStream>>,
}

impl AsyncDtlsSession {
    /// Performs an async client-side DTLS handshake.
    ///
    /// The handshake involves multiple UDP round-trips and is dispatched
    /// to a blocking thread via `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionFailed`] if the handshake fails.
    pub async fn connect(
        ssl_ctx: SslContext,
        relay_addr: SocketAddr,
    ) -> Result<Self, TransportError> {
        let stream = tokio::task::spawn_blocking(move || DtlsStream::connect(&ssl_ctx, relay_addr))
            .await
            .map_err(|e| {
                TransportError::ConnectionFailed(format!("DTLS handshake task panicked: {e}"))
            })??;

        Ok(Self {
            inner: Arc::new(Mutex::new(stream)),
        })
    }

    /// Performs an async client-side DTLS handshake with an explicit per-recv
    /// read timeout.
    ///
    /// See [`DtlsStream::connect_with_timeout`] for the timeout semantics.
    /// Production code uses [`AsyncDtlsSession::connect`]; this variant exists
    /// for test clients that choose their own read timeout.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionFailed`] if the handshake fails.
    pub async fn connect_with_timeout(
        ssl_ctx: SslContext,
        relay_addr: SocketAddr,
        recv_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let stream = tokio::task::spawn_blocking(move || {
            DtlsStream::connect_with_timeout(&ssl_ctx, relay_addr, recv_timeout)
        })
        .await
        .map_err(|e| {
            TransportError::ConnectionFailed(format!("DTLS handshake task panicked: {e}"))
        })??;

        Ok(Self {
            inner: Arc::new(Mutex::new(stream)),
        })
    }

    /// Performs an async server-side DTLS accept; see [`DtlsStream::accept`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionFailed`] if the accept fails.
    pub async fn accept(
        ssl_ctx: SslContext,
        datagrams: RoutedDatagrams,
    ) -> Result<Self, TransportError> {
        let stream = tokio::task::spawn_blocking(move || DtlsStream::accept(&ssl_ctx, datagrams))
            .await
            .map_err(|e| {
                TransportError::ConnectionFailed(format!("DTLS accept task panicked: {e}"))
            })??;

        Ok(Self {
            inner: Arc::new(Mutex::new(stream)),
        })
    }

    /// Sends encrypted data asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::SendFailed`] if the send fails.
    pub async fn send(&self, data: Vec<u8>) -> Result<(), TransportError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let mut stream = inner.blocking_lock();
            stream.send(&data)
        })
        .await
        .map_err(|e| TransportError::SendFailed(format!("DTLS send task panicked: {e}")))?
    }

    /// Receives and decrypts one record asynchronously, or returns `None` when no
    /// datagram arrived within the read wait; see [`DtlsStream::recv_within`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ProtocolError`] if the recv fails.
    pub async fn recv_within(&self) -> Result<Option<Vec<u8>>, TransportError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let mut stream = inner.blocking_lock();
            let mut buf = vec![0u8; 65535];
            let received = stream.recv_within(&mut buf)?;
            drop(stream);
            Ok(received.map(|n| {
                buf.truncate(n);
                buf
            }))
        })
        .await
        .map_err(|e| TransportError::ProtocolError(format!("DTLS recv task panicked: {e}")))?
    }

    /// Stops reading a server session's routed datagrams and returns those that were
    /// waiting; see [`RoutedDatagrams::close`].
    pub async fn close_routed(&self) -> Vec<Vec<u8>> {
        self.inner.lock().await.close_routed()
    }

    /// Receives and decrypts data asynchronously.
    ///
    /// Returns the decrypted datagram payload.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ProtocolError`] if the recv fails.
    #[allow(clippy::significant_drop_tightening)] // lock guard must outlive recv
    pub async fn recv(&self) -> Result<Vec<u8>, TransportError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let mut stream = inner.blocking_lock();
            let mut buf = vec![0u8; 65535];
            let n = stream.recv(&mut buf)?;
            buf.truncate(n);
            Ok(buf)
        })
        .await
        .map_err(|e| TransportError::ProtocolError(format!("DTLS recv task panicked: {e}")))?
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::ssl::{SslMethod, SslVerifyMode, SslVersion};
    use openssl::x509::X509;

    /// Builds a client DTLS context (no certificate verification).
    ///
    /// Matches production cipher settings: DTLS 1.2 minimum, ECDHE-ECDSA-AES-GCM only.
    /// Certificate verification is skipped here to mirror production behaviour — see
    /// the `build_dtls_context` doc comment in `udp/adapter.rs` for full rationale.
    fn build_test_client_ctx() -> SslContext {
        let mut builder = SslContext::builder(SslMethod::dtls()).unwrap();
        // Mirror production: relays are untrusted (ADR-004); MLS protects content (§9.13).
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_min_proto_version(Some(SslVersion::DTLS1_2))
            .unwrap();
        builder
            .set_cipher_list("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256")
            .unwrap();
        builder.build()
    }

    /// Builds a server DTLS context with a self-signed ECDSA P-256 certificate.
    ///
    /// Uses `SslContext::builder(SslMethod::dtls())` directly rather than
    /// `SslAcceptor::mozilla_intermediate_v5` — the latter configures TLS 1.3
    /// cipher suites that are incompatible with DTLSv1.2.
    ///
    /// Certificate verification is disabled on both sides: in tests the server holds a
    /// self-signed certificate (no CA), which matches the production model where relays
    /// are untrusted and client code skips server verification (ADR-004, §9.13).
    fn build_test_server_ctx() -> SslContext {
        let mut builder = SslContext::builder(SslMethod::dtls()).unwrap();
        // Mirror production: relays are untrusted (ADR-004); MLS protects content (§9.13).
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_min_proto_version(Some(SslVersion::DTLS1_2))
            .unwrap();
        builder
            .set_cipher_list("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256")
            .unwrap();

        // Generate an ECDSA P-256 key pair (compatible with DTLSv1.2 cipher suites).
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();

        let mut x509_builder = X509::builder().unwrap();
        x509_builder.set_pubkey(&pkey).unwrap();

        let mut name = openssl::x509::X509Name::builder().unwrap();
        name.append_entry_by_text("CN", "test-dtls").unwrap();
        let name = name.build();
        x509_builder.set_subject_name(&name).unwrap();
        x509_builder.set_issuer_name(&name).unwrap();

        let not_before = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let not_after = openssl::asn1::Asn1Time::days_from_now(1).unwrap();
        x509_builder.set_not_before(&not_before).unwrap();
        x509_builder.set_not_after(&not_after).unwrap();
        x509_builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = x509_builder.build();

        builder.set_private_key(&pkey).unwrap();
        builder.set_certificate(&cert).unwrap();

        builder.build()
    }

    /// Creates a pair of connected UDP sockets with read timeouts set.
    fn connected_socket_pair() -> (UdpSocket, UdpSocket) {
        let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        sock_a.connect(addr_b).unwrap();
        sock_b.connect(addr_a).unwrap();
        sock_a
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        sock_b
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        (sock_a, sock_b)
    }

    #[test]
    fn connected_udp_socket_read_write() {
        let (socket_a, socket_b) = connected_socket_pair();

        let mut writer = ConnectedUdpSocket::new(socket_a);
        let mut reader = ConnectedUdpSocket::new(socket_b);

        let msg = b"hello dtls";
        let written = writer.write(msg).unwrap();
        assert_eq!(written, msg.len());

        let mut buf = [0u8; 64];
        let read = reader.read(&mut buf).unwrap();
        assert_eq!(&buf[..read], msg);
    }

    #[tokio::test]
    async fn dtls_client_server_roundtrip() {
        // Create a pair of connected UDP sockets, then perform a DTLS
        // handshake: client on one side, server accept on the other.
        let (sock_a, sock_b) = connected_socket_pair();

        let client_ctx = build_test_client_ctx();
        let server_ctx = build_test_server_ctx();

        // Spawn client and server handshakes concurrently on blocking threads.
        let client_handle = tokio::task::spawn_blocking(move || {
            let connected = DatagramLink::Connected(ConnectedUdpSocket::new(sock_a));
            let ssl = Ssl::new(&client_ctx).unwrap();
            ssl.connect(connected).unwrap()
        });

        let server_handle = tokio::task::spawn_blocking(move || {
            let connected = DatagramLink::Connected(ConnectedUdpSocket::new(sock_b));
            let ssl = Ssl::new(&server_ctx).unwrap();
            ssl.accept(connected).unwrap()
        });

        let (client_result, server_result) = tokio::join!(client_handle, server_handle);

        let mut client_stream = client_result.unwrap();
        let mut server_stream = server_result.unwrap();

        // Client sends, server receives.
        let msg = b"hello from client";
        client_stream.write_all(msg).unwrap();

        let mut buf = [0u8; 256];
        let n = server_stream.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], msg);

        // Server sends, client receives.
        let reply = b"hello from server";
        server_stream.write_all(reply).unwrap();

        let n = client_stream.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], reply);
    }

    /// Dropping one side ends the other side's `recv` with an error at once. Without the
    /// `close_notify` that `DtlsStream` sends on drop, `recv` holds its blocking thread
    /// until the socket's 10 s read timeout.
    #[tokio::test]
    async fn dropping_a_session_ends_the_peers_recv() {
        let (sock_a, sock_b) = connected_socket_pair();
        let client_ctx = build_test_client_ctx();
        let server_ctx = build_test_server_ctx();
        let client = tokio::task::spawn_blocking(move || {
            let ssl = Ssl::new(&client_ctx).unwrap();
            ssl.connect(DatagramLink::Connected(ConnectedUdpSocket::new(sock_a)))
                .unwrap()
        });
        let server = tokio::task::spawn_blocking(move || {
            let ssl = Ssl::new(&server_ctx).unwrap();
            ssl.accept(DatagramLink::Connected(ConnectedUdpSocket::new(sock_b)))
                .unwrap()
        });
        let (client, server) = tokio::join!(client, server);
        let client = DtlsStream {
            inner: client.unwrap(),
        };
        let server = AsyncDtlsSession {
            inner: Arc::new(Mutex::new(DtlsStream {
                inner: server.unwrap(),
            })),
        };

        let receiving = tokio::spawn(async move { server.recv().await });
        drop(client);

        let result = tokio::time::timeout(Duration::from_secs(5), receiving)
            .await
            .expect("recv must end before the socket's 10 s read timeout")
            .unwrap();
        let error = result.expect_err("a closed session must not read as an empty datagram");
        assert!(
            error.to_string().contains("closed by peer"),
            "unexpected error: {error}"
        );
    }

    /// A routed link over a queue of capacity 64, its read wait and deadline given.
    fn routed_link(
        read_wait: Duration,
        deadline: Instant,
    ) -> (
        RoutedDatagrams,
        std::sync::mpsc::SyncSender<Vec<u8>>,
        Arc<AtomicUsize>,
        UdpSocket,
    ) {
        let shared = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let (route, incoming) = std::sync::mpsc::sync_channel(64);
        let queued = Arc::new(AtomicUsize::new(0));
        let routed = RoutedDatagrams::new(
            shared,
            peer.local_addr().unwrap(),
            incoming,
            Arc::clone(&queued),
            read_wait,
            deadline,
        );
        (routed, route, queued, peer)
    }

    /// Sends `datagram` the way the listener does: the byte count first, then the queue.
    fn enqueue(
        route: &std::sync::mpsc::SyncSender<Vec<u8>>,
        queued: &AtomicUsize,
        datagram: &[u8],
    ) {
        queued.fetch_add(datagram.len(), Ordering::AcqRel);
        route.try_send(datagram.to_vec()).unwrap();
    }

    /// A routed read returns the queued datagrams in order and keeps the byte count,
    /// and fails once the listener drops the queue's sender; a routed write reaches
    /// the peer from the shared socket.
    #[test]
    fn routed_datagrams_read_their_queue_and_write_to_the_peer() {
        let far = Instant::now() + Duration::from_secs(600);
        let (mut routed, route, queued, peer) = routed_link(Duration::from_secs(10), far);

        enqueue(&route, &queued, b"first");
        enqueue(&route, &queued, b"second");
        assert_eq!(queued.load(Ordering::Acquire), 11);
        let mut buf = [0u8; 16];
        let n = routed.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"first");
        let n = routed.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"second");
        assert_eq!(queued.load(Ordering::Acquire), 0);

        routed.write_all(b"reply").unwrap();
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"reply");
        assert_eq!(from, routed.socket.local_addr().unwrap());

        drop(route);
        let error = routed.read(&mut buf).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    }

    /// An empty queue reports `WouldBlock` after the read wait, and the link stays
    /// readable after it.
    #[test]
    fn a_routed_read_wait_that_expires_is_not_an_error_of_the_link() {
        let far = Instant::now() + Duration::from_secs(600);
        let (mut routed, route, queued, _peer) = routed_link(Duration::from_millis(1), far);
        // The handshake completed.
        routed.deadline = None;
        let mut buf = [0u8; 16];
        let error = routed.read(&mut buf).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        enqueue(&route, &queued, b"later");
        let n = routed.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"later");
    }

    /// Before the handshake completes, a read past the deadline fails however many
    /// datagrams wait: arrival does not extend the deadline.
    #[test]
    fn a_routed_read_fails_at_the_handshake_deadline_while_datagrams_arrive() {
        let deadline = Instant::now() + Duration::from_millis(50);
        let (mut routed, route, queued, _peer) = routed_link(Duration::from_secs(600), deadline);
        let mut buf = [0u8; 16];
        let error = loop {
            // Keep a datagram waiting before every read.
            enqueue(&route, &queued, b"fragment");
            match routed.read(&mut buf) {
                Ok(n) => assert_eq!(&buf[..n], b"fragment"),
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(Instant::now() >= deadline);
    }

    /// `close` returns the waiting datagrams in order, zeroes the byte count, and
    /// ends every later read.
    #[test]
    fn closing_a_routed_link_returns_what_waited() {
        let far = Instant::now() + Duration::from_secs(600);
        let (mut routed, route, queued, _peer) = routed_link(Duration::from_secs(10), far);
        enqueue(&route, &queued, b"one");
        enqueue(&route, &queued, b"two");
        drop(route);
        assert_eq!(routed.close(), [b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(queued.load(Ordering::Acquire), 0);
        let error = routed.read(&mut [0u8; 16]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(routed.close(), [] as [std::vec::Vec<u8>; 0]);
    }

    #[tokio::test]
    async fn async_dtls_session_roundtrip() {
        let (sock_e, sock_f) = connected_socket_pair();

        let cc = build_test_client_ctx();
        let sc = build_test_server_ctx();

        let client_h = tokio::task::spawn_blocking(move || {
            let connected = DatagramLink::Connected(ConnectedUdpSocket::new(sock_e));
            let ssl = Ssl::new(&cc).unwrap();
            ssl.connect(connected).unwrap()
        });
        let server_h = tokio::task::spawn_blocking(move || {
            let connected = DatagramLink::Connected(ConnectedUdpSocket::new(sock_f));
            let ssl = Ssl::new(&sc).unwrap();
            ssl.accept(connected).unwrap()
        });

        let (client_ssl, server_ssl) = tokio::join!(client_h, server_h);
        let client_ssl = client_ssl.unwrap();
        let server_ssl = server_ssl.unwrap();

        // Wrap in `AsyncDtlsSession` manually by constructing `DtlsStream`.
        let client_session = AsyncDtlsSession {
            inner: Arc::new(Mutex::new(DtlsStream { inner: client_ssl })),
        };
        let server_session = AsyncDtlsSession {
            inner: Arc::new(Mutex::new(DtlsStream { inner: server_ssl })),
        };

        // Send from client, receive on server.
        let payload = b"async dtls test".to_vec();
        client_session.send(payload.clone()).await.unwrap();
        let received = server_session.recv().await.unwrap();
        assert_eq!(received, payload);

        // Send from server, receive on client.
        let reply = b"async reply".to_vec();
        server_session.send(reply.clone()).await.unwrap();
        let received = client_session.recv().await.unwrap();
        assert_eq!(received, reply);
    }
}
