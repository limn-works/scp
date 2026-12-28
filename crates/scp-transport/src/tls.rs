//! TLS for node connections: the X25519MLKEM768 key exchange, the config
//! builders every node listener and node client starts from, and the
//! listener configs that wrap them.
//!
//! `09-security-model.md` §9.13 and ADR-073 decision 9: a node connection
//! uses TLS 1.3 and the key exchange X25519MLKEM768 (RFC 10024), and no party
//! falls back to TLS 1.2. Under its listener half, every listener that serves
//! the node protocol refuses a handshake that does not offer the group; under
//! its client half, a client that controls its own TLS stack offers no other.
//!
//! - [`X25519MLKEM768`] is the group, built from ring's X25519 and
//!   [`scp_crypto::mlkem768`]. rustls implements the group only on its
//!   aws-lc backend, which this workspace does not link.
//! - [`node_server_builder`] and [`node_client_builder`] start a
//!   `ServerConfig` or `ClientConfig` whose only protocol version is TLS 1.3
//!   and whose only group is [`X25519MLKEM768`]. A rustls server walks the
//!   client's groups in the client's order and keeps the first one it
//!   supports, so a node selects X25519MLKEM768 whatever classical groups a
//!   browser lists beside it, and refuses a client that lists none.
//! - [`NodeTls`] is the node listener's TCP TLS config and [`WebsiteTls`]
//!   the `--self-host` website surface's
//!   (`10-infrastructure-and-self-hosting.md` §10.12.11): TLS 1.3 only,
//!   X25519MLKEM768 first, then X25519, secp256r1 and secp384r1. That
//!   surface is the one listener outside §9.13's listener half. Each type
//!   holds its rustls config privately, so no code outside this module can
//!   take the config out of one, and the website builder is private to this
//!   module. A node listener handshakes through [`NodeTls::accept`]. A
//!   [`WebsiteTls`] has no public handshake: it serves only through
//!   [`WebsiteTls::serve`], which speaks HTTP/1.1 and upgrades no
//!   connection, so the node protocol (`/scp/v1`, a WebSocket upgrade) cannot
//!   run over the website surface's classical groups.
//! - The quinn server and client configs of every node QUIC and HTTP/3
//!   endpoint are built here too, from a rustls config the caller built on a
//!   node builder.
//!
//! These types and private builders are the control. The workspace clippy
//! configurations' `disallowed-methods` list, which refuses the rustls and
//! quinn constructors outside this module, is an indicator that points at a
//! new construction site; it does not enumerate every constructor rustls
//! and quinn will ever export.
//!
//! The group's contract (RFC 10024 §3 and §4):
//! - A client share is the ML-KEM-768 encapsulation key (1,184 bytes)
//!   followed by the X25519 public key (32 bytes), 1,216 bytes in all.
//! - A server share is the ML-KEM-768 ciphertext (1,088 bytes) followed by
//!   the X25519 public key, 1,120 bytes in all. A share of any other length
//!   is refused with `PeerMisbehaved::InvalidKeyShare`, which rustls answers
//!   with alert `illegal_parameter`.
//! - The server runs the FIPS 203 §7.2 check on the client's encapsulation
//!   key before it encapsulates, and refuses a key that fails it the same way.
//!   ring's X25519 refuses an all-zero shared secret (RFC 8446 §7.4.2).
//! - The shared secret is the ML-KEM shared secret followed by the X25519
//!   shared secret, 64 bytes.
//! - The group is usable only in TLS 1.3, and it offers no separate classical
//!   share, so a client sends one key share.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hyper::body::{Body, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use scp_crypto::mlkem768::{self, MlKemError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::rustls;
use tokio_rustls::rustls::crypto::ring::kx_group;
use tokio_rustls::rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use tokio_rustls::rustls::ffdhe_groups::FfdheGroup;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::ResolvesServerCert;
use tokio_rustls::rustls::{
    ClientConfig, ConfigBuilder, NamedGroup, PeerMisbehaved, ProtocolVersion, ServerConfig,
    SupportedProtocolVersion, WantsVerifier,
};
use tokio_util::sync::CancellationToken;

/// Length of an X25519 public key.
const X25519_LEN: usize = 32;

/// Length of an X25519MLKEM768 client share: encapsulation key, then X25519.
pub const CLIENT_SHARE_LEN: usize = mlkem768::ENCAPSULATION_KEY_LEN + X25519_LEN;

/// Length of an X25519MLKEM768 server share: ciphertext, then X25519.
pub const SERVER_SHARE_LEN: usize = mlkem768::CIPHERTEXT_LEN + X25519_LEN;

/// Length of an X25519MLKEM768 shared secret: ML-KEM's, then X25519's.
pub const SHARED_SECRET_LEN: usize = mlkem768::SHARED_SECRET_LEN + X25519_LEN;

/// The one protocol version a node connection uses.
const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The error rustls answers with alert `illegal_parameter`.
const INVALID_KEY_SHARE: rustls::Error =
    rustls::Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The key exchange X25519MLKEM768 (RFC 10024, codepoint `0x11EC`), the only
/// group a node connection uses (`09-security-model.md` §9.13).
pub const X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// [`X25519MLKEM768`]'s implementation.
#[derive(Debug)]
struct X25519MlKem768;

/// Maps an ML-KEM refusal to the rustls error for it: a failed random source
/// is ours, and every other refusal is the peer's share.
const fn kx_error(error: MlKemError) -> rustls::Error {
    match error {
        MlKemError::Randomness => rustls::Error::FailedToGetRandomBytes,
        _ => INVALID_KEY_SHARE,
    }
}

/// The 64-byte secret: ML-KEM's, then X25519's. [`SharedSecret`] wipes the
/// buffer when it drops.
fn hybrid_secret(mlkem: &[u8], x25519: &[u8]) -> SharedSecret {
    let mut secret = Vec::with_capacity(SHARED_SECRET_LEN);
    secret.extend_from_slice(mlkem);
    secret.extend_from_slice(x25519);
    SharedSecret::from(secret)
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let x25519 = kx_group::X25519.start()?;
        let mlkem = mlkem768::generate().map_err(kx_error)?;
        let mut share = Vec::with_capacity(CLIENT_SHARE_LEN);
        share.extend_from_slice(&mlkem.encapsulation_key);
        share.extend_from_slice(x25519.pub_key());
        Ok(Box::new(ActiveX25519MlKem768 {
            x25519,
            decapsulation_key: mlkem.decapsulation_key,
            share,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (encapsulation_key, x25519_share) =
            client_share.split_at(mlkem768::ENCAPSULATION_KEY_LEN);
        let encapsulated = mlkem768::encapsulate(encapsulation_key).map_err(kx_error)?;
        let x25519 = kx_group::X25519.start_and_complete(x25519_share)?;
        let mut pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        pub_key.extend_from_slice(&encapsulated.ciphertext);
        pub_key.extend_from_slice(&x25519.pub_key);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: hybrid_secret(&*encapsulated.shared_secret, x25519.secret.secret_bytes()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A client's key exchange in flight: its X25519 key, its ML-KEM
/// decapsulation key, and the share it sent.
struct ActiveX25519MlKem768 {
    x25519: Box<dyn ActiveKeyExchange>,
    decapsulation_key: mlkem768::DecapsulationKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if server_share.len() != SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ciphertext, x25519_share) = server_share.split_at(mlkem768::CIPHERTEXT_LEN);
        let mlkem = self
            .decapsulation_key
            .decapsulate(ciphertext)
            .map_err(kx_error)?;
        let x25519 = self.x25519.complete(x25519_share)?;
        Ok(hybrid_secret(&*mlkem, x25519.secret_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// ring's cipher suites, signature algorithms and randomness, with no
/// groups chosen yet.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a node TLS policy is built (security model spec §9.13)"
)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// A provider whose only groups are `kx_groups`.
fn provider_with(kx_groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups,
        ..ring_provider()
    })
}

/// The website surface's groups, X25519MLKEM768 first (§10.12.11).
fn website_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ]
}

/// A `ServerConfig` builder on `provider`, limited to `versions`.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a node TLS policy is built (security model spec §9.13)"
)]
fn server_builder(
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_provider(provider).with_protocol_versions(versions)
}

/// A `ClientConfig` builder on `provider`, limited to `versions`.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a node TLS policy is built (security model spec §9.13)"
)]
fn client_builder(
    provider: Arc<CryptoProvider>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    ClientConfig::builder_with_provider(provider).with_protocol_versions(versions)
}

/// Starts the `ServerConfig` of a node listener: TLS 1.3 only, and
/// [`X25519MLKEM768`] the only group (§9.13). The caller adds the
/// certificate and ALPN.
///
/// # Errors
///
/// The rustls error when the provider cannot serve TLS 1.3, which ring's
/// cipher suites always can.
pub(crate) fn node_server_builder()
-> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    server_builder(provider_with(vec![X25519MLKEM768]), TLS13_ONLY)
}

/// Starts the `ClientConfig` of a node client: TLS 1.3 only, and
/// [`X25519MLKEM768`] the only group it offers (§9.13).
///
/// With no separate classical share, the client refuses a server that
/// selects another group (`PeerMisbehaved::WrongGroupForKeyShare`). The
/// caller adds the roots and ALPN.
///
/// # Errors
///
/// As for [`node_server_builder`].
pub fn node_client_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
    client_builder(provider_with(vec![X25519MLKEM768]), TLS13_ONLY)
}

/// Starts the `ServerConfig` of the `--self-host` website surface
/// (§10.12.11): TLS 1.3 only, with X25519MLKEM768, X25519, secp256r1 and
/// secp384r1. Only [`WebsiteTls::new`] finishes one.
fn website_server_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    server_builder(provider_with(website_groups()), TLS13_ONLY)
}

/// The group names of `config`'s provider, in its order.
fn group_names(config: &ServerConfig) -> Vec<NamedGroup> {
    config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

/// The ALPN the node listener's TCP TLS offers: HTTP/2, then HTTP/1.1.
const NODE_TCP_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The node listener's TCP TLS config (§9.13's listener half).
///
/// TLS 1.3 only, [`X25519MLKEM768`] the only group, ALPN `h2` and
/// `http/1.1`, and the certificate a resolver supplies, so a certificate can
/// change while the listener runs.
///
/// Only [`NodeTls::new`] makes one, and it holds its rustls config
/// privately, so no code outside this module can take the config out:
///
/// ```compile_fail,E0451
/// fn wrap(config: std::sync::Arc<rustls::ServerConfig>) -> scp_transport::tls::NodeTls {
///     scp_transport::tls::NodeTls { config }
/// }
/// ```
#[derive(Clone)]
pub struct NodeTls {
    config: Arc<ServerConfig>,
}

impl std::fmt::Debug for NodeTls {
    /// Prints the type name only: the config holds the listener's private
    /// key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeTls")
    }
}

impl NodeTls {
    /// Builds the config on [`node_server_builder`], taking each handshake's
    /// certificate from `certificate`.
    ///
    /// # Errors
    ///
    /// As for [`node_server_builder`].
    pub fn new(certificate: Arc<dyn ResolvesServerCert>) -> Result<Self, rustls::Error> {
        let mut config = node_server_builder()?
            .with_no_client_auth()
            .with_cert_resolver(certificate);
        config.alpn_protocols = NODE_TCP_ALPN.iter().map(|alpn| alpn.to_vec()).collect();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Runs the server side of a handshake over `io`.
    pub fn accept<IO: AsyncRead + AsyncWrite + Unpin>(&self, io: IO) -> tokio_rustls::Accept<IO> {
        tokio_rustls::TlsAcceptor::from(Arc::clone(&self.config)).accept(io)
    }

    /// The key-exchange groups the listener accepts, in its order.
    #[must_use]
    pub fn group_names(&self) -> Vec<NamedGroup> {
        group_names(&self.config)
    }

    /// The ALPN protocols the listener offers, in its order.
    #[must_use]
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.config.alpn_protocols
    }
}

/// The `--self-host` website surface's TLS config (§10.12.11).
///
/// TLS 1.3 only, X25519MLKEM768 first, then X25519, secp256r1 and
/// secp384r1, and no ALPN. It is the one listener outside §9.13's listener
/// half, and it serves only that surface.
///
/// Only [`WebsiteTls::new`] makes one:
///
/// ```compile_fail,E0451
/// fn wrap(config: std::sync::Arc<rustls::ServerConfig>) -> scp_transport::tls::WebsiteTls {
///     scp_transport::tls::WebsiteTls { config }
/// }
/// ```
///
/// Its rustls config stays inside, so it yields no acceptor that a node
/// listener could serve with:
///
/// ```compile_fail,E0616
/// fn acceptor(website: &scp_transport::tls::WebsiteTls) -> tokio_rustls::TlsAcceptor {
///     tokio_rustls::TlsAcceptor::from(std::sync::Arc::clone(&website.config))
/// }
/// ```
///
/// Nor does it run a handshake for a caller, so no caller can put another
/// protocol over the stream it would yield:
///
/// ```compile_fail,E0624
/// fn handshake(
///     website: &scp_transport::tls::WebsiteTls,
///     io: tokio::net::TcpStream,
/// ) -> tokio_rustls::Accept<tokio::net::TcpStream> {
///     website.accept(io)
/// }
/// ```
///
/// Its one consumer is [`WebsiteTls::serve`], which serves HTTP/1.1 and
/// upgrades no connection:
///
/// ```no_run
/// async fn serve(website: scp_transport::tls::WebsiteTls, listener: tokio::net::TcpListener) {
///     website
///         .serve(
///             listener,
///             |_peer| {
///                 hyper::service::service_fn(|_request| async {
///                     Ok::<_, std::convert::Infallible>(hyper::Response::new(
///                         http_body_util::Empty::<bytes::Bytes>::new(),
///                     ))
///                 })
///             },
///             tokio_util::sync::CancellationToken::new(),
///         )
///         .await;
/// }
/// ```
#[derive(Clone)]
pub struct WebsiteTls {
    config: Arc<ServerConfig>,
}

impl std::fmt::Debug for WebsiteTls {
    /// Prints the type name only: the config holds the surface's private
    /// key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebsiteTls")
    }
}

impl WebsiteTls {
    /// Builds the config on the website builder from the certificate chain
    /// `certs` and its private key `key`.
    ///
    /// # Errors
    ///
    /// The rustls error when the builder fails or `key` does not match the
    /// chain's first certificate.
    pub fn new(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, rustls::Error> {
        let config = website_server_builder()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Runs the server side of a handshake over `io`. Private: only
    /// [`Self::serve`] calls it.
    fn accept<IO: AsyncRead + AsyncWrite + Unpin>(&self, io: IO) -> tokio_rustls::Accept<IO> {
        tokio_rustls::TlsAcceptor::from(Arc::clone(&self.config)).accept(io)
    }

    /// Serves the website surface on every connection `listener` accepts,
    /// until `shutdown` is cancelled (§10.12.11).
    ///
    /// Each connection runs this config's handshake within
    /// [`WEBSITE_HANDSHAKE_TIMEOUT`], then HTTP/1.1 to the service
    /// `service(peer)` returns for its peer address, with hyper's header
    /// read timeout. The connection upgrades to no other protocol: a
    /// response `101 Switching Protocols` ends it, and the request's
    /// `hyper::upgrade::on` future fails. So no WebSocket, and so no
    /// `/scp/v1`, runs over the surface's classical groups, whatever
    /// service a caller passes.
    ///
    /// On `shutdown` the loop accepts no more connections and waits up to
    /// [`WEBSITE_DRAIN_TIMEOUT`] for the open ones to close. An accept error
    /// is logged and the loop goes on.
    pub async fn serve<M, S, B>(
        self,
        listener: TcpListener,
        service: M,
        shutdown: CancellationToken,
    ) where
        M: Fn(SocketAddr) -> S + Send,
        S: hyper::service::Service<Request<Incoming>, Response = Response<B>> + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        B: Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let active = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(tokio::sync::Notify::new());
        loop {
            let (tcp, peer) = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(%error, "website TCP accept error");
                        continue;
                    }
                },
            };
            if let Err(error) = tcp.set_nodelay(true) {
                tracing::debug!(%peer, %error, "could not disable Nagle on a website connection");
            }
            let handshake = self.accept(tcp);
            let service = service(peer);
            let open = Arc::clone(&active);
            let notify = Arc::clone(&closed);
            open.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                match tokio::time::timeout(WEBSITE_HANDSHAKE_TIMEOUT, handshake).await {
                    Ok(Ok(stream)) => {
                        let served = hyper::server::conn::http1::Builder::new()
                            .timer(TokioTimer::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                        if let Err(error) = served {
                            tracing::debug!(%peer, %error, "website connection error");
                        }
                    }
                    Ok(Err(error)) => {
                        tracing::debug!(%peer, %error, "website TLS handshake failed");
                    }
                    Err(_elapsed) => {
                        tracing::debug!(%peer, "website TLS handshake timed out");
                    }
                }
                open.fetch_sub(1, Ordering::Relaxed);
                notify.notify_waiters();
            });
        }
        let deadline = tokio::time::Instant::now() + WEBSITE_DRAIN_TIMEOUT;
        loop {
            // Registered before the count is read, so a close between the
            // read and the wait still wakes it.
            let notified = closed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if active.load(Ordering::Relaxed) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                tracing::warn!(
                    open = active.load(Ordering::Relaxed),
                    "website drain timed out with connections open"
                );
                break;
            }
        }
    }

    /// The key-exchange groups the surface accepts, in its order.
    #[must_use]
    pub fn group_names(&self) -> Vec<NamedGroup> {
        group_names(&self.config)
    }

    /// The ALPN protocols the surface offers, in its order.
    #[must_use]
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.config.alpn_protocols
    }
}

/// How long [`WebsiteTls::serve`] waits for a connection's TLS handshake.
pub const WEBSITE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long [`WebsiteTls::serve`] waits, after shutdown, for open
/// connections to close.
pub const WEBSITE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// The quinn server config of a node QUIC or HTTP/3 listener, from `tls`,
/// which the caller built on [`node_server_builder`].
///
/// # Errors
///
/// quinn's error when `tls` offers no cipher suite QUIC can start with.
#[cfg(any(feature = "quic", feature = "http3"))]
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a node QUIC server config is built (security model spec §9.13)"
)]
pub(crate) fn quinn_server_config(
    tls: ServerConfig,
) -> Result<quinn::ServerConfig, quinn::crypto::rustls::NoInitialCipherSuite> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

/// The quinn client config of a node QUIC client, from `tls`, which the
/// caller built on [`node_client_builder`].
///
/// # Errors
///
/// As for [`quinn_server_config`].
#[cfg(feature = "quic")]
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a node QUIC client config is built (security model spec §9.13)"
)]
pub(crate) fn quinn_client_config(
    tls: ClientConfig,
) -> Result<quinn::ClientConfig, quinn::crypto::rustls::NoInitialCipherSuite> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

/// Peers that a node connection must refuse, for tests only: a TLS 1.2 or
/// classical client or server, or one that misbehaves.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::{
        ActiveKeyExchange, ClientConfig, CompletedKeyExchange, ConfigBuilder, FfdheGroup,
        NamedGroup, ServerConfig, SharedSecret, SupportedKxGroup, SupportedProtocolVersion,
        WantsVerifier, X25519_LEN, X25519MLKEM768, kx_group, provider_with,
    };
    use tokio_rustls::rustls;

    /// ring's classical groups: X25519, secp256r1 and secp384r1.
    #[must_use]
    pub fn classical_groups() -> Vec<&'static dyn SupportedKxGroup> {
        vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]
    }

    /// A `ServerConfig` builder with exactly `groups` and `versions`.
    ///
    /// # Errors
    ///
    /// The rustls error when no cipher suite serves `versions`.
    pub fn server_builder(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
        super::server_builder(provider_with(groups), versions)
    }

    /// A `ClientConfig` builder with exactly `groups` and `versions`.
    ///
    /// # Errors
    ///
    /// As for [`server_builder`].
    pub fn client_builder(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error> {
        super::client_builder(provider_with(groups), versions)
    }

    /// The quinn client config of a test peer, from `tls`, which may carry
    /// any groups.
    ///
    /// # Errors
    ///
    /// quinn's error when `tls` offers no cipher suite QUIC can start with.
    #[cfg(feature = "quic")]
    pub fn quinn_client_config(
        tls: ClientConfig,
    ) -> Result<quinn::ClientConfig, quinn::crypto::rustls::NoInitialCipherSuite> {
        super::quinn_client_config(tls)
    }

    /// A group that a server lists as X25519MLKEM768 and that answers with
    /// a `ServerHello` naming X25519, to test a client's refusal of a server
    /// that selects a group it did not offer.
    #[derive(Debug)]
    struct SelectsX25519;

    /// A server group named X25519MLKEM768 whose `ServerHello` names X25519,
    /// which a node client must refuse.
    #[must_use]
    pub fn selects_x25519() -> &'static dyn SupportedKxGroup {
        &SelectsX25519
    }

    impl SupportedKxGroup for SelectsX25519 {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
            X25519MLKEM768.start()
        }

        fn start_and_complete(
            &self,
            _client_share: &[u8],
        ) -> Result<CompletedKeyExchange, rustls::Error> {
            let x25519 = kx_group::X25519.start()?;
            Ok(CompletedKeyExchange {
                group: NamedGroup::X25519,
                pub_key: x25519.pub_key().to_vec(),
                secret: SharedSecret::from(&[0u8; X25519_LEN][..]),
            })
        }

        fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
            None
        }

        fn name(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::{AlertDescription, PeerIncompatible};

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    const NAME: &str = "node.example";

    /// The config `server` builds around a fresh self-signed certificate for
    /// `name`, and the root store that trusts it.
    fn self_signed(
        name: &str,
        server: ConfigBuilder<ServerConfig, WantsVerifier>,
    ) -> Result<(Arc<ServerConfig>, rustls::RootCertStore), Box<dyn std::error::Error + Send + Sync>>
    {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let config = server.with_no_client_auth().with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
        )?;
        Ok((Arc::new(config), roots))
    }

    /// The rustls error inside a tokio-rustls handshake error.
    fn rustls_error(error: &std::io::Error) -> Option<&rustls::Error> {
        error.get_ref()?.downcast_ref::<rustls::Error>()
    }

    /// The outcome of one handshake: each side's error, or the group and
    /// protocol version it negotiated.
    struct Outcome {
        server: Result<(NamedGroup, ProtocolVersion), std::io::Error>,
        client: Result<(NamedGroup, ProtocolVersion), std::io::Error>,
    }

    fn negotiated(state: &rustls::CommonState) -> std::io::Result<(NamedGroup, ProtocolVersion)> {
        let group = state
            .negotiated_key_exchange_group()
            .ok_or_else(|| std::io::Error::other("no group negotiated"))?;
        let version = state
            .protocol_version()
            .ok_or_else(|| std::io::Error::other("no version negotiated"))?;
        Ok((group.name(), version))
    }

    /// Runs one handshake between `server` and `client` over an in-memory
    /// duplex stream, then a one-byte write so a refused handshake on either
    /// side reaches the other.
    async fn handshake(
        server: Arc<ServerConfig>,
        client: ClientConfig,
    ) -> Result<Outcome, Box<dyn std::error::Error + Send + Sync>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let name = rustls::pki_types::ServerName::try_from(NAME)?;
        let (server, client) = tokio::join!(
            async move {
                let mut stream = acceptor.accept(server_io).await?;
                let state = negotiated(stream.get_ref().1)?;
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                Ok((state, stream))
            },
            async move {
                let mut stream = connector.connect(name, client_io).await?;
                let state = negotiated(stream.get_ref().1)?;
                stream.write_all(b"x").await?;
                stream.flush().await?;
                Ok((state, stream))
            }
        );
        // Each future hands its stream back, so neither end drops while the
        // other still writes: a TLS 1.3 server writes its session tickets
        // after the client's Finished, and a dropped peer turns that write
        // into `BrokenPipe`.
        Ok(Outcome {
            server: server.map(|(state, _stream)| state),
            client: client.map(|(state, _stream)| state),
        })
    }

    fn client_trusting(
        builder: ConfigBuilder<ClientConfig, WantsVerifier>,
        roots: rustls::RootCertStore,
    ) -> ClientConfig {
        builder.with_root_certificates(roots).with_no_client_auth()
    }

    /// A client share, its ML-KEM decapsulation key, and its X25519 key
    /// exchange.
    type ClientShare = (
        Vec<u8>,
        mlkem768::DecapsulationKey,
        Box<dyn ActiveKeyExchange>,
    );

    /// A client share whose halves the test holds: the ML-KEM key pair and
    /// the X25519 key exchange.
    fn client_share() -> Result<ClientShare, Box<dyn std::error::Error + Send + Sync>> {
        let pair = mlkem768::generate()?;
        let x25519 = kx_group::X25519.start()?;
        let mut share = pair.encapsulation_key.to_vec();
        share.extend_from_slice(x25519.pub_key());
        Ok((share, pair.decapsulation_key, x25519))
    }

    #[test]
    fn share_lengths_are_rfc_10024() {
        assert_eq!(CLIENT_SHARE_LEN, 1216);
        assert_eq!(SERVER_SHARE_LEN, 1120);
        assert_eq!(SHARED_SECRET_LEN, 64);
    }

    #[test]
    fn group_is_x25519mlkem768_in_tls13_only() {
        assert_eq!(X25519MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(X25519MLKEM768.name()), 0x11EC);
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519MLKEM768.ffdhe_group().is_none());
    }

    #[test]
    fn client_share_is_encapsulation_key_then_x25519() -> TestResult {
        let active = X25519MLKEM768.start()?;
        assert_eq!(active.pub_key().len(), CLIENT_SHARE_LEN);
        assert_eq!(active.group(), NamedGroup::X25519MLKEM768);
        assert!(
            active.hybrid_component().is_none(),
            "the client would also offer a classical share"
        );
        // The server takes the first 1,184 bytes as the encapsulation key: a
        // share that put X25519 first would fail the modulus check or decrypt
        // to a different secret.
        let server = X25519MLKEM768.start_and_complete(active.pub_key())?;
        let client = active.complete(&server.pub_key)?;
        assert!(
            client.secret_bytes() == server.secret.secret_bytes(),
            "client and server derived different secrets"
        );
        Ok(())
    }

    #[test]
    fn server_share_is_ciphertext_then_x25519_and_secret_is_mlkem_then_x25519() -> TestResult {
        let (share, decapsulation_key, x25519) = client_share()?;
        let server = X25519MLKEM768.start_and_complete(&share)?;
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);
        let (ciphertext, x25519_share) = server.pub_key.split_at(mlkem768::CIPHERTEXT_LEN);
        let mlkem_secret = decapsulation_key.decapsulate(ciphertext)?;
        let x25519_secret = x25519.complete(x25519_share)?;
        let secret = server.secret.secret_bytes();
        assert_eq!(secret.len(), SHARED_SECRET_LEN);
        assert!(
            secret[..mlkem768::SHARED_SECRET_LEN] == mlkem_secret[..],
            "the first 32 bytes are not the ML-KEM secret"
        );
        assert!(
            secret[mlkem768::SHARED_SECRET_LEN..] == *x25519_secret.secret_bytes(),
            "the last 32 bytes are not the X25519 secret"
        );
        Ok(())
    }

    #[test]
    fn server_refuses_a_client_share_of_another_length() -> TestResult {
        let (share, _, _) = client_share()?;
        for len in [CLIENT_SHARE_LEN - 1, CLIENT_SHARE_LEN + 1] {
            let mut wrong = share.clone();
            wrong.resize(len, 7);
            assert_eq!(
                X25519MLKEM768.start_and_complete(&wrong).err(),
                Some(INVALID_KEY_SHARE),
                "a {len}-byte share was accepted"
            );
        }
        Ok(())
    }

    #[test]
    fn server_refuses_an_encapsulation_key_that_fails_the_modulus_check() -> TestResult {
        let (mut share, _, _) = client_share()?;
        // The first 12-bit coefficient becomes q = 3329 (FIPS 203 §7.2).
        share[0] = 0x01;
        share[1] = (share[1] & 0xF0) | 0x0D;
        assert_eq!(
            X25519MLKEM768.start_and_complete(&share).err(),
            Some(INVALID_KEY_SHARE)
        );
        Ok(())
    }

    #[test]
    fn server_refuses_an_all_zero_x25519_share() -> TestResult {
        let (mut share, _, _) = client_share()?;
        share[mlkem768::ENCAPSULATION_KEY_LEN..].fill(0);
        assert_eq!(
            X25519MLKEM768.start_and_complete(&share).err(),
            Some(INVALID_KEY_SHARE)
        );
        Ok(())
    }

    #[test]
    fn client_refuses_a_server_share_of_another_length() -> TestResult {
        for len in [SERVER_SHARE_LEN - 1, SERVER_SHARE_LEN + 1] {
            let active = X25519MLKEM768.start()?;
            let server = X25519MLKEM768.start_and_complete(active.pub_key())?;
            let mut wrong = server.pub_key;
            wrong.resize(len, 7);
            assert_eq!(
                active.complete(&wrong).err(),
                Some(INVALID_KEY_SHARE),
                "a {len}-byte share was accepted"
            );
        }
        Ok(())
    }

    #[test]
    fn node_builders_name_only_x25519mlkem768_and_website_lists_it_first() -> TestResult {
        let names = |groups: &[&'static dyn SupportedKxGroup]| -> Vec<NamedGroup> {
            groups.iter().map(|g| g.name()).collect()
        };
        let (server, roots) = self_signed(NAME, node_server_builder()?)?;
        assert_eq!(
            names(&server.crypto_provider().kx_groups),
            [NamedGroup::X25519MLKEM768]
        );
        let client = client_trusting(node_client_builder()?, roots);
        assert_eq!(
            names(&client.crypto_provider().kx_groups),
            [NamedGroup::X25519MLKEM768]
        );
        Ok(())
    }

    /// A fresh self-signed certificate chain for `name` and its key.
    fn chain_and_key(
        name: &str,
    ) -> Result<
        (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
        Ok((
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
        ))
    }

    /// A [`NodeTls`] serving a fresh self-signed certificate for `name`.
    fn node_tls(name: &str) -> Result<NodeTls, Box<dyn std::error::Error + Send + Sync>> {
        let (certs, key) = chain_and_key(name)?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)?;
        let resolver = rustls::sign::SingleCertAndKey::from(rustls::sign::CertifiedKey::new(
            certs,
            signing_key,
        ));
        Ok(NodeTls::new(Arc::new(resolver))?)
    }

    #[test]
    fn node_tls_names_only_x25519mlkem768_and_offers_h2_then_http11() -> TestResult {
        let node = node_tls(NAME)?;
        assert_eq!(node.group_names(), [NamedGroup::X25519MLKEM768]);
        assert_eq!(
            node.alpn_protocols(),
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn website_tls_lists_x25519mlkem768_first_and_offers_no_alpn() -> TestResult {
        let (certs, key) = chain_and_key(NAME)?;
        let website = WebsiteTls::new(certs, key)?;
        assert_eq!(
            website.group_names(),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
        assert_eq!(website.alpn_protocols(), [] as [Vec<u8>; 0]);
        Ok(())
    }

    #[test]
    fn node_tls_debug_prints_no_key_byte() -> TestResult {
        assert_eq!(format!("{:?}", node_tls(NAME)?), "NodeTls");
        Ok(())
    }

    #[test]
    fn website_tls_debug_prints_no_key_byte() -> TestResult {
        let (certs, key) = chain_and_key(NAME)?;
        assert_eq!(format!("{:?}", WebsiteTls::new(certs, key)?), "WebsiteTls");
        Ok(())
    }

    /// A handshake through [`NodeTls::accept`] negotiates X25519MLKEM768 in
    /// TLS 1.3 with a node client.
    #[tokio::test]
    async fn node_tls_accept_negotiates_x25519mlkem768_in_tls13() -> TestResult {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (certs, key) = chain_and_key(NAME)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certs[0].clone())?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)?;
        let node = NodeTls::new(Arc::new(rustls::sign::SingleCertAndKey::from(
            rustls::sign::CertifiedKey::new(certs, signing_key),
        )))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_trusting(
            node_client_builder()?,
            roots,
        )));
        let name = rustls::pki_types::ServerName::try_from(NAME)?;
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let (server, client) = tokio::join!(
            async move {
                let mut stream = node.accept(server_io).await?;
                let state = negotiated(stream.get_ref().1)?;
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                Ok::<_, std::io::Error>((state, stream))
            },
            async move {
                let mut stream = connector.connect(name, client_io).await?;
                let state = negotiated(stream.get_ref().1)?;
                stream.write_all(b"x").await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>((state, stream))
            }
        );
        let expected = (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3);
        assert_eq!(server?.0, expected);
        assert_eq!(client?.0, expected);
        Ok(())
    }

    #[tokio::test]
    async fn node_client_and_server_negotiate_x25519mlkem768_in_tls13() -> TestResult {
        let (server, roots) = self_signed(NAME, node_server_builder()?)?;
        let outcome = handshake(server, client_trusting(node_client_builder()?, roots)).await?;
        let expected = (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3);
        assert_eq!(outcome.server?, expected);
        assert_eq!(outcome.client?, expected);
        Ok(())
    }

    #[tokio::test]
    async fn node_server_refuses_tls12() -> TestResult {
        let (server, roots) = self_signed(NAME, node_server_builder()?)?;
        let client = client_trusting(
            testing::client_builder(testing::classical_groups(), &[&rustls::version::TLS12])?,
            roots,
        );
        let outcome = handshake(server, client).await?;
        let server_error = outcome.server.err().ok_or("the node accepted TLS 1.2")?;
        assert!(
            matches!(
                rustls_error(&server_error),
                Some(rustls::Error::PeerIncompatible(_))
            ),
            "{server_error}"
        );
        let client_error = outcome.client.err().ok_or("the client connected")?;
        assert_eq!(
            rustls_error(&client_error),
            Some(&rustls::Error::AlertReceived(
                AlertDescription::ProtocolVersion
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn node_server_refuses_tls13_without_x25519mlkem768() -> TestResult {
        let (server, roots) = self_signed(NAME, node_server_builder()?)?;
        let client = client_trusting(
            testing::client_builder(testing::classical_groups(), TLS13_ONLY)?,
            roots,
        );
        let outcome = handshake(server, client).await?;
        let server_error = outcome
            .server
            .err()
            .ok_or("the node accepted a classical group")?;
        assert_eq!(
            rustls_error(&server_error),
            Some(&rustls::Error::PeerIncompatible(
                PeerIncompatible::NoKxGroupsInCommon
            ))
        );
        let client_error = outcome.client.err().ok_or("the client connected")?;
        assert_eq!(
            rustls_error(&client_error),
            Some(&rustls::Error::AlertReceived(
                AlertDescription::HandshakeFailure
            ))
        );
        Ok(())
    }

    /// §9.13: a browser may list classical groups beside X25519MLKEM768, and
    /// the node still selects X25519MLKEM768. This client lists X25519 first
    /// and sends its one key share for X25519, so the node asks for the
    /// hybrid share with a `HelloRetryRequest`.
    #[tokio::test]
    async fn node_server_selects_x25519mlkem768_when_a_classical_group_is_listed_first()
    -> TestResult {
        let (server, roots) = self_signed(NAME, node_server_builder()?)?;
        let client = client_trusting(
            testing::client_builder(vec![kx_group::X25519, X25519MLKEM768], TLS13_ONLY)?,
            roots,
        );
        let outcome = handshake(server, client).await?;
        let expected = (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3);
        assert_eq!(outcome.server?, expected);
        assert_eq!(outcome.client?, expected);
        Ok(())
    }

    #[tokio::test]
    async fn node_client_refuses_a_server_that_selects_x25519() -> TestResult {
        let (server, roots) = self_signed(
            NAME,
            testing::server_builder(vec![testing::selects_x25519()], TLS13_ONLY)?,
        )?;
        let outcome = handshake(server, client_trusting(node_client_builder()?, roots)).await?;
        let client_error = outcome.client.err().ok_or("the client accepted X25519")?;
        assert_eq!(
            rustls_error(&client_error),
            Some(&rustls::Error::PeerMisbehaved(
                PeerMisbehaved::WrongGroupForKeyShare
            ))
        );
        let server_error = outcome.server.err().ok_or("the server connected")?;
        assert_eq!(
            rustls_error(&server_error),
            Some(&rustls::Error::AlertReceived(
                AlertDescription::IllegalParameter
            ))
        );
        Ok(())
    }

    /// Serves a [`WebsiteTls`] for a fresh self-signed certificate of
    /// [`NAME`] on a loopback listener, with a service that answers an
    /// upgrade request `101 Switching Protocols` and reports on the returned
    /// channel whether the upgrade then completed, and answers any other
    /// request `200`. Returns the address, the roots that trust the
    /// certificate, the shutdown token and the channel.
    async fn serve_website() -> Result<
        (
            SocketAddr,
            rustls::RootCertStore,
            CancellationToken,
            tokio::sync::mpsc::UnboundedReceiver<bool>,
        ),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let (certs, key) = chain_and_key(NAME)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certs[0].clone())?;
        let website = WebsiteTls::new(certs, key)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let shutdown = CancellationToken::new();
        let (reports, upgrades) = tokio::sync::mpsc::unbounded_channel();
        let service = move |_peer: SocketAddr| {
            let reports = reports.clone();
            hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let reports = reports.clone();
                async move {
                    let empty = http_body_util::Empty::<bytes::Bytes>::new();
                    if !request.headers().contains_key(hyper::header::UPGRADE) {
                        return Response::builder().status(200).body(empty);
                    }
                    let upgrade = hyper::upgrade::on(&mut request);
                    tokio::spawn(async move {
                        let _ = reports.send(upgrade.await.is_ok());
                    });
                    Response::builder()
                        .status(hyper::StatusCode::SWITCHING_PROTOCOLS)
                        .header(hyper::header::CONNECTION, "upgrade")
                        .header(hyper::header::UPGRADE, "websocket")
                        .body(empty)
                }
            })
        };
        tokio::spawn(website.serve(listener, service, shutdown.clone()));
        Ok((addr, roots, shutdown, upgrades))
    }

    /// A TLS connection from `client` to `addr`, for [`NAME`].
    async fn connect(
        addr: SocketAddr,
        client: ClientConfig,
    ) -> Result<
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let name = rustls::pki_types::ServerName::try_from(NAME)?;
        Ok(tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await?)
    }

    /// §10.12.11 through the surface's one consumer, `WebsiteTls::serve`: a
    /// node client negotiates X25519MLKEM768, a classical client X25519, both
    /// in TLS 1.3, and a TLS 1.2 client is refused.
    #[tokio::test]
    async fn website_serve_negotiates_x25519mlkem768_or_a_classical_group_in_tls13_only()
    -> TestResult {
        let (addr, roots, shutdown, _upgraded) = serve_website().await?;
        let hybrid = connect(addr, client_trusting(node_client_builder()?, roots.clone())).await?;
        assert_eq!(
            negotiated(hybrid.get_ref().1)?,
            (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3)
        );
        let classical = connect(
            addr,
            client_trusting(
                testing::client_builder(testing::classical_groups(), TLS13_ONLY)?,
                roots.clone(),
            ),
        )
        .await?;
        assert_eq!(
            negotiated(classical.get_ref().1)?,
            (NamedGroup::X25519, ProtocolVersion::TLSv1_3)
        );
        let tls12 = connect(
            addr,
            client_trusting(
                testing::client_builder(testing::classical_groups(), &[&rustls::version::TLS12])?,
                roots,
            ),
        )
        .await;
        assert!(tls12.is_err(), "the website surface accepted TLS 1.2");
        shutdown.cancel();
        Ok(())
    }

    /// `WebsiteTls::serve` upgrades no connection: a WebSocket upgrade that
    /// the service answers `101` never completes, so no `/scp/v1` runs over
    /// the website surface, while a plain request on it is served.
    #[tokio::test]
    async fn website_serve_completes_no_upgrade() -> TestResult {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, roots, shutdown, mut upgraded) = serve_website().await?;

        let mut plain =
            connect(addr, client_trusting(node_client_builder()?, roots.clone())).await?;
        plain
            .write_all(b"GET / HTTP/1.1\r\nHost: node.example\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = Vec::new();
        let mut chunk = [0u8; 512];
        while !response.windows(4).any(|w| w == b"\r\n\r\n") {
            let read = plain.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..read]);
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );

        let mut socket = connect(addr, client_trusting(node_client_builder()?, roots)).await?;
        socket
            .write_all(
                b"GET /scp/v1 HTTP/1.1\r\nHost: node.example\r\nConnection: upgrade\r\n\
                  Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .await?;
        let completed = tokio::time::timeout(Duration::from_secs(10), upgraded.recv())
            .await?
            .ok_or("the service saw no upgrade request")?;
        assert!(!completed, "the website surface completed an upgrade");
        shutdown.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn website_server_gives_x25519mlkem768_to_a_node_client_and_x25519_to_a_classical_one()
    -> TestResult {
        let (website, roots) = self_signed(NAME, website_server_builder()?)?;
        let hybrid = handshake(
            Arc::clone(&website),
            client_trusting(node_client_builder()?, roots.clone()),
        )
        .await?;
        assert_eq!(
            hybrid.server?,
            (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3)
        );
        let classical = handshake(
            Arc::clone(&website),
            client_trusting(
                testing::client_builder(testing::classical_groups(), TLS13_ONLY)?,
                roots.clone(),
            ),
        )
        .await?;
        assert_eq!(
            classical.server?,
            (NamedGroup::X25519, ProtocolVersion::TLSv1_3)
        );
        let tls12 = handshake(
            website,
            client_trusting(
                testing::client_builder(testing::classical_groups(), &[&rustls::version::TLS12])?,
                roots,
            ),
        )
        .await?;
        assert!(
            tls12.server.is_err(),
            "the website surface accepted TLS 1.2"
        );
        Ok(())
    }
}
