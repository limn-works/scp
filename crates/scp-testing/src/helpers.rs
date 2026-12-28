//! Shared test helpers for integration tests.
//!
//! Replicates test doubles that are private to `scp-node`'s `#[cfg(test)]`
//! module, making them available to cross-crate integration tests in
//! `scp-testing`.
//!
//! # Provided helpers
//!
//! - [`SucceedingTlsProvider`] — mock TLS provider returning self-signed certs
//! - [`FailingTlsProvider`] — mock TLS provider that always fails
//! - [`MockNatStrategy`] — returns a pre-configured [`ReachabilityTier`]
//! - [`FailingNatStrategy`] — NAT strategy that always fails
//! - [`make_test_dht`] — creates a `DidDht` with in-memory DHT client
//! - [`test_node_config`] — fully-configured domain-mode `NodeConfig`
//! - [`test_no_domain_node_config`] — no-domain mode `NodeConfig` with mock NAT
//! - [`create_test_identity`] — creates a test `ScpIdentity` + `DidDocument`
//! - [`wrapping_key_for`] — the MLKEM1024-P384 wrapping key a label names

#![forbid(unsafe_code)]

use std::sync::Arc;

use scp_clock::SystemClock;
use scp_dht::InMemoryDhtClient;
use scp_did::DidDocument;
use scp_identity::dht::DidDht;
use scp_identity::dht::ScpIdentity;
use scp_node::tls;
use scp_node::{
    DhtMode, IdentitySource, NatSlot, NatStrategy, NodeConfig, NodeError, Reach, ReachabilityTier,
    TlsProvider,
};
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::testing::InMemoryKeyCustody;
use scp_transport::native::storage::BlobStorageBackend;

/// The concrete `DidDht` type used in tests (in-memory DHT, system clock).
pub type TestDidDht = DidDht<InMemoryDhtClient, SystemClock>;

/// Creates a [`DidDht`] instance with in-memory DHT and signing capability.
///
/// The signing function is derived from the provided custody, enabling
/// `create()` and `publish()` operations in tests.
pub fn make_test_dht(custody: &Arc<InMemoryKeyCustody>) -> TestDidDht {
    DidDht::with_in_memory_custody(Arc::clone(custody))
}

/// Mock TLS provider that succeeds with a self-signed certificate.
///
/// Use this for domain-mode [`NodeConfig`] tests where actual ACME
/// provisioning is not needed.
pub struct SucceedingTlsProvider {
    /// The domain name for the self-signed certificate.
    pub domain: String,
}

impl TlsProvider for SucceedingTlsProvider {
    fn provision(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<tls::CertificateData, tls::TlsError>>
                + Send
                + '_,
        >,
    > {
        let domain = self.domain.clone();
        Box::pin(async move { tls::generate_self_signed(&domain) })
    }
}

/// Mock TLS provider that always fails (simulates ACME failure).
pub struct FailingTlsProvider;

impl TlsProvider for FailingTlsProvider {
    fn provision(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<tls::CertificateData, tls::TlsError>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async {
            Err(tls::TlsError::Acme(
                "ACME challenge failed (mock)".to_owned(),
            ))
        })
    }
}

/// Mock NAT strategy that returns a pre-configured [`ReachabilityTier`].
pub struct MockNatStrategy {
    /// The tier to return from [`NatStrategy::select_tier`].
    pub tier: ReachabilityTier,
}

impl NatStrategy for MockNatStrategy {
    fn select_tier(
        &self,
        _relay_port: u16,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ReachabilityTier, NodeError>> + Send + '_>,
    > {
        let tier = self.tier.clone();
        Box::pin(async move { Ok(tier) })
    }
}

/// Mock NAT strategy that always fails.
pub struct FailingNatStrategy;

impl NatStrategy for FailingNatStrategy {
    fn select_tier(
        &self,
        _relay_port: u16,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ReachabilityTier, NodeError>> + Send + '_>,
    > {
        Box::pin(async { Err(NodeError::Nat("all tiers failed".into())) })
    }
}

/// Creates a domain-mode [`NodeConfig`] with all required fields set
/// (ADR-052 flat-config equivalent of the former domain builder).
///
/// Uses in-memory backends and the default `TlsMode::SelfSigned` (the same
/// self-signed certificate [`SucceedingTlsProvider`] produces on a `Domain`
/// reach). The config opts into `DhtMode::Production` (M2 accepts `Disabled`
/// for every `Reach`, `Domain` included), which makes `Node::start` publish
/// through the in-memory `did_method` and fail the start if that publish fails.
/// Drive it with `Node::start_for_testing(test_node_config()).await`.
#[must_use]
pub fn test_node_config() -> NodeConfig<InMemoryKeyCustody, TestDidDht, InMemoryStorage> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let did_method = Arc::new(make_test_dht(&custody));
    NodeConfig {
        dht: DhtMode::Production,
        ..NodeConfig::defaults(
            Reach::Domain {
                domain: "test.example.com".to_owned(),
            },
            IdentitySource::Generate {
                custody,
                did_method,
            },
            InMemoryStorage::new(),
            // Durability-only blob arm, selected explicitly (SCP-CAPINJECT-010).
            BlobStorageBackend::in_memory(),
        )
    }
}

/// Creates a no-domain [`NodeConfig`] with a mock NAT strategy (ADR-052
/// flat-config equivalent of the former no-domain builder).
///
/// The provided [`ReachabilityTier`] determines how the node advertises itself
/// (`UPnP`, STUN, or Bridge), supplied via `NatSlot::Custom`. The config opts
/// into `DhtMode::Production` (M2 accepts `Disabled` for every `Reach`,
/// `NatTraversal` included).
/// Drive it with `Node::start_for_testing(test_no_domain_node_config(tier))`.
#[must_use]
pub fn test_no_domain_node_config(
    tier: ReachabilityTier,
) -> NodeConfig<InMemoryKeyCustody, TestDidDht, InMemoryStorage> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let did_method = Arc::new(make_test_dht(&custody));
    NodeConfig {
        dht: DhtMode::Production,
        nat: NatSlot::Custom(Arc::new(MockNatStrategy { tier })),
        ..NodeConfig::defaults(
            Reach::NatTraversal,
            IdentitySource::Generate {
                custody,
                did_method,
            },
            InMemoryStorage::new(),
            // Durability-only blob arm, selected explicitly (SCP-CAPINJECT-010).
            BlobStorageBackend::in_memory(),
        )
    }
}

/// Creates a test [`ScpIdentity`] and [`DidDocument`] using in-memory custody
/// and DHT.
///
/// Returns `(identity, document, custody)` for further test usage.
///
/// # Errors
///
/// Returns an error if identity creation fails (should not happen with
/// in-memory backends).
pub async fn create_test_identity()
-> Result<(ScpIdentity, DidDocument, Arc<InMemoryKeyCustody>), Box<dyn std::error::Error>> {
    let (identity, document, custody, _did_dht) = DidDht::create_in_memory().await?;
    Ok((identity, document, custody))
}

/// The MLKEM1024-P384 wrapping public key a label names.
///
/// It is the 1,665-byte key (`09-security-model.md` §9.5 "HPKE", §9.16.1) every
/// MLS group and `KeyPackage` fixture publishes in its leaf's `0xFF01` extension.
///
/// The seed is `SHA-256("scp-testing-wrapping-key:" ‖ label)`. `from_seed`
/// refuses only the all-zero seed (`scp_crypto::seed`), and a refused seed is
/// hashed again, so every label names a key without a panic path.
#[must_use]
pub fn wrapping_key_for(label: &str) -> scp_crypto::mlkem1024p384::MlKem1024P384PublicKey {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"scp-testing-wrapping-key:");
    hasher.update(label.as_bytes());
    let mut seed = zeroize::Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
    loop {
        if let Ok(key) = scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::from_seed(&seed) {
            return key.public_key();
        }
        seed = zeroize::Zeroizing::new(<[u8; 32]>::from(Sha256::digest(seed.as_slice())));
    }
}
