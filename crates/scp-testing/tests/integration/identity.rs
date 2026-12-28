#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::doc_markdown,
    clippy::clone_on_copy,
    clippy::redundant_clone
)]

//! B2: Identity integration tests.
//!
//! Tests DID creation, DID document construction,
//! and `SigningKeyId` variants using real
//! `InMemoryKeyCustody` and `InMemoryDhtClient` implementations.

use scp_did::{DidDocument, SigningKeyId};
use scp_identity::{DidDht, DidMethod, dht::ScpIdentity};
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::KeyCustody;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Creates an identity via `DidDht::create` and returns the identity + document.
async fn create_test_identity(custody: &InMemoryKeyCustody) -> (ScpIdentity, DidDocument) {
    let did_dht = DidDht::with_client(std::sync::Arc::new(scp_dht::InMemoryDhtClient::new()));
    let pre_rotation_custody = scp_platform::testing::InMemoryPreRotationCustody::new();
    let (identity, doc, _pre_rotation_handle) = did_dht
        .create(custody, &pre_rotation_custody)
        .await
        .expect("create identity");
    (identity, doc)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn did_creation() {
    let custody = InMemoryKeyCustody::new();
    let (identity, doc) = create_test_identity(&custody).await;

    // DID string must start with "did:dht:"
    assert!(
        identity.did.starts_with("did:dht:"),
        "DID must start with did:dht:, got: {}",
        identity.did
    );

    // Identity and active keys must be distinct handles.
    assert_ne!(
        identity.identity_key, identity.active_signing_key,
        "identity key and active key must be different handles"
    );

    // Document ID must match the DID string.
    assert_eq!(doc.id, identity.did);

    // Document must have at least #0 and #active verification methods.
    assert!(
        doc.verification_method.len() >= 2,
        "document must have at least identity and active VMs"
    );

    // Public keys must be retrievable.
    let id_pub = custody
        .public_key(&identity.identity_key)
        .await
        .expect("identity public key");
    assert_eq!(id_pub.as_bytes().len(), 32);
}

#[tokio::test]
async fn signing_key_id_variants() {
    assert_eq!(SigningKeyId::Active.as_fragment(), "#active");

    assert_eq!(SigningKeyId::Active.fragment(), "active");

    // Display.
    assert_eq!(format!("{}", SigningKeyId::Active), "#active");

    // Default is Active.
    assert_eq!(SigningKeyId::default(), SigningKeyId::Active);
}
