//! Shared test helpers for the `event_log` module.
//!
//! Consolidates helper functions previously duplicated across `tree.rs`,
//! `proof.rs`, `checkpoint.rs`, and `metrics.rs` test modules.

use ed25519_dalek::Signer;

use super::tree::{GENESIS_PREV_HASH, compute_event_canonical_hash};
use super::{Event, EventLog, EventPayload, EventType};
use crate::DID;
use crate::tree;

/// Creates an Ed25519 signing keypair and returns (`verifying_key`, `signing_key`).
#[must_use]
pub fn test_keypair() -> (ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey) {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let verifying_key = signing_key.verifying_key();
    (verifying_key, signing_key)
}

/// Encodes a public key as a test DID (`did:key:<hex>`).
///
/// Returns `DID` (the newtype wrapper) for consistency across all callers.
#[must_use]
pub fn did_from_pubkey(verifying_key: &ed25519_dalek::VerifyingKey) -> DID {
    let hex: String = verifying_key
        .as_bytes()
        .iter()
        .fold(String::new(), |mut acc, b| {
            use std::fmt::Write;
            let _ = write!(acc, "{b:02x}");
            acc
        });
    format!("did:key:{hex}").into()
}

/// Signs an event and returns it with the signature populated.
///
/// Accepts `&str` for `actor_did` since `DID` derefs to `str`.
#[must_use]
pub fn sign_event(
    event_type: EventType,
    actor_did: &str,
    timestamp: u64,
    sequence: u64,
    payload: Vec<u8>,
    prev_hash: [u8; 32],
    signing_key: &ed25519_dalek::SigningKey,
) -> Event {
    let mut event = Event {
        event_type,
        actor_did: actor_did.into(),
        timestamp,
        sequence,
        payload: EventPayload { data: payload },
        prev_hash,
        signature: Vec::new(),
    };

    let canonical_hash = compute_event_canonical_hash(&event);
    let signature = signing_key.sign(&canonical_hash);
    event.signature = signature.to_bytes().to_vec();

    event
}

/// Computes a leaf hash with the 0x00 domain separation prefix (RFC 6962).
///
/// # Panics
///
/// Panics if event serialization fails.
#[must_use]
pub fn leaf_hash_from_event(event: &Event) -> [u8; 32] {
    let serialized = rmp_serde::to_vec(event).expect("event serialization should succeed");
    crate::tree::rfc6962_leaf_hash(&serialized)
}

/// A test-only [`EventLogSigner`](crate::EventLogSigner) that wraps an Ed25519 signing key directly.
///
/// Replaces `InMemoryKeyCustody` for tests within scp-event-log, which cannot
/// depend on scp-platform.
pub struct TestSigner {
    signing_key: ed25519_dalek::SigningKey,
}

impl Default for TestSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl TestSigner {
    /// Creates a new `TestSigner` with a freshly generated Ed25519 keypair.
    #[must_use]
    pub fn new() -> Self {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
        Self { signing_key }
    }

    /// Returns the verifying (public) key for manual signature verification.
    #[must_use]
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }
}

#[async_trait::async_trait]
impl crate::EventLogSigner for TestSigner {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, scp_crypto::CustodyFailure> {
        let sig = self.signing_key.sign(message);
        Ok(sig.to_bytes().to_vec())
    }
}

/// Builds an event log with `n` events and returns the log and leaf hashes.
///
/// # Panics
///
/// Panics if event append fails.
#[must_use]
pub fn build_test_log(n: u64) -> (EventLog, Vec<[u8; 32]>) {
    let (verifying_key, signing_key) = test_keypair();
    let did = did_from_pubkey(&verifying_key);
    let mut log = EventLog::new("ctx-test".to_owned());
    let mut prev_hash = GENESIS_PREV_HASH;
    let mut leaf_hashes = Vec::new();

    for i in 0..n {
        let event = sign_event(
            EventType::MessageSent,
            &did,
            1_000_000 + i,
            i,
            format!("message {i}").into_bytes(),
            prev_hash,
            &signing_key,
        );
        tree::append(&mut log, &event).expect("append should succeed");
        let leaf_hash = leaf_hash_from_event(&event);
        leaf_hashes.push(leaf_hash);
        prev_hash = leaf_hash;
    }

    (log, leaf_hashes)
}

/// Builds a `"#ctx"` leaf at `sequence` chained to `prev_hash`.
///
/// The leaf comes from
/// [`leaf::Event::context_leaf`](crate::leaf::Event::context_leaf), the
/// constructor a running context uses: a `ContextCreated` leaf with an empty
/// payload, `timestamp` 1700000000, and the fixed identifier of 32 `0x5c`
/// bytes as its actor.
///
/// For a test that needs a leaf at a position and nothing else; the
/// governance state tests in `scp-protocol` apply it as a leaf the state
/// ignores.
///
/// # Panics
///
/// Never: the empty payload is within the 4-byte length prefix, the only
/// input `context_leaf` refuses.
#[must_use]
pub fn context_leaf_at(sequence: u64, prev_hash: [u8; 32]) -> crate::leaf::Event {
    crate::leaf::Event::context_leaf(crate::leaf::ContextLeafInputs {
        event_type: EventType::ContextCreated,
        actor_did: crate::leaf::Actor::Identity(scp_did::Identifier::from_bytes([0x5c; 32])),
        timestamp: 1_700_000_000,
        sequence,
        payload: EventPayload::default(),
        prev_hash,
    })
    .expect("an empty payload fits the 4-byte length prefix")
}
