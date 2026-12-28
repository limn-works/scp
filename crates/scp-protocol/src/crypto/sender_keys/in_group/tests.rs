//! SCP-407 criterion 4, tests 4a, 4b and 4d, for three direct-route
//! families.
//!
//! The epoch advance, the key request and the block notification each call
//! their tree-key verifier directly; the inner envelope's tests in
//! `envelope/inner/in_group/tests.rs` share the harness.
//!
//! The scenario (§9.7.1, "Current" and "The leaf map"): X sits at leaf 3
//! under K in epoch [`E`]. X's rotation Commit takes the group to `E + 1`
//! with X's leaf under K′, and makes K stale, so the merge closes X's entry
//! in `E`. Y sits at leaf 4.

use std::collections::BTreeMap;

use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};
use scp_did::{Identifier, SigningKeyId};

use super::*;
use crate::context::key_positions::{AttestedKey, LeafStanding, StaleCause};
use crate::context::tree_key::{LeafMap, LeafMapEntry, LeafStatus};
use crate::test_kel::key;

/// The result every test and helper of the harness returns.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The receiver's context.
pub const CONTEXT: &str = "ctx:in-group";
/// The epoch before X's rotation Commit.
pub const E: u64 = 7;
const X_LEAF: u32 = 3;
const Y_LEAF: u32 = 4;

/// A signed payload of one family, as its tree-key verifier reads it.
pub type Verify = Box<dyn Fn(&LeafMaps, HeldRef, &str) -> Result<(), TreeKeyError>>;

/// Signs one family's payload under `key` for `signer` over `context_id`,
/// naming epoch `epoch` where the payload has an epoch field.
pub type Sign = fn(&P256SecretKey, &str, &str, u64) -> TestResult<Verify>;

/// The low-`s` P-256 signature over `digest`.
pub(crate) fn sign_digest(key: &P256SecretKey, digest: &PreimageDigest) -> TestResult<[u8; 64]> {
    Ok(sign_prehash_rfc6979(key, digest.as_bytes())?)
}

/// The identities and keys of the scenario.
pub struct Scenario {
    x: Identifier,
    y: Identifier,
    k: P256SecretKey,
    k_prime: P256SecretKey,
    y_key: P256SecretKey,
}

impl Scenario {
    pub(crate) fn new() -> Self {
        Self {
            x: Identifier::from_bytes([0x11; 32]),
            y: Identifier::from_bytes([0x22; 32]),
            k: key(1),
            k_prime: key(2),
            y_key: key(3),
        }
    }

    fn entry(identifier: Identifier, key: &P256SecretKey, status: LeafStatus) -> LeafMapEntry {
        LeafMapEntry {
            identifier,
            active_key: key.public_key().to_compressed(),
            signature_key: Box::new([0x5A; crate::context::tree_key::LEAF_SIGNATURE_KEY_LEN]),
            status,
            closed: false,
        }
    }

    /// The map of epoch `E`: X under K and Y, both current.
    fn before(&self) -> TestResult<LeafMaps> {
        let mut maps = LeafMaps::default();
        maps.install(
            E,
            LeafMap::new(BTreeMap::from([
                (X_LEAF, Self::entry(self.x, &self.k, LeafStatus::Current)),
                (
                    Y_LEAF,
                    Self::entry(self.y, &self.y_key, LeafStatus::Current),
                ),
            ])),
        )?;
        Ok(maps)
    }

    /// The maps after the receiver merges X's rotation Commit to `E + 1`:
    /// X's leaf under K′ at `x_status`, and every earlier entry K holds
    /// closed, since the Commit makes K stale.
    fn after(&self, x_key: &P256SecretKey, x_status: LeafStatus) -> TestResult<LeafMaps> {
        let mut maps = self.before()?;
        let stale = self.k.public_key().to_compressed();
        maps.merge(
            E + 1,
            LeafMap::new(BTreeMap::from([
                (X_LEAF, Self::entry(self.x, x_key, x_status)),
                (
                    Y_LEAF,
                    Self::entry(self.y, &self.y_key, LeafStatus::Current),
                ),
            ])),
            |attested: AttestedKey<'_>| {
                if *attested.active_key == stale {
                    LeafStanding::Stale(StaleCause::NotCurrentInRole)
                } else {
                    LeafStanding::Current
                }
            },
        )?;
        Ok(maps)
    }

    fn x_name(&self) -> String {
        self.x.to_string()
    }

    /// The map of epoch `E`, for a family test outside this file.
    pub(crate) fn before_for_tests(&self) -> TestResult<LeafMaps> {
        self.before()
    }

    /// X's key K and identifier text, for a family test outside this file.
    pub(crate) fn x_for_tests(&self) -> (&P256SecretKey, String) {
        (&self.k, self.x_name())
    }
}

const fn at(epoch: u64, leaf_index: u32) -> HeldRef {
    HeldRef { epoch, leaf_index }
}

/// 4a: a payload signed under K′ before X's rotation Commit is rejected.
pub(crate) fn k_prime_before_rotation_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new();
    let verify = sign(&s.k_prime, &s.x_name(), CONTEXT, E)?;
    assert_eq!(
        verify(&s.before()?, at(E, X_LEAF), CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

/// 4a: a payload signed under K after X's rotation Commit is rejected.
pub(crate) fn k_after_rotation_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new();
    let maps = s.after(&s.k_prime, LeafStatus::Current)?;
    let verify = sign(&s.k, &s.x_name(), CONTEXT, E + 1)?;
    assert_eq!(
        verify(&maps, at(E + 1, X_LEAF), CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    let verify = sign(&s.k_prime, &s.x_name(), CONTEXT, E + 1)?;
    assert_eq!(verify(&maps, at(E + 1, X_LEAF), CONTEXT), Ok(()));
    Ok(())
}

/// 4a: a payload from X's old leaf decrypted under `E` is accepted when the
/// receiver processes it before merging the Commit, and rejected after.
pub(crate) fn old_leaf_before_merge_accepted_after_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new();
    let verify = sign(&s.k, &s.x_name(), CONTEXT, E)?;
    assert_eq!(verify(&s.before()?, at(E, X_LEAF), CONTEXT), Ok(()));
    assert_eq!(
        verify(
            &s.after(&s.k_prime, LeafStatus::Current)?,
            at(E, X_LEAF),
            CONTEXT
        ),
        Err(TreeKeyError::Closed {
            epoch: E,
            leaf_index: X_LEAF,
        })
    );
    Ok(())
}

/// 4b: Y's MLS message carrying a payload whose signer is X, with a
/// signature valid under X's key, is rejected.
pub(crate) fn payload_signer_not_sender_leaf_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new();
    let verify = sign(&s.k, &s.x_name(), CONTEXT, E)?;
    let maps = s.before()?;
    assert_eq!(verify(&maps, at(E, X_LEAF), CONTEXT), Ok(()));
    assert_eq!(
        verify(&maps, at(E, Y_LEAF), CONTEXT),
        Err(TreeKeyError::SignerMismatch)
    );
    Ok(())
}

/// 4d: a stale leaf's direct sends are rejected from the recording Commit
/// on: the Commit to `E + 1` records X's leaf stale.
pub(crate) fn stale_leaf_rejected_from_recording_commit(sign: Sign) -> TestResult {
    let s = Scenario::new();
    let maps = s.after(&s.k_prime, LeafStatus::Stale)?;
    let verify = sign(&s.k_prime, &s.x_name(), CONTEXT, E + 1)?;
    assert_eq!(
        verify(&maps, at(E + 1, X_LEAF), CONTEXT),
        Err(TreeKeyError::Stale {
            epoch: E + 1,
            leaf_index: X_LEAF,
        })
    );
    Ok(())
}

/// 4d: before the recording Commit, the same leaf's sends are accepted.
pub(crate) fn stale_leaf_accepted_before_recording_commit(sign: Sign) -> TestResult {
    let s = Scenario::new();
    let verify = sign(&s.k, &s.x_name(), CONTEXT, E)?;
    assert_eq!(verify(&s.before()?, at(E, X_LEAF), CONTEXT), Ok(()));
    Ok(())
}

/// The payload is bound to the receiver's context: verified under another,
/// it fails with `refused`, the family's error for it.
pub(crate) fn other_context_rejected(sign: Sign, refused: TreeKeyError) -> TestResult {
    let s = Scenario::new();
    let verify = sign(&s.k, &s.x_name(), CONTEXT, E)?;
    assert_eq!(
        verify(&s.before()?, at(E, X_LEAF), "ctx:another"),
        Err(refused)
    );
    Ok(())
}

/// One `#[test]` per scenario step for the family `sign` signs.
macro_rules! family_tests {
    ($sign:expr, $other_context:expr) => {
        #[test]
        fn k_prime_before_rotation_rejected() -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::k_prime_before_rotation_rejected($sign)
        }

        #[test]
        fn k_after_rotation_rejected() -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::k_after_rotation_rejected($sign)
        }

        #[test]
        fn old_leaf_before_merge_accepted_after_rejected()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::old_leaf_before_merge_accepted_after_rejected(
                $sign,
            )
        }

        #[test]
        fn payload_signer_not_sender_leaf_rejected()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::payload_signer_not_sender_leaf_rejected(
                $sign,
            )
        }

        #[test]
        fn stale_leaf_rejected_from_recording_commit()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::stale_leaf_rejected_from_recording_commit(
                $sign,
            )
        }

        #[test]
        fn stale_leaf_accepted_before_recording_commit()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::stale_leaf_accepted_before_recording_commit(
                $sign,
            )
        }

        #[test]
        fn other_context_rejected() -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::other_context_rejected(
                $sign,
                $other_context,
            )
        }
    };
}
pub(crate) use family_tests;

fn sign_epoch_advance(
    key: &P256SecretKey,
    signer: &str,
    context_id: &str,
    epoch: u64,
) -> TestResult<Verify> {
    let digest = epoch_advance_digest(&EpochAdvancePreimage {
        context_id,
        sender_did: signer,
        epoch,
        signer_key_ref: SigningKeyId::Active,
    })?;
    let advance = SenderKeyEpochAdvance {
        sender_did: signer.to_owned(),
        epoch,
        signer_key_ref: SigningKeyId::Active,
        signature: sign_digest(key, &digest)?,
    };
    Ok(Box::new(move |maps, at, context_id| {
        verify_epoch_advance_in_group(&advance, maps, at, context_id)
    }))
}

fn sign_key_request(
    key: &P256SecretKey,
    signer: &str,
    context_id: &str,
    epoch: u64,
) -> TestResult<Verify> {
    let wrapping_pubkey = P256Point::try_from(
        crate::test_kel::key(9)
            .public_key()
            .to_uncompressed()
            .as_slice(),
    )?;
    let nonce = [0x6B; REQUEST_NONCE_SIZE];
    let digest = key_request_digest(&KeyRequestPreimage {
        context_id,
        requester_did: signer,
        sender_did: "scp:holder",
        epoch,
        wrapping_pubkey: &wrapping_pubkey,
        nonce: &nonce,
        timestamp: 1_700_000_000,
    })?;
    let request = SenderKeyRequest {
        requester_did: signer.to_owned(),
        sender_did: "scp:holder".to_owned(),
        epoch,
        wrapping_pubkey,
        nonce,
        timestamp: 1_700_000_000,
        signature: sign_digest(key, &digest)?,
    };
    Ok(Box::new(move |maps, at, context_id| {
        verify_key_request_in_group(&request, maps, at, context_id)
    }))
}

fn sign_block_notification(
    key: &P256SecretKey,
    signer: &str,
    context_id: &str,
    _epoch: u64,
) -> TestResult<Verify> {
    let digest = block_notification_digest(&BlockNotificationPreimage {
        context_id,
        blocker: signer,
        blocked: "scp:blocked",
        signing_key_id: SigningKeyId::Active,
        timestamp: 1_700_000_000_000,
    })?;
    let notification = BlockNotification {
        notification_type: "block".to_owned(),
        blocker: signer.to_owned(),
        blocked: "scp:blocked".to_owned(),
        signing_key_id: SigningKeyId::Active,
        timestamp: 1_700_000_000_000,
        signature: sign_digest(key, &digest)?,
    };
    Ok(Box::new(move |maps, at, context_id| {
        verify_block_notification_in_group(&notification, maps, at, context_id)
    }))
}

mod epoch_advance {
    super::family_tests!(
        super::sign_epoch_advance,
        crate::context::tree_key::TreeKeyError::SignatureInvalid
    );
}

mod key_request {
    super::family_tests!(
        super::sign_key_request,
        crate::context::tree_key::TreeKeyError::SignatureInvalid
    );
}

mod block_notification {
    super::family_tests!(
        super::sign_block_notification,
        crate::context::tree_key::TreeKeyError::SignatureInvalid
    );
}

/// The new key-request preimage binds `context_id` as its first field, so
/// it differs from main's six-field preimage over the same fields, and two
/// contexts give two digests.
#[test]
fn key_request_digest_binds_context_id() -> TestResult {
    let wrapping_pubkey = P256Point::try_from(key(9).public_key().to_uncompressed().as_slice())?;
    let nonce = [0x6B; REQUEST_NONCE_SIZE];
    let preimage = |context_id| KeyRequestPreimage {
        context_id,
        requester_did: "scp:requester",
        sender_did: "scp:holder",
        epoch: 3,
        wrapping_pubkey: &wrapping_pubkey,
        nonce: &nonce,
        timestamp: 1_700_000_000,
    };
    let here = key_request_digest(&preimage(CONTEXT))?;
    assert_ne!(here, key_request_digest(&preimage("ctx:another"))?);
    let without = crate::crypto::sender_keys::key_protocol_verify::compute_request_hash(
        "scp:requester",
        "scp:holder",
        &wrapping_pubkey,
        &nonce,
        crate::crypto::sender_keys::key_protocol_verify::RequestHashInput {
            epoch: 3,
            requested_at: 1_700_000_000,
        },
    )?;
    assert_ne!(here.as_bytes().as_slice(), without.as_slice());
    Ok(())
}
