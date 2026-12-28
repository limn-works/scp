//! SCP-407 criterion 4, tests 4a, 4b and 4d, and PQ-014 criterion 1's
//! three forgeries, for three direct-route families.
//!
//! The composite epoch advance, key request and block notification each
//! call their tree-key verifier directly; the inner envelope's tests in
//! `envelope/inner/in_group/tests.rs` share the harness.
//!
//! The scenario (§9.7.1, "Current" and "The leaf map"): X sits at leaf 3
//! under K in epoch [`E`]. X's rotation Commit takes the group to `E + 1`
//! with X's leaf under K′, and makes K stale, so the merge closes X's entry
//! in `E`. Y sits at leaf 4.

use std::collections::BTreeMap;

use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, SigningKeyId};

use super::*;
use crate::context::key_positions::{AttestedKey, LeafStanding, StaleCause};
use crate::context::tree_key::{LeafMap, LeafMapEntry, LeafStatus};
use crate::crypto::forgeries::{Forgery, sign_active};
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

/// The signature a test puts on a family's preimage.
pub type Signer<'a> = &'a dyn Fn(&SignedPreimage) -> TestResult<ScpSignature>;

/// Builds one family's payload for `signer` over `context_id`, naming epoch
/// `epoch` where the payload has an epoch field, signed by the [`Signer`].
pub type Sign = fn(Signer<'_>, &str, &str, u64) -> TestResult<Verify>;

/// `key`'s genuine `#active` signature over the whole preimage.
pub(crate) fn sign_preimage(
    key: &CompositeSigningKey,
    preimage: &SignedPreimage,
) -> TestResult<ScpSignature> {
    sign_active(key, preimage.as_bytes())
}

/// Builds a family payload signed genuinely under `key`.
fn signed(
    sign: Sign,
    key: &CompositeSigningKey,
    signer: &str,
    context_id: &str,
    epoch: u64,
) -> TestResult<Verify> {
    sign(
        &|preimage| sign_preimage(key, preimage),
        signer,
        context_id,
        epoch,
    )
}

/// The identities and keys of the scenario.
pub struct Scenario {
    x: Identifier,
    y: Identifier,
    k: CompositeSigningKey,
    k_prime: CompositeSigningKey,
    y_key: CompositeSigningKey,
}

impl Scenario {
    pub(crate) fn new() -> TestResult<Self> {
        Ok(Self {
            x: Identifier::from_bytes([0x11; 32]),
            y: Identifier::from_bytes([0x22; 32]),
            k: key(1)?,
            k_prime: key(2)?,
            y_key: key(3)?,
        })
    }

    fn entry(
        identifier: Identifier,
        key: &CompositeSigningKey,
        status: LeafStatus,
    ) -> LeafMapEntry {
        LeafMapEntry {
            identifier,
            active_key: key.public_key(),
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
    fn after(&self, x_key: &CompositeSigningKey, x_status: LeafStatus) -> TestResult<LeafMaps> {
        let mut maps = self.before()?;
        let stale = self.k.public_key();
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
    pub(crate) fn x_for_tests(&self) -> (&CompositeSigningKey, String) {
        (&self.k, self.x_name())
    }
}

const fn at(epoch: u64, leaf_index: u32) -> HeldRef {
    HeldRef { epoch, leaf_index }
}

/// 4a: a payload signed under K′ before X's rotation Commit is rejected.
pub(crate) fn k_prime_before_rotation_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new()?;
    let verify = signed(sign, &s.k_prime, &s.x_name(), CONTEXT, E)?;
    assert_eq!(
        verify(&s.before()?, at(E, X_LEAF), CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

/// 4a: a payload signed under K after X's rotation Commit is rejected.
pub(crate) fn k_after_rotation_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new()?;
    let maps = s.after(&s.k_prime, LeafStatus::Current)?;
    let verify = signed(sign, &s.k, &s.x_name(), CONTEXT, E + 1)?;
    assert_eq!(
        verify(&maps, at(E + 1, X_LEAF), CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    let verify = signed(sign, &s.k_prime, &s.x_name(), CONTEXT, E + 1)?;
    assert_eq!(verify(&maps, at(E + 1, X_LEAF), CONTEXT), Ok(()));
    Ok(())
}

/// 4a: a payload from X's old leaf decrypted under `E` is accepted when the
/// receiver processes it before merging the Commit, and rejected after.
pub(crate) fn old_leaf_before_merge_accepted_after_rejected(sign: Sign) -> TestResult {
    let s = Scenario::new()?;
    let verify = signed(sign, &s.k, &s.x_name(), CONTEXT, E)?;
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
    let s = Scenario::new()?;
    let verify = signed(sign, &s.k, &s.x_name(), CONTEXT, E)?;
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
    let s = Scenario::new()?;
    let maps = s.after(&s.k_prime, LeafStatus::Stale)?;
    let verify = signed(sign, &s.k_prime, &s.x_name(), CONTEXT, E + 1)?;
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
    let s = Scenario::new()?;
    let verify = signed(sign, &s.k, &s.x_name(), CONTEXT, E)?;
    assert_eq!(verify(&s.before()?, at(E, X_LEAF), CONTEXT), Ok(()));
    Ok(())
}

/// The payload is bound to the receiver's context: verified under another,
/// it fails with `refused`, the family's error for it.
pub(crate) fn other_context_rejected(sign: Sign, refused: TreeKeyError) -> TestResult {
    let s = Scenario::new()?;
    let verify = signed(sign, &s.k, &s.x_name(), CONTEXT, E)?;
    assert_eq!(
        verify(&s.before()?, at(E, X_LEAF), "ctx:another"),
        Err(refused)
    );
    Ok(())
}

/// PQ-014 criterion 1: X's payload under `forgery` of K's signature is
/// rejected where K's genuine signature verifies.
pub(crate) fn forgery_rejected(sign: Sign, forgery: Forgery) -> TestResult {
    let s = Scenario::new()?;
    let maps = s.before()?;
    let verify = sign(
        &|preimage| forgery.sign(&s.k, preimage.as_bytes(), SignatureContext::Active),
        &s.x_name(),
        CONTEXT,
        E,
    )?;
    assert_eq!(
        verify(&maps, at(E, X_LEAF), CONTEXT),
        Err(TreeKeyError::SignatureInvalid),
        "{forgery:?}"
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
        fn signature_over_digest_rejected()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::forgery_rejected(
                $sign,
                $crate::crypto::forgeries::Forgery::OverDigest,
            )
        }

        #[test]
        fn signature_under_other_context_string_rejected()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::forgery_rejected(
                $sign,
                $crate::crypto::forgeries::Forgery::OtherContext,
            )
        }

        #[test]
        fn signature_p384_part_only_rejected()
        -> $crate::crypto::sender_keys::in_group::tests::TestResult {
            $crate::crypto::sender_keys::in_group::tests::forgery_rejected(
                $sign,
                $crate::crypto::forgeries::Forgery::P384Only,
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
    key: Signer<'_>,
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
    let advance = CompositeEpochAdvance {
        sender_did: signer.to_owned(),
        epoch,
        signer_key_ref: SigningKeyId::Active,
        signature: key(&digest)?,
    };
    Ok(Box::new(move |maps, at, context_id| {
        verify_epoch_advance_in_group(&advance, maps, at, context_id)
    }))
}

fn sign_key_request(
    key: Signer<'_>,
    signer: &str,
    context_id: &str,
    epoch: u64,
) -> TestResult<Verify> {
    let wrapping_pubkey = scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::from_seed(
        &zeroize::Zeroizing::new([0x09; 32]),
    )?
    .public_key();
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
    let request = CompositeKeyRequest {
        requester_did: signer.to_owned(),
        sender_did: "scp:holder".to_owned(),
        epoch,
        wrapping_pubkey,
        nonce,
        timestamp: 1_700_000_000,
        signature: key(&digest)?,
    };
    Ok(Box::new(move |maps, at, context_id| {
        verify_key_request_in_group(&request, maps, at, context_id)
    }))
}

fn sign_block_notification(
    key: Signer<'_>,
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
    let notification = CompositeBlockNotification {
        notification_type: "block".to_owned(),
        blocker: signer.to_owned(),
        blocked: "scp:blocked".to_owned(),
        signing_key_id: SigningKeyId::Active,
        timestamp: 1_700_000_000_000,
        signature: key(&digest)?,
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

/// The key-request preimage binds `context_id` as its first field, so two
/// contexts give two preimages, and the preimage is the canonical bytes, not
/// their SHA-256 (§9.5).
#[test]
fn key_request_digest_binds_context_id() -> TestResult {
    let wrapping_pubkey = scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::from_seed(
        &zeroize::Zeroizing::new([0x09; 32]),
    )?
    .public_key();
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
    assert!(here.as_bytes().starts_with(b"SCP-KEY-REQUEST-V1:"));
    Ok(())
}

/// Each composite form survives a `MessagePack` round trip with its 4,732-byte
/// signature and, for the request, its 1,665-byte wrapping key; the signed
/// fields still verify after decoding.
#[test]
fn composite_forms_round_trip_through_messagepack() -> TestResult {
    let scenario = Scenario::new()?;
    let (x_key, x) = scenario.x_for_tests();
    let maps = scenario.before_for_tests()?;
    let at = at(E, X_LEAF);
    let advance_digest = epoch_advance_digest(&EpochAdvancePreimage {
        context_id: CONTEXT,
        sender_did: &x,
        epoch: E,
        signer_key_ref: SigningKeyId::Active,
    })?;
    let advance = CompositeEpochAdvance {
        sender_did: x.clone(),
        epoch: E,
        signer_key_ref: SigningKeyId::Active,
        signature: sign_preimage(x_key, &advance_digest)?,
    };
    let decoded: CompositeEpochAdvance =
        rmp_serde::from_slice(&rmp_serde::to_vec_named(&advance)?)?;
    assert_eq!(decoded.signature, advance.signature);
    verify_epoch_advance_in_group(&decoded, &maps, at, CONTEXT)?;

    let wrapping_pubkey = scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::from_seed(
        &zeroize::Zeroizing::new([0x09; 32]),
    )?
    .public_key();
    let nonce = [0x6B; REQUEST_NONCE_SIZE];
    let request_digest = key_request_digest(&KeyRequestPreimage {
        context_id: CONTEXT,
        requester_did: &x,
        sender_did: "scp:holder",
        epoch: E,
        wrapping_pubkey: &wrapping_pubkey,
        nonce: &nonce,
        timestamp: 1_700_000_000,
    })?;
    let request = CompositeKeyRequest {
        requester_did: x.clone(),
        sender_did: "scp:holder".to_owned(),
        epoch: E,
        wrapping_pubkey,
        nonce,
        timestamp: 1_700_000_000,
        signature: sign_preimage(x_key, &request_digest)?,
    };
    let decoded: CompositeKeyRequest = rmp_serde::from_slice(&rmp_serde::to_vec_named(&request)?)?;
    assert_eq!(decoded.wrapping_pubkey, request.wrapping_pubkey);
    assert_eq!(decoded.signature, request.signature);
    verify_key_request_in_group(&decoded, &maps, at, CONTEXT)?;

    let block_digest = block_notification_digest(&BlockNotificationPreimage {
        context_id: CONTEXT,
        blocker: &x,
        blocked: "scp:blocked",
        signing_key_id: SigningKeyId::Active,
        timestamp: 1_700_000_000_000,
    })?;
    let notification = CompositeBlockNotification {
        notification_type: "block".to_owned(),
        blocker: x,
        blocked: "scp:blocked".to_owned(),
        signing_key_id: SigningKeyId::Active,
        timestamp: 1_700_000_000_000,
        signature: sign_preimage(x_key, &block_digest)?,
    };
    let decoded: CompositeBlockNotification =
        rmp_serde::from_slice(&rmp_serde::to_vec_named(&notification)?)?;
    assert_eq!(decoded.signature, notification.signature);
    verify_block_notification_in_group(&decoded, &maps, at, CONTEXT)?;
    Ok(())
}

/// `value`'s named `MessagePack` map with `field` replaced by a `bin` of
/// `bytes`.
fn with_wire_field(
    value: &impl serde::Serialize,
    field: &str,
    bytes: &[u8],
) -> TestResult<Vec<u8>> {
    let encoded = rmp_serde::to_vec_named(value)?;
    let mut map = rmpv::decode::read_value(&mut encoded.as_slice())?;
    let rmpv::Value::Map(entries) = &mut map else {
        return Err("a named struct encodes as a map".into());
    };
    let entry = entries
        .iter_mut()
        .find(|(key, _)| key.as_str() == Some(field))
        .ok_or("the map has no such field")?;
    entry.1 = rmpv::Value::Binary(bytes.to_vec());
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, &map)?;
    Ok(out)
}

/// PQ-007 criterion 3: a composite key request's `wrapping_pubkey` is
/// 1,665 bytes, and the decoder refuses a 1,664- or 1,666-byte key, naming
/// the length read. The positive control writes the valid key through the
/// same path.
#[test]
fn composite_key_request_refuses_a_kem_field_of_another_length() -> TestResult {
    let request = CompositeKeyRequest {
        requester_did: "scp:requester".to_owned(),
        sender_did: "scp:holder".to_owned(),
        epoch: E,
        wrapping_pubkey: scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey::from_seed(
            &zeroize::Zeroizing::new([0x09; 32]),
        )?
        .public_key(),
        nonce: [0x6B; REQUEST_NONCE_SIZE],
        timestamp: 1_700_000_000,
        signature: sign_active(&key(2)?, b"composite key request")?,
    };
    let valid = request.wrapping_pubkey.as_bytes().to_vec();
    assert_eq!(valid.len(), 1665);
    let decoded: CompositeKeyRequest =
        rmp_serde::from_slice(&with_wire_field(&request, "wrapping_pubkey", &valid)?)?;
    assert_eq!(decoded.wrapping_pubkey, request.wrapping_pubkey);
    for bad in [valid[..1664].to_vec(), [valid.as_slice(), &[0]].concat()] {
        let len = bad.len();
        let Err(err) = rmp_serde::from_slice::<CompositeKeyRequest>(&with_wire_field(
            &request,
            "wrapping_pubkey",
            &bad,
        )?) else {
            return Err(format!("a {len}-byte wrapping key decoded").into());
        };
        assert!(
            err.to_string().contains(&format!(
                "1,665-byte MLKEM1024-P384 public key, got {len} bytes"
            )),
            "{len}: {err}"
        );
    }
    Ok(())
}
