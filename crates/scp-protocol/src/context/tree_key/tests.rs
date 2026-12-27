//! Tests of the tree-key arm and the leaf map (SCP-407 criteria 2 and 4).

mod structural;

use std::collections::BTreeMap;

use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};
use scp_did::{Identifier, SigningKeyId};

use super::*;
use crate::context::key_positions::StaleCause;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// `scalar_1` of spec 25 §25.2 (`scripts/gen-test-vectors-p256.py`).
const SCALAR_1: [u8; 32] =
    hex32("6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b");
/// `scalar_2` of spec 25 §25.2.
const SCALAR_2: [u8; 32] =
    hex32("0fed5549df222a5cf0b537e423fbd60875c6fb2b334b381a0c0a6c89eae9ac6a");

const fn hex32(text: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            _ => c - b'a' + 10,
        }
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

/// One identity's key: its identifier and its `#active` P-256 key.
pub(super) struct Signer {
    pub(super) identifier: Identifier,
    pub(super) key: P256SecretKey,
}

impl Signer {
    /// X, under `scalar_1`.
    pub(super) fn x() -> TestResult<Self> {
        Ok(Self {
            identifier: Identifier::from_bytes([0x11; 32]),
            key: P256SecretKey::from_scalar_bytes(&SCALAR_1)?,
        })
    }

    /// Y, under `scalar_2`.
    pub(super) fn y() -> TestResult<Self> {
        Ok(Self {
            identifier: Identifier::from_bytes([0x22; 32]),
            key: P256SecretKey::from_scalar_bytes(&SCALAR_2)?,
        })
    }

    /// The identifier's canonical text form, the payload's signer field.
    pub(super) fn name(&self) -> String {
        self.identifier.to_string()
    }

    /// The entry of a leaf this signer's attestation binds, at `status`.
    pub(super) fn entry(&self, status: LeafStatus) -> LeafMapEntry {
        LeafMapEntry {
            identifier: self.identifier,
            active_key: self.key.public_key().to_compressed(),
            status,
            closed: false,
        }
    }

    /// The low-`s` signature over `digest`.
    pub(super) fn sign(&self, digest: &[u8; 32]) -> TestResult<[u8; 64]> {
        Ok(sign_prehash_rfc6979(&self.key, digest)?)
    }
}

/// The maps of one epoch `epoch` holding `entry` at leaf 3.
fn one(epoch: u64, entry: LeafMapEntry) -> TestResult<LeafMaps> {
    let mut maps = LeafMaps::default();
    maps.install(epoch, LeafMap::new(BTreeMap::from([(3, entry)])))?;
    Ok(maps)
}

const AT: HeldRef = HeldRef {
    epoch: 7,
    leaf_index: 3,
};
const DIGEST: [u8; 32] = [0x5C; 32];

/// Verifies `x`'s signature over [`DIGEST`] at [`AT`], signer `x`, `#active`.
fn verify_x(maps: &LeafMaps, x: &Signer) -> TestResult<Result<(), TreeKeyError>> {
    Ok(verify_in_group(
        maps,
        AT,
        &x.name(),
        SigningKeyId::Active,
        &DIGEST,
        &x.sign(&DIGEST)?,
    ))
}

#[test]
fn tree_key_accepts_current_leaf() -> TestResult {
    let x = Signer::x()?;
    assert_eq!(
        verify_x(&one(7, x.entry(LeafStatus::Current))?, &x)?,
        Ok(())
    );
    Ok(())
}

#[test]
fn tree_key_rejects_missing_entry() -> TestResult {
    let x = Signer::x()?;
    let maps = one(7, x.entry(LeafStatus::Current))?;
    let other_leaf = HeldRef {
        epoch: 7,
        leaf_index: 4,
    };
    let other_epoch = HeldRef {
        epoch: 6,
        leaf_index: 3,
    };
    for at in [other_leaf, other_epoch] {
        assert_eq!(
            verify_in_group(
                &maps,
                at,
                &x.name(),
                SigningKeyId::Active,
                &DIGEST,
                &x.sign(&DIGEST)?
            ),
            Err(TreeKeyError::NoEntry {
                epoch: at.epoch,
                leaf_index: at.leaf_index
            })
        );
    }
    Ok(())
}

#[test]
fn tree_key_rejects_stale_leaf() -> TestResult {
    let x = Signer::x()?;
    assert_eq!(
        verify_x(&one(7, x.entry(LeafStatus::Stale))?, &x)?,
        Err(TreeKeyError::Stale {
            epoch: 7,
            leaf_index: 3
        })
    );
    Ok(())
}

/// The leaf is contested from the recording Commit's epoch 7, and its
/// entry in epoch 6, before that Commit, is closed by the merge.
#[test]
fn tree_key_rejects_contested_after_recording_commit() -> TestResult {
    let x = Signer::x()?;
    let mut maps = one(6, x.entry(LeafStatus::Current))?;
    let before = HeldRef {
        epoch: 6,
        leaf_index: 3,
    };
    let signature = x.sign(&DIGEST)?;
    let verify = |maps: &LeafMaps, at| {
        verify_in_group(
            maps,
            at,
            &x.name(),
            SigningKeyId::Active,
            &DIGEST,
            &signature,
        )
    };
    assert_eq!(verify(&maps, before), Ok(()));
    maps.merge(
        7,
        LeafMap::new(BTreeMap::from([(3, x.entry(LeafStatus::Contested))])),
        &[3],
    )?;
    assert_eq!(
        verify(&maps, AT),
        Err(TreeKeyError::Contested {
            epoch: 7,
            leaf_index: 3
        })
    );
    assert_eq!(
        verify(&maps, before),
        Err(TreeKeyError::Closed {
            epoch: 6,
            leaf_index: 3
        })
    );
    Ok(())
}

/// A different canonical identifier and a string that is not an
/// identifier's canonical text, each with a signature valid under X's key.
#[test]
fn tree_key_rejects_signer_mismatch() -> TestResult {
    let x = Signer::x()?;
    let y = Signer::y()?;
    let maps = one(7, x.entry(LeafStatus::Current))?;
    let signature = x.sign(&DIGEST)?;
    for signer in [y.name(), x.name().to_uppercase()] {
        assert_eq!(
            verify_in_group(
                &maps,
                AT,
                &signer,
                SigningKeyId::Active,
                &DIGEST,
                &signature
            ),
            Err(TreeKeyError::SignerMismatch),
            "{signer}"
        );
    }
    Ok(())
}

#[test]
fn tree_key_rejects_agent_key_id() -> TestResult {
    let x = Signer::x()?;
    let maps = one(7, x.entry(LeafStatus::Current))?;
    assert_eq!(
        verify_in_group(
            &maps,
            AT,
            &x.name(),
            SigningKeyId::Agent,
            &DIGEST,
            &x.sign(&DIGEST)?
        ),
        Err(TreeKeyError::NotActive)
    );
    Ok(())
}

/// A signature by another key, a signature over another digest, and an
/// entry whose `active_key` is not a point.
#[test]
fn tree_key_rejects_bad_signature_and_bad_key() -> TestResult {
    let x = Signer::x()?;
    let y = Signer::y()?;
    let maps = one(7, x.entry(LeafStatus::Current))?;
    for signature in [y.sign(&DIGEST)?, x.sign(&[0x5D; 32])?] {
        assert_eq!(
            verify_in_group(
                &maps,
                AT,
                &x.name(),
                SigningKeyId::Active,
                &DIGEST,
                &signature
            ),
            Err(TreeKeyError::SignatureInvalid)
        );
    }
    let mut entry = x.entry(LeafStatus::Current);
    entry.active_key[0] = 0x05;
    assert_eq!(
        verify_x(&one(7, entry)?, &x)?,
        Err(TreeKeyError::ActiveKeyInvalid)
    );
    Ok(())
}

#[test]
fn leaf_status_follows_standing() {
    assert_eq!(LeafStatus::from(LeafStanding::Current), LeafStatus::Current);
    assert_eq!(
        LeafStatus::from(LeafStanding::Stale(StaleCause::NotHeld)),
        LeafStatus::Stale
    );
    assert_eq!(
        LeafStatus::from(LeafStanding::Contested),
        LeafStatus::Contested
    );
}

#[test]
fn entry_from_attested_copies_the_attested_key() -> TestResult {
    let x = Signer::x()?;
    let active_key = x.key.public_key().to_compressed();
    let entry = LeafMapEntry::from_attested(
        AttestedKey {
            identifier: &x.identifier,
            active_key: &active_key,
            active_key_algorithm: 0x01,
        },
        LeafStanding::Stale(StaleCause::Presented),
    );
    assert_eq!(entry, x.entry(LeafStatus::Stale));
    Ok(())
}

/// `merge` closes each closing index in every earlier epoch, skips an
/// index an earlier map lacks, leaves the new epoch's entries open, and
/// refuses an epoch already mapped.
#[test]
fn merge_closes_every_earlier_epoch() -> TestResult {
    let x = Signer::x()?;
    let y = Signer::y()?;
    let both = || {
        LeafMap::new(BTreeMap::from([
            (3, x.entry(LeafStatus::Current)),
            (4, y.entry(LeafStatus::Current)),
        ]))
    };
    let mut maps = LeafMaps::default();
    maps.install(5, both())?;
    maps.merge(6, both(), &[])?;
    maps.merge(7, both(), &[3, 9])?;
    for epoch in [5, 6] {
        let at = |leaf_index| HeldRef { epoch, leaf_index };
        assert_eq!(maps.lookup(at(3)).map(|e| e.closed), Some(true));
        assert_eq!(maps.lookup(at(4)).map(|e| e.closed), Some(false));
        assert_eq!(maps.lookup(at(9)), None);
    }
    assert_eq!(maps.lookup(AT).map(|e| e.closed), Some(false));
    assert_eq!(maps.merge(7, both(), &[]), Err(EpochAlreadyMapped(7)));
    assert_eq!(maps.install(5, both()), Err(EpochAlreadyMapped(5)));
    maps.prune(6);
    assert_eq!(maps.epochs().collect::<Vec<_>>(), [6, 7]);
    Ok(())
}

/// One entry encodes to the layout `BE32(count) ‖ BE32(index) ‖ identifier
/// ‖ active_key ‖ status ‖ closed`, written out by hand here.
#[test]
fn leaf_map_bytes_follow_the_layout() -> TestResult {
    let x = Signer::x()?;
    let mut entry = x.entry(LeafStatus::Contested);
    entry.closed = true;
    let map = LeafMap::new(BTreeMap::from([(0x0102_0304, entry)]));
    let mut expected = vec![0, 0, 0, 1, 1, 2, 3, 4];
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(&x.key.public_key().to_compressed());
    expected.extend_from_slice(&[2, 1]);
    assert_eq!(map.to_bytes(), expected);
    assert_eq!(LeafMap::from_bytes(&expected)?, map);
    Ok(())
}

#[test]
fn leaf_map_from_bytes_rejects_each_defect() -> TestResult {
    let x = Signer::x()?;
    let map = LeafMap::new(BTreeMap::from([
        (1, x.entry(LeafStatus::Current)),
        (2, x.entry(LeafStatus::Stale)),
    ]));
    let good = map.to_bytes();
    let at = |offset: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[offset] = byte;
        bytes
    };
    let second = 4 + ENTRY_LEN;
    let mut trailing = good.clone();
    trailing.push(0);
    let cases: [(Vec<u8>, LeafMapDecodeError); 6] = [
        (
            good[..good.len() - 1].to_vec(),
            LeafMapDecodeError::Truncated,
        ),
        (good[..3].to_vec(), LeafMapDecodeError::Truncated),
        (trailing, LeafMapDecodeError::TrailingBytes(1)),
        (at(second + 3, 1), LeafMapDecodeError::IndexOrder(1)),
        (at(second + ENTRY_LEN - 2, 3), LeafMapDecodeError::Status(3)),
        (
            at(second + ENTRY_LEN - 1, 2),
            LeafMapDecodeError::ClosedFlag(2),
        ),
    ];
    for (bytes, error) in cases {
        assert_eq!(LeafMap::from_bytes(&bytes), Err(error));
    }
    Ok(())
}

/// Exactly the four separators of §9.7.1 "Sent directly" take the tree-key
/// arm.
#[test]
fn direct_separators_take_tree_key_arm() {
    for separator in [
        "SCP-INNER-ENVELOPE-V1:",
        "SCP-EPOCH-ADVANCE-V1:",
        "SCP-BLOCK-NOTIFICATION-V1:",
        "SCP-KEY-REQUEST-V1:",
    ] {
        assert_eq!(in_group_arm(separator), InGroupArm::TreeKey, "{separator}");
    }
    for separator in [
        "SCP-ACCESS-KEY-REQUEST-V1:",
        "SCP-BROADCAST-ENVELOPE-V1:",
        "SCP-INNER-ENVELOPE-V2:",
    ] {
        assert_ne!(in_group_arm(separator), InGroupArm::TreeKey, "{separator}");
    }
}

/// A UCAN carries no registered separator, so it takes the table's default,
/// the attestation class.
#[test]
fn forwarded_ucan_takes_attestation_arm() {
    for separator in ["", "eyJhbGciOiJFUzI1NiJ9"] {
        assert_eq!(
            in_group_arm(separator),
            InGroupArm::Class(SignatureClass::Attestation)
        );
    }
}

#[test]
fn forwarded_receipt_takes_content_arm() {
    assert_eq!(
        in_group_arm("SCP-RECEIPT-V1:"),
        InGroupArm::Class(SignatureClass::Content)
    );
    assert_eq!(
        in_group_arm("SCP-EVENT-V2:"),
        InGroupArm::Class(SignatureClass::LogAnchored)
    );
    assert_eq!(
        in_group_arm("SCP-KEL-EVENT-V1:"),
        InGroupArm::Class(SignatureClass::KeyEvent)
    );
}
