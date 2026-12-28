//! Tests of the tree-key arm and the leaf map (SCP-407 criteria 2 and 4).

mod structural;

use std::collections::BTreeMap;

use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, SigningKeyId};
use zeroize::Zeroizing;

use super::*;
use crate::context::key_positions::StaleCause;
use crate::crypto::forgeries::{Forgery, sign_active};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// One identity's key: its identifier and its `#active` composite key.
pub(super) struct Signer {
    pub(super) identifier: Identifier,
    pub(super) key: CompositeSigningKey,
}

impl Signer {
    /// The signer of `identifier`, under the key of the seed `[seed; 32]`.
    fn seeded(identifier: [u8; 32], seed: u8) -> TestResult<Self> {
        Ok(Self {
            identifier: Identifier::from_bytes(identifier),
            key: scp_crypto::seed::CompositeSeed::from_bytes(&Zeroizing::new([seed; 32]))?
                .signing_key()?,
        })
    }

    /// X.
    pub(super) fn x() -> TestResult<Self> {
        Self::seeded([0x11; 32], 0x01)
    }

    /// Y.
    pub(super) fn y() -> TestResult<Self> {
        Self::seeded([0x22; 32], 0x02)
    }

    /// The identifier's canonical text form, the payload's signer field.
    pub(super) fn name(&self) -> String {
        self.identifier.to_string()
    }

    /// The entry of a leaf this signer's attestation binds, at `status`.
    pub(super) fn entry(&self, status: LeafStatus) -> LeafMapEntry {
        LeafMapEntry {
            identifier: self.identifier,
            active_key: self.key.public_key(),
            signature_key: Box::new([0x5A; LEAF_SIGNATURE_KEY_LEN]),
            status,
            closed: false,
        }
    }

    /// The `#active` signature over the whole `preimage`.
    pub(super) fn sign(&self, preimage: &SignedPreimage) -> TestResult<ScpSignature> {
        sign_active(&self.key, preimage.as_bytes())
    }
}

/// A preimage under a test separator.
fn preimage(tail: u8) -> SignedPreimage {
    SignedPreimage::from_preimage_bytes([b"SCP-TREE-KEY-TEST-V1:".as_slice(), &[tail; 32]].concat())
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
/// Verifies `x`'s signature over [`preimage`] at [`AT`], signer `x`,
/// `#active`.
fn verify_x(maps: &LeafMaps, x: &Signer) -> TestResult<Result<(), TreeKeyError>> {
    let preimage = preimage(0x5C);
    Ok(verify_in_group(
        maps,
        AT,
        &x.name(),
        SigningKeyId::Active,
        &preimage,
        &x.sign(&preimage)?,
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
                &preimage(0x5C),
                &x.sign(&preimage(0x5C))?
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
    let signature = x.sign(&preimage(0x5C))?;
    let verify = |maps: &LeafMaps, at| {
        verify_in_group(
            maps,
            at,
            &x.name(),
            SigningKeyId::Active,
            &preimage(0x5C),
            &signature,
        )
    };
    assert_eq!(verify(&maps, before), Ok(()));
    maps.merge(
        7,
        LeafMap::new(BTreeMap::from([(3, x.entry(LeafStatus::Contested))])),
        |_| LeafStanding::Contested,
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
    let signature = x.sign(&preimage(0x5C))?;
    for signer in [y.name(), x.name().to_uppercase()] {
        assert_eq!(
            verify_in_group(
                &maps,
                AT,
                &signer,
                SigningKeyId::Active,
                &preimage(0x5C),
                &signature
            ),
            Err(TreeKeyError::SignerMismatch),
            "{signer}"
        );
    }
    Ok(())
}

/// A signature by another key and a signature over another preimage.
#[test]
fn tree_key_rejects_bad_signature_and_bad_key() -> TestResult {
    let x = Signer::x()?;
    let y = Signer::y()?;
    let maps = one(7, x.entry(LeafStatus::Current))?;
    for signature in [y.sign(&preimage(0x5C))?, x.sign(&preimage(0x5D))?] {
        assert_eq!(
            verify_in_group(
                &maps,
                AT,
                &x.name(),
                SigningKeyId::Active,
                &preimage(0x5C),
                &signature
            ),
            Err(TreeKeyError::SignatureInvalid)
        );
    }
    Ok(())
}

/// PQ-014 criterion 1: the tree-key arm refuses `forgery` of X's signature
/// over the preimage.
fn tree_key_rejects(forgery: Forgery) -> TestResult {
    let x = Signer::x()?;
    let maps = one(7, x.entry(LeafStatus::Current))?;
    let preimage = preimage(0x5C);
    assert_eq!(
        verify_in_group(
            &maps,
            AT,
            &x.name(),
            SigningKeyId::Active,
            &preimage,
            &forgery.sign(
                &x.key,
                preimage.as_bytes(),
                scp_crypto::SignatureContext::Active
            )?
        ),
        Err(TreeKeyError::SignatureInvalid),
        "{forgery:?}"
    );
    Ok(())
}

/// A signature over the preimage's SHA-256 is refused.
#[test]
fn tree_key_rejects_signature_over_digest() -> TestResult {
    tree_key_rejects(Forgery::OverDigest)
}

/// A signature under another context string is refused.
#[test]
fn tree_key_rejects_signature_under_other_context_string() -> TestResult {
    tree_key_rejects(Forgery::OtherContext)
}

/// A signature whose P-384 part alone verifies is refused.
#[test]
fn tree_key_rejects_signature_p384_part_only() -> TestResult {
    tree_key_rejects(Forgery::P384Only)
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
    let active_key = x.key.public_key();
    let key = |active_key_algorithm| AttestedKey {
        identifier: &x.identifier,
        active_key: &active_key,
        active_key_algorithm,
    };
    let entry =
        LeafMapEntry::from_attested(key(0x01), Box::new([0x5A; LEAF_SIGNATURE_KEY_LEN]), |_| {
            LeafStanding::Stale(StaleCause::Presented)
        });
    assert_eq!(entry, Some(x.entry(LeafStatus::Stale)));
    assert_eq!(entry.map(|e| e.attested_key() == key(0x01)), Some(true));
    Ok(())
}

/// A key under any algorithm but the composite's gets no entry,
/// whatever standing the caller's function gives it.
#[test]
fn entry_from_attested_refuses_another_algorithm() -> TestResult {
    let x = Signer::x()?;
    let active_key = x.key.public_key();
    for algorithm in [0x00, 0x02, 0xFF] {
        let key = AttestedKey {
            identifier: &x.identifier,
            active_key: &active_key,
            active_key_algorithm: algorithm,
        };
        assert_eq!(
            LeafMapEntry::from_attested(key, Box::new([0x5A; LEAF_SIGNATURE_KEY_LEN]), |_| {
                LeafStanding::Current
            }),
            None,
            "{algorithm}"
        );
    }
    Ok(())
}

/// `merge` closes, in every earlier epoch, each entry whose key the merged
/// Commit's standing makes stale or contested, leaves every other entry and
/// the new epoch's entries open, and refuses an epoch already mapped.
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
    let x_stale = |key: AttestedKey<'_>| {
        if *key.identifier == x.identifier {
            LeafStanding::Stale(StaleCause::NotCurrentInRole)
        } else {
            LeafStanding::Current
        }
    };
    let mut maps = LeafMaps::default();
    maps.install(5, both())?;
    maps.merge(6, both(), |_| LeafStanding::Current)?;
    // Epoch 7's Commit retires X's key and seats Y's leaf at index 3.
    let reseated = LeafMap::new(BTreeMap::from([
        (3, y.entry(LeafStatus::Current)),
        (4, y.entry(LeafStatus::Current)),
    ]));
    maps.merge(7, reseated, x_stale)?;
    for epoch in [5, 6] {
        let at = |leaf_index| HeldRef { epoch, leaf_index };
        assert_eq!(maps.lookup(at(3)).map(|e| e.closed), Some(true));
        assert_eq!(maps.lookup(at(4)).map(|e| e.closed), Some(false));
    }
    assert_eq!(maps.lookup(AT).map(|e| e.closed), Some(false));
    assert_eq!(
        maps.merge(7, both(), |_| LeafStanding::Current),
        Err(EpochAlreadyMapped(7))
    );
    assert_eq!(maps.install(5, both()), Err(EpochAlreadyMapped(5)));
    maps.prune(6);
    assert_eq!(maps.epochs().collect::<Vec<_>>(), [6, 7]);
    Ok(())
}

/// A Remove alone closes no entry (§9.7.1, "Closing"): `NotHeld`, the
/// standing of an identity whose last leaf F removed, leaves its earlier
/// entries open. Another stale cause and a contest close them.
#[test]
fn remove_alone_closes_no_entry() -> TestResult {
    let x = Signer::x()?;
    let y = Signer::y()?;
    let both = LeafMap::new(BTreeMap::from([
        (3, x.entry(LeafStatus::Current)),
        (4, y.entry(LeafStatus::Current)),
    ]));
    let only_y = LeafMap::new(BTreeMap::from([(4, y.entry(LeafStatus::Current))]));
    let x_is = |standing: LeafStanding| {
        let x = x.identifier;
        move |key: AttestedKey<'_>| {
            if *key.identifier == x {
                standing
            } else {
                LeafStanding::Current
            }
        }
    };
    let cases = [
        (
            only_y.clone(),
            LeafStanding::Stale(StaleCause::NotHeld),
            false,
        ),
        (
            only_y.clone(),
            LeafStanding::Stale(StaleCause::NotCurrentInRole),
            true,
        ),
        (only_y, LeafStanding::Contested, true),
    ];
    for (f_map, standing, closed) in cases {
        let mut maps = LeafMaps::default();
        maps.install(6, both.clone())?;
        maps.merge(7, f_map, x_is(standing))?;
        let at = |leaf_index| HeldRef {
            epoch: 6,
            leaf_index,
        };
        assert_eq!(
            maps.lookup(at(3)).map(|e| e.closed),
            Some(closed),
            "{standing:?}"
        );
        assert_eq!(maps.lookup(at(4)).map(|e| e.closed), Some(false));
    }
    Ok(())
}

/// One entry encodes to the layout `BE32(count) ‖ BE32(index) ‖ identifier
/// ‖ active_key ‖ signature_key ‖ status ‖ closed`, written out by hand here.
#[test]
fn leaf_map_bytes_follow_the_layout() -> TestResult {
    let x = Signer::x()?;
    let mut entry = x.entry(LeafStatus::Contested);
    entry.closed = true;
    let map = LeafMap::new(BTreeMap::from([(0x0102_0304, entry)]));
    let mut expected = vec![0, 0, 0, 1, 1, 2, 3, 4];
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(x.key.public_key().as_bytes());
    expected.extend_from_slice(&[0x5A; LEAF_SIGNATURE_KEY_LEN]);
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
    // The first entry's active_key with its P-384 point's `0x04` prefix
    // changed fails §9.5 key validation.
    let p384_prefix = 4 + 4 + 32 + scp_crypto::composite::MLDSA87_PUBLIC_KEY_LEN;
    let cases: [(Vec<u8>, LeafMapDecodeError); 7] = [
        (at(p384_prefix, 0x05), LeafMapDecodeError::Key),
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

/// The direct route takes the tree-key arm for exactly the four separators
/// of §9.7.1 "Sent directly", and the class-table row for every other one.
#[test]
fn direct_separators_take_tree_key_arm() {
    for separator in DIRECT_SEPARATORS {
        assert_eq!(
            in_group_arm(InGroupRoute::Direct, separator),
            InGroupArm::TreeKey,
            "{separator}"
        );
    }
    for separator in COMMIT_SEPARATORS.into_iter().chain([
        "SCP-ACCESS-KEY-REQUEST-V1:",
        "SCP-BROADCAST-ENVELOPE-V1:",
        "SCP-INNER-ENVELOPE-V2:",
    ]) {
        assert_eq!(
            in_group_arm(InGroupRoute::Direct, separator),
            InGroupArm::Class(class_table_row(separator)),
            "{separator}"
        );
    }
}

/// The Commit route takes the tree-key arm for exactly the three
/// separators of §9.7.1 "Carried in a Commit", and the class-table row for
/// every other one, the direct separators included.
#[test]
fn commit_separators_take_tree_key_arm() {
    for separator in COMMIT_SEPARATORS {
        assert_eq!(
            in_group_arm(InGroupRoute::CarriedInCommit, separator),
            InGroupArm::TreeKey,
            "{separator}"
        );
    }
    for separator in DIRECT_SEPARATORS
        .into_iter()
        .chain(["SCP-RECEIPT-V1:", "SCP-EVENT-V1:"])
    {
        assert_eq!(
            in_group_arm(InGroupRoute::CarriedInCommit, separator),
            InGroupArm::Class(class_table_row(separator)),
            "{separator}"
        );
    }
}

const DIRECT_SEPARATORS: [&str; 4] = [
    "SCP-INNER-ENVELOPE-V1:",
    "SCP-EPOCH-ADVANCE-V1:",
    "SCP-BLOCK-NOTIFICATION-V1:",
    "SCP-KEY-REQUEST-V1:",
];

const COMMIT_SEPARATORS: [&str; 3] = [
    "SCP-EVENT-V2:",
    "SCP-STATE-CHECKPOINT-V1:",
    "SCP-RESET-REQUEST-V2:",
];

/// A UCAN carries no registered separator, so it takes the table's default,
/// the attestation row, on either route.
#[test]
fn forwarded_ucan_takes_attestation_arm() {
    for separator in ["", "eyJhbGciOiJFUzI1NiJ9"] {
        for route in [InGroupRoute::Direct, InGroupRoute::CarriedInCommit] {
            assert_eq!(
                in_group_arm(route, separator),
                InGroupArm::Class(SignatureClass::Attestation)
            );
        }
    }
}

/// A forwarded receipt takes the content row on either route, and the
/// class table puts each of the direct and Commit-carried separators in
/// the row §9.7.1 lists it in.
#[test]
fn forwarded_receipt_takes_content_arm() {
    for route in [InGroupRoute::Direct, InGroupRoute::CarriedInCommit] {
        assert_eq!(
            in_group_arm(route, "SCP-RECEIPT-V1:"),
            InGroupArm::Class(SignatureClass::Content)
        );
    }
    let rows = [
        ("SCP-INNER-ENVELOPE-V1:", SignatureClass::Content),
        ("SCP-EPOCH-ADVANCE-V1:", SignatureClass::Attestation),
        ("SCP-BLOCK-NOTIFICATION-V1:", SignatureClass::Attestation),
        ("SCP-KEY-REQUEST-V1:", SignatureClass::Attestation),
        ("SCP-EVENT-V2:", SignatureClass::LogAnchored),
        ("SCP-STATE-CHECKPOINT-V1:", SignatureClass::LogAnchored),
        ("SCP-RESET-REQUEST-V2:", SignatureClass::Content),
        ("SCP-KEL-EVENT-V1:", SignatureClass::KeyEvent),
    ];
    for (separator, row) in rows {
        assert_eq!(class_table_row(separator), row, "{separator}");
    }
}
