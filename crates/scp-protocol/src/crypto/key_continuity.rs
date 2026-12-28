//! The key-continuity fingerprint (`09-security-model.md` §9.11).
//!
//! Two parties compare the fingerprint out of band to confirm that each holds
//! the other's current root set and `#active` key. §9.11 states one two-party
//! construction:
//!
//! ```text
//! SHA-256("SCP-KEY-CONTINUITY-V1:"
//!         ‖ id_lo ‖ BE32(count(lo_root)) ‖ lo_root_members ‖ lo_active
//!         ‖ id_hi ‖ BE32(count(hi_root)) ‖ hi_root_members ‖ hi_active)
//! ```
//!
//! `id_lo` is the identifier lower under unsigned byte comparison, and its
//! whole block comes first. A party's root set is its key state's `Current`
//! `RootMember` entries in the key state's own list order, and its `#active`
//! key is the key state's one `Current` `Active` entry. Every key is written
//! as its 32-byte `key_id` (§9.5) with no length prefix; the root-set count
//! follows §9.5.1's repeated-field rule. `25-test-vectors.md` §25.9
//! Vectors 20 and 38 pin the bytes.
//!
//! Each party is a [`ReplayedState`]: the key state its validated key event
//! log replays to (§9.7.4.2 R8), carrying the identifier that log's
//! inception derives, so no caller pairs an identifier with a key state of
//! another identity or with a hand-built one. R3 resolved the state's one
//! `Current` `#active` key and bounded its root count, and the state carries
//! both, so the one input §9.11 cannot fingerprint is a pair that names one
//! identifier twice.

use std::cmp::Ordering;

use scp_did::Identifier;
use scp_kel::ReplayedState;
use sha2::{Digest, Sha256};

/// The §9.11 domain separator, registered in §9.18.2.
const KEY_CONTINUITY_SEPARATOR: &[u8] = b"SCP-KEY-CONTINUITY-V1:";

/// Both parties carry one identifier.
///
/// §9.11 orders the two blocks by identifier, so equal identifiers leave the
/// order to the caller and two parties could compute two values for one
/// pair; the fingerprint is also the comparison one person cannot perform
/// against themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("both parties carry identifier {identifier}")]
pub struct SameIdentifier {
    /// The identifier both parties carry.
    pub identifier: Identifier,
}

/// One party's block of the §9.11 preimage: identifier, `BE32` root count,
/// the `Current` root members in key-state order, the `#active` key.
struct PartyBlock<'a> {
    identifier: Identifier,
    root_count: u32,
    root_members: Vec<&'a [u8; 32]>,
    active: [u8; 32],
}

impl<'a> PartyBlock<'a> {
    /// The block of a replayed state, read from what R3 resolved in it.
    fn replayed(state: &'a ReplayedState) -> Self {
        Self {
            identifier: state.identifier(),
            root_count: state.root_count(),
            root_members: state.root_members().collect(),
            active: *state.active_key().key_id().as_bytes(),
        }
    }

    fn feed(&self, hasher: &mut Sha256) {
        hasher.update(self.identifier.as_bytes());
        hasher.update(self.root_count.to_be_bytes());
        for member in &self.root_members {
            hasher.update(member);
        }
        hasher.update(self.active);
    }
}

/// The §9.11 construction over two parties' blocks: the separator, then the
/// block of the identifier lower under unsigned byte comparison, then the
/// other.
///
/// # Errors
///
/// [`SameIdentifier`] when both blocks carry one identifier.
fn construction(a: &PartyBlock<'_>, b: &PartyBlock<'_>) -> Result<[u8; 32], SameIdentifier> {
    let (lower, higher) = match a.identifier.cmp(&b.identifier) {
        Ordering::Less => (a, b),
        Ordering::Greater => (b, a),
        Ordering::Equal => {
            return Err(SameIdentifier {
                identifier: a.identifier,
            });
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(KEY_CONTINUITY_SEPARATOR);
    lower.feed(&mut hasher);
    higher.feed(&mut hasher);
    Ok(hasher.finalize().into())
}

/// Computes the §9.11 key-continuity fingerprint of two parties' replayed
/// key states.
///
/// The fingerprint is a display value two people compare out of band
/// (§9.11). It is never a gate: nothing is granted or refused on it. That is
/// why it reads a [`ReplayedState`] and not a resolved one, since one party
/// is the device's own identity, whose state comes from its adopted log.
///
/// The result does not depend on which party is supplied first
/// (`25-test-vectors.md` §25.9 Vector 38), because the block of the
/// identifier lower under unsigned byte comparison always comes first.
///
/// # Errors
///
/// [`SameIdentifier`] when both states replay one identity's log. No other
/// input fails: R3 accepts no key state without exactly one `Current`
/// `#active` key or with a root set past `MAX_ROOT_SET_SIZE`.
pub fn compute_key_continuity_fingerprint(
    a: &ReplayedState,
    b: &ReplayedState,
) -> Result<[u8; 32], SameIdentifier> {
    construction(&PartyBlock::replayed(a), &PartyBlock::replayed(b))
}

#[cfg(test)]
mod tests {
    use scp_did::{
        CustodyType, EntryRole, FixedCommitment, KeyAlgorithm, KeyCondition, KeyEntry, KeyRole,
        KeyState, StandingCommitment,
    };

    use super::*;

    /// Why the known-answer path cannot read a hand-built key state. A
    /// [`ReplayedState`] reaches none of these but [`SameIdentifier`],
    /// because R3 refuses each of the others; §25's vectors are bare key
    /// states, so their reader checks what R3 would.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum KeyStateFault {
        SameIdentifier(SameIdentifier),
        NoActiveKey {
            identifier: Identifier,
        },
        MultipleActiveKeys {
            identifier: Identifier,
            count: usize,
        },
        EmptyRootSet {
            identifier: Identifier,
        },
        RootSetCountOverflow {
            identifier: Identifier,
            count: usize,
        },
    }

    /// The block of a bare key state: its `Current` root members in list
    /// order and its one `Current` `#active` key.
    fn read<'a>(
        (identifier, key_state): (&Identifier, &'a KeyState),
    ) -> Result<PartyBlock<'a>, KeyStateFault> {
        let identifier = *identifier;
        let root_members: Vec<&[u8; 32]> = key_state
            .keys
            .iter()
            .filter(|entry| {
                entry.role == EntryRole::RootMember && entry.condition == KeyCondition::Current
            })
            .map(|entry| &entry.key_id)
            .collect();
        let active: Vec<&[u8; 32]> = key_state
            .keys
            .iter()
            .filter(|entry| {
                entry.role == EntryRole::Active && entry.condition == KeyCondition::Current
            })
            .map(|entry| &entry.key_id)
            .collect();
        let active = match active.as_slice() {
            [key] => **key,
            [] => return Err(KeyStateFault::NoActiveKey { identifier }),
            many => {
                return Err(KeyStateFault::MultipleActiveKeys {
                    identifier,
                    count: many.len(),
                });
            }
        };
        if root_members.is_empty() {
            return Err(KeyStateFault::EmptyRootSet { identifier });
        }
        let root_count =
            u32::try_from(root_members.len()).map_err(|_| KeyStateFault::RootSetCountOverflow {
                identifier,
                count: root_members.len(),
            })?;
        Ok(PartyBlock {
            identifier,
            root_count,
            root_members,
            active,
        })
    }

    /// The §9.11 construction over one bare key state per party, the bytes
    /// Vectors 20 and 38 pin; the same [`construction`] the public function
    /// runs.
    fn fingerprint_of(
        a: (&Identifier, &KeyState),
        b: (&Identifier, &KeyState),
    ) -> Result<[u8; 32], KeyStateFault> {
        if a.0 == b.0 {
            return Err(KeyStateFault::SameIdentifier(SameIdentifier {
                identifier: *a.0,
            }));
        }
        construction(&read(a)?, &read(b)?).map_err(KeyStateFault::SameIdentifier)
    }

    const ID_LOW: Identifier = Identifier::from_bytes([0x10; 32]);
    const ID_HIGH: Identifier = Identifier::from_bytes([0xe0; 32]);

    /// The `key_id` `[tag; 32]`, which the construction writes as it is.
    const fn point(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    /// An entry naming `key_id`; the construction reads no public key.
    fn entry(key_id: [u8; 32], role: EntryRole, condition: KeyCondition) -> KeyEntry {
        KeyEntry {
            key_id,
            public_key: None,
            role,
            condition,
            compromised_from: 0,
            custody_type: CustodyType::Software,
            key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
        }
    }

    fn key_state(keys: Vec<KeyEntry>) -> KeyState {
        KeyState {
            root_threshold: 1,
            keys,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
            standing_commitment: StandingCommitment::Fixed(FixedCommitment {
                commitments: Vec::new(),
                next_threshold: 1,
            }),
        }
    }

    /// A key state with the given `Current` root members and `Current`
    /// `#active` key.
    fn current(root: &[[u8; 32]], active: [u8; 32]) -> KeyState {
        let mut keys: Vec<KeyEntry> = root
            .iter()
            .map(|&key| entry(key, EntryRole::RootMember, KeyCondition::Current))
            .collect();
        keys.push(entry(active, EntryRole::Active, KeyCondition::Current));
        key_state(keys)
    }

    /// One party's block as the preimage writes it: identifier, root members,
    /// `#active` key.
    type Block<'a> = (&'a Identifier, &'a [[u8; 32]], [u8; 32]);

    fn expected(blocks: [Block<'_>; 2]) -> [u8; 32] {
        let mut preimage = KEY_CONTINUITY_SEPARATOR.to_vec();
        for (identifier, root, active) in blocks {
            preimage.extend_from_slice(identifier.as_bytes());
            preimage
                .extend_from_slice(&u32::try_from(root.len()).unwrap_or(u32::MAX).to_be_bytes());
            for member in root {
                preimage.extend_from_slice(member);
            }
            preimage.extend_from_slice(&active);
        }
        Sha256::digest(&preimage).into()
    }

    #[test]
    fn fingerprint_orders_blocks_by_identifier_not_argument_order() {
        let low = current(&[point(1), point(2)], point(3));
        let high = current(&[point(4)], point(5));
        let want = expected([
            (&ID_LOW, &[point(1), point(2)], point(3)),
            (&ID_HIGH, &[point(4)], point(5)),
        ]);
        assert_eq!(fingerprint_of((&ID_LOW, &low), (&ID_HIGH, &high)), Ok(want));
        assert_eq!(fingerprint_of((&ID_HIGH, &high), (&ID_LOW, &low)), Ok(want));
    }

    #[test]
    fn fingerprint_reads_only_current_entries() {
        let plain = current(&[point(1)], point(3));
        let mut with_history = plain.clone();
        with_history.keys.insert(
            0,
            entry(point(7), EntryRole::Active, KeyCondition::Superseded),
        );
        with_history.keys.push(entry(
            point(8),
            EntryRole::RootMember,
            KeyCondition::Retired,
        ));
        with_history.keys.push(KeyEntry {
            compromised_from: 4,
            ..entry(point(9), EntryRole::Active, KeyCondition::Compromised)
        });
        let other = current(&[point(4)], point(5));
        assert_eq!(
            fingerprint_of((&ID_LOW, &with_history), (&ID_HIGH, &other)),
            fingerprint_of((&ID_LOW, &plain), (&ID_HIGH, &other)),
        );
    }

    #[test]
    fn fingerprint_takes_root_members_in_key_state_order() {
        let other = current(&[point(4)], point(5));
        let forward = current(&[point(1), point(2)], point(3));
        let backward = current(&[point(2), point(1)], point(3));
        let forward_fp = fingerprint_of((&ID_LOW, &forward), (&ID_HIGH, &other));
        let backward_fp = fingerprint_of((&ID_LOW, &backward), (&ID_HIGH, &other));
        assert!(forward_fp.is_ok());
        assert_ne!(forward_fp, backward_fp);
    }

    #[test]
    fn fingerprint_changes_when_active_key_rotates() {
        let other = current(&[point(4)], point(5));
        let before = current(&[point(1)], point(3));
        let after = current(&[point(1)], point(6));
        let before_fp = fingerprint_of((&ID_LOW, &before), (&ID_HIGH, &other));
        assert!(before_fp.is_ok());
        assert_ne!(
            before_fp,
            fingerprint_of((&ID_LOW, &after), (&ID_HIGH, &other))
        );
    }

    #[test]
    fn fingerprint_rejects_one_identifier_on_both_sides() {
        let state = current(&[point(1)], point(3));
        assert_eq!(
            fingerprint_of((&ID_LOW, &state), (&ID_LOW, &state)),
            Err(KeyStateFault::SameIdentifier(SameIdentifier {
                identifier: ID_LOW
            }))
        );
    }

    #[test]
    fn fingerprint_rejects_key_state_without_current_active_key() {
        let other = current(&[point(4)], point(5));
        let no_active = key_state(vec![
            entry(point(1), EntryRole::RootMember, KeyCondition::Current),
            entry(point(3), EntryRole::Active, KeyCondition::Superseded),
        ]);
        assert_eq!(
            fingerprint_of((&ID_HIGH, &other), (&ID_LOW, &no_active)),
            Err(KeyStateFault::NoActiveKey { identifier: ID_LOW })
        );
    }

    #[test]
    fn fingerprint_rejects_key_state_with_two_current_active_keys() {
        let other = current(&[point(4)], point(5));
        let mut two_active = current(&[point(1)], point(3));
        two_active
            .keys
            .push(entry(point(6), EntryRole::Active, KeyCondition::Current));
        assert_eq!(
            fingerprint_of((&ID_LOW, &other), (&ID_HIGH, &two_active)),
            Err(KeyStateFault::MultipleActiveKeys {
                identifier: ID_HIGH,
                count: 2
            })
        );
    }

    #[test]
    fn fingerprint_rejects_key_state_without_current_root_member() {
        let other = current(&[point(4)], point(5));
        let no_root = key_state(vec![
            entry(point(1), EntryRole::RootMember, KeyCondition::Retired),
            entry(point(3), EntryRole::Active, KeyCondition::Current),
        ]);
        assert_eq!(
            fingerprint_of((&ID_LOW, &no_root), (&ID_HIGH, &other)),
            Err(KeyStateFault::EmptyRootSet { identifier: ID_LOW })
        );
    }

    /// `SHA-256("SCP test vector identifier " ‖ role)`, spec 25's fixture
    /// identifier rule.
    fn fixture_identifier(role: &str) -> Identifier {
        Identifier::from_bytes(Sha256::digest(format!("SCP test vector identifier {role}")).into())
    }

    /// The `key_id` of spec 25's composite key for `seed`: the key the seed
    /// `[seed; 32]` derives (§9.5).
    fn vector_key(seed: u8) -> Result<[u8; 32], Box<dyn std::error::Error>> {
        Ok(
            *scp_crypto::seed::CompositeSeed::from_bytes(&zeroize::Zeroizing::new([seed; 32]))?
                .signing_key()?
                .public_key()
                .key_id()
                .as_bytes(),
        )
    }

    /// §25.9 Vectors 20 and 38: party A's two-member root set at threshold 1
    /// fails a count read from the threshold. The preimage is 254 bytes, the
    /// separator and two blocks of `key_id`s laid out as §9.11 states, and
    /// the fingerprint is the same in either argument order.
    #[test]
    fn vectors_20_and_38() -> Result<(), Box<dyn std::error::Error>> {
        let id_a = fixture_identifier("A");
        let id_b = fixture_identifier("B");
        let (a1, a2, a_active) = (vector_key(0x41)?, vector_key(0x42)?, vector_key(0x43)?);
        let (b1, b_active) = (vector_key(0x44)?, vector_key(0x45)?);
        let state_a = current(&[a1, a2], a_active);
        let state_b = current(&[b1], b_active);
        let [lower, higher]: [Block<'_>; 2] = if id_a < id_b {
            [(&id_a, &[a1, a2], a_active), (&id_b, &[b1], b_active)]
        } else {
            [(&id_b, &[b1], b_active), (&id_a, &[a1, a2], a_active)]
        };
        let want = expected([lower, higher]);
        assert_eq!(
            hex::encode(want),
            "aed70a7c52cfb5b4990611dd4bac2959c551dec5a5a184d764534a4c76faced0",
            "the fingerprint spec 25 prints"
        );
        assert_eq!(
            KEY_CONTINUITY_SEPARATOR.len() + (32 + 4 + 2 * 32 + 32) + (32 + 4 + 32 + 32),
            254
        );
        assert_eq!(
            fingerprint_of((&id_a, &state_a), (&id_b, &state_b)),
            Ok(want)
        );
        // Vector 38: party B supplied first.
        assert_eq!(
            fingerprint_of((&id_b, &state_b), (&id_a, &state_a)),
            Ok(want)
        );
        Ok(())
    }

    /// The public entry through replayed states: two identities whose logs
    /// the tests sign with spec 25's seed-to-scalar rule, one of them
    /// rotating its `#active` key by a `KeyState` its root signs.
    mod replayed {
        use scp_did::{EntryRole, KeyCondition};

        use super::super::{SameIdentifier, compute_key_continuity_fingerprint};
        use super::fingerprint_of;
        use crate::test_kel::{incept, key, key_id};

        type Error = Box<dyn std::error::Error>;

        /// The public entry is the construction over each state's own
        /// identifier and key state, in either argument order.
        #[test]
        fn fingerprint_reads_each_replayed_identity() -> Result<(), Error> {
            let alice = incept(0x51, 0x52, 0x53)?.replayed()?;
            let bob = incept(0x61, 0x62, 0x63)?.replayed()?;
            let want = fingerprint_of(
                (&alice.identifier(), alice.key_state()),
                (&bob.identifier(), bob.key_state()),
            )
            .map_err(|fault| format!("{fault:?}"))?;
            assert_eq!(compute_key_continuity_fingerprint(&alice, &bob), Ok(want));
            assert_eq!(compute_key_continuity_fingerprint(&bob, &alice), Ok(want));
            Ok(())
        }

        /// A rotation of `#active` on one side changes the fingerprint both
        /// parties compute (§9.11: re-verify after a rotation).
        #[test]
        fn rotation_changes_the_fingerprint() -> Result<(), Error> {
            let alice = incept(0x51, 0x52, 0x53)?;
            let bob = incept(0x61, 0x62, 0x63)?.replayed()?;
            let before = alice.replayed()?;
            let after = alice.rotate(0x54)?.replayed()?;
            assert_eq!(after.head_sequence(), 1);
            // The rotation supersedes the old `#active` key and leaves the
            // new one the state's one `Current` `#active` key (R8).
            let old_id = key_id(0x52)?;
            let old = after
                .key_state()
                .keys
                .iter()
                .find(|entry| entry.key_id == old_id)
                .ok_or("the old #active key is listed after the rotation")?;
            assert_eq!(
                (old.role, old.condition),
                (EntryRole::Active, KeyCondition::Superseded)
            );
            assert_eq!(before.active_key(), &key(0x52)?.public_key());
            assert_eq!(after.active_key(), &key(0x54)?.public_key());
            let before_fp = compute_key_continuity_fingerprint(&before, &bob)?;
            let after_fp = compute_key_continuity_fingerprint(&after, &bob)?;
            assert_ne!(before_fp, after_fp);
            assert_eq!(
                compute_key_continuity_fingerprint(&bob, &after),
                Ok(after_fp)
            );
            Ok(())
        }

        /// Two states replayed from one identity's log are one party.
        #[test]
        fn one_identity_on_both_sides_is_refused() -> Result<(), Error> {
            let alice = incept(0x51, 0x52, 0x53)?;
            let before = alice.replayed()?;
            let after = alice.rotate(0x54)?.replayed()?;
            assert_eq!(
                compute_key_continuity_fingerprint(&before, &after),
                Err(SameIdentifier {
                    identifier: before.identifier()
                })
            );
            Ok(())
        }
    }
}
