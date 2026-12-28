//! Step 8 of §9.7.4.2 R3's check order past the inception, and the content
//! half of step 3 at the inception: R1 through R4, R8 and every R3
//! indicator over a decoded preimage and the chain at its predecessor.
//!
//! Every check here reads only the preimage, which the event digest binds,
//! and the chain at the predecessor, so every failure is an illegality
//! failure (§9.7.4.2, the illegality criterion).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use scp_crypto::key_id::{KeyId, SigningAlgorithm, SigningPublicKey, VerifiedSigningKey};
use scp_crypto::slh_dsa::SlhDsaPublicKey;
use scp_did::{
    EntryRole, FixedCommitment, Identifier, KeyAlgorithm, KeyCondition, KeyEntry, KeyRole,
    ServiceKeyDesignationError, StandingCommitment, designated_service_key,
};

use super::chain::{ChainEvent, ListedKey, ResolvedKeys, ValidatedChain};
use super::change::{ChangeEffect, NamedKey, SignerGroupSpec};
use super::defect::{AlgorithmRole, ContentDefect, DistinctList, ThresholdField};
use super::verdicts::KeySet;
use crate::constants::{MAX_HOST_KEYS, MAX_ROOT_SET_SIZE};
use crate::preimage::commitment_of;
use crate::{
    Continuation, EventHeader, EventKind, EventPreimage, HeaderGroup, InstalledRootSet,
    KeyStateSnapshot, SignerGroupRole, SnapshotEntry, prerotation_commitment,
};

/// A snapshot entry the event installs, with the key field 13 carries for
/// it, tied to the entry's `key_id`; `None` on a `Device` entry, which signs
/// nothing and has no key in field 13.
pub(super) type InstalledEntry = (SnapshotEntry, Option<VerifiedSigningKey>);

/// The keys field 13 carries, by the `key_id` of the entry each installs.
type InstalledKeys = BTreeMap<[u8; 32], VerifiedSigningKey>;

/// Where the event sits: the inception, or the next position of a valid
/// chain.
#[derive(Clone, Copy)]
pub(super) enum Position<'c> {
    Inception,
    Next(&'c ValidatedChain),
}

/// What an event that passed step 8 adds to the chain.
pub(super) struct Applied {
    pub(super) root: Arc<InstalledRootSet>,
    pub(super) commitment: Arc<StandingCommitment>,
    pub(super) snapshot: Arc<KeyStateSnapshot>,
    pub(super) resolved: ResolvedKeys,
    /// The entries the event installs, each with its field 13 key.
    pub(super) installed: Vec<InstalledEntry>,
    /// The commitments the event fixes.
    pub(super) fixed: Vec<[u8; 32]>,
    /// The keys the event reveals.
    pub(super) revealed: Vec<SlhDsaPublicKey>,
    /// One key set per header group, in group order, which step 9 verifies
    /// every named index against.
    pub(super) key_sets: Vec<KeySet>,
    pub(super) signers: Vec<SignerGroupSpec>,
    pub(super) effect: ChangeEffect,
}

/// The key set a root-indexed group verifies against: the members by
/// position, each with the public key `key` finds for its `key_id`, at the
/// set's threshold. A member `key` finds no key for is absent from the set,
/// so no index names it.
pub(super) fn root_key_set(
    root: &InstalledRootSet,
    key: impl Fn(&[u8; 32]) -> Option<SigningPublicKey>,
) -> KeySet {
    KeySet {
        keys: root
            .members
            .iter()
            .enumerate()
            .filter_map(|(index, key_id)| Some((u8::try_from(index).ok()?, key(key_id)?)))
            .collect(),
        threshold: root.threshold,
    }
}

/// The root key set of the root standing at `chain`'s head, with each
/// member's key as the event that installed it carried it.
pub(super) fn standing_root_key_set(chain: &ValidatedChain) -> KeySet {
    root_key_set(&chain.head().root, |key_id| {
        chain.signing_key(key_id).cloned()
    })
}

/// The reveal group's key set: at each index the group names, the key at the
/// first position naming it where that key's commitment is the standing
/// list's member at the index, at the standing next threshold. An abandoned
/// commitment has no key set.
pub(super) fn reveal_key_set(
    standing: &StandingCommitment,
    group: &HeaderGroup,
    revealed_keys: &[SlhDsaPublicKey],
) -> Option<KeySet> {
    let commitment = match standing {
        StandingCommitment::Fixed(commitment) => commitment,
        StandingCommitment::Abandoned { .. } => return None,
    };
    let mut first: BTreeMap<u8, Option<SlhDsaPublicKey>> = BTreeMap::new();
    for (signer, key) in group.signers().iter().zip(revealed_keys) {
        let index = signer.index();
        first.entry(index).or_insert_with(|| {
            commitment
                .commitments
                .get(usize::from(index))
                .filter(|entry| entry.commitment == prerotation_commitment(key))
                .map(|_| *key)
        });
    }
    Some(KeySet {
        keys: first
            .into_iter()
            .filter_map(|(index, key)| {
                key.map(|key| (index, SigningPublicKey::SlhDsaSha2_192s(key)))
            })
            .collect(),
        threshold: commitment.next_threshold,
    })
}

/// Step 8 (or step 3's second half at the inception) over `preimage`, whose
/// header is `header` and whose digest is `digest`.
pub(super) fn check_content(
    position: Position<'_>,
    header: &EventHeader,
    preimage: &EventPreimage,
    digest: [u8; 32],
) -> Result<Applied, ContentDefect> {
    if let Position::Next(chain) = position {
        check_link(chain, preimage)?;
    }
    check_sentinels(preimage)?;
    check_algorithms(preimage)?;
    let continuation = check_continuation_present(preimage)?;
    let installed_root = check_installed_root(preimage)?;
    let installed_keys = check_installed_keys(position, preimage)?;

    // The root standing after the event: the set field 9 installs, or the
    // root standing at the predecessor.
    let root_after = match (installed_root, position) {
        (Some(root), _) => Arc::new(root.clone()),
        (None, Position::Next(chain)) => Arc::clone(&chain.head().root),
        // The sentinel check requires field 9 of every inception.
        (None, Position::Inception) => return Err(ContentDefect::FieldAbsent { field: 9 }),
    };

    let key_sets = check_groups(position, header, preimage, installed_root, &installed_keys)?;

    let snapshot = check_snapshot(position, preimage, installed_root, &installed_keys)?;
    let continuation =
        check_next_commitment(position, preimage, continuation, &root_after, digest)?;
    check_freshness(position, preimage, snapshot.as_ref(), continuation.as_ref())?;

    let (snapshot_after, resolved, installed, dropped) = match snapshot {
        Some(applied) => (
            Arc::new(applied.snapshot),
            applied.resolved,
            applied.installed,
            applied.dropped,
        ),
        None => match position {
            Position::Next(chain) => (
                Arc::clone(&chain.head().snapshot),
                chain.head().resolved.clone(),
                Vec::new(),
                Vec::new(),
            ),
            Position::Inception => return Err(ContentDefect::FieldAbsent { field: 10 }),
        },
    };
    let commitment_after = match (&continuation, position) {
        (Some(standing), _) => Arc::new(standing.clone()),
        (None, Position::Next(chain)) => Arc::clone(&chain.head().commitment),
        (None, Position::Inception) => {
            return Err(ContentDefect::InceptionFixesNoCommitment);
        }
    };
    let fixed = fixed_commitments(continuation.as_ref());

    let head = match position {
        Position::Next(chain) => Some(chain.head()),
        Position::Inception => None,
    };
    let signers = header
        .groups()
        .iter()
        .zip(&key_sets)
        .map(|(group, keys)| SignerGroupSpec {
            role: group.role(),
            threshold: keys.threshold,
            key_set: keys
                .keys
                .iter()
                .map(|(&index, key)| NamedKey {
                    index,
                    key: key.clone(),
                })
                .collect(),
            indices: group
                .signers()
                .iter()
                .map(super::super::event_codec::NamedSigner::index)
                .collect(),
        })
        .collect();
    let effect = ChangeEffect {
        kind: preimage.kind,
        sequence: preimage.sequence,
        installed_keys: installed
            .iter()
            .map(|(entry, key)| entry.with_public_key(key.as_ref().map(|key| key.key().clone())))
            .collect(),
        dropped_keys: dropped
            .iter()
            .map(|entry| entry.with_public_key(listed_key(position, &installed_keys, entry)))
            .collect(),
        continuation: preimage.continuation.clone(),
        root_before: head.map(|event| (*event.root).clone()),
        root_after: (*root_after).clone(),
    };
    Ok(Applied {
        root: root_after,
        commitment: commitment_after,
        snapshot: snapshot_after,
        resolved,
        installed,
        fixed,
        revealed: preimage.revealed_keys.clone(),
        key_sets,
        signers,
        effect,
    })
}

/// The public key of a signing entry, from the event's own field 13 or, for
/// a key an earlier event installed, from the chain; `None` on a `Device`
/// entry, which has none (§9.7.4.2 definitions, `KeyEntry`).
fn listed_key(
    position: Position<'_>,
    installed_keys: &InstalledKeys,
    entry: &SnapshotEntry,
) -> Option<SigningPublicKey> {
    if !entry.is_signing() {
        return None;
    }
    installed_keys
        .get(&entry.key_id)
        .map(|verified| verified.key().clone())
        .or_else(|| match position {
            Position::Next(chain) => chain.signing_key(&entry.key_id).cloned(),
            Position::Inception => None,
        })
}

/// Whether two snapshot entries name one key: one `key_id` in one space,
/// the signing keys or the `Device` entries' wrapping keys (§9.7.4.2
/// **Installation**: "A signing key and a wrapping key are keys of
/// different algorithms, so no rule compares one with the other").
const fn listed_key_id(entry: &SnapshotEntry) -> (bool, [u8; 32]) {
    (entry.is_signing(), entry.key_id)
}

/// The checks that read the chain at the predecessor alone: abandonment
/// (R4), the kind at its position, the identifier field and the sequence.
fn check_link(chain: &ValidatedChain, preimage: &EventPreimage) -> Result<(), ContentDefect> {
    match *chain.head().commitment {
        StandingCommitment::Fixed(_) => {}
        StandingCommitment::Abandoned { .. } => return Err(ContentDefect::AfterAbandonment),
    }
    if preimage.kind == EventKind::Inception {
        return Err(ContentDefect::KindAtPosition {
            kind: preimage.kind,
        });
    }
    if preimage.identifier != chain.identifier() {
        return Err(ContentDefect::IdentifierFieldMismatch);
    }
    // A valid chain's sequence equals its position, so the predecessor's
    // sequence plus one is the chain's length.
    let expected = chain.next_position();
    if preimage.sequence != expected {
        return Err(ContentDefect::SequenceNotNext {
            expected,
            found: preimage.sequence,
        });
    }
    Ok(())
}

/// Each field the kind carries as a sentinel holds it, and each field it
/// carries in substance holds a value (§9.7.4.2, *Which fields each kind
/// carries in substance*). Field 12 is checked by
/// [`check_continuation_present`].
fn check_sentinels(preimage: &EventPreimage) -> Result<(), ContentDefect> {
    let kind = preimage.kind;
    let reveals = kind.is_reveal_authorized();
    let installs_root = matches!(kind, EventKind::Inception | EventKind::RootRecovery);
    let carries_snapshot = kind != EventKind::CommitmentRollover;
    let carries_seals = kind == EventKind::KeyState;

    if kind != EventKind::RootRecovery && preimage.standing_root.is_some() {
        return Err(ContentDefect::SentinelHeld { field: 5 });
    }
    match (reveals, preimage.revealed_keys.is_empty()) {
        (false, false) => return Err(ContentDefect::SentinelHeld { field: 8 }),
        (true, true) => return Err(ContentDefect::FieldAbsent { field: 8 }),
        _ => {}
    }
    match (installs_root, preimage.installed_root_set.is_some()) {
        (false, true) => return Err(ContentDefect::SentinelHeld { field: 9 }),
        (true, false) => return Err(ContentDefect::FieldAbsent { field: 9 }),
        _ => {}
    }
    match (carries_snapshot, preimage.key_state.is_some()) {
        (false, true) => return Err(ContentDefect::SentinelHeld { field: 10 }),
        (true, false) => return Err(ContentDefect::FieldAbsent { field: 10 }),
        _ => {}
    }
    if !carries_seals && !preimage.seals.is_empty() {
        return Err(ContentDefect::SentinelHeld { field: 11 });
    }
    if !carries_snapshot && !preimage.installed_keys.is_empty() {
        return Err(ContentDefect::SentinelHeld { field: 13 });
    }
    Ok(())
}

/// Every key algorithm the preimage carries is the one §9.7.4.2 "Key
/// algorithm" gives its role: `MlDsa87EcdsaP384Sha512` for a root member,
/// `#active` key and host key, `MlKem1024P384` for a `Device` entry, and
/// `SlhDsaSha2_192s` for every commitment entry of the next set. "A value
/// outside the role this sentence gives it ... is a defect".
fn check_algorithms(preimage: &EventPreimage) -> Result<(), ContentDefect> {
    for entry in preimage
        .key_state
        .iter()
        .flat_map(|snapshot| &snapshot.keys)
    {
        let role = entry.role.kind();
        let admitted = match role {
            KeyRole::RootMember | KeyRole::Active | KeyRole::Host => {
                KeyAlgorithm::MlDsa87EcdsaP384Sha512
            }
            KeyRole::Device => KeyAlgorithm::MlKem1024P384,
        };
        if entry.key_algorithm != admitted {
            return Err(ContentDefect::AlgorithmOutsideRole {
                role: AlgorithmRole::Key(role),
                algorithm: entry.key_algorithm,
            });
        }
    }
    if let Some(Continuation::FixesCommitment(commitment)) = &preimage.continuation {
        for entry in &commitment.commitments {
            if entry.key_algorithm != KeyAlgorithm::SlhDsaSha2_192s {
                return Err(ContentDefect::AlgorithmOutsideRole {
                    role: AlgorithmRole::NextSet,
                    algorithm: entry.key_algorithm,
                });
            }
        }
    }
    Ok(())
}

/// Field 13 against the signing-key entries the event installs: "an
/// installed-keys list (field 13) whose keys, in order, do not have the
/// `key_id`s of exactly the signing-key entries the event installs" is an R3
/// indicator. The entries are the snapshot's `Current` signing entries the
/// predecessor's key state does not list `Current` (§9.7.4.2
/// **Installation**), in snapshot order; at the inception, every signing
/// entry. Each key is decoded, validated (§9.5 "Key validation") and tied to
/// its entry's `key_id` by [`VerifiedSigningKey::from_bytes_with_id`], the
/// one way a key enters the chain, so no key reaches a key set, a key state
/// or a later event's lookup unvalidated.
///
/// The spec places this indicator at step 4. It runs here, in the content
/// step, because it reads the snapshot (field 10), which step 4 does not
/// decode; at the inception this is step 3's second half, before any
/// signature is verified, as step 4 would be.
fn check_installed_keys(
    position: Position<'_>,
    preimage: &EventPreimage,
) -> Result<InstalledKeys, ContentDefect> {
    let Some(snapshot) = &preimage.key_state else {
        // `check_sentinels` refused a field 13 on a kind without a snapshot.
        return Ok(BTreeMap::new());
    };
    let previous = match position {
        Position::Next(chain) => Some(Arc::clone(&chain.head().snapshot)),
        Position::Inception => None,
    };
    let current_before = |key_id: &[u8; 32]| {
        previous.as_ref().is_some_and(|previous| {
            previous.keys.iter().any(|entry| {
                entry.is_signing()
                    && entry.key_id == *key_id
                    && entry.condition == KeyCondition::Current
            })
        })
    };
    let installing: Vec<&SnapshotEntry> = snapshot
        .keys
        .iter()
        .filter(|entry| {
            entry.is_signing()
                && entry.condition == KeyCondition::Current
                && !current_before(&entry.key_id)
        })
        .collect();
    if installing.len() != preimage.installed_keys.len() {
        return Err(ContentDefect::InstalledKeyCount {
            entries: installing.len(),
            keys: preimage.installed_keys.len(),
        });
    }
    let mut keys = BTreeMap::new();
    for (entry, key) in installing.into_iter().zip(&preimage.installed_keys) {
        let verified = VerifiedSigningKey::from_bytes_with_id(
            SigningAlgorithm::MlDsa87EcdsaP384Sha512,
            key.as_bytes(),
            &KeyId::from_bytes(entry.key_id),
        )
        .map_err(|error| ContentDefect::InvalidInstalledKey {
            key_id: entry.key_id,
            error,
        })?;
        keys.insert(entry.key_id, verified);
    }
    Ok(keys)
}

/// Field 12 by kind: R2's commitment at the inception, R1's sentinel on a
/// `KeyState`, and R4's fix-or-abandon on a reveal-authorized event, where
/// only a `CommitmentRollover` abandons.
const fn check_continuation_present(
    preimage: &EventPreimage,
) -> Result<Option<&Continuation>, ContentDefect> {
    match (preimage.kind, &preimage.continuation) {
        (EventKind::KeyState, None) => Ok(None),
        (EventKind::KeyState, Some(_)) => Err(ContentDefect::SentinelHeld { field: 12 }),
        (EventKind::Inception, Some(Continuation::Abandons) | None) => {
            Err(ContentDefect::InceptionFixesNoCommitment)
        }
        (EventKind::CommitmentRollover | EventKind::RootRecovery, None) => {
            Err(ContentDefect::ContinuationMissing)
        }
        (EventKind::RootRecovery, Some(Continuation::Abandons)) => {
            Err(ContentDefect::RecoveryAbandons)
        }
        (EventKind::Inception, Some(continuation @ Continuation::FixesCommitment(_)))
        | (EventKind::CommitmentRollover | EventKind::RootRecovery, Some(continuation)) => {
            Ok(Some(continuation))
        }
    }
}

/// Field 9: pairwise distinct members and a threshold within one to its
/// size. The decoder bounds its count at `MAX_ROOT_SET_SIZE`.
fn check_installed_root(
    preimage: &EventPreimage,
) -> Result<Option<&InstalledRootSet>, ContentDefect> {
    let Some(root) = &preimage.installed_root_set else {
        return Ok(None);
    };
    if !distinct(root.members.iter()) {
        return Err(ContentDefect::NotDistinct {
            list: DistinctList::RootSet,
        });
    }
    check_threshold(ThresholdField::Root, root.threshold, root.members.len())?;
    Ok(Some(root))
}

fn check_threshold(
    field: ThresholdField,
    threshold: u32,
    size: usize,
) -> Result<(), ContentDefect> {
    let within =
        threshold >= 1 && usize::try_from(threshold).is_ok_and(|threshold| threshold <= size);
    if within {
        Ok(())
    } else {
        Err(ContentDefect::ThresholdOutOfRange {
            field,
            threshold,
            size,
        })
    }
}

fn distinct<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|item| seen.insert(item))
}

/// Each signer group against the key set the table *The key set each signer
/// group verifies against* names: no repeated index, no index outside the
/// set, at least its threshold of indices, and for the reveal group, one
/// revealed key per index, each matching the standing commitment.
fn check_groups(
    position: Position<'_>,
    header: &EventHeader,
    preimage: &EventPreimage,
    installed_root: Option<&InstalledRootSet>,
    installed_keys: &InstalledKeys,
) -> Result<Vec<KeySet>, ContentDefect> {
    let mut key_sets = Vec::new();
    for group in header.groups() {
        let role = group.role();
        let keys = match (role, position) {
            (SignerGroupRole::Reveal, Position::Next(chain)) => {
                let commitment = match &*chain.head().commitment {
                    StandingCommitment::Fixed(commitment) => commitment,
                    StandingCommitment::Abandoned { .. } => {
                        return Err(ContentDefect::AfterAbandonment);
                    }
                };
                check_reveal(group, commitment, &preimage.revealed_keys)?;
                reveal_key_set(&chain.head().commitment, group, &preimage.revealed_keys)
                    .ok_or(ContentDefect::AfterAbandonment)?
            }
            (SignerGroupRole::Root | SignerGroupRole::StandingRoot, Position::Next(chain)) => {
                standing_root_key_set(chain)
            }
            // The set field 9 installs, whose keys this event's field 13
            // carries: every member of an installed root set is a key the
            // event installs (the inception installs every key it lists, and
            // a `RootRecovery` keeps no root member).
            (SignerGroupRole::Root | SignerGroupRole::ReplacementRoot, _) => root_key_set(
                installed_root.ok_or(ContentDefect::FieldAbsent { field: 9 })?,
                |key_id| installed_keys.get(key_id).map(|key| key.key().clone()),
            ),
            // An inception carries one root group; the decoder reads no
            // other group for it.
            (SignerGroupRole::Reveal | SignerGroupRole::StandingRoot, Position::Inception) => {
                return Err(ContentDefect::KindAtPosition {
                    kind: preimage.kind,
                });
            }
        };
        let mut seen = BTreeSet::new();
        for signer in group.signers() {
            let index = signer.index();
            if !seen.insert(index) {
                return Err(ContentDefect::RepeatedIndex { role, index });
            }
            // The index names a key of the set the group verifies against,
            // the one map 7a, 7b and step 9 read too.
            if !keys.keys.contains_key(&index) {
                return Err(ContentDefect::IndexOutOfRange { role, index });
            }
        }
        if !super::verdicts::reaches(seen.len(), keys.threshold) {
            return Err(ContentDefect::IndexCountBelowThreshold {
                role,
                named: seen.len(),
                threshold: keys.threshold,
            });
        }
        key_sets.push(keys);
    }
    Ok(key_sets)
}

/// The reveal group's own indicators: as many revealed keys as indices, and
/// each key's commitment the standing list's member at its index.
fn check_reveal(
    group: &HeaderGroup,
    commitment: &FixedCommitment,
    revealed_keys: &[SlhDsaPublicKey],
) -> Result<(), ContentDefect> {
    if group.signers().len() != revealed_keys.len() {
        return Err(ContentDefect::RevealCountMismatch {
            indices: group.signers().len(),
            keys: revealed_keys.len(),
        });
    }
    for (signer, key) in group.signers().iter().zip(revealed_keys) {
        let index = signer.index();
        let matches = commitment
            .commitments
            .get(usize::from(index))
            .is_some_and(|entry| entry.commitment == prerotation_commitment(key));
        if !matches {
            return Err(ContentDefect::RevealMismatch { index });
        }
    }
    Ok(())
}

/// A snapshot that passed its checks, with what it installs and drops and
/// what the checks resolved in it.
struct AppliedSnapshot {
    snapshot: KeyStateSnapshot,
    installed: Vec<InstalledEntry>,
    dropped: Vec<SnapshotEntry>,
    resolved: ResolvedKeys,
}

/// What a snapshot's key list installs and drops against the predecessor's.
struct KeyList {
    installed: Vec<SnapshotEntry>,
    dropped: Vec<SnapshotEntry>,
}

/// Where an entry of the key list sits relative to the predecessor's.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    /// `Current` here and at the predecessor, at its position there.
    Kept(usize),
    /// `Current` here and not at the predecessor.
    Added,
    /// `Current` at the predecessor and dropped here, at its position there.
    Dropped(usize),
}

/// Field 10: R8, the snapshot's own indicators, and its key list against
/// the predecessor's.
fn check_snapshot(
    position: Position<'_>,
    preimage: &EventPreimage,
    installed_root: Option<&InstalledRootSet>,
    installed_keys: &InstalledKeys,
) -> Result<Option<AppliedSnapshot>, ContentDefect> {
    let Some(snapshot) = &preimage.key_state else {
        return Ok(None);
    };
    let root = snapshot.root_set();
    // The size runs first: field 9 and the standing root are each bounded
    // at `MAX_ROOT_SET_SIZE`, so after either equality an oversized
    // snapshot root could only report the mismatch.
    let root_count = u32::try_from(root.members.len())
        .ok()
        .filter(|size| *size <= MAX_ROOT_SET_SIZE)
        .ok_or(ContentDefect::RootSetTooLarge {
            size: root.members.len(),
        })?;
    match (installed_root, position) {
        (Some(installed), _) if *installed != root => {
            return Err(ContentDefect::InstalledRootMismatch);
        }
        (None, Position::Next(chain)) if *chain.head().root != root => {
            return Err(ContentDefect::KeyStateRootChanged);
        }
        _ => {}
    }
    check_listing(snapshot)?;
    if snapshot.service_key_role != KeyRole::Active {
        return Err(ContentDefect::ServiceRoleNotActive {
            role: snapshot.service_key_role,
        });
    }
    if snapshot.delegator != Identifier::ZERO {
        return Err(ContentDefect::NonzeroDelegator);
    }
    for entry in &snapshot.keys {
        if entry.condition == KeyCondition::Compromised
            && entry.compromised_from > preimage.sequence
        {
            return Err(ContentDefect::CompromisedFromAfterSequence {
                key_id: entry.key_id,
                from: entry.compromised_from,
                sequence: preimage.sequence,
            });
        }
    }
    let KeyList { installed, dropped } = match position {
        Position::Inception => inception_key_list(snapshot)?,
        Position::Next(chain) => successor_key_list(chain, preimage.kind, snapshot)?,
    };
    let active = resolve_active(position, snapshot, installed_keys)?;
    let installed = installed
        .into_iter()
        .map(|entry| (entry, installed_keys.get(&entry.key_id).cloned()))
        .collect();
    Ok(Some(AppliedSnapshot {
        snapshot: snapshot.clone(),
        installed,
        dropped,
        resolved: ResolvedKeys { active, root_count },
    }))
}

/// The snapshot's own listing indicators (R3): no key listed twice, no
/// host wrapping key repeated, at most one `Current` `#active` key, and at
/// most `MAX_HOST_KEYS` `Current` host keys.
fn check_listing(snapshot: &KeyStateSnapshot) -> Result<(), ContentDefect> {
    // "A state-carrying event listing one public key more than once" (R3
    // indicators), compared within one space (`listed_key_id`).
    let mut listed = BTreeSet::new();
    for entry in &snapshot.keys {
        if !listed.insert(listed_key_id(entry)) {
            return Err(ContentDefect::KeyListedTwice {
                key_id: entry.key_id,
            });
        }
    }
    // "A `Host` entry whose `host_wrap_key_id` equals any other entry's
    // `host_wrap_key_id` in the snapshot" (R3 indicators).
    let mut wraps = BTreeSet::new();
    for wrap in snapshot
        .keys
        .iter()
        .filter_map(|entry| entry.role.wrap_key_id())
    {
        if !wraps.insert(wrap) {
            return Err(ContentDefect::HostWrapKeyNotDistinct { wrap_key_id: wrap });
        }
    }
    // "More than one key `Current` in the `Active` role" (R3 indicators),
    // and the root's count is the root set's own.
    let mut active = snapshot.keys.iter().filter(|entry| {
        entry.condition == KeyCondition::Current && entry.role == EntryRole::Active
    });
    if active.nth(1).is_some() {
        return Err(ContentDefect::TwoCurrentActive);
    }
    // "More than `MAX_HOST_KEYS` entries `Current` in the `Host` role" (R3
    // indicators; §9.18.17).
    let hosts = snapshot
        .keys
        .iter()
        .filter(|entry| {
            entry.condition == KeyCondition::Current && entry.role.kind() == KeyRole::Host
        })
        .count();
    if u32::try_from(hosts).map_or(true, |hosts| hosts > MAX_HOST_KEYS) {
        return Err(ContentDefect::TooManyHostKeys { count: hosts });
    }
    Ok(())
}

/// The snapshot's one `Current` `#active` key, the key its service-key
/// role designates.
fn resolve_active(
    position: Position<'_>,
    snapshot: &KeyStateSnapshot,
    installed_keys: &InstalledKeys,
) -> Result<scp_crypto::composite::CompositePublicKey, ContentDefect> {
    // The service role resolves after the key list: a `#active` key dropped
    // with no successor leaves the service role unresolved, so run first
    // this check would report every `Superseded` `#active` drop without a
    // successor as `ServiceRoleUnresolved`, and `SupersededWithoutSuccessor`
    // could never be found for that role. The role is `#active` (checked
    // above) and at most one key is `Current` in it (`TwoCurrentActive`), so
    // the designation scp-did computes for every key state is the one
    // `#active` key. The designation reads the key's public key, which the
    // event's own field 13 or the installing event's carried, through the
    // `KeyEntry` replay (R8) builds, so this check and every later reader
    // of the key state resolve one key.
    let entries: Vec<KeyEntry> = snapshot
        .keys
        .iter()
        .map(|entry| entry.with_public_key(listed_key(position, installed_keys, entry)))
        .collect();
    designated_service_key(snapshot.service_key_role, &entries)
        .map_err(|refusal| match refusal {
            ServiceKeyDesignationError::RoleNotActive(role) => {
                ContentDefect::ServiceRoleNotActive { role }
            }
            // `NotComposite` is unreachable: `check_algorithms` admits only
            // the composite in the `Active` role, and `check_installed_keys`
            // decodes every installed key as one.
            ServiceKeyDesignationError::NoCurrentKey | ServiceKeyDesignationError::NotComposite => {
                ContentDefect::ServiceRoleUnresolved
            }
            ServiceKeyDesignationError::SeveralCurrentKeys => ContentDefect::TwoCurrentActive,
        })
        .cloned()
}

/// The inception's key list: every entry is a key the inception installs,
/// so every entry is `Current`.
fn inception_key_list(snapshot: &KeyStateSnapshot) -> Result<KeyList, ContentDefect> {
    let mut installed = Vec::new();
    for entry in &snapshot.keys {
        if entry.condition != KeyCondition::Current {
            return Err(ContentDefect::KeyNotCurrentNorDropped {
                key_id: entry.key_id,
            });
        }
        installed.push(*entry);
    }
    Ok(KeyList {
        installed,
        dropped: Vec::new(),
    })
}

/// A later snapshot's key list against the predecessor's (R8 and the
/// definitions' snapshot order).
fn successor_key_list(
    chain: &ValidatedChain,
    kind: EventKind,
    snapshot: &KeyStateSnapshot,
) -> Result<KeyList, ContentDefect> {
    let previous = &chain.head().snapshot;
    if **previous == *snapshot {
        return Err(ContentDefect::SnapshotUnchanged);
    }
    let previous_current: BTreeMap<(bool, [u8; 32]), usize> = previous
        .keys
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.condition == KeyCondition::Current)
        .map(|(position, entry)| (listed_key_id(entry), position))
        .collect();

    let mut segments = Vec::new();
    let mut installed = Vec::new();
    let mut dropped = Vec::new();
    for entry in &snapshot.keys {
        let key_id = entry.key_id;
        // The chain's one lookup for this entry's key: what an earlier event
        // listed it as, in its own space.
        let earlier = if entry.is_signing() {
            chain.listed_signing(&key_id)
        } else {
            chain
                .listed_device(&key_id)
                .then_some(ListedKey::Key(EntryRole::Device))
        };
        if let Some(ListedKey::Key(installed_as)) = earlier {
            if installed_as.kind() != entry.role.kind() {
                return Err(ContentDefect::RoleChanged {
                    key_id,
                    installed: installed_as.kind(),
                    listed: entry.role.kind(),
                });
            }
            if installed_as != entry.role {
                return Err(ContentDefect::HostWrapKeyChanged { key_id });
            }
        }
        let at_predecessor = previous_current.get(&listed_key_id(entry)).copied();
        let segment = match (entry.condition, at_predecessor) {
            (KeyCondition::Current, Some(position)) => Segment::Kept(position),
            (KeyCondition::Current, None) => Segment::Added,
            (_, Some(position)) => Segment::Dropped(position),
            (_, None) => return Err(ContentDefect::KeyNotCurrentNorDropped { key_id }),
        };
        // "An event installs a key when its snapshot lists the key `Current`
        // and the key state at its predecessor (R8) does not list that key
        // `Current`" (§9.7.4.2 **Installation**), which is `Segment::Added`:
        // `chain.head().snapshot` is that key state, carried past a
        // `CommitmentRollover`. A kept key
        // installs nothing, whatever the kind: a `RootRecovery` may re-list
        // an uncompromised operational key (§9.12, "the controller's own key
        // re-listed otherwise"). Whether it may keep a root member, which
        // would sit in field 9 that installs K′, is open
        // (`00-open-questions.md`), so that case alone fails closed with its
        // own defect.
        if kind == EventKind::RootRecovery
            && entry.role == EntryRole::RootMember
            && matches!(segment, Segment::Kept(_))
        {
            return Err(ContentDefect::KeptRootMember { key_id });
        }
        if segment == Segment::Added {
            // "A public key is installed by at most one event on a chain ...
            // so a key's drop is final in every role" (§9.7.4.2
            // **Installation**; the R3 indicators "an entry, in any role, that
            // the event installs, whose key equals a key in any role that an
            // earlier event on the chain listed, or a next-set key that an
            // earlier event or this event revealed" and "a `Host` entry the
            // event installs whose `host_wrap_key_id` an earlier event on the
            // chain listed"). The event's own reveals are `check_freshness`'s.
            match earlier {
                Some(ListedKey::Key(_)) => {
                    return Err(ContentDefect::KeyInstalledTwice { key_id });
                }
                Some(ListedKey::Revealed) => {
                    return Err(ContentDefect::InstalledKeyRevealed { key_id });
                }
                None => {}
            }
            if let Some(wrap) = entry.role.wrap_key_id()
                && chain.listed_wrap(&wrap)
            {
                return Err(ContentDefect::WrapKeyReused { wrap_key_id: wrap });
            }
            installed.push(*entry);
        }
        if matches!(segment, Segment::Dropped(_)) {
            dropped.push(*entry);
        }
        segments.push((segment, key_id));
    }
    check_no_silent_drop(&previous_current, snapshot)?;
    check_successors(&installed, &dropped)?;
    check_order(&segments)?;
    Ok(KeyList { installed, dropped })
}

/// Every key `Current` at the predecessor is kept `Current` or listed as
/// dropped (R3: "a state-carrying event whose key list neither keeps
/// `Current` nor lists as dropped a key `Current` at its predecessor").
fn check_no_silent_drop(
    previous_current: &BTreeMap<(bool, [u8; 32]), usize>,
    snapshot: &KeyStateSnapshot,
) -> Result<(), ContentDefect> {
    for &(signing, key_id) in previous_current.keys() {
        if !snapshot
            .keys
            .iter()
            .any(|entry| listed_key_id(entry) == (signing, key_id))
        {
            return Err(ContentDefect::SilentDrop { key_id });
        }
    }
    Ok(())
}

/// A dropped entry `Superseded` has a successor in its role among the keys
/// the event installs, and a `Retired` one has none (R3).
fn check_successors(
    installed: &[SnapshotEntry],
    dropped: &[SnapshotEntry],
) -> Result<(), ContentDefect> {
    for entry in dropped {
        let successor = installed
            .iter()
            .any(|installed| installed.role.kind() == entry.role.kind());
        match entry.condition {
            KeyCondition::Superseded if !successor => {
                return Err(ContentDefect::SupersededWithoutSuccessor {
                    key_id: entry.key_id,
                });
            }
            KeyCondition::Retired if successor => {
                return Err(ContentDefect::RetiredWithSuccessor {
                    key_id: entry.key_id,
                });
            }
            KeyCondition::Current
            | KeyCondition::Superseded
            | KeyCondition::Retired
            | KeyCondition::Compromised => {}
        }
    }
    Ok(())
}

/// The key list follows the snapshot order the definitions state.
fn check_order(segments: &[(Segment, [u8; 32])]) -> Result<(), ContentDefect> {
    // Kept entries in their existing order, then added keys, then dropped
    // entries in their existing order: the segment sequence never steps
    // back. `Segment`'s order ranks `Kept` below `Added` below `Dropped`,
    // and positions within `Kept` and `Dropped`.
    for pair in segments.windows(2) {
        if let [(before, _), (after, key_id)] = pair {
            let in_order = match (before, after) {
                (Segment::Added, Segment::Added) => true,
                _ => before < after,
            };
            if !in_order {
                return Err(ContentDefect::SnapshotOrder { key_id: *key_id });
            }
        }
    }
    Ok(())
}

/// Field 12's commitment: a pairwise distinct list, a next threshold within
/// one to its size and at least the root threshold after the event (R4 and
/// the R3 indicators). The decoder bounds the list at `MAX_NEXT_SET_SIZE`.
fn check_next_commitment(
    position: Position<'_>,
    preimage: &EventPreimage,
    continuation: Option<&Continuation>,
    root_after: &InstalledRootSet,
    digest: [u8; 32],
) -> Result<Option<StandingCommitment>, ContentDefect> {
    match continuation {
        None => Ok(None),
        Some(Continuation::Abandons) => {
            // Only a `CommitmentRollover` reaches here (field 12 by kind),
            // and never at the inception.
            if matches!(position, Position::Inception) {
                return Err(ContentDefect::InceptionFixesNoCommitment);
            }
            Ok(Some(StandingCommitment::Abandoned {
                at_sequence: preimage.sequence,
                event_digest: digest,
            }))
        }
        Some(Continuation::FixesCommitment(commitment)) => {
            if !distinct(commitment.commitments.iter().map(|entry| entry.commitment)) {
                return Err(ContentDefect::NotDistinct {
                    list: DistinctList::Commitments,
                });
            }
            check_threshold(
                ThresholdField::Next,
                commitment.next_threshold,
                commitment.commitments.len(),
            )?;
            if commitment.next_threshold < root_after.threshold {
                return Err(ContentDefect::NextThresholdBelowRoot {
                    next_threshold: commitment.next_threshold,
                    root_threshold: root_after.threshold,
                });
            }
            Ok(Some(StandingCommitment::Fixed(commitment.clone())))
        }
    }
}

/// The event's own reveals and fixed commitments, and the chain's keys and
/// fixed commitments through its predecessor. Every freshness rule reads "at
/// or before the event" through this one view, so no rule can read the
/// chain's half without the event's.
///
/// The event's own installations carry no set here: a commitment the event
/// fixes that equals the commitment of a key the event installs is that
/// key's `InstalledKeyCommitted`, which [`check_freshness`] tests first, so
/// [`commits_to`](Self::commits_to) reads the chain's keys and the event's
/// reveals alone. The chain's keys against an installed key are the key
/// list's check (`successor_key_list`), which reads the same chain
/// structure.
struct AtOrBefore<'c> {
    chain: Option<&'c ValidatedChain>,
    revealed: BTreeSet<[u8; 32]>,
    revealed_commitments: BTreeSet<[u8; 32]>,
    fixed: BTreeSet<[u8; 32]>,
}

impl AtOrBefore<'_> {
    fn was_fixed(&self, commitment: &[u8; 32]) -> bool {
        self.fixed.contains(commitment)
            || self.chain.is_some_and(|chain| chain.was_fixed(commitment))
    }

    /// What the signing key whose commitment is `commitment` was listed as
    /// at or before the event, outside the event's own installations.
    fn commits_to(&self, commitment: &[u8; 32]) -> Option<ListedKey> {
        self.chain
            .and_then(|chain| chain.listed_commitment(commitment))
            .or_else(|| {
                self.revealed_commitments
                    .contains(commitment)
                    .then_some(ListedKey::Revealed)
            })
    }
}

/// Commitment freshness and the event's own reveals against what it
/// installs (§9.7.4.2 **Installation**, **Commitment freshness**, R3): no
/// key the event installs is a key the event reveals, installed keys and
/// fixed commitments are disjoint in both directions at or before the event,
/// and no fixed commitment commits to a revealed key. A key's commitment is
/// the commitment construction over its encoding; a `Device` entry carries
/// no key, so none of these rules reads one.
fn check_freshness(
    position: Position<'_>,
    preimage: &EventPreimage,
    snapshot: Option<&AppliedSnapshot>,
    continuation: Option<&StandingCommitment>,
) -> Result<(), ContentDefect> {
    let installed: &[InstalledEntry] = snapshot.map_or(&[], |applied| applied.installed.as_slice());
    let fixed = fixed_commitments(continuation);
    let seen = AtOrBefore {
        chain: match position {
            Position::Next(chain) => Some(chain),
            Position::Inception => None,
        },
        revealed: preimage
            .revealed_keys
            .iter()
            .map(|key| *key.key_id().as_bytes())
            .collect(),
        revealed_commitments: preimage
            .revealed_keys
            .iter()
            .map(prerotation_commitment)
            .collect(),
        fixed: fixed.iter().copied().collect(),
    };
    for (entry, key) in installed {
        let Some(key) = key else {
            continue;
        };
        if seen.revealed.contains(&entry.key_id) {
            return Err(ContentDefect::InstalledKeyRevealed {
                key_id: entry.key_id,
            });
        }
        if seen.was_fixed(&commitment_of(key.key().as_bytes())) {
            return Err(ContentDefect::InstalledKeyCommitted {
                key_id: entry.key_id,
            });
        }
    }
    for commitment in &fixed {
        match seen.commits_to(commitment) {
            Some(ListedKey::Key(_)) => {
                return Err(ContentDefect::CommitmentToInstalledKey {
                    commitment: *commitment,
                });
            }
            Some(ListedKey::Revealed) => {
                return Err(ContentDefect::CommitmentToRevealedKey {
                    commitment: *commitment,
                });
            }
            None => {}
        }
    }
    Ok(())
}

/// The commitments an event's continuation fixes, in list order: none when
/// it fixes no commitment or abandons the standing one.
fn fixed_commitments(continuation: Option<&StandingCommitment>) -> Vec<[u8; 32]> {
    match continuation {
        Some(StandingCommitment::Fixed(commitment)) => commitment
            .commitments
            .iter()
            .map(|entry| entry.commitment)
            .collect(),
        Some(StandingCommitment::Abandoned { .. }) | None => Vec::new(),
    }
}

/// The event this content adds, as a chain entry, carried by `unit`: the
/// exact bytes that passed the check order (on the unsigned-candidate path,
/// the candidate's signed preimage, which no reader of a
/// `ValidatedChange` sees).
pub(super) fn chain_event(
    applied: &Applied,
    digest: [u8; 32],
    preimage: &EventPreimage,
    unit: Arc<[u8]>,
) -> ChainEvent {
    ChainEvent {
        digest,
        sequence: preimage.sequence,
        kind: preimage.kind,
        // A `StandingRoot` group is the one group whose key set is the root
        // standing at the predecessor on a reveal-authorized event
        // (`check_groups`, `signer_group_roles`); `RootRecovery{Lost}`
        // carries none and K′ verifies against the set the event installs.
        reveal_root_cosigned: applied
            .signers
            .iter()
            .any(|signer| signer.role == SignerGroupRole::StandingRoot),
        standing_root: preimage.standing_root,
        unit,
        root: Arc::clone(&applied.root),
        commitment: Arc::clone(&applied.commitment),
        snapshot: Arc::clone(&applied.snapshot),
        resolved: applied.resolved.clone(),
    }
}

#[cfg(test)]
mod tests {
    use scp_did::CustodyType;

    use super::*;

    /// A `Current` `Host` entry whose `key_id` and `host_wrap_key_id` are
    /// distinct for each `n`.
    fn host(n: u32, condition: KeyCondition) -> SnapshotEntry {
        let mut key_id = [0; 32];
        key_id[..4].copy_from_slice(&n.to_be_bytes());
        let mut wrap_key_id = key_id;
        wrap_key_id[31] = 0xFF;
        SnapshotEntry {
            key_id,
            role: EntryRole::Host { wrap_key_id },
            condition,
            compromised_from: 0,
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
        }
    }

    fn hosts(current: u32, superseded: u32) -> KeyStateSnapshot {
        let keys = (0..current)
            .map(|n| host(n, KeyCondition::Current))
            .chain((current..current + superseded).map(|n| host(n, KeyCondition::Superseded)))
            .collect();
        KeyStateSnapshot {
            root_threshold: 1,
            keys,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        }
    }

    /// §9.7.4.2 R3: "more than `MAX_HOST_KEYS` entries `Current` in the
    /// `Host` role" is a defect, and an entry in another condition does not
    /// count (§9.18.17). Field 13 bounds how many host keys one event can
    /// install, so the bound is reached across events, and this test reads
    /// the snapshot check alone.
    #[test]
    fn more_than_max_host_keys_current_hosts_is_a_defect() {
        assert_eq!(
            check_listing(&hosts(MAX_HOST_KEYS + 1, 0)),
            Err(ContentDefect::TooManyHostKeys { count: 513 })
        );
        assert_eq!(check_listing(&hosts(MAX_HOST_KEYS, 1)), Ok(()));
    }
}
