//! The tree-key arm and the leaf map (`09-security-model.md` §9.7.1, "The
//! attested key is group state", "The leaf map", and "How a verifier
//! resolves a `signing_key_id` fragment: four arms").
//!
//! A member verifies an in-group signature made under `#active` against the
//! `active_key` of the leaf the signature's route names, read from the leaf
//! map of the epoch whose secrets decrypted the carrying message. The arm
//! resolves no fragment and reads no key-event log: every function here
//! takes the map and the signed bytes, and nothing else
//! (`tests/structural.rs` pins it).
//!
//! The map's storage, and its write in the transaction that merges a Commit,
//! live in `scp-mls` (`leaf_map_store`). This module holds the pure map and
//! the verdict, so each check runs with no MLS group.

mod error;

use std::collections::BTreeMap;

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, PUBLIC_KEY_LEN, verify as verify_composite};
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, SigningKeyId};

use crate::context::key_positions::{AttestedKey, LeafStanding, StaleCause};
use crate::crypto::canonical::SignedPreimage;

pub use error::{EpochAlreadyMapped, LeafMapDecodeError, TreeKeyError};

/// A leaf's status in one epoch (§9.7.1, "The leaf map").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafStatus {
    /// Every condition of "Current" holds.
    Current,
    /// A condition of "Current" fails and the position is not Contested.
    Stale,
    /// The position is held and Contested.
    Contested,
}

impl From<LeafStanding> for LeafStatus {
    fn from(standing: LeafStanding) -> Self {
        match standing {
            LeafStanding::Current => Self::Current,
            LeafStanding::Stale(_) => Self::Stale,
            LeafStanding::Contested => Self::Contested,
        }
    }
}

impl LeafStatus {
    const fn to_byte(self) -> u8 {
        match self {
            Self::Current => 0,
            Self::Stale => 1,
            Self::Contested => 2,
        }
    }

    const fn from_byte(byte: u8) -> Result<Self, LeafMapDecodeError> {
        match byte {
            0 => Ok(Self::Current),
            1 => Ok(Self::Stale),
            2 => Ok(Self::Contested),
            other => Err(LeafMapDecodeError::Status(other)),
        }
    }
}

/// One leaf's entry in one epoch's map: `{identifier, active_key,
/// signature_key, status, closed}` (§9.7.1, "The leaf map").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafMapEntry {
    /// The identity the leaf's `0xFF03` attestation binds.
    pub identifier: Identifier,
    /// The attestation's `active_key`: the 2,689-byte composite key
    /// (`09-security-model.md` §9.5.2 `KeyPackageAttestation` field 7).
    pub active_key: CompositePublicKey,
    /// The leaf's own `signature_key` in the epoch's ratchet tree: the
    /// 2,689-byte composite public key a governance proposal or vote from
    /// the leaf verifies under (`05-contexts.md` §5.9.1 check 2).
    pub signature_key: Box<[u8; LEAF_SIGNATURE_KEY_LEN]>,
    /// The leaf's status in the epoch.
    pub status: LeafStatus,
    /// Whether a later Commit that made the leaf stale or contested closed
    /// this entry.
    pub closed: bool,
}

/// Bytes of a leaf's `signature_key`: a composite public key
/// (`09-security-model.md` §9.5).
pub const LEAF_SIGNATURE_KEY_LEN: usize = PUBLIC_KEY_LEN;

/// The `active_key_algorithm` byte of the composite signature,
/// `KEY_ALGORITHM_MLDSA87_ECDSA_P384`, the only algorithm a leaf-map entry
/// holds (§9.5.2 `KeyPackageAttestation` field 8, §9.18.17).
const COMPOSITE_ALGORITHM: u8 = 0x01;

impl LeafMapEntry {
    /// The entry of a leaf whose verified attestation names `key` and whose
    /// ratchet-tree `signature_key` is `signature_key`, at the standing
    /// `standing` gives that key in the epoch. The entry starts open.
    ///
    /// `None` when `key`'s `active_key_algorithm` is not the composite's
    /// (`0x01`), the only algorithm an entry holds. What a `None` means for
    /// the map is the caller's verdict.
    #[must_use]
    pub fn from_attested(
        key: AttestedKey<'_>,
        signature_key: Box<[u8; LEAF_SIGNATURE_KEY_LEN]>,
        standing: impl FnOnce(AttestedKey<'_>) -> LeafStanding,
    ) -> Option<Self> {
        (key.active_key_algorithm == COMPOSITE_ALGORITHM).then(|| Self {
            identifier: *key.identifier,
            active_key: key.active_key.clone(),
            signature_key,
            status: standing(key).into(),
            closed: false,
        })
    }

    /// The attested key the entry holds, under the composite, the only
    /// algorithm an entry is built for.
    #[must_use]
    pub const fn attested_key(&self) -> AttestedKey<'_> {
        AttestedKey {
            identifier: &self.identifier,
            active_key: &self.active_key,
            active_key_algorithm: COMPOSITE_ALGORITHM,
        }
    }
}

/// The encoded length of one entry: `BE32(leaf_index) ‖ identifier (32) ‖
/// active_key (2,689) ‖ signature_key (2,689) ‖ status (1) ‖ closed (1)`.
const ENTRY_LEN: usize = 4 + 32 + PUBLIC_KEY_LEN + LEAF_SIGNATURE_KEY_LEN + 1 + 1;

/// One epoch's leaf map, from `leaf_index` to the leaf's entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafMap(BTreeMap<u32, LeafMapEntry>);

impl LeafMap {
    /// The map holding `entries`.
    #[must_use]
    pub const fn new(entries: BTreeMap<u32, LeafMapEntry>) -> Self {
        Self(entries)
    }

    /// The entry of the leaf at `leaf_index`.
    #[must_use]
    pub fn entry(&self, leaf_index: u32) -> Option<&LeafMapEntry> {
        self.0.get(&leaf_index)
    }

    /// Each leaf index and its entry, ascending by index.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &LeafMapEntry)> + '_ {
        self.0.iter().map(|(index, entry)| (*index, entry))
    }

    /// The map's bytes: `BE32(count)`, then each entry in ascending
    /// `leaf_index` order.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.0.len() * ENTRY_LEN);
        // A map of 2^32 entries, 300 GB, cannot be held in memory, so the
        // count fits in 32 bits.
        out.extend_from_slice(
            &u32::try_from(self.0.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (index, entry) in &self.0 {
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(entry.identifier.as_bytes());
            out.extend_from_slice(entry.active_key.as_bytes());
            out.extend_from_slice(entry.signature_key.as_slice());
            out.push(entry.status.to_byte());
            out.push(u8::from(entry.closed));
        }
        out
    }

    /// Decodes the bytes [`Self::to_bytes`] writes.
    ///
    /// # Errors
    ///
    /// [`LeafMapDecodeError`]: bytes that end early or carry trailing bytes,
    /// an index not above the previous one, an `active_key` that fails §9.5
    /// key validation, a status above 2, or a `closed` byte above 1.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeafMapDecodeError> {
        let (count, mut rest) = bytes
            .split_first_chunk::<4>()
            .ok_or(LeafMapDecodeError::Truncated)?;
        let count = usize::try_from(u32::from_be_bytes(*count))
            .map_err(|_| LeafMapDecodeError::Truncated)?;
        let mut entries = BTreeMap::new();
        let mut previous: Option<u32> = None;
        for _ in 0..count {
            let (entry, tail) = rest
                .split_first_chunk::<ENTRY_LEN>()
                .ok_or(LeafMapDecodeError::Truncated)?;
            rest = tail;
            let (index, entry) = decode_entry(entry)?;
            if previous.is_some_and(|previous| index <= previous) {
                return Err(LeafMapDecodeError::IndexOrder(index));
            }
            previous = Some(index);
            entries.insert(index, entry);
        }
        if !rest.is_empty() {
            return Err(LeafMapDecodeError::TrailingBytes(rest.len()));
        }
        Ok(Self(entries))
    }
}

/// One encoded entry and its index.
fn decode_entry(bytes: &[u8; ENTRY_LEN]) -> Result<(u32, LeafMapEntry), LeafMapDecodeError> {
    let (index, rest) = bytes.split_at(4);
    let (identifier, rest) = rest.split_at(32);
    let (active_key, rest) = rest.split_at(PUBLIC_KEY_LEN);
    let (signature_key, flags) = rest.split_at(LEAF_SIGNATURE_KEY_LEN);
    let index: [u8; 4] = index
        .try_into()
        .map_err(|_| LeafMapDecodeError::Truncated)?;
    let identifier: [u8; 32] = identifier
        .try_into()
        .map_err(|_| LeafMapDecodeError::Truncated)?;
    let active_key =
        CompositePublicKey::from_bytes(active_key).map_err(|_| LeafMapDecodeError::Key)?;
    let signature_key: [u8; LEAF_SIGNATURE_KEY_LEN] = signature_key
        .try_into()
        .map_err(|_| LeafMapDecodeError::Truncated)?;
    let [status, closed] = *flags else {
        return Err(LeafMapDecodeError::Truncated);
    };
    let closed = match closed {
        0 => false,
        1 => true,
        other => return Err(LeafMapDecodeError::ClosedFlag(other)),
    };
    Ok((
        u32::from_be_bytes(index),
        LeafMapEntry {
            identifier: Identifier::from_bytes(identifier),
            active_key,
            signature_key: Box::new(signature_key),
            status: LeafStatus::from_byte(status)?,
            closed,
        },
    ))
}

/// What a held message stores: the epoch whose secrets decrypted it and the
/// MLS sender's leaf index, and no copy of the entry (§9.7.1, "Held
/// messages"). Verification reads the live map through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldRef {
    /// The epoch whose secrets decrypted the carrying message.
    pub epoch: u64,
    /// The MLS sender's leaf index.
    pub leaf_index: u32,
}

/// The leaf maps of every epoch whose secrets the member holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafMaps(BTreeMap<u64, LeafMap>);

impl LeafMaps {
    /// Holds `map` as the map of `epoch`, the epoch an installer installs.
    ///
    /// # Errors
    ///
    /// [`EpochAlreadyMapped`] when `epoch` already has a map; nothing
    /// changes.
    pub fn install(&mut self, epoch: u64, map: LeafMap) -> Result<(), EpochAlreadyMapped> {
        self.require_unmapped(epoch)?;
        self.0.insert(epoch, map);
        Ok(())
    }

    /// Writes the map of `new_epoch`, which the merged Commit F starts, and
    /// closes every entry F made stale or contested in each held epoch
    /// before `new_epoch` (§9.7.1, "Closing").
    ///
    /// `standing` gives a key's standing at F's merged positions, the same
    /// function `map`'s entries were built under. An earlier entry is closed
    /// when its attested key's standing there is contested, or stale for a
    /// cause other than [`StaleCause::NotHeld`]. That covers a leaf F leaves
    /// in place under a key F makes stale or contested, and a leaf F replaces
    /// whose old key F retires, whichever leaf now holds the index.
    ///
    /// A Remove alone closes no entry (§9.7.1, "Closing"): it records no
    /// position, so it makes no leaf stale. The removal of an identity's
    /// last leaf shows as [`StaleCause::NotHeld`], which a position reports
    /// only when the identity holds no leaf in F's tree, so the entry stays
    /// open; the removal of one of its leaves leaves its key's standing as
    /// it was.
    ///
    /// # Errors
    ///
    /// [`EpochAlreadyMapped`] when `new_epoch` already has a map; nothing
    /// changes.
    pub fn merge(
        &mut self,
        new_epoch: u64,
        map: LeafMap,
        standing: impl Fn(AttestedKey<'_>) -> LeafStanding,
    ) -> Result<(), EpochAlreadyMapped> {
        self.require_unmapped(new_epoch)?;
        for earlier in self.0.range_mut(..new_epoch).map(|(_, map)| map) {
            for entry in earlier.0.values_mut() {
                if closes(standing(entry.attested_key())) {
                    entry.closed = true;
                }
            }
        }
        self.0.insert(new_epoch, map);
        Ok(())
    }

    /// Refuses an epoch that already has a map.
    ///
    /// # Errors
    ///
    /// [`EpochAlreadyMapped`] when `epoch` already has a map.
    pub fn require_unmapped(&self, epoch: u64) -> Result<(), EpochAlreadyMapped> {
        if self.0.contains_key(&epoch) {
            return Err(EpochAlreadyMapped(epoch));
        }
        Ok(())
    }

    /// Drops the map of every epoch below `keep_from`.
    pub fn prune(&mut self, keep_from: u64) {
        self.0 = self.0.split_off(&keep_from);
    }

    /// The entry `at` names, read from the live map.
    #[must_use]
    pub fn lookup(&self, at: HeldRef) -> Option<&LeafMapEntry> {
        self.0.get(&at.epoch)?.entry(at.leaf_index)
    }

    /// The epochs that have a map, ascending.
    pub fn epochs(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.keys().copied()
    }

    /// Each epoch and its map, ascending by epoch.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &LeafMap)> + '_ {
        self.0.iter().map(|(epoch, map)| (*epoch, map))
    }
}

/// The class a separator's signature verifies under outside the tree-key
/// arm (§9.7.1, "Every signed structure is classified").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureClass {
    /// Current key only; the default for a separator the table does not
    /// list.
    Attestation,
    /// Accepted before the boundary.
    Content,
    /// Anchored to a key-state position.
    LogAnchored,
    /// The key-event log's own rules (§9.7.4.2 R3).
    KeyEvent,
}

/// Whether F's merge closes an earlier entry whose key stands at `standing`
/// at F's positions (§9.7.1, "Closing"): a contest, or a stale cause other
/// than the identity holding no leaf in F's tree, which a Remove alone
/// causes.
const fn closes(standing: LeafStanding) -> bool {
    match standing {
        LeafStanding::Current | LeafStanding::Stale(StaleCause::NotHeld) => false,
        LeafStanding::Stale(_) | LeafStanding::Contested => true,
    }
}

/// The arm an in-group signature takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InGroupArm {
    /// The tree-key arm: the separator is on the route's tree-key list.
    TreeKey,
    /// The arm of the separator's class-table row.
    Class(SignatureClass),
}

/// How an MLS message of the context carries a signature to its verifier
/// (§9.7.1, "A signature is in-group when it reaches the verifier inside an
/// MLS message of the context by one of two routes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InGroupRoute {
    /// The payload of an application message ("Sent directly").
    Direct,
    /// A signature inside a Commit's governance leaf block, checkpoint or
    /// reset re-add ("Carried in a Commit").
    CarriedInCommit,
}

/// The separators the direct route verifies under the tree-key arm,
/// exactly (§9.7.1, "Sent directly").
const DIRECT: [&str; 4] = [
    "SCP-INNER-ENVELOPE-V1:",
    "SCP-EPOCH-ADVANCE-V1:",
    "SCP-BLOCK-NOTIFICATION-V1:",
    "SCP-KEY-REQUEST-V1:",
];

/// The separators a Commit carries under the tree-key arm (§9.7.1,
/// "Carried in a Commit"): a governance leaf signature, a checkpoint
/// creator signature or cosignature, and a reset request.
const CARRIED_IN_COMMIT: [&str; 3] = [
    "SCP-EVENT-V2:",
    "SCP-STATE-CHECKPOINT-V1:",
    "SCP-RESET-REQUEST-V2:",
];

/// The content row of the class table.
const CONTENT: [&str; 7] = [
    "SCP-INNER-ENVELOPE-V1:",
    "SCP-BROADCAST-ENVELOPE-V1:",
    "SCP-RECEIPT-V1:",
    "SCP-OUTLET-CHUNK-SIG-V1:",
    "SCP-OUTLET-CREDIT-V1:",
    "SCP-OUTLET-CANCEL-V1:",
    "SCP-RESET-REQUEST-V2:",
];

/// The log-anchored row of the class table.
const LOG_ANCHORED: [&str; 12] = [
    "SCP-KEY-DESTRUCTION-V1:",
    "SCP-STATE-CHECKPOINT-V1:",
    "SCP-EVENT-V2:",
    "SCP-OUTLET-REGISTRATION-V3:",
    "SCP-CONTEXT-GENESIS-V2:",
    "SCP-STANDING-CONSENT-V1:",
    "SCP-CONTEXT-OPERATOR-CLAIM-V1:",
    "SCP-CONTEXT-HEAD-V1:",
    "SCP-SUBSCRIBER-SUBMIT-V1:",
    "SCP-CONTEXT-RECORD-SIG-V1:",
    "SCP-CONTEXT-HEAD-REATTEST-V1:",
    "SCP-NODE-LIST-V1:",
];

/// The arm a signature under `separator` takes when an MLS message of the
/// context carries it by `route` (§9.7.1, "Sent directly" and "Carried in a
/// Commit").
///
/// The four direct separators take the tree-key arm on the direct route,
/// and the three Commit-carried separators on the Commit route. Every
/// other pairing takes the arm of [`class_table_row`]. Which leaf a
/// Commit-carried signature verifies under (the committer's, the
/// `UpdatePath` leaf, a cosigner's or the re-added leaf) is the caller's.
#[must_use]
pub fn in_group_arm(route: InGroupRoute, separator: &str) -> InGroupArm {
    let tree_key = match route {
        InGroupRoute::Direct => DIRECT.as_slice(),
        InGroupRoute::CarriedInCommit => CARRIED_IN_COMMIT.as_slice(),
    };
    if tree_key.contains(&separator) {
        InGroupArm::TreeKey
    } else {
        InGroupArm::Class(class_table_row(separator))
    }
}

/// The row of §9.7.1's classification table that lists `separator`, and
/// the attestation row for a separator the table does not list. A
/// signature outside both in-group routes takes this row's arm.
#[must_use]
pub fn class_table_row(separator: &str) -> SignatureClass {
    if CONTENT.contains(&separator) {
        SignatureClass::Content
    } else if LOG_ANCHORED.contains(&separator) {
        SignatureClass::LogAnchored
    } else if separator == "SCP-KEL-EVENT-V1:" {
        SignatureClass::KeyEvent
    } else {
        SignatureClass::Attestation
    }
}

/// Verifies an in-group signature under the tree-key arm (§9.7.1, "Tree-key
/// arm").
///
/// `at` names the epoch whose secrets decrypted the carrying message and the
/// MLS sender's leaf; `signer` is the identifier the payload names
/// (`sender_did`, `requester_did`, `blocker`); `preimage` is the payload's
/// whole §9.5.1 preimage, and `signature` the `#active` composite signature
/// over it (§9.5), verified under `SCP-ACTIVE-SIGNATURE-V1`.
///
/// # Errors
///
/// In this order: [`TreeKeyError::NoEntry`], [`TreeKeyError::Closed`],
/// [`TreeKeyError::Stale`], [`TreeKeyError::Contested`],
/// [`TreeKeyError::SignerMismatch`], [`TreeKeyError::NotActive`],
/// [`TreeKeyError::SignatureInvalid`].
pub fn verify_in_group(
    maps: &LeafMaps,
    at: HeldRef,
    signer: &str,
    signing_key_id: SigningKeyId,
    preimage: &SignedPreimage,
    signature: &ScpSignature,
) -> Result<(), TreeKeyError> {
    let entry = current_leaf_in_group(maps, at, signer)?;
    if signing_key_id != SigningKeyId::Active {
        return Err(TreeKeyError::NotActive);
    }
    verify_composite(
        &entry.active_key,
        preimage.as_bytes(),
        SignatureContext::Active,
        signature.signature(),
    )
    .map_err(|_| TreeKeyError::SignatureInvalid)
}

/// The sender leaf's entry, when the tree-key arm's standing checks pass.
///
/// The leaf map holds an entry for `at`, the entry is open, its leaf is
/// `Current`, and `signer` is the identifier the leaf's attestation binds
/// (§9.7.1, "Tree-key arm", checks one to five).
///
/// [`verify_in_group`] runs these checks before it verifies under the
/// entry's `active_key`; a governance proposal or vote runs them before it
/// verifies under the sender leaf's `signature_key` (`05-contexts.md`
/// §5.9.1 checks 1 and 2).
///
/// # Errors
///
/// In this order: [`TreeKeyError::NoEntry`], [`TreeKeyError::Closed`],
/// [`TreeKeyError::Stale`], [`TreeKeyError::Contested`],
/// [`TreeKeyError::SignerMismatch`].
pub fn current_leaf_in_group<'a>(
    maps: &'a LeafMaps,
    at: HeldRef,
    signer: &str,
) -> Result<&'a LeafMapEntry, TreeKeyError> {
    let HeldRef { epoch, leaf_index } = at;
    let entry = maps
        .lookup(at)
        .ok_or(TreeKeyError::NoEntry { epoch, leaf_index })?;
    if entry.closed {
        return Err(TreeKeyError::Closed { epoch, leaf_index });
    }
    match entry.status {
        LeafStatus::Current => {}
        LeafStatus::Stale => return Err(TreeKeyError::Stale { epoch, leaf_index }),
        LeafStatus::Contested => return Err(TreeKeyError::Contested { epoch, leaf_index }),
    }
    if signer.parse::<Identifier>().ok() != Some(entry.identifier) {
        return Err(TreeKeyError::SignerMismatch);
    }
    Ok(entry)
}

#[cfg(test)]
mod tests;
