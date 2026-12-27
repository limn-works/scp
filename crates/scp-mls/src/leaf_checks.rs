//! The receiver's check-set for an attested leaf, and the sender's
//! freshness check.
//!
//! The leaf carries a ten-field [`LeafAttestation`] (`09-security-model.md`
//! §9.5.2). The checks are §9.7.1's "Verification (MUST) — the checks" and
//! "Verification (MUST) — the key-state-free checks"; the sender's check is
//! §9.7.1 check 13a.
//!
//! [`check_attested_leaf`] runs every receiver check on one leaf that
//! enters or replaces a leaf of the tree, at the site that places it:
//! - the key-state-free checks ([`check_leaf_key_state_free`]) at every
//!   site;
//! - checks 7 and 8, the two `init_key` checks, on an Add's `KeyPackage`
//!   and at no other site, because the handshake structure triggers them
//!   and no attestation field does;
//! - check 4a on an `UpdatePath` leaf and an Update-proposal leaf;
//! - check 1 through SCP-402's [`check_leaf_entry`], which reads the merged
//!   key positions and the tree the Commit creates.
//!
//! The members that process an Add run checks 7 and 8 on its `KeyPackage`.
//! A Welcome's joiner installs through the tree installer, which runs the
//! key-state-free checks on every leaf other than its own, so a Welcome has
//! no site of its own.
//!
//! Every check reads only its arguments: no clock, no resolver, no node and
//! no transport. A receiver applies neither clock part of check 13; only the
//! sender applies them, through [`check_sender_freshness`]. A structural
//! test reads `leaf_checks.rs` only: it fails when a path this file names
//! resolves outside the items it allows, which include no clock, resolver,
//! identity backend, relay, transport or node client. It does not read the
//! functions this file calls.
//!
//! The caller takes a check's leaf and its [`LeafCheck::leaf_index`] from
//! one read of the tree the Commit creates: check 1 decides where a `#host`
//! leaf may sit from that index, so a leaf paired with another leaf's index
//! is judged at the wrong place.
//!
//! No production path calls these functions: SCP-406 runs
//! [`check_attested_leaf`] on the receive path and maps [`LeafCheckError`]
//! and [`SenderFreshnessError`] in every binding, and SCP-403's tree
//! installer runs [`check_leaf_key_state_free`] on every leaf it installs.

use openmls::prelude::{BasicCredential, KeyPackage, LeafNode};
use openmls::treesync::LeafNodeSource;
use scp_protocol::context::key_positions::{
    Adder, EpochTree, LeafEntry, LeafEntryError, LeafEntryVerdict, LeafSite, MergedPositions,
    ReplacedLeaf, check_leaf_entry,
};

use crate::capability_checks::{CapabilityError, check_leaf_capabilities};
use crate::credential::LeafCredential;
use crate::keypackage_attestation::{
    CLOCK_SKEW_TOLERANCE_SECS, MAX_KEYPACKAGE_ATTESTATION_LIFETIME, leaf_encryption_key,
};
use crate::leaf_attestation::{LeafAttestation, LeafAttestationDecodeError};
use crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE;

/// The path an Add places its leaf by; each maps onto SCP-402's
/// [`LeafSite`] of the same name.
#[derive(Debug, Clone, Copy)]
pub enum AddSite<'a> {
    /// An Add of a member's leaf, and the proposer of its `AddMember`.
    Add(Adder<'a>),
    /// A reset re-add (`23-sync-and-offline-strategy.md` §23.5.2).
    ResetReAdd,
    /// An Add in an own-device Commit
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
    OwnDeviceAdd,
    /// The Add of a re-seat (§9.7.1, "The re-seat").
    Reseat,
}

/// The leaf a check reads, with the site that places it (§9.7.1, the four
/// leaf-creation sites).
#[derive(Debug, Clone, Copy)]
pub enum LeafCheckSite<'a> {
    /// The context leaf of the creation Commit.
    Creation {
        /// The leaf.
        leaf: &'a LeafNode,
    },
    /// An Add, a reset re-add, an own-device Add or a re-seat's Add; the
    /// only site that runs checks 7 and 8.
    Add {
        /// The `KeyPackage` the Add carries; its leaf is the leaf checked.
        key_package: &'a KeyPackage,
        /// The path the Add places the leaf by.
        site: AddSite<'a>,
    },
    /// The committer's `UpdatePath` leaf.
    UpdatePath {
        /// The new leaf.
        leaf: &'a LeafNode,
        /// The leaf it replaces, in the sending epoch's tree.
        replaced: &'a LeafNode,
    },
    /// The leaf of an Update proposal.
    UpdateProposal {
        /// The new leaf.
        leaf: &'a LeafNode,
        /// The leaf it replaces, in the sending epoch's tree.
        replaced: &'a LeafNode,
    },
}

/// The inputs of [`check_attested_leaf`].
#[derive(Debug, Clone, Copy)]
pub struct LeafCheck<'a> {
    /// The leaf and the site that places it.
    pub site: LeafCheckSite<'a>,
    /// The leaf's index in the tree the Commit creates. The caller reads it
    /// with the leaf, from one read of that tree.
    pub leaf_index: u32,
    /// The positions [`scp_protocol::context::key_positions::AppliedKeyPositions::merge`]
    /// returned for the Commit that places the leaf.
    pub merged: &'a MergedPositions,
    /// The tree the Commit creates.
    pub created_tree: &'a EpochTree,
    /// The epoch the Commit creates.
    pub epoch: u64,
}

/// Why the check-set refuses a leaf. Each variant names the §9.7.1 check
/// that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafCheckError {
    /// The leaf carries no `0xFF03` extension.
    #[error("the leaf carries no 0xFF03 attestation")]
    NoAttestation,
    /// The leaf's `0xFF03` body does not decode; an `active_key_algorithm`
    /// other than `0x01` is refused here.
    #[error("the leaf's 0xFF03 attestation does not decode: {0}")]
    Decode(LeafAttestationDecodeError),
    /// Check 3: the signature does not verify under the attestation's own
    /// `active_key`.
    #[error("the attestation signature does not verify under its active_key")]
    SignatureInvalid,
    /// Check 13, the receiver part: `expires_at <= issued_at`.
    #[error("the attestation's expires_at is not after its issued_at")]
    ExpiresNotAfterIssued,
    /// Check 12: `expires_at - issued_at` exceeds
    /// `MAX_KEYPACKAGE_ATTESTATION_LIFETIME`.
    #[error("the attestation's window exceeds the protocol maximum")]
    LifetimeTooLong,
    /// Check 4: `leaf_signature_key` differs from the leaf's
    /// `signature_key`.
    #[error("the attestation's leaf_signature_key is not the leaf's signature_key")]
    LeafSignatureKeyMismatch,
    /// Check 4b and the extension types every SCP leaf declares: the leaf's
    /// capabilities omit a type.
    #[error("the leaf's capabilities fail: {0}")]
    Capability(CapabilityError),
    /// Check 5: `leaf_encryption_key` differs from the leaf's
    /// `encryption_key`.
    #[error("the attestation's leaf_encryption_key is not the leaf's encryption_key")]
    LeafEncryptionKeyMismatch,
    /// Check 6: the leaf carries no `0xFF01` extension.
    #[error("the leaf carries no 0xFF01 wrapping key")]
    WrappingKeyAbsent,
    /// Check 6: `wrapping_key` differs from the leaf's `0xFF01` value.
    #[error("the attestation's wrapping_key is not the leaf's 0xFF01 value")]
    WrappingKeyMismatch,
    /// Checks 9 and 10 read the leaf's credential, and it is not a
    /// [`LeafCredential`].
    #[error("the leaf's credential is not a leaf credential")]
    CredentialNotLeafCredential,
    /// Check 9: the attestation's identifier differs from the credential's.
    #[error("the attestation's identifier is not the credential's")]
    IdentifierMismatch,
    /// Check 10: the attestation's `signing_key_id` differs from the
    /// credential's.
    #[error("the attestation's signing_key_id is not the credential's")]
    RoleMismatch,
    /// Check 11, on a leaf whose source is `key_package`: the window is not
    /// the leaf's `Lifetime`.
    #[error("the attestation's window is not the leaf's Lifetime")]
    LifetimeWindowMismatch,
    /// Check 7: the attestation's `init_key` differs from the
    /// `KeyPackage`'s `init_key`.
    #[error("the attestation's init_key is not the KeyPackage's init_key")]
    InitKeyMismatch,
    /// Check 8: the `KeyPackage`'s `init_key` equals its leaf's
    /// `encryption_key`.
    #[error("the KeyPackage's init_key equals its leaf's encryption_key")]
    InitKeyEqualsEncryptionKey,
    /// The leaf a replacement replaces carries no `0xFF03` extension, so no
    /// identity binds the replacement.
    #[error("the replaced leaf carries no 0xFF03 attestation")]
    ReplacedLeafNotAttested,
    /// The `0xFF03` body of the leaf a replacement replaces does not
    /// decode.
    #[error("the replaced leaf's 0xFF03 attestation does not decode: {0}")]
    ReplacedLeafDecode(LeafAttestationDecodeError),
    /// Check 4a: a replacement keeps the replaced leaf's `signature_key`.
    #[error("the replacement leaf reuses the replaced leaf's signature_key")]
    SignatureKeyReused,
    /// Check 1, through SCP-402's [`check_leaf_entry`].
    #[error("the leaf fails the key-position check: {0}")]
    Entry(LeafEntryError),
}

/// Why [`check_sender_freshness`] refuses an attestation (§9.7.1 check
/// 13a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SenderFreshnessError {
    /// The sender's clock reads past `expires_at`.
    #[error("the attestation expired before the sender's current time")]
    Expired,
    /// `issued_at` lies more than the clock-skew tolerance after the
    /// sender's clock.
    #[error("the attestation's issued_at lies beyond the clock-skew tolerance")]
    IssuedInFuture,
}

/// Runs every receiver check of §9.7.1 on one leaf at its site, and
/// returns SCP-402's verdict.
///
/// The key-state-free checks run first ([`check_leaf_key_state_free`]),
/// then checks 7 and 8 on an Add, or check 4a on a replacement, then check
/// 1 through [`check_leaf_entry`]. A [`LeafEntryVerdict::ContextLeaf`]
/// passes back unchanged: the caller then runs `05-contexts.md` §5.16.6
/// check 7 on the context leaf.
///
/// # Errors
///
/// The [`LeafCheckError`] of the first check that fails.
pub fn check_attested_leaf(check: LeafCheck<'_>) -> Result<LeafEntryVerdict, LeafCheckError> {
    let (attestation, site) = match check.site {
        LeafCheckSite::Creation { leaf } => (check_leaf_key_state_free(leaf)?, Placed::Creation),
        LeafCheckSite::Add { key_package, site } => {
            let attestation = check_leaf_key_state_free(key_package.leaf_node())?;
            check_init_key(&attestation, key_package)?;
            (attestation, Placed::Add(site))
        }
        LeafCheckSite::UpdatePath { leaf, replaced } => {
            let attestation = check_leaf_key_state_free(leaf)?;
            let replaced = check_replacement(leaf, replaced)?;
            (attestation, Placed::UpdatePath(replaced))
        }
        LeafCheckSite::UpdateProposal { leaf, replaced } => {
            let attestation = check_leaf_key_state_free(leaf)?;
            let replaced = check_replacement(leaf, replaced)?;
            (attestation, Placed::UpdateProposal(replaced))
        }
    };
    let site = match &site {
        Placed::Creation => LeafSite::Creation,
        Placed::Add(AddSite::Add(adder)) => LeafSite::Add(*adder),
        Placed::Add(AddSite::ResetReAdd) => LeafSite::ResetReAdd,
        Placed::Add(AddSite::OwnDeviceAdd) => LeafSite::OwnDeviceAdd,
        Placed::Add(AddSite::Reseat) => LeafSite::Reseat,
        Placed::UpdatePath(replaced) => LeafSite::UpdatePath(replaced_leaf(replaced)),
        Placed::UpdateProposal(replaced) => LeafSite::UpdateProposal(replaced_leaf(replaced)),
    };
    check_leaf_entry(
        check.merged,
        check.created_tree,
        LeafEntry {
            site,
            role: attestation.role,
            key: attestation.attested_key(),
            leaf_index: check.leaf_index,
        },
        check.epoch,
    )
    .map_err(LeafCheckError::Entry)
}

/// Runs the key-state-free checks of §9.7.1 on one leaf, and returns the
/// leaf's decoded attestation.
///
/// In order: the `0xFF03` body decodes, which refuses an
/// `active_key_algorithm` other than `0x01`; check 3; check 13's
/// `expires_at > issued_at`; check 12; check 4; check 4b and the extension
/// types every SCP leaf declares ([`check_leaf_capabilities`]); check 5;
/// check 6; checks 9 and 10 against the leaf's [`LeafCredential`]; check 11,
/// which compares the window with the leaf's `Lifetime` on a leaf whose
/// source is `key_package` and compares nothing on an `update` or `commit`
/// leaf, which has no `Lifetime` (RFC 9420 §7.2).
///
/// It reads no key state and no clock, so it accepts a leaf whose identity
/// has no key position, and a leaf whose window has passed. A tree
/// installer runs it on every leaf it installs.
///
/// # Errors
///
/// The [`LeafCheckError`] of the first check that fails.
pub fn check_leaf_key_state_free(leaf: &LeafNode) -> Result<LeafAttestation, LeafCheckError> {
    let attestation = LeafAttestation::extract(leaf.extensions())
        .map_err(LeafCheckError::Decode)?
        .ok_or(LeafCheckError::NoAttestation)?;
    attestation
        .verify_signature()
        .map_err(|_| LeafCheckError::SignatureInvalid)?;
    let window = attestation
        .expires_at
        .checked_sub(attestation.issued_at)
        .filter(|window| *window > 0)
        .ok_or(LeafCheckError::ExpiresNotAfterIssued)?;
    if window > MAX_KEYPACKAGE_ATTESTATION_LIFETIME {
        return Err(LeafCheckError::LifetimeTooLong);
    }
    if leaf.signature_key().as_slice() != attestation.leaf_signature_key.as_slice() {
        return Err(LeafCheckError::LeafSignatureKeyMismatch);
    }
    check_leaf_capabilities(leaf.capabilities()).map_err(LeafCheckError::Capability)?;
    if leaf_encryption_key(leaf.encryption_key()).ok() != Some(attestation.leaf_encryption_key) {
        return Err(LeafCheckError::LeafEncryptionKeyMismatch);
    }
    let wrapping = leaf
        .extensions()
        .unknown(SCP_WRAPPING_KEY_EXTENSION_TYPE)
        .ok_or(LeafCheckError::WrappingKeyAbsent)?;
    if wrapping.0.as_slice() != attestation.wrapping_key.as_slice() {
        return Err(LeafCheckError::WrappingKeyMismatch);
    }
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .ok()
        .and_then(|basic| LeafCredential::from_bytes(basic.identity()).ok())
        .ok_or(LeafCheckError::CredentialNotLeafCredential)?;
    if credential.identifier != attestation.identifier {
        return Err(LeafCheckError::IdentifierMismatch);
    }
    if credential.role != attestation.role {
        return Err(LeafCheckError::RoleMismatch);
    }
    if let LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source()
        && (lifetime.not_before(), lifetime.not_after())
            != (attestation.issued_at, attestation.expires_at)
    {
        return Err(LeafCheckError::LifetimeWindowMismatch);
    }
    Ok(attestation)
}

/// The sender's freshness check (§9.7.1 check 13a): the adder on an Add,
/// and the device that mints its own leaf on an Update, run it at `now`,
/// the Unix seconds its clock reads. No receiver runs it.
///
/// An attestation is fresh while `now <= expires_at` and
/// `issued_at <= now + CLOCK_SKEW_TOLERANCE_SECS` (300 s, §9.14).
///
/// # Errors
///
/// [`SenderFreshnessError::Expired`] when `now > expires_at`;
/// [`SenderFreshnessError::IssuedInFuture`] when `issued_at` lies more than
/// the tolerance after `now`.
pub const fn check_sender_freshness(
    attestation: &LeafAttestation,
    now: u64,
) -> Result<(), SenderFreshnessError> {
    if now > attestation.expires_at {
        return Err(SenderFreshnessError::Expired);
    }
    if attestation.issued_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(SenderFreshnessError::IssuedInFuture);
    }
    Ok(())
}

/// Where a checked leaf was placed, with the replaced leaf's attestation for
/// a replacement.
enum Placed<'a> {
    Creation,
    Add(AddSite<'a>),
    UpdatePath(LeafAttestation),
    UpdateProposal(LeafAttestation),
}

/// The replaced leaf's attestation as SCP-402's replacement check reads it.
const fn replaced_leaf(attestation: &LeafAttestation) -> ReplacedLeaf<'_> {
    ReplacedLeaf {
        identifier: &attestation.identifier,
        active_key: &attestation.active_key,
    }
}

/// Checks 7 and 8 on an Add's `KeyPackage`, whatever the attestation's
/// `init_key` holds (§9.7.1, "The Add-time checks (7–8) are triggered by the
/// handshake structure").
fn check_init_key(
    attestation: &LeafAttestation,
    key_package: &KeyPackage,
) -> Result<(), LeafCheckError> {
    let init_key = key_package.hpke_init_key().as_slice();
    if init_key != attestation.init_key.as_slice() {
        return Err(LeafCheckError::InitKeyMismatch);
    }
    if leaf_encryption_key(key_package.leaf_node().encryption_key())
        .is_ok_and(|encryption_key| encryption_key.as_slice() == init_key)
    {
        return Err(LeafCheckError::InitKeyEqualsEncryptionKey);
    }
    Ok(())
}

/// Decodes the replaced leaf's attestation and runs check 4a on the
/// replacement `leaf`.
fn check_replacement(
    leaf: &LeafNode,
    replaced: &LeafNode,
) -> Result<LeafAttestation, LeafCheckError> {
    let attestation = LeafAttestation::extract(replaced.extensions())
        .map_err(LeafCheckError::ReplacedLeafDecode)?
        .ok_or(LeafCheckError::ReplacedLeafNotAttested)?;
    if leaf.signature_key() == replaced.signature_key() {
        return Err(LeafCheckError::SignatureKeyReused);
    }
    Ok(attestation)
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;
