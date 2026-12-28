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
use crate::keypackage_attestation::composite::{
    CompositeAttestationVerifyError, LeafLifetime, LeafSource,
};
use crate::keypackage_attestation::{
    CLOCK_SKEW_TOLERANCE_SECS, HPKE_PUBLIC_KEY_SIZE, leaf_public_key,
};
use crate::leaf_attestation::{LeafAttestation, LeafAttestationDecodeError};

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
    /// The leaf's `0xFF03` body, or a leaf field the preimage reads (a key
    /// of the wrong length, a `0xFF01` that is not a 1,665-byte
    /// MLKEM1024-P384 key), does not decode; an `active_key_algorithm`
    /// other than `0x01` is refused here.
    #[error("the leaf's 0xFF03 attestation does not decode: {0}")]
    Decode(LeafAttestationDecodeError),
    /// Check 3: the signature does not verify under the attestation's own
    /// `active_key` over the preimage the leaf's fields give. A leaf whose
    /// identifier, `signature_key`, `encryption_key` or `0xFF01` value is not
    /// the one signed (checks 4, 5, 6 and 9, preimage fields 1 to 5) fails
    /// here, because §9.5.2 takes those fields from the leaf.
    #[error("the attestation signature does not verify under its active_key")]
    SignatureInvalid,
    /// Check 13, the receiver part: `expires_at <= issued_at`.
    #[error("the attestation's expires_at is not after its issued_at")]
    ExpiresNotAfterIssued,
    /// Check 12: `expires_at - issued_at` exceeds
    /// `MAX_KEYPACKAGE_ATTESTATION_LIFETIME`.
    #[error("the attestation's window exceeds the protocol maximum")]
    LifetimeTooLong,
    /// Check 4b and the extension types every SCP leaf declares: the leaf's
    /// capabilities omit a type.
    #[error("the leaf's capabilities fail: {0}")]
    Capability(CapabilityError),
    /// Check 6: the leaf carries no `0xFF01` extension.
    #[error("the leaf carries no 0xFF01 wrapping key")]
    WrappingKeyAbsent,
    /// Checks 9 and 10 read the leaf's credential, and it is not a
    /// [`LeafCredential`].
    #[error("the leaf's credential is not a leaf credential")]
    CredentialNotLeafCredential,
    /// Check 10: the attestation's `signing_key_id` differs from the
    /// credential's.
    #[error("the attestation's signing_key_id is not the credential's")]
    RoleMismatch,
    /// Check 11, on a leaf whose source is `key_package`: the window is not
    /// the leaf's `Lifetime`.
    #[error("the attestation's window is not the leaf's Lifetime")]
    LifetimeWindowMismatch,
    /// The body's `init_key_binding` byte does not match the leaf's source:
    /// a `key_package` leaf needs `0x01`, an `update` or `commit` leaf
    /// `0x00` (§9.5.2).
    #[error("the attestation's init_key_binding does not match the leaf's source")]
    InitKeyBindingMismatch,
    /// Check 7: the body's `init_key_hash` is not the SHA-256 of the
    /// `KeyPackage`'s `init_key`.
    #[error("the attestation's init_key_hash is not SHA-256 of the KeyPackage's init_key")]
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
            let init_key =
                leaf_public_key::<HPKE_PUBLIC_KEY_SIZE>(key_package.hpke_init_key().as_slice())
                    .map_err(|_| LeafCheckError::InitKeyMismatch)?;
            let attestation = check_leaf(key_package.leaf_node(), Some(&init_key))?;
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
/// In order: the `0xFF03` body and the leaf fields the preimage reads
/// decode ([`LeafAttestation::extract`]), which refuses an
/// `active_key_algorithm` other than `0x01` and a `0xFF01` that is not a
/// 1,665-byte MLKEM1024-P384 key; check 13's `expires_at > issued_at`; check
/// 4b and the extension types every SCP leaf declares
/// ([`check_leaf_capabilities`]); check 10 against the leaf's
/// [`LeafCredential`]; then [`LeafAttestation::verify`]: check 12, check 11
/// on a leaf whose source is `key_package` (an `update` or `commit` leaf
/// has no `Lifetime`, RFC 9420 §7.2), the binding byte against the source,
/// and check 3 over the preimage the leaf's fields give, which carries
/// checks 4, 5, 6 and 9 (§9.5.2).
///
/// It reads no key state and no clock, so it accepts a leaf whose identity
/// has no key position, and a leaf whose window has passed. A tree
/// installer runs it on every leaf it installs. A `key_package` leaf is
/// checked as a tree leaf: the `KeyPackage` is gone, so checks 7 and 8 run
/// only at an Add ([`check_attested_leaf`]).
///
/// # Errors
///
/// The [`LeafCheckError`] of the first check that fails.
pub fn check_leaf_key_state_free(leaf: &LeafNode) -> Result<LeafAttestation, LeafCheckError> {
    check_leaf(leaf, None)
}

/// [`check_leaf_key_state_free`], with checks 7 and 8 against `init_key`,
/// the `KeyPackage`'s, when the leaf arrives in an Add.
fn check_leaf(
    leaf: &LeafNode,
    init_key: Option<&[u8; HPKE_PUBLIC_KEY_SIZE]>,
) -> Result<LeafAttestation, LeafCheckError> {
    let attestation = LeafAttestation::extract(leaf)
        .map_err(|error| match error {
            LeafAttestationDecodeError::CredentialNotLeafCredential => {
                LeafCheckError::CredentialNotLeafCredential
            }
            LeafAttestationDecodeError::WrappingKeyAbsent => LeafCheckError::WrappingKeyAbsent,
            other => LeafCheckError::Decode(other),
        })?
        .ok_or(LeafCheckError::NoAttestation)?;
    // Check 13's receiver part; the body's verifier does not run it.
    if attestation.expires_at <= attestation.issued_at {
        return Err(LeafCheckError::ExpiresNotAfterIssued);
    }
    check_leaf_capabilities(leaf.capabilities()).map_err(LeafCheckError::Capability)?;
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .ok()
        .and_then(|basic| LeafCredential::from_bytes(basic.identity()).ok())
        .ok_or(LeafCheckError::CredentialNotLeafCredential)?;
    if credential.role != attestation.role {
        return Err(LeafCheckError::RoleMismatch);
    }
    let source = match (leaf.leaf_node_source(), init_key) {
        (LeafNodeSource::KeyPackage(lifetime), init_key) => {
            let lifetime = LeafLifetime {
                not_before: lifetime.not_before(),
                not_after: lifetime.not_after(),
            };
            init_key.map_or(LeafSource::KeyPackageInTree { lifetime }, |init_key| {
                LeafSource::KeyPackageAdd { init_key, lifetime }
            })
        }
        (LeafNodeSource::Update | LeafNodeSource::Commit(_), _) => LeafSource::UpdateOrCommit,
    };
    attestation.verify(source).map_err(|error| match error {
        CompositeAttestationVerifyError::BindingMismatch => LeafCheckError::InitKeyBindingMismatch,
        CompositeAttestationVerifyError::InitKeyMismatch => LeafCheckError::InitKeyMismatch,
        CompositeAttestationVerifyError::InitKeyEqualsEncryptionKey => {
            LeafCheckError::InitKeyEqualsEncryptionKey
        }
        CompositeAttestationVerifyError::LifetimeMismatch => LeafCheckError::LifetimeWindowMismatch,
        CompositeAttestationVerifyError::LifetimeTooLong => LeafCheckError::LifetimeTooLong,
        CompositeAttestationVerifyError::WindowNotPositive => LeafCheckError::ExpiresNotAfterIssued,
        CompositeAttestationVerifyError::SignatureInvalid => LeafCheckError::SignatureInvalid,
    })?;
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

/// Decodes the replaced leaf's attestation and runs check 4a on the
/// replacement `leaf`.
fn check_replacement(
    leaf: &LeafNode,
    replaced: &LeafNode,
) -> Result<LeafAttestation, LeafCheckError> {
    let attestation = LeafAttestation::extract(replaced)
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
