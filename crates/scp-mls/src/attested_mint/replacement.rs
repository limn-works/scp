//! The replacement mints: a member's Update-proposal leaf and a committer's
//! `UpdatePath` leaf (`09-security-model.md` §9.7.1 site 3), each carrying a
//! ten-field [`LeafAttestation`] signed through an [`AttestationSigner`],
//! and the merge of the `UpdatePath` mint's Commit. A running
//! context replaces its context leaf by the same `UpdatePath` mint
//! (`05-contexts.md` §5.16.3, "Replacement").
//!
//! A replacement keeps the identity of the leaf it replaces: both mints copy
//! `identifier` and `role` from the own leaf's attestation, and take neither
//! from an input. Each draws a new leaf `SignatureKeyPair` (§9.7.1 check
//! 4a) and builds through `openmls`'s new-signer Update and Commit.
//!
//! An Update or Commit leaf has no `Lifetime` (RFC 9420 §7.2), so the
//! attestation's window is the bounds the mint's clock gives a `KeyPackage`
//! `Lifetime` minted now (§9.5.2 fields 9 and 10, §9.7.1 check 11), under the
//! check-12 cap every mint applies.
//!
//! Each mint builds twice under one [`RecordedRand`], as the `KeyPackage`
//! and founding mints do, and neither build touches the caller's group:
//!
//! 1. Pass 1 builds on a copy of the group restored from its state snapshot
//!    while the random source records its draws. The copy, the message it
//!    built and its storage are dropped, and the storage zeroizes on drop.
//!    Pass 1's message never leaves this module: it and pass 2's message
//!    share the draws and so the AEAD nonces, and only pass 2's is sent.
//! 2. The mint signs the attestation over pass 1's leaf keys through the
//!    port and verifies the signature under the port's own key.
//! 3. Pass 2 builds on a second copy with the `0xFF03` extension while the
//!    random source replays the draws. The mint compares the built leaf's
//!    keys with the attestation and checks the leaf carries it, and only
//!    then installs the second copy's group and storage in place of the
//!    caller's. A refusal leaves the caller's group as it was.
//!
//! The group, not the caller, holds the new leaf's signer, and keeps signing
//! with its old signer until a merge puts the new leaf in its tree: the
//! merge of the Commit [`merge_attested_commit`] merges, or of another
//! member's Commit that carries the Update proposal. Every merge selects the
//! signer whose public key the merged own leaf carries and drops the other
//! pending signers (`crate::leaf_signer`); the group's state snapshot carries
//! the pending signers. A Commit cleared instead of merged leaves the old
//! signer in place and drops the cleared Commit's.
//!
//! No production path calls these functions; SCP-406 wires them.

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use scp_clock::Clock;
use scp_crypto::p256::P256PublicKey;
use scp_did::Identifier;
use scp_kel::MaybeSend;
use scp_protocol::context::key_positions::LeafRole;

use super::{
    AttestationSigner, AttestedMintProvider, BuiltLeaf, RecordedDraws, RecordedRand,
    RecordedRandError, attestation_lifetime, credential_with_key, leaf_extensions, port_key,
    sign_draft, signer_key, unsigned_attestation,
};
use crate::capabilities::scp_leaf_capabilities;
use crate::credential::LeafCredential;
use crate::error::{MlsError, SignerDefect};
use crate::governance_leaf_block::{GovernanceLeafBlockInput, seal_block};
use crate::group::{SCP_CIPHERSUITE, ScpMlsGroup, build_own_commit, serialize_out};
use crate::keypackage_attestation::{leaf_encryption_key, leaf_public_key};
use crate::leaf_attestation::LeafAttestation;
use crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE;

/// The inputs of [`propose_attested_update`] and
/// [`commit_with_attested_path`].
pub struct ReplacementMint<'a, S> {
    /// The 65-byte uncompressed P-256 wrapping key the new leaf carries in
    /// `0xFF01` (§9.16.1), or `None` to keep the value of the own leaf's
    /// `0xFF01`.
    pub wrapping_key: Option<&'a [u8; 65]>,
    /// The clock the attestation's window is read from (§9.5.2 fields 9
    /// and 10).
    pub clock: &'a dyn Clock,
    /// The port that signs the attestation with the key of the role the own
    /// leaf's attestation names: the identity's `#active` key on a member's
    /// leaf, the leaf operator's host key on a context leaf.
    pub signer: &'a S,
}

/// A minted Update proposal.
pub struct AttestedUpdate {
    /// The framed Update proposal, TLS-serialized, for the other members.
    pub message: Vec<u8>,
    /// The attestation the new leaf carries in `0xFF03`. Its
    /// `leaf_signature_key` is the key the group signs under once a Commit
    /// that carries this proposal merges.
    pub attestation: LeafAttestation,
}

/// A minted Commit whose `UpdatePath` leaf carries a new attestation. The
/// Commit is pending in the group.
pub struct AttestedCommit {
    /// The framed Commit, TLS-serialized, for the other members.
    pub commit: Vec<u8>,
    /// The Welcome, TLS-serialized, when the Commit adds a member.
    pub welcome: Option<Vec<u8>>,
    /// The attestation the `UpdatePath` leaf carries in `0xFF03`.
    pub attestation: LeafAttestation,
}

/// Mints an Update proposal that replaces this member's own leaf with a
/// leaf under a new signature key and a new attestation (§9.7.1 site 3).
///
/// The new leaf copies `identifier` and `role` from the own leaf's
/// attestation, declares [`scp_leaf_capabilities`], and carries `0xFF01` and
/// `0xFF03`; its credential is a [`LeafCredential`] naming the same identity
/// and role. The attestation's `init_key` is the leaf's encryption key
/// (§9.5.2 field 4). The proposal is queued in the group, which holds the
/// new leaf's signer and keeps signing with its old one until a Commit that
/// carries the proposal merges.
///
/// # Errors
///
/// - [`MlsError::AttestationSignerNotP256`] if the port's key is not a
///   compressed P-256 point.
/// - [`MlsError::GroupDestroyed`] if the group has been destroyed.
/// - [`MlsError::CommitAlreadyPending`] if the group holds a pending Commit.
/// - [`MlsError::OwnLeafNotAttested`] if the own leaf carries no `0xFF03`,
///   and [`MlsError::LeafAttestationDecode`] if its `0xFF03` does not
///   decode.
/// - [`MlsError::ExtensionError`] if the wrapping key is not an uncompressed
///   P-256 point, or the own leaf has no `0xFF01` to keep.
/// - [`MlsError::KeyPackageLifetimeInvalid`] if the clock's window is longer
///   than `MAX_KEYPACKAGE_ATTESTATION_LIFETIME` or empty.
/// - [`MlsError::AttestationSign`] if the port fails to sign.
/// - [`MlsError::KeyPackageAttestationSignatureInvalid`] if the port's
///   signature does not verify under the port's key. Nothing is proposed.
/// - [`MlsError::UpdateFailed`] if `openmls` refuses the proposal or the
///   random source fails.
/// - [`MlsError::KeyPackageMintNonDeterministic`] if the second build's leaf
///   keys differ from the attestation's, the leaf does not carry the
///   attestation, or the build does not replay every recorded draw.
/// - The errors of the group's state snapshot and restore
///   ([`MlsError::Snapshot`], [`MlsError::SignerStorageForbidden`]).
pub async fn propose_attested_update<S: AttestationSigner>(
    group: &mut ScpMlsGroup,
    mint: ReplacementMint<'_, S>,
) -> Result<AttestedUpdate, MlsError> {
    let draft = draft_update(group, &mint)?;
    let attestation = sign_draft(&draft.attestation, mint.signer).await?;
    finish_update(group, draft, attestation)
}

/// Mints a pending Commit whose `UpdatePath` leaf replaces this member's own
/// leaf (§9.7.1 site 3).
///
/// The new leaf has a new signature key and a new attestation. A running
/// context replaces its context leaf this way (`05-contexts.md` §5.16.3).
///
/// `stage` adds the proposals the Commit carries; it runs once for each of
/// the two builds and must stage the same proposals both times. The Commit
/// also commits the proposals in the group's proposal store unless `stage`
/// turns that off. The `UpdatePath` leaf is built as for
/// [`propose_attested_update`], and replaces any leaf parameters `stage`
/// sets. The Commit carries `block` in its `authenticated_data` and is
/// padded as every Commit is (§9.10.3). The group keeps signing with its old
/// signer until [`merge_attested_commit`] merges the Commit.
///
/// # Errors
///
/// The errors of [`propose_attested_update`], with
/// [`MlsError::CommitProcessingFailed`] in place of
/// [`MlsError::UpdateFailed`] when `openmls` refuses the Commit or a
/// proposal `stage` added; [`MlsError::GovernanceLeafBlock`] if the block cannot be
/// sealed; and [`MlsError::UnexpectedGroupConfiguration`] or
/// [`MlsError::CommitPadding`] as [`crate::group::add_member`] returns them.
pub async fn commit_with_attested_path<S, F>(
    group: &mut ScpMlsGroup,
    block: &GovernanceLeafBlockInput<'_>,
    mint: ReplacementMint<'_, S>,
    stage: F,
) -> Result<AttestedCommit, MlsError>
where
    S: AttestationSigner,
    F: Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial> + MaybeSend,
{
    let draft = draft_path(group, block, &mint, &stage)?;
    let attestation = sign_draft(&draft.attestation, mint.signer).await?;
    finish_path(group, draft, attestation, &stage)
}

/// Merges the group's pending Commit, which a [`commit_with_attested_path`]
/// built, and makes the `UpdatePath` leaf's signer, which the group holds,
/// the group's signer.
///
/// The signer changes only after the merge succeeds; on any error the group
/// keeps its signer and its pending Commit.
///
/// It runs no SCP admission on the Commit, unlike every other own-Commit
/// path in this crate, because admission reads each leaf as an
/// `ScpCredential` and refuses the `#host` context leaf. SCP-406's criterion
/// "Attested own Commits and path leaves" makes this merge run that
/// admission and return its `CommitAdmission`. Until then a Commit whose
/// proposals a receiver's admission refuses still merges here, and the
/// committer moves to an epoch its receivers do not.
///
/// # Errors
///
/// - [`MlsError::GroupDestroyed`] if the group has been destroyed.
/// - [`MlsError::CommitProcessingFailed`] if the group holds no pending
///   Commit, or the pending Commit has no `UpdatePath`.
/// - [`MlsError::InvalidSigner`] with [`SignerDefect::LeafKeyMismatch`] if
///   the group holds no key pair for the `UpdatePath` leaf's key.
/// - [`MlsError::ContextExtensionRemoved`],
///   [`MlsError::ContextExtensionUndecodable`],
///   [`MlsError::GenesisExtensionChanged`] or
///   [`MlsError::GroupContextExtensionsRefused`] if the pending Commit's
///   group context breaks `05-contexts.md` §5.13.3 rule 11; the group keeps
///   its epoch.
/// - [`MlsError::MergePendingCommitFailed`] if `openmls` fails the merge.
pub fn merge_attested_commit(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    if group.signer.is_none() {
        return Err(MlsError::GroupDestroyed);
    }
    let inner = group.inner()?;
    let staged = inner.pending_commit().ok_or_else(|| {
        MlsError::CommitProcessingFailed("the group holds no pending commit".to_owned())
    })?;
    if staged.update_path_leaf_node().is_none() {
        return Err(MlsError::CommitProcessingFailed(
            "the pending commit has no UpdatePath".to_owned(),
        ));
    }
    crate::admission::check_genesis_extension(
        inner.extensions(),
        staged.group_context().extensions(),
    )?;
    crate::admission::check_changed_group_context(
        inner.extensions(),
        staged.group_context().extensions(),
    )?;
    crate::leaf_signer::merge_own_pending(group)
}

/// The new leaf's signer, credential and wrapping key.
struct ReplacementLeaf {
    signer: SignatureKeyPair,
    credential: Vec<u8>,
    wrapping_key: [u8; 65],
}

/// What pass 1 of a replacement mint produced: the unsigned attestation, the
/// recorded draws, the new leaf, and the Commit's `authenticated_data`. It
/// holds the signer and the draws, so it has no `Debug`.
struct ReplacementDraft {
    attestation: LeafAttestation,
    draws: RecordedDraws,
    leaf: ReplacementLeaf,
    aad: Vec<u8>,
}

/// The identity, window and new leaf a replacement reads before pass 1.
struct ReplacementPlan {
    identifier: Identifier,
    role: LeafRole,
    active_key: [u8; 33],
    window: (u64, u64),
    leaf: ReplacementLeaf,
}

/// Reads the own leaf's attestation and the inputs, and draws the new leaf
/// signer.
fn plan_replacement<S: AttestationSigner>(
    group: &ScpMlsGroup,
    mint: &ReplacementMint<'_, S>,
) -> Result<ReplacementPlan, MlsError> {
    let active_key = port_key(mint.signer)?;
    if group.signer.is_none() {
        return Err(MlsError::GroupDestroyed);
    }
    let g = group.inner()?;
    if g.pending_commit().is_some() {
        return Err(MlsError::CommitAlreadyPending);
    }
    let own = g
        .own_leaf_node()
        .ok_or(MlsError::InvalidSigner(SignerDefect::NoOwnLeaf))?;
    let replaced =
        LeafAttestation::extract(own.extensions())?.ok_or(MlsError::OwnLeafNotAttested)?;
    let wrapping_key = match mint.wrapping_key {
        Some(key) => *key,
        None => own
            .extensions()
            .unknown(SCP_WRAPPING_KEY_EXTENSION_TYPE)
            .and_then(|extension| <[u8; 65]>::try_from(extension.0.as_slice()).ok())
            .ok_or_else(|| {
                MlsError::ExtensionError("the own leaf carries no 65-byte 0xFF01".to_owned())
            })?,
    };
    P256PublicKey::from_uncompressed(&wrapping_key)
        .map_err(|e| MlsError::ExtensionError(format!("wrapping key: {e}")))?;
    let lifetime = attestation_lifetime(mint.clock)?;
    let credential = LeafCredential {
        identifier: replaced.identifier,
        role: replaced.role,
    }
    .to_bytes()?;
    let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())
        .map_err(|e| MlsError::UpdateFailed(format!("new leaf signer: {e}")))?;
    Ok(ReplacementPlan {
        identifier: replaced.identifier,
        role: replaced.role,
        active_key,
        window: (lifetime.not_before(), lifetime.not_after()),
        leaf: ReplacementLeaf {
            signer,
            credential,
            wrapping_key,
        },
    })
}

/// A copy of `group` restored from its state snapshot, for one build.
fn scratch_copy(group: &ScpMlsGroup) -> Result<ScpMlsGroup, MlsError> {
    ScpMlsGroup::deserialize_state(&group.serialize_state()?)
}

/// Puts `built`'s group and storage in place of `group`'s, and holds
/// `signer`, the new leaf's, in `group`; `built` then holds the old state,
/// which zeroizes when it drops here. The group's signer is not moved.
fn install(group: &mut ScpMlsGroup, mut built: ScpMlsGroup, signer: SignatureKeyPair) {
    core::mem::swap(&mut group.group, &mut built.group);
    core::mem::swap(&mut group.provider, &mut built.provider);
    group.pending_signers.hold(signer);
}

/// The leaf parameters of the new leaf: SCP's capabilities, `0xFF01`, and
/// `0xFF03` when `attestation` is given. The credential comes from the new
/// signer's bundle.
fn leaf_parameters(
    leaf: &ReplacementLeaf,
    attestation: Option<&LeafAttestation>,
) -> Result<LeafNodeParameters, MlsError> {
    Ok(LeafNodeParameters::builder()
        .with_capabilities(scp_leaf_capabilities())
        .with_extensions(leaf_extensions(&leaf.wrapping_key, attestation)?)
        .build())
}

/// The keys of a built replacement leaf, with the plan's window, and the
/// check that pass 2's leaf carries `attestation`.
fn built_replacement(
    leaf: &LeafNode,
    window: (u64, u64),
    attestation: Option<&LeafAttestation>,
) -> Result<BuiltLeaf, MlsError> {
    if let Some(attestation) = attestation
        && LeafAttestation::extract(leaf.extensions())?.as_ref() != Some(attestation)
    {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    let encryption_key = leaf_encryption_key(leaf.encryption_key())?;
    Ok(BuiltLeaf {
        signature_key: leaf_public_key(leaf.signature_key().as_slice())?,
        encryption_key,
        init_key: encryption_key,
        not_before: window.0,
        not_after: window.1,
    })
}

/// Pass 1's check and the unsigned attestation over pass 1's leaf.
fn draft_from(
    plan: ReplacementPlan,
    built: &BuiltLeaf,
    rand: RecordedRand,
    aad: Vec<u8>,
    rand_error: fn(RecordedRandError) -> MlsError,
) -> Result<ReplacementDraft, MlsError> {
    if built.signature_key != signer_key(&plan.leaf.signer)? {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    Ok(ReplacementDraft {
        attestation: unsigned_attestation(
            &plan.identifier,
            plan.role,
            built,
            &plan.leaf.wrapping_key,
            plan.active_key,
        ),
        draws: rand.into_draws().map_err(rand_error)?,
        leaf: plan.leaf,
        aad,
    })
}

/// Proposes the new leaf on `copy` under `rand`.
fn build_update(
    copy: &mut ScpMlsGroup,
    rand: &RecordedRand,
    leaf: &ReplacementLeaf,
    window: (u64, u64),
    attestation: Option<&LeafAttestation>,
) -> Result<(BuiltLeaf, MlsMessageOut), MlsError> {
    let parameters = leaf_parameters(leaf, attestation)?;
    let old_signer = copy.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let g = copy.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    let provider = AttestedMintProvider {
        crypto: copy.provider.crypto(),
        rand,
        storage: copy.provider.storage(),
    };
    let new_signer = NewSignerBundle {
        signer: &leaf.signer,
        credential_with_key: credential_with_key(&leaf.credential, &leaf.signer),
    };
    let (message, reference) = g
        .propose_self_update_with_new_signer(&provider, old_signer, new_signer, parameters)
        .map_err(|e| MlsError::UpdateFailed(e.to_string()))?;
    let proposed = g
        .pending_proposals()
        .find(|queued| queued.proposal_reference_ref() == &reference)
        .and_then(|queued| match queued.proposal() {
            Proposal::Update(update) => Some(update.leaf_node()),
            _ => None,
        })
        .ok_or_else(|| MlsError::UpdateFailed("openmls queued no own Update".to_owned()))?;
    Ok((built_replacement(proposed, window, attestation)?, message))
}

/// Pass 1 of the Update mint.
fn draft_update<S: AttestationSigner>(
    group: &ScpMlsGroup,
    mint: &ReplacementMint<'_, S>,
) -> Result<ReplacementDraft, MlsError> {
    let plan = plan_replacement(group, mint)?;
    let rand = RecordedRand::recording();
    let built = {
        let mut copy = scratch_copy(group)?;
        let (built, _message) = build_update(&mut copy, &rand, &plan.leaf, plan.window, None)?;
        built
    };
    draft_from(plan, &built, rand, Vec::new(), update_rand_error)
}

/// Pass 2 of the Update mint: the proposal with `attestation` on a second
/// copy, replayed from `draft`'s draws, the comparison, and the install.
fn finish_update(
    group: &mut ScpMlsGroup,
    draft: ReplacementDraft,
    attestation: LeafAttestation,
) -> Result<AttestedUpdate, MlsError> {
    let window = (attestation.issued_at, attestation.expires_at);
    let rand = RecordedRand::replaying(draft.draws);
    let mut copy = scratch_copy(group)?;
    let (built, message) = build_update(&mut copy, &rand, &draft.leaf, window, Some(&attestation))?;
    if built != BuiltLeaf::of(&attestation) || !rand.fully_replayed() {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    let message = serialize_out(&message, "attested update proposal")?;
    install(group, copy, draft.leaf.signer);
    Ok(AttestedUpdate {
        message,
        attestation,
    })
}

/// Builds the Commit with the new leaf's `UpdatePath` on `copy` under `rand`,
/// and leaves it pending there.
fn build_path_commit<F>(
    copy: &mut ScpMlsGroup,
    rand: &RecordedRand,
    draft: (&ReplacementLeaf, Vec<u8>, (u64, u64)),
    attestation: Option<&LeafAttestation>,
    stage: &F,
) -> Result<(BuiltLeaf, CommitMessageBundle), MlsError>
where
    F: Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
{
    let (leaf, aad, window) = draft;
    let parameters = leaf_parameters(leaf, attestation)?;
    let failed = |e: String| MlsError::CommitProcessingFailed(format!("attested path commit: {e}"));
    let bundle = build_own_commit(copy, aad, |g, provider, old_signer| {
        let provider = AttestedMintProvider {
            crypto: provider.crypto(),
            rand,
            storage: provider.storage(),
        };
        let new_signer = NewSignerBundle {
            signer: &leaf.signer,
            credential_with_key: credential_with_key(&leaf.credential, &leaf.signer),
        };
        stage(g.commit_builder())
            .leaf_node_parameters(parameters)
            .load_psks(provider.storage())
            .map_err(|e| failed(e.to_string()))?
            .build_with_new_signer(
                provider.rand(),
                provider.crypto(),
                old_signer,
                new_signer,
                |_| true,
            )
            .map_err(|e| failed(e.to_string()))?
            .stage_commit(&provider)
            .map_err(|e| failed(e.to_string()))
    })?;
    let path_leaf = copy
        .inner()?
        .pending_commit()
        .and_then(|staged| staged.update_path_leaf_node())
        .ok_or_else(|| failed("openmls staged no UpdatePath".to_owned()))?;
    Ok((built_replacement(path_leaf, window, attestation)?, bundle))
}

/// Pass 1 of the `UpdatePath` mint.
fn draft_path<S, F>(
    group: &ScpMlsGroup,
    block: &GovernanceLeafBlockInput<'_>,
    mint: &ReplacementMint<'_, S>,
    stage: &F,
) -> Result<ReplacementDraft, MlsError>
where
    S: AttestationSigner,
    F: Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
{
    let plan = plan_replacement(group, mint)?;
    let aad = seal_block(group, block)?;
    let rand = RecordedRand::recording();
    let built = {
        let mut copy = scratch_copy(group)?;
        let (built, _bundle) = build_path_commit(
            &mut copy,
            &rand,
            (&plan.leaf, aad.clone(), plan.window),
            None,
            stage,
        )?;
        built
    };
    draft_from(plan, &built, rand, aad, commit_rand_error)
}

/// Pass 2 of the `UpdatePath` mint: the Commit with `attestation` on a second
/// copy, replayed from `draft`'s draws, the comparison, and the install.
fn finish_path<F>(
    group: &mut ScpMlsGroup,
    draft: ReplacementDraft,
    attestation: LeafAttestation,
    stage: &F,
) -> Result<AttestedCommit, MlsError>
where
    F: Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
{
    let window = (attestation.issued_at, attestation.expires_at);
    let rand = RecordedRand::replaying(draft.draws);
    let mut copy = scratch_copy(group)?;
    let (built, bundle) = build_path_commit(
        &mut copy,
        &rand,
        (&draft.leaf, draft.aad, window),
        Some(&attestation),
        stage,
    )?;
    if built != BuiltLeaf::of(&attestation) || !rand.fully_replayed() {
        return Err(MlsError::KeyPackageMintNonDeterministic);
    }
    let (commit, welcome, _group_info) = bundle.into_messages();
    let commit = serialize_out(&commit, "attested path commit")?;
    let welcome = welcome
        .as_ref()
        .map(|welcome| serialize_out(welcome, "attested path welcome"))
        .transpose()?;
    install(group, copy, draft.leaf.signer);
    Ok(AttestedCommit {
        commit,
        welcome,
        attestation,
    })
}

fn update_rand_error(e: RecordedRandError) -> MlsError {
    MlsError::UpdateFailed(format!("recorded random source: {e}"))
}

fn commit_rand_error(e: RecordedRandError) -> MlsError {
    MlsError::CommitProcessingFailed(format!("recorded random source: {e}"))
}

#[cfg(test)]
mod tests;
