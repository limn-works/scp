//! Tests of the replacement mints (`09-security-model.md` §9.7.1 site 3,
//! checks 4a, 11 and 12; §9.5.2).

use openmls::prelude::{ExtensionType, KeyPackage, ProcessedMessageContent, ProposalType};
use openmls::treesync::LeafNodeSource;
use scp_clock::{SystemClock, TestClock};
use scp_crypto::LocalEd25519Signer;
use scp_platform::CustodySigner;
use scp_platform::testing::InMemoryKeyCustody;

use super::super::tests::{
    LocalPort, NOW, TestResult, context_extension, custody_signer, perturb, wrapping_key,
};
use super::super::{
    ContextLeafFounding, KeyPackageMint, found_attested_group, mint_attested_key_package,
};
use super::*;
use crate::encrypt::process_inbound;
use crate::group::join_group_from_bytes;
use crate::lifetime::{KEY_PACKAGE_LIFETIME_MARGIN_SECS, KEY_PACKAGE_LIFETIME_SECS};

const BLOCK: GovernanceLeafBlockInput<'static> = GovernanceLeafBlockInput::empty("ctx:replacement");

type Custody = CustodySigner<InMemoryKeyCustody>;

/// A member of a test group: its group, its attesting port and that port's
/// key, its identifier and its wrapping key.
struct Member {
    group: ScpMlsGroup,
    port: Custody,
    active_key: [u8; 33],
    identifier: Identifier,
    wrapping: [u8; 65],
}

fn fresh_identifier() -> Identifier {
    Identifier::from_bytes(rand::random())
}

/// A group founded under a fresh custody key: its context leaf, `#host`.
async fn founder() -> Result<Member, Box<dyn std::error::Error>> {
    let (port, active_key) = custody_signer().await?;
    let identifier = fresh_identifier();
    let wrapping = wrapping_key();
    let ext = context_extension()?;
    let group = found_attested_group(ContextLeafFounding {
        leaf_operator: &identifier,
        wrapping_key: &wrapping,
        context_extension: &ext,
        clock: &SystemClock,
        host_signer: &port,
    })
    .await?;
    Ok(Member {
        group,
        port,
        active_key,
        identifier,
        wrapping,
    })
}

fn mint_of(port: &Custody) -> ReplacementMint<'_, Custody> {
    ReplacementMint {
        wrapping_key: None,
        clock: &SystemClock,
        signer: port,
    }
}

const fn stage_nothing(builder: CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial> {
    builder
}

/// Commits `key_package`'s Add from `committer` with an attested path,
/// merges it, has `others` process the Commit, and returns the Welcome.
async fn add(
    committer: &mut Member,
    others: &mut [&mut ScpMlsGroup],
    key_package: &KeyPackage,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let AttestedCommit {
        commit, welcome, ..
    } = commit_with_attested_path(
        &mut committer.group,
        &BLOCK,
        mint_of(&committer.port),
        |builder| builder.propose_adds([key_package.clone()]),
    )
    .await?;
    merge_attested_commit(&mut committer.group)?;
    for other in others {
        process_and_merge_commit(other, &commit)?;
    }
    welcome.ok_or_else(|| "the Add made no Welcome".into())
}

/// Mints a `KeyPackage` under a fresh custody key, has `committer` add it,
/// and joins the new member from the Welcome.
async fn join(
    committer: &mut Member,
    others: &mut [&mut ScpMlsGroup],
) -> Result<Member, Box<dyn std::error::Error>> {
    let (port, active_key) = custody_signer().await?;
    let identifier = fresh_identifier();
    let wrapping = wrapping_key();
    let minted = mint_attested_key_package(KeyPackageMint {
        identifier: &identifier,
        wrapping_key: &wrapping,
        clock: &SystemClock,
        signer: &port,
    })
    .await?;
    let welcome = add(committer, others, minted.bundle.key_package()).await?;
    let group = join_group_from_bytes(&welcome, minted.provider, minted.leaf_signer, &SystemClock)?;
    Ok(Member {
        group,
        port,
        active_key,
        identifier,
        wrapping,
    })
}

/// A founder and one member it added.
async fn pair() -> Result<(Member, Member), Box<dyn std::error::Error>> {
    let mut a = founder().await?;
    let b = join(&mut a, &mut []).await?;
    Ok((a, b))
}

/// Has `group` process the Commit `bytes` through `openmls` and merge it
/// through the crate's signer-selecting merge, the one both receive paths in
/// `encrypt.rs` call (`crate::leaf_signer::merge_staged`).
///
/// It decides that `openmls` processes and merges the Commit, and runs no SCP
/// admission. A production receiver refuses every Commit of a group
/// `found_attested_group` founded until SCP-406 moves admission to
/// `LeafCredential`, because admission reads the founder's `#host` leaf as
/// an `ScpCredential`.
fn process_and_merge_commit(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult {
    let message = crate::wire::parse_mls_message_in(bytes)?.try_into_protocol_message()?;
    let g = group.group.as_mut().ok_or("destroyed")?;
    let processed = process_inbound(g, &group.provider, message)?;
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        return Err("not a commit".into());
    };
    crate::leaf_signer::merge_staged(group, *staged)?;
    Ok(())
}

/// The public keys of the pending leaf signers `group` holds.
fn pending_keys(group: &ScpMlsGroup) -> Vec<Vec<u8>> {
    group
        .pending_signers
        .as_slice()
        .iter()
        .map(|signer| signer.public().to_vec())
        .collect()
}

/// The public key of the signer `group` signs with.
fn signer_key_of(group: &ScpMlsGroup) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(group.signer_key_pair()?.public().to_vec())
}

fn receive_proposal(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult {
    let message = crate::wire::parse_mls_message_in(bytes)?.try_into_protocol_message()?;
    let g = group.group.as_mut().ok_or("destroyed")?;
    let processed = process_inbound(g, &group.provider, message)?;
    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        return Err("not a proposal".into());
    };
    g.store_pending_proposal(group.provider.storage(), *queued)?;
    Ok(())
}

/// The leaf of the Update proposal `group` holds.
fn proposed_leaf(group: &ScpMlsGroup) -> Result<LeafNode, Box<dyn std::error::Error>> {
    group
        .inner()?
        .pending_proposals()
        .find_map(|queued| match queued.proposal() {
            Proposal::Update(update) => Some(update.leaf_node().clone()),
            _ => None,
        })
        .ok_or_else(|| "no Update proposal".into())
}

fn leaf_at(
    group: &ScpMlsGroup,
    index: LeafNodeIndex,
) -> Result<LeafNode, Box<dyn std::error::Error>> {
    Ok(group
        .inner()?
        .public_group()
        .leaf(index)
        .ok_or("no leaf there")?
        .clone())
}

fn own_signature_key(group: &ScpMlsGroup) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(group
        .inner()?
        .own_leaf_node()
        .ok_or("no own leaf")?
        .signature_key()
        .as_slice()
        .to_vec())
}

/// Checks a replacement leaf against its attestation: the keys, identity,
/// credential, capabilities and window, and that the attestation verifies
/// under `active_key`.
fn assert_replacement(
    leaf: &LeafNode,
    attestation: &LeafAttestation,
    member: &Member,
    role: LeafRole,
) -> TestResult {
    let carried = LeafAttestation::extract(leaf.extensions())?.ok_or("no 0xFF03")?;
    assert_eq!(&carried, attestation);
    assert_eq!(carried.active_key, member.active_key);
    assert_eq!(carried.identifier, member.identifier);
    assert_eq!(carried.role, role);
    assert_eq!(carried.wrapping_key, member.wrapping);
    assert_eq!(
        carried.leaf_signature_key,
        leaf_public_key(leaf.signature_key().as_slice())?
    );
    assert_eq!(
        carried.leaf_encryption_key,
        leaf_encryption_key(leaf.encryption_key())?
    );
    assert_eq!(carried.init_key, carried.leaf_encryption_key);
    carried.verify_signature()?;
    let range = carried
        .expires_at
        .checked_sub(carried.issued_at)
        .ok_or("window inverted")?;
    assert!(range > 0 && range <= crate::MAX_KEYPACKAGE_ATTESTATION_LIFETIME);
    let credential = LeafCredential::from_bytes(
        BasicCredential::try_from(leaf.credential().clone())?.identity(),
    )?;
    assert_eq!(
        credential,
        LeafCredential {
            identifier: member.identifier,
            role,
        }
    );
    let capabilities = leaf.capabilities();
    for t in [0xFF01, 0xFF02, 0xFF03] {
        assert!(
            capabilities
                .extensions()
                .contains(&ExtensionType::Unknown(t)),
            "{t:#06x}"
        );
    }
    assert!(
        capabilities
            .proposals()
            .contains(&ProposalType::Custom(0xF000))
    );
    Ok(())
}

/// Criterion 2, the Update leaf: a member's Update proposal leaf carries an
/// `#active` attestation signed by the member's custody key, and the founder
/// that receives the proposal reads the same leaf.
#[tokio::test]
async fn update_mint_signs_through_custody() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    let own = proposed_leaf(&b.group)?;
    assert_replacement(&own, &update.attestation, &b, LeafRole::Active)?;
    assert!(matches!(own.leaf_node_source(), LeafNodeSource::Update));
    receive_proposal(&mut a.group, &update.message)?;
    assert_eq!(proposed_leaf(&a.group)?, own);
    Ok(())
}

/// Criterion 2, the `UpdatePath` leaf: the committer's `UpdatePath` leaf of a
/// Commit staging one Add carries a `#host` attestation signed by the
/// committer's custody key, and a second member that processes the Commit
/// reads the same leaf.
#[tokio::test]
async fn path_mint_signs_through_custody() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let _c = join(&mut a, &mut [&mut b.group]).await?;
    let at_a = a
        .group
        .inner()?
        .own_leaf_node()
        .ok_or("no own leaf")?
        .clone();
    let attestation = LeafAttestation::extract(at_a.extensions())?.ok_or("no 0xFF03")?;
    assert_replacement(&at_a, &attestation, &a, LeafRole::Host)?;
    assert!(matches!(at_a.leaf_node_source(), LeafNodeSource::Commit(_)));
    assert_eq!(leaf_at(&b.group, LeafNodeIndex::new(0))?, at_a);
    Ok(())
}

/// Criterion 2, the refusal of a divergent build: an Update pass 2 whose
/// draws differ from pass 1's builds other keys, and the mint refuses it and
/// leaves the group as it was.
#[tokio::test]
async fn update_mint_refuses_a_divergent_build() -> TestResult {
    let (_a, mut b) = pair().await?;
    let before = own_signature_key(&b.group)?;
    let mint = mint_of(&b.port);
    let mut draft = draft_update(&b.group, &mint)?;
    let attestation = sign_draft(&draft.attestation, &b.port).await?;
    perturb(&mut draft.draws)?;
    assert!(matches!(
        finish_update(&mut b.group, draft, attestation),
        Err(MlsError::KeyPackageMintNonDeterministic)
    ));
    assert_eq!(b.group.inner()?.pending_proposals().count(), 0);
    assert_eq!(own_signature_key(&b.group)?, before);
    Ok(())
}

/// The `UpdatePath` mint refuses a divergent pass 2 and leaves no pending
/// Commit.
#[tokio::test]
async fn path_mint_refuses_a_divergent_build() -> TestResult {
    let (mut a, _b) = pair().await?;
    let epoch = a.group.epoch()?;
    let mint = mint_of(&a.port);
    let mut draft = draft_path(&a.group, &BLOCK, &mint, &stage_nothing)?;
    let attestation = sign_draft(&draft.attestation, &a.port).await?;
    perturb(&mut draft.draws)?;
    assert!(matches!(
        finish_path(&mut a.group, draft, attestation, &stage_nothing),
        Err(MlsError::KeyPackageMintNonDeterministic)
    ));
    assert!(a.group.inner()?.pending_commit().is_none());
    assert_eq!(a.group.epoch()?, epoch);
    Ok(())
}

/// Criterion 2, the refusal of a port signature over another digest, by
/// both replacement mints; neither touches the group.
#[tokio::test]
async fn replacement_mints_refuse_a_signature_over_another_digest() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let mut port = LocalPort::new();
    port.tweak = 1;
    let mint = || ReplacementMint {
        wrapping_key: None,
        clock: &SystemClock,
        signer: &port,
    };
    assert!(matches!(
        propose_attested_update(&mut b.group, mint()).await,
        Err(MlsError::KeyPackageAttestationSignatureInvalid)
    ));
    assert_eq!(b.group.inner()?.pending_proposals().count(), 0);
    assert!(matches!(
        commit_with_attested_path(&mut a.group, &BLOCK, mint(), stage_nothing).await,
        Err(MlsError::KeyPackageAttestationSignatureInvalid)
    ));
    assert!(a.group.inner()?.pending_commit().is_none());
    Ok(())
}

/// A port that is not P-256 is refused before anything is built.
#[tokio::test]
async fn replacement_mints_refuse_a_port_that_is_not_p256() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let ed25519 = LocalEd25519Signer::from_seed(&[7; 32]);
    let mint = || ReplacementMint {
        wrapping_key: None,
        clock: &SystemClock,
        signer: &ed25519,
    };
    assert!(matches!(
        propose_attested_update(&mut b.group, mint()).await,
        Err(MlsError::AttestationSignerNotP256)
    ));
    assert!(matches!(
        commit_with_attested_path(&mut a.group, &BLOCK, mint(), stage_nothing).await,
        Err(MlsError::AttestationSignerNotP256)
    ));
    Ok(())
}

/// The uncompressed `signature_key` an attestation binds, as a leaf carries
/// it.
fn attested_signature_key(attestation: &LeafAttestation) -> Vec<u8> {
    attestation.leaf_signature_key.to_vec()
}

/// A restored copy of `group` from its state snapshot.
fn restored(group: &ScpMlsGroup) -> Result<ScpMlsGroup, Box<dyn std::error::Error>> {
    Ok(ScpMlsGroup::deserialize_state(&group.serialize_state()?)?)
}

/// Criterion 3, the Update half of the mint: the Update leaf's
/// `signature_key` is new and the group holds its signer while it signs with
/// the old one. Once a Commit carrying the proposal merges, both members'
/// trees hold the new key at the member's leaf, and the member signs with it
/// and holds no pending signer.
#[tokio::test]
async fn update_mint_draws_a_new_signature_key() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let old = own_signature_key(&b.group)?;
    let index = b.group.own_leaf_index()?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    let new = attested_signature_key(&update.attestation);
    assert_ne!(new, old);
    assert_eq!(signer_key_of(&b.group)?, old);
    assert_eq!(pending_keys(&b.group), vec![new.clone()]);
    receive_proposal(&mut a.group, &update.message)?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    process_and_merge_commit(&mut b.group, &commit.commit)?;
    for group in [&a.group, &b.group] {
        assert_eq!(
            leaf_at(group, index)?.signature_key().as_slice(),
            new.as_slice()
        );
    }
    assert_eq!(signer_key_of(&b.group)?, new);
    assert_eq!(pending_keys(&b.group), [] as [Vec<u8>; 0]);
    Ok(())
}

/// Criterion 3, the `UpdatePath` half of the mint: the path leaf's
/// `signature_key` is new; the group signs with the old key until
/// `merge_attested_commit`, then with the new one, and a second member
/// processes and merges, through `openmls`, the next Commit, which the new
/// key signs.
#[tokio::test]
async fn path_mint_draws_a_new_signature_key() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let old = own_signature_key(&a.group)?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    let new = attested_signature_key(&commit.attestation);
    assert_ne!(new, old);
    assert_eq!(signer_key_of(&a.group)?, old);
    merge_attested_commit(&mut a.group)?;
    assert_eq!(signer_key_of(&a.group)?, new);
    assert_eq!(own_signature_key(&a.group)?, new);
    assert_eq!(pending_keys(&a.group), [] as [Vec<u8>; 0]);
    process_and_merge_commit(&mut b.group, &commit.commit)?;
    let next =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    process_and_merge_commit(&mut b.group, &next.commit)?;
    assert_eq!(b.group.epoch()?, a.group.epoch()?);
    Ok(())
}

/// The proposer of an Update, after the founder's Commit merges it,
/// round-trips its state snapshot, mints again, and sends a Commit the
/// founder processes and merges through `openmls`: the receive merge put the
/// new key in the proposer's signer, so the snapshot's own-leaf check passes
/// and the next Commit verifies under the tree's key.
#[tokio::test]
async fn update_proposer_signs_with_the_new_key_after_the_merge() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    receive_proposal(&mut a.group, &update.message)?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    process_and_merge_commit(&mut b.group, &commit.commit)?;
    b.group = restored(&b.group)?;
    assert_eq!(
        signer_key_of(&b.group)?,
        attested_signature_key(&update.attestation)
    );
    let next =
        commit_with_attested_path(&mut b.group, &BLOCK, mint_of(&b.port), stage_nothing).await?;
    merge_attested_commit(&mut b.group)?;
    process_and_merge_commit(&mut a.group, &next.commit)?;
    assert_eq!(a.group.epoch()?, b.group.epoch()?);
    Ok(())
}

/// A snapshot taken between the Update proposal and the founder's Commit
/// carries the pending signer: the restored group merges that Commit, signs
/// with the new key, and sends a Commit the founder processes and merges.
#[tokio::test]
async fn snapshot_between_update_and_commit_keeps_the_pending_signer() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    let new = attested_signature_key(&update.attestation);
    b.group = restored(&b.group)?;
    assert_eq!(pending_keys(&b.group), vec![new.clone()]);
    receive_proposal(&mut a.group, &update.message)?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    process_and_merge_commit(&mut b.group, &commit.commit)?;
    assert_eq!(signer_key_of(&b.group)?, new);
    let next =
        commit_with_attested_path(&mut b.group, &BLOCK, mint_of(&b.port), stage_nothing).await?;
    merge_attested_commit(&mut b.group)?;
    process_and_merge_commit(&mut a.group, &next.commit)?;
    Ok(())
}

/// A snapshot taken between `commit_with_attested_path` and
/// `merge_attested_commit` carries the path leaf's signer: the restored group
/// merges its pending Commit and signs with the new key.
#[tokio::test]
async fn snapshot_between_path_commit_and_merge_keeps_the_pending_signer() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    let new = attested_signature_key(&commit.attestation);
    a.group = restored(&a.group)?;
    merge_attested_commit(&mut a.group)?;
    assert_eq!(signer_key_of(&a.group)?, new);
    assert_eq!(pending_keys(&a.group), [] as [Vec<u8>; 0]);
    process_and_merge_commit(&mut b.group, &commit.commit)?;
    Ok(())
}

/// Two queued own Updates: the founder's Commit keeps one of them, and the
/// proposer ends with that Update's signer and no other held key.
#[tokio::test]
async fn two_queued_updates_keep_only_the_committed_signer() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let index = b.group.own_leaf_index()?;
    let first = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    let second = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    assert_eq!(pending_keys(&b.group).len(), 2);
    receive_proposal(&mut a.group, &first.message)?;
    receive_proposal(&mut a.group, &second.message)?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    process_and_merge_commit(&mut b.group, &commit.commit)?;
    let kept = leaf_at(&a.group, index)?
        .signature_key()
        .as_slice()
        .to_vec();
    assert!(
        kept == attested_signature_key(&first.attestation)
            || kept == attested_signature_key(&second.attestation)
    );
    assert_eq!(signer_key_of(&b.group)?, kept);
    assert_eq!(pending_keys(&b.group), [] as [Vec<u8>; 0]);
    Ok(())
}

/// A receive merge of a Commit that carries this member's Update, when the
/// group holds no key pair for that Update's leaf, is refused before the
/// merge: the group stays in its epoch with its signer.
#[tokio::test]
async fn receive_merge_refuses_an_own_update_with_no_held_signer() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let old = signer_key_of(&b.group)?;
    let epoch = b.group.epoch()?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    b.group.pending_signers.clear();
    receive_proposal(&mut a.group, &update.message)?;
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    let refused = process_and_merge_commit(&mut b.group, &commit.commit)
        .err()
        .ok_or("the merge was not refused")?;
    assert!(matches!(
        refused.downcast_ref::<MlsError>(),
        Some(MlsError::InvalidSigner(SignerDefect::LeafKeyMismatch))
    ));
    assert_eq!(b.group.epoch()?, epoch);
    assert_eq!(signer_key_of(&b.group)?, old);
    Ok(())
}

/// A replacement keeps the identity of the leaf it replaces: a member's
/// Update leaf names the member and `#active`, the founder's `UpdatePath` leaf
/// names the leaf operator and `#host`, and neither mint takes an
/// identifier or a role as input.
#[tokio::test]
async fn replacement_mint_copies_identifier_and_role() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    assert_eq!(update.attestation.identifier, b.identifier);
    assert_eq!(update.attestation.role, LeafRole::Active);
    let commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    assert_eq!(commit.attestation.identifier, a.identifier);
    assert_eq!(commit.attestation.role, LeafRole::Host);
    merge_attested_commit(&mut a.group)?;
    let own = a
        .group
        .inner()?
        .own_leaf_node()
        .ok_or("no own leaf")?
        .clone();
    assert_replacement(&own, &commit.attestation, &a, LeafRole::Host)?;
    Ok(())
}

/// A Commit cleared instead of merged leaves the old signer and drops the
/// cleared Commit's pending signer; the old signer still signs a Commit a
/// second member processes and merges through `openmls`.
#[tokio::test]
async fn cleared_commit_keeps_the_old_signer() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let old = own_signature_key(&a.group)?;
    let _cleared =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    assert_eq!(pending_keys(&a.group).len(), 1);
    crate::leaf_signer::clear_own_pending(&mut a.group)?;
    assert_eq!(signer_key_of(&a.group)?, old);
    assert_eq!(pending_keys(&a.group), [] as [Vec<u8>; 0]);
    assert!(matches!(
        merge_attested_commit(&mut a.group),
        Err(MlsError::CommitProcessingFailed(_))
    ));
    assert_eq!(signer_key_of(&a.group)?, old);
    let next =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    merge_attested_commit(&mut a.group)?;
    process_and_merge_commit(&mut b.group, &next.commit)?;
    Ok(())
}

/// `merge_attested_commit` refuses a pending Commit whose `UpdatePath` leaf
/// carries a key the group holds no key pair for, before the merge, and
/// keeps the group's signer and pending Commit.
#[tokio::test]
async fn merge_refuses_a_path_leaf_with_no_held_signer() -> TestResult {
    let (mut a, _b) = pair().await?;
    let old = signer_key_of(&a.group)?;
    let _commit =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    a.group.pending_signers.clear();
    assert!(matches!(
        merge_attested_commit(&mut a.group),
        Err(MlsError::InvalidSigner(SignerDefect::LeafKeyMismatch))
    ));
    assert_eq!(signer_key_of(&a.group)?, old);
    assert!(a.group.inner()?.pending_commit().is_some());
    Ok(())
}

/// A group whose own leaf carries no `0xFF03` (main's `create_group`) has
/// no identity to copy, and both mints refuse it.
#[tokio::test]
async fn replacement_of_an_unattested_leaf_is_refused() -> TestResult {
    let credential = crate::ScpCredential::new(
        "did:dht:z6MkReplacement".to_owned(),
        None,
        scp_did::SigningKeyId::Active,
    )?;
    let mut group = crate::create_group(&credential, &wrapping_key(), &SystemClock)?;
    let port = LocalPort::new();
    let mint = || ReplacementMint {
        wrapping_key: None,
        clock: &SystemClock,
        signer: &port,
    };
    assert!(matches!(
        propose_attested_update(&mut group, mint()).await,
        Err(MlsError::OwnLeafNotAttested)
    ));
    assert!(matches!(
        commit_with_attested_path(&mut group, &BLOCK, mint(), stage_nothing).await,
        Err(MlsError::OwnLeafNotAttested)
    ));
    Ok(())
}

/// A replacement is refused while the group holds a pending Commit.
#[tokio::test]
async fn replacement_refuses_while_a_commit_is_pending() -> TestResult {
    let (mut a, _b) = pair().await?;
    let _pending =
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    assert!(matches!(
        propose_attested_update(&mut a.group, mint_of(&a.port)).await,
        Err(MlsError::CommitAlreadyPending)
    ));
    assert!(matches!(
        commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await,
        Err(MlsError::CommitAlreadyPending)
    ));
    Ok(())
}

/// `None` keeps the own leaf's `0xFF01`; a given key replaces it in the leaf
/// and the attestation.
#[tokio::test]
async fn replacement_keeps_or_replaces_the_wrapping_key() -> TestResult {
    let (_a, mut b) = pair().await?;
    let kept = propose_attested_update(&mut b.group, mint_of(&b.port)).await?;
    assert_eq!(kept.attestation.wrapping_key, b.wrapping);
    let mut c = founder().await?;
    let replacement = wrapping_key();
    let commit = commit_with_attested_path(
        &mut c.group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: Some(&replacement),
            clock: &SystemClock,
            signer: &c.port,
        },
        stage_nothing,
    )
    .await?;
    assert_eq!(commit.attestation.wrapping_key, replacement);
    merge_attested_commit(&mut c.group)?;
    let own = c
        .group
        .inner()?
        .own_leaf_node()
        .ok_or("no own leaf")?
        .clone();
    c.wrapping = replacement;
    assert_replacement(&own, &commit.attestation, &c, LeafRole::Host)?;
    let mut off_curve = [0xFF; 65];
    off_curve[0] = 0x04;
    assert!(matches!(
        propose_attested_update(
            &mut b.group,
            ReplacementMint {
                wrapping_key: Some(&off_curve),
                clock: &SystemClock,
                signer: &b.port,
            },
        )
        .await,
        Err(MlsError::ExtensionError(_))
    ));
    Ok(())
}

/// The lead's ruling on check 11: an Update or Commit leaf has no
/// `Lifetime`, so its window is what the mint's clock gives a `KeyPackage`
/// `Lifetime` minted at that moment, not the replaced leaf's window.
#[tokio::test]
async fn replacement_window_comes_from_the_device_clock() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let later = SystemClock.now_secs() + 86_400;
    let clock = TestClock::new(later);
    let update = propose_attested_update(
        &mut b.group,
        ReplacementMint {
            wrapping_key: None,
            clock: &clock,
            signer: &b.port,
        },
    )
    .await?;
    let commit = commit_with_attested_path(
        &mut a.group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &clock,
            signer: &a.port,
        },
        stage_nothing,
    )
    .await?;
    for attestation in [&update.attestation, &commit.attestation] {
        assert_eq!(
            attestation.issued_at,
            later - KEY_PACKAGE_LIFETIME_MARGIN_SECS
        );
        assert_eq!(attestation.expires_at, later + KEY_PACKAGE_LIFETIME_SECS);
    }
    Ok(())
}

/// Check 12 holds at every mint site: each of the four mints signs a
/// non-empty window no longer than `MAX_KEYPACKAGE_ATTESTATION_LIFETIME`,
/// and the window function holds the cap at both ends of the clock's range.
#[tokio::test]
async fn every_mint_window_is_within_the_attestation_cap() -> TestResult {
    let (mut a, mut b) = pair().await?;
    let (port, _) = custody_signer().await?;
    let id = fresh_identifier();
    let key_package = mint_attested_key_package(KeyPackageMint {
        identifier: &id,
        wrapping_key: &wrapping_key(),
        clock: &TestClock::new(NOW),
        signer: &port,
    })
    .await?
    .attestation;
    let founding = LeafAttestation::extract(
        a.group
            .inner()?
            .own_leaf_node()
            .ok_or("no own leaf")?
            .extensions(),
    )?
    .ok_or("no 0xFF03")?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port))
        .await?
        .attestation;
    let path = commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing)
        .await?
        .attestation;
    for attestation in [&key_package, &founding, &update, &path] {
        let range = attestation
            .expires_at
            .checked_sub(attestation.issued_at)
            .ok_or("window inverted")?;
        assert!(range > 0 && range <= crate::MAX_KEYPACKAGE_ATTESTATION_LIFETIME);
    }
    for now in [0, NOW, u64::MAX] {
        let lifetime = attestation_lifetime(&TestClock::new(now))?;
        let range = lifetime.not_after() - lifetime.not_before();
        assert!(range > 0 && range <= crate::MAX_KEYPACKAGE_ATTESTATION_LIFETIME);
    }
    Ok(())
}

/// Both replacement mints' futures are `Send` on a native target, so a
/// multi-threaded runtime can drive them across the port's await.
#[tokio::test]
async fn replacement_futures_are_send() -> TestResult {
    fn assert_send<T: Send>(_: &T) {}
    let (mut a, mut b) = pair().await?;
    let update = propose_attested_update(&mut b.group, mint_of(&b.port));
    assert_send(&update);
    drop(update);
    let commit = commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing);
    assert_send(&commit);
    drop(commit);
    Ok(())
}

/// Rule 11 (`05-contexts.md` §5.13.3) on the committer's own attested
/// Commit: a pending Commit whose `GroupContextExtensions` proposal changes
/// `ttl_secs` is refused before it merges, and the group keeps its epoch and
/// its committed extension.
#[tokio::test]
async fn merge_attested_commit_refuses_a_change_of_ttl_secs() -> TestResult {
    use openmls::prelude::{Extension, UnknownExtension};
    let mut a = founder().await?;
    let epoch = a.group.epoch()?;
    let committed = a.group.group_context_extension()?.ok_or("no 0xFF02")?;
    let mut proposed = committed.clone();
    proposed.ttl_secs = Some(7_200);
    assert_ne!(proposed.ttl_secs, committed.ttl_secs);
    let mut extensions = a.group.inner()?.extensions().clone();
    extensions.add_or_replace(Extension::Unknown(
        scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID,
        UnknownExtension(proposed.to_canonical_bytes()?),
    ))?;
    let signer = a.group.signer.as_ref().ok_or("no signer")?;
    a.group
        .group
        .as_mut()
        .ok_or("no group")?
        .propose_group_context_extensions(&a.group.provider, extensions, signer)?;
    commit_with_attested_path(&mut a.group, &BLOCK, mint_of(&a.port), stage_nothing).await?;
    let refused = merge_attested_commit(&mut a.group);
    assert!(
        matches!(
            refused,
            Err(MlsError::ContextExtensionRefused(
                crate::ContextExtensionRefusal::GenesisChanged(
                    scp_protocol::context::ScpContextBindingError::GenesisFieldChanged {
                        field: "ttl_secs"
                    }
                )
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(a.group.epoch()?, epoch, "the group keeps its epoch");
    assert_eq!(a.group.group_context_extension()?, Some(committed));
    Ok(())
}
