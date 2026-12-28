//! Tests of the leaf map store (SCP-407 criterion 3). Each test drives a
//! real attested group, founded under a context leaf with members minted
//! under composite attestations, over its in-memory storage and through the
//! store's functions, with failures injected through the transaction's
//! hooks.
//!
//! Every Commit the host sends carries a `GroupContextExtensions` proposal
//! whose `0xFF02` commits the `key_positions_hash` of the positions
//! [`positions::merged`] builds from the members' key-event logs, and every
//! merge passes those positions, so the store reads each leaf's standing
//! from them and from the merged tree (`05-contexts.md` §5.13.3). The
//! positions seat every member, so a member goes stale when its log
//! rotates the key its leaf is attested under, and goes unheld when the
//! tree holds it no more.

mod positions;

use std::collections::BTreeMap;

use openmls::prelude::*;
use scp_clock::SystemClock;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::{SignError, SignatureContext};
use scp_did::{DID, Identifier, SigningKeyId};
use scp_protocol::context::key_positions::{KeyPositions, LeafRole};
use scp_protocol::context::params::{CeilingPolicy, ContextMode};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::tree_key::{
    HeldRef, LeafMapEntry, LeafStatus, TreeKeyError, verify_in_group,
};
use scp_protocol::context::{ActorContextExtension, GovernanceModelConfig, ScpContextGenesis};
use scp_protocol::crypto::canonical::SignedPreimage;
use scp_protocol::crypto::sender_keys::in_group::{EpochAdvancePreimage, epoch_advance_digest};
use scp_protocol::test_kel::{Identity, incept, key};
use tls_codec::Serialize as _;

use super::*;
use crate::attested_mint::{
    AttestationSigner, AttestedCommit, ContextLeafFounding, KeyPackageMint, ReplacementMint,
    commit_with_attested_path, found_attested_group, mint_attested_key_package,
};
use crate::context_extension::make_context_params_extension;
use crate::encrypt::{encrypt, serialize_ciphertext};
use crate::governance_leaf_block::GovernanceLeafBlockInput;
use crate::group::join_group_from_bytes;
use crate::test_signing;
use positions::merged;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BLOCK: GovernanceLeafBlockInput<'static> = GovernanceLeafBlockInput::empty("ctx:leaf-map");
/// The §9.5.1 preimage a member signs whole under its `#active` key and
/// sends: an epoch advance, whose builder is public.
fn preimage() -> TestResult<SignedPreimage> {
    Ok(epoch_advance_digest(&EpochAdvancePreimage {
        context_id: "ctx:leaf-map",
        sender_did: "scp:sender",
        epoch: 1,
        signer_key_ref: SigningKeyId::Active,
    })?)
}

/// An identity's composite `#active` key, the port its leaf attestation is
/// signed through.
/// A clone holds the same key, so a second device of one identity signs
/// under it.
#[derive(Clone)]
struct Port {
    key: std::sync::Arc<CompositeSigningKey>,
}

impl Port {
    /// A port under a random key, for the context leaf's operator, whom no
    /// key position names.
    fn new() -> TestResult<Self> {
        Ok(Self {
            key: std::sync::Arc::new(test_signing::composite_key()?),
        })
    }

    /// The port's signature over [`preimage`] under `#active`.
    fn sign_preimage(&self) -> TestResult<ScpSignature> {
        test_signing::sign(&self.key, preimage()?.as_bytes(), SignatureContext::Active)
    }
}

impl AttestationSigner for Port {
    fn attesting_key(&self) -> &CompositePublicKey {
        self.key.public_key_ref()
    }

    async fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, SignError> {
        test_signing::sign(&self.key, preimage, context)
            .map_err(|e| SignError::Backend(e.to_string()))
    }
}

/// The `n`th member's key-event log, an inception listing `key(0x30 + n)`
/// as `#active`, and the port that holds that key.
fn identity(n: u8) -> TestResult<(Identity, Port)> {
    let active = 0x30 + n;
    Ok((
        incept(0x10 + n, active, 0x50 + n)?,
        Port {
            key: std::sync::Arc::new(key(active)?),
        },
    ))
}

/// Rotates the log of `identifier` in `logs` to a new `#active` key, the
/// old one `Superseded`, so a leaf attested under the old key stands
/// `NotCurrentInRole`.
fn rotate(logs: &mut [Identity], identifier: Identifier) -> TestResult {
    let at = logs
        .iter()
        .position(|log| log.identifier == identifier)
        .ok_or("no log")?;
    let seed = 0x70 + u8::try_from(at)?;
    logs[at] = logs[at].clone().rotate(seed)?;
    Ok(())
}

/// A member: its group, its identifier and its `#active` port.
struct Member {
    group: ScpMlsGroup,
    identifier: Identifier,
    port: Port,
}

impl Member {
    fn leaf(&self) -> TestResult<u32> {
        Ok(self.group.own_leaf_index()?.u32())
    }

    /// The member's signature field over [`preimage`], sent in its current
    /// epoch.
    fn sends(&mut self) -> TestResult<Vec<u8>> {
        let signature = self.port.sign_preimage()?;
        Ok(serialize_ciphertext(&encrypt(
            &mut self.group,
            signature.as_bytes(),
        )?)?)
    }
}

/// A fresh MLKEM1024-P384 wrapping key.
fn wrapping_key() -> scp_crypto::mlkem1024p384::MlKem1024P384PublicKey {
    crate::test_wrapping::fresh_wrapping_key()
}

fn context_extension() -> TestResult<ActorContextExtension> {
    let governance = GovernanceModelConfig::Threshold {
        signers: vec![DID::from("did:dht:z6MkHost".to_owned())],
        threshold: 1,
        voting_window_secs: 86_400,
    };
    let ceiling = CapabilityCeiling::new([Capability::MessagesRead]);
    Ok(ActorContextExtension::for_root(ScpContextGenesis {
        context_id: "ctx:leaf-map".to_owned(),
        creator_did: DID::from("did:dht:z6MkHost".to_owned()),
        creation_timestamp_secs: 1_700_000_000,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
        governance: &governance,
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling: &ceiling,
        key_positions: &KeyPositions::default(),
    })?)
}

/// The host, which founded the group and holds its context leaf, and Bob,
/// whom the host added; and the key-event logs of every member the host
/// added, the positions each Commit commits to. Both hold a map for each
/// epoch since they joined.
struct Pair {
    host: Member,
    bob: Member,
    logs: Vec<Identity>,
}

impl Pair {
    async fn new() -> TestResult<Self> {
        let host_port = Port::new()?;
        let host_identifier = Identifier::from_bytes(rand::random());
        let ext = context_extension()?;
        let group = Box::pin(found_attested_group(ContextLeafFounding {
            leaf_operator: &host_identifier,
            wrapping_key: &wrapping_key(),
            context_extension: &ext,
            clock: &SystemClock,
            host_signer: &host_port,
        }))
        .await?;
        install_leaf_map(&group, &KeyPositions::default())?;
        let mut host = Member {
            group,
            identifier: host_identifier,
            port: host_port,
        };
        let mut logs = Vec::new();
        let bob = Box::pin(add(&mut host, &mut logs, &[])).await?;
        Ok(Self { host, bob, logs })
    }

    /// The host commits a path-only Commit; the host merges its own pending
    /// Commit and Bob merges the staged Commit, each through the store under
    /// the positions of the pair's logs.
    async fn advance(&mut self) -> TestResult {
        let commit = host_commits(&mut self.host, &self.logs, |builder| builder).await?;
        merge_own_pending_with_leaf_map(&mut self.host.group, &merged(&self.logs)?)?;
        let staged = staged(&mut self.bob.group, &commit)?;
        merge_staged_with_leaf_map(&mut self.bob.group, staged, &merged(&self.logs)?)?;
        Ok(())
    }

    /// Rotates Bob's log, so the next Commit makes Bob's leaf stale.
    fn rotate_bob(&mut self) -> TestResult {
        rotate(&mut self.logs, self.bob.identifier)
    }
}

/// The `GroupContextExtensions` proposal that sets `group`'s `0xFF02`
/// `key_positions_hash` to `hash`, keeping every other extension. It is
/// built on a copy of the group, so `group`'s proposal store is untouched,
/// and a Commit carries it by value.
fn positions_proposal(group: &ScpMlsGroup, hash: [u8; 32]) -> TestResult<Proposal> {
    let mut copy = ScpMlsGroup::deserialize_state(&group.serialize_state()?)?;
    let mut extensions = copy.inner()?.extensions().clone();
    let mut params = extract_context_params(&extensions)?.ok_or("no 0xFF02")?;
    params.key_positions_hash = hash;
    extensions.add_or_replace(make_context_params_extension(&params)?)?;
    let signer = copy.signer.as_ref().ok_or("no signer")?;
    let inner = copy.group.as_mut().ok_or("no group")?;
    inner.propose_group_context_extensions(&copy.provider, extensions, signer)?;
    let proposal = inner
        .pending_proposals()
        .next()
        .ok_or("no proposal")?
        .proposal()
        .clone();
    Ok(proposal)
}

/// The host's pending Commit with an attested path, carrying what `stage`
/// adds and the proposal that commits the positions of `logs`.
async fn host_commits(
    host: &mut Member,
    logs: &[Identity],
    stage: impl Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial> + Send,
) -> TestResult<Vec<u8>> {
    let hash = merged(logs)?.hash();
    host_commits_hash(host, hash, stage).await
}

/// [`host_commits`] committing `hash` as the `key_positions_hash`.
async fn host_commits_hash(
    host: &mut Member,
    hash: [u8; 32],
    stage: impl Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial> + Send,
) -> TestResult<Vec<u8>> {
    let proposal = positions_proposal(&host.group, hash)?;
    let AttestedCommit { commit, .. } = commit_with_attested_path(
        &mut host.group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &host.port,
        },
        move |builder| stage(builder).add_proposal(proposal.clone()),
    )
    .await?;
    Ok(commit)
}

/// Mints the next member from a new key-event log, which joins `logs`, has
/// the host add it in a Commit that also removes `removed`, merges it on
/// the host through the store, and joins the member from the Welcome with
/// a map installed.
async fn add(host: &mut Member, logs: &mut Vec<Identity>, removed: &[u32]) -> TestResult<Member> {
    let (log, port) = identity(u8::try_from(logs.len())? + 1)?;
    let identifier = log.identifier;
    logs.push(log);
    add_as(host, logs, removed, identifier, port).await
}

/// [`add`] for the identity `identifier`, whose log `logs` already holds
/// and whose `#active` port is `port`.
async fn add_as(
    host: &mut Member,
    logs: &[Identity],
    removed: &[u32],
    identifier: Identifier,
    port: Port,
) -> TestResult<Member> {
    Ok(add_commit(host, logs, removed, identifier, port).await?.0)
}

/// [`add_as`], returning the new member and the Add's Commit, which the
/// other members stage.
async fn add_commit(
    host: &mut Member,
    logs: &[Identity],
    removed: &[u32],
    identifier: Identifier,
    port: Port,
) -> TestResult<(Member, Vec<u8>)> {
    let minted = mint_attested_key_package(KeyPackageMint {
        identifier: &identifier,
        wrapping_key: &wrapping_key(),
        clock: &SystemClock,
        signer: &port,
    })
    .await?;
    let key_package = minted.bundle.key_package().clone();
    let removed: Vec<LeafNodeIndex> = removed.iter().copied().map(LeafNodeIndex::new).collect();
    let proposal = positions_proposal(&host.group, merged(logs)?.hash())?;
    let AttestedCommit {
        commit, welcome, ..
    } = commit_with_attested_path(
        &mut host.group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &host.port,
        },
        |builder| {
            builder
                .propose_removals(removed.clone())
                .propose_adds([key_package.clone()])
                .add_proposal(proposal.clone())
        },
    )
    .await?;
    merge_own_pending_with_leaf_map(&mut host.group, &merged(logs)?)?;
    let group = join_group_from_bytes(
        &welcome.ok_or("the Add made no Welcome")?,
        minted.provider,
        minted.leaf_signer,
        &SystemClock,
    )?;
    install_leaf_map(&group, &merged(logs)?.install_epoch())?;
    Ok((
        Member {
            group,
            identifier,
            port,
        },
        commit,
    ))
}

/// Processes `bytes` on `group` through openmls, so a test reads the epoch
/// and sender openmls authenticated.
fn process(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult<ProcessedMessage> {
    let message = crate::wire::parse_mls_message_in(bytes)?.try_into_protocol_message()?;
    let g = group.group.as_mut().ok_or("no group")?;
    Ok(g.process_message(&group.provider, message)?)
}

/// The staged Commit `bytes` carries, processed on `group`.
fn staged(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult<StagedCommit> {
    match process(group, bytes)?.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => Ok(*staged),
        _ => Err("not a commit".into()),
    }
}

/// Decrypts a member's message on `group` and keeps only its `HeldRef` and
/// the signature it carries.
fn hold(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult<(HeldRef, ScpSignature)> {
    let processed = process(group, bytes)?;
    let Sender::Member(leaf) = processed.sender() else {
        return Err("not a member".into());
    };
    let at = HeldRef {
        epoch: processed.epoch().as_u64(),
        leaf_index: leaf.u32(),
    };
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(message) => {
            Ok((at, ScpSignature::decode(message.into_bytes().as_slice())?))
        }
        _ => Err("not an application message".into()),
    }
}

/// Verifies a held message, naming `signer`, under `group`'s stored maps.
fn verify(
    group: &ScpMlsGroup,
    signer: &Identifier,
    at: HeldRef,
    signature: &ScpSignature,
) -> TestResult<Result<(), TreeKeyError>> {
    Ok(verify_in_group(
        &read_leaf_maps(group)?,
        at,
        &signer.to_string(),
        SigningKeyId::Active,
        &preimage()?,
        signature,
    ))
}

/// The SHA-256 of `bytes`, which an assertion prints in place of a value
/// that holds secrets.
fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

fn epochs(group: &ScpMlsGroup) -> TestResult<Vec<u64>> {
    Ok(read_leaf_maps(group)?.epochs().collect())
}

/// Whether the entry at `leaf_index` in `epoch` is closed in `group`'s
/// stored maps.
fn closed(group: &ScpMlsGroup, leaf_index: u32, epoch: u64) -> TestResult<Option<bool>> {
    Ok(read_leaf_maps(group)?
        .lookup(HeldRef { epoch, leaf_index })
        .map(|entry| entry.closed))
}

/// The map `group`'s current tree attests, read leaf by leaf from each
/// occupied leaf's `0xFF03` but the `#host` context leaf's, every entry at
/// `status` and open.
fn attested_map(
    group: &ScpMlsGroup,
    status: impl Fn(&Identifier) -> LeafStatus,
) -> TestResult<LeafMap> {
    let inner = group.inner()?;
    let mut entries = BTreeMap::new();
    for member in inner.members() {
        let leaf = inner.public_group().leaf(member.index).ok_or("no leaf")?;
        let attestation = LeafAttestation::extract(leaf)?.ok_or("no 0xFF03")?;
        if attestation.role == LeafRole::Host {
            continue;
        }
        let key = attestation.attested_key();
        entries.insert(
            member.index.u32(),
            LeafMapEntry {
                identifier: *key.identifier,
                active_key: key.active_key.clone(),
                signature_key: Box::new(leaf.signature_key().as_slice().try_into()?),
                status: status(key.identifier),
                closed: false,
            },
        );
    }
    Ok(LeafMap::new(entries))
}

/// The stored map of `epoch` in `group`.
fn stored(group: &ScpMlsGroup, epoch: u64) -> TestResult<Vec<(u32, LeafMapEntry)>> {
    let maps = read_leaf_maps(group)?;
    let map = maps
        .iter()
        .find(|(e, _)| *e == epoch)
        .map(|(_, map)| map.iter().map(|(i, e)| (i, e.clone())).collect())
        .ok_or("no map")?;
    Ok(map)
}

/// The entries of `map`.
fn entries_of(map: &LeafMap) -> Vec<(u32, LeafMapEntry)> {
    map.iter().map(|(i, e)| (i, e.clone())).collect()
}

/// The storage key of `group`'s map of `epoch`.
fn map_key(group: &ScpMlsGroup, epoch: u64) -> TestResult<Vec<u8>> {
    let mut key = prefix(group.group_id()?)?;
    key.extend_from_slice(&epoch.to_be_bytes());
    Ok(key)
}

/// Writes `value` under `key` in `group`'s storage, past the store.
fn poke(group: &ScpMlsGroup, key: Vec<u8>, value: Vec<u8>) -> TestResult {
    group
        .provider()
        .storage()
        .values()
        .write()
        .map_err(|e| e.to_string())?
        .insert(key, value);
    Ok(())
}

/// Removes `key` from `group`'s storage, past the store.
fn unpoke(group: &ScpMlsGroup, key: &[u8]) -> TestResult {
    group
        .provider()
        .storage()
        .values()
        .write()
        .map_err(|e| e.to_string())?
        .remove(key);
    Ok(())
}

/// Criterion 3, "a late message": Bob's epoch-1 message, decrypted by the
/// host after it merged epoch 2, verifies under its retained epoch-1 map.
#[tokio::test]
async fn late_message_verifies_under_retained_epoch() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    pair.advance().await?;
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    assert_eq!(at.epoch, 1);
    assert_eq!(
        verify(&pair.host.group, &pair.bob.identifier, at, &signature)?,
        Ok(())
    );
    Ok(())
}

/// Criterion 3, "after a restart": after three merges past epoch 1, a
/// restored host holds maps for exactly the epochs openmls retained, and
/// Bob's epoch-1 message fails openmls's decrypt.
#[tokio::test]
async fn restart_keeps_maps_for_retained_epochs() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    for _ in 0..3 {
        pair.advance().await?;
    }
    let mut restored = ScpMlsGroup::deserialize_state(&pair.host.group.serialize_state()?)?;
    assert_eq!(restored.epoch()?, 4);
    assert_eq!(epochs(&restored)?, [2, 3, 4]);
    let protocol = crate::wire::parse_mls_message_in(&message)?.try_into_protocol_message()?;
    let g = restored.group.as_mut().ok_or("no group")?;
    let refused = g.process_message(&restored.provider, protocol).map(|_| ());
    assert!(
        matches!(
            refused,
            Err(ProcessMessageError::ValidationError(
                ValidationError::UnableToDecrypt(
                    openmls::framing::errors::MessageDecryptionError::SecretTreeError(
                        openmls::framing::errors::SecretTreeError::TooDistantInThePast
                    )
                )
            ))
        ),
        "{refused:?}"
    );
    Ok(())
}

/// Criterion 3, "pruning with the epoch's secrets": after each of four
/// merges the maps cover exactly the epochs a message still decrypts under.
#[tokio::test]
async fn maps_pruned_with_secrets() -> TestResult {
    let mut pair = Pair::new().await?;
    let mut sent = BTreeMap::new();
    for epoch in 2..=5_u64 {
        sent.insert(epoch - 1, pair.bob.sends()?);
        pair.advance().await?;
        let retained: Vec<u64> = (epoch - 2..=epoch).collect();
        assert_eq!(
            epochs(&pair.host.group)?,
            retained,
            "after the merge to {epoch}"
        );
        if let Some(evicted) = epoch.checked_sub(3).and_then(|e| sent.get(&e)) {
            assert!(
                process(&mut pair.host.group, evicted).is_err(),
                "epoch {}",
                epoch - 3
            );
        }
    }
    for epoch in [3, 4] {
        let message = sent.get(&epoch).ok_or("no message")?.clone();
        let (at, signature) = hold(&mut pair.host.group, &message)?;
        assert_eq!(
            verify(&pair.host.group, &pair.bob.identifier, at, &signature)?,
            Ok(()),
            "epoch {epoch}"
        );
    }
    Ok(())
}

/// A Commit that removes Bob and adds Carol seats Carol at Bob's freed
/// index. The map of the new epoch, which the store built from the merged
/// tree with no caller-supplied index or key, holds exactly the tree's
/// attested keys: Carol at that index, so a payload naming Bob there is
/// refused and Carol's verifies.
#[tokio::test]
async fn a_reused_index_holds_the_new_leaf() -> TestResult {
    let mut pair = Pair::new().await?;
    let bob_leaf = pair.bob.leaf()?;
    let mut carol = add(&mut pair.host, &mut pair.logs, &[bob_leaf]).await?;
    assert_eq!(carol.leaf()?, bob_leaf);
    assert_eq!(pair.host.group.epoch()?, 2);
    let attested = attested_map(&pair.host.group, |_| LeafStatus::Current)?;
    assert_eq!(stored(&pair.host.group, 2)?, entries_of(&attested));
    assert_eq!(
        attested.entry(bob_leaf).map(|entry| entry.identifier),
        Some(carol.identifier)
    );
    let at = HeldRef {
        epoch: 2,
        leaf_index: bob_leaf,
    };
    let bob_signature = pair.bob.port.sign_preimage()?;
    assert_eq!(
        verify(&pair.host.group, &pair.bob.identifier, at, &bob_signature)?,
        Err(TreeKeyError::SignerMismatch)
    );
    let message = carol.sends()?;
    let (held, signature) = hold(&mut pair.host.group, &message)?;
    assert_eq!(held, at);
    assert_eq!(
        verify(&pair.host.group, &carol.identifier, held, &signature)?,
        Ok(())
    );
    assert_eq!(stored(&carol.group, 2)?, entries_of(&attested));
    Ok(())
}

/// The value of a storage entry as the comparison reads it: JSON, the form
/// openmls writes, with openmls's `added_at`, the wall-clock time a merge
/// stored the epoch's secrets at, removed because the two merges ran at two
/// instants; and the raw bytes of a value that is not JSON.
#[derive(PartialEq)]
enum Compared {
    Json(serde_json::Value),
    Raw(Vec<u8>),
}

fn compared(value: &[u8]) -> Compared {
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(value) else {
        return Compared::Raw(value.to_vec());
    };
    if let serde_json::Value::Object(fields) = &mut value {
        if let Some(serde_json::Value::Object(secrets)) = fields.get_mut("message_secrets") {
            secrets.remove("added_at");
        }
        if let Some(serde_json::Value::Array(past)) = fields.get_mut("past_epoch_trees") {
            for tree in past {
                if let Some(serde_json::Value::Object(secrets)) = tree.get_mut("message_secrets") {
                    secrets.remove("added_at");
                }
            }
        }
    }
    Compared::Json(value)
}

/// Call 4's first condition: a merge through the store changes the group's
/// state exactly as openmls's plain merge does, plus one storage entry, the
/// new epoch's map, which holds the merged tree's attested keys; and it
/// leaves every field outside the snapshot equal.
#[tokio::test]
async fn merge_with_leaf_map_matches_plain_merge() -> TestResult {
    let mut pair = Pair::new().await?;
    let mut twin_group = ScpMlsGroup::deserialize_state(&pair.bob.group.serialize_state()?)?;
    let commit = host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    let plain = staged(&mut pair.bob.group, &commit)?;
    crate::leaf_signer::merge_staged(&mut pair.bob.group, plain)?;
    let staged = staged(&mut twin_group, &commit)?;
    merge_staged_with_leaf_map(&mut twin_group, staged, &merged(&pair.logs)?)?;

    let (twin, bob) = (
        twin_group.capture_signers_and_storage()?,
        pair.bob.group.capture_signers_and_storage()?,
    );
    let entries = |captured: &crate::snapshot::CapturedGroupSigners| {
        captured
            .mls_storage_entries
            .iter()
            .map(|(key, value)| (key.clone(), compared(value)))
            .collect::<BTreeMap<_, _>>()
    };
    let (twin_entries, bob_entries) = (entries(&twin), entries(&bob));
    // The assertion prints storage keys only: the values hold epoch secrets.
    let differing: Vec<Vec<u8>> = twin_entries
        .keys()
        .chain(
            bob_entries
                .keys()
                .filter(|key| !twin_entries.contains_key(*key)),
        )
        .filter(|key| twin_entries.get(*key) != bob_entries.get(*key))
        .cloned()
        .collect();
    assert_eq!(differing, [map_key(&twin_group, 2)?]);
    assert_eq!(
        stored(&twin_group, 2)?,
        entries_of(&attested_map(&twin_group, |_| LeafStatus::Current)?)
    );
    assert_eq!(
        fingerprint(&twin.signer_bytes),
        fingerprint(&bob.signer_bytes)
    );
    assert_eq!(
        twin.pending_signer_bytes
            .iter()
            .map(|s| fingerprint(s))
            .collect::<Vec<_>>(),
        bob.pending_signer_bytes
            .iter()
            .map(|s| fingerprint(s))
            .collect::<Vec<_>>()
    );
    // The fields outside the storage: the live `MlsGroup` and `destroyed`.
    let (t, b) = (
        twin_group.group.as_ref().ok_or("no group")?,
        pair.bob.group.group.as_ref().ok_or("no group")?,
    );
    assert_eq!(t.epoch(), b.epoch());
    assert_eq!(t.own_leaf_index(), b.own_leaf_index());
    assert_eq!(
        t.configuration().padding_size(),
        b.configuration().padding_size()
    );
    assert_eq!(
        fingerprint(t.epoch_authenticator().as_slice()),
        fingerprint(b.epoch_authenticator().as_slice())
    );
    assert_eq!(
        fingerprint(&t.confirmation_tag().tls_serialize_detached()?),
        fingerprint(&b.confirmation_tag().tls_serialize_detached()?)
    );
    assert_eq!(
        t.members().map(|m| m.index).collect::<Vec<_>>(),
        b.members().map(|m| m.index).collect::<Vec<_>>()
    );
    assert_eq!(twin_group.destroyed, pair.bob.group.destroyed);
    assert_eq!(epochs(&twin_group)?, [1, 2]);
    assert_eq!(epochs(&pair.bob.group)?, [1]);
    Ok(())
}

/// Criterion 3, "an injected failure between them leaves neither": a
/// failure after the merge and before the map write leaves the group's
/// epoch, its snapshot bytes and its maps as they were.
#[tokio::test]
async fn injected_failure_leaves_neither() -> TestResult {
    let mut pair = Pair::new().await?;
    let commit = host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    let staged = staged(&mut pair.bob.group, &commit)?;
    let before = pair.bob.group.serialize_state()?;
    let positions = merged(&pair.logs)?;
    let result = merge_staged_inner(&mut pair.bob.group, staged, &positions, |copy| {
        assert_eq!(copy.epoch().ok(), Some(2));
        Err(LeafMapError::Storage("injected".to_owned()))
    });
    assert!(
        matches!(&result, Err(StagedMergeError::Consumed(LeafMapError::Storage(m))) if m == "injected"),
        "{result:?}"
    );
    assert_eq!(pair.bob.group.epoch()?, 1);
    assert_eq!(
        fingerprint(&pair.bob.group.serialize_state()?),
        fingerprint(&before)
    );
    assert_eq!(epochs(&pair.bob.group)?, [1]);
    Ok(())
}

/// Criterion 3, "with a crash injected after F's merge transaction commits,
/// the restarted member holds every closing mark F caused": F makes Bob's
/// key stale and closes his entries in every earlier epoch. The context
/// leaf has no entry in any epoch (§9.7.1, "The leaf map").
#[tokio::test]
async fn crash_after_f_keeps_every_mark() -> TestResult {
    let mut pair = Pair::new().await?;
    pair.advance().await?;
    pair.rotate_bob()?;
    pair.advance().await?;
    let (bob_leaf, host_leaf) = (pair.bob.leaf()?, pair.host.leaf()?);
    for group in [&pair.host.group, &pair.bob.group] {
        let restored = ScpMlsGroup::deserialize_state(&group.serialize_state()?)?;
        assert_eq!(restored.epoch()?, 3);
        for (epoch, mark) in [(1, Some(true)), (2, Some(true)), (3, Some(false))] {
            assert_eq!(closed(&restored, bob_leaf, epoch)?, mark, "epoch {epoch}");
            assert_eq!(closed(&restored, host_leaf, epoch)?, None, "epoch {epoch}");
        }
    }
    Ok(())
}

/// Criterion 3, "with one injected before, it holds F unmerged and no
/// mark": the crash lands inside F's transaction, after openmls merged F
/// into the working copy. The pending Commit survives, and a second call
/// merges it.
#[tokio::test]
async fn crash_before_f_keeps_no_mark() -> TestResult {
    let mut pair = Pair::new().await?;
    pair.advance().await?;
    pair.rotate_bob()?;
    host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    let crashed = merge_own_pending_inner(&mut pair.host.group, &merged(&pair.logs)?, |_| {
        Err(LeafMapError::Storage("crash".to_owned()))
    });
    assert!(crashed.is_err());
    let restored = ScpMlsGroup::deserialize_state(&pair.host.group.serialize_state()?)?;
    assert_eq!(restored.epoch()?, 2);
    let bob_leaf = pair.bob.leaf()?;
    for epoch in [1, 2] {
        assert_eq!(
            closed(&restored, bob_leaf, epoch)?,
            Some(false),
            "epoch {epoch}"
        );
    }
    merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&pair.logs)?)?;
    assert_eq!(pair.host.group.epoch()?, 3);
    assert_eq!(closed(&pair.host.group, bob_leaf, 2)?, Some(true));
    Ok(())
}

/// Criterion 3, "a message decrypted before F and verified after F's merge
/// is rejected", and "a closed entry rejects": the held message keeps only
/// its `HeldRef`, so it reads the entry F closed.
#[tokio::test]
async fn held_message_reads_live_entry() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    let bob = pair.bob.identifier;
    assert_eq!(verify(&pair.host.group, &bob, at, &signature)?, Ok(()));
    pair.rotate_bob()?;
    pair.advance().await?;
    assert_eq!(
        verify(&pair.host.group, &bob, at, &signature)?,
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: at.leaf_index
        })
    );
    Ok(())
}

/// Criterion 3, "a closed entry rejects": Bob's epoch-1 message, which the
/// host first decrypts after merging the Commit that made Bob stale, reads
/// the entry that Commit closed.
#[tokio::test]
async fn closed_entry_rejects() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    let bob = pair.bob.identifier;
    pair.rotate_bob()?;
    pair.advance().await?;
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    assert_eq!(at.epoch, 1);
    assert_eq!(
        verify(&pair.host.group, &bob, at, &signature)?,
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: pair.bob.leaf()?
        })
    );
    Ok(())
}

/// Criterion 3, "a lookup with no entry rejects": the host's epoch-0 map,
/// written before Bob joined, has no entry at Bob's leaf.
#[tokio::test]
async fn lookup_without_entry_rejects() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    let unmapped = HeldRef { epoch: 0, ..at };
    assert_eq!(
        verify(&pair.host.group, &pair.bob.identifier, unmapped, &signature)?,
        Err(TreeKeyError::NoEntry {
            epoch: 0,
            leaf_index: at.leaf_index
        })
    );
    Ok(())
}

/// A second map for one epoch is refused with a typed error; a stored map
/// that does not decode is refused by the read and by the load of any
/// state that carries it.
#[tokio::test]
async fn store_refuses_a_second_map_and_a_corrupt_map() -> TestResult {
    let pair = Pair::new().await?;
    let again = install_leaf_map(&pair.host.group, &merged(&pair.logs)?.install_epoch());
    assert!(
        matches!(
            &again,
            Err(LeafMapError::EpochAlreadyMapped(EpochAlreadyMapped(1)))
        ),
        "{again:?}"
    );
    poke(
        &pair.host.group,
        map_key(&pair.host.group, 1)?,
        vec![0, 0, 0, 1],
    )?;
    let corrupt = read_leaf_maps(&pair.host.group);
    assert!(
        matches!(
            corrupt,
            Err(LeafMapError::Decode(LeafMapDecodeError::Truncated))
        ),
        "{corrupt:?}"
    );
    let loaded = ScpMlsGroup::deserialize_state(&pair.host.group.serialize_state()?).map(|_| ());
    assert!(
        matches!(
            loaded,
            Err(MlsError::LeafMap(LeafMapError::Decode(
                LeafMapDecodeError::Truncated
            )))
        ),
        "{loaded:?}"
    );
    Ok(())
}

/// Each failure before the Commit is consumed (the Commit's epoch already
/// mapped, a stored map that does not decode and fails the working copy's
/// restore, a malformed stored key) returns the caller's Commit, leaves the
/// group as it was, and a second call with that Commit merges it.
#[tokio::test]
async fn a_refused_merge_returns_the_commit() -> TestResult {
    let mut pair = Pair::new().await?;
    for case in 0..3 {
        let epoch = pair.bob.group.epoch()?;
        let commit = host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
        merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&pair.logs)?)?;
        let staged = staged(&mut pair.bob.group, &commit)?;
        let mut malformed = prefix(pair.bob.group.group_id()?)?;
        malformed.extend_from_slice(&[0; 3]);
        let (key, value) = match case {
            0 => (
                map_key(&pair.bob.group, epoch + 1)?,
                LeafMap::default().to_bytes(),
            ),
            1 => (map_key(&pair.bob.group, epoch + 9)?, vec![0, 0, 0, 1]),
            _ => (malformed, LeafMap::default().to_bytes()),
        };
        poke(&pair.bob.group, key.clone(), value)?;
        let before = pair.bob.group.serialize_state()?;
        let refused = merge_staged_with_leaf_map(&mut pair.bob.group, staged, &merged(&pair.logs)?);
        let shown = format!("{refused:?}");
        let Err(StagedMergeError::Unmerged { error, staged }) = refused else {
            return Err(format!("case {case} did not return the commit").into());
        };
        // The Debug form prints the error and elides the Commit, whose state
        // holds the next epoch's secrets.
        assert_eq!(shown, format!("Err(Unmerged {{ error: {error:?}, .. }})"));
        let expected = match case {
            0 => {
                matches!(error, LeafMapError::EpochAlreadyMapped(EpochAlreadyMapped(e)) if e == epoch + 1)
            }
            1 => matches!(
                &error,
                LeafMapError::Group(inner) if matches!(**inner, MlsError::LeafMap(LeafMapError::Decode(LeafMapDecodeError::Truncated)))
            ),
            _ => matches!(
                &error,
                LeafMapError::Group(inner) if matches!(**inner, MlsError::LeafMap(LeafMapError::Storage(_)))
            ),
        };
        assert!(expected, "case {case}: {error:?}");
        assert_eq!(pair.bob.group.epoch()?, epoch);
        assert_eq!(
            fingerprint(&pair.bob.group.serialize_state()?),
            fingerprint(&before)
        );
        unpoke(&pair.bob.group, &key)?;
        merge_staged_with_leaf_map(&mut pair.bob.group, *staged, &merged(&pair.logs)?)?;
        assert_eq!(pair.bob.group.epoch()?, epoch + 1);
        assert_eq!(
            stored(&pair.bob.group, epoch + 1)?,
            entries_of(&attested_map(&pair.bob.group, |_| LeafStatus::Current)?)
        );
    }
    Ok(())
}

/// The own-pending merge refuses a group with no pending Commit with a
/// typed error and writes nothing.
#[tokio::test]
async fn own_merge_without_pending_commit_refuses() -> TestResult {
    let mut pair = Pair::new().await?;
    let refused = merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&pair.logs)?);
    assert!(
        matches!(&refused, Err(LeafMapError::Group(inner)) if matches!(**inner, MlsError::CommitProcessingFailed(_))),
        "{refused:?}"
    );
    assert_eq!(epochs(&pair.host.group)?, [0, 1]);
    Ok(())
}

/// A failed staged merge reaches the bridges as `MlsError::LeafMap`, the
/// error SCP-CRYPTO-4073 maps from, whether or not it returned the Commit.
#[test]
fn staged_merge_error_converts_to_leaf_map_error() {
    let converted = MlsError::from(StagedMergeError::Consumed(LeafMapError::Storage(
        "storage lock poisoned".to_owned(),
    )));
    assert!(
        matches!(&converted, MlsError::LeafMap(LeafMapError::Storage(m)) if m == "storage lock poisoned"),
        "{converted:?}"
    );
}

/// The host's Commit that removes `removed` and adds nothing, merged on the
/// host through the store under the positions of `logs`.
async fn host_removes(host: &mut Member, logs: &[Identity], removed: &[u32]) -> TestResult {
    let removed: Vec<LeafNodeIndex> = removed.iter().copied().map(LeafNodeIndex::new).collect();
    host_commits(host, logs, |builder| {
        builder.propose_removals(removed.clone())
    })
    .await?;
    merge_own_pending_with_leaf_map(&mut host.group, &merged(logs)?)?;
    Ok(())
}

/// The context leaf gets no entry (§9.7.1, "The leaf map"): a host-key
/// signature from it, naming its leaf operator and `#active`, is refused
/// with `NoEntry`, under positions that make every member's key current.
#[tokio::test]
async fn the_context_leaf_has_no_entry() -> TestResult {
    let mut pair = Pair::new().await?;
    let host_leaf = pair.host.leaf()?;
    for group in [&pair.host.group, &pair.bob.group] {
        assert_eq!(
            read_leaf_maps(group)?
                .iter()
                .find(|(epoch, _)| *epoch == 1)
                .and_then(|(_, map)| map.entry(host_leaf).cloned()),
            None
        );
    }
    let message = pair.host.sends()?;
    let (at, signature) = hold(&mut pair.bob.group, &message)?;
    assert_eq!(at.leaf_index, host_leaf);
    assert_eq!(
        verify(&pair.bob.group, &pair.host.identifier, at, &signature)?,
        Err(TreeKeyError::NoEntry {
            epoch: 1,
            leaf_index: host_leaf
        })
    );
    Ok(())
}

/// A Remove alone closes no entry (§9.7.1, "Closing"). The removal of
/// Bob's last leaf, under seated positions whose log still lists his key as
/// current, leaves his position unheld (`Stale`, `NotHeld`, which closes
/// nothing) and his epoch-1 entry open, and his epoch-1 message, decrypted
/// after the removal, verifies.
#[tokio::test]
async fn last_leaf_removal_closes_no_entry() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    let bob_leaf = pair.bob.leaf()?;
    host_removes(&mut pair.host, &pair.logs, &[bob_leaf]).await?;
    assert_eq!(closed(&pair.host.group, bob_leaf, 1)?, Some(false));
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    assert_eq!(
        verify(&pair.host.group, &pair.bob.identifier, at, &signature)?,
        Ok(())
    );
    Ok(())
}

/// The removal of one of Bob's two leaves, under one key, leaves his
/// current key current and his epoch-1 entry open.
#[tokio::test]
async fn one_of_several_removal_closes_no_entry() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    let bob_leaf = pair.bob.leaf()?;
    let second = add_as(
        &mut pair.host,
        &pair.logs,
        &[],
        pair.bob.identifier,
        pair.bob.port.clone(),
    )
    .await?;
    assert_ne!(second.leaf()?, bob_leaf);
    host_removes(&mut pair.host, &pair.logs, &[bob_leaf]).await?;
    assert_eq!(pair.host.group.epoch()?, 3);
    assert_eq!(closed(&pair.host.group, bob_leaf, 1)?, Some(false));
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    assert_eq!(
        verify(&pair.host.group, &pair.bob.identifier, at, &signature)?,
        Ok(())
    );
    Ok(())
}

/// A Commit F1 that records an advance rotating Bob's key away while the
/// tree still holds him closes his earlier entries (§9.7.1, "Closing"); a
/// later Commit F2 that removes his leaf leaves them closed, and his
/// epoch-1 message, decrypted after F2, is refused.
#[tokio::test]
async fn advance_then_removal_keeps_the_entry_closed() -> TestResult {
    let mut pair = Pair::new().await?;
    let message = pair.bob.sends()?;
    let bob_leaf = pair.bob.leaf()?;
    pair.rotate_bob()?;
    host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&pair.logs)?)?;
    assert_eq!(closed(&pair.host.group, bob_leaf, 1)?, Some(true));
    host_removes(&mut pair.host, &pair.logs, &[bob_leaf]).await?;
    assert_eq!(pair.host.group.epoch()?, 3);
    assert_eq!(closed(&pair.host.group, bob_leaf, 1)?, Some(true));
    let (at, signature) = hold(&mut pair.host.group, &message)?;
    assert_eq!(
        verify(&pair.host.group, &pair.bob.identifier, at, &signature)?,
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: bob_leaf
        })
    );
    Ok(())
}

/// Row L2: a staged merge under positions whose hash is not the
/// `key_positions_hash` the Commit's merged group context commits is
/// refused before the Commit is consumed, returning it; the group is as it
/// was, and the merge under the committed positions then succeeds.
#[tokio::test]
async fn a_staged_merge_under_other_positions_is_refused_unmerged() -> TestResult {
    let mut pair = Pair::new().await?;
    let commit = host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    let staged = staged(&mut pair.bob.group, &commit)?;
    let before = pair.bob.group.serialize_state()?;
    let mut rotated = pair.logs.clone();
    rotate(&mut rotated, pair.bob.identifier)?;
    let refused = merge_staged_with_leaf_map(&mut pair.bob.group, staged, &merged(&rotated)?);
    let Err(StagedMergeError::Unmerged { error, staged }) = refused else {
        return Err("the mismatch did not return the commit".into());
    };
    assert!(
        matches!(error, LeafMapError::KeyPositionsMismatch),
        "{error:?}"
    );
    assert_eq!(pair.bob.group.epoch()?, 1);
    assert_eq!(
        fingerprint(&pair.bob.group.serialize_state()?),
        fingerprint(&before)
    );
    merge_staged_with_leaf_map(&mut pair.bob.group, *staged, &merged(&pair.logs)?)?;
    assert_eq!(pair.bob.group.epoch()?, 2);
    Ok(())
}

/// Row L2: the own-pending merge under positions the pending Commit does not
/// commit is refused with the Commit still pending, and the merge under the
/// committed positions then succeeds.
#[tokio::test]
async fn an_own_merge_under_other_positions_keeps_the_commit_pending() -> TestResult {
    let mut pair = Pair::new().await?;
    host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    let refused = merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&[])?);
    assert!(
        matches!(&refused, Err(LeafMapError::KeyPositionsMismatch)),
        "{refused:?}"
    );
    assert_eq!(pair.host.group.epoch()?, 1);
    assert!(pair.host.group.inner()?.pending_commit().is_some());
    assert_eq!(epochs(&pair.host.group)?, [0, 1]);
    merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&pair.logs)?)?;
    assert_eq!(pair.host.group.epoch()?, 2);
    Ok(())
}

/// Row L2: a Commit that commits other positions than the receiver's is
/// refused unmerged: the host commits the hash of the positions in which
/// Bob's key is rotated, and Bob merges under the positions of the logs as
/// they are.
#[tokio::test]
async fn a_commit_committing_other_positions_is_refused_unmerged() -> TestResult {
    let mut pair = Pair::new().await?;
    let mut rotated = pair.logs.clone();
    rotate(&mut rotated, pair.bob.identifier)?;
    let hash = merged(&rotated)?.hash();
    let commit = host_commits_hash(&mut pair.host, hash, |builder| builder).await?;
    let staged = staged(&mut pair.bob.group, &commit)?;
    let refused = merge_staged_with_leaf_map(&mut pair.bob.group, staged, &merged(&pair.logs)?);
    assert!(
        matches!(
            &refused,
            Err(StagedMergeError::Unmerged {
                error: LeafMapError::KeyPositionsMismatch,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(pair.bob.group.epoch()?, 1);
    Ok(())
}

/// Row L2: the installer's map is refused under positions the group context
/// does not commit, and nothing is written.
#[tokio::test]
async fn install_under_other_positions_is_refused() -> TestResult {
    let pair = Pair::new().await?;
    let mut rotated = pair.logs.clone();
    rotate(&mut rotated, pair.bob.identifier)?;
    let before = stored(&pair.bob.group, 1)?;
    let refused = install_leaf_map(&pair.bob.group, &merged(&rotated)?.install_epoch());
    assert!(
        matches!(&refused, Err(LeafMapError::KeyPositionsMismatch)),
        "{refused:?}"
    );
    assert_eq!(epochs(&pair.bob.group)?, [1]);
    assert_eq!(stored(&pair.bob.group, 1)?, before);
    Ok(())
}

/// Row L2: the store reads each standing from the positions, so the entry
/// of a member whose log rotated its key away is stale in the new epoch
/// and its earlier entries are closed, with no standing supplied by the
/// caller; the other members stay current.
#[tokio::test]
async fn standings_come_from_the_positions() -> TestResult {
    let mut pair = Pair::new().await?;
    let carol = add(&mut pair.host, &mut pair.logs, &[]).await?;
    pair.rotate_bob()?;
    host_commits(&mut pair.host, &pair.logs, |builder| builder).await?;
    merge_own_pending_with_leaf_map(&mut pair.host.group, &merged(&pair.logs)?)?;
    let epoch = pair.host.group.epoch()?;
    let (bob_leaf, carol_leaf) = (pair.bob.leaf()?, carol.leaf()?);
    let maps = read_leaf_maps(&pair.host.group)?;
    let status = |leaf_index| {
        maps.lookup(HeldRef { epoch, leaf_index })
            .map(|entry| (entry.status, entry.closed))
    };
    assert_eq!(status(bob_leaf), Some((LeafStatus::Stale, false)));
    assert_eq!(status(carol_leaf), Some((LeafStatus::Current, false)));
    assert_eq!(closed(&pair.host.group, bob_leaf, epoch - 1)?, Some(true));
    assert_eq!(
        closed(&pair.host.group, carol_leaf, epoch - 1)?,
        Some(false)
    );
    Ok(())
}

/// The installer's map is refused with `NoContextParams` on a group whose
/// context carries no `0xFF02`, so no `key_positions_hash` commits the
/// positions, and nothing is written.
#[tokio::test]
async fn install_without_context_params_is_refused() -> TestResult {
    let credential = crate::ScpCredential::new(
        "did:dht:z6MkLeafMapNoParams".to_owned(),
        None,
        SigningKeyId::Active,
    )?;
    let group = crate::create_group(&credential, &wrapping_key(), &SystemClock)?;
    let refused = install_leaf_map(&group, &KeyPositions::default());
    assert!(
        matches!(&refused, Err(LeafMapError::NoContextParams)),
        "{refused:?}"
    );
    assert_eq!(epochs(&group)?, [] as [u64; 0]);
    Ok(())
}

/// A staged merge of a Commit whose merged group context drops the `0xFF02`
/// extension is refused with `NoContextParams` before the Commit is
/// consumed, returning it; the group stays in its epoch.
#[tokio::test]
async fn a_staged_merge_without_context_params_is_refused_unmerged() -> TestResult {
    let mut pair = Pair::new().await?;
    let mut copy = ScpMlsGroup::deserialize_state(&pair.host.group.serialize_state()?)?;
    let mut extensions = copy.inner()?.extensions().clone();
    extensions
        .remove(ExtensionType::Unknown(
            scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID,
        ))
        .ok_or("no 0xFF02")?;
    let signer = copy.signer.as_ref().ok_or("no signer")?;
    let inner = copy.group.as_mut().ok_or("no group")?;
    inner.propose_group_context_extensions(&copy.provider, extensions, signer)?;
    let proposal = inner
        .pending_proposals()
        .next()
        .ok_or("no proposal")?
        .proposal()
        .clone();
    let AttestedCommit { commit, .. } = commit_with_attested_path(
        &mut pair.host.group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &pair.host.port,
        },
        move |builder| builder.add_proposal(proposal.clone()),
    )
    .await?;
    let staged = staged(&mut pair.bob.group, &commit)?;
    let refused = merge_staged_with_leaf_map(&mut pair.bob.group, staged, &merged(&pair.logs)?);
    assert!(
        matches!(
            &refused,
            Err(StagedMergeError::Unmerged {
                error: LeafMapError::NoContextParams,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(pair.bob.group.epoch()?, 1);
    assert_eq!(epochs(&pair.bob.group)?, [1]);
    Ok(())
}

/// A member's Commit that removes the context leaf leaves a merged tree with
/// no `#host` leaf: the receiver's merge fails with `ContextLeafCount` after
/// the Commit is consumed, and the group stays in its epoch with no map
/// written for the next.
#[tokio::test]
async fn a_merge_into_a_tree_without_the_context_leaf_is_refused() -> TestResult {
    let mut pair = Pair::new().await?;
    let (log, port) = identity(2)?;
    let identifier = log.identifier;
    pair.logs.push(log);
    let (mut carol, add) = add_commit(&mut pair.host, &pair.logs, &[], identifier, port).await?;
    let staged_add = staged(&mut pair.bob.group, &add)?;
    merge_staged_with_leaf_map(&mut pair.bob.group, staged_add, &merged(&pair.logs)?)?;
    let epoch = pair.bob.group.epoch()?;
    assert_eq!(carol.group.epoch()?, epoch);
    let host_leaf = LeafNodeIndex::new(pair.host.leaf()?);
    let proposal = positions_proposal(&carol.group, merged(&pair.logs)?.hash())?;
    let AttestedCommit { commit, .. } = commit_with_attested_path(
        &mut carol.group,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: &carol.port,
        },
        move |builder| {
            builder
                .propose_removals([host_leaf])
                .add_proposal(proposal.clone())
        },
    )
    .await?;
    let staged = staged(&mut pair.bob.group, &commit)?;
    let refused = merge_staged_with_leaf_map(&mut pair.bob.group, staged, &merged(&pair.logs)?);
    assert!(
        matches!(
            &refused,
            Err(StagedMergeError::Consumed(LeafMapError::ContextLeafCount {
                count: 0
            }))
        ),
        "{refused:?}"
    );
    assert_eq!(pair.bob.group.epoch()?, epoch);
    assert!(!epochs(&pair.bob.group)?.contains(&(epoch + 1)));
    Ok(())
}
