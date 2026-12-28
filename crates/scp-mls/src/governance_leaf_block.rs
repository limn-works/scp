//! The governance leaf block every SCP Commit carries in its
//! `FramedContent.authenticated_data` (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 "Wire placement", ADR-066).
//!
//! The block has one fixed size, 32,805 bytes, so a relay cannot tell from a
//! Commit's length whether it executes a governance action:
//!
//! ```text
//! magic (b"SCPG") ‖ version (1) ‖ nonce (12) ‖ BE32(ciphertext_len = 32,784) ‖ ciphertext
//! ```
//!
//! `ciphertext` is AES-256-GCM over a 32,768-byte padded plaintext,
//! `BE32(body_len) ‖ body ‖ zero padding`, under
//! `MLS-Exporter("SCP-GOVERNANCE-LEAF-V1", UTF-8 context_id, 32)` from the
//! epoch the Commit is sent in. The additional data binds the block to its
//! group, epoch, and committer leaf.
//!
//! This module treats the body as opaque bytes; its record codec is SCP-331.
//! It holds:
//!
//! - the layout and the crate-private codec, `encode_block` and
//!   `decode_block`, with every header-level canonical-encoding check;
//! - the block key, a [`BlockKey`], which only a secret that
//!   `MlsGroup::export_secret` returns (the sending epoch) constructs, never
//!   the staged commit's `export_secret` (the new epoch);
//! - [`seal_block`] and [`open_block`], which bind a block to a live group;
//!   every committer entry point seals through [`seal_block`];
//! - the two-phase receive, [`receive_commit`] then
//!   [`StagedGovernanceCommit::merge`] or [`StagedGovernanceCommit::discard`],
//!   which returns the decrypted body, the sending epoch, and the pre-Commit
//!   tree before anything is merged.
//!
//! The committer entry points in [`crate::group`] and [`crate::ratchet`] set the
//! block on every Commit they build and pad the Commit to a multiple of 4,096
//! bytes (`09-security-model.md` §9.10.3 "Commits").

use openmls::group::{ExportedSecret, GroupExport};
use openmls::prelude::ContentType;
use openmls::prelude::{
    LeafNodeIndex, Member, MlsGroup, ProcessedMessageContent, Proposal, ProtocolMessage,
    StagedCommit,
};
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::AeadType;
use scp_protocol::context::GOVERNANCE_LEAF_BLOCK_LEN;
use scp_protocol::context::governance::wire::GovernanceBody;
use scp_protocol::context::key_positions::{CommitContents, KEY_HISTORY_ADVANCE_PROPOSAL_TYPE};
use zeroize::Zeroizing;

use crate::InMemoryMlsProvider;
use crate::admission::{AdmittedLeaf, LifetimeCheck, MemberLeaves, admit_staged_commit};
use crate::error::{GovernanceLeafBlockError, MlsError};
use crate::group::ScpMlsGroup;

/// The block's magic, `b"SCPG"`.
pub(crate) const GOVERNANCE_LEAF_BLOCK_MAGIC: [u8; 4] = *b"SCPG";
/// The block format version this crate writes and accepts.
pub(crate) const GOVERNANCE_LEAF_BLOCK_VERSION: u8 = 1;
/// The length of the random AES-256-GCM nonce.
pub(crate) const GOVERNANCE_LEAF_NONCE_LEN: usize = 12;
/// The header before the ciphertext: magic, version, nonce, `ciphertext_len`.
pub(crate) const GOVERNANCE_LEAF_HEADER_LEN: usize = 4 + 1 + GOVERNANCE_LEAF_NONCE_LEN + 4;
/// The padded plaintext length.
pub(crate) const GOVERNANCE_LEAF_PLAINTEXT_LEN: usize = 32_768;
/// The AES-256-GCM tag length.
pub(crate) const GOVERNANCE_LEAF_TAG_LEN: usize = 16;
/// The one `ciphertext_len` a block carries: the padded plaintext plus the tag.
pub(crate) const GOVERNANCE_LEAF_CIPHERTEXT_LEN: usize =
    GOVERNANCE_LEAF_PLAINTEXT_LEN + GOVERNANCE_LEAF_TAG_LEN;
/// The largest body one block carries: the padded plaintext less `body_len`.
pub const MAX_GOVERNANCE_LEAF_BODY_LEN: usize = GOVERNANCE_LEAF_PLAINTEXT_LEN - 4;
/// The MLS exporter label of the block key (§7.3.1.1 "Encryption").
pub(crate) const GOVERNANCE_LEAF_EXPORTER_LABEL: &str = "SCP-GOVERNANCE-LEAF-V1";
/// The block key length, AES-256.
pub(crate) const GOVERNANCE_LEAF_KEY_LEN: usize = 32;
/// Every Commit's `PrivateMessage` `ciphertext` is a multiple of this
/// (`09-security-model.md` §9.10.3 "Commits", §9.18.A; ADR-066 decision 32).
pub(crate) const COMMIT_PADDING_MULTIPLE: usize = 4_096;

const _: () = assert!(GOVERNANCE_LEAF_HEADER_LEN == 21);
const _: () = assert!(GOVERNANCE_LEAF_CIPHERTEXT_LEN == 32_784);
const _: () = assert!(
    GOVERNANCE_LEAF_HEADER_LEN + GOVERNANCE_LEAF_CIPHERTEXT_LEN == GOVERNANCE_LEAF_BLOCK_LEN
);
const _: () = assert!(MAX_GOVERNANCE_LEAF_BODY_LEN == 32_764);

/// `ciphertext_len` as it is written, big-endian.
const CIPHERTEXT_LEN_FIELD: u32 = 32_784;
const _: () = assert!(CIPHERTEXT_LEN_FIELD as usize == GOVERNANCE_LEAF_CIPHERTEXT_LEN);
/// The largest `body_len` as it is written, big-endian.
const MAX_BODY_LEN_FIELD: u32 = 32_764;
const _: () = assert!(MAX_BODY_LEN_FIELD as usize == MAX_GOVERNANCE_LEAF_BODY_LEN);

/// What the block's additional data binds it to (§7.3.1.1 "Encryption"): the
/// MLS group, the sending epoch, and the committer's leaf index in the sending
/// epoch's tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockBinding<'a> {
    /// The MLS group ID.
    pub(crate) group_id: &'a [u8],
    /// The epoch the Commit is sent in.
    pub(crate) epoch: u64,
    /// The committer's leaf index in the sending epoch's tree.
    pub(crate) sender_leaf_index: u32,
}

/// The block a committer entry point puts on its Commit.
///
/// It names the context whose key encrypts it, and the body. An empty `body`
/// is the empty block (`body_len` 0), which every Commit that carries no
/// governance body sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GovernanceLeafBlockInput<'a> {
    /// The text form of the context's id; its UTF-8 bytes are the exporter
    /// context. Must not be empty.
    pub context_id: &'a str,
    /// The body bytes, at most [`MAX_GOVERNANCE_LEAF_BODY_LEN`]. The record
    /// codec that produces them is SCP-331's.
    pub body: &'a [u8],
}

impl<'a> GovernanceLeafBlockInput<'a> {
    /// The empty block (`body_len` 0) for `context_id`, which a Commit that
    /// carries no governance body sends.
    #[must_use]
    pub const fn empty(context_id: &'a str) -> Self {
        Self {
            context_id,
            body: &[],
        }
    }
}

/// The AES-256-GCM key of one epoch's blocks,
/// `MLS-Exporter("SCP-GOVERNANCE-LEAF-V1", UTF-8 context_id, 32)`
/// (§7.3.1.1 "Encryption"), held in a [`Zeroizing`] buffer.
///
/// Its one constructor takes the secret `MlsGroup::export_secret` returns,
/// which before a merge is the sending epoch's. The secret a staged commit
/// exports is the new epoch's and carries another openmls marker type, so it
/// does not compile into a block key:
///
/// ```
/// use openmls::group::{ExportedSecret, GroupExport};
/// use scp_mls::GovernanceLeafBlockError;
/// use scp_mls::governance_leaf_block::BlockKey;
///
/// fn key(secret: &ExportedSecret<GroupExport>) -> Result<BlockKey, GovernanceLeafBlockError> {
///     BlockKey::from_group_export(secret)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use openmls::group::{ExportedSecret, StagedCommitExport};
/// use scp_mls::GovernanceLeafBlockError;
/// use scp_mls::governance_leaf_block::BlockKey;
///
/// fn key(secret: &ExportedSecret<StagedCommitExport>) -> Result<BlockKey, GovernanceLeafBlockError> {
///     BlockKey::from_group_export(secret)
/// }
/// ```
pub struct BlockKey(Zeroizing<[u8; GOVERNANCE_LEAF_KEY_LEN]>);

impl BlockKey {
    /// Copies a sending-epoch export into the zeroizing key buffer.
    ///
    /// # Errors
    ///
    /// [`GovernanceLeafBlockError::KeyExport`] when the secret is not 32 bytes.
    pub fn from_group_export(
        secret: &ExportedSecret<GroupExport>,
    ) -> Result<Self, GovernanceLeafBlockError> {
        let bytes = secret.as_slice();
        let mut key = Zeroizing::new([0u8; GOVERNANCE_LEAF_KEY_LEN]);
        if bytes.len() != GOVERNANCE_LEAF_KEY_LEN {
            return Err(GovernanceLeafBlockError::KeyExport(format!(
                "exporter returned {} bytes, expected {GOVERNANCE_LEAF_KEY_LEN}",
                bytes.len()
            )));
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// The key's bytes, for the `signatures` field's AEAD, which takes the
    /// block's key (`crate::governance_signatures`).
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// A key of fixed bytes, for the known-answer tests whose key spec 25
    /// fixes in place of an exporter output.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(bytes: [u8; GOVERNANCE_LEAF_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

/// The AEAD additional data:
/// `magic ‖ version ‖ BE32(len(group_id)) ‖ group_id ‖ BE64(epoch) ‖ BE32(sender_leaf_index)`.
fn additional_data(binding: &BlockBinding<'_>) -> Result<Vec<u8>, GovernanceLeafBlockError> {
    additional_data_with_magic(GOVERNANCE_LEAF_BLOCK_MAGIC, binding)
}

/// [`additional_data`] with `magic` in place of `b"SCPG"`: the `signatures`
/// field beside the block takes `b"SCPV"`, so neither ciphertext opens as the
/// other (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures
/// beside the block").
pub(crate) fn additional_data_with_magic(
    magic: [u8; 4],
    binding: &BlockBinding<'_>,
) -> Result<Vec<u8>, GovernanceLeafBlockError> {
    let group_id_len = u32::try_from(binding.group_id.len()).map_err(|_| {
        GovernanceLeafBlockError::GroupIdTooLong {
            len: binding.group_id.len(),
        }
    })?;
    let mut aad = Vec::with_capacity(4 + 1 + 4 + binding.group_id.len() + 8 + 4);
    aad.extend_from_slice(&magic);
    aad.push(GOVERNANCE_LEAF_BLOCK_VERSION);
    aad.extend_from_slice(&group_id_len.to_be_bytes());
    aad.extend_from_slice(binding.group_id);
    aad.extend_from_slice(&binding.epoch.to_be_bytes());
    aad.extend_from_slice(&binding.sender_leaf_index.to_be_bytes());
    Ok(aad)
}

/// Encodes and encrypts one block with an explicit key and nonce.
///
/// The padded plaintext is `BE32(body_len) ‖ body ‖ zeros` to 32,768 bytes; an
/// empty `body` gives the empty block.
///
/// # Errors
///
/// [`GovernanceLeafBlockError::BodyTooLarge`] for a body above
/// [`MAX_GOVERNANCE_LEAF_BODY_LEN`], [`GovernanceLeafBlockError::GroupIdTooLong`],
/// or [`GovernanceLeafBlockError::Aead`] when the AEAD fails or returns a
/// ciphertext of another length.
pub(crate) fn encode_block(
    crypto: &impl OpenMlsCrypto,
    key: &BlockKey,
    nonce: &[u8; GOVERNANCE_LEAF_NONCE_LEN],
    binding: &BlockBinding<'_>,
    body: &[u8],
) -> Result<Vec<u8>, GovernanceLeafBlockError> {
    let body_len = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= MAX_BODY_LEN_FIELD)
        .ok_or(GovernanceLeafBlockError::BodyTooLarge { len: body.len() })?;
    let mut plaintext = Zeroizing::new(vec![0u8; GOVERNANCE_LEAF_PLAINTEXT_LEN]);
    plaintext[..4].copy_from_slice(&body_len.to_be_bytes());
    plaintext[4..4 + body.len()].copy_from_slice(body);

    let aad = additional_data(binding)?;
    let ciphertext = crypto
        .aead_encrypt(
            AeadType::Aes256Gcm,
            key.0.as_slice(),
            &plaintext,
            nonce,
            &aad,
        )
        .map_err(|e| GovernanceLeafBlockError::Aead(format!("AES-256-GCM seal: {e:?}")))?;
    if ciphertext.len() != GOVERNANCE_LEAF_CIPHERTEXT_LEN {
        return Err(GovernanceLeafBlockError::Aead(format!(
            "AES-256-GCM seal returned {} bytes, expected {GOVERNANCE_LEAF_CIPHERTEXT_LEN}",
            ciphertext.len()
        )));
    }

    let mut block = Vec::with_capacity(GOVERNANCE_LEAF_BLOCK_LEN);
    block.extend_from_slice(&GOVERNANCE_LEAF_BLOCK_MAGIC);
    block.push(GOVERNANCE_LEAF_BLOCK_VERSION);
    block.extend_from_slice(nonce);
    block.extend_from_slice(&CIPHERTEXT_LEN_FIELD.to_be_bytes());
    block.extend_from_slice(&ciphertext);
    Ok(block)
}

/// Checks one block's canonical encoding, decrypts it, and returns its body.
///
/// The checks, each failing closed with its own error, run in this order:
/// length at least the header, magic, version, `ciphertext_len` equal to
/// 32,784, total length equal to 21 + `ciphertext_len`, the AEAD tag,
/// `body_len` at most 32,764, and every padding byte zero (§7.3.1.1
/// "Canonical encoding"). The empty block returns an empty body.
///
/// # Errors
///
/// The [`GovernanceLeafBlockError`] variant of the first check that fails;
/// [`GovernanceLeafBlockError::Aead`] when the AEAD returns a plaintext other
/// than 32,768 bytes.
pub(crate) fn decode_block(
    crypto: &impl OpenMlsCrypto,
    key: &BlockKey,
    binding: &BlockBinding<'_>,
    block: &[u8],
) -> Result<Zeroizing<Vec<u8>>, GovernanceLeafBlockError> {
    let (header, ciphertext) = block
        .split_first_chunk::<GOVERNANCE_LEAF_HEADER_LEN>()
        .ok_or(GovernanceLeafBlockError::WrongLength { len: block.len() })?;
    let [m0, m1, m2, m3, version, nonce @ .., l0, l1, l2, l3] = *header;
    if [m0, m1, m2, m3] != GOVERNANCE_LEAF_BLOCK_MAGIC {
        return Err(GovernanceLeafBlockError::WrongMagic);
    }
    if version != GOVERNANCE_LEAF_BLOCK_VERSION {
        return Err(GovernanceLeafBlockError::UnknownVersion(version));
    }
    let ciphertext_len = u32::from_be_bytes([l0, l1, l2, l3]);
    if ciphertext_len != CIPHERTEXT_LEN_FIELD {
        return Err(GovernanceLeafBlockError::WrongCiphertextLen(ciphertext_len));
    }
    if ciphertext.len() != GOVERNANCE_LEAF_CIPHERTEXT_LEN {
        return Err(GovernanceLeafBlockError::WrongLength { len: block.len() });
    }

    let aad = additional_data(binding)?;
    let plaintext = Zeroizing::new(
        crypto
            .aead_decrypt(
                AeadType::Aes256Gcm,
                key.0.as_slice(),
                ciphertext,
                &nonce,
                &aad,
            )
            .map_err(|_| GovernanceLeafBlockError::TagMismatch)?,
    );
    let padded: &[u8; GOVERNANCE_LEAF_PLAINTEXT_LEN] =
        plaintext.as_slice().try_into().map_err(|_| {
            GovernanceLeafBlockError::Aead(format!(
                "AES-256-GCM open returned {} bytes, expected {GOVERNANCE_LEAF_PLAINTEXT_LEN}",
                plaintext.len()
            ))
        })?;
    let [b0, b1, b2, b3, rest @ ..] = padded;
    let body_len = u32::from_be_bytes([*b0, *b1, *b2, *b3]);
    let body_end = usize::try_from(body_len)
        .ok()
        .filter(|_| body_len <= MAX_BODY_LEN_FIELD)
        .ok_or(GovernanceLeafBlockError::BodyLenTooLarge(body_len))?;
    let (body, padding) = rest.split_at(body_end);
    if padding.iter().any(|b| *b != 0) {
        return Err(GovernanceLeafBlockError::NonZeroPadding);
    }
    Ok(Zeroizing::new(body.to_vec()))
}

/// Exports the block key of `group`'s current epoch for `context_id`.
///
/// The key comes from `MlsGroup::export_secret`, the epoch the group is in,
/// which before a merge is the sending epoch.
///
/// # Errors
///
/// [`GovernanceLeafBlockError::EmptyContextId`] or
/// [`GovernanceLeafBlockError::KeyExport`].
pub(crate) fn export_block_key(
    group: &MlsGroup,
    provider: &InMemoryMlsProvider,
    context_id: &str,
) -> Result<BlockKey, GovernanceLeafBlockError> {
    if context_id.is_empty() {
        return Err(GovernanceLeafBlockError::EmptyContextId);
    }
    let secret = group
        .export_secret(
            provider.crypto(),
            GOVERNANCE_LEAF_EXPORTER_LABEL,
            context_id.as_bytes(),
            GOVERNANCE_LEAF_KEY_LEN,
        )
        .map_err(|e| GovernanceLeafBlockError::KeyExport(e.to_string()))?;
    BlockKey::from_group_export(&secret)
}

/// Seals `input` as the block the local member puts on its next Commit.
///
/// The block is bound to the group, its current (sending) epoch, and the
/// member's own leaf, under a fresh CSPRNG nonce
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1). The block key is
/// exported and dropped inside this call, before any Commit exists. Every
/// committer entry point in [`crate::group`] and [`crate::ratchet`] seals
/// through this function.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`], or [`MlsError::GovernanceLeafBlock`] with
/// the [`GovernanceLeafBlockError`] that stopped it.
pub fn seal_block(
    group: &ScpMlsGroup,
    input: &GovernanceLeafBlockInput<'_>,
) -> Result<Vec<u8>, MlsError> {
    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let key = export_block_key(g, &group.provider, input.context_id)?;
    let nonce: [u8; GOVERNANCE_LEAF_NONCE_LEN] = group
        .provider
        .rand()
        .random_array()
        .map_err(|e| GovernanceLeafBlockError::Random(e.to_string()))?;
    let binding = BlockBinding {
        group_id: g.group_id().as_slice(),
        epoch: g.epoch().as_u64(),
        sender_leaf_index: g.own_leaf_index().u32(),
    };
    Ok(encode_block(
        group.provider.crypto(),
        &key,
        &nonce,
        &binding,
        input.body,
    )?)
}

/// Opens a block sent in `group`'s current epoch by the member at
/// `sender_leaf_index`, returning its body. [`receive_commit`] opens every
/// received Commit's block through this function.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`], or [`MlsError::GovernanceLeafBlock`] with
/// the check that failed.
pub fn open_block(
    group: &ScpMlsGroup,
    context_id: &str,
    sender_leaf_index: u32,
    block: &[u8],
) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let key = export_block_key(g, &group.provider, context_id)?;
    let binding = BlockBinding {
        group_id: g.group_id().as_slice(),
        epoch: g.epoch().as_u64(),
        sender_leaf_index,
    };
    Ok(decode_block(
        group.provider.crypto(),
        &key,
        &binding,
        block,
    )?)
}

/// A received Commit whose block decrypted, held before merge.
///
/// [`receive_commit`] returns it. The group is still in the sending epoch:
/// the caller authorizes the body against the pre-Commit state, then calls
/// [`Self::merge`] or [`Self::discard`]. Dropping it discards it.
///
/// It names the committer by its leaf index only. The committer's identifier
/// is the one the `KeyPackage` attestation (`0xFF03`) binds on that leaf in
/// [`Self::pre_commit_tree`], never the identity the leaf's MLS credential
/// asserts (§7.3.1.1 "Authentication").
pub struct StagedGovernanceCommit {
    staged: Box<StagedCommit>,
    group_id: Vec<u8>,
    sending_epoch: u64,
    sender_leaf_index: LeafNodeIndex,
    pre_commit_tree: Vec<Member>,
    body: Zeroizing<Vec<u8>>,
    added: Vec<AdmittedLeaf>,
    members: MemberLeaves,
}

impl std::fmt::Debug for StagedGovernanceCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The body is confidential (spec 09 §9.10.1); only its length shows.
        f.debug_struct("StagedGovernanceCommit")
            .field("sending_epoch", &self.sending_epoch)
            .field("sender_leaf_index", &self.sender_leaf_index)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl StagedGovernanceCommit {
    /// The epoch the Commit was sent in, which the group is still in.
    #[must_use]
    pub const fn sending_epoch(&self) -> u64 {
        self.sending_epoch
    }

    /// The committer's leaf index in the sending epoch's tree.
    #[must_use]
    pub const fn sender_leaf_index(&self) -> LeafNodeIndex {
        self.sender_leaf_index
    }

    /// The sending epoch's tree, read before the merge: the committer's leaf
    /// is its leaf before the Commit.
    #[must_use]
    pub fn pre_commit_tree(&self) -> &[Member] {
        &self.pre_commit_tree
    }

    /// The decrypted block body; empty for the empty block.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The Add leaves the Commit admits, in proposal order.
    #[must_use]
    pub fn added(&self) -> &[AdmittedLeaf] {
        &self.added
    }

    /// The tree's leaves after the Commit, computed before the merge.
    #[must_use]
    pub const fn members(&self) -> &MemberLeaves {
        &self.members
    }

    /// The payload of every `KeyHistoryAdvance` proposal the Commit carries
    /// (custom proposal type `0xF000`), in the Commit's proposal order: the
    /// advances `KeyPositionCommit` reads (`09-security-model.md` §9.7.1).
    #[must_use]
    pub fn key_history_advances(&self) -> Vec<&[u8]> {
        self.staged
            .queued_proposals()
            .filter_map(|queued| match queued.proposal() {
                Proposal::Custom(custom)
                    if custom.proposal_type() == KEY_HISTORY_ADVANCE_PROPOSAL_TYPE =>
                {
                    Some(custom.payload())
                }
                _ => None,
            })
            .collect()
    }

    /// What the key-position Commit class check reads besides the advances
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6): `body`,
    /// the caller's decoding of [`Self::body`] (`None` for the empty block),
    /// and the number of Add, Remove and `GroupContextExtensions` proposals
    /// the Commit carries.
    #[must_use]
    pub fn commit_contents<'a>(&self, body: Option<&'a GovernanceBody>) -> CommitContents<'a> {
        let mut contents = CommitContents {
            body,
            adds: 0,
            removes: 0,
            group_context_extensions: 0,
        };
        for queued in self.staged.queued_proposals() {
            match queued.proposal() {
                Proposal::Add(_) => contents.adds += 1,
                Proposal::Remove(_) => contents.removes += 1,
                Proposal::GroupContextExtensions(_) => contents.group_context_extensions += 1,
                // Step 1.6 counts only these three types; an advance is read
                // by `key_history_advances`.
                _ => {}
            }
        }
        contents
    }

    /// Merges the Commit, advancing `group` to the next epoch, and returns the
    /// tree's leaves after it.
    ///
    /// # Errors
    ///
    /// [`MlsError::GroupDestroyed`]; [`MlsError::StagedCommitMismatch`] when
    /// `group` is not the group, or not in the epoch, the Commit was staged
    /// for (another Commit merged first);
    /// [`MlsError::InvalidSigner`] with
    /// [`crate::error::SignerDefect::LeafKeyMismatch`], before the merge, when
    /// the Commit carries an own Update proposal whose key the group holds no
    /// key pair for; or [`MlsError::CommitProcessingFailed`] when openmls
    /// cannot merge.
    pub fn merge(self, group: &mut ScpMlsGroup) -> Result<MemberLeaves, MlsError> {
        let g = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
        let group_epoch = g.epoch().as_u64();
        if g.group_id().as_slice() != self.group_id.as_slice() || group_epoch != self.sending_epoch
        {
            return Err(MlsError::StagedCommitMismatch {
                staged_epoch: self.sending_epoch,
                group_epoch,
            });
        }
        // The one merge that selects the group's signer (§9.7.1 check 4a): a
        // Commit carrying this member's own Update leaves the group signing
        // with that Update's key.
        crate::leaf_signer::merge_staged(group, *self.staged)?;
        Ok(self.members)
    }

    /// Drops the Commit unmerged. The group stays in the sending epoch and
    /// processes the next valid Commit of that epoch.
    pub fn discard(self) {
        drop(self);
    }
}

/// Phase one of receiving a Commit: verify and decrypt the frame, admit the
/// Commit's leaves, and decrypt its governance leaf block, without merging.
///
/// The frame must be a Commit; another content type is refused before openmls
/// processes it, so no message key is consumed. openmls verifies the frame's
/// signature and AEAD, which cover `authenticated_data`. The block is the
/// whole of `authenticated_data`, the placement of a Commit whose committer
/// is the context leaf (§7.3.1.1 "Wire placement"). The block key is
/// exported from the group, which is still in the sending epoch, so the key
/// is the sending epoch's. The pre-Commit tree is read before anything merges.
///
/// # Errors
///
/// - [`MlsError::GroupDestroyed`];
/// - [`MlsError::DeserializationFailed`] or [`MlsError::DecryptionFailed`]
///   when the frame does not parse or verify;
/// - [`MlsError::NotACommit`] for any other content type;
/// - [`MlsError::CannotDecryptOwnMessage`] for an echo of this member's own
///   Commit;
/// - any admission error of [`crate::admission`];
/// - [`MlsError::GovernanceLeafBlock`] when the block fails a canonical check
///   or does not decrypt.
///
/// Every error drops the staged Commit unmerged and returns no body bytes.
pub fn receive_commit(
    group: &mut ScpMlsGroup,
    context_id: &str,
    frame: &[u8],
) -> Result<StagedGovernanceCommit, MlsError> {
    if context_id.is_empty() {
        return Err(GovernanceLeafBlockError::EmptyContextId.into());
    }
    let message_in = crate::wire::parse_mls_message_in(frame)?;
    let protocol_message: ProtocolMessage = message_in
        .try_into_protocol_message()
        .map_err(|e| MlsError::DecryptionFailed(format!("extracting protocol message: {e}")))?;
    if protocol_message.content_type() != ContentType::Commit {
        return Err(MlsError::NotACommit);
    }

    let g = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    let processed = crate::encrypt::process_inbound(g, &group.provider, protocol_message)?;
    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
    // The check runs for its membership and signature-key refusals; the
    // credential's DID it returns never names the committer (§7.3.1.1
    // "Authentication").
    let (sender_leaf_index, _credential_did) =
        crate::encrypt::sender_member(g, &group.provider, &processed)?;
    let sending_epoch = processed.epoch().as_u64();
    let aad = processed.aad().to_vec();

    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        return Err(MlsError::NotACommit);
    };

    let admission = admit_staged_commit(g, &staged, sender_leaf_index, LifetimeCheck::Receiver)?;
    let body = open_block(group, context_id, sender_leaf_index.u32(), &aad)?;

    Ok(StagedGovernanceCommit {
        staged,
        group_id: g.group_id().as_slice().to_vec(),
        sending_epoch,
        sender_leaf_index,
        pre_commit_tree: g.members().collect(),
        body,
        added: admission.added,
        members: admission.members,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use crate::leaf_key::LeafSigner;
    use crate::test_wrapping::wrapping_key_for as uncompressed_point_for;
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{KeyPackage, LeafNodeIndex, LeafNodeParameters, MlsGroupJoinConfig};
    use scp_clock::SystemClock;

    use super::*;
    use crate::credential::ScpCredential;
    use crate::encrypt::{decrypt, encrypt, serialize_ciphertext};
    use crate::group::{
        add_member, build_own_commit, create_group, generate_key_package, join_group,
        remove_member, scp_join_config, set_padding,
    };
    use crate::ratchet::{propose_update, propose_update_with_wrapping_key};

    const CTX: &str = "ctx-4f1c0e9a5b7d3e2f";

    fn cred(name: &str) -> ScpCredential {
        ScpCredential::new(
            format!("did:dht:z6Mk{name}"),
            None,
            scp_did::SigningKeyId::Active,
        )
        .unwrap()
    }

    fn wrapping_key(name: &str) -> scp_crypto::mlkem1024p384::MlKem1024P384PublicKey {
        uncompressed_point_for(&cred(name).did)
    }

    const fn empty() -> GovernanceLeafBlockInput<'static> {
        GovernanceLeafBlockInput::empty(CTX)
    }

    const fn with_body(body: &[u8]) -> GovernanceLeafBlockInput<'_> {
        GovernanceLeafBlockInput {
            context_id: CTX,
            body,
        }
    }

    /// A body of `len` bytes, none of them zero.
    fn body(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i % 251).unwrap() + 1)
            .collect()
    }

    fn kp(name: &str) -> (KeyPackage, LeafSigner, InMemoryMlsProvider) {
        let (bundle, signer, provider) =
            generate_key_package(&cred(name), &wrapping_key(name), &SystemClock).unwrap();
        (bundle.key_package().clone(), signer, provider)
    }

    /// Alice created the group and added Bob, then Carol; Bob processed the
    /// add of Carol through the two-phase receive. All three sit at epoch 2.
    struct Fixture {
        alice: ScpMlsGroup,
        bob: ScpMlsGroup,
        carol: ScpMlsGroup,
    }

    fn fixture() -> Fixture {
        let mut alice = create_group(&cred("alice"), &wrapping_key("alice"), &SystemClock).unwrap();
        let (bob_kp, bob_signer, bob_provider) = kp("bob");
        let add_bob = add_member(&mut alice, bob_kp.into(), &empty(), &SystemClock).unwrap();
        let mut bob = join_group(&add_bob.welcome, bob_provider, bob_signer, &SystemClock).unwrap();
        let (carol_kp, carol_signer, carol_provider) = kp("carol");
        let add_carol = add_member(&mut alice, carol_kp.into(), &empty(), &SystemClock).unwrap();
        let carol = join_group(
            &add_carol.welcome,
            carol_provider,
            carol_signer,
            &SystemClock,
        )
        .unwrap();
        receive_commit(&mut bob, CTX, &add_carol.commit_bytes)
            .unwrap()
            .merge(&mut bob)
            .unwrap();
        for g in [&alice, &bob, &carol] {
            assert_eq!(g.epoch().unwrap(), 2);
        }
        Fixture { alice, bob, carol }
    }

    fn inner(group: &ScpMlsGroup) -> &MlsGroup {
        group.group.as_ref().unwrap()
    }

    fn own_index(group: &ScpMlsGroup) -> u32 {
        inner(group).own_leaf_index().u32()
    }

    fn config(group: &ScpMlsGroup) -> MlsGroupJoinConfig {
        inner(group).configuration().clone()
    }

    // TLS reading of an MLSMessage carrying a PrivateMessage (RFC 9420 §6.3).

    fn varint(bytes: &[u8], at: &mut usize) -> usize {
        let first = bytes[*at];
        let width = 1usize << (first >> 6);
        assert!(width <= 4, "varint prefix 11 is invalid");
        let mut value = usize::from(first & 0x3f);
        for k in 1..width {
            value = (value << 8) | usize::from(bytes[*at + k]);
        }
        *at += width;
        value
    }

    fn opaque<'a>(bytes: &'a [u8], at: &mut usize) -> &'a [u8] {
        let len = varint(bytes, at);
        let out = &bytes[*at..*at + len];
        *at += len;
        out
    }

    const fn varint_len(len: usize) -> usize {
        if len < 1 << 6 {
            1
        } else if len < 1 << 14 {
            2
        } else {
            4
        }
    }

    struct PrivateFrame {
        epoch: u64,
        content_type: u8,
        authenticated_data: Vec<u8>,
        ciphertext_len: usize,
    }

    fn parse_private(bytes: &[u8]) -> PrivateFrame {
        assert_eq!(bytes[..2], [0, 1], "mls10");
        assert_eq!(bytes[2..4], [0, 2], "mls_private_message");
        let mut at = 4;
        let _group_id = opaque(bytes, &mut at);
        let epoch = u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
        at += 8;
        let content_type = bytes[at];
        at += 1;
        let authenticated_data = opaque(bytes, &mut at).to_vec();
        let _encrypted_sender_data = opaque(bytes, &mut at);
        let ciphertext_len = opaque(bytes, &mut at).len();
        assert_eq!(at, bytes.len(), "trailing bytes after the PrivateMessage");
        PrivateFrame {
            epoch,
            content_type,
            authenticated_data,
            ciphertext_len,
        }
    }

    /// Asserts a Commit frame's `ciphertext` is a non-zero multiple of 4,096
    /// and its `authenticated_data` is one block.
    fn assert_padded_commit(commit: &[u8]) {
        let frame = parse_private(commit);
        assert_eq!(frame.content_type, 3, "commit");
        assert_eq!(frame.authenticated_data.len(), GOVERNANCE_LEAF_BLOCK_LEN);
        assert!(frame.ciphertext_len > 0);
        assert_eq!(
            frame.ciphertext_len % COMMIT_PADDING_MULTIPLE,
            0,
            "commit ciphertext {} is not a multiple of {COMMIT_PADDING_MULTIPLE}",
            frame.ciphertext_len
        );
    }

    /// Sends a 100-byte application message from `group` and asserts it
    /// carries no MLS padding: its `ciphertext` is the 16-byte tag plus the
    /// unpadded `PrivateMessageContent`, `application_data<V>` then
    /// `signature<V>`. A 0xFE14 composite signature is the 4,627-byte
    /// ML-DSA-87 part and a low-`s` P-384 DER of 8 to 103 bytes (spec 09
    /// §9.5), so `signature<V>` with its varint prefix is bounded, 4,637 to
    /// 4,732 bytes, rather than known.
    fn assert_unpadded_application(group: &mut ScpMlsGroup) {
        const APP: usize = 100;
        let message = encrypt(group, &[7u8; APP]).unwrap();
        let frame = parse_private(&serialize_ciphertext(&message).unwrap());
        assert_eq!(frame.content_type, 1, "application");
        let signature = frame
            .ciphertext_len
            .checked_sub(GOVERNANCE_LEAF_TAG_LEN + varint_len(APP) + APP)
            .expect("ciphertext shorter than its content");
        let shortest = scp_crypto::composite::MLDSA87_SIGNATURE_LEN + 8;
        let longest = scp_crypto::composite::MAX_SIGNATURE_LEN;
        let bounds = (varint_len(shortest) + shortest)..=(varint_len(longest) + longest);
        assert!(
            bounds.contains(&signature),
            "application ciphertext {} leaves {signature} bytes for signature<V>: padded",
            frame.ciphertext_len
        );
    }

    fn fixed_binding() -> BlockBinding<'static> {
        BlockBinding {
            group_id: b"group-g",
            epoch: 7,
            sender_leaf_index: 3,
        }
    }

    const KEY: [u8; 32] = [0x11; 32];
    const NONCE: [u8; 12] = [0x22; 12];

    fn key() -> BlockKey {
        BlockKey::from_bytes_for_test(KEY)
    }

    fn encode(body: &[u8]) -> Vec<u8> {
        let provider = InMemoryMlsProvider::default();
        encode_block(provider.crypto(), &key(), &NONCE, &fixed_binding(), body).unwrap()
    }

    fn decode_with(
        binding: &BlockBinding<'_>,
        block: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, GovernanceLeafBlockError> {
        let provider = InMemoryMlsProvider::default();
        decode_block(provider.crypto(), &key(), binding, block)
    }

    fn decode(block: &[u8]) -> Result<Zeroizing<Vec<u8>>, GovernanceLeafBlockError> {
        decode_with(&fixed_binding(), block)
    }

    // One size for every block.

    #[test]
    fn every_block_is_32805_bytes_with_ciphertext_len_32784() {
        for len in [0, 1, MAX_GOVERNANCE_LEAF_BODY_LEN] {
            let b = body(len);
            let block = encode(&b);
            assert_eq!(block.len(), 32_805, "body of {len}");
            assert_eq!(&block[..4], b"SCPG");
            assert_eq!(block[4], 1);
            assert_eq!(block[5..17], NONCE);
            assert_eq!(block[17..21], 32_784u32.to_be_bytes());
            assert_eq!(decode(&block).unwrap().as_slice(), b.as_slice());
        }
    }

    #[test]
    fn a_body_of_32765_bytes_is_refused_and_builds_no_commit() {
        let oversize = body(MAX_GOVERNANCE_LEAF_BODY_LEN + 1);
        let provider = InMemoryMlsProvider::default();
        assert_eq!(
            encode_block(
                provider.crypto(),
                &key(),
                &NONCE,
                &fixed_binding(),
                &oversize
            ),
            Err(GovernanceLeafBlockError::BodyTooLarge { len: 32_765 })
        );

        let mut f = fixture();
        let before = config(&f.alice);
        let Err(err) = propose_update(&mut f.alice, &with_body(&oversize), &SystemClock) else {
            panic!("a 32,765-byte body built a Commit");
        };
        assert!(
            matches!(
                err,
                MlsError::GovernanceLeafBlock(GovernanceLeafBlockError::BodyTooLarge {
                    len: 32_765
                })
            ),
            "{err:?}"
        );
        assert_eq!(f.alice.epoch().unwrap(), 2);
        assert!(inner(&f.alice).pending_commit().is_none());
        assert_eq!(config(&f.alice), before);
    }

    // Commit padding; application messages unpadded.

    #[test]
    fn an_empty_block_key_update_commit_is_padded_and_application_messages_are_not() {
        let mut f = fixture();
        assert_unpadded_application(&mut f.alice);
        let update = propose_update(&mut f.alice, &empty(), &SystemClock).unwrap();
        assert_padded_commit(&update.commit_bytes);
        assert_unpadded_application(&mut f.alice);
    }

    #[test]
    fn a_leaf_bearing_commit_is_padded_and_application_messages_are_not() {
        let mut f = fixture();
        assert_unpadded_application(&mut f.alice);
        let b = body(15_616);
        let update = propose_update_with_wrapping_key(
            &mut f.alice,
            &wrapping_key("alice"),
            &with_body(&b),
            &SystemClock,
        )
        .unwrap();
        assert_padded_commit(&update.commit_bytes);
        assert_unpadded_application(&mut f.alice);
    }

    #[test]
    fn an_add_member_commit_is_padded_and_application_messages_are_not() {
        let mut f = fixture();
        assert_unpadded_application(&mut f.alice);
        let (dave_kp, _, _) = kp("dave");
        let add = add_member(&mut f.alice, dave_kp.into(), &empty(), &SystemClock).unwrap();
        assert_padded_commit(&add.commit_bytes);
        assert_unpadded_application(&mut f.alice);
    }

    #[test]
    fn a_group_loaded_with_padding_4096_persisted_sends_unpadded_application_messages() {
        let mut alice = fixture().alice;
        {
            let g = alice.group.as_mut().unwrap();
            set_padding(g, &alice.provider, COMMIT_PADDING_MULTIPLE).unwrap();
        }
        assert_eq!(config(&alice).padding_size(), COMMIT_PADDING_MULTIPLE);
        let blob = alice.serialize_state().unwrap();
        let mut loaded = ScpMlsGroup::deserialize_state(&blob).unwrap();
        assert_unpadded_application(&mut loaded);
    }

    // Commit padding changes no other setting.

    #[test]
    fn the_configuration_after_an_empty_block_commit_equals_the_one_before() {
        let mut f = fixture();
        let before = config(&f.alice);
        assert_eq!(before, scp_join_config(0));
        propose_update(&mut f.alice, &empty(), &SystemClock).unwrap();
        assert_eq!(config(&f.alice), before);
    }

    #[test]
    fn the_configuration_after_a_leaf_bearing_commit_equals_the_one_before() {
        let mut f = fixture();
        let before = config(&f.alice);
        let b = body(4_000);
        let carol = LeafNodeIndex::new(own_index(&f.carol));
        remove_member(&mut f.alice, carol, &with_body(&b), &SystemClock).unwrap();
        assert_eq!(config(&f.alice), before);
    }

    #[test]
    fn the_configuration_after_a_load_equals_the_one_before() {
        let mut bob = fixture().bob;
        let before = config(&bob);
        assert_eq!(before, scp_join_config(0));
        {
            let g = bob.group.as_mut().unwrap();
            set_padding(g, &bob.provider, COMMIT_PADDING_MULTIPLE).unwrap();
        }
        let state = bob.serialize_state().unwrap();
        let loaded = ScpMlsGroup::deserialize_state(&state).unwrap();
        assert_eq!(config(&loaded), before);
    }

    /// openmls clears the AAD only when a build succeeds, so
    /// `build_own_commit` clears it on a failed build: the next message the
    /// group sends carries no block and no padding.
    #[test]
    fn a_failed_commit_build_leaves_no_block_on_the_next_message() {
        let mut f = fixture();
        let before = config(&f.alice);
        let block = seal_block(&f.alice, &empty()).unwrap();
        let outcome: Result<(), MlsError> = build_own_commit(&mut f.alice, block, |_, _, _| {
            Err(MlsError::UpdateFailed("forced".to_string()))
        });
        assert!(
            matches!(outcome, Err(MlsError::UpdateFailed(_))),
            "{outcome:?}"
        );
        assert_eq!(config(&f.alice), before);
        let message = serialize_ciphertext(&encrypt(&mut f.alice, b"after").unwrap()).unwrap();
        assert_eq!(parse_private(&message).authenticated_data, [] as [u8; 0]);
        assert_unpadded_application(&mut f.alice);
    }

    /// `set_padding` replaces the whole configuration, so it refuses a group
    /// whose configuration is not SCP's; the Commit is not built and the
    /// configuration is unchanged.
    #[test]
    fn a_group_whose_configuration_is_not_scps_builds_no_commit() {
        let mut f = fixture();
        let other = MlsGroupJoinConfig::builder()
            .max_past_epochs(5)
            .use_ratchet_tree_extension(true)
            .build();
        f.alice
            .group
            .as_mut()
            .unwrap()
            .set_configuration(f.alice.provider.storage(), &other)
            .unwrap();
        let Err(err) = propose_update(&mut f.alice, &empty(), &SystemClock) else {
            panic!("a group with another configuration built a Commit");
        };
        assert!(
            matches!(err, MlsError::UnexpectedGroupConfiguration),
            "{err:?}"
        );
        assert_eq!(f.alice.epoch().unwrap(), 2);
        assert!(inner(&f.alice).pending_commit().is_none());
        assert_eq!(config(&f.alice), other);
    }

    // Canonical-encoding checks.

    /// A block around an arbitrary 32,768-byte plaintext, sealed under the
    /// fixed key, so the checks after the tag can be reached.
    fn block_around(plaintext: &[u8]) -> Vec<u8> {
        assert_eq!(plaintext.len(), GOVERNANCE_LEAF_PLAINTEXT_LEN);
        let aad = additional_data(&fixed_binding()).unwrap();
        let provider = InMemoryMlsProvider::default();
        let ciphertext = provider
            .crypto()
            .aead_encrypt(AeadType::Aes256Gcm, &KEY, plaintext, &NONCE, &aad)
            .unwrap();
        let mut block = Vec::new();
        block.extend_from_slice(b"SCPG");
        block.push(1);
        block.extend_from_slice(&NONCE);
        block.extend_from_slice(&32_784u32.to_be_bytes());
        block.extend_from_slice(&ciphertext);
        block
    }

    #[test]
    fn decode_refuses_wrong_magic() {
        let mut block = encode(&body(10));
        block[0] = b'X';
        assert_eq!(decode(&block), Err(GovernanceLeafBlockError::WrongMagic));
    }

    #[test]
    fn decode_refuses_an_unknown_version() {
        let mut block = encode(&body(10));
        block[4] = 2;
        assert_eq!(
            decode(&block),
            Err(GovernanceLeafBlockError::UnknownVersion(2))
        );
    }

    #[test]
    fn decode_refuses_a_ciphertext_len_other_than_32784() {
        let mut block = encode(&body(10));
        block[17..21].copy_from_slice(&32_783u32.to_be_bytes());
        assert_eq!(
            decode(&block),
            Err(GovernanceLeafBlockError::WrongCiphertextLen(32_783))
        );
    }

    #[test]
    fn decode_refuses_a_length_other_than_21_plus_ciphertext_len() {
        let block = encode(&body(10));
        let mut long = block.clone();
        long.push(0);
        assert_eq!(
            decode(&long),
            Err(GovernanceLeafBlockError::WrongLength { len: 32_806 })
        );
        assert_eq!(
            decode(&block[..block.len() - 1]),
            Err(GovernanceLeafBlockError::WrongLength { len: 32_804 })
        );
        assert_eq!(
            decode(&block[..20]),
            Err(GovernanceLeafBlockError::WrongLength { len: 20 })
        );
    }

    #[test]
    fn decode_refuses_a_tag_that_does_not_verify() {
        let mut block = encode(&body(10));
        let last = block.len() - 1;
        block[last] ^= 1;
        assert_eq!(decode(&block), Err(GovernanceLeafBlockError::TagMismatch));
    }

    #[test]
    fn decode_refuses_a_non_zero_padding_byte() {
        let mut plaintext = vec![0u8; GOVERNANCE_LEAF_PLAINTEXT_LEN];
        plaintext[..4].copy_from_slice(&3u32.to_be_bytes());
        plaintext[4..7].copy_from_slice(b"abc");
        assert_eq!(
            decode(&block_around(&plaintext)).unwrap().as_slice(),
            b"abc"
        );
        plaintext[GOVERNANCE_LEAF_PLAINTEXT_LEN - 1] = 1;
        assert_eq!(
            decode(&block_around(&plaintext)),
            Err(GovernanceLeafBlockError::NonZeroPadding)
        );
    }

    #[test]
    fn decode_refuses_a_body_len_above_32764() {
        let mut plaintext = vec![0u8; GOVERNANCE_LEAF_PLAINTEXT_LEN];
        plaintext[..4].copy_from_slice(&32_764u32.to_be_bytes());
        assert_eq!(decode(&block_around(&plaintext)).unwrap().len(), 32_764);
        plaintext[..4].copy_from_slice(&32_765u32.to_be_bytes());
        assert_eq!(
            decode(&block_around(&plaintext)),
            Err(GovernanceLeafBlockError::BodyLenTooLarge(32_765))
        );
    }

    #[test]
    fn the_empty_block_decodes_to_an_empty_body() {
        assert!(decode(&encode(&[])).unwrap().is_empty());
    }

    // Spec 25 Vector 112: a known-answer block.

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        <sha2::Sha256 as sha2::Digest>::digest(bytes).into()
    }

    /// `25-test-vectors.md` Vector 112 fixes the block of a `ContextExpired`
    /// Commit sent in epoch 1 from leaf 0: the key is
    /// SHA-256(`SCP test vector governance leaf key`) in place of the
    /// exporter output, the nonce the first 12 bytes of SHA-256(`SCP test
    /// vector governance leaf nonce`), and the 238-byte body is
    /// `[nil, [], [leaf], []]` (§7.3.1.1 "Body") around the vector's 231-byte
    /// leaf. The group id, the additional data, and the block's SHA-256 are
    /// the vector's literals, so a change to the layout, the AAD's field
    /// order, widths, or byte order, or the AEAD turns this test red.
    #[test]
    fn the_block_of_vector_112_matches_spec_25() {
        let key_bytes = sha256(b"SCP test vector governance leaf key");
        let nonce: [u8; 12] = sha256(b"SCP test vector governance leaf nonce")[..12]
            .try_into()
            .unwrap();
        let group_id =
            hex::decode("de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd1")
                .unwrap();
        let leaf = hex::decode(concat!(
                "99ae436f6e7465787445787069726564d9446374782d623333323732663964373432666466303933323239376361613264393133323961383161393934653036",
                "30623361646432386231663336373733343032626138ce6553ff100491c40691ce6553ff10dc0020ccb1ccd42accd0cce8ccf3ccd91116cc98ccfaccfccca0cc",
                "fb55cccfccb0cc9240cc8151ccffcc8accedccc50fcc8eccaa37ccec2071c4200000000000000000000000000000000000000000000000000000000000000000",
                "a423637478c4200000000000000000000000000000000000000000000000000000000000000000",
            ))
        .unwrap();
        assert_eq!(leaf.len(), 231);
        // fixarray(4), nil, fixarray(0), fixarray(1), bin8(231), leaf, fixarray(0).
        let mut b = vec![0x94, 0xc0, 0x90, 0x91, 0xc4, 0xe7];
        b.extend_from_slice(&leaf);
        b.push(0x90);
        assert_eq!(b.len(), 238);
        let binding = BlockBinding {
            group_id: &group_id,
            epoch: 1,
            sender_leaf_index: 0,
        };
        assert_eq!(
            hex::encode(additional_data(&binding).unwrap()),
            "534350470100000020de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd1000000000000000100000000"
        );

        let provider = InMemoryMlsProvider::default();
        let key = BlockKey::from_bytes_for_test(key_bytes);
        let block = encode_block(provider.crypto(), &key, &nonce, &binding, &b).unwrap();
        assert_eq!(block.len(), 32_805);
        assert_eq!(
            hex::encode(sha256(&block)),
            "a8d6aa2c6aa7ef1af55cac00622ecad061ba378112b5a21be52782b7adca6519"
        );
        assert_eq!(
            decode_block(provider.crypto(), &key, &binding, &block)
                .unwrap()
                .as_slice(),
            b.as_slice()
        );
        let mut flipped = key_bytes;
        flipped[0] ^= 1;
        assert_eq!(
            decode_block(
                provider.crypto(),
                &BlockKey::from_bytes_for_test(flipped),
                &binding,
                &block
            ),
            Err(GovernanceLeafBlockError::TagMismatch)
        );
    }

    // The additional data binds group, epoch, and sender leaf.

    #[test]
    fn a_block_for_another_group_does_not_decrypt() {
        let binding = BlockBinding {
            group_id: b"group-h",
            ..fixed_binding()
        };
        assert_eq!(
            decode_with(&binding, &encode(&body(10))),
            Err(GovernanceLeafBlockError::TagMismatch)
        );
    }

    #[test]
    fn a_block_for_another_epoch_does_not_decrypt() {
        let binding = BlockBinding {
            epoch: 8,
            ..fixed_binding()
        };
        assert_eq!(
            decode_with(&binding, &encode(&body(10))),
            Err(GovernanceLeafBlockError::TagMismatch)
        );
    }

    #[test]
    fn a_block_for_another_sender_leaf_does_not_decrypt() {
        let binding = BlockBinding {
            sender_leaf_index: 4,
            ..fixed_binding()
        };
        assert_eq!(
            decode_with(&binding, &encode(&body(10))),
            Err(GovernanceLeafBlockError::TagMismatch)
        );
    }

    // The exporter key.

    #[test]
    fn two_members_of_one_epoch_open_each_others_blocks() {
        let f = fixture();
        let a = body(300);
        let b = body(17);
        let from_alice = seal_block(&f.alice, &with_body(&a)).unwrap();
        let from_bob = seal_block(&f.bob, &with_body(&b)).unwrap();
        assert_eq!(
            open_block(&f.bob, CTX, own_index(&f.alice), &from_alice)
                .unwrap()
                .as_slice(),
            a.as_slice()
        );
        assert_eq!(
            open_block(&f.alice, CTX, own_index(&f.bob), &from_bob)
                .unwrap()
                .as_slice(),
            b.as_slice()
        );
        // The context id is the exporter context: another one's key fails.
        assert!(matches!(
            open_block(&f.bob, "another-context", own_index(&f.alice), &from_alice),
            Err(MlsError::GovernanceLeafBlock(
                GovernanceLeafBlockError::TagMismatch
            ))
        ));
    }

    /// §7.3.1.1 "Encryption": the exporter context is the UTF-8 bytes of the
    /// text form of `context_id`. A block sealed under the hexadecimal
    /// encoding of the context's 32-byte id opens under that encoding and not
    /// under the text form, so the two never name one key.
    #[test]
    fn a_block_sealed_under_the_hex_encoded_id_does_not_open_under_the_text_form() {
        const TEXT_ID: &str = "ctx-4f1c0e9a5b7d3e2f";
        let hex_id = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(TEXT_ID));
        let f = fixture();
        let alice = own_index(&f.alice);
        let b = body(64);
        let under_hex = GovernanceLeafBlockInput {
            context_id: &hex_id,
            body: &b,
        };
        let sealed = seal_block(&f.alice, &under_hex).unwrap();
        assert_eq!(
            open_block(&f.bob, &hex_id, alice, &sealed)
                .unwrap()
                .as_slice(),
            b.as_slice()
        );
        assert!(matches!(
            open_block(&f.bob, TEXT_ID, alice, &sealed),
            Err(MlsError::GovernanceLeafBlock(
                GovernanceLeafBlockError::TagMismatch
            ))
        ));
    }

    /// §7.3.1.1 "Encryption" fixes the key as
    /// `MLS-Exporter("SCP-GOVERNANCE-LEAF-V1", UTF-8 context_id, 32)`: Bob
    /// exports it with the literal label and the literal text id and opens
    /// the block Alice sealed.
    #[test]
    fn the_block_key_is_the_v1_exporter_output_for_the_text_context_id() {
        let f = fixture();
        let b = body(33);
        let sealed = seal_block(&f.alice, &with_body(&b)).unwrap();
        let bob = inner(&f.bob);
        let secret = bob
            .export_secret(
                f.bob.provider.crypto(),
                "SCP-GOVERNANCE-LEAF-V1",
                b"ctx-4f1c0e9a5b7d3e2f",
                32,
            )
            .unwrap();
        let key = BlockKey::from_group_export(&secret).unwrap();
        let binding = BlockBinding {
            group_id: bob.group_id().as_slice(),
            epoch: 2,
            sender_leaf_index: own_index(&f.alice),
        };
        assert_eq!(
            decode_block(f.bob.provider.crypto(), &key, &binding, &sealed)
                .unwrap()
                .as_slice(),
            b.as_slice()
        );
    }

    #[test]
    fn a_block_of_epoch_n_does_not_open_under_the_key_of_epoch_n_plus_1() {
        let mut f = fixture();
        let block = seal_block(&f.alice, &with_body(&body(9))).unwrap();
        let alice = own_index(&f.alice);
        let group_id = inner(&f.bob).group_id().as_slice().to_vec();
        let update = propose_update(&mut f.alice, &empty(), &SystemClock).unwrap();
        receive_commit(&mut f.bob, CTX, &update.commit_bytes)
            .unwrap()
            .merge(&mut f.bob)
            .unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
        // Epoch 3's key under epoch 2's binding: only the key differs.
        let key_3 = export_block_key(inner(&f.bob), &f.bob.provider, CTX).unwrap();
        let binding_2 = BlockBinding {
            group_id: &group_id,
            epoch: 2,
            sender_leaf_index: alice,
        };
        assert_eq!(
            decode_block(f.bob.provider.crypto(), &key_3, &binding_2, &block),
            Err(GovernanceLeafBlockError::TagMismatch)
        );
        // Carol, still at epoch 2, opens it under epoch 2's key.
        let key_2 = export_block_key(inner(&f.carol), &f.carol.provider, CTX).unwrap();
        assert_eq!(
            decode_block(f.carol.provider.crypto(), &key_2, &binding_2, &block)
                .unwrap()
                .len(),
            9
        );
    }

    // The key is zeroized and local.

    /// The block key is a `BlockKey`, whose bytes sit in a `Zeroizing`
    /// buffer: `export_block_key` returns no other type, and the committer
    /// path holds it only inside `seal_block`, which returns before the
    /// Commit is built.
    #[test]
    fn the_block_key_is_held_in_zeroizing() {
        type Exporter =
            fn(&MlsGroup, &InMemoryMlsProvider, &str) -> Result<BlockKey, GovernanceLeafBlockError>;
        let exporter: Exporter = export_block_key;
        let f = fixture();
        let key = exporter(inner(&f.alice), &f.alice.provider, CTX).unwrap();
        let held: &Zeroizing<[u8; GOVERNANCE_LEAF_KEY_LEN]> = &key.0;
        assert_eq!(held.len(), 32);
        assert!(matches!(
            exporter(inner(&f.alice), &f.alice.provider, ""),
            Err(GovernanceLeafBlockError::EmptyContextId)
        ));
    }

    // Committer entry points and the two-phase receive.

    fn leaf_of(tree: &[Member], index: u32) -> Member {
        tree.iter()
            .find(|m| m.index.u32() == index)
            .cloned()
            .expect("leaf in tree")
    }

    /// Bob receives `commit` from Alice; checks the body, sending epoch,
    /// sender, and pre-Commit tree the two-phase receive returns before any
    /// merge; and returns the staged Commit.
    fn receive_and_check(
        f: &mut Fixture,
        commit: &[u8],
        expected_body: &[u8],
    ) -> StagedGovernanceCommit {
        let alice = own_index(&f.alice);
        let tree_before: Vec<Member> = inner(&f.bob).members().collect();
        let staged = receive_commit(&mut f.bob, CTX, commit).unwrap();
        assert_eq!(staged.body(), expected_body);
        assert_eq!(staged.sending_epoch(), 2);
        assert_eq!(staged.sender_leaf_index().u32(), alice);
        assert_eq!(staged.pre_commit_tree(), tree_before.as_slice());
        assert_eq!(f.bob.epoch().unwrap(), 2, "nothing merged");
        staged
    }

    /// After the merge, the committer's leaf differs from the one in the
    /// pre-Commit view, so the view held the leaf before the Commit.
    fn assert_view_was_pre_commit(f: &Fixture, staged_tree: &[Member]) {
        let alice = own_index(&f.alice);
        let after: Vec<Member> = inner(&f.bob).members().collect();
        assert_ne!(
            leaf_of(staged_tree, alice).encryption_key,
            leaf_of(&after, alice).encryption_key
        );
    }

    #[test]
    fn an_add_commit_carries_the_block_to_the_two_phase_receive() {
        let mut f = fixture();
        let b = body(1_234);
        let (dave_kp, _, _) = kp("dave");
        let add = add_member(&mut f.alice, dave_kp.into(), &with_body(&b), &SystemClock).unwrap();
        let staged = receive_and_check(&mut f, &add.commit_bytes, &b);
        assert_eq!(staged.pre_commit_tree().len(), 3);
        assert_eq!(staged.added().len(), 1);
        staged.merge(&mut f.bob).unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
        assert_eq!(inner(&f.bob).members().count(), 4);
    }

    #[test]
    fn a_remove_commit_carries_the_block_to_the_two_phase_receive() {
        let mut f = fixture();
        let b = body(77);
        let carol = LeafNodeIndex::new(own_index(&f.carol));
        let remove = remove_member(&mut f.alice, carol, &with_body(&b), &SystemClock).unwrap();
        let staged = receive_and_check(&mut f, &remove.commit_bytes, &b);
        let tree = staged.pre_commit_tree().to_vec();
        assert!(tree.iter().any(|m| m.index == carol));
        staged.merge(&mut f.bob).unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
        assert_view_was_pre_commit(&f, &tree);
    }

    #[test]
    fn an_update_path_commit_without_add_or_remove_carries_the_block() {
        let mut f = fixture();
        let b = body(15_616);
        let update = propose_update_with_wrapping_key(
            &mut f.alice,
            &wrapping_key("alice"),
            &with_body(&b),
            &SystemClock,
        )
        .unwrap();
        let staged = receive_and_check(&mut f, &update.commit_bytes, &b);
        assert_eq!(staged.added(), []);
        let tree = staged.pre_commit_tree().to_vec();
        staged.merge(&mut f.bob).unwrap();
        assert_view_was_pre_commit(&f, &tree);
    }

    #[test]
    fn a_self_update_commit_carries_the_block() {
        let mut f = fixture();
        let b = body(40);
        let update = propose_update(&mut f.alice, &with_body(&b), &SystemClock).unwrap();
        let staged = receive_and_check(&mut f, &update.commit_bytes, &b);
        let tree = staged.pre_commit_tree().to_vec();
        let members = staged.merge(&mut f.bob).unwrap();
        assert_eq!(members, update.members);
        assert_view_was_pre_commit(&f, &tree);
    }

    /// The committer commits each of `advances` as a `KeyHistoryAdvance`
    /// proposal (`0xF000`), in order, beside one `GroupContextExtensions`
    /// proposal of its unchanged extensions and a forced self-update, with
    /// `block` as the block body, and merges it. Returns the Commit's bytes.
    fn key_advance_commit(group: &mut ScpMlsGroup, advances: &[&[u8]], block: &[u8]) -> Vec<u8> {
        use openmls::prelude::CustomProposal;
        let aad = seal_block(group, &with_body(block)).unwrap();
        let extensions = inner(group).extensions().clone();
        let failed = |e: String| MlsError::CommitProcessingFailed(e);
        let bundle = build_own_commit(group, aad, |g, provider, signer| {
            g.commit_builder()
                .consume_proposal_store(false)
                .force_self_update(true)
                .add_proposals(advances.iter().map(|advance| {
                    Proposal::Custom(Box::new(CustomProposal::new(
                        KEY_HISTORY_ADVANCE_PROPOSAL_TYPE,
                        advance.to_vec(),
                    )))
                }))
                .propose_group_context_extensions(extensions)
                .map_err(|e| failed(e.to_string()))?
                .load_psks(provider.storage())
                .map_err(|e| failed(e.to_string()))?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|e| failed(e.to_string()))?
                .stage_commit(provider)
                .map_err(|e| failed(e.to_string()))
        })
        .unwrap();
        let commit = bundle.into_commit();
        let (_, bytes) = crate::group::admit_and_merge_own_commit(group, &SystemClock, || {
            crate::group::serialize_out(&commit, "key advance commit")
        })
        .unwrap();
        bytes
    }

    #[test]
    fn advances_are_read_in_proposal_order() {
        let mut f = fixture();
        let first = body(300);
        let second: Vec<u8> = body(17).into_iter().rev().collect();
        let commit = key_advance_commit(&mut f.alice, &[&first, &second], &body(12));
        for receiver in [&mut f.bob, &mut f.carol] {
            let staged = receive_commit(receiver, CTX, &commit).unwrap();
            assert_eq!(
                staged.key_history_advances(),
                vec![first.as_slice(), second.as_slice()]
            );
            staged.merge(receiver).unwrap();
        }
    }

    /// The counts `commit_contents` reads for an Add Commit, a Remove Commit
    /// and a key-position Commit, and the body it is given passed through.
    #[test]
    fn commit_contents_counts_adds_removes_and_context_extension_proposals() {
        let counts = |staged: &StagedGovernanceCommit, body: Option<&GovernanceBody>| {
            let contents = staged.commit_contents(body);
            assert!(std::ptr::eq(
                contents.body.map_or(std::ptr::null(), std::ptr::from_ref),
                body.map_or(std::ptr::null(), std::ptr::from_ref)
            ));
            (
                contents.adds,
                contents.removes,
                contents.group_context_extensions,
            )
        };
        let decoded = GovernanceBody::NoProposal {
            leaves: Vec::new(),
            reset_requests: Vec::new(),
        };

        let mut f = fixture();
        let (dave_kp, _, _) = kp("dave");
        let add = add_member(&mut f.alice, dave_kp.into(), &empty(), &SystemClock).unwrap();
        let staged = receive_commit(&mut f.bob, CTX, &add.commit_bytes).unwrap();
        assert_eq!(staged.key_history_advances(), [] as [&[u8]; 0]);
        assert_eq!(counts(&staged, None), (1, 0, 0));

        let mut f = fixture();
        let carol = LeafNodeIndex::new(own_index(&f.carol));
        let remove = remove_member(&mut f.alice, carol, &empty(), &SystemClock).unwrap();
        let staged = receive_commit(&mut f.bob, CTX, &remove.commit_bytes).unwrap();
        assert_eq!(staged.key_history_advances(), [] as [&[u8]; 0]);
        assert_eq!(counts(&staged, Some(&decoded)), (0, 1, 0));

        let mut f = fixture();
        let commit = key_advance_commit(&mut f.alice, &[&body(40)], &body(12));
        let staged = receive_commit(&mut f.bob, CTX, &commit).unwrap();
        assert_eq!(staged.key_history_advances().len(), 1);
        assert_eq!(counts(&staged, Some(&decoded)), (0, 0, 1));
    }

    #[test]
    fn the_two_phase_receive_refuses_an_application_message_unprocessed() {
        let mut f = fixture();
        let message = serialize_ciphertext(&encrypt(&mut f.alice, b"hello").unwrap()).unwrap();
        assert!(matches!(
            receive_commit(&mut f.bob, CTX, &message),
            Err(MlsError::NotACommit)
        ));
        // Refused before openmls processed it, so Bob still decrypts it.
        assert_eq!(decrypt(&mut f.bob, &message).unwrap(), b"hello");
    }

    // Tamper, discard, and the next Commit of the epoch.

    #[test]
    fn a_flipped_block_byte_is_rejected_with_no_body_and_the_epoch_continues() {
        let mut f = fixture();
        let update = propose_update(&mut f.alice, &with_body(&body(40)), &SystemClock).unwrap();
        assert_eq!(parse_private(&update.commit_bytes).epoch, 2);
        let block_at = update
            .commit_bytes
            .windows(4)
            .position(|w| w == b"SCPG")
            .unwrap();
        let mut tampered = update.commit_bytes;
        tampered[block_at + 100] ^= 1;
        assert!(receive_commit(&mut f.bob, CTX, &tampered).is_err());
        assert_eq!(f.bob.epoch().unwrap(), 2);

        let carol = propose_update(&mut f.carol, &empty(), &SystemClock).unwrap();
        receive_commit(&mut f.bob, CTX, &carol.commit_bytes)
            .unwrap()
            .merge(&mut f.bob)
            .unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
    }

    /// A committer that signs a Commit around a block with one ciphertext
    /// byte flipped gets past openmls's signature and AEAD; the block check
    /// rejects it, returns no body, and merges nothing.
    #[test]
    fn a_signed_commit_with_a_corrupt_block_is_rejected_by_the_block_check() {
        let mut f = fixture();
        let mut block = seal_block(&f.alice, &empty()).unwrap();
        block[GOVERNANCE_LEAF_HEADER_LEN + 5] ^= 1;
        let commit = self_update_with_aad(&mut f.alice, block);
        let err = receive_commit(&mut f.bob, CTX, &commit).unwrap_err();
        assert!(
            matches!(
                err,
                MlsError::GovernanceLeafBlock(GovernanceLeafBlockError::TagMismatch)
            ),
            "{err:?}"
        );
        assert_eq!(f.bob.epoch().unwrap(), 2);

        let carol = propose_update(&mut f.carol, &empty(), &SystemClock).unwrap();
        receive_commit(&mut f.bob, CTX, &carol.commit_bytes)
            .unwrap()
            .merge(&mut f.bob)
            .unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
    }

    /// `committer` signs a self-update Commit whose `authenticated_data` is
    /// `aad`.
    fn self_update_with_aad(committer: &mut ScpMlsGroup, aad: Vec<u8>) -> Vec<u8> {
        build_own_commit(committer, aad, |g, provider, signer| {
            g.self_update(provider, signer, LeafNodeParameters::default())
                .map_err(|e| MlsError::UpdateFailed(e.to_string()))
        })
        .unwrap()
        .into_commit()
        .tls_serialize_detached()
        .unwrap()
    }

    /// §7.3.1.1 "Canonical encoding": the `authenticated_data` of a Commit
    /// whose committer is the context leaf is the block alone, 21 +
    /// `ciphertext_len` bytes. A signed Commit whose `authenticated_data` is a
    /// valid block with one byte before it (from Alice), or one byte after it
    /// (from Carol), is refused
    /// and merges nothing; the receive reads the whole field, not its last
    /// 32,805 bytes. With the byte before, the magic is the first check the
    /// shifted header fails; with the byte after, the length is.
    #[test]
    fn a_commit_whose_authenticated_data_is_more_than_the_block_is_refused() {
        let mut f = fixture();
        let mut before = vec![0u8];
        before.extend(seal_block(&f.alice, &empty()).unwrap());
        let commit = self_update_with_aad(&mut f.alice, before);
        let err = receive_commit(&mut f.bob, CTX, &commit).unwrap_err();
        assert!(
            matches!(
                err,
                MlsError::GovernanceLeafBlock(GovernanceLeafBlockError::WrongMagic)
            ),
            "{err:?}"
        );
        assert_eq!(f.bob.epoch().unwrap(), 2);

        let mut after = seal_block(&f.carol, &empty()).unwrap();
        after.push(0);
        let commit = self_update_with_aad(&mut f.carol, after);
        let err = receive_commit(&mut f.bob, CTX, &commit).unwrap_err();
        assert!(
            matches!(
                err,
                MlsError::GovernanceLeafBlock(GovernanceLeafBlockError::WrongLength {
                    len: 32_806
                })
            ),
            "{err:?}"
        );
        assert_eq!(f.bob.epoch().unwrap(), 2);
    }

    #[test]
    fn after_a_discard_the_group_processes_the_next_commit_of_the_epoch() {
        let mut f = fixture();
        let alice = propose_update(&mut f.alice, &empty(), &SystemClock).unwrap();
        let b = body(5);
        let carol = propose_update(&mut f.carol, &with_body(&b), &SystemClock).unwrap();
        receive_commit(&mut f.bob, CTX, &alice.commit_bytes)
            .unwrap()
            .discard();
        assert_eq!(f.bob.epoch().unwrap(), 2);
        let staged = receive_commit(&mut f.bob, CTX, &carol.commit_bytes).unwrap();
        assert_eq!(staged.body(), b.as_slice());
        staged.merge(&mut f.bob).unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
    }

    #[test]
    fn a_staged_commit_does_not_merge_after_another_commit_of_its_epoch() {
        let mut f = fixture();
        let alice = propose_update(&mut f.alice, &empty(), &SystemClock).unwrap();
        let carol = propose_update(&mut f.carol, &empty(), &SystemClock).unwrap();
        let first = receive_commit(&mut f.bob, CTX, &alice.commit_bytes).unwrap();
        let second = receive_commit(&mut f.bob, CTX, &carol.commit_bytes).unwrap();
        first.merge(&mut f.bob).unwrap();
        assert!(matches!(
            second.merge(&mut f.bob),
            Err(MlsError::StagedCommitMismatch {
                staged_epoch: 2,
                group_epoch: 3
            })
        ));
    }

    /// Bob proposes an Update of his own leaf under a new signature key and
    /// holds its signer, as a replacement mint does; Alice stores the
    /// proposal and commits it. Bob receives that governance Commit through
    /// `receive_commit` and `StagedGovernanceCommit::merge`.
    fn bob_update_committed_by_alice(
        f: &mut Fixture,
    ) -> (Vec<u8>, Vec<u8>, StagedGovernanceCommit) {
        use crate::group::SCP_CIPHERSUITE;
        use openmls::prelude::{BasicCredential, CredentialWithKey, NewSignerBundle};

        let new_signer = LeafSigner::new(SCP_CIPHERSUITE.signature_algorithm()).unwrap();
        let new_key = new_signer.public().to_vec();
        let old_key = f.bob.signer.as_ref().unwrap().public().to_vec();
        let bundle = NewSignerBundle {
            signer: &new_signer,
            credential_with_key: CredentialWithKey {
                credential: BasicCredential::new(cred("bob").to_bytes().unwrap()).into(),
                signature_key: new_signer.signature_public_key(),
            },
        };
        let g = f.bob.group.as_mut().unwrap();
        let (proposal, _) = g
            .propose_self_update_with_new_signer(
                &f.bob.provider,
                f.bob.signer.as_ref().unwrap(),
                bundle,
                LeafNodeParameters::default(),
            )
            .unwrap();
        f.bob.pending_signers.hold(new_signer);

        let bytes = proposal.tls_serialize_detached().unwrap();
        let message = crate::wire::parse_mls_message_in(&bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let a = f.alice.group.as_mut().unwrap();
        let processed = crate::encrypt::process_inbound(a, &f.alice.provider, message).unwrap();
        let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
            panic!("not a proposal");
        };
        a.store_pending_proposal(f.alice.provider.storage(), *queued)
            .unwrap();
        let update = propose_update(&mut f.alice, &empty(), &SystemClock).unwrap();
        let staged = receive_commit(&mut f.bob, CTX, &update.commit_bytes).unwrap();
        (old_key, new_key, staged)
    }

    /// A governance Commit that carries a member's own Update leaves that
    /// member signing with the Update's key after
    /// `StagedGovernanceCommit::merge` (§9.7.1 check 4a): its next message
    /// verifies at the committer, and it holds no pending signer.
    #[test]
    fn a_governance_commit_carrying_an_own_update_makes_its_key_the_signer() {
        let mut f = fixture();
        let (old_key, new_key, staged) = bob_update_committed_by_alice(&mut f);
        assert_ne!(old_key, new_key);
        staged.merge(&mut f.bob).unwrap();
        assert_eq!(f.bob.epoch().unwrap(), 3);
        assert_eq!(
            f.bob.signer_key_pair().unwrap().public(),
            new_key.as_slice()
        );
        assert!(f.bob.pending_signers.is_empty());
        let message = encrypt(&mut f.bob, b"after the update").unwrap();
        let bytes = serialize_ciphertext(&message).unwrap();
        assert_eq!(decrypt(&mut f.alice, &bytes).unwrap(), b"after the update");
    }

    /// A governance Commit that carries an own Update whose signer the group
    /// no longer holds is refused before it merges, and the group stays in
    /// its epoch with its signer.
    #[test]
    fn a_governance_commit_carrying_an_own_update_with_no_held_signer_is_refused() {
        let mut f = fixture();
        let (old_key, _new_key, staged) = bob_update_committed_by_alice(&mut f);
        f.bob.pending_signers.clear();
        assert!(matches!(
            staged.merge(&mut f.bob),
            Err(MlsError::InvalidSigner(
                crate::error::SignerDefect::LeafKeyMismatch
            ))
        ));
        assert_eq!(f.bob.epoch().unwrap(), 2);
        assert_eq!(
            f.bob.signer_key_pair().unwrap().public(),
            old_key.as_slice()
        );
    }
}
