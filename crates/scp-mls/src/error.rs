//! MLS-specific error types for the SCP MLS wrapper.
//!
//! All errors produced by the MLS group lifecycle operations are represented
//! as [`MlsError`], defined via `thiserror`. These errors wrap `OpenMLS` errors
//! and add SCP-specific failure modes. See ADR-001 for the MLS wrapper design.

/// Why a group context's `0xFF02` extension, or a Commit's
/// `GroupContextExtensions` proposal, is refused (`05-contexts.md` §5.13.3
/// rules 1 and 11).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextExtensionRefusal {
    /// The `0xFF02` extension does not decode as the extension type its
    /// reader takes (rule 1 and "Serialization").
    #[error("the 0xFF02 extension does not decode: {0}")]
    Undecodable(scp_protocol::context::ScpContextBindingError),
    /// The proposal changes a genesis field of the `0xFF02` extension
    /// (rule 11).
    #[error("the Commit changes the 0xFF02 genesis facts: {0}")]
    GenesisChanged(scp_protocol::context::ScpContextBindingError),
    /// The proposal drops the `0xFF02` extension the group context carries
    /// (rule 11).
    #[error("the Commit removes the 0xFF02 extension from the group context")]
    Removed,
    /// The proposal changes the group's `RequiredCapabilities` or leaves no
    /// context extension type of a known rule set (rule 11).
    #[error("the Commit's group context extensions are refused: {0}")]
    GroupContextExtensions(scp_protocol::context::GroupContextRefusal),
    /// The proposal's `0xFF02` extension commits a running-context member
    /// other than rule 11 derives (§5.13.3 rule 11, §5.16.3 "Reserved
    /// fields").
    #[error("the Commit's running-context fields are refused: {0}")]
    RunningFields(scp_protocol::context::RunningFieldError),
}

/// Errors produced by MLS group lifecycle operations.
///
/// Each variant covers a distinct failure mode in the SCP MLS wrapper.
/// `OpenMLS`-internal errors are wrapped as strings to avoid leaking `OpenMLS`
/// types through the public API boundary.
#[derive(Debug, thiserror::Error)]
pub enum MlsError {
    /// Failed to create a new MLS group.
    #[error("group creation failed: {0}")]
    GroupCreationFailed(String),

    /// Failed to add a member to the group.
    #[error("add member failed: {0}")]
    AddMemberFailed(String),

    /// Failed to remove a member from the group.
    #[error("remove member failed: {0}")]
    RemoveMemberFailed(String),

    /// Failed to merge a pending commit after a group operation.
    #[error("merge pending commit failed: {0}")]
    MergePendingCommitFailed(String),

    /// The group is not in an active state (e.g., it has been destroyed or
    /// a pending commit exists that must be merged first).
    #[error("group is not active")]
    GroupNotActive,

    /// Failed to generate a key package for offline member addition.
    #[error("key package generation failed: {0}")]
    KeyPackageGenerationFailed(String),

    /// An attested `KeyPackage` build produced a leaf whose signature key,
    /// encryption key, init key or lifetime differs from the attestation's,
    /// so `openmls` drew its randomness in an order the attested mint did not
    /// replay (§9.7.1). The `KeyPackage` is discarded.
    #[error("attested key package build did not reproduce the attested leaf keys")]
    KeyPackageMintNonDeterministic,

    /// A leaf's `0xFF03` attestation body does not decode as the ten-field
    /// body of `09-security-model.md` §9.5.2.
    #[error("leaf attestation decode: {0}")]
    LeafAttestationDecode(#[from] crate::leaf_attestation::LeafAttestationDecodeError),

    /// The signer handed to an attested mint does not hold a P-256 key, so
    /// the leaf's attestation cannot name a compressed P-256 `active_key`
    /// (§9.5.2 fields 7 and 8). Nothing is minted.
    #[error("attestation signer does not hold a compressed P-256 key")]
    AttestationSignerNotP256,

    /// The signer handed to an attested mint failed to sign the leaf's
    /// attestation. Nothing is minted.
    #[error("attestation signing failed: {0}")]
    AttestationSign(scp_crypto::SignError),

    /// A replacement mint was asked of a group whose own leaf carries no
    /// `0xFF03` attestation, so the mint has no identifier and role to copy
    /// into the new leaf (`09-security-model.md` §9.7.1). Nothing is minted.
    #[error("the own leaf carries no leaf attestation to replace")]
    OwnLeafNotAttested,

    /// The signature handed to an attested `KeyPackage` build does not verify
    /// under the attesting key over the attestation's signing hash (§9.7.1,
    /// §9.5.1), so the build refuses it and mints nothing.
    #[error("key package attestation signature does not verify under the attesting key")]
    KeyPackageAttestationSignatureInvalid,

    /// Failed to process a Welcome message when joining a group.
    #[error("welcome processing failed: {0}")]
    WelcomeProcessingFailed(String),

    /// The provided credential is invalid or malformed.
    #[error("invalid credential: {0}")]
    InvalidCredential(String),

    /// Serialization or deserialization of SCP credential data failed.
    #[error("credential serialization failed: {0}")]
    CredentialSerializationFailed(String),

    /// A storage operation on the MLS provider failed.
    #[error("storage error: {0}")]
    StorageError(String),

    /// The group has already been destroyed and cannot be used.
    #[error("group has been destroyed")]
    GroupDestroyed,

    /// Failed to encrypt plaintext as an MLS application message.
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    /// Failed to decrypt an MLS ciphertext.
    #[error("decryption failed: {0}")]
    DecryptionFailed(String),

    /// The processed message was not an application message.
    #[error("not an application message")]
    NotApplicationMessage,

    /// Failed to process an incoming Commit message.
    #[error("commit processing failed: {0}")]
    CommitProcessingFailed(String),

    /// Failed to issue an MLS Update proposal or commit.
    #[error("update failed: {0}")]
    UpdateFailed(String),

    /// A message arrived referencing an epoch whose grace window has closed.
    ///
    /// The old epoch keys have been destroyed for forward secrecy. The message
    /// is unrecoverable.
    #[error("stale epoch message from {sender_did} at epoch {epoch}")]
    StaleEpochMessage {
        /// The DID of the sender whose message arrived too late.
        sender_did: String,
        /// The epoch number the message was encrypted under.
        epoch: u64,
    },

    /// The key package buffer is empty and cannot provide a key package.
    #[error("key package buffer exhausted")]
    KeyPackageBufferExhausted,

    /// The provided DID does not match the expected `did:dht:z...` format.
    #[error("invalid DID format: {0}")]
    InvalidDidFormat(String),

    /// An MLS `LeafNode` extension is malformed or failed validation.
    #[error("extension error: {0}")]
    ExtensionError(String),

    /// A leaf openmls accepted failed SCP admission (spec 09 §9.16.1, spec 10
    /// §10.8.1(7)); the Commit carrying it is not merged.
    #[error("leaf admission rejected for {did}: {reason}")]
    LeafAdmissionRejected {
        /// The DID the rejected leaf's credential names.
        did: String,
        /// Which admission rule the leaf broke.
        reason: crate::admission::LeafAdmissionRejection,
    },

    /// A group context's `0xFF02` extension, or a Commit's
    /// `GroupContextExtensions` proposal, breaks `05-contexts.md` §5.13.3
    /// rule 1 or rule 11. One variant holds every such refusal, so a caller
    /// that classifies it matches [`ContextExtensionRefusal`] exhaustively.
    #[error(transparent)]
    ContextExtensionRefused(#[from] ContextExtensionRefusal),

    /// A member with the given leaf index was not found in the group.
    #[error("member not found at leaf index {0}")]
    MemberNotFound(u32),

    /// A join was attempted with a `KeyPackage` whose HPKE init key is already
    /// in the durable consumed-init-key set — a replay of a single-use
    /// `KeyPackage`, rejected at the crypto layer (ADR-049 §9 two-anchor
    /// single-use model).
    #[error("key package replay: init key already consumed")]
    KeyPackageReplay,

    /// A `KeyPackage` `Lifetime` failed validation: it is expired, not yet
    /// valid, or its total range (`not_after - not_before`) is empty, inverted,
    /// or exceeds the RFC 9420 maximum acceptable range (ADR-057 §Prereq-1);
    /// on an add path, also when less than
    /// [`KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS`](crate::lifetime::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS)
    /// remains or `not_before` is later than `now -`
    /// [`KEY_PACKAGE_MIN_NOT_BEFORE_AGE_SECS`](crate::lifetime::KEY_PACKAGE_MIN_NOT_BEFORE_AGE_SECS)
    /// (security-model spec §9.7.1, the adder).
    /// The variant has two sources:
    /// - [`validate_key_package_lifetime`](crate::lifetime::validate_key_package_lifetime)
    ///   and
    ///   [`validate_key_package_lifetime_for_add`](crate::lifetime::validate_key_package_lifetime_for_add),
    ///   SCP's hardened counterparts to openmls's un-injectable internal
    ///   `Lifetime::validate`, with `now` read from the injected hardened
    ///   [`Clock`](scp_clock::Clock);
    /// - `scp-runtime`'s native `ProductionMlsBackend::join_from_welcome`,
    ///   which maps openmls's internal-clock rejection of the joiner's own
    ///   `KeyPackage` to this variant with that `KeyPackage`'s bounds and
    ///   `now` read from openmls's clock (`0` when that clock reads before
    ///   the Unix epoch).
    ///
    /// From [`join_group`](crate::group::join_group),
    /// [`join_group_from_bytes`](crate::group::join_group_from_bytes) and
    /// `MlsBackend::join_from_welcome` it always names the joiner's own
    /// `KeyPackage`; another member's tree leaf is
    /// [`MlsError::TreeLeafLifetimeRangeInvalid`]. From the add paths it
    /// names the added member's `KeyPackage`; a received Add is
    /// [`MlsError::ReceivedKeyPackageLifetimeRangeInvalid`] instead, and from a standalone
    /// `KeyPackage` validation it names the `KeyPackage` validated.
    #[error(
        "key package lifetime invalid: not_before={not_before}, not_after={not_after}, now={now}"
    )]
    KeyPackageLifetimeInvalid {
        /// The `Lifetime`'s `not_before` bound (Unix seconds).
        not_before: u64,
        /// The `Lifetime`'s `not_after` bound (Unix seconds).
        not_after: u64,
        /// The current time of the clock that rejected the `Lifetime` (Unix
        /// seconds): the injected clock, or, when `scp-runtime`'s native join
        /// reports openmls's internal-clock rejection of the joiner's own
        /// `KeyPackage`, the time openmls read (`0` when openmls's clock reads
        /// before the Unix epoch).
        now: u64,
    },

    /// A `KeyPackage` in an Add this member received, in a Commit or in a
    /// Proposal, has a malformed `Lifetime` range: it is empty or inverted
    /// (`not_after` is not later than `not_before`), or
    /// `not_after - not_before` exceeds
    /// [`KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS`](crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS)
    /// (RFC 9420 §7.2). Raised by
    /// [`decrypt_with_sender_did`](crate::encrypt::decrypt_with_sender_did) and
    /// [`decrypt_with_membership_changes`](crate::encrypt::decrypt_with_membership_changes),
    /// whose receive-side check reads no clock (security-model spec §9.7.1,
    /// `KeyPackage` `Lifetime` checks, the receiver). The staged Commit is
    /// dropped without merging, so the group's epoch is unchanged. Carries no
    /// `now`, because no clock took part in the verdict.
    #[error(
        "received key package lifetime range is empty, inverted, or over the maximum: not_before={not_before}, not_after={not_after}"
    )]
    ReceivedKeyPackageLifetimeRangeInvalid {
        /// The `Lifetime`'s `not_before` bound (Unix seconds).
        not_before: u64,
        /// The `Lifetime`'s `not_after` bound (Unix seconds).
        not_after: u64,
    },

    /// Another member's KeyPackage-sourced leaf of a Welcome's ratchet tree has
    /// a malformed `Lifetime` range: it is empty or inverted (`not_after` is
    /// not later than `not_before`), or
    /// `not_after - not_before` exceeds
    /// [`KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS`](crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS)
    /// (RFC 9420 §7.2). Raised by
    /// [`join_group_from_bytes`](crate::group::join_group_from_bytes), which
    /// reads no clock for another member's tree leaf (ADR-057 §Prereq-1). A
    /// fault in the joiner's own leaf is
    /// [`KeyPackageLifetimeInvalid`](Self::KeyPackageLifetimeInvalid) instead.
    /// `leaf_index` names the offending leaf in the Welcome's ratchet tree.
    #[error(
        "tree leaf lifetime range is empty, inverted, or over the maximum: leaf_index={leaf_index}, not_before={not_before}, not_after={not_after}"
    )]
    TreeLeafLifetimeRangeInvalid {
        /// The offending leaf's index in the Welcome's ratchet tree
        /// (RFC 9420 `LeafIndex`); never the joiner's own leaf.
        leaf_index: u32,
        /// The leaf `Lifetime`'s `not_before` bound (Unix seconds).
        not_before: u64,
        /// The leaf `Lifetime`'s `not_after` bound (Unix seconds).
        not_after: u64,
    },

    /// MLS wire bytes from a peer did not decode: a malformed `MlsMessage`,
    /// `KeyPackage` or `Welcome`, including a length header the decoder
    /// asserts against (see [`crate::wire`]).
    #[error("MLS wire decoding failed: {0}")]
    DeserializationFailed(String),

    /// Serializing or deserializing an [`crate::ScpMlsGroup`] state snapshot
    /// failed (the out-of-band persistence path used by the in-browser driver
    /// to snapshot the in-memory MLS provider to durable storage — ADR-057
    /// component 3, §17.9.1). Covers a `MessagePack` (de)serialization failure, a
    /// poisoned provider-storage lock, or a group that could not be reloaded
    /// from the restored provider (`MlsGroup::load` returned `None`).
    #[error("MLS state snapshot error: {0}")]
    Snapshot(String),

    /// A provider storage key carries openmls's signature-key-pair label, so
    /// the entry it names would hold the MLS signer's private key.
    ///
    /// The signer never enters provider storage: every openmls operation SCP
    /// calls takes it as an argument (persistence spec §17.9). Raised by
    /// [`capture_signer_and_storage`](crate::snapshot::capture_signer_and_storage),
    /// which then returns no entries, and by
    /// [`InMemoryMlsProvider::from_storage_entries`](crate::InMemoryMlsProvider::from_storage_entries),
    /// which then inserts nothing (§17.9.1).
    #[error("MLS signer must not be stored in provider storage (spec §17.9)")]
    SignerStorageForbidden,

    /// A decrypted-and-verified MLS frame carried **no** convergent-timestamp
    /// AAD (its `FramedContent.authenticated_data` was empty), so the receiver
    /// has no authenticated committer timestamp to stamp on its mirrored
    /// event-log leaf. Raised by
    /// [`decode_convergent_timestamp_aad`](crate::convergent_timestamp::decode_convergent_timestamp_aad)
    /// on an empty AAD — a frame authored without `set_aad` (an old-path or
    /// forged message). Fail-closed: the receiver rejects rather than substitute
    /// its own clock, which would diverge its §9.9.3 Merkle root (ADR-057).
    #[error("convergent committer timestamp missing from MLS AAD")]
    ConvergentTimestampMissing,

    /// The MLS frame is this member's OWN message, echoed back by the relay.
    ///
    /// The untrusted relay delivers a PUBLISH to ALL subscribers of a routing id
    /// — INCLUDING the publisher (`deliver_to_subscribers` has no publisher
    /// exclusion). Every member publishes its `PseudonymAnnouncement` to the shared
    /// `context_routing_id` AND subscribes to it, so each announcement is echoed to
    /// its author, whose MLS state cannot decrypt its own outbound message
    /// (openmls returns it as `ProcessedMessageContent::OwnPrivateMessage`,
    /// which `scp-mls` maps to this variant). This is a **benign,
    /// expected** outcome under the untrusted-relay model — the receive loop MUST
    /// treat it as a DROP (symmetric with an unknown-routing_id drop), NOT a
    /// failure. Distinct from [`Self::DecryptionFailed`] so callers can tell a
    /// self-echo apart from a genuine bad/tampered frame. (ADR-057; shared by the
    /// native runtime and the in-browser driver — see the receive paths that map
    /// this to a benign drop.)
    #[error("cannot decrypt own message (relay echo of a self-authored frame)")]
    CannotDecryptOwnMessage,

    /// A decrypted-and-verified MLS frame carried an AAD that is not a
    /// well-formed convergent-timestamp blob (wrong length, wrong magic, or an
    /// unrecognized version). Raised by
    /// [`decode_convergent_timestamp_aad`](crate::convergent_timestamp::decode_convergent_timestamp_aad).
    /// Fail-closed: the receiver never guesses a timestamp from malformed bytes
    /// (ADR-057).
    #[error("convergent committer timestamp malformed: {0}")]
    ConvergentTimestampMalformed(String),

    /// The per-context pseudonym could not be derived from this member's MLS
    /// signing key (ADR-057 Option A, §9.10.4.A). Raised by
    /// [`ScpMlsGroup::derive_pseudonym`](crate::group::ScpMlsGroup::derive_pseudonym)
    /// when the signer fails the checks [`MlsError::InvalidSigner`] names (SCP
    /// groups sign with P-256 per `SCP_CIPHERSUITE`). Fail-closed: never
    /// truncate a wrong-size key into the derivation.
    #[error("pseudonym derivation failed: {0}")]
    PseudonymDerivationFailed(String),

    /// A restored MLS group runs a ciphersuite other than `SCP_CIPHERSUITE`.
    ///
    /// Raised on every group restore (snapshot load, runtime provider
    /// restore). SCP pins one ciphersuite and migrates no older state
    /// (ADR-063), so a group persisted under another suite fails closed.
    #[error("unsupported MLS ciphersuite {got:#06x}, expected {expected:#06x}")]
    UnsupportedCiphersuite {
        /// The ciphersuite SCP requires (`SCP_CIPHERSUITE` as its RFC 9420
        /// code point).
        expected: u16,
        /// The ciphersuite the restored group carries.
        got: u16,
    },

    /// The leaf key could not sign a governance proposal or vote record's
    /// §9.5.1 preimage (`05-contexts.md` §5.9.1; `09-security-model.md`
    /// §9.5): its seed derives no composite key, or the signer failed.
    #[error("the leaf key could not sign the governance record: {0}")]
    LeafRecordSigning(scp_crypto::composite::CompositeError),

    /// An MLS signer is not a valid composite leaf key for `SCP_CIPHERSUITE`.
    ///
    /// Raised when a signer is restored (group snapshot, pending join, runtime
    /// provider, Welcome join) and when its scalar is read for a pseudonym.
    #[error("invalid MLS signer: {0}")]
    InvalidSigner(SignerDefect),

    /// A governance leaf block failed to seal or open
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1).
    #[error("governance leaf block: {0}")]
    GovernanceLeafBlock(#[from] GovernanceLeafBlockError),

    /// The `signatures` field of a Commit's `side` could not be sealed or
    /// opened (`07-trust-validation-and-capabilities.md` §7.3.1.1,
    /// "Signatures beside the block").
    #[error("governance signatures field: {0}")]
    GovernanceSignatures(#[from] GovernanceSignaturesError),

    /// A frame handed to the Commit receive path is not a Commit.
    #[error("frame is not a Commit")]
    NotACommit,

    /// A staged Commit was merged into a group that is not the group, or not
    /// in the epoch, it was staged for.
    #[error("staged commit is for epoch {staged_epoch}, group is in epoch {group_epoch}")]
    StagedCommitMismatch {
        /// The sending epoch the Commit was staged in.
        staged_epoch: u64,
        /// The epoch the group is in now.
        group_epoch: u64,
    },

    /// The group's join configuration differs from the configuration SCP
    /// sets, so the committer will not rewrite it to pad a Commit.
    #[error("group configuration differs from the SCP configuration")]
    UnexpectedGroupConfiguration,

    /// Setting or restoring the Commit padding size failed
    /// (`09-security-model.md` §9.10.3).
    #[error("commit padding: {0}")]
    CommitPadding(String),

    /// A key-position Commit was asked to carry no advance.
    #[error("a key-position Commit needs at least one advance")]
    NoKeyAdvance,

    /// A `KeyHistoryAdvance` body would pass
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` (§9.18.17).
    #[error("key advance body: {0}")]
    KeyAdvanceBody(scp_protocol::context::key_positions::AdvanceTooLarge),

    /// An advance repeats an earlier advance of the same Commit, which openmls
    /// would commit as one proposal.
    #[error("advance {index} repeats an earlier advance")]
    RepeatedKeyAdvance {
        /// The index of the repeating advance in the input.
        index: usize,
    },

    /// A key-position Commit's replacement leaf sets capabilities other than
    /// `scp_leaf_capabilities`, so a member could not accept the next one.
    #[error("the replacement leaf's capabilities are not the SCP leaf capabilities")]
    ReplacedLeafCapabilities,

    /// The submission that would carry the key-position Commit is longer
    /// than `MAX_ITEM_BYTES`, which a running context refuses
    /// (`05-contexts.md` §5.16.5 "Submission").
    #[error("key-position commit submission: {0}")]
    KeyPositionSubmissionTooLong(scp_protocol::context::ItemTooLong),

    /// A key-position Commit was asked of a group that already holds a
    /// pending Commit, which the committer would otherwise clear.
    #[error("the group already holds a pending commit")]
    CommitAlreadyPending,

    /// A committer asked to merge, discard or rebuild its staged Commit holds
    /// none: no Commit was staged, or, for a merge, another Commit for its
    /// epoch merged first and openmls dropped it
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 "Commit order",
    /// "The committer").
    #[error("the group holds no staged commit of this member")]
    NoStagedCommit,

    /// The Commit at the chain position a committer was asked to merge at is
    /// not the Commit it staged: their SHA-256 digests differ. "A committer
    /// never merges a Commit its chain does not hold"
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1); nothing changed.
    #[error("the chain entry's commit is not the staged commit")]
    StagedCommitNotOnChain,

    /// The Commit a running context refused is not the Commit this member
    /// holds staged: their SHA-256 digests differ, so the refusal names an
    /// earlier Commit and the staged one stands
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1); nothing changed.
    #[error("the refused commit is not the staged commit")]
    RefusedCommitNotStaged,

    /// The tree-key arm rejected an in-group signature
    /// (`09-security-model.md` §9.7.1, "Tree-key arm").
    #[error("tree-key arm: {0}")]
    TreeKey(#[from] scp_protocol::context::tree_key::TreeKeyError),

    /// A leaf map could not be read or written, or the merge it rides
    /// failed (`09-security-model.md` §9.7.1, "The leaf map").
    #[error("leaf map: {0}")]
    LeafMap(crate::leaf_map_store::LeafMapError),

    /// A member refused to install a tree it did not build
    /// (`09-security-model.md` §9.7.1, "a member that installs a tree it did
    /// not build").
    #[error("tree install: {0}")]
    TreeInstall(crate::tree_install::TreeInstallError),
}

/// Why the `signatures` field of a Commit's `side` could not be sealed or
/// opened.
///
/// `07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside
/// the block". No variant carries key or plaintext bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GovernanceSignaturesError {
    /// The field is longer than 502,532 bytes; it is refused before it is
    /// decrypted.
    #[error("signatures field is {len} bytes, above 502532")]
    TooLarge {
        /// The field's length.
        len: usize,
    },
    /// The field is not empty, though the block names no vote digest and
    /// no signature digest.
    #[error("signatures field is present, though the block names no digest")]
    PresentWithoutDigest,
    /// The field is empty, though the block names `named` digests.
    #[error("signatures field is empty, though the block names {named} digests")]
    AbsentWithDigest {
        /// The number of vote and signature digests the block names.
        named: usize,
    },
    /// The field is shorter than its nonce and tag.
    #[error("signatures field is {len} bytes, shorter than its nonce and tag")]
    TooShort {
        /// The field's length.
        len: usize,
    },
    /// The AES-256-GCM tag does not verify under the block's key and the
    /// field's additional data.
    #[error("signatures field tag does not verify")]
    TagMismatch,
    /// The decrypted plaintext is not the records and signatures the block
    /// names.
    #[error("signatures field plaintext: {0}")]
    Plaintext(#[from] scp_protocol::context::governance::wire::GovernanceWireError),
    /// The AEAD seal failed.
    #[error("signatures field AEAD: {0}")]
    Aead(String),
    /// The random source failed to draw the nonce.
    #[error("signatures field nonce: {0}")]
    Random(String),
}

/// Why a governance leaf block failed to seal or open
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 "Canonical encoding").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GovernanceLeafBlockError {
    /// The body exceeds 32,764 bytes, so no block can carry it.
    #[error("body is {len} bytes, at most 32764 fit one block")]
    BodyTooLarge {
        /// The body length.
        len: usize,
    },
    /// The block is not 21 + `ciphertext_len` bytes.
    #[error(
        "block is {len} bytes, expected {expected}",
        expected = scp_protocol::context::GOVERNANCE_LEAF_BLOCK_LEN
    )]
    WrongLength {
        /// The block length.
        len: usize,
    },
    /// The block does not start with `b"SCPG"`.
    #[error("block magic is not SCPG")]
    WrongMagic,
    /// The block's version is not one this crate accepts.
    #[error("unknown block version {0}")]
    UnknownVersion(u8),
    /// `ciphertext_len` is not 32,784.
    #[error("ciphertext_len is {0}, expected 32784")]
    WrongCiphertextLen(u32),
    /// The AES-256-GCM tag did not verify under the block's key and binding.
    #[error("block AEAD tag does not verify")]
    TagMismatch,
    /// A padding byte after the body is not zero.
    #[error("block padding is not all zero")]
    NonZeroPadding,
    /// The decrypted `body_len` exceeds 32,764.
    #[error("body_len is {0}, at most 32764")]
    BodyLenTooLarge(u32),
    /// The context id that keys the block is empty.
    #[error("context id is empty")]
    EmptyContextId,
    /// The group ID does not fit a 32-bit length.
    #[error("group id is {len} bytes, too long for the block binding")]
    GroupIdTooLong {
        /// The group ID length.
        len: usize,
    },
    /// The MLS exporter could not produce the block key.
    #[error("block key export failed: {0}")]
    KeyExport(String),
    /// The AEAD failed to encrypt, or returned a ciphertext or plaintext of
    /// another length than the block layout fixes.
    #[error("block AEAD failed: {0}")]
    Aead(String),
    /// The CSPRNG failed to produce a nonce.
    #[error("block nonce generation failed: {0}")]
    Random(String),
}

/// Why an MLS signer failed the P-256 check that every restore runs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignerDefect {
    /// The signer's scheme is not the SCP ciphersuite's signature scheme.
    #[error("signature scheme is {got}, expected {expected} (composite ML-DSA-87 and P-384)")]
    WrongScheme {
        /// The expected scheme (`MLDSA87_ECDSA_P384`), as its `Debug` name.
        expected: String,
        /// The signer's scheme, as its `Debug` name.
        got: String,
    },
    /// The signer's key bytes could not be read back, or the random source
    /// failed while a key was generated.
    #[error("signer key bytes unreadable: {0}")]
    Unreadable(String),
    /// The private key is not a 32-byte composite seed.
    #[error("private key is {0} bytes, expected a 32-byte composite seed")]
    PrivateKeyLength(usize),
    /// The public key is not a 2,689-byte composite public key.
    #[error("public key is {0} bytes, expected a 2,689-byte composite public key")]
    PublicKeyLength(usize),
    /// The seed derives no composite key.
    #[error("key derivation failed: {0}")]
    KeyPair(scp_crypto::composite::CompositeError),
    /// The seed is refused: the all-zero value, or the random source failed
    /// to draw one.
    #[error("leaf seed refused: {0}")]
    Seed(scp_crypto::seed::SeedError),
    /// The seed derives another public key than the one stored beside it.
    #[error("public key is not the key the seed derives")]
    PublicKeyMismatch,
    /// The signer's public key is not the signature key of the group's own
    /// leaf, so the group would sign with a key no member can verify.
    #[error("signer public key is not the own leaf's signature key")]
    LeafKeyMismatch,
    /// The group has no own leaf to compare the signer against.
    #[error("group has no own leaf")]
    NoOwnLeaf,
}
