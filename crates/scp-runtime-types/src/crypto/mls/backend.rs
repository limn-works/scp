//! Narrow MLS primitive backend trait.
//!
//! Introduced by commit 4 of the actor-per-context refactor (ADR-049 §6).
//!
//! # Trait split
//!
//! `MlsBackend` is the narrow MLS-primitive surface that replaces the
//! ~26-method `ContextCryptoProvider` trait. State lives on the caller's
//! `ScpMlsGroup`; methods take `&mut ScpMlsGroup` and never own state.
//!
//! The split strictly preserves RFC 9420 conformance: every method maps to a
//! single `OpenMLS` primitive with no SCP orchestration in between. The SCP
//! ciphersuite is fixed to
//! [`SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384`](scp_mls::group::SCP_CIPHERSUITE)
//! (`0xF014`, §9.5).
//!
//! # Method contracts
//!
//! - `validate_key_package`, `prepare_key_package` and `finish_key_package`
//!   are cancel-safe and side-effect-free on `ScpMlsGroup`. They construct fresh values; no
//!   caller state changes if the future is dropped mid-flight.
//! - All other mutating methods are **cancel-hostile** on `&mut ScpMlsGroup`:
//!   the group's internal epoch state may advance (via `merge_pending_commit`
//!   or `merge_staged_commit`) before the future returns. Dropping the future
//!   mid-call can leave the group in a partially-committed state. Cancel-safe
//!   wrappers live at the supervisor layer — see the saga journal for the
//!   rollback discipline.
//! - There is no dedicated rollback helper in this commit; the supervisor
//!   layer (commit ≥5) is the sole rollback point. Any rollback helper added
//!   later will be idempotent by construction (the handler must recompute
//!   rollback target state from `PerContextState`).
//!
//! # Production impl
//!
//! [`super::production_backend::ProductionMlsBackend`] delegates to the
//! existing [`scp_mls::group`] and [`scp_mls::encrypt`] free functions — the same
//! primitives the pre-refactor `NodeMlsFactory` calls today. The
//! byte-identical output test in `production_backend.rs` feeds the same input
//! to both the backend and a bare `NodeMlsFactory` and asserts equality on
//! the produced ciphertext / Welcome / Commit bytes.

use std::sync::Arc;

use async_trait::async_trait;
use openmls::prelude::LeafNodeIndex;

use super::storage_adapter::OpenMlsStorageAdapter;
use scp_clock::Clock;
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_did::DID;
use scp_mls::GovernanceLeafBlockInput;
use scp_mls::attested_key_package::KeyPackageDraft;
use scp_mls::credential::ScpCredential;
use scp_mls::encrypt::DecryptedContent;
use scp_mls::error::MlsError;
use scp_mls::group::ScpMlsGroup;

// ---------------------------------------------------------------------------
// Wrapper output types
// ---------------------------------------------------------------------------

/// Raw output of an `add_member` primitive.
///
/// Exposes the wire-serialized `commit`, `welcome`, and optional `group_info`
/// bytes that `OpenMLS` produces. Handlers (in later commits) wrap these raw
/// bytes into the richer `AddMemberOutput` the old trait produced; keeping
/// this type primitive-only is deliberate — it is the exact abstraction
/// boundary of the `MlsBackend` trait.
#[derive(Debug, Clone)]
pub struct AddMemberRaw {
    /// TLS-serialized MLS Commit message. Sent to all existing members to
    /// advance the group epoch.
    pub commit: Vec<u8>,
    /// TLS-serialized MLS Welcome message. HPKE-encrypted to the new
    /// member's `KeyPackage`; contains the group state they need.
    pub welcome: Vec<u8>,
    /// TLS-serialized MLS `GroupInfo`, if `OpenMLS` produced one. Optional per
    /// RFC 9420.
    pub group_info: Option<Vec<u8>>,
}

/// Raw output of a `remove_member` primitive.
///
/// Exposes the wire-serialized `commit` and optional `group_info` bytes that
/// `OpenMLS` produces. See [`AddMemberRaw`] for why this is primitive-only.
#[derive(Debug, Clone)]
pub struct RemoveMemberRaw {
    /// TLS-serialized MLS Commit message. Sent to remaining members.
    pub commit: Vec<u8>,
    /// TLS-serialized MLS `GroupInfo`, if `OpenMLS` produced one.
    pub group_info: Option<Vec<u8>>,
}

/// Output of `validate_key_package` — the validated bytes plus the identity
/// the validated leaf credential authenticates.
///
/// `validate_key_package` runs the full stateless `KeyPackage` validation
/// (signature / protocol / hardened-clock lifetime / SCP ciphersuite) exactly
/// once and returns both the canonical bytes of the validated `KeyPackage` and
/// the credential DID extracted from that same validated leaf. Callers use
/// `key_package_bytes` to re-serialize for storage (key package pool) and
/// `credential_did` to bind the `KeyPackage` to an expected identity — both
/// WITHOUT re-running validation or re-parsing the bytes to re-extract the DID
/// (which would re-validate the same `KeyPackage` a second time).
#[derive(Debug, Clone)]
pub struct ValidatedKeyPackage {
    /// The TLS-serialized `KeyPackage` bytes that passed validation.
    pub key_package_bytes: Vec<u8>,
    /// The DID authenticated by the validated leaf credential.
    ///
    /// Extracted from the SAME validated `KeyPackage` leaf that produced
    /// `key_package_bytes` (leaf credential → `BasicCredential` → SCP
    /// credential → `did`), so it is authenticated under the exact validation
    /// (and hardened-clock lifetime) the bytes passed. Callers compare this
    /// against the expected owner / member DID to bind the `KeyPackage` to an
    /// identity, with no second validation pass.
    pub credential_did: String,
    /// The facts the same validated leaf states: its credential, its four
    /// keys, its lifetime window, and its `0xFF01` wrapping key and `0xFF03`
    /// attestation when it carries them (§9.7.1). An add path verifies the
    /// attestation against these facts.
    pub leaf: scp_mls::keypackage_attestation::KeyPackageLeafFacts,
}

/// Output of `finish_key_package` — pairs the wire bytes with the opaque
/// signer state the caller must retain to later join from a Welcome.
#[derive(Debug, Clone)]
pub struct GeneratedKeyPackage {
    /// The TLS-serialized `KeyPackage` bytes ready for publication.
    pub key_package_bytes: Vec<u8>,
    /// Opaque signer-state handle the caller retains to join a group from a
    /// Welcome message addressed to this `KeyPackage`. The bytes are an
    /// implementation-defined serialization of the signer / provider state
    /// and MUST NOT be interpreted by callers; they are passed verbatim to
    /// [`MlsBackend::join_from_welcome`].
    ///
    /// Contains the Ed25519 signing key and `OpenMLS` in-memory storage needed
    /// to process the Welcome. Wire format is not stable across `OpenMLS`
    /// upgrades — callers persist alongside schema versioning per §17.15.3.
    pub signer_state: SignerState,
}

/// Opaque signer-state handle produced by `finish_key_package` and consumed
/// by `join_from_welcome`.
///
/// The byte layout is defined by the [`MlsBackend`] implementation. Callers
/// MUST treat the bytes as opaque and MUST NOT attempt to parse them.
///
/// The enclosed Ed25519 signing key bytes are wrapped in
/// [`zeroize::Zeroizing`] via the implementation's serialization format.
///
/// The [`std::fmt::Debug`] impl is hand-written to REDACT the private bytes:
/// it prints only the byte length, never the contents, so an accidental
/// `{:?}` of a `SignerState` (or any struct that embeds it) can never leak
/// the private signing / HPKE material into a log or panic payload.
#[derive(Clone)]
pub struct SignerState {
    /// Implementation-defined serialization of the signer + provider state.
    ///
    /// Wrapped in [`zeroize::Zeroizing`] so the private signing / HPKE
    /// material it carries is zeroed when the `SignerState` is dropped —
    /// including the transient copy made when handing a reserved KP's
    /// signer-state to `join_from_welcome`.
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SignerState {
    /// Redacted: prints the byte length, never the raw private bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerState")
            .field(
                "bytes",
                &format_args!("<redacted, {} bytes>", self.bytes.len()),
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Narrow MLS primitive surface.
///
/// Every method maps to a single RFC 9420 primitive. State flows in as
/// `&mut ScpMlsGroup` parameters; the trait owns no state. Implementations
/// are `Send + Sync` and shared across actors via `Arc<dyn MlsBackend>`.
///
/// # Cancel-safety
///
/// - `validate_key_package`, `prepare_key_package`, `finish_key_package`:
///   cancel-safe,
///   side-effect-free on external state.
/// - All other methods: cancel-hostile on `&mut ScpMlsGroup`. The supervisor
///   layer owns the rollback discipline (see saga journal).
#[async_trait]
pub trait MlsBackend: Send + Sync {
    /// Creates a new MLS group with the caller as the sole member.
    ///
    /// Wraps [`scp_mls::group::create_group`] exactly: the creator's leaf
    /// publishes `wrapping_pubkey` as its `0xFF01` (spec 09 §9.16.1).
    ///
    /// # Errors
    ///
    /// See [`MlsError`] for failure modes (credential serialization, group
    /// creation, storage).
    async fn create_group(
        &self,
        credential: &ScpCredential,
        wrapping_pubkey: &MlKem1024P384PublicKey,
    ) -> Result<ScpMlsGroup, MlsError>;

    /// Adds a member to `group` by their TLS-serialized `KeyPackage` bytes
    /// and advances the group epoch.
    ///
    /// Returns the raw Commit / Welcome / `GroupInfo` bytes per RFC 9420.
    /// The Commit carries `block`, sealed under the sending epoch's key for
    /// its context id (spec 07 §7.3.1.1).
    ///
    /// # Errors
    ///
    /// See [`MlsError`]. On failure the group state may be partially
    /// advanced — callers MUST treat this as cancel-hostile and rely on
    /// supervisor-side rollback.
    async fn add_member_raw(
        &self,
        group: &mut ScpMlsGroup,
        key_package_bytes: &[u8],
        block: &GovernanceLeafBlockInput<'_>,
    ) -> Result<AddMemberRaw, MlsError>;

    /// Removes the member at `leaf_index` from `group` and advances the
    /// group epoch. The Commit carries `block` (spec 07 §7.3.1.1).
    ///
    /// # Errors
    ///
    /// See [`MlsError`]. Cancel-hostile on `&mut ScpMlsGroup`.
    async fn remove_member_raw(
        &self,
        group: &mut ScpMlsGroup,
        leaf_index: LeafNodeIndex,
        block: &GovernanceLeafBlockInput<'_>,
    ) -> Result<RemoveMemberRaw, MlsError>;

    /// Encrypts `plaintext` as an MLS application `PrivateMessage` for the
    /// current epoch of `group`.
    ///
    /// Returns the TLS-serialized ciphertext bytes.
    ///
    /// # Errors
    ///
    /// See [`MlsError`]. `MlsError::EncryptionFailed` maps to `OpenMLS`
    /// failures (pending proposals, evicted member).
    async fn encrypt(&self, group: &mut ScpMlsGroup, plaintext: &[u8])
    -> Result<Vec<u8>, MlsError>;

    /// Decrypts an MLS `PrivateMessage` against `group`, returning a
    /// [`DecryptedContent`] discriminating Application / Commit / Proposal
    /// and carrying the sender DID.
    ///
    /// For `Commit` messages the staged commit is merged before the call
    /// returns — this matches today's `decrypt_with_sender_did` contract.
    ///
    /// # Errors
    ///
    /// See [`MlsError`].
    async fn decrypt(
        &self,
        group: &mut ScpMlsGroup,
        ciphertext: &[u8],
    ) -> Result<DecryptedContent, MlsError>;

    /// Advances the group epoch via a self-update Commit that republishes
    /// the caller's `LeafNode` with `wrapping_pubkey` (§9.16.1), the 1,665-byte
    /// MLKEM1024-P384 public key the extension carries (`09-security-model.md`
    /// §9.5). Returns the TLS-serialized
    /// Commit bytes, which carry `block` (spec 07 §7.3.1.1).
    ///
    /// # Errors
    ///
    /// See [`MlsError`]. Cancel-hostile — the epoch may advance before the
    /// future returns.
    async fn advance_epoch(
        &self,
        group: &mut ScpMlsGroup,
        wrapping_pubkey: &MlKem1024P384PublicKey,
        block: &GovernanceLeafBlockInput<'_>,
    ) -> Result<Vec<u8>, MlsError>;

    /// Validates a TLS-serialized `KeyPackage` for joinability. Does not
    /// touch any group state; callers use this before committing an add.
    ///
    /// Stateless with respect to the backend: the hardened [`Clock`] used to
    /// re-validate the accepted `Lifetime` (ADR-057 §Prereq-1) is threaded in
    /// as the `clock` parameter rather than read from backend state, so this
    /// method depends on no per-context or per-backend state (ADR-049
    /// Decision 6 / SCP-CRYPTOMOVE-000c). Callers pass the same hardened clock
    /// they inject everywhere else (never openmls's internal wall clock).
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::AddMemberFailed`] on validation failure (malformed
    /// KP, signature invalid, ciphersuite mismatch), or
    /// [`MlsError::KeyPackageLifetimeInvalid`] when the accepted `Lifetime`
    /// is expired / out of range under `clock`, keeps less than
    /// [`scp_mls::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS`] under `clock`, or
    /// has a `not_before` later than `now -`
    /// [`scp_mls::KEY_PACKAGE_MIN_NOT_BEFORE_AGE_SECS`] under `clock`
    /// (security-model spec §9.7.1, the adder; every caller is an add path).
    async fn validate_key_package(
        &self,
        key_package_bytes: &[u8],
        clock: &dyn Clock,
    ) -> Result<ValidatedKeyPackage, MlsError>;

    /// Plans a fresh `KeyPackage` for `owning_did` whose credential and
    /// `0xFF03` attestation (§9.7.1) both name the `#active` key, whose leaf
    /// carries `wrapping_pubkey` as its `0xFF01` extension, and whose lifetime
    /// is read from the backend's injected clock. The owner's `#active` key
    /// signs the draft's [`KeyPackageDraft::signing_hash`], and
    /// [`Self::finish_key_package`] builds the `KeyPackage` only when that
    /// signature verifies under the attesting key the caller names.
    ///
    /// # Errors
    ///
    /// See [`scp_mls::attested_key_package::prepare_key_package`].
    /// Side-effect-free on external state.
    async fn prepare_key_package(
        &self,
        owning_did: &DID,
        wrapping_pubkey: &MlKem1024P384PublicKey,
    ) -> Result<KeyPackageDraft, MlsError>;

    /// Verifies `signature` over `draft`'s attestation hash under
    /// `attesting_key`, then builds the `KeyPackage` with that signature in its
    /// `0xFF03` attestation and returns the TLS-serialized bytes plus an
    /// opaque signer-state handle the caller retains to later join a group
    /// from a Welcome addressed to this KP.
    ///
    /// The signature check makes the attestation verify under
    /// `attesting_key`; whether `attesting_key` is the owner's resolved
    /// `#active` key is the caller's to establish (the runtime's
    /// `KeyPackageAttestationSigner` resolves it before every mint).
    ///
    /// # Errors
    ///
    /// [`MlsError::KeyPackageAttestationSignatureInvalid`] when `signature`
    /// does not verify under `attesting_key`, nothing built; otherwise see
    /// [`KeyPackageDraft::finish`], and [`MlsError`] when the bundle does not
    /// serialize. Side-effect-free on external state.
    async fn finish_key_package(
        &self,
        draft: KeyPackageDraft,
        signature: [u8; 64],
        attesting_key: &ed25519_dalek::VerifyingKey,
    ) -> Result<GeneratedKeyPackage, MlsError>;

    /// Returns the `0xFF01` `scp_wrapping_key` (§9.16.1) of the `KeyPackage`
    /// that `signer_state` was generated for, read from the signer state's own
    /// locally built `KeyPackageBundle`, or `None` when that leaf carries no
    /// `0xFF01`. It parses no externally supplied `KeyPackage` and runs no
    /// lifetime check, so a reservation's key reads the same whenever it is
    /// asked.
    ///
    /// # Errors
    ///
    /// See [`MlsError`]: an unreadable signer state, a signer state with no
    /// bundle for its own `KeyPackage`, or an `0xFF01` that is not a valid
    /// MLKEM1024-P384 public key.
    async fn reserved_wrapping_key(
        &self,
        signer_state: &SignerState,
    ) -> Result<Option<MlKem1024P384PublicKey>, MlsError>;

    /// Joins a group from a TLS-serialized MLS Welcome message using the
    /// opaque `signer_state` previously returned by `finish_key_package`.
    ///
    /// `key_package_public_bytes` is the TLS-serialized public `KeyPackage`
    /// this signer-state was generated for. It is the single-use anchor's
    /// crypto-layer key: the implementation derives the KP's HPKE init key
    /// (the cryptographically-unique single-use element, RFC 9420 §10) from
    /// these bytes and consults the durable consumed-init-key set (see
    /// [`Self::set_consumed_init_key_store`]) BEFORE completing the join. An
    /// init key already in the set means this KP was already consumed by some
    /// join — the call is rejected with a typed error, defeating a replay at
    /// the crypto layer independent of any higher-level reservation
    /// bookkeeping. On a successful join the init key is durably added to the
    /// set. The backstop covers every join because THIS method
    /// (`MlsBackend::join_from_welcome`) is the only join primitive: the
    /// ADR-049 §9(b) 2F-residual slice deleted the legacy single-slot
    /// `NodeMlsFactory::join_from_welcome` path, which called
    /// `group::join_group_from_bytes` directly, and
    /// `scripts/check-deleted-primitives.sh` rejects its reintroduction.
    /// The production implementation FAILS CLOSED when no store has been
    /// attached — it never silently skips the check.
    ///
    /// The implementation MUST also bind `key_package_public_bytes` to the
    /// init key the Welcome actually consumes, so a mismatched
    /// `(key_package_public_bytes, signer_state)` pair cannot key the marker
    /// against an unrelated init key.
    ///
    /// # Errors
    ///
    /// See [`MlsError`]. Cancel-hostile on the caller's key material.
    /// Returns [`MlsError::KeyPackageReplay`] if the init key of the signer
    /// state's own `KeyPackage` is already in the durable consumed-init-key
    /// set, whether or not that `KeyPackage` has since expired: the production implementation checks the consumed
    /// set before any lifetime check, because the key package actor reads
    /// that variant on a confirm retry as its own completed join. For an
    /// unconsumed init key, the production implementation returns
    /// [`MlsError::KeyPackageLifetimeInvalid`] when the joiner's own
    /// `KeyPackage` is expired, not yet valid, or out of range under the
    /// injected clock, and also when openmls's internal clock rejects its
    /// `Lifetime` while the injected clock accepts it, carrying that
    /// `KeyPackage`'s bounds either way (ADR-057 §Prereq-1). It checks the
    /// injected clock before openmls's, so the error variant does not depend
    /// on which clock rejects it, and it records no consumed init key on that
    /// rejection. A mismatched `(key_package_public_bytes, signer_state)` pair
    /// is [`MlsError::WelcomeProcessingFailed`] when the signer state's own
    /// `KeyPackage` is unconsumed and current; otherwise the
    /// `KeyPackageReplay` or `KeyPackageLifetimeInvalid` for the signer
    /// state's own `KeyPackage` comes first. A mismatched pair never carries
    /// the caller `KeyPackage`'s lifetime as `KeyPackageLifetimeInvalid`.
    async fn join_from_welcome(
        &self,
        welcome_bytes: &[u8],
        signer_state: SignerState,
        key_package_public_bytes: &[u8],
    ) -> Result<ScpMlsGroup, MlsError>;

    /// Attach the durable consumed-init-key set used by
    /// [`Self::join_from_welcome`] as a crypto-layer single-use backstop.
    ///
    /// Production wires the supervisor's shared `mls_storage` here so that a
    /// second join with the same KP init key is rejected durably even if the
    /// `KeyPackageStoreActor`'s reservation bookkeeping has a bug. The
    /// production implementation requires the store to be attached before any
    /// join: with no store attached its `join_from_welcome` fails closed
    /// (deny-by-default). The default trait implementation is a no-op so a
    /// backend that does not maintain the set (a test mock) can opt out of the
    /// crypto-layer set entirely; such a backend's own `join_from_welcome`
    /// defines its single-use policy.
    fn set_consumed_init_key_store(&self, _store: Arc<dyn OpenMlsStorageAdapter>) {}
}
