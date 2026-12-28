//! MLS group lifecycle operations for SCP.
//!
//! This module implements the core group management wrapper around `OpenMLS`'s
//! `MlsGroup`. Every SCP context maps to one MLS group. The wrapper exposes
//! SCP-specific operations and hides `OpenMLS` internals behind a clean interface.
//!
//! # Operations
//!
//! - [`create_group`] — Create a new MLS group with the creator as the sole member.
//! - [`add_member`] — Add a member via their pre-published `KeyPackage`.
//! - [`remove_member`] — Remove a member by their leaf index.
//! - [`destroy_group`] — Destroy all MLS group state.
//!
//! # Ciphersuite
//!
//! All groups use `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` — no
//! ciphersuite negotiation. See ADR-001 for the rationale.

use crate::InMemoryMlsProvider;
use crate::convergent_timestamp::encode_convergent_timestamp_aad;
use crate::credential::ScpCredential;
use crate::error::{MlsError, SignerDefect};
use crate::governance_leaf_block::{COMMIT_PADDING_MULTIPLE, GovernanceLeafBlockInput, seal_block};
use crate::lifetime::{
    key_package_lifetime, validate_key_package_lifetime_for_add, validate_own_join_leaf_lifetime,
    validate_tree_leaf_lifetime_ranges,
};
use openmls::group::GroupContext;
use openmls::messages::group_info::GroupInfo;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use scp_clock::Clock;
use scp_protocol::context::ActorContextExtension;
use scp_protocol::crypto::canonical::PreimageDigest;
use tls_codec::Serialize as TlsSerializeTrait;

/// The single ciphersuite used by all SCP MLS groups.
///
/// `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` (RFC 9420 code point `0x0002`)
/// provides:
/// - DHKEM(P-256, HKDF-SHA256) for key exchange
/// - AES-128-GCM for authenticated encryption
/// - SHA-256 for hashing
/// - ECDSA P-256 with SHA-256 for digital signatures
///
/// 09 §9.5 names P-256 as SCP's one curve for signatures and key agreement.
///
/// No ciphersuite negotiation is supported. This eliminates downgrade attacks
/// and simplifies the implementation. See ADR-001 for the rationale.
pub const SCP_CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// Past epochs whose message secrets every SCP group keeps, for the 30-second
/// sender-key grace window (§9.16.2, §9.7, ADR-001 criterion 6).
pub(crate) const SCP_MAX_PAST_EPOCHS: usize = 2;

/// The join configuration SCP gives every group it creates, joins, or loads,
/// with `padding_size` set to `padding`.
///
/// openmls exposes no getter for every field of `MlsGroupJoinConfig`, and
/// `MlsGroup::set_configuration` replaces the whole configuration, so the
/// copy that changes only `padding_size` is built from these values, the
/// ones the create and join paths set (`09-security-model.md` §9.10.3
/// "Commits").
pub(crate) fn scp_join_config(padding: usize) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .max_past_epochs(SCP_MAX_PAST_EPOCHS)
        .use_ratchet_tree_extension(true)
        .padding_size(padding)
        .build()
}

/// Sets the group's MLS padding size to `padding`, changing no other setting.
///
/// Fails closed when the group's configuration is not SCP's configuration at
/// its current padding, because the replacement would then change more than
/// the padding.
pub(crate) fn set_padding(
    group: &mut MlsGroup,
    provider: &InMemoryMlsProvider,
    padding: usize,
) -> Result<(), MlsError> {
    let current = group.configuration();
    if *current != scp_join_config(current.padding_size()) {
        return Err(MlsError::UnexpectedGroupConfiguration);
    }
    group
        .set_configuration(provider.storage(), &scp_join_config(padding))
        .map_err(|e| MlsError::CommitPadding(format!("setting padding {padding}: {e}")))
}

/// Builds one Commit of this member with `authenticated_data` set to `aad`,
/// padded so its `PrivateMessage` `ciphertext` is a multiple of
/// [`COMMIT_PADDING_MULTIPLE`] (`09-security-model.md` §9.10.3 "Commits").
///
/// The padding is 4,096 only while `build` runs and is 0 again before this
/// returns, so no application message is padded. On a `build` error the
/// ephemeral AAD is cleared (openmls clears it only on success). If the
/// padding cannot be restored, a built Commit is cleared and the restore
/// error is returned.
pub(crate) fn build_own_commit<T>(
    group: &mut ScpMlsGroup,
    aad: Vec<u8>,
    build: impl FnOnce(&mut MlsGroup, &InMemoryMlsProvider, &SignatureKeyPair) -> Result<T, MlsError>,
) -> Result<T, MlsError> {
    let signer = group.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let g = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    set_padding(g, &group.provider, COMMIT_PADDING_MULTIPLE)?;
    g.set_aad(aad);
    let outcome = build(g, &group.provider, signer);
    if outcome.is_err() {
        g.set_aad(Vec::new());
    }
    match set_padding(g, &group.provider, 0) {
        Ok(()) => outcome,
        Err(restore) => match outcome {
            Ok(_) => {
                crate::leaf_signer::clear_own_pending(group).map_err(|e| {
                    MlsError::CommitPadding(format!("{restore}; clearing the built commit: {e}"))
                })?;
                Err(restore)
            }
            Err(build_error) => Err(MlsError::CommitPadding(format!(
                "{restore}; after the commit failed: {build_error}"
            ))),
        },
    }
}

/// Rejects a restored MLS group whose ciphersuite is not [`SCP_CIPHERSUITE`].
///
/// Every group restore (snapshot load, runtime provider restore) calls this
/// right after `MlsGroup::load` and before the signer check. SCP pins one
/// ciphersuite and migrates no older state (ADR-063), so a group
/// persisted under another suite fails closed.
///
/// # Errors
///
/// [`MlsError::UnsupportedCiphersuite`] naming both code points.
pub fn require_scp_ciphersuite(ciphersuite: Ciphersuite) -> Result<(), MlsError> {
    if ciphersuite == SCP_CIPHERSUITE {
        Ok(())
    } else {
        Err(MlsError::UnsupportedCiphersuite {
            expected: u16::from(SCP_CIPHERSUITE),
            got: u16::from(ciphersuite),
        })
    }
}

/// Capacity of the one buffer [`extract_p256_scalar`] encodes a signer into.
/// The named `MessagePack` encoding of a P-256 `SignatureKeyPair` is under 300
/// bytes, so the buffer never reallocates.
const SIGNER_ENCODING_CAPACITY: usize = 512;

/// Reads and checks the 32-byte P-256 private scalar of an MLS
/// `SignatureKeyPair`.
///
/// `openmls_basic_credential::SignatureKeyPair` stores an
/// `ECDSA_SECP256R1_SHA256` key as the 32-byte big-endian scalar
/// (`SigningKey::to_bytes`) and the 65-byte uncompressed public point (see its
/// `SignatureKeyPair::new`). Its `private()` accessor is `test-utils`-gated, so
/// this production path reads both halves back through the type's own `serde`
/// derive, the name-tagged `MessagePack` form the snapshot path already writes
/// (see `snapshot.rs`). A unit test cross-checks the result against the
/// `test-utils` `private()` accessor, so an upstream serde-shape change fails
/// loudly.
///
/// Checks, in order: the scheme is `SCP_CIPHERSUITE`'s signature scheme, the
/// private key is 32 bytes, the public key is 65 bytes, and
/// [`scp_crypto::p256::check_keypair`] passes, which rejects a zero scalar, a
/// scalar at or above `n`, and a public key that is not `scalar·G`. Every
/// restore site calls this, so a tampered or foreign signer fails closed.
///
/// The serialized bytes and the extracted `Vec`s are zeroized on every path;
/// the scalar is returned in [`Zeroizing`](zeroize::Zeroizing).
///
/// # Errors
///
/// [`MlsError::InvalidSigner`] with the [`SignerDefect`] that failed.
pub(crate) fn extract_p256_scalar(
    signer: &SignatureKeyPair,
) -> Result<zeroize::Zeroizing<[u8; 32]>, MlsError> {
    use zeroize::Zeroize as _;

    // The upstream `private` field is a `SecretVLBytes` that serializes through
    // `secret_bytes_as_vec` as a bare byte sequence, and `public` is a plain
    // `Vec<u8>` (neither uses `serde_bytes`), so both round-trip through
    // `rmp_serde` as u8 sequences. `signature_scheme` is ignored here; the
    // public accessor checks it.
    #[derive(serde::Deserialize)]
    struct P256ScalarExtract {
        private: Vec<u8>,
        public: Vec<u8>,
    }

    let expected_scheme = SCP_CIPHERSUITE.signature_algorithm();
    if signer.signature_scheme() != expected_scheme {
        return Err(MlsError::InvalidSigner(SignerDefect::WrongScheme {
            expected: format!("{expected_scheme:?}"),
            got: format!("{:?}", signer.signature_scheme()),
        }));
    }

    // Encode into one buffer allocated up front: a growing `Vec` frees each
    // outgrown buffer, holding part of the scalar, without wiping it. The
    // named encoding of a P-256 pair is under 300 bytes.
    let mut serialized = zeroize::Zeroizing::new(Vec::with_capacity(SIGNER_ENCODING_CAPACITY));
    rmp_serde::encode::write_named(&mut *serialized, signer)
        .map_err(|e| MlsError::InvalidSigner(SignerDefect::Unreadable(e.to_string())))?;
    if serialized.capacity() != SIGNER_ENCODING_CAPACITY {
        // The buffer reallocated, so an unwiped fragment may already be in
        // freed memory; refuse rather than report a clean extraction.
        return Err(MlsError::InvalidSigner(SignerDefect::Unreadable(format!(
            "signer encoding outgrew its {SIGNER_ENCODING_CAPACITY}-byte buffer"
        ))));
    }
    let extract: Result<P256ScalarExtract, _> = rmp_serde::from_slice(&serialized);
    drop(serialized);
    let mut extract =
        extract.map_err(|e| MlsError::InvalidSigner(SignerDefect::Unreadable(e.to_string())))?;

    let outcome = check_extracted(&extract.private, &extract.public);
    extract.private.zeroize();
    extract.public.zeroize();
    outcome
}

/// Checks that `signer` is a P-256 pair SCP can sign with.
///
/// The pair must use the `SCP_CIPHERSUITE` signature scheme, a 32-byte scalar
/// in `[1, n)`, and a 65-byte public key equal to `scalar·G`. Every site
/// outside this crate that restores or accepts a signer calls this; the scalar
/// never leaves the crate.
///
/// # Errors
///
/// [`MlsError::InvalidSigner`] with the [`SignerDefect`] that failed.
pub fn check_p256_signer(signer: &SignatureKeyPair) -> Result<(), MlsError> {
    extract_p256_scalar(signer).map(drop)
}

/// The length and key-pair checks of [`extract_p256_scalar`], split out so
/// the extracted `Vec`s are zeroized on every return path of the caller.
fn check_extracted(
    private: &[u8],
    public: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 32]>, MlsError> {
    let mut scalar = zeroize::Zeroizing::new([0u8; 32]);
    if private.len() != scalar.len() {
        return Err(MlsError::InvalidSigner(SignerDefect::PrivateKeyLength(
            private.len(),
        )));
    }
    scalar.copy_from_slice(private);
    let public: &[u8; 65] = public
        .try_into()
        .map_err(|_| MlsError::InvalidSigner(SignerDefect::PublicKeyLength(public.len())))?;
    scp_crypto::p256::check_keypair(&scalar, public)
        .map_err(|e| MlsError::InvalidSigner(SignerDefect::KeyPair(e)))?;
    Ok(scalar)
}

/// The leaf signers a replacement mint drew that the group does not sign
/// with yet.
///
/// A pending own Commit or a pending own Update proposal carries each one's
/// leaf (`09-security-model.md` §9.7.1 check 4a,
/// `17-persistence-and-storage.md` §17.9.1, "Pending leaf signers").
///
/// A caller outside this crate builds only an empty set, for a group that
/// holds none, or receives one from [`crate::snapshot::decode_signers`], which
/// decodes the set a snapshot stored. Each holds a private key, so the type
/// has no `Debug` and no `Clone`, and each key zeroizes when it drops.
pub struct PendingSigners(pub(crate) Vec<SignatureKeyPair>);

impl PendingSigners {
    /// No pending signer.
    #[must_use]
    pub const fn none() -> Self {
        Self(Vec::new())
    }

    /// The pending signers a snapshot stored.
    pub(crate) const fn from_restored(signers: Vec<SignatureKeyPair>) -> Self {
        Self(signers)
    }

    /// The pending signers, for the snapshot.
    pub(crate) fn as_slice(&self) -> &[SignatureKeyPair] {
        &self.0
    }

    /// Whether the set holds no signer.
    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Holds `signer` until a merge selects or drops it.
    pub(crate) fn hold(&mut self, signer: SignatureKeyPair) {
        self.0.push(signer);
    }

    /// Drops every pending signer, zeroizing its key.
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// Wrapper around an `OpenMLS` `MlsGroup` that enforces SCP conventions.
///
/// `ScpMlsGroup` holds the MLS group state, the provider (crypto + storage),
/// and the local member's signing key. It exposes SCP-specific lifecycle
/// operations: create, add member, remove member, destroy.
///
/// # Ownership
///
/// Each `ScpMlsGroup` owns its provider and signer. The provider contains
/// the in-memory storage for this group's MLS state. The signer is the local
/// member's P-256 signing key used for MLS commits and proposals.
///
/// See ADR-001 for the MLS wrapper design.
pub struct ScpMlsGroup {
    /// The underlying `OpenMLS` group. `None` after [`destroy_group`]
    /// drops the MLS state (tree secrets, epoch keys, etc.).
    pub(crate) group: Option<MlsGroup>,
    /// The MLS provider (crypto + storage) for this group. Its storage values
    /// are zeroized by [`destroy_group`] and whenever the provider drops.
    pub(crate) provider: InMemoryMlsProvider,
    /// The local member's P-256 signing key pair: the only copy of the private
    /// key in this group, because SCP never writes the signer into the
    /// provider's storage. `None` after [`destroy_group`] drops it. The private
    /// key is a `tls_codec::SecretVLBytes`, which zeroizes on drop, so taking the
    /// signer out wipes the key material at destruction rather than when the
    /// wrapper is dropped.
    pub(crate) signer: Option<SignatureKeyPair>,
    /// The leaf signers a replacement mint drew for a leaf that a pending own
    /// Commit or Update proposal carries (`crate::leaf_signer`). Every merge
    /// selects the signer from `signer` and these, and drops the rest.
    pub(crate) pending_signers: PendingSigners,
    /// Whether the group has been destroyed.
    pub(crate) destroyed: bool,
}

impl ScpMlsGroup {
    /// Returns a reference to the underlying `OpenMLS` `MlsGroup`.
    ///
    /// Use this for read-only inspection of group state (members, epoch, etc.).
    /// Mutable operations should go through the wrapper methods.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
    pub fn inner(&self) -> Result<&MlsGroup, MlsError> {
        self.group.as_ref().ok_or(MlsError::GroupDestroyed)
    }

    /// Returns a reference to the provider for this group.
    #[must_use]
    pub const fn provider(&self) -> &InMemoryMlsProvider {
        &self.provider
    }

    /// Returns a reference to the local member's `SignatureKeyPair`.
    ///
    /// Crate-internal: a snapshot reads the signer only beside the pending
    /// leaf signers, through
    /// [`capture_signers_and_storage`](Self::capture_signers_and_storage).
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed
    /// (destruction takes and drops the signer, and the signer zeroizes its
    /// private key on drop).
    pub(crate) fn signer_key_pair(&self) -> Result<&SignatureKeyPair, MlsError> {
        self.signer.as_ref().ok_or(MlsError::GroupDestroyed)
    }

    /// Derives this member's per-context **pseudonym routing id** (32 bytes,
    /// §9.10.4: `SHA-256("scp-pseudonym-routing-v1:" || P-256 pseudonym point)`)
    /// over the wasm-held MLS `SignatureKeyPair` (ADR-057 Option A, §9.10.4.A interim
    /// deviation).
    ///
    /// The browser has no identity key inside wasm; the only wasm-held signing key
    /// is this per-context MLS P-256 signing keypair. So — per the Alec 2026-07-16
    /// ruling (ADR-057 planning-session-10, Option A) — the browser derives its
    /// pseudonym over the MLS key via the single shared
    /// [`scp_crypto::pseudonym::derive_pseudonym`] recipe. This is
    /// **MLS-keyed, not identity-keyed**: it does NOT byte-match a native member's
    /// identity-keyed pseudonym for the same human. That is acceptable under the
    /// device-local-pseudonym model (each member announces its own address; peers
    /// record it) and is a documented, human-ruled deviation from §9.10.4.A,
    /// pending the key-to-WebCrypto move that unifies the key boundary.
    ///
    /// The private scalar NEVER leaves this method: it is extracted with
    /// `extract_p256_scalar`, fed to the derivation as the 32-byte ikm, and
    /// dropped (zeroized) here. Only the
    /// resulting routing id (a routing address, not a secret) is returned.
    ///
    /// `context_id` is the raw context-id bytes. This derives the **v1 (static)**
    /// pseudonym — the only form the transport slice wires today; v2 epoch-scoped
    /// (rotatable) derivation (§9.10.4.1) is not yet driven, so the version is
    /// fixed to [`PseudonymVersion::Static`](scp_crypto::pseudonym::PseudonymVersion::Static)
    /// internally rather than exposed as an always-static parameter.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group (and thus the signer) has
    /// been destroyed, or [`MlsError::PseudonymDerivationFailed`] if the signer
    /// fails `extract_p256_scalar` (a fail-closed guard against a non-P-256 or
    /// malformed signer; SCP groups are P-256-only per [`SCP_CIPHERSUITE`]).
    pub fn derive_pseudonym(&self, context_id: &[u8]) -> Result<[u8; 32], MlsError> {
        let signer = self.signer_key_pair()?;
        // The ikm is the MLS signer's 32-byte P-256 scalar (§9.10.4.A interim).
        let ikm = extract_p256_scalar(signer)
            .map_err(|e| MlsError::PseudonymDerivationFailed(format!("P-256 MLS signer: {e}")))?;
        // v1 (static) derivation: v2 epoch-scoped (rotatable) pseudonyms
        // (§9.10.4.1) are not yet driven by the transport slice.
        let pseudonym = scp_crypto::pseudonym::derive_pseudonym(
            &ikm,
            context_id,
            scp_crypto::pseudonym::PseudonymVersion::Static,
        );
        Ok(scp_crypto::pseudonym::pseudonym_routing_id(&pseudonym))
    }

    /// Reconstructs an `ScpMlsGroup` from its constituent parts, checking
    /// that the parts can be an SCP group.
    ///
    /// Used by the snapshot restore, the native runtime's persistent provider
    /// (ADR-057) and the Welcome join. The checks, in order: the group runs
    /// [`SCP_CIPHERSUITE`], the signer and each of `pending` pass
    /// [`check_p256_signer`], and the signer's public key is the group's own
    /// leaf signature key (spec 09 §9.5). `pending` is required: it holds the
    /// leaf signers of the group's pending own Commit and Update proposals
    /// (`17-persistence-and-storage.md` §17.9.1), [`PendingSigners::none`]
    /// for a group that has none, and the group drops each one no pending
    /// own Commit or Update proposal carries. The group's MLS padding is then set to 0, so a group persisted
    /// while a Commit was padded sends unpadded application messages
    /// (`09-security-model.md` §9.10.3 "Commits"). The signer stays beside the
    /// group and is never written to the provider's key store (every openmls
    /// signing call takes it as an argument). The resulting group is active
    /// (`destroyed = false`).
    ///
    /// # Errors
    ///
    /// [`MlsError::UnsupportedCiphersuite`] for another ciphersuite,
    /// [`MlsError::InvalidSigner`] with the [`SignerDefect`] that failed,
    /// [`MlsError::UnexpectedGroupConfiguration`] when the group's
    /// configuration is not SCP's, [`MlsError::CommitPadding`] when the
    /// padding cannot be written, or [`MlsError::LeafMap`] when a stored leaf
    /// map's key or bytes do not read
    /// ([`crate::leaf_map_store::read_leaf_maps`]).
    pub fn from_parts(
        mut group: MlsGroup,
        provider: InMemoryMlsProvider,
        signer: SignatureKeyPair,
        pending: PendingSigners,
    ) -> Result<Self, MlsError> {
        require_scp_ciphersuite(group.ciphersuite())?;
        check_p256_signer(&signer)?;
        for pending_signer in pending.as_slice() {
            check_p256_signer(pending_signer)?;
        }
        let own_leaf = group
            .own_leaf_node()
            .ok_or(MlsError::InvalidSigner(SignerDefect::NoOwnLeaf))?;
        if own_leaf.signature_key().as_slice() != signer.public() {
            return Err(MlsError::InvalidSigner(SignerDefect::LeafKeyMismatch));
        }
        set_padding(&mut group, &provider, 0)?;
        let mut assembled = Self::assemble(group, provider, signer);
        assembled.pending_signers = pending;
        // Drops every pending signer no pending own Commit or Update proposal
        // of the loaded group carries; the signer stays, since it is the own
        // leaf's key.
        crate::leaf_signer::select_signer(&mut assembled)?;
        // A live group never holds a stored leaf map that does not read, so
        // no merge meets one (§9.7.1, "The leaf map").
        crate::leaf_map_store::read_leaf_maps(&assembled).map_err(MlsError::LeafMap)?;
        Ok(assembled)
    }

    /// Builds an `ScpMlsGroup` without the [`from_parts`](Self::from_parts)
    /// checks. Production code reaches it only through `from_parts`; tests use
    /// it to build the negative fixtures the checks reject.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn from_parts_unchecked(
        group: MlsGroup,
        provider: InMemoryMlsProvider,
        signer: SignatureKeyPair,
    ) -> Self {
        Self::assemble(group, provider, signer)
    }

    const fn assemble(
        group: MlsGroup,
        provider: InMemoryMlsProvider,
        signer: SignatureKeyPair,
    ) -> Self {
        Self {
            group: Some(group),
            provider,
            signer: Some(signer),
            pending_signers: PendingSigners::none(),
            destroyed: false,
        }
    }

    /// Returns the group's current epoch number.
    ///
    /// The epoch advances with each Commit (add member, remove member, update).
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
    pub fn epoch(&self) -> Result<u64, MlsError> {
        let g = self.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
        Ok(g.epoch().as_u64())
    }

    /// Returns the group ID as bytes.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
    pub fn group_id(&self) -> Result<&[u8], MlsError> {
        let g = self.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
        Ok(g.group_id().as_slice())
    }

    /// Returns the list of group members.
    ///
    /// Each member includes their leaf index, credential, and public keys.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
    pub fn members(&self) -> Result<Vec<Member>, MlsError> {
        let g = self.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
        Ok(g.members().collect())
    }

    /// Returns the local member's own leaf index in the group tree.
    ///
    /// # Errors
    ///
    /// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
    pub fn own_leaf_index(&self) -> Result<LeafNodeIndex, MlsError> {
        let g = self.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
        Ok(g.own_leaf_index())
    }

    /// The `leaf_key_hash` of the group's own leaf: SHA-256 of the signer's
    /// 65-byte uncompressed `signature_key` (`05-contexts.md` §5.9.1).
    ///
    /// # Errors
    ///
    /// [`MlsError::GroupDestroyed`] after destruction, and
    /// [`MlsError::InvalidSigner`] when the signer's public key is not 65
    /// bytes.
    pub fn own_leaf_key_hash(&self) -> Result<[u8; 32], MlsError> {
        let public: &[u8; 65] = self.signer_key_pair()?.public().try_into().map_err(|_| {
            MlsError::InvalidSigner(SignerDefect::PublicKeyLength(
                self.signer_key_pair().map_or(0, |s| s.public().len()),
            ))
        })?;
        Ok(scp_protocol::context::governance::wire::leaf_key_hash(
            public,
        ))
    }

    /// Signs `digest`, a §9.5.1 canonical hash, under the group's own leaf
    /// key: the low-`s` RFC 6979 P-256 signature of a governance proposal
    /// or vote (`05-contexts.md` §5.9.1).
    ///
    /// The leaf key also signs MLS content, whose `SignContent` begins with
    /// `MLS 1.0 `; a [`PreimageDigest`] is only ever an SCP canonical hash
    /// under an `SCP-` separator, so this signs no MLS structure. It is
    /// private to this crate, and only [`crate::governance_sign`] calls it.
    ///
    /// # Errors
    ///
    /// [`MlsError::GroupDestroyed`] after destruction, and
    /// [`MlsError::InvalidSigner`] when the signer is not a P-256 pair SCP
    /// can sign with.
    pub(crate) fn sign_leaf_digest(&self, digest: &PreimageDigest) -> Result<[u8; 64], MlsError> {
        let scalar = extract_p256_scalar(self.signer_key_pair()?)?;
        let key = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&scalar)
            .map_err(|e| MlsError::InvalidSigner(SignerDefect::KeyPair(e)))?;
        scp_crypto::p256::sign_prehash_rfc6979(&key, digest.as_bytes())
            .map_err(|e| MlsError::InvalidSigner(SignerDefect::KeyPair(e)))
    }
}

/// Creates a new MLS group with the creator as the sole member.
///
/// The group uses [`SCP_CIPHERSUITE`]
/// (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`) and starts at epoch 0.
/// The creator's identity is embedded in the group via an [`ScpCredential`]
/// containing their DID and optional UCAN token, and the creator's `LeafNode`
/// carries the `scp_wrapping_key` extension (`0xFF01`) with `wrapping_pubkey`,
/// which every leaf of an SCP group must publish (spec 09 §9.16.1,
/// [`crate::admission`]). No `group_context` extension beyond the required
/// capabilities is set; a context group uses [`create_group_with_context`].
///
/// # Arguments
///
/// * `credential` - The creator's SCP credential (DID + optional UCAN).
/// * `wrapping_pubkey` - The creator's 65-byte P-256 wrapping public key.
/// * `clock` - The injected hardened [`Clock`] used to stamp the creator's own
///   `LeafNode` `Lifetime`, so the group leaf's freshness bounds come from the
///   SCP-layer clock rather than openmls's internal (wasm: unhardened) one
///   (ADR-057 §Prereq-1).
///
/// # Returns
///
/// An [`ScpMlsGroup`] wrapping the newly created `OpenMLS` group. The group
/// has exactly one member: the creator.
///
/// # Errors
///
/// Returns [`MlsError::CredentialSerializationFailed`] if the credential
/// cannot be serialized. Returns [`MlsError::GroupCreationFailed`] if
/// `OpenMLS` group creation fails.
///
/// See ADR-001 acceptance criterion 1, spec §9.16.1.
pub fn create_group(
    credential: &ScpCredential,
    wrapping_pubkey: &[u8; 65],
    clock: &dyn Clock,
) -> Result<ScpMlsGroup, MlsError> {
    let ext = crate::wrapping_extension::make_wrapping_key_extension(wrapping_pubkey);
    let leaf_extensions = Extensions::<LeafNode>::single(ext)
        .map_err(|e| MlsError::GroupCreationFailed(format!("wrapping key extension: {e}")))?;
    create_group_inner(credential, None, leaf_extensions, clock)
}

/// Creates a new MLS group whose `group_context` binds the SCP context
/// parameters, with the creator as the sole member.
///
/// The group carries **both** SCP extensions:
/// - the `scp_wrapping_key` `LeafNode` extension (`0xFF01`) with the creator's
///   65-byte P-256 wrapping public key, for sender key distribution (§9.16.1);
/// - the `scp_context_params` `group_context` extension (`0xFF02`) binding
///   `context_extension` into the group identity so the parameters are folded
///   into the MLS key schedule and read back identically by every member
///   (spec §5.13.3, finding FFI-02).
///
/// Every leaf declares
/// [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities),
/// which lists both extension types: `OpenMLS` rejects an Add whose leaf does
/// not support every `group_context` extension (`valn0502`). See the module
/// docs on [`context_extension`](crate::context_extension).
///
/// # Arguments
///
/// * `credential` - The creator's SCP credential (DID + optional UCAN).
/// * `wrapping_pubkey` - The creator's 65-byte P-256 wrapping public key.
/// * `context_extension` - The context parameters to commit into `group_context`.
/// * `clock` - The injected hardened [`Clock`] used to stamp the creator's own
///   `LeafNode` `Lifetime` (ADR-057 §Prereq-1).
///
/// # Errors
///
/// Returns [`MlsError::CredentialSerializationFailed`] if the credential cannot
/// be serialized, [`MlsError::ExtensionError`] if the context extension cannot
/// be canonically encoded, or [`MlsError::GroupCreationFailed`] if `OpenMLS`
/// group creation fails.
///
/// See ADR-001 acceptance criterion 1, spec §5.13.3, §9.16.1.
pub fn create_group_with_context(
    credential: &ScpCredential,
    wrapping_pubkey: &[u8; 65],
    context_extension: &ActorContextExtension,
    clock: &dyn Clock,
) -> Result<ScpMlsGroup, MlsError> {
    let group_context_extensions =
        crate::context_extension::group_context_extensions(context_extension)?;

    let leaf_ext = crate::wrapping_extension::make_wrapping_key_extension(wrapping_pubkey);
    let leaf_extensions = Extensions::<LeafNode>::single(leaf_ext)
        .map_err(|e| MlsError::GroupCreationFailed(format!("wrapping key extension: {e}")))?;

    create_group_inner(
        credential,
        Some(group_context_extensions),
        leaf_extensions,
        clock,
    )
}

/// Test-only: creates a group carrying `raw_context_params` as its `0xFF02` data.
///
/// The bytes go into the `group_context` verbatim, so a test can present a
/// group whose extension a conforming creator never writes (one that omits a
/// field, or one with an out-of-range value) to a receiver's spec §5.13.3
/// checks.
///
/// # Errors
///
/// Returns [`MlsError::ExtensionError`] if the single-element extension set
/// cannot be built, or the errors of [`create_group_with_context`].
#[cfg(any(test, feature = "testing"))]
pub fn create_group_with_raw_context_params(
    credential: &ScpCredential,
    wrapping_pubkey: &[u8; 65],
    raw_context_params: Vec<u8>,
    clock: &dyn Clock,
) -> Result<ScpMlsGroup, MlsError> {
    let extension = Extension::Unknown(
        scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID,
        UnknownExtension(raw_context_params),
    );
    let group_context_extensions = Extensions::<GroupContext>::single(extension).map_err(|e| {
        MlsError::ExtensionError(format!("building group_context extension set: {e}"))
    })?;
    let leaf_ext = crate::wrapping_extension::make_wrapping_key_extension(wrapping_pubkey);
    let leaf_extensions = Extensions::<LeafNode>::single(leaf_ext)
        .map_err(|e| MlsError::GroupCreationFailed(format!("wrapping key extension: {e}")))?;
    create_group_inner(
        credential,
        Some(group_context_extensions),
        leaf_extensions,
        clock,
    )
}

/// Shared single-member group-creation core for [`create_group`] and
/// [`create_group_with_context`].
///
/// Builds a fresh in-memory provider and signer, embeds `credential` in the MLS
/// `BasicCredential`, and creates a one-member group under [`SCP_CIPHERSUITE`].
/// The creator's leaf declares
/// [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities), and
/// the optional `group_context_extensions` and `leaf_node_extensions` are
/// attached to the create config. Capabilities are applied **before** the
/// leaf-node extensions because
/// `with_leaf_node_extensions` validates each leaf extension type against the
/// configured capabilities (`OpenMLS` `valn0107`).
///
/// Every group's `group_context` carries a `RequiredCapabilities` extension
/// listing `0xFF01` and `0xFF02` as extension types and `0xF000` as a
/// proposal type (`05-contexts.md` §5.13.3, "The type names the rule set"),
/// so openmls refuses a leaf that does not declare all three (`valn0103`,
/// RFC 9420 §7.3 and §11.1). The `0xFF02` entry is also what lets a
/// `GroupContextExtensions` proposal carry the context extension (openmls
/// `valn1001`), which every key-position Commit does. The `0xFF01` entry is
/// defence in depth behind [`crate::admission`], which requires the key to
/// be present.
/// The extension types every group requires of every leaf:
/// `scp_wrapping_key` (`0xFF01`) and `scp_context_params` (`0xFF02`).
pub(crate) const FOUNDING_REQUIRED_EXTENSION_TYPES: [ExtensionType; 2] = [
    ExtensionType::Unknown(crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE),
    ExtensionType::Unknown(scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID),
];

/// The proposal type every group requires of every leaf: `KeyHistoryAdvance`
/// (`0xF000`, `09-security-model.md` §9.18.7).
pub(crate) const FOUNDING_REQUIRED_PROPOSAL_TYPES: [ProposalType; 1] = [ProposalType::Custom(
    scp_protocol::context::key_positions::KEY_HISTORY_ADVANCE_PROPOSAL_TYPE,
)];

fn create_group_inner(
    credential: &ScpCredential,
    group_context_extensions: Option<Extensions<GroupContext>>,
    leaf_node_extensions: Extensions<LeafNode>,
    clock: &dyn Clock,
) -> Result<ScpMlsGroup, MlsError> {
    let provider = InMemoryMlsProvider::default();

    // Generate a P-256 signing key pair for the creator.
    let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())
        .map_err(|e| MlsError::GroupCreationFailed(format!("signature key generation: {e}")))?;

    // The signer is NOT written into the provider's storage. Every openmls
    // operation SCP calls takes the signer as an argument, and nothing reads a
    // stored `SignatureKeyPair` back, so a stored copy would only be a second
    // copy of the private key.

    // Serialize the SCP credential into the MLS BasicCredential identity field.
    let credential_bytes = credential.to_bytes()?;
    let basic_credential = BasicCredential::new(credential_bytes);
    let credential_with_key = CredentialWithKey {
        credential: basic_credential.into(),
        signature_key: signer.to_public_vec().into(),
    };

    // Configure the group with the SCP ciphersuite. The ratchet tree
    // extension is enabled so that Welcome messages include the full tree,
    // allowing new members to join without out-of-band tree distribution.
    // max_past_epochs(2) retains message secrets for the 2 most recent past
    // epochs in OpenMLS's MessageSecretsStore. This aligns with the 30-second
    // sender key grace window (§9.16.2, §9.7, ADR-001 criterion 6): during
    // epoch transitions, in-flight messages encrypted under a previous epoch
    // can still be decrypted. Without this, merge_staged_commit() /
    // merge_pending_commit() delete previous epoch key material immediately
    // (default max_past_epochs=0), making grace-window messages undecryptable.
    // Value 2 covers the common case of one in-flight epoch plus one safety
    // margin. The EpochGraceStore enforces the 30-second time bound at the SCP
    // layer, so retention is bounded by both count (2) and time (30s).
    // See issue #324.
    // SECURITY (ADR-057 §Prereq-1): the creator's own `LeafNode` `Lifetime` is
    // stamped from the injected hardened `Clock` — NOT openmls's internal (wasm:
    // unhardened `Date.now()`) clock. `MlsGroupCreateConfigBuilder::lifetime`
    // routes our `Lifetime::init(now - margin, now + lifetime)` (built from the
    // injected clock) into `MlsGroup::new`, so the creator's leaf freshness
    // bounds are governed by the same clock as the rest of the client. Without
    // this call the leaf would fall back to `Lifetime::default()`, which reads
    // openmls's internal clock. See `crate::lifetime`.
    let mut builder = MlsGroupCreateConfig::builder()
        .ciphersuite(SCP_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .lifetime(key_package_lifetime(clock))
        .max_past_epochs(SCP_MAX_PAST_EPOCHS);

    // Capabilities must be set before the leaf-node extensions: OpenMLS's
    // with_leaf_node_extensions validates each leaf extension type against the
    // configured capabilities (valn0107).
    let mut gc_extensions = group_context_extensions.unwrap_or_default();
    gc_extensions
        .add(Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(
                &FOUNDING_REQUIRED_EXTENSION_TYPES,
                &FOUNDING_REQUIRED_PROPOSAL_TYPES,
                &[],
            ),
        ))
        .map_err(|e| MlsError::GroupCreationFailed(format!("required capabilities: {e}")))?;
    builder = builder
        .capabilities(crate::capabilities::scp_leaf_capabilities())
        .with_group_context_extensions(gc_extensions);
    builder = builder
        .with_leaf_node_extensions(leaf_node_extensions)
        .map_err(|e| MlsError::GroupCreationFailed(format!("leaf node extensions: {e}")))?;

    let group_create_config = builder.build();

    // Create the MLS group with the creator as the sole member. The creator's
    // own `LeafNode` `Lifetime` was routed through the injected `Clock` via the
    // `.lifetime(...)` call on the create-config builder above (ADR-057
    // §Prereq-1). On the receive side, `join_group_from_bytes` switches
    // openmls's tree-leaf lifetime check off and bounds each KeyPackage-sourced
    // tree leaf to the maximum range — see `crate::lifetime`.
    let group = MlsGroup::new(
        &provider,
        &signer,
        &group_create_config,
        credential_with_key,
    )
    .map_err(|e| MlsError::GroupCreationFailed(e.to_string()))?;

    Ok(ScpMlsGroup {
        group: Some(group),
        provider,
        signer: Some(signer),
        pending_signers: PendingSigners::none(),
        destroyed: false,
    })
}

/// The result of adding a member to an MLS group.
///
/// Contains the MLS messages that must be distributed to complete the
/// add operation: a Welcome message for the new member and a Commit
/// message for existing members.
pub struct AddMemberResult {
    /// The MLS Commit message that advances the group epoch.
    /// Must be sent to all existing group members.
    pub commit: MlsMessageOut,
    /// The MLS Welcome message, HPKE-encrypted to the new member's
    /// `KeyPackage`. Contains all group state the new member needs to
    /// decrypt future messages.
    pub welcome: MlsMessageOut,
    /// Optional group info that may be needed by external parties.
    pub group_info: Option<GroupInfo>,
    /// The DID the added leaf's credential names.
    pub admitted_did: String,
    /// The `0xFF01` wrapping public key the added leaf publishes.
    pub admitted_wrapping_key: scp_protocol::crypto::hpke::p256::P256Point,
    /// The tree's leaves after the add, computed before the merge; the caller
    /// rebuilds its wrapping-key directory from them without a fallible step.
    pub members: crate::admission::MemberLeaves,
    /// [`Self::commit`] TLS-serialized before the merge, so a caller needs no
    /// fallible step after the epoch advanced.
    pub commit_bytes: Vec<u8>,
    /// [`Self::welcome`] TLS-serialized before the merge.
    pub welcome_bytes: Vec<u8>,
    /// [`Self::group_info`] TLS-serialized before the merge.
    pub group_info_bytes: Option<Vec<u8>>,
}

/// Adds a member to the group using their pre-published `KeyPackage`.
///
/// The operation produces a Commit (epoch advance) and a Welcome message.
/// The Welcome is HPKE-encrypted to the new member's `KeyPackage` and contains
/// all group state they need to participate. After this call returns
/// successfully, the pending commit has been merged and the group epoch has
/// advanced.
///
/// # Arguments
///
/// * `group` - The MLS group to add the member to. Must be active.
/// * `key_package` - The new member's pre-published `KeyPackage`, signed by
///   their P-256 key and containing their SCP credential.
/// * `block` - The governance leaf block the Commit carries in its
///   `authenticated_data` (`07-trust-validation-and-capabilities.md`
///   §7.3.1.1); an empty body sends the empty block. The Commit is padded to
///   a multiple of 4,096 bytes (§9.10.3 "Commits").
/// * `clock` - The injected hardened [`Clock`]. After openmls validates the
///   key package (which runs its own un-injectable internal `Lifetime::validate`
///   against openmls's clock), the accepted `Lifetime` is *additionally*
///   re-validated against this hardened clock — and checked for the RFC 9420
///   maximum-range bound openmls never applies (ADR-057 §Prereq-1) and for at
///   least [`KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS`](crate::lifetime::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS)
///   remaining and a `not_before` at least
///   [`KEY_PACKAGE_MIN_NOT_BEFORE_AGE_SECS`](crate::lifetime::KEY_PACKAGE_MIN_NOT_BEFORE_AGE_SECS)
///   old (security-model spec §9.7.1, the adder).
///
/// # Returns
///
/// An [`AddMemberResult`] containing the Commit and Welcome messages.
///
/// # Errors
///
/// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
/// Returns [`MlsError::AddMemberFailed`] if `OpenMLS` rejects the add operation.
/// Returns [`MlsError::KeyPackageLifetimeInvalid`] if the accepted key package's
/// `Lifetime` fails validation against the injected clock (expired, not yet
/// valid, over-long range, less than the minimum remaining lifetime, or a
/// `not_before` younger than the minimum age).
/// Returns [`MlsError::InvalidCredential`], [`MlsError::ExtensionError`] or
/// [`MlsError::LeafAdmissionRejected`] if the leaf fails SCP admission
/// ([`crate::admission`]): no SCP credential, no or a malformed `0xFF01`, a
/// `0xFF01` other than one another leaf of the DID publishes after the
/// Commit, or an 11th leaf. The Commit is admitted on the tree after it, so
/// a refusal leaves the epoch unchanged.
/// Returns [`MlsError::CommitProcessingFailed`] if serializing the Commit,
/// Welcome or `GroupInfo` fails; the epoch is unchanged.
/// Returns [`MlsError::GovernanceLeafBlock`] if the block cannot be sealed
/// (a body above 32,764 bytes, an empty context id); no Commit is built.
/// Returns [`MlsError::UnexpectedGroupConfiguration`] or
/// [`MlsError::CommitPadding`] if the Commit padding cannot be set or
/// restored; the epoch is unchanged.
/// Returns [`MlsError::MergePendingCommitFailed`] if committing fails. The
/// merge is the last step that can fail.
///
/// See ADR-001 acceptance criterion 2.
pub fn add_member(
    group: &mut ScpMlsGroup,
    key_package: KeyPackageIn,
    block: &GovernanceLeafBlockInput<'_>,
    clock: &dyn Clock,
) -> Result<AddMemberResult, MlsError> {
    add_member_with_aad(group, key_package, clock, |group| seal_block(group, block))
}

/// [`add_member`] with the Commit's `authenticated_data` produced by `aad`,
/// which runs after the key package's checks and before the Commit is built.
pub(crate) fn add_member_with_aad(
    group: &mut ScpMlsGroup,
    key_package: KeyPackageIn,
    clock: &dyn Clock,
    aad: impl FnOnce(&ScpMlsGroup) -> Result<Vec<u8>, MlsError>,
) -> Result<AddMemberResult, MlsError> {
    // Validate the key package.
    let verified_key_package = key_package
        .validate(group.provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| MlsError::AddMemberFailed(format!("key package validation: {e}")))?;

    // The leaf's own checks before openmls builds a Commit (spec 09 §9.16.1):
    // the `Lifetime` re-check against the injected hardened clock (ADR-057
    // §Prereq-1; openmls's `validate` above used its own clock), with the
    // adder's minimum remaining lifetime and minimum `not_before` age
    // (security-model spec §9.7.1), the SCP credential, and a present, valid
    // 0xFF01. Receivers run the range-only `Lifetime` check before they merge.
    let admitted = crate::admission::admit_added_leaf(
        &verified_key_package,
        crate::admission::LifetimeCheck::Adder(clock),
    )?;

    let aad = aad(group)?;

    // Add the member to the group. Returns (commit, welcome, group_info).
    // Both commit and welcome are MlsMessageOut. The Commit is pending, not
    // merged: it may also carry proposals openmls held from earlier messages.
    let (commit, welcome, group_info) = build_own_commit(group, aad, |g, provider, signer| {
        g.add_members(
            provider,
            signer,
            core::slice::from_ref(&verified_key_package),
        )
        .map_err(|e| MlsError::AddMemberFailed(e.to_string()))
    })?;

    // Both messages are serialized while the Commit is still pending, so
    // nothing after the merge can fail.
    let (admission, (commit_bytes, welcome_bytes, group_info_bytes)) =
        admit_and_merge_own_commit(group, clock, || {
            Ok((
                serialize_out(&commit, "commit")?,
                serialize_out(&welcome, "welcome")?,
                group_info
                    .as_ref()
                    .map(|gi| serialize_out(gi, "group info"))
                    .transpose()?,
            ))
        })?;

    Ok(AddMemberResult {
        commit_bytes,
        welcome_bytes,
        group_info_bytes,
        commit,
        welcome,
        group_info,
        admitted_did: admitted.did,
        admitted_wrapping_key: admitted.wrapping_key,
        members: admission.members,
    })
}

/// Admits this member's own pending Commit and merges it.
///
/// The pending Commit passes the admission a receiver runs
/// ([`crate::admission::admit_staged_commit`]) on the tree after the Commit,
/// so a Commit this member sends is one every honest receiver accepts. This
/// covers proposals openmls folded in from earlier messages, not only the
/// operation the caller asked for. `before_merge` runs after admission and
/// before the merge (the caller serializes its outgoing messages there). A
/// refusal or a `before_merge` error clears the pending Commit, so the group
/// stays on its epoch; the merge is the last fallible step.
///
/// # Errors
///
/// Any admission or `before_merge` error (after the pending Commit is cleared),
/// [`MlsError::CommitProcessingFailed`] if openmls holds no pending Commit or
/// cannot clear a refused one, [`MlsError::InvalidSigner`] if the Commit's
/// `UpdatePath` leaf carries a key the group holds no key pair for
/// (`crate::leaf_signer`), or [`MlsError::MergePendingCommitFailed`].
pub(crate) fn admit_and_merge_own_commit<T>(
    group: &mut ScpMlsGroup,
    clock: &dyn Clock,
    before_merge: impl FnOnce() -> Result<T, MlsError>,
) -> Result<(crate::admission::CommitAdmission, T), MlsError> {
    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let admission = {
        let staged = g.pending_commit().ok_or_else(|| {
            MlsError::CommitProcessingFailed("openmls staged no pending commit".to_owned())
        })?;
        crate::admission::admit_staged_commit(
            g,
            staged,
            g.own_leaf_index(),
            crate::admission::LifetimeCheck::Adder(clock),
        )
    };
    match admission.and_then(|a| before_merge().map(|t| (a, t))) {
        Ok(admitted) => {
            crate::leaf_signer::merge_own_pending(group)?;
            Ok(admitted)
        }
        Err(refusal) => {
            crate::leaf_signer::clear_own_pending(group).map_err(|e| {
                MlsError::CommitProcessingFailed(format!("clearing a refused commit: {e}"))
            })?;
            Err(refusal)
        }
    }
}

/// TLS-serializes `message` (named `what` in the error).
pub(crate) fn serialize_out<M: TlsSerializeTrait>(
    message: &M,
    what: &str,
) -> Result<Vec<u8>, MlsError> {
    message
        .tls_serialize_detached()
        .map_err(|e| MlsError::CommitProcessingFailed(format!("serializing {what}: {e}")))
}

/// Adds a member, binding a **convergent committer timestamp** into the Commit's
/// MLS AAD so existing members recover it authenticated (ADR-057).
///
/// Identical to [`add_member`] except it sets the group's ephemeral AAD to the
/// 13-byte convergent-timestamp blob
/// ([`encode_convergent_timestamp_aad`])
/// immediately before delegating. openmls folds that AAD into the Commit's
/// `FramedContent.authenticated_data`, which is covered by the committer's leaf
/// signature (and, under the `PURE_CIPHERTEXT` policy, the AEAD tag), so an
/// existing member reading the value back from [`decrypt_with_membership_changes`](crate::encrypt::decrypt_with_membership_changes)
/// gets it authenticated — not trusted on the wire. The added member does not
/// need the AAD: its copy of the timestamp already rides inside the replayed
/// event log.
///
/// # AAD lifecycle
///
/// openmls's `set_aad` is ephemeral — it is reset automatically only on an API
/// call that *successfully* returns an `MlsMessageOut`. This function therefore
/// **clears the AAD on error** so a failed add cannot leak the timestamp into a
/// subsequent unrelated send/commit on the same group.
///
/// This path carries the timestamp blob, not a governance leaf block, in the
/// Commit's `authenticated_data`; the Commit is padded like every other
/// (§9.10.3 "Commits"). ADR-066 decision 9 and §7.3.1.1 "Timestamps" retire
/// the blob; story RCTX-043 deletes this builder and the blob.
///
/// # Arguments
///
/// * `group` - The MLS group to add the member to. Must be active.
/// * `key_package` - The new member's pre-published `KeyPackage`.
/// * `clock` - The injected hardened [`Clock`] for the `Lifetime` re-validation
///   [`add_member`] performs (ADR-057 §Prereq-1).
/// * `timestamp_secs` - The convergent committer timestamp (Unix seconds) to bind
///   into the Commit AAD. The committer stamps the same value on its own
///   `MemberJoined` leaf.
///
/// # Errors
///
/// Same as [`add_member`] less the block errors. On any error the ephemeral
/// AAD is cleared before the error is returned.
pub fn add_member_with_convergent_timestamp(
    group: &mut ScpMlsGroup,
    key_package: KeyPackageIn,
    clock: &dyn Clock,
    timestamp_secs: u64,
) -> Result<AddMemberResult, MlsError> {
    add_member_with_aad(group, key_package, clock, |_| {
        Ok(encode_convergent_timestamp_aad(timestamp_secs).to_vec())
    })
}

/// Extracts the SCP DID embedded in a fully-validated `KeyPackage`'s leaf
/// credential.
///
/// Runs `OpenMLS`'s full [`KeyPackageIn::validate`] — which verifies the leaf
/// node signature, the key package signature, the protocol version, and the
/// `Lifetime` — and only then reads the `BasicCredential` from the verified
/// leaf node and parses it as an [`ScpCredential`] to recover the DID. The
/// returned DID is therefore cryptographically authenticated: it is bound to a
/// leaf node whose signature has been checked against the key package's own
/// signature key, not merely deserialized from untrusted bytes. This lets a
/// driver name the member a key package belongs to *before* consuming the
/// package in [`add_member`], so the membership record and the MLS leaf cannot
/// disagree.
///
/// This is the standalone counterpart of the credential extraction
/// `add_member` and `decrypt_with_sender_did` already perform internally; it
/// exists so an in-browser participant driver (ADR-057) can read the joiner's
/// DID off the wire-delivered key package without trusting a separately
/// supplied DID. Because validation is identical to the one `add_member`
/// performs, a key package this function accepts is one `add_member` will also
/// accept (and vice versa) — there is no weaker "advisory" window.
///
/// # Arguments
///
/// * `key_package` - The wire-delivered key package to authenticate and read.
/// * `protocol_version` - The MLS protocol version to validate against.
/// * `clock` - The injected hardened [`Clock`]. The accepted `Lifetime` is
///   re-validated against it (and the RFC 9420 max-range bound enforced) after
///   openmls's own validation, so this function accepts exactly the key packages
///   [`add_member`] accepts — preserving the "no weaker advisory window"
///   equivalence documented above (ADR-057 §Prereq-1).
///
/// # Errors
///
/// Returns [`MlsError::AddMemberFailed`] if the key package fails validation
/// (bad signature, wrong protocol version, or an invalid/expired `Lifetime`),
/// [`MlsError::KeyPackageLifetimeInvalid`] if the accepted `Lifetime` fails
/// validation against the injected clock, including the add-side minimum
/// remaining lifetime, or
/// [`MlsError::CredentialSerializationFailed`] if the validated leaf
/// credential is not a parseable SCP `BasicCredential`.
pub fn key_package_in_did(
    key_package: &KeyPackageIn,
    protocol_version: ProtocolVersion,
    clock: &dyn Clock,
) -> Result<String, MlsError> {
    // A fresh in-memory provider supplies the crypto backend for validation;
    // it holds no group state and is discarded.
    let provider = InMemoryMlsProvider::default();
    let verified = key_package
        .clone()
        .validate(provider.crypto(), protocol_version)
        .map_err(|e| MlsError::AddMemberFailed(format!("key package validation: {e}")))?;

    // SECURITY (ADR-057 §Prereq-1): mirror the hardened-clock re-validation
    // `add_member` performs, so the DID this function authenticates belongs to a
    // key package `add_member` will also accept (and vice versa).
    validate_key_package_lifetime_for_add(verified.life_time(), clock)?;

    let credential = verified.leaf_node().credential().clone();
    let basic = BasicCredential::try_from(credential).map_err(|e| {
        MlsError::CredentialSerializationFailed(format!("extracting BasicCredential: {e}"))
    })?;
    let scp_cred = ScpCredential::from_bytes(basic.identity())?;
    Ok(scp_cred.did)
}

/// The result of removing a member from an MLS group.
///
/// Contains the Commit message that must be distributed to remaining members
/// to advance the epoch and ratchet to new key material.
pub struct RemoveMemberResult {
    /// The MLS Commit message that advances the group epoch.
    /// Must be sent to all remaining group members. The removed member
    /// cannot derive new epoch keys from this Commit.
    pub commit: MlsMessageOut,
    /// Optional group info.
    pub group_info: Option<GroupInfo>,
    /// [`Self::commit`] TLS-serialized before the merge.
    pub commit_bytes: Vec<u8>,
    /// [`Self::group_info`] TLS-serialized before the merge.
    pub group_info_bytes: Option<Vec<u8>>,
    /// The tree's leaves after the remove, computed before the merge; the
    /// caller rebuilds its wrapping-key directory from them without a fallible
    /// step.
    pub members: crate::admission::MemberLeaves,
}

/// Removes a member from the group by their leaf index.
///
/// The operation produces a Commit that advances the epoch. All remaining
/// members ratchet to new key material. The removed member cannot derive
/// new epoch keys. Cost is O(log n) via MLS tree structure.
///
/// After this call returns successfully, the pending commit has been merged
/// and the group epoch has advanced.
///
/// # Arguments
///
/// * `group` - The MLS group to remove the member from. Must be active.
/// * `leaf_index` - The leaf index of the member to remove. Obtain this from
///   the group's member list via [`ScpMlsGroup::members`].
/// * `clock` - The injected hardened [`Clock`] for the admission of any Add
///   openmls folds into the Commit from earlier proposals.
///
/// # Returns
///
/// A [`RemoveMemberResult`] containing the Commit message and the tree's
/// leaves after the remove.
///
/// # Errors
///
/// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed.
/// Returns [`MlsError::RemoveMemberFailed`] if `OpenMLS` rejects the remove
/// operation (e.g., invalid leaf index, removing self).
/// Returns any [`crate::admission`] error, with the Commit cleared and the
/// epoch unchanged, if the Commit fails admission.
/// Returns [`MlsError::GovernanceLeafBlock`],
/// [`MlsError::UnexpectedGroupConfiguration`] or [`MlsError::CommitPadding`]
/// as [`add_member`] does.
/// Returns [`MlsError::MergePendingCommitFailed`] if committing fails.
///
/// See ADR-001 acceptance criterion 3.
pub fn remove_member(
    group: &mut ScpMlsGroup,
    leaf_index: LeafNodeIndex,
    block: &GovernanceLeafBlockInput<'_>,
    clock: &dyn Clock,
) -> Result<RemoveMemberResult, MlsError> {
    let aad = seal_block(group, block)?;

    // Remove the member. Returns (commit, optional_welcome, group_info).
    let (commit, _welcome, group_info) = build_own_commit(group, aad, |g, provider, signer| {
        g.remove_members(provider, signer, core::slice::from_ref(&leaf_index))
            .map_err(|e| MlsError::RemoveMemberFailed(e.to_string()))
    })?;

    // Admit the pending commit on the tree after it, then merge it to advance
    // the group epoch locally.
    let (admission, (commit_bytes, group_info_bytes)) =
        admit_and_merge_own_commit(group, clock, || {
            Ok((
                serialize_out(&commit, "remove commit")?,
                group_info
                    .as_ref()
                    .map(|gi| serialize_out(gi, "remove group info"))
                    .transpose()?,
            ))
        })?;

    Ok(RemoveMemberResult {
        commit,
        group_info,
        commit_bytes,
        group_info_bytes,
        members: admission.members,
    })
}

/// The result of resetting a member: one Commit that removes the member's
/// leaf and adds a fresh leaf of the same DID, and the Welcome for that leaf.
pub struct ResetMemberResult {
    /// The Commit TLS-serialized before the merge. Every member but the reset
    /// one processes it; it is the only Commit the reset produces.
    pub commit_bytes: Vec<u8>,
    /// The Welcome for the fresh leaf, TLS-serialized before the merge.
    pub welcome_bytes: Vec<u8>,
    /// The group info, TLS-serialized before the merge, when openmls made one.
    pub group_info_bytes: Option<Vec<u8>>,
    /// The DID both the removed and the added leaf name.
    pub admitted_did: String,
    /// The tree's leaves after the Commit, computed before the merge.
    pub members: crate::admission::MemberLeaves,
}

/// Resets a member: removes the leaf at `leaf_index` and adds a leaf from
/// `key_package` in ONE Commit.
///
/// Spec 07 §7.3.1.1 step 1.6: `ResetMember` for X carries one Remove of X's
/// leaf and one Add of a leaf that binds X; ADR-066 decision 11: no action
/// spans two Commits.
///
/// The key package passes the adder's checks of [`add_member`] before openmls
/// builds anything, and its credential DID must equal the DID of the leaf it
/// replaces, so a reset cannot swap one identity's leaf for another's. Every
/// check runs before the Commit is staged; a refusal leaves the epoch
/// unchanged.
///
/// # Errors
///
/// - [`MlsError::AddMemberFailed`] if the key package fails validation, or
///   openmls cannot build the Commit;
/// - [`MlsError::InvalidCredential`], [`MlsError::ExtensionError`] or
///   [`MlsError::LeafAdmissionRejected`] if the key package's leaf fails SCP
///   admission;
/// - [`MlsError::MemberNotFound`] if no leaf occupies `leaf_index`;
/// - [`MlsError::InvalidCredential`] if the key package names a DID other
///   than the removed leaf's;
/// - [`MlsError::GroupDestroyed`] if the group has been destroyed;
/// - [`MlsError::GovernanceLeafBlock`],
///   [`MlsError::UnexpectedGroupConfiguration`] or [`MlsError::CommitPadding`]
///   as [`add_member`] returns them;
/// - any admission or serialization error of the staged Commit, after which
///   the pending Commit is cleared and the epoch is unchanged;
/// - [`MlsError::MergePendingCommitFailed`] if committing fails.
pub fn reset_member(
    group: &mut ScpMlsGroup,
    leaf_index: LeafNodeIndex,
    key_package: KeyPackageIn,
    block: &GovernanceLeafBlockInput<'_>,
    clock: &dyn Clock,
) -> Result<ResetMemberResult, MlsError> {
    let verified_key_package = key_package
        .validate(group.provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| MlsError::AddMemberFailed(format!("key package validation: {e}")))?;
    let admitted = crate::admission::admit_added_leaf(
        &verified_key_package,
        crate::admission::LifetimeCheck::Adder(clock),
    )?;

    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;

    let removed = g
        .member_at(leaf_index)
        .ok_or_else(|| MlsError::MemberNotFound(leaf_index.u32()))?;
    let removed_basic = BasicCredential::try_from(removed.credential).map_err(|e| {
        MlsError::CredentialSerializationFailed(format!("extracting BasicCredential: {e}"))
    })?;
    let removed_did = ScpCredential::from_bytes(removed_basic.identity())?.did;
    if removed_did != admitted.did {
        return Err(MlsError::InvalidCredential(format!(
            "a reset of {removed_did} cannot add a leaf of {}",
            admitted.did
        )));
    }

    let aad = seal_block(group, block)?;

    // One Commit holding the Remove and the Add. The Commit is pending, not
    // merged, and may also carry proposals openmls held from earlier messages.
    let messages = build_own_commit(group, aad, |g, provider, signer| {
        g.swap_members(
            provider,
            signer,
            core::slice::from_ref(&leaf_index),
            core::slice::from_ref(&verified_key_package),
        )
        .map_err(|e| MlsError::AddMemberFailed(e.to_string()))
    })?;

    let (admission, (commit_bytes, welcome_bytes, group_info_bytes)) =
        admit_and_merge_own_commit(group, clock, || {
            Ok((
                serialize_out(&messages.commit, "reset commit")?,
                serialize_out(&messages.welcome, "reset welcome")?,
                messages
                    .group_info
                    .as_ref()
                    .map(|gi| serialize_out(gi, "reset group info"))
                    .transpose()?,
            ))
        })?;

    Ok(ResetMemberResult {
        commit_bytes,
        welcome_bytes,
        group_info_bytes,
        admitted_did: admitted.did,
        members: admission.members,
    })
}

/// Destroys all MLS group state.
///
/// After destruction, the group cannot be used for any operation. All tree
/// secrets, epoch key schedules, and application key material are released.
/// Historical messages encrypted under this group become physically unreadable
/// once the in-memory state is dropped.
///
/// This is the operation triggered by ephemeral context closure (spec
/// section 9.7.2).
///
/// # Arguments
///
/// * `group` - The MLS group to destroy.
///
/// # Errors
///
/// Returns [`MlsError::GroupDestroyed`] if the group has already been
/// destroyed.
///
/// See ADR-001 acceptance criterion 9.
pub fn destroy_group(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    if group.destroyed {
        return Err(MlsError::GroupDestroyed);
    }

    // Eagerly drop cryptographic state. `Option::take` moves the value out,
    // leaving `None`, and the taken value is dropped at the end of the
    // statement. This releases:
    //   - MlsGroup: tree secrets, epoch key schedules, ratchet state, zeroized on
    //     drop: openmls's `Secret` and `AeadKey`, and `openmls_traits`
    //     0.6.0's `HpkePrivateKey`, hold a `tls_codec::SecretVLBytes`
    //   - SignatureKeyPair: P-256 private scalar, zeroized on drop by `SecretVLBytes`
    drop(group.group.take());
    drop(group.signer.take());
    group.pending_signers.clear();

    // The provider's storage holds HPKE key pairs, epoch and message secrets,
    // and key packages. Replacing the provider with a fresh empty one drops the
    // old one, and its `InMemoryMlsStorage`'s `Drop` zeroizes every value present
    // then, once. Values openmls replaced or deleted during the group's life
    // were freed earlier, and in a shipped artifact the wiping global allocator
    // zeroed each one as it was freed (security model spec §9.15, freed heap
    // memory). The provider's random source (`OsRand`) keeps no seed, so no
    // generator state survives from which the secrets openmls drew through
    // `rand()` could be regenerated. HPKE encapsulation randomness is drawn
    // through `crypto()` instead, and hpke-rs holds that generator's state on
    // the stack, which §9.15 lists as a limit (see the `provider` module doc).
    group.provider = InMemoryMlsProvider::default();

    // Mark the group as destroyed so all future operations are rejected.
    group.destroyed = true;

    Ok(())
}

/// Generates a `KeyPackage` for a participant, suitable for offline member
/// addition to a group created by [`create_group`].
///
/// The `KeyPackage` is signed by the participant's P-256 key, contains their
/// SCP credential, and uses [`SCP_CIPHERSUITE`]. Its `LeafNode` declares
/// [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities) and
/// carries the `scp_wrapping_key` extension with `wrapping_pubkey`, which SCP
/// admission requires of every added leaf (spec 09 §9.16.1,
/// [`crate::admission`]). It builds the same `KeyPackage` as
/// [`generate_key_package_with_context_params`], since every SCP leaf declares
/// one capability set.
///
/// # Arguments
///
/// * `credential` - The participant's SCP credential (DID + optional UCAN).
/// * `wrapping_pubkey` - The participant's 65-byte P-256 wrapping public key.
/// * `clock` - The injected hardened [`Clock`] used to stamp the key package's
///   `Lifetime` (ADR-057 §Prereq-1), so the published freshness bounds come
///   from the SCP-layer clock rather than openmls's internal one.
///
/// # Returns
///
/// A tuple of (`KeyPackageBundle`, `SignatureKeyPair`, `InMemoryMlsProvider`).
/// The `KeyPackageBundle` contains the public `KeyPackage` that should be
/// published, plus private keys stored in the provider. The provider and
/// signer must be retained by the participant to later join a group via a
/// Welcome message.
///
/// # Errors
///
/// Returns [`MlsError::CredentialSerializationFailed`] if the credential
/// cannot be serialized.
/// Returns [`MlsError::KeyPackageGenerationFailed`] if key package
/// generation fails.
pub fn generate_key_package(
    credential: &ScpCredential,
    wrapping_pubkey: &[u8; 65],
    clock: &dyn Clock,
) -> Result<(KeyPackageBundle, SignatureKeyPair, InMemoryMlsProvider), MlsError> {
    generate_key_package_inner(
        credential,
        Some(wrapping_leaf_extensions(wrapping_pubkey)?),
        clock,
    )
}

/// A `KeyPackage` whose leaf declares `0xFF01` but carries no wrapping key:
/// the shape SCP admission must refuse, for tests of that refusal here and in
/// the drivers that call admission.
///
/// # Errors
///
/// [`MlsError`] on any openmls key-package failure.
#[cfg(any(test, feature = "testing"))]
pub fn generate_key_package_without_wrapping_key(
    credential: &ScpCredential,
    clock: &dyn Clock,
) -> Result<(KeyPackageBundle, SignatureKeyPair, InMemoryMlsProvider), MlsError> {
    generate_key_package_inner(credential, None, clock)
}

fn wrapping_leaf_extensions(wrapping_pubkey: &[u8; 65]) -> Result<Extensions<LeafNode>, MlsError> {
    let ext = crate::wrapping_extension::make_wrapping_key_extension(wrapping_pubkey);
    Extensions::<LeafNode>::single(ext)
        .map_err(|e| MlsError::KeyPackageGenerationFailed(format!("wrapping key extension: {e}")))
}

/// Generates a `KeyPackage` for joining an SCP **context** group (one whose
/// `group_context` carries the `scp_context_params` extension, `0xFF02`).
///
/// The generated `KeyPackage`'s `LeafNode` declares
/// [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities), which
/// lists both SCP extension types (`0xFF01` + `0xFF02`), and carries the
/// `scp_wrapping_key` (`0xFF01`) `LeafNode` extension with the participant's
/// wrapping public key.
///
/// The `0xFF02` capability declaration is **required** to join a context group:
/// `OpenMLS` rejects an Add proposal (RFC 9420 §12.1.8.2, `valn0502`) unless the
/// joiner's leaf supports every extension present in the group's `group_context`
/// — including the `scp_context_params` extension.
///
/// # Capability vs. leaf extension
///
/// The `0xFF02` *capability* — a support declaration in the leaf's
/// [`Capabilities`] — is what `valn0502` checks, and it requires **no** key
/// material. The `0xFF01` *leaf extension* — the 65-byte wrapping public key —
/// is what lets other members HPKE-seal sender keys to this member (§9.16.1),
/// and SCP admission ([`crate::admission`]) refuses any added leaf without it.
///
/// # Arguments
///
/// * `credential` - The participant's SCP credential (DID + optional UCAN).
/// * `wrapping_pubkey` - The participant's 65-byte P-256 wrapping public key.
/// * `clock` - The injected hardened [`Clock`] used to stamp the `KeyPackage`
///   `Lifetime` (ADR-057 §Prereq-1).
///
/// # Errors
///
/// Returns [`MlsError::CredentialSerializationFailed`] if the credential cannot
/// be serialized, or [`MlsError::KeyPackageGenerationFailed`] if key package
/// generation fails.
///
/// See spec §5.13.3, §9.16.1.
pub fn generate_key_package_with_context_params(
    credential: &ScpCredential,
    wrapping_pubkey: &[u8; 65],
    clock: &dyn Clock,
) -> Result<(KeyPackageBundle, SignatureKeyPair, InMemoryMlsProvider), MlsError> {
    // The leaf declares `scp_leaf_capabilities`, whose 0xFF02 entry satisfies
    // valn0502 for a context group, and carries the 0xFF01 leaf extension.
    generate_key_package_inner(
        credential,
        Some(wrapping_leaf_extensions(wrapping_pubkey)?),
        clock,
    )
}

/// Shared `KeyPackage` generation core for [`generate_key_package`] and
/// [`generate_key_package_with_context_params`].
///
/// Builds a fresh in-memory provider and signer, embeds `credential`, and
/// generates a single-use `KeyPackage` under [`SCP_CIPHERSUITE`] whose leaf
/// declares [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities)
/// and carries the optional leaf-node extensions.
fn generate_key_package_inner(
    credential: &ScpCredential,
    leaf_node_extensions: Option<Extensions<LeafNode>>,
    clock: &dyn Clock,
) -> Result<(KeyPackageBundle, SignatureKeyPair, InMemoryMlsProvider), MlsError> {
    let provider = InMemoryMlsProvider::default();

    let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())
        .map_err(|e| MlsError::KeyPackageGenerationFailed(format!("signer generation: {e}")))?;

    let credential_bytes = credential.to_bytes()?;
    let basic_credential = BasicCredential::new(credential_bytes);
    let credential_with_key = CredentialWithKey {
        credential: basic_credential.into(),
        signature_key: signer.to_public_vec().into(),
    };

    let mut builder =
        KeyPackage::builder().leaf_node_capabilities(crate::capabilities::scp_leaf_capabilities());

    if let Some(leaf_extensions) = leaf_node_extensions {
        builder = builder.leaf_node_extensions(leaf_extensions);
    }

    // SECURITY (ADR-057 §Prereq-1): the KeyPackage `Lifetime`
    // (`not_before`/`not_after`) is stamped from the injected hardened `Clock`,
    // NOT openmls's internal clock. `KeyPackageBuilder::key_package_lifetime`
    // routes our `Lifetime::init(now - margin, now + lifetime)` (built from the
    // injected clock via `crate::lifetime::key_package_lifetime`) into
    // `build()`, so the published freshness bounds are governed by the same
    // clock as the rest of the client. Without this call `build()` falls back to
    // `Lifetime::default()` → `Lifetime::new()`, which reads openmls's INTERNAL
    // clock — under the wasm `js` feature `web_time::SystemTime`, an
    // attacker-overridable `Date.now()`. Generation is fully routed. The add paths
    // (add_member / key_package_in_did) re-validate
    // accepted `Lifetime`s against the injected clock with the add-side minimum,
    // a received Add (Commit or Proposal) is checked for range only, against no
    // clock, and
    // `join_group_from_bytes` checks only the range of every other member's
    // KeyPackage-sourced Welcome tree leaf, against no clock, and checks the
    // joiner's own leaf against `own_clock` (see `crate::lifetime` module
    // docs).
    let key_package_bundle = builder
        .key_package_lifetime(key_package_lifetime(clock))
        .build(SCP_CIPHERSUITE, &provider, &signer, credential_with_key)
        .map_err(|e| MlsError::KeyPackageGenerationFailed(e.to_string()))?;

    Ok((key_package_bundle, signer, provider))
}

/// Joins a group from a Welcome message received after being added.
///
/// The new member processes the Welcome message to reconstruct the group
/// state and become an active participant. The Welcome contains all group
/// state the new member needs to decrypt future messages.
///
/// # Arguments
///
/// * `welcome` - A reference to the Welcome message (as `MlsMessageOut`)
///   from the add operation's [`AddMemberResult`].
/// * `provider` - The MLS provider that holds the new member's key material
///   (from [`generate_key_package`]).
/// * `signer` - The new member's signing key pair (from [`generate_key_package`]).
/// * `own_clock` - The injected clock. It reaches only the joiner's own leaf;
///   other members' tree leaves are checked for range only (see
///   [`join_group_from_bytes`]).
///
/// # Returns
///
/// An [`ScpMlsGroup`] wrapping the joined group.
///
/// # Errors
///
/// The same cases as [`join_group_from_bytes`], plus a serialization failure:
///
/// - [`MlsError::WelcomeProcessingFailed`] if the Welcome message cannot be
///   serialized, deserialized or processed, or if the joined group's own leaf
///   is missing or not KeyPackage-sourced.
/// - [`MlsError::KeyPackageLifetimeInvalid`] if the joiner's own `KeyPackage`
///   `Lifetime` is expired or not yet valid under `own_clock`, or its range is
///   empty, inverted or over the maximum.
/// - [`MlsError::TreeLeafLifetimeRangeInvalid`] if another member's
///   KeyPackage-sourced tree leaf has an empty or inverted range (`not_after`
///   not later than `not_before`) or a range over the maximum.
///
/// On every error the joined group is dropped and never adopted.
pub fn join_group(
    welcome: &MlsMessageOut,
    provider: InMemoryMlsProvider,
    signer: SignatureKeyPair,
    own_clock: &dyn Clock,
) -> Result<ScpMlsGroup, MlsError> {
    let serialized = welcome
        .tls_serialize_detached()
        .map_err(|e| MlsError::WelcomeProcessingFailed(format!("serializing welcome: {e}")))?;
    join_group_from_bytes(&serialized, provider, signer, own_clock)
}

/// Joins a group from TLS-serialized Welcome bytes.
///
/// This is the cross-process variant of [`join_group`]: the Welcome message
/// arrives as raw bytes (e.g., from a relay or FFI boundary) rather than as
/// an `MlsMessageOut` reference.
///
/// # Arguments
///
/// * `welcome_bytes` - TLS-serialized MLS Welcome message.
/// * `provider` - The MLS provider holding the key package's private state
///   (from [`generate_key_package`]).
/// * `signer` - The new member's signing key pair (from [`generate_key_package`]).
/// * `own_clock` - The injected clock. It reaches only the joiner's own leaf,
///   whose `KeyPackage` `Lifetime` must be current under it. Other members'
///   tree leaves are checked for range only and read no clock (ADR-057
///   §Prereq-1).
///
/// # Returns
///
/// An [`ScpMlsGroup`] wrapping the joined group.
///
/// # Errors
///
/// Each variant names one party's leaf (ADR-057 §Prereq-1):
///
/// - [`MlsError::WelcomeProcessingFailed`] if the Welcome message cannot be
///   deserialized or processed, or if the joined group's own leaf is missing
///   or not KeyPackage-sourced.
/// - [`MlsError::KeyPackageLifetimeInvalid`] if the joiner's own `KeyPackage`
///   `Lifetime` is expired or not yet valid under `own_clock`, or its range is
///   empty, inverted or over the maximum. The own leaf is checked first and
///   never yields the tree-leaf variant.
/// - [`MlsError::TreeLeafLifetimeRangeInvalid`] if another member's
///   KeyPackage-sourced tree leaf has an empty or inverted range (`not_after`
///   not later than `not_before`) or a range over
///   [`KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS`](crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS).
///   Another member's expired or not-yet-valid tree leaf is accepted (RFC 9420
///   §7.3).
///
/// On every error the joined group is dropped and never adopted.
pub fn join_group_from_bytes(
    welcome_bytes: &[u8],
    provider: InMemoryMlsProvider,
    signer: SignatureKeyPair,
    own_clock: &dyn Clock,
) -> Result<ScpMlsGroup, MlsError> {
    let welcome_in = crate::wire::parse_mls_message_in(welcome_bytes)
        .map_err(|e| MlsError::WelcomeProcessingFailed(format!("deserializing welcome: {e}")))?;

    // Extract the Welcome from the MlsMessageIn body.
    let welcome_body = welcome_in.extract();
    let MlsMessageBodyIn::Welcome(welcome) = welcome_body else {
        return Err(MlsError::WelcomeProcessingFailed(
            "message is not a Welcome".to_string(),
        ));
    };

    // The join config must MIRROR create_group's MlsGroupCreateConfig, or a
    // member that joined via Welcome would build subtly different group state
    // from the creator's:
    // - `max_past_epochs(2)` — retain past-epoch message secrets during the
    //   30-second grace window (mirrors create_group);
    // - `use_ratchet_tree_extension(true)` — embed the ratchet tree in every
    //   Welcome THIS member later produces when it adds a member. Without it a
    //   joined member's Welcome omits the tree and the new joiner fails with
    //   "No ratchet tree available to build initial tree" (openmls does not
    //   inherit this flag from the group a Welcome was joined from; it is a
    //   property of the local join config). The creator sets it in
    //   create_group, so mirroring it here keeps every member — creator or
    //   Welcome-joined — able to add further members (§9.16.1 in-tab
    //   distribution requires every member to be an eligible adder/bystander).
    let join_config = scp_join_config(0);

    // openmls's own tree-leaf `Lifetime` check reads openmls's clock (wasm:
    // `web_time`'s `Date.now()`) and rejects an expired leaf, which would let
    // one passive member block every later join. It is switched off here,
    // because RFC 9420 §7.3 only recommends that check for a received tree
    // (ADR-057 §Prereq-1). The skip covers only that check; openmls still runs
    // the rest of its leaf validation.
    //
    // openmls decodes the peer's group secrets and GroupInfo inside these
    // calls. openmls and tls_codec 0.5.0 return an error for every
    // malformed input SCP knows of, including the 8-byte length header that
    // tls_codec 0.4 asserted on. The calls still run under `catch_unwind`, so
    // a panic on peer bytes in any build becomes a typed error rather than
    // unwinding through the caller.
    let joined = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        StagedWelcome::build_from_welcome(&provider, &join_config, welcome)
            .map_err(|e| MlsError::WelcomeProcessingFailed(e.to_string()))?
            .skip_lifetime_validation()
            .build()
            .map_err(|e| MlsError::WelcomeProcessingFailed(e.to_string()))?
            .into_group(&provider)
            .map_err(|e| MlsError::WelcomeProcessingFailed(e.to_string()))
    }));
    let group = joined.map_err(|_| {
        MlsError::WelcomeProcessingFailed("openmls rejected the Welcome with a panic".to_string())
    })??;

    // SECURITY (ADR-057 §Prereq-1): the joiner's own `KeyPackage` must be
    // current under the injected clock and within the maximum range. This is
    // the only leaf `own_clock` reaches. It runs here, not in each caller, so
    // no join path can adopt a group whose own `KeyPackage` is invalid, and
    // any fault in the own leaf is reported as `KeyPackageLifetimeInvalid`.
    validate_own_join_leaf_lifetime(&group, own_clock)?;
    // SECURITY (ADR-057 §Prereq-1, RFC 9420 §7.2): bound every other member's
    // KeyPackage-sourced tree leaf's `Lifetime` to the maximum range before
    // the group is adopted; `TreeLeafLifetimeRangeInvalid` names only such a
    // leaf. On either failure the `MlsGroup` and the provider it wrote into
    // are dropped here and the caller never receives a group.
    validate_tree_leaf_lifetime_ranges(&group)?;

    ScpMlsGroup::from_parts(group, provider, signer, PendingSigners::none())
}

/// Test fixture: a hostile committer's `GroupContextExtensions` Commit.
///
/// The proposal sets the `0xFF02` extension data to
/// `context_extension_data`, or drops the `0xFF02` extension when it is
/// `None`, and keeps every other extension of the group context.
/// The Commit carries `block` as its governance leaf block and skips SCP admission, as a
/// member running other code would; the committer merges it, and the
/// Commit's bytes are returned for a receiver. SCP's committer API builds no
/// such proposal (`05-contexts.md` §5.13.3 rule 11), so a receiver test needs
/// this one.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`], [`MlsError::ExtensionError`] when the
/// extension set cannot hold the data, [`MlsError::CommitProcessingFailed`]
/// when openmls refuses the Commit, or any error of sealing the block or
/// merging.
#[cfg(any(test, feature = "testing"))]
pub fn hostile_group_context_extensions_commit(
    group: &mut ScpMlsGroup,
    context_extension_data: Option<Vec<u8>>,
    block: &GovernanceLeafBlockInput<'_>,
) -> Result<Vec<u8>, MlsError> {
    use scp_protocol::context::SCP_CONTEXT_EXTENSION_TYPE_ID;

    let mut extensions = group.inner()?.extensions().clone();
    match context_extension_data {
        Some(data) => {
            extensions
                .add_or_replace(Extension::Unknown(
                    SCP_CONTEXT_EXTENSION_TYPE_ID,
                    UnknownExtension(data),
                ))
                .map_err(|e| MlsError::ExtensionError(e.to_string()))?;
        }
        None => {
            extensions
                .remove(ExtensionType::Unknown(SCP_CONTEXT_EXTENSION_TYPE_ID))
                .ok_or_else(|| MlsError::ExtensionError("the group holds no 0xFF02".to_owned()))?;
        }
    }
    hostile_extensions_commit(group, extensions, block)
}

/// Test fixture: a hostile committer's `GroupContextExtensions` Commit whose
/// proposal is `extensions` whole, built, merged and returned as
/// [`hostile_group_context_extensions_commit`] does.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`], [`MlsError::CommitProcessingFailed`] when
/// openmls refuses the Commit, or any error of sealing the block or merging.
#[cfg(any(test, feature = "testing"))]
pub fn hostile_extensions_commit(
    group: &mut ScpMlsGroup,
    extensions: Extensions<GroupContext>,
    block: &GovernanceLeafBlockInput<'_>,
) -> Result<Vec<u8>, MlsError> {
    let aad = seal_block(group, block)?;
    let failed = |e: String| MlsError::CommitProcessingFailed(e);
    let bundle = build_own_commit(group, aad, |g, provider, signer| {
        g.commit_builder()
            .propose_group_context_extensions(extensions)
            .map_err(|e| failed(e.to_string()))?
            .load_psks(provider.storage())
            .map_err(|e| failed(e.to_string()))?
            .build(provider.rand(), provider.crypto(), signer, |_| true)
            .map_err(|e| failed(e.to_string()))?
            .stage_commit(provider)
            .map_err(|e| failed(e.to_string()))
    })?;
    let (commit, _welcome, _info) = bundle.into_messages();
    crate::leaf_signer::merge_own_pending(group)?;
    serialize_out(&commit, "commit")
}

/// Test-fixture credential for `name`, with a fixture-specific DID suffix.
#[cfg(any(test, feature = "testing"))]
fn fixture_credential(name: &str, suffix: &str) -> Result<ScpCredential, MlsError> {
    ScpCredential::new(
        format!("did:dht:z6Mk{name}{suffix}"),
        None,
        scp_did::SigningKeyId::Active,
    )
}

/// Test fixture: Alice's group holding Carol, whose leaf is `KeyPackage`-sourced
/// and already expired under the real clock. Returns Alice's group and the
/// `not_after` of Carol's leaf.
///
/// Carol creates the group from a clock set `KEY_PACKAGE_LIFETIME_SECS + 60`
/// seconds before the real clock, so her creator leaf expired 60 seconds ago.
/// She adds Alice with `add_members_without_update`, so her leaf keeps
/// `LeafNodeSource::KeyPackage` and that `Lifetime`, and she never commits
/// again. Alice joins from Carol's Welcome. openmls checks no `Lifetime` when
/// it creates a group or builds a path-less commit, and `join_group` checks
/// only a tree leaf's range, so the expired leaf needs no wait. openmls does
/// check every Add proposal's `Lifetime` against the real clock, so an expired
/// leaf cannot enter a tree through an Add. When a test adds Bob to the
/// returned group through [`add_member`], Alice's leaf turns `Commit`-sourced
/// and Carol's expired leaf stays in the Welcome's tree.
///
/// # Errors
///
/// Returns the [`MlsError`] from creating the group, minting Alice's
/// `KeyPackage`, adding her, or joining her.
#[cfg(any(test, feature = "testing"))]
pub fn group_holding_carol_leaf_expired() -> Result<(ScpMlsGroup, u64), MlsError> {
    use crate::lifetime::KEY_PACKAGE_LIFETIME_SECS;
    use scp_clock::{SystemClock, TestClock};

    let suffix = "ExpiredLeaf";
    let carol_clock = TestClock::new(
        SystemClock
            .now_secs()
            .saturating_sub(KEY_PACKAGE_LIFETIME_SECS + 60),
    );
    let carol_not_after = key_package_lifetime(&carol_clock).not_after();
    let mut carol = create_group(
        &fixture_credential("Carol", suffix)?,
        scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
            .0
            .as_bytes(),
        &carol_clock,
    )?;
    let (alice_bundle, alice_signer, alice_provider) = generate_key_package(
        &fixture_credential("Alice", suffix)?,
        scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
            .0
            .as_bytes(),
        &SystemClock,
    )?;
    let welcome = {
        let signer = carol.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
        let g = carol.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
        let (_commit, welcome, _group_info) = g
            .add_members_without_update(
                &carol.provider,
                signer,
                &[alice_bundle.key_package().clone()],
            )
            .map_err(|e| MlsError::AddMemberFailed(e.to_string()))?;
        g.merge_pending_commit(&carol.provider)
            .map_err(|e| MlsError::MergePendingCommitFailed(e.to_string()))?;
        welcome
    };
    let alice = join_group(&welcome, alice_provider, alice_signer, &SystemClock)?;
    Ok((alice, carol_not_after))
}

/// Test fixture: Alice's group holding Carol, whose leaf range is over the maximum.
///
/// Carol's `KeyPackage`-sourced leaf is current, but its `Lifetime` range
/// exceeds
/// [`KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS`](crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS)
/// by one hour. Returns Alice's group and the `not_after` of Carol's leaf.
///
/// openmls accepts the over-range `KeyPackage`, because its `validate` never
/// checks the range. SCP's [`add_member`] would reject it, so Alice adds Carol
/// through openmls's `add_members` directly, as a non-SCP member of the group
/// could. It reads [`SystemClock`](scp_clock::SystemClock) itself, as
/// [`group_holding_carol_leaf_expired`] does, because openmls checks Carol's
/// `Lifetime` against the real clock when it builds the commit.
///
/// # Errors
///
/// Returns the [`MlsError`] from creating the group, minting Carol's
/// `KeyPackage`, or adding her.
#[cfg(any(test, feature = "testing"))]
pub fn group_holding_carol_leaf_over_max_range() -> Result<(ScpMlsGroup, u64), MlsError> {
    use crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS;
    use scp_clock::SystemClock;

    let real_now = SystemClock.now_secs();

    let suffix = "OverRangeLeaf";
    let carol_provider = InMemoryMlsProvider::default();
    let carol_signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())
        .map_err(|e| MlsError::KeyPackageGenerationFailed(e.to_string()))?;
    let carol_cwk = CredentialWithKey {
        credential: BasicCredential::new(fixture_credential("Carol", suffix)?.to_bytes()?).into(),
        signature_key: carol_signer.to_public_vec().into(),
    };
    let over_long_not_after = real_now + KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS + 3600;
    let carol_bundle = KeyPackage::builder()
        .leaf_node_capabilities(crate::capabilities::scp_leaf_capabilities())
        .leaf_node_extensions(wrapping_leaf_extensions(
            scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
                .0
                .as_bytes(),
        )?)
        .key_package_lifetime(Lifetime::init(real_now - 3600, over_long_not_after))
        .build(SCP_CIPHERSUITE, &carol_provider, &carol_signer, carol_cwk)
        .map_err(|e| MlsError::KeyPackageGenerationFailed(e.to_string()))?;

    let mut alice = create_group(
        &fixture_credential("Alice", suffix)?,
        scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
            .0
            .as_bytes(),
        &scp_clock::TestClock::new(real_now),
    )?;
    {
        let signer = alice.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
        let g = alice.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
        g.add_members(
            &alice.provider,
            signer,
            &[carol_bundle.key_package().clone()],
        )
        .map_err(|e| MlsError::AddMemberFailed(e.to_string()))?;
        g.merge_pending_commit(&alice.provider)
            .map_err(|e| MlsError::MergePendingCommitFailed(e.to_string()))?;
    }
    Ok((alice, over_long_not_after))
}

/// Test fixture: the local member of `group` proposes adding `key_package`.
///
/// It sends a bare Add proposal through openmls's `propose_add_member`, as
/// any member of the group could, since SCP's own add path always commits.
/// Returns the TLS-serialized proposal message.
///
/// # Errors
///
/// Returns [`MlsError::GroupDestroyed`] if the group has been destroyed and
/// [`MlsError::AddMemberFailed`] if openmls refuses the proposal or the
/// proposal cannot be serialized.
#[cfg(any(test, feature = "testing"))]
pub fn propose_add_member_bare(
    group: &mut ScpMlsGroup,
    key_package: &KeyPackage,
) -> Result<Vec<u8>, MlsError> {
    let signer = group.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let g = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    let (proposal, _proposal_ref) = g
        .propose_add_member(&group.provider, signer, key_package)
        .map_err(|e| MlsError::AddMemberFailed(e.to_string()))?;
    proposal
        .tls_serialize_detached()
        .map_err(|e| MlsError::AddMemberFailed(format!("serializing the proposal: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scp_clock::SystemClock;

    /// The empty governance leaf block every test Commit here carries.
    const EMPTY_BLOCK: crate::GovernanceLeafBlockInput<'static> =
        crate::GovernanceLeafBlockInput::empty("test-context");

    #[allow(clippy::unwrap_used)]
    fn test_credential(name: &str) -> ScpCredential {
        ScpCredential::new(
            format!("did:dht:z6Mk{name}"),
            None,
            scp_did::SigningKeyId::Active,
        )
        .unwrap()
    }

    /// The `test-utils` `private()` accessor is the ground-truth private scalar.
    /// `derive_pseudonym` recovers that SAME scalar via the production serde path
    /// (`extract_p256_scalar`) and feeds it to the shared derivation, so the two
    /// must agree byte-for-byte. This pins the serde-extraction step against the
    /// upstream `SignatureKeyPair` shape: an upstream serde change (or a wrong
    /// scalar length) breaks this test loudly rather than silently deriving a
    /// different pseudonym. (ADR-057 Option A, §9.10.4.A.)
    #[test]
    #[allow(clippy::unwrap_used)]
    fn derive_pseudonym_matches_direct_private_seed_derivation() {
        let cred = test_credential("alice");
        let group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        let context_id = b"ctx-derive-pseudonym-crosscheck";
        let via_method = group.derive_pseudonym(context_id).unwrap();

        // Ground truth: read the seed directly through the test-utils accessor and
        // derive independently via the shared recipe.
        let signer = group.signer_key_pair().unwrap();
        // The SCP MLS signer is P-256, so `private()` is the 32-byte scalar.
        let seed: [u8; 32] = signer.private().try_into().unwrap();
        assert_eq!(*extract_p256_scalar(signer).unwrap(), seed);
        let point = scp_crypto::pseudonym::derive_pseudonym(
            &seed,
            context_id,
            scp_crypto::pseudonym::PseudonymVersion::Static,
        );
        let expected = scp_crypto::pseudonym::pseudonym_routing_id(&point);

        assert_eq!(
            via_method, expected,
            "derive_pseudonym must recover the exact MLS private seed and derive the same pseudonym"
        );
        // (v2 epoch-scoped derivation is not exposed by `derive_pseudonym` yet — the
        // version is fixed to `Static` internally; the v1-vs-v2 domain separation is
        // covered by `scp_crypto::pseudonym`'s own KAT.)
    }

    /// The pseudonym is a deterministic function of the MLS signing key, so it
    /// survives a state serialize/restore round-trip unchanged (the persisted MLS
    /// signer is byte-identical after `serialize_state` / `deserialize_state`).
    /// This is the property the browser relies on: a reopened tab re-derives the
    /// SAME pseudonym from its restored MLS key (ADR-057 T2).
    #[test]
    #[allow(clippy::unwrap_used)]
    fn derive_pseudonym_is_stable_across_serialize_restore() {
        let cred = test_credential("alice");
        let group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();
        let context_id = b"ctx-derive-pseudonym-restore";
        let before = group.derive_pseudonym(context_id).unwrap();

        let blob = group.serialize_state().unwrap();
        let restored = ScpMlsGroup::deserialize_state(&blob).unwrap();
        let after = restored.derive_pseudonym(context_id).unwrap();

        assert_eq!(
            before, after,
            "the same MLS key must re-derive the same pseudonym after restore"
        );
    }

    /// Two independently-created groups (distinct MLS keys) derive distinct
    /// pseudonyms for the same context — the pseudonym is keyed on the private
    /// seed, so it is per-member, not per-context-only.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn derive_pseudonym_distinct_per_group() {
        let context_id = b"ctx-derive-pseudonym-distinct";
        let a = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )
        .unwrap()
        .derive_pseudonym(context_id)
        .unwrap();
        let b = create_group(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )
        .unwrap()
        .derive_pseudonym(context_id)
        .unwrap();
        assert_ne!(a, b, "distinct MLS keys derive distinct pseudonyms");
    }

    /// A destroyed group has no signer, so pseudonym derivation fails closed
    /// rather than deriving from absent key material.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn derive_pseudonym_on_destroyed_group_fails_closed() {
        let mut group = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )
        .unwrap();
        destroy_group(&mut group).unwrap();
        assert!(matches!(
            group.derive_pseudonym(b"ctx"),
            Err(MlsError::GroupDestroyed)
        ));
    }

    /// `extract_p256_scalar` over signers built with
    /// `SignatureKeyPair::from_raw`. Each row fails a different check:
    ///
    /// | row | input | rejected by |
    /// |---|---|---|
    /// | ED25519 scheme | a valid P-256 scalar and its real public key | scheme check |
    /// | 31-byte scalar | truncated valid scalar | length check |
    /// | zero scalar | `[0; 32]` | `check_keypair` (`InvalidScalar`) |
    /// | `0xff` scalar | `[0xff; 32]` (above `n`) | `check_keypair` (`InvalidScalar`) |
    /// | tampered public key | valid scalar, another key's point | `check_keypair` (`VerificationFailed`) |
    /// | valid pair | scalar and its point | accepted, returns the scalar |
    ///
    /// Removing the scheme check flips the ED25519 row. Removing
    /// `check_keypair` flips the zero, `0xff` and tampered rows. The 31-byte
    /// row would also be caught by the `[u8; 32]` conversion, so no length-check
    /// mutant is claimed for it.
    #[test]
    fn extract_p256_scalar_rejects_each_invalid_signer() -> Result<(), Box<dyn std::error::Error>> {
        use scp_crypto::p256::{P256Error, P256SecretKey};
        let key = P256SecretKey::from_seed(scp_crypto::p256::SeedLabel::TestVectorKey, &[7; 32]);
        let scalar = key.to_scalar_bytes();
        let public = key.public_key().to_uncompressed().to_vec();
        let other = P256SecretKey::from_seed(scp_crypto::p256::SeedLabel::TestVectorKey, &[8; 32])
            .public_key()
            .to_uncompressed()
            .to_vec();
        let p256 = SignatureScheme::ECDSA_SECP256R1_SHA256;
        let defect = |scheme, private: &[u8], public: &[u8]| {
            let signer = SignatureKeyPair::from_raw(scheme, private.to_vec(), public.to_vec());
            match extract_p256_scalar(&signer) {
                Err(MlsError::InvalidSigner(d)) => Some(d),
                _ => None,
            }
        };

        assert!(matches!(
            defect(SignatureScheme::ED25519, &scalar[..], &public),
            Some(SignerDefect::WrongScheme { .. })
        ));
        assert_eq!(
            defect(p256, &scalar[..31], &public),
            Some(SignerDefect::PrivateKeyLength(31))
        );
        assert_eq!(
            defect(p256, &[0; 32], &public),
            Some(SignerDefect::KeyPair(P256Error::InvalidScalar))
        );
        assert_eq!(
            defect(p256, &[0xff; 32], &public),
            Some(SignerDefect::KeyPair(P256Error::InvalidScalar))
        );
        assert_eq!(
            defect(p256, &scalar[..], &other),
            Some(SignerDefect::KeyPair(P256Error::VerificationFailed))
        );
        let valid = SignatureKeyPair::from_raw(p256, scalar.to_vec(), public);
        assert_eq!(*extract_p256_scalar(&valid)?, *scalar);
        Ok(())
    }

    /// The named encoding of a signer `SignatureKeyPair::new` generates for
    /// the cs2 scheme fits the one preallocated buffer, so extraction never
    /// reallocates a buffer holding the scalar. Shrinking
    /// `SIGNER_ENCODING_CAPACITY` below the encoding makes extraction fail.
    #[test]
    fn production_signer_encoding_fits_the_extraction_buffer()
    -> Result<(), Box<dyn std::error::Error>> {
        for _ in 0..16 {
            let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())?;
            assert_eq!(extract_p256_scalar(&signer)?.len(), 32);
            let encoded = zeroize::Zeroizing::new(rmp_serde::to_vec_named(&signer)?);
            assert!(
                encoded.len() <= SIGNER_ENCODING_CAPACITY,
                "encoding is {} bytes",
                encoded.len()
            );
        }
        Ok(())
    }

    /// A Welcome into a ciphersuite-1 group, built with openmls directly
    /// (SCP never creates such a group), and the joiner's provider and signer.
    fn cs1_welcome()
    -> Result<(Vec<u8>, InMemoryMlsProvider, SignatureKeyPair), Box<dyn std::error::Error>> {
        let cs1 = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let member = |name: &str| -> Result<_, Box<dyn std::error::Error>> {
            let provider = InMemoryMlsProvider::default();
            let signer = SignatureKeyPair::new(cs1.signature_algorithm())?;
            let credential_with_key = CredentialWithKey {
                credential: BasicCredential::new(test_credential(name).to_bytes()?).into(),
                signature_key: signer.to_public_vec().into(),
            };
            Ok((provider, signer, credential_with_key))
        };
        let (alice_provider, alice_signer, alice_cred) = member("alice")?;
        let (bob_provider, bob_signer, bob_cred) = member("bob")?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(cs1)
            .use_ratchet_tree_extension(true)
            .build();
        let mut alice = MlsGroup::new(&alice_provider, &alice_signer, &config, alice_cred)?;
        let bob_kp = KeyPackage::builder().build(cs1, &bob_provider, &bob_signer, bob_cred)?;
        let (_commit, welcome, _group_info) = alice.add_members(
            &alice_provider,
            &alice_signer,
            core::slice::from_ref(bob_kp.key_package()),
        )?;
        Ok((welcome.tls_serialize_detached()?, bob_provider, bob_signer))
    }

    /// Joining a ciphersuite-1 group through a Welcome fails with the
    /// ciphersuite error. Without the ciphersuite check in `from_parts`, the
    /// Ed25519 signer check would fail instead and this test goes red.
    #[test]
    fn join_rejects_a_cs1_welcome() -> Result<(), Box<dyn std::error::Error>> {
        let (welcome, provider, signer) = cs1_welcome()?;
        let result = join_group_from_bytes(&welcome, provider, signer, &SystemClock);
        assert!(
            matches!(
                result,
                Err(MlsError::UnsupportedCiphersuite {
                    expected: 2,
                    got: 1
                })
            ),
            "got {:?}",
            result.err()
        );
        Ok(())
    }

    /// Takes a freshly created group apart into the parts `from_parts` takes.
    fn created_parts()
    -> Result<(MlsGroup, InMemoryMlsProvider, SignatureKeyPair), Box<dyn std::error::Error>> {
        let mut created = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )?;
        let signer = created.signer.take().ok_or("created group has no signer")?;
        let group = created
            .group
            .take()
            .ok_or("created group has no MlsGroup")?;
        let provider = std::mem::take(&mut created.provider);
        Ok((group, provider, signer))
    }

    /// `from_parts` rejects a valid P-256 signer that is not the key of the
    /// group's own leaf, and accepts the group's own signer.
    #[test]
    fn from_parts_rejects_a_signer_that_is_not_the_leaf_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let (group, provider, _own) = created_parts()?;
        let foreign = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())?;
        let result = ScpMlsGroup::from_parts(group, provider, foreign, PendingSigners::none());
        assert!(
            matches!(
                result,
                Err(MlsError::InvalidSigner(SignerDefect::LeafKeyMismatch))
            ),
            "got {:?}",
            result.err()
        );

        let (group, provider, own) = created_parts()?;
        ScpMlsGroup::from_parts(group, provider, own, PendingSigners::none())?;
        Ok(())
    }

    /// A Welcome that anyone holding Bob's published `KeyPackage` can build: its
    /// group secrets are HPKE-sealed to Bob's init key (RFC 9420 §12.4.3.1,
    /// `EncryptWithLabel(init_key, "Welcome", encrypted_group_info, ...)`), and
    /// their plaintext opens with a variable-length header whose
    /// length-of-length is 8 bytes. openmls decodes that plaintext inside
    /// `StagedWelcome::new_from_welcome`, which rejects the header.
    fn hostile_welcome(
        key_package: &KeyPackage,
        provider: &InMemoryMlsProvider,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        use openmls_traits::crypto::OpenMlsCrypto as _;
        use tls_codec::VLBytes;

        let encrypted_group_info = vec![0u8; 8];
        let mut info = VLBytes::new(b"MLS 1.0 Welcome".to_vec()).tls_serialize_detached()?;
        info.extend(VLBytes::new(encrypted_group_info.clone()).tls_serialize_detached()?);
        let mut plaintext = vec![0xC0];
        plaintext.extend_from_slice(&[0; 16]);
        let sealed = provider.crypto().hpke_seal(
            SCP_CIPHERSUITE.hpke_config(),
            key_package.hpke_init_key().as_slice(),
            &info,
            &[],
            &plaintext,
        )?;
        let secrets = EncryptedGroupSecrets::new(key_package.hash_ref(provider.crypto())?, sealed)
            .tls_serialize_detached()?;

        // MlsMessage { version = mls10, wire_format = welcome, Welcome { .. } }.
        let mut welcome = vec![0, 1, 0, 3];
        welcome.extend_from_slice(&u16::from(SCP_CIPHERSUITE).to_be_bytes());
        welcome.extend(VLBytes::new(secrets).tls_serialize_detached()?);
        welcome.extend(VLBytes::new(encrypted_group_info).tls_serialize_detached()?);
        Ok(welcome)
    }

    /// A hostile Welcome from a non-member, whose group secrets open with an
    /// 8-byte length header, fails the join with `WelcomeProcessingFailed`.
    #[test]
    fn join_rejects_a_hostile_welcome_with_a_typed_error() -> Result<(), Box<dyn std::error::Error>>
    {
        let (bundle, signer, provider) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )?;
        let welcome = hostile_welcome(bundle.key_package(), &provider)?;
        let result = join_group_from_bytes(&welcome, provider, signer, &SystemClock);
        assert!(
            matches!(&result, Err(MlsError::WelcomeProcessingFailed(_))),
            "got {:?}",
            result.err()
        );
        Ok(())
    }

    /// `check_p256_signer` rejects an Ed25519 signer and accepts a P-256 one.
    #[test]
    fn check_p256_signer_accepts_only_p256() -> Result<(), Box<dyn std::error::Error>> {
        let ed = SignatureKeyPair::new(SignatureScheme::ED25519)?;
        assert!(matches!(
            check_p256_signer(&ed),
            Err(MlsError::InvalidSigner(SignerDefect::WrongScheme { .. }))
        ));
        let p256 = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())?;
        check_p256_signer(&p256)?;
        Ok(())
    }

    /// Every group SCP creates signs with the cs2 scheme, and its own leaf
    /// signature key is a 65-byte uncompressed P-256 point.
    #[test]
    fn create_group_signs_with_p256_leaf_key() -> Result<(), Box<dyn std::error::Error>> {
        let group = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )?;
        let signer = group.signer_key_pair()?;
        assert_eq!(
            signer.signature_scheme(),
            SignatureScheme::ECDSA_SECP256R1_SHA256
        );
        let members = group.members()?;
        let leaf_key = members[0].signature_key.as_slice();
        assert_eq!(leaf_key.len(), 65);
        assert_eq!(leaf_key[0], 0x04);
        Ok(())
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn create_group_returns_group_with_one_member() {
        let cred = test_credential("alice");
        let group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        let members = group.members().unwrap();
        assert_eq!(members.len(), 1, "group should have exactly one member");

        let epoch = group.epoch().unwrap();
        assert_eq!(epoch, 0, "new group should be at epoch 0");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn create_group_uses_scp_ciphersuite() {
        let cred = test_credential("alice");
        let group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        let inner = group.inner().unwrap();
        assert_eq!(
            inner.ciphersuite(),
            SCP_CIPHERSUITE,
            "group must use SCP ciphersuite"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn create_group_embeds_scp_credential() {
        let cred = test_credential("alice");
        let group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        let members = group.members().unwrap();
        assert_eq!(members.len(), 1);

        let member = &members[0];
        let basic_cred = BasicCredential::try_from(member.credential.clone()).unwrap();
        let decoded = ScpCredential::from_bytes(basic_cred.identity()).unwrap();
        assert_eq!(decoded.did, cred.did);
        assert_eq!(decoded.ucan_token, cred.ucan_token);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn add_member_returns_welcome_and_commit() {
        let alice_cred = test_credential("alice");
        let mut alice_group = create_group(
            &alice_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&alice_cred.did),
            &SystemClock,
        )
        .unwrap();

        let bob_cred = test_credential("bob");
        let (bob_kp_bundle, _bob_signer, _bob_provider) = generate_key_package(
            &bob_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&bob_cred.did),
            &SystemClock,
        )
        .unwrap();

        let bob_kp: KeyPackageIn = bob_kp_bundle.key_package().clone().into();
        let result = add_member(&mut alice_group, bob_kp, &EMPTY_BLOCK, &SystemClock).unwrap();

        // Verify we got both messages.
        assert!(
            !result.commit.tls_serialize_detached().unwrap().is_empty(),
            "commit message should not be empty"
        );
        assert!(
            !result.welcome.tls_serialize_detached().unwrap().is_empty(),
            "welcome message should not be empty"
        );

        // Verify epoch advanced.
        let epoch = alice_group.epoch().unwrap();
        assert_eq!(epoch, 1, "epoch should advance to 1 after add");

        // Verify member count increased.
        let members = alice_group.members().unwrap();
        assert_eq!(members.len(), 2, "group should have two members after add");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn add_member_welcome_allows_joining() {
        let alice_cred = test_credential("alice");
        let mut alice_group = create_group(
            &alice_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&alice_cred.did),
            &SystemClock,
        )
        .unwrap();

        let bob_cred = test_credential("bob");
        let (bob_kp_bundle, bob_signer, bob_provider) = generate_key_package(
            &bob_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&bob_cred.did),
            &SystemClock,
        )
        .unwrap();

        let bob_kp: KeyPackageIn = bob_kp_bundle.key_package().clone().into();
        let result = add_member(&mut alice_group, bob_kp, &EMPTY_BLOCK, &SystemClock).unwrap();

        // Bob joins using the Welcome message.
        let bob_group =
            join_group(&result.welcome, bob_provider, bob_signer, &SystemClock).unwrap();

        // Both Alice and Bob should see 2 members.
        let alice_members = alice_group.members().unwrap();
        let bob_members = bob_group.members().unwrap();
        assert_eq!(alice_members.len(), 2);
        assert_eq!(bob_members.len(), 2);

        // Both should be at epoch 1.
        assert_eq!(alice_group.epoch().unwrap(), 1);
        assert_eq!(bob_group.epoch().unwrap(), 1);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn remove_member_advances_epoch() {
        let alice_cred = test_credential("alice");
        let mut alice_group = create_group(
            &alice_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&alice_cred.did),
            &SystemClock,
        )
        .unwrap();

        // Add Bob.
        let bob_cred = test_credential("bob");
        let (bob_kp_bundle, _bob_signer, _bob_provider) = generate_key_package(
            &bob_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&bob_cred.did),
            &SystemClock,
        )
        .unwrap();
        let bob_kp: KeyPackageIn = bob_kp_bundle.key_package().clone().into();
        let _add_result = add_member(&mut alice_group, bob_kp, &EMPTY_BLOCK, &SystemClock).unwrap();

        // Epoch should be 1 after add.
        assert_eq!(alice_group.epoch().unwrap(), 1);

        // Find Bob's leaf index (not Alice's own).
        let alice_own_index = alice_group.own_leaf_index().unwrap();
        let members = alice_group.members().unwrap();
        let bob_member = members.iter().find(|m| m.index != alice_own_index).unwrap();

        // Remove Bob.
        let remove_result = remove_member(
            &mut alice_group,
            bob_member.index,
            &EMPTY_BLOCK,
            &SystemClock,
        )
        .unwrap();

        // Verify epoch advanced to 2.
        assert_eq!(alice_group.epoch().unwrap(), 2);

        // Verify only Alice remains.
        let members = alice_group.members().unwrap();
        assert_eq!(members.len(), 1, "only alice should remain");

        // Verify commit is non-empty.
        assert!(
            !remove_result
                .commit
                .tls_serialize_detached()
                .unwrap()
                .is_empty(),
            "commit should not be empty"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn destroy_group_prevents_further_operations() {
        let cred = test_credential("alice");
        let mut group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        destroy_group(&mut group).unwrap();

        // All operations should return GroupDestroyed.
        assert!(group.epoch().is_err());
        assert!(group.members().is_err());
        assert!(group.group_id().is_err());
        assert!(group.inner().is_err());
        assert!(group.own_leaf_index().is_err());

        // Double destroy should also error.
        assert!(destroy_group(&mut group).is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn destroy_group_releases_crypto_state() {
        let cred = test_credential("alice");
        let mut group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        // Before destroy: group and signer are Some.
        assert!(group.group.is_some());
        assert!(group.signer.is_some());

        destroy_group(&mut group).unwrap();

        // After destroy: group and signer are None.
        assert!(
            group.group.is_none(),
            "MLS group must be dropped on destroy"
        );
        assert!(
            group.signer.is_none(),
            "signing key must be dropped on destroy"
        );
    }

    /// True when any storage key carries `openmls_memory_storage`'s
    /// signature-key-pair label (keys are `label ++ key ++ version`).
    fn stores_signature_key_pair(provider: &InMemoryMlsProvider) -> bool {
        provider
            .storage()
            .values()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .any(|k| crate::provider::is_signer_storage_key(k))
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn no_provider_stores_the_signer() {
        let cred = test_credential("alice");
        let group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();
        assert!(
            !stores_signature_key_pair(group.provider()),
            "create_group must not copy the signer into provider storage"
        );

        let (_bundle, signer, provider) = generate_key_package(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();
        assert!(
            !provider.storage().values().read().unwrap().is_empty(),
            "the key package's HPKE private keys are stored, so the scan sees real entries"
        );
        assert!(
            !stores_signature_key_pair(&provider),
            "generate_key_package must not copy the signer into provider storage"
        );

        // join_group: the joiner's provider after processing the Welcome.
        let mut alice = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();
        let bob_cred = test_credential("bob");
        let (bob_kp, bob_signer, bob_provider) = generate_key_package(
            &bob_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&bob_cred.did),
            &SystemClock,
        )
        .unwrap();
        let add = add_member(
            &mut alice,
            bob_kp.key_package().clone().into(),
            &EMPTY_BLOCK,
            &SystemClock,
        )
        .unwrap();
        let bob = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock).unwrap();
        assert!(
            !stores_signature_key_pair(bob.provider()),
            "join_group must not copy the signer into provider storage"
        );

        // deserialize_state: the provider a restored snapshot is rebuilt into.
        let restored = ScpMlsGroup::deserialize_state(&bob.serialize_state().unwrap()).unwrap();
        assert!(
            !restored
                .provider()
                .storage()
                .values()
                .read()
                .unwrap()
                .is_empty(),
            "the restored provider holds the group's secrets, so the scan sees real entries"
        );
        assert!(
            !stores_signature_key_pair(restored.provider()),
            "deserialize_state must not copy the signer into provider storage"
        );

        // Control for the `SignatureKeyPair::store` entry: the call is
        // disallowed, and the provider's storage refuses it and stores nothing
        // (persistence spec §17.9).
        #[expect(
            clippy::disallowed_methods,
            reason = "control for the lint and the refusal: stores the signer on purpose"
        )]
        let stored = signer.store(provider.storage());
        assert!(matches!(
            stored,
            Err(crate::provider::InMemoryMlsStorageError::SignerStorageForbidden)
        ));
        assert!(!stores_signature_key_pair(&provider));

        // Control for the trait-method entry: a direct `StorageProvider` call,
        // which bypasses `SignatureKeyPair::store`, is disallowed and refused too.
        let direct = InMemoryMlsProvider::default();
        #[expect(
            clippy::disallowed_methods,
            reason = "control for the lint and the refusal: stores the signer through the trait on purpose"
        )]
        let written = openmls_traits::storage::StorageProvider::write_signature_key_pair(
            direct.storage(),
            &signer.id(),
            &signer,
        );
        assert!(matches!(
            written,
            Err(crate::provider::InMemoryMlsStorageError::SignerStorageForbidden)
        ));
        assert!(direct.storage().values().read().unwrap().is_empty());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn destroy_group_then_add_member_fails() {
        let cred = test_credential("alice");
        let mut group = create_group(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();
        destroy_group(&mut group).unwrap();

        let bob_cred = test_credential("bob");
        let (bob_kp_bundle, _signer, _provider) = generate_key_package(
            &bob_cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&bob_cred.did),
            &SystemClock,
        )
        .unwrap();
        let bob_kp: KeyPackageIn = bob_kp_bundle.key_package().clone().into();

        let result = add_member(&mut group, bob_kp, &EMPTY_BLOCK, &SystemClock);
        assert!(result.is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn generate_key_package_produces_valid_package() {
        let cred = test_credential("bob");
        let (kp_bundle, _signer, _provider) = generate_key_package(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();

        // The key package should use the SCP ciphersuite.
        assert_eq!(
            kp_bundle.key_package().ciphersuite(),
            SCP_CIPHERSUITE,
            "key package must use SCP ciphersuite"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn key_package_in_did_recovers_embedded_did() {
        // The DID a `key_package_in_did` reads must equal the DID the key
        // package was generated for — proving a driver can name the joiner from
        // the wire-delivered package without a separately supplied DID.
        let cred = ScpCredential::new(
            "did:dht:z6MkKeyPackageDidExtractFixture".to_string(),
            None,
            scp_did::SigningKeyId::Active,
        )
        .unwrap();
        let (kp_bundle, _signer, _provider) = generate_key_package(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &SystemClock,
        )
        .unwrap();
        let kp_in: KeyPackageIn = kp_bundle.key_package().clone().into();

        let did = key_package_in_did(&kp_in, ProtocolVersion::Mls10, &SystemClock).unwrap();
        assert_eq!(did, "did:dht:z6MkKeyPackageDidExtractFixture");
    }

    // -----------------------------------------------------------------------
    // ADR-057 §Prereq-1: KeyPackage Lifetime routed through the injected Clock
    // -----------------------------------------------------------------------
    //
    // Test-clock realism: openmls's un-injectable internal `validate`/`Lifetime::new`
    // still run against the REAL system clock at every openmls generation/validation
    // site, so injected TestClocks must sit within the real-clock acceptance window.
    // We seed from `SystemClock.now_secs()` and apply small relative offsets.

    #[test]
    #[allow(clippy::unwrap_used)]
    fn generate_key_package_lifetime_pins_bounds_to_injected_clock() {
        use crate::lifetime::{KEY_PACKAGE_LIFETIME_MARGIN_SECS, KEY_PACKAGE_LIFETIME_SECS};
        // Seed the injected clock at real-now so openmls's own internal checks
        // (which run against the real clock) also pass.
        let now = SystemClock.now_secs();
        let clock = scp_clock::TestClock::new(now);
        let cred = test_credential("alice");
        let (bundle, _s, _p) = generate_key_package(
            &cred,
            &scp_crypto::p256::testing::uncompressed_point_for(&cred.did),
            &clock,
        )
        .unwrap();
        let lt = bundle.key_package().life_time();
        assert_eq!(
            lt.not_before(),
            now - KEY_PACKAGE_LIFETIME_MARGIN_SECS,
            "not_before must be injected-now minus the 1h margin"
        );
        assert_eq!(
            lt.not_after(),
            now + KEY_PACKAGE_LIFETIME_SECS,
            "not_after must be injected-now plus the ~84d lifetime"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn generate_key_package_lifetime_follows_injected_clock_not_openmls_clock() {
        use crate::lifetime::{KEY_PACKAGE_LIFETIME_MARGIN_SECS, KEY_PACKAGE_LIFETIME_SECS};
        // Inject a clock 900s ahead of the real clock. If generation read
        // openmls's internal clock the bounds would be pinned to real-now; they
        // must instead be pinned to the injected (real-now + 900) value. 900s is
        // well within openmls's real-clock acceptance window.
        let real_now = SystemClock.now_secs();
        let injected = real_now + 900;
        let clock = scp_clock::TestClock::new(injected);
        let (bundle, _s, _p) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &clock,
        )
        .unwrap();
        let lt = bundle.key_package().life_time();
        assert_eq!(lt.not_before(), injected - KEY_PACKAGE_LIFETIME_MARGIN_SECS);
        assert_eq!(lt.not_after(), injected + KEY_PACKAGE_LIFETIME_SECS);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn create_group_routes_own_leaf_lifetime_through_injected_clock() {
        // The creator's own-leaf `Lifetime` is in fact publicly reachable
        // (`MlsGroup::own_leaf_node()` is public, and `leaf_node_source()` — also
        // public — exposes the `Lifetime` via `LeafNodeSource::KeyPackage`; only
        // `LeafNode::life_time()` is `pub(crate)`). This test deliberately pins
        // the observable contract instead — create_group accepts an injected
        // clock and builds a usable group — because the leaf-bound routing shares
        // the exact `key_package_lifetime` helper already asserted directly in
        // the two generate_key_package tests above and in the `crate::lifetime`
        // unit tests, so re-reading the own leaf here would only duplicate that.
        // The joining peers' leaves are bracketed by `join_group_from_bytes`
        // (see the `join_*_under_injected_clock` tests below).
        let now = SystemClock.now_secs();
        let clock = scp_clock::TestClock::new(now);
        let group = create_group(
            &test_credential("carol"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("carol").did),
            &clock,
        )
        .unwrap();
        assert_eq!(group.members().unwrap().len(), 1);
        assert_eq!(group.epoch().unwrap(), 0);
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn add_member_rejects_lifetime_expired_against_injected_clock() {
        // A KeyPackage minted at real-now (not_after ~ real-now + 84d) must be
        // rejected by add_member when the injected clock is 100 days ahead —
        // even though openmls's own internal validate (real clock) accepts it.
        // The SCP-layer check is authoritative and the group epoch is unchanged.
        let real_now = SystemClock.now_secs();
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )
        .unwrap();
        let epoch_before = alice.epoch().unwrap();

        let (bob_bundle, _s, _p) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )
        .unwrap();
        let bob_kp: KeyPackageIn = bob_bundle.key_package().clone().into();

        let hundred_days = 100 * 24 * 60 * 60;
        let future = scp_clock::TestClock::new(real_now + hundred_days);
        // `.err()` avoids requiring `AddMemberResult: Debug` for `unwrap_err`.
        let err = add_member(&mut alice, bob_kp, &EMPTY_BLOCK, &future)
            .err()
            .expect("add_member must reject an expired-lifetime KP");
        assert!(
            matches!(err, MlsError::KeyPackageLifetimeInvalid { .. }),
            "expected KeyPackageLifetimeInvalid, got {err:?}"
        );
        assert_eq!(
            alice.epoch().unwrap(),
            epoch_before,
            "a rejected add must NOT advance the epoch"
        );

        // With the clock at real-now, an equivalent fresh KP is accepted.
        let (carol_bundle, _cs, _cp) = generate_key_package(
            &test_credential("carol"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("carol").did),
            &SystemClock,
        )
        .unwrap();
        let carol_kp: KeyPackageIn = carol_bundle.key_package().clone().into();
        add_member(&mut alice, carol_kp, &EMPTY_BLOCK, &SystemClock).unwrap();
        assert_eq!(
            alice.epoch().unwrap(),
            epoch_before + 1,
            "an accepted add advances the epoch"
        );
    }

    /// Bob's fresh `KeyPackage` and the two adder clocks at the add-side
    /// minimum's boundary: `not_after - MIN` (exactly the minimum remains) and
    /// `not_after - MIN + 1` (one second short of it).
    #[allow(clippy::unwrap_used)]
    fn bob_key_package_and_min_boundary_clocks()
    -> (KeyPackageIn, scp_clock::TestClock, scp_clock::TestClock) {
        use crate::lifetime::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS;
        let (bundle, _s, _p) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )
        .unwrap();
        let not_after = bundle.key_package().life_time().not_after();
        let at_min = scp_clock::TestClock::new(not_after - KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS);
        let past_min =
            scp_clock::TestClock::new(not_after - KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS + 1);
        (bundle.key_package().clone().into(), at_min, past_min)
    }

    /// Security-model spec §9.7.1, the adder: `add_member` accepts a
    /// `KeyPackage` with exactly the minimum remaining lifetime and refuses one
    /// a second short of it, without moving the epoch.
    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn add_member_enforces_min_remaining_lifetime_boundary() {
        let (bob_kp, at_min, past_min) = bob_key_package_and_min_boundary_clocks();
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )
        .unwrap();
        let epoch_before = alice.epoch().unwrap();

        let err = add_member(&mut alice, bob_kp.clone(), &EMPTY_BLOCK, &past_min)
            .err()
            .expect("one second short of the minimum must be refused");
        assert!(
            matches!(err, MlsError::KeyPackageLifetimeInvalid { now, .. } if now == past_min.now_secs()),
            "expected KeyPackageLifetimeInvalid at the refused clock, got {err:?}"
        );
        assert_eq!(alice.epoch().unwrap(), epoch_before);

        add_member(&mut alice, bob_kp, &EMPTY_BLOCK, &at_min).unwrap();
        assert_eq!(alice.epoch().unwrap(), epoch_before + 1);
    }

    /// `key_package_in_did` enforces the same minimum boundary as `add_member`.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn key_package_in_did_enforces_min_remaining_lifetime_boundary() {
        let (bob_kp, at_min, past_min) = bob_key_package_and_min_boundary_clocks();
        let err = key_package_in_did(&bob_kp, ProtocolVersion::Mls10, &past_min).unwrap_err();
        assert!(
            matches!(err, MlsError::KeyPackageLifetimeInvalid { .. }),
            "expected KeyPackageLifetimeInvalid, got {err:?}"
        );
        assert_eq!(
            key_package_in_did(&bob_kp, ProtocolVersion::Mls10, &at_min).unwrap(),
            "did:dht:z6Mkbob"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn key_package_in_did_rejects_expired_against_injected_clock() {
        let real_now = SystemClock.now_secs();
        let (bundle, _s, _p) = generate_key_package(
            &test_credential("carol"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("carol").did),
            &SystemClock,
        )
        .unwrap();
        let kp_in: KeyPackageIn = bundle.key_package().clone().into();

        let hundred_days = 100 * 24 * 60 * 60;
        let future = scp_clock::TestClock::new(real_now + hundred_days);
        let err = key_package_in_did(&kp_in, ProtocolVersion::Mls10, &future).unwrap_err();
        assert!(
            matches!(err, MlsError::KeyPackageLifetimeInvalid { .. }),
            "expected KeyPackageLifetimeInvalid, got {err:?}"
        );

        // Accepted with the clock at real-now.
        let did = key_package_in_did(&kp_in, ProtocolVersion::Mls10, &SystemClock).unwrap();
        assert_eq!(did, "did:dht:z6Mkcarol");
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn add_member_rejects_over_long_lifetime_that_openmls_would_accept() {
        use crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS;
        // Build a legitimately-signed KeyPackage whose Lifetime is temporally
        // valid (not_before <= now < not_after) but whose total range exceeds the
        // RFC 9420 maximum. openmls's own `validate` would accept it (it never
        // calls `has_acceptable_range`); our add_member rejects it on range.
        let real_now = SystemClock.now_secs();
        let cred = test_credential("dave");
        let provider = InMemoryMlsProvider::default();
        let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm()).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(cred.to_bytes().unwrap()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let over_long = Lifetime::init(
            real_now - 10,
            real_now + KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS + 10,
        );
        let bundle = KeyPackage::builder()
            .key_package_lifetime(over_long)
            .build(SCP_CIPHERSUITE, &provider, &signer, cwk)
            .unwrap();
        let kp_in: KeyPackageIn = bundle.key_package().clone().into();

        // Sanity: openmls's own validation accepts this over-long KP.
        assert!(
            kp_in
                .clone()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .is_ok(),
            "openmls validate should accept the over-long-but-temporally-valid KP"
        );

        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )
        .unwrap();
        let err = add_member(&mut alice, kp_in, &EMPTY_BLOCK, &SystemClock)
            .err()
            .expect("add_member must reject an over-long-range KP");
        assert!(
            matches!(err, MlsError::KeyPackageLifetimeInvalid { .. }),
            "add_member must reject an over-long-range KP openmls would accept, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // ADR-057 §Prereq-1: Welcome tree leaves keep only the range bound
    // -----------------------------------------------------------------------
    //
    // `join_group` reads no clock for another member's tree leaf: an expired
    // or not-yet-valid KeyPackage-sourced leaf joins, and only an empty,
    // inverted or over-range leaf is rejected, with
    // `TreeLeafLifetimeRangeInvalid`.

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The `Lifetime`s of every KeyPackage-sourced leaf in `group`'s tree.
    fn key_package_leaf_lifetimes(group: &ScpMlsGroup) -> Result<Vec<Lifetime>, MlsError> {
        let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
        Ok(g.treesync()
            .full_leaves()
            .filter_map(|(_index, leaf)| match leaf.leaf_node_source() {
                openmls::treesync::LeafNodeSource::KeyPackage(lifetime) => Some(*lifetime),
                _ => None,
            })
            .collect())
    }

    /// The Welcome of `creator`'s path-less add of a `KeyPackage` minted on the
    /// real clock, and the joiner's material. A path-less commit keeps the
    /// creator's leaf `KeyPackage`-sourced in the Welcome's tree.
    fn welcome_without_update(
        creator: &mut ScpMlsGroup,
        joiner: &str,
    ) -> Result<(MlsMessageOut, SignatureKeyPair, InMemoryMlsProvider), Box<dyn std::error::Error>>
    {
        let (bundle, signer, provider) = generate_key_package(
            &test_credential(joiner),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential(joiner).did),
            &SystemClock,
        )?;
        let creator_signer = creator.signer.as_ref().ok_or("creator signer")?;
        let g = creator.group.as_mut().ok_or("creator group")?;
        let (_commit, welcome, _group_info) = g.add_members_without_update(
            &creator.provider,
            creator_signer,
            &[bundle.key_package().clone()],
        )?;
        g.merge_pending_commit(&creator.provider)?;
        Ok((welcome, signer, provider))
    }

    /// Carol never commits, so her expired KeyPackage-sourced leaf stays in
    /// the tree Bob receives; Bob joins anyway (RFC 9420 §7.3 only recommends
    /// the current-time check on a received tree).
    #[test]
    fn join_accepts_welcome_whose_never_committing_member_leaf_expired() -> TestResult {
        let (mut alice, carol_not_after) = group_holding_carol_leaf_expired()?;
        let (bob_bundle, bob_signer, bob_provider) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )?;
        let add = add_member(
            &mut alice,
            bob_bundle.key_package().clone().into(),
            &EMPTY_BLOCK,
            &SystemClock,
        )?;

        let bob = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock)?;

        assert_eq!(bob.members()?.len(), 3);
        let expired = key_package_leaf_lifetimes(&bob)?
            .iter()
            .filter(|lifetime| lifetime.not_after() == carol_not_after)
            .count();
        assert_eq!(
            expired, 1,
            "Carol's leaf is in Bob's tree, KeyPackage-sourced"
        );
        assert!(
            carol_not_after < SystemClock.now_secs(),
            "Carol's leaf expired before Bob joined"
        );
        Ok(())
    }

    /// The creator's own leaf, minted on a clock older than one `Lifetime`,
    /// stays KeyPackage-sourced through a path-less add and has expired.
    #[test]
    fn join_accepts_welcome_whose_creator_leaf_expired_under_real_clock() -> TestResult {
        use crate::lifetime::KEY_PACKAGE_LIFETIME_SECS;
        let old_clock =
            scp_clock::TestClock::new(SystemClock.now_secs() - KEY_PACKAGE_LIFETIME_SECS - 10);
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &old_clock,
        )?;
        let (welcome, bob_signer, bob_provider) = welcome_without_update(&mut alice, "bob")?;

        let bob = join_group(&welcome, bob_provider, bob_signer, &SystemClock)?;

        assert_eq!(bob.members()?.len(), 2);
        assert!(
            key_package_leaf_lifetimes(&bob)?
                .iter()
                .any(|lifetime| lifetime.not_after() < SystemClock.now_secs()),
            "the Welcome's tree holds an expired KeyPackage-sourced leaf"
        );
        Ok(())
    }

    /// Alice's creator leaf is minted on a clock one day ahead, so its
    /// `not_before` lies after the real clock's now; Bob joins.
    #[test]
    fn join_accepts_welcome_whose_tree_leaf_is_not_yet_valid() -> TestResult {
        let one_day = 24 * 60 * 60;
        let future_clock = scp_clock::TestClock::new(SystemClock.now_secs() + one_day);
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &future_clock,
        )?;
        let (welcome, bob_signer, bob_provider) = welcome_without_update(&mut alice, "bob")?;

        let bob = join_group(&welcome, bob_provider, bob_signer, &SystemClock)?;

        assert_eq!(bob.members()?.len(), 2);
        assert!(
            key_package_leaf_lifetimes(&bob)?
                .iter()
                .any(|lifetime| lifetime.not_before() > SystemClock.now_secs()),
            "the Welcome's tree holds a not-yet-valid KeyPackage-sourced leaf"
        );
        Ok(())
    }

    #[test]
    fn join_accepts_welcome_whose_tree_leaves_are_current() -> TestResult {
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )?;
        let (welcome, bob_signer, bob_provider) = welcome_without_update(&mut alice, "bob")?;
        let bob = join_group(&welcome, bob_provider, bob_signer, &SystemClock)?;
        assert_eq!(bob.members()?.len(), 2);
        Ok(())
    }

    #[test]
    fn join_rejects_welcome_whose_tree_leaf_exceeds_max_lifetime_range() -> TestResult {
        let (mut alice, over_long_not_after) = group_holding_carol_leaf_over_max_range()?;
        let (bob_bundle, bob_signer, bob_provider) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )?;
        let add = add_member(
            &mut alice,
            bob_bundle.key_package().clone().into(),
            &EMPTY_BLOCK,
            &SystemClock,
        )?;

        let result = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock);

        assert!(
            matches!(
                result,
                Err(MlsError::TreeLeafLifetimeRangeInvalid { leaf_index: 1, not_after, .. })
                    if not_after == over_long_not_after
            ),
            "the over-range leaf is Carol's (leaf 1), got {:?}",
            result.err()
        );
        Ok(())
    }

    /// Bob joins from a Welcome whose creator leaf, Alice's, carries
    /// `Lifetime::init(not_before, not_after)` and stays KeyPackage-sourced.
    fn join_with_creator_lifetime(
        not_before: u64,
        not_after: u64,
    ) -> Result<Result<ScpMlsGroup, MlsError>, Box<dyn std::error::Error>> {
        let provider = InMemoryMlsProvider::default();
        let signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())?;
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(test_credential("alice").to_bytes()?).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SCP_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .lifetime(Lifetime::init(not_before, not_after))
            .max_past_epochs(2)
            .build();
        let group = MlsGroup::new(&provider, &signer, &config, credential_with_key)?;
        let mut alice = ScpMlsGroup {
            group: Some(group),
            provider,
            signer: Some(signer),
            pending_signers: PendingSigners::none(),
            destroyed: false,
        };
        let (welcome, bob_signer, bob_provider) = welcome_without_update(&mut alice, "bob")?;
        Ok(join_group(&welcome, bob_provider, bob_signer, &SystemClock))
    }

    /// A creator leaf whose `not_after` precedes its `not_before` is malformed
    /// and is rejected, although a saturating range would read 0.
    #[test]
    fn join_rejects_welcome_whose_tree_leaf_lifetime_is_inverted() -> TestResult {
        let now = SystemClock.now_secs();
        let (inverted_not_before, inverted_not_after) = (now + 60, now - 60);

        let result = join_with_creator_lifetime(inverted_not_before, inverted_not_after)?;

        assert!(
            matches!(
                result,
                Err(MlsError::TreeLeafLifetimeRangeInvalid { leaf_index: 0, not_before, not_after })
                    if not_before == inverted_not_before && not_after == inverted_not_after
            ),
            "the inverted leaf is Alice's (leaf 0), got {:?}",
            result.err()
        );
        Ok(())
    }

    /// A creator leaf whose `not_after` equals its `not_before` contains no
    /// instant (`not_before <= now < not_after` admits none) and is rejected.
    #[test]
    fn join_rejects_welcome_whose_tree_leaf_lifetime_is_zero_length() -> TestResult {
        let now = SystemClock.now_secs();

        let result = join_with_creator_lifetime(now, now)?;

        assert!(
            matches!(
                result,
                Err(MlsError::TreeLeafLifetimeRangeInvalid { leaf_index: 0, not_before, not_after })
                    if not_before == now && not_after == now
            ),
            "the zero-length leaf is Alice's (leaf 0), got {:?}",
            result.err()
        );
        Ok(())
    }

    // -----------------------------------------------------------------------
    // ADR-057 §Prereq-1: the joiner's own KeyPackage must be current
    // -----------------------------------------------------------------------

    /// Bob joins Alice's group from a `KeyPackage` minted on the real clock.
    fn bob_joined() -> Result<(ScpMlsGroup, ScpMlsGroup), Box<dyn std::error::Error>> {
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )?;
        let (bob_bundle, bob_signer, bob_provider) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )?;
        let add = add_member(
            &mut alice,
            bob_bundle.key_package().clone().into(),
            &EMPTY_BLOCK,
            &SystemClock,
        )?;
        let bob = join_group(&add.welcome, bob_provider, bob_signer, &SystemClock)?;
        Ok((alice, bob))
    }

    /// A Welcome for Bob, with Bob's provider and signer and the `Lifetime`
    /// of his `KeyPackage`, minted on the real clock.
    struct BobWelcome {
        welcome: MlsMessageOut,
        provider: InMemoryMlsProvider,
        signer: SignatureKeyPair,
        lifetime: Lifetime,
    }

    fn welcome_for_bob() -> Result<BobWelcome, Box<dyn std::error::Error>> {
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )?;
        let (bob_bundle, bob_signer, bob_provider) = generate_key_package(
            &test_credential("bob"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            &SystemClock,
        )?;
        let add = add_member(
            &mut alice,
            bob_bundle.key_package().clone().into(),
            &EMPTY_BLOCK,
            &SystemClock,
        )?;
        Ok(BobWelcome {
            welcome: add.welcome,
            provider: bob_provider,
            signer: bob_signer,
            lifetime: *bob_bundle.key_package().life_time(),
        })
    }

    /// A joiner clock past Bob's `not_after` makes `join_group` itself reject
    /// the join, although every other leaf of the tree is checked for range
    /// only.
    #[test]
    fn own_join_leaf_lifetime_rejects_expired_key_package() -> TestResult {
        let bob = welcome_for_bob()?;
        let late = scp_clock::TestClock::new(bob.lifetime.not_after());

        let result = join_group(&bob.welcome, bob.provider, bob.signer, &late).map(|_| ());

        assert!(
            matches!(
                result,
                Err(MlsError::KeyPackageLifetimeInvalid { not_after, now, .. }) if not_after <= now
            ),
            "expected an expired own KeyPackage, got {result:?}"
        );
        Ok(())
    }

    #[test]
    fn own_join_leaf_lifetime_rejects_not_yet_valid_key_package() -> TestResult {
        let bob = welcome_for_bob()?;
        let early = scp_clock::TestClock::new(bob.lifetime.not_before() - 1);

        let result = join_group(&bob.welcome, bob.provider, bob.signer, &early).map(|_| ());

        assert!(
            matches!(
                result,
                Err(MlsError::KeyPackageLifetimeInvalid { not_before, now, .. }) if now < not_before
            ),
            "expected a not-yet-valid own KeyPackage, got {result:?}"
        );
        Ok(())
    }

    /// Bob's own `KeyPackage` is current but its range is over the maximum.
    /// The error names Bob's own `KeyPackage`, `KeyPackageLifetimeInvalid`,
    /// never `TreeLeafLifetimeRangeInvalid`, which names another member's leaf.
    /// SCP's `add_member` would reject the over-range `KeyPackage`, so Alice
    /// adds Bob through openmls's `add_members` directly, as in
    /// `group_holding_carol_leaf_over_max_range`.
    #[test]
    fn join_rejects_own_over_range_key_package_as_key_package_lifetime_invalid() -> TestResult {
        use crate::lifetime::KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS;
        let real_now = SystemClock.now_secs();
        let bob_provider = InMemoryMlsProvider::default();
        let bob_signer = SignatureKeyPair::new(SCP_CIPHERSUITE.signature_algorithm())?;
        let bob_cwk = CredentialWithKey {
            credential: BasicCredential::new(test_credential("bob").to_bytes()?).into(),
            signature_key: bob_signer.to_public_vec().into(),
        };
        let over_long_not_after = real_now + KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS + 3600;
        let bob_bundle = KeyPackage::builder()
            .leaf_node_capabilities(crate::capabilities::scp_leaf_capabilities())
            .leaf_node_extensions(wrapping_leaf_extensions(
                &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("bob").did),
            )?)
            .key_package_lifetime(Lifetime::init(real_now - 3600, over_long_not_after))
            .build(SCP_CIPHERSUITE, &bob_provider, &bob_signer, bob_cwk)?;
        let mut alice = create_group(
            &test_credential("alice"),
            &scp_crypto::p256::testing::uncompressed_point_for(&test_credential("alice").did),
            &SystemClock,
        )?;
        let alice_signer = alice.signer.as_ref().ok_or("alice signer")?;
        let g = alice.group.as_mut().ok_or("alice group")?;
        let (_commit, welcome, _group_info) = g.add_members(
            &alice.provider,
            alice_signer,
            &[bob_bundle.key_package().clone()],
        )?;
        g.merge_pending_commit(&alice.provider)?;

        let result = join_group(&welcome, bob_provider, bob_signer, &SystemClock).map(|_| ());

        assert!(
            matches!(
                result,
                Err(MlsError::KeyPackageLifetimeInvalid { not_after, .. })
                    if not_after == over_long_not_after
            ),
            "expected the own over-range KeyPackage as KeyPackageLifetimeInvalid, got {result:?}"
        );
        Ok(())
    }

    /// Alice's add commits with a path, so her own leaf is Commit-sourced and
    /// carries no `Lifetime`.
    #[test]
    fn own_join_leaf_lifetime_rejects_leaf_not_key_package_sourced() -> TestResult {
        let (alice, _bob) = bob_joined()?;

        let result = crate::lifetime::validate_own_join_leaf_lifetime(alice.inner()?, &SystemClock);

        assert!(
            matches!(result, Err(MlsError::WelcomeProcessingFailed(ref msg)) if msg.contains("not KeyPackage-sourced")),
            "expected a non-KeyPackage own leaf rejection, got {result:?}"
        );
        Ok(())
    }
}
