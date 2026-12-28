//! Synchronous MLS (Messaging Layer Security) state machine for SCP.
//!
//! This crate holds the **synchronous** MLS group operations lifted out of
//! `scp-runtime` so they can compile to `wasm32-unknown-unknown` and be shared
//! by both the native node runtime and in-browser SCP clients (ADR-057).
//!
//! Every SCP context maps to one MLS group. The wrapper exposes SCP-specific
//! lifecycle operations and hides `OpenMLS` internals behind a clean interface.
//!
//! # Mechanical fence (ADR-057 scope fence)
//!
//! `scp-mls` depends only on `scp-clock`, `scp-did`, `scp-protocol`, and the
//! `openmls` stack. It **must not** depend on `scp-runtime` (tokio/actor
//! orchestration) or `scp-identity` (tokio-coupled custody/DHT). Every live
//! MLS provider is the in-memory provider here; the runtime persists its state
//! as a snapshot blob (persistence spec §17.9.1).
//!
//! # Ciphersuite
//!
//! All groups use SCP's own suite
//! `SCP_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384` (`0xF014`), with no
//! ciphersuite negotiation (09 §9.5). See ADR-001 and ADR-073 decision 10.
//!
//! # Modules
//!
//! - [`group`] — Group lifecycle: create, add member, remove member, destroy.
//! - [`credential`] — SCP credential type (DID + UCAN) for MLS `LeafNode` fields.
//! - [`convergent_timestamp`] — Authenticated convergent committer timestamp
//!   carried in the MLS AAD (ADR-057).
//! - [`encrypt`] — Application-message encrypt/decrypt over the MLS group.
//! - [`ratchet`] — Update proposals and MLS message serialization.
//! - [`key_package`] — Single-use `KeyPackage` buffer management.
//! - [`key_position_commit`] — Commits a member's `KeyHistoryAdvance`s, packed
//!   within the two per-Commit limits (spec 09 §9.7.1).
//! - [`lifetime`] — `KeyPackage` `Lifetime` minting/validation via the injected
//!   [`scp_clock::Clock`] (ADR-057 Prereq-1).
//! - [`wrapping_extension`] — `scp_wrapping_key` `LeafNode` extension helpers.
//! - [`keypackage_attestation`] — `scp_keypackage_attestation` (`0xFF03`)
//!   `LeafNode` extension: the DID-to-leaf `KeyPackage` attestation type + wire
//!   format (§9.5.2, §9.7.1).
//! - [`context_extension`] — `scp_context_params` `group_context` extension
//!   helpers (§5.13.3, finding FFI-02).
//! - [`epoch_grace`] — Epoch grace-window store (forward-secrecy bound).
//! - [`provider`] — The in-memory MLS provider, which zeroizes its storage on
//!   drop and refuses to store the MLS signer (persistence spec §17.9).
//! - [`error`] — MLS-specific error types.
//! - [`admission`] — SCP leaf admission for added and replaced leaves.
//! - [`capabilities`] — The one set of leaf capabilities every SCP leaf
//!   declares (§5.13.3, §9.18.7).
//! - [`capability_checks`] — The receiver capability checks on a leaf and a
//!   group context (§5.13.3, §9.7.1 check 4b, §13.7.4).
//! - [`attested_key_package`] — Mints a `KeyPackage` whose leaf carries a
//!   `0xFF03` attestation over the keys the leaf holds (§9.7.1).
//! - [`leaf_attestation`] — The ten-field leaf attestation and its `0xFF03`
//!   body (§9.5.2, ADR-066 decision 40), beside the eight-field type.
//! - [`attested_mint`] — Mints a `KeyPackage`, founds a group, and replaces
//!   a group's own leaf by Update proposal or `UpdatePath`, each leaf carrying
//!   a ten-field attestation signed through a custody-signer port (§9.7.1
//!   sites 1 to 3).
//! - [`leaf_checks`] — The receiver's check-set for an attested leaf at each
//!   leaf-entry site, its key-state-free checks, and the sender's freshness
//!   check (§9.7.1).
//! - [`leaf_map_store`] — Each epoch's leaf map, stored beside the epoch's
//!   message secrets and written in the transaction that merges a Commit
//!   (§9.7.1, "The leaf map").
//!
//! See ADR-001 in `.docs/adrs/phase-1.md` for the MLS wrapper design and
//! ADR-057 for the `scp-mls` extraction.

// The crate holds the MLS signer, `destroy_group`, and the zeroizing provider;
// no unsafe code may enter it.
#![forbid(unsafe_code)]

pub mod admission;
pub mod attested_key_package;
pub mod attested_mint;
pub mod capabilities;
pub mod capability_checks;
pub mod context_extension;
pub mod convergent_timestamp;
pub mod credential;
pub mod crypto_provider;
pub mod encrypt;
pub mod epoch_grace;
pub mod error;
pub mod governance_leaf_block;
pub mod governance_sign;
pub mod governance_signatures;
pub mod group;
pub mod key_package;
pub mod key_position_commit;
pub mod keypackage_attestation;
pub mod leaf_attestation;
pub mod leaf_checks;
pub mod leaf_key;
pub mod leaf_map_store;
mod leaf_signer;
pub mod lifetime;
pub mod provider;
pub mod ratchet;
pub mod snapshot;
#[cfg(test)]
mod test_signing;
#[cfg(test)]
mod test_wrapping;
pub mod tree_install;
pub mod wire;
pub mod wrapping_extension;

// Re-export primary public API types for convenience.
pub use admission::{AdmittedLeaf, LeafAdmissionRejection, MAX_LEAVES_PER_DID, MemberLeaves};
pub use attested_mint::{
    AttestationSigner, AttestedCommit, AttestedUpdate, ContextLeafFounding, KeyPackageMint,
    MintedKeyPackage, ReplacementMint, commit_with_attested_path, found_attested_group,
    merge_attested_commit, mint_attested_key_package, propose_attested_update,
};
pub use capabilities::scp_leaf_capabilities;
pub use capability_checks::{
    CapabilityError, RuleSet, check_group_context_extensions, check_leaf_capabilities,
    check_rule_set,
};
pub use convergent_timestamp::{
    CONVERGENT_TIMESTAMP_AAD_LEN, CONVERGENT_TIMESTAMP_AAD_MAGIC, CONVERGENT_TIMESTAMP_AAD_VERSION,
    decode_convergent_timestamp_aad, encode_convergent_timestamp_aad,
};
pub use credential::ScpCredential;
pub use encrypt::{DecryptedContent, InboundChange};
pub use error::{ContextExtensionRefusal, GovernanceLeafBlockError, MlsError, SignerDefect};
pub use governance_leaf_block::{
    BlockKey, GovernanceLeafBlockInput, MAX_GOVERNANCE_LEAF_BODY_LEN, StagedGovernanceCommit,
    open_block, receive_commit, seal_block,
};
pub use keypackage_attestation::{
    AttestationTrigger, AttestationVerifyError, KeyPackageAttestation,
    MAX_ATTESTATION_KEY_RESOLUTION_STALENESS, MAX_KEYPACKAGE_ATTESTATION_LIFETIME,
    SCP_KEYPACKAGE_ATTESTATION_DOMAIN, SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
};
pub use leaf_attestation::{
    LeafAttestation, LeafAttestationDecodeError, LeafAttestationField, LeafSignatureInvalid,
    UnsignedLeafAttestation,
};
pub use leaf_checks::{
    AddSite, LeafCheck, LeafCheckError, LeafCheckSite, SenderFreshnessError, check_attested_leaf,
    check_leaf_key_state_free, check_sender_freshness,
};

// The MLS signing key pair appears in this crate's public op signatures
// (`generate_key_package` returns it; `join_group` consumes it). Re-export it so
// consumers — notably the in-browser participant driver (ADR-057) — can name
// the type without taking a direct dependency on `openmls_basic_credential`.
pub use context_extension::{
    extract_context_params, group_context_extensions, make_context_params_extension,
};
pub use crypto_provider::ScpMlsCrypto;
pub use group::{
    AddMemberResult, PendingSigners, RemoveMemberResult, SCP_CIPHERSUITE, ScpMlsGroup, add_member,
    add_member_with_convergent_timestamp, create_group, create_group_with_context, destroy_group,
    generate_key_package, generate_key_package_with_context_params, join_group, key_package_in_did,
    remove_member, require_key_package_suite, require_scp_ciphersuite,
};
pub use leaf_key::{LEAF_SIGNATURE_KEY_LEN, LEAF_SIGNATURE_SCHEME, LeafSigner};
pub use lifetime::{
    KEY_PACKAGE_LIFETIME_MARGIN_SECS, KEY_PACKAGE_LIFETIME_MAX_RANGE_SECS,
    KEY_PACKAGE_LIFETIME_SECS, KEY_PACKAGE_MIN_NOT_BEFORE_AGE_SECS,
    KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS, key_package_lifetime, validate_key_package_lifetime,
    validate_key_package_lifetime_for_add,
};
// The snapshot STRUCTS (`MlsGroupSnapshot`, `PendingJoinSnapshot`) are NOT
// re-exported: they have private fields, no public constructor, and appear in no
// public signature (serde reaches them through the free fns / methods, which does
// not need `pub`). Only the round-trip entry points are public API.
pub use snapshot::{restore_pending_join, serialize_pending_join};
pub use tree_install::{
    TreeInstall, TreeInstallError, TreeInstallOutcome, TreeInstallRefusal, held_tips, install_tree,
};
pub use wrapping_extension::{
    SCP_WRAPPING_KEY_EXTENSION_TYPE, WRAPPING_KEY_SIZE, decode_wrapping_key,
    extract_member_wrapping_key, extract_own_wrapping_key, extract_wrapping_key,
    find_leaf_index_by_did, leaf_node_params_with_wrapping_key, make_wrapping_key_extension,
};

// The in-memory MLS provider holds all key material in process memory,
// zeroizes its storage values on drop, and refuses to store the MLS signer
// (persistence spec §17.9). The native runtime snapshots it to durable storage
// and an in-browser client snapshots it to `IndexedDB`, both out of band
// (§17.9.1). It lives in `scp-mls` so the sync MLS machine is self-contained
// (ADR-057).
pub use provider::{InMemoryMlsProvider, InMemoryMlsStorage, InMemoryMlsStorageError};
