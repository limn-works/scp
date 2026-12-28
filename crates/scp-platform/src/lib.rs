#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
//! Platform abstraction layer for SCP.
//!
//! This crate defines the four platform abstraction traits that every SCP
//! component depends on for device-specific capabilities:
//!
//! - [`KeyCustody`] — Cryptographic key management (generation, signing, ECDH,
//!   pseudonym derivation). Production: Secure Enclave (iOS), Android Keystore.
//! - [`DeviceAttestation`] — Device attestation tokens (App Attest, Play Integrity).
//! - [`Push`] — Push notification registration and handling (APNs, FCM).
//! - [`Storage`] — Persistent key-value byte storage (Keychain, encrypted `SQLite`).
//!
//! All traits are `Send + Sync` with async methods, designed for injection
//! through initializers. Production implementations use hardware security;
//! testing implementations (in-memory, see ADR-006) provide identical API
//! surfaces with no external dependencies.
//!
//! # Architecture
//!
//! See ADR-006 ("In-Memory Platform Adapter") in `.docs/adrs/phase-1.md` for
//! the full design rationale. The trait definitions in this crate are the
//! authoritative source for all platform adapter contracts.
//!
//! # Usage
//!
//! Components accept platform traits as generic parameters or trait objects:
//!
//! ```rust,ignore
//! async fn create_identity<K: scp_platform::KeyCustody>(custody: &K) {
//!     let handle = custody.generate_keypair(scp_platform::KeyType::Ed25519).await?;
//!     // ...
//! }
//! ```

#![forbid(unsafe_code)]

#[cfg(target_os = "android")]
pub mod android;
#[cfg(feature = "apple")]
pub mod apple;
// The Rust-side custody record that fixes a callback key's type and role
// (spec §17.3 `custody/record/{namespace}/{key_id}`; SCP-345).
pub mod custody_record;
// The one atomic, durable writer of small secret files (key file, salt,
// storage key): temp file at 0600, fsync, rename or link, directory fsync.
#[cfg(any(feature = "file", feature = "sqlite"))]
pub mod durable_file;
pub mod encrypted;
#[cfg(feature = "encrypting")]
pub mod encrypting_adapter;
pub mod error;
#[cfg(feature = "file")]
pub mod file;
#[cfg(feature = "filesystem")]
pub mod filesystem;
// The one type in this crate that takes an exclusive advisory file lock; it
// unlocks before it closes the file (spec §17.6, §17.8).
#[cfg(any(feature = "file", feature = "sqlite"))]
pub mod file_lock;
// The one durability-only in-memory adapter, `InMemoryStorage`, gated by the
// `in-memory-storage` feature, NOT `testing`. It loses state on restart but
// nullifies no security property (spec §17.17.2 durability-only-vs-nullifier
// classification), so a shipped build may compile it and select it
// explicitly (e.g. via `StorageConfig`), never as a default or fallback (spec
// §17.17 selection mandatory / never-default / never-fallback). See ADR-062 §0.
#[cfg(feature = "in-memory-storage")]
pub mod in_memory;
// Test-only doubles, gated by the `testing` feature, NOT by
// `software_platform`: the nullifiers `InMemoryKeyCustody`,
// `InMemoryDeviceAttestation`, and `InMemoryPreRotationCustody`, and
// `InMemoryPush`, whose UUID token no push service issued, so it delivers no
// wake. Production mobile builds enable `software_platform` (for crypto
// primitives) and compile none of these doubles. See GitHub issue #88,
// ADR-006, and ADR-062 §0 (amended 2026-10-12).
#[cfg(feature = "testing")]
pub mod testing;
// Shared Argon2id passphrase→key derivation (spec §17.6 / §17.8). Single
// source of the Argon2id parameterization; used by FileKeyCustody (`file`),
// the SqliteStorage passphrase constructor (`sqlite`) and the headless
// next-set custody's encrypted offline backup (`software_platform`).
#[cfg(any(feature = "file", feature = "sqlite", feature = "software_platform"))]
pub mod kdf;
// The headless copyable next-set custody (09-security-model.md §9.7.4.1
// item 4; SCP-390).
#[cfg(feature = "software_platform")]
pub mod headless_backup;
#[cfg(feature = "sqlite")]
pub mod sqlite;
// Versioned storage envelope + spec §17.3 key conventions. The single source of
// the `StoredValue` format and `identity/{did}/document` key convention that
// `scp-runtime`'s `ProtocolRepository` writes.
// The store set a pending recovery handle lives in (09-security-model.md
// §9.7.4.2 R10, 17-persistence-and-storage.md §17.8; SCP-392 criterion 2).
pub mod recovery_handle_store;
pub mod signer;
pub mod store_value;
#[cfg(feature = "sync")]
pub mod syncable;
pub mod traits;

// Re-export all public types for ergonomic access.
pub use custody_record::{CustodyRecord, CustodyRecordStore};
pub use encrypted::EncryptedStorage;
// The key-event signer contract (09-security-model.md §9.7.4.2 R10), so a
// custody implementor and its callers need no direct scp-kel dependency.
pub use error::{PlatformError, PushFailureKind};
pub use recovery_handle_store::{RecoveryLease, RecoveryLeases, SdkLocalMember};
// The store set (09-security-model.md §9.7.4.2 R10; SCP-392 criterion 2) lives in the
// wasm-safe scp-kel so a browser member implements the same traits; these
// names, the §17.8 codecs included, are re-exported so a platform adapter
// needs no direct scp-kel import.
pub use scp_kel::recovery_store::{
    AdvanceTarget, CosignHold, CredentialId, CredentialIdError, CredentialStore, EntrySource,
    LAST_REVEAL_MARKER_BYTES, LargeBlobClearingAct, LargeBlobMembership, LargeBlobNotLanded,
    LargeBlobWrite, LastRevealMarker, MAX_CREDENTIAL_ID_BYTES, MaybeSync, MemberRead,
    MemberRemoval, MemberWrite, NoLargeBlob, NoPlatformAccount, NotReachedCause,
    PlatformAccountAbsence, PlatformAccountSlot, RECOVERY_HANDLE_BYTES, RecordDecodeError,
    RecoveryEventStore, RecoveryHandle, RecoveryHandleStore, RecoveryPhase, RecoveryRecordStore,
    RecoveryStoreError, RemovalBasis, RemovalCause, RemovalReport, RevealKind, SetLease, SetRead,
    StoreEntry, StoreRead, StoreSet, StoreSetMembers, StoreSetRecord, StoreWriteFailure,
    WriteReport, check_event_length, decode_entry, decode_store_set_record, encode_entry,
    encode_store_set_record,
};
pub use scp_kel::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, MaybeSend, ProbeSignature,
    SigningChange,
};
pub use signer::{CompositeCustodySigner, CustodySigner};
pub use store_value::{
    CURRENT_STORE_VERSION, StoreValueError, StoredValue, from_stored_value_bytes,
    identity_document_key, sanitize_key_component, to_stored_value_bytes,
};
pub use traits::{
    ArtifactRefusal, BackupArtifact, BackupCeremony, BackupCeremonyError, BackupRequest,
    CustodyType, DeviceAttestation, DeviceAttestationToken, ENCRYPTED_BACKUP_BYTES, KeyCustody,
    KeyHandle, KeyRole, KeyType, NextSetCustody, NextSetCustodyError, NextSetKeyHandle,
    PassphraseSource, PreRotationCustody, PreRotationCustodyError, PreRotationCustodyKind,
    PreRotationKeyHandle, Pseudonym, PublicKey, Push, PushToken, RestoreMaterial, RestorePurpose,
    SHAMIR_SHARE_BYTES, SHAMIR_SHARE_COUNT, SHAMIR_THRESHOLD, Signature, Storage, WakeSignal,
    composite_public_key, composite_seed, mlkem1024p384_decapsulate, mlkem1024p384_enc,
    mlkem1024p384_key_from_seed, refuse_key_event_mint, require_derive_source,
    sign_with_composite_seed,
};
