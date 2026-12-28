//! A key custody failure carried as a typed value.
//!
//! The runtime reports a failed `KeyCustody` call through error types that
//! live in crates below `scp-platform` (`scp-protocol`, `scp-event-log`),
//! which therefore cannot hold a `PlatformError`. They hold a
//! [`CustodyFailure`] instead, and every bridge reports the code
//! `scp_protocol::error_codes::custody_failure_code` assigns to its
//! [`CustodyFailureKind`], from the codes `.docs/standards/sdk-common.md`
//! registers. A pseudonym whose identity key was destroyed fails with
//! key-not-found (`09-security-model.md` §9.10.4.A).

/// Which custody failure occurred.
///
/// The kind alone decides the error code a bridge reports. A `PlatformError`
/// from a sibling platform trait (device attestation, push) or an unsupported
/// operation keeps its own kind, so its code never reads as a key custody
/// failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyFailureKind {
    /// The key handle is unknown or its key was destroyed.
    KeyNotFound,
    /// The bridge rejected a pseudonym the host custody derived.
    PseudonymRejected,
    /// The custody backend's durable store is closed (spec §17.6 "One Opener
    /// per Durable Directory").
    StorageClosed,
    /// The custody backend's durable directory lock is still held (spec §17.6
    /// "One Opener per Durable Directory").
    StorageLockHeld,
    /// Custody did not answer within the ADR-049 Decision 7a signing budget.
    TimedOut,
    /// A device attestation operation failed
    /// (`PlatformError::AttestationError`).
    AttestationFailed,
    /// The backend does not support an optional operation
    /// (`PlatformError::Unsupported`).
    Unsupported,
    /// A received push payload is not the platform's wake signal. The five
    /// `Push*` kinds mirror `PushFailureKind` (ADR-006 2026-10-12 amendment).
    PushWakePayloadInvalid,
    /// The relay rejected a push registration: its signature, key state or
    /// encoding is invalid.
    PushRegistrationRejected,
    /// The relay cannot verify a push registration's signature yet.
    PushVerifierUnavailable,
    /// The relay has no push sender for the registration's platform.
    PushPlatformUnavailable,
    /// The device's push provider (APNs, FCM) failed, such as a failed token
    /// registration.
    PushProviderFailed,
    /// A KEM `enc` handed to a custody's `decapsulate` is malformed: not
    /// 1,665 bytes, or its P-384 part is not a point (`09-security-model.md`
    /// §9.5). The bytes came from outside the custody, so this is the
    /// caller's input, not a custody fault.
    InvalidEnc,
    /// The custody backend failed for any other reason.
    Failed,
}

/// A failed key custody call: its [`CustodyFailureKind`] and the backend's
/// description.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("key custody failed: {detail}")]
pub struct CustodyFailure {
    /// Which custody failure occurred.
    pub kind: CustodyFailureKind,
    /// The backend's description of the failure.
    pub detail: String,
}

impl CustodyFailure {
    /// Returns whether the key handle was unknown or its key destroyed.
    #[must_use]
    pub const fn is_key_not_found(&self) -> bool {
        matches!(self.kind, CustodyFailureKind::KeyNotFound)
    }
}
