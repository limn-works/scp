//! The error codes that the native bridges and the browser client both emit,
//! and the two mappings that pick them.
//!
//! The native registry (`scp-ffi-common`'s `error_codes`) holds every other
//! code. The bridges' crate pulls tokio and the native DHT, so the browser
//! client (`scp-client-wasm`, inside the ADR-057 wasm fence) cannot depend on
//! it. A code that both reach is therefore defined here once, in a crate both
//! depend on, and the native registry defines its constant of the same name
//! as this one. `.docs/standards/sdk-common.md` registers every code.
//!
//! [`classify_event_log_error`] maps an [`EventLogError`] to the class and
//! code every bridge and the browser client report, and
//! [`custody_failure_code`] maps a [`CustodyFailure`] to its code.

use scp_crypto::CustodyFailure;
use scp_event_log::EventLogError;

/// A host-derived pseudonym the bridge rejects.
///
/// The bridge rejects a malformed key id or point, a `get_public_key(key_id)`
/// that fails with any code or returns a different point, or a key id already
/// bound to another point (ADR-021 2026-09-27 amendment). Custody failures of
/// the derive call itself carry the code [`custody_failure_code`] assigns.
pub const IDENT_1055: &str = "SCP-IDENT-1055";
/// Context operation failed.
pub const CTX_2001: &str = "SCP-CTX-2001";
/// Absence claim refused: the context's event log holds a leaf whose hash is
/// the claimed event hash, so no absence proof exists.
///
/// Maps from `EventLogError::AbsenceProofForPresentEvent`
/// ([`classify_event_log_error`]).
pub const CTX_2150: &str = "SCP-CTX-2150";
/// Event-log proof or checkpoint refused: the context's event log holds no
/// leaf, so no proof or checkpoint covers it.
///
/// Maps from `EventLogError::EmptyLog`
/// ([`classify_event_log_error`]).
pub const CTX_2151: &str = "SCP-CTX-2151";
/// Key not found: the key handle is unknown or its key was destroyed.
///
/// Every native bridge reports `PlatformError::KeyNotFound` with this code,
/// and a host custody callback signals key-not-found by failing with it; the
/// bridge maps a host failure with any other code to a custody error
/// ([`CRYPTO_4060`]). A pseudonym whose identity was destroyed fails with this
/// code (`09-security-model.md` §9.10.4.A).
pub const CRYPTO_4006: &str = "SCP-CRYPTO-4006";
/// Key custody error: a key custody provider, or a host's custody callback,
/// failed for a reason that has no more specific code.
///
/// [`custody_failure_code`] decides which custody failures carry this code.
pub const CRYPTO_4060: &str = "SCP-CRYPTO-4060";
/// Unsupported platform operation.
///
/// The backend does not support an optional operation
/// (`PlatformError::Unsupported`), such as an HSM-backed custody
/// asked for an extractable Ed25519 seed or a signature it cannot make.
pub const CRYPTO_4061: &str = "SCP-CRYPTO-4061";
/// Key custody timeout: a custody sign did not answer within the ADR-049
/// Decision 7a signing budget ([`CustodyFailureKind::TimedOut`](scp_crypto::CustodyFailureKind::TimedOut)).
///
/// Not a transport timeout: an unanswered biometric prompt or host callback is
/// not a retryable network fault.
pub const CRYPTO_4062: &str = "SCP-CRYPTO-4062";
/// Push wake payload invalid: a received push payload is not the platform's
/// wake signal (`PushFailureKind::WakePayloadInvalid`).
pub const TRANS_5080: &str = "SCP-TRANS-5080";
/// Push registration rejected: the relay found the registration's signature,
/// key state or encoding invalid (`PushFailureKind::RegistrationRejected`).
pub const TRANS_5081: &str = "SCP-TRANS-5081";
/// Push verifier unavailable: the relay cannot verify a registration's
/// signature yet (`PushFailureKind::VerifierUnavailable`).
pub const TRANS_5082: &str = "SCP-TRANS-5082";
/// Push platform unavailable: the relay has no push sender for the
/// registration's platform (`PushFailureKind::PlatformUnavailable`).
pub const TRANS_5083: &str = "SCP-TRANS-5083";
/// Push provider failure: the device's push provider (APNs, FCM) failed, such
/// as a failed token registration (`PushFailureKind::ProviderFailed`).
pub const TRANS_5084: &str = "SCP-TRANS-5084";
/// Event log validation error.
pub const VALID_7020: &str = "SCP-VALID-7020";
/// Event log verify validation error.
pub const VALID_7022: &str = "SCP-VALID-7022";
/// The durable storage directory's advisory lock is still held.
///
/// Returned when `SqliteStorage::new` or `SqliteStorage::with_passphrase`
/// finds `{dir}/scp.db.lock` held by another store, in this process or
/// another (`scp_platform::PlatformError::StorageLockHeld`). Spec §17.6 "One
/// Opener per Durable Directory" makes the open fail at once: it does not
/// wait for the lock and does not fall back to another backend.
///
/// Also returned by an SDK `shutdown` that left the instance's own store
/// holding its lock: the Supervisor drain did not finish
/// (`ShutdownOutcome::TimedOut` with `durable_store_open`), the store refused
/// to close (`ShutdownError::DurableStoreClose`), or an earlier shutdown had
/// not closed it (`ShutdownError::AlreadyShutDown` with
/// `durable_store_open`). A reopen of the
/// directory then fails with this code until the store is released.
pub const STORAGE_8005: &str = "SCP-STORAGE-8005";
/// The store has released its database connection.
///
/// Each bridge's `From<scp_platform::PlatformError>` translation maps
/// `scp_platform::PlatformError::StorageClosed` to this code.
pub const STORAGE_8006: &str = "SCP-STORAGE-8006";
/// Device attestation provider call failed.
///
/// The Android adapter throws it when a Play Integrity token request fails,
/// and the Apple adapter throws it when Apple's App Attest service answers
/// with an error that no narrower `SCP-ATTEST-` code names, or when the
/// caller's task is cancelled while its App Attest call is queued or waiting
/// for Apple's answer. Every native bridge reports
/// `PlatformError::AttestationError` with it ([`custody_failure_code`]).
pub const ATTEST_9001: &str = "SCP-ATTEST-9001";

/// The bridge error code for a runtime [`CustodyFailure`].
///
/// One mapping for the `PyO3`, napi-rs and `UniFFI` bridges and the browser
/// client: key-not-found is
/// [`CRYPTO_4006`], a rejected host pseudonym is [`IDENT_1055`], a closed
/// custody store is [`STORAGE_8006`], a custody store whose directory lock is
/// still held is [`STORAGE_8005`], a custody sign past the ADR-049 Decision 7a
/// budget is [`CRYPTO_4062`], a device attestation failure is
/// [`ATTEST_9001`], an unsupported operation is [`CRYPTO_4061`], each push
/// failure kind has its own code from [`TRANS_5080`] to [`TRANS_5084`], and
/// any other custody failure is [`CRYPTO_4060`].
#[must_use]
pub const fn custody_failure_code(e: &CustodyFailure) -> &'static str {
    use scp_crypto::CustodyFailureKind as Kind;
    match e.kind {
        Kind::KeyNotFound => CRYPTO_4006,
        Kind::PseudonymRejected => IDENT_1055,
        Kind::StorageClosed => STORAGE_8006,
        Kind::StorageLockHeld => STORAGE_8005,
        Kind::TimedOut => CRYPTO_4062,
        Kind::AttestationFailed => ATTEST_9001,
        Kind::Unsupported => CRYPTO_4061,
        Kind::PushWakePayloadInvalid => TRANS_5080,
        Kind::PushRegistrationRejected => TRANS_5081,
        Kind::PushVerifierUnavailable => TRANS_5082,
        Kind::PushPlatformUnavailable => TRANS_5083,
        Kind::PushProviderFailed => TRANS_5084,
        Kind::Failed => CRYPTO_4060,
    }
}

/// The error class and code of one [`EventLogError`] value, which every
/// bridge and the browser client report for an event-log call that fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLogErrorClass<'a> {
    /// A key custody failure; its code is [`custody_failure_code`], and a
    /// bridge's `custody_failure` constructor picks its class.
    Custody(&'a CustodyFailure),
    /// A context error with this code.
    Context(&'static str),
    /// A rejected event or claim, with this code.
    Validation(&'static str),
}

impl EventLogErrorClass<'_> {
    /// The code reported for this class.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Custody(failure) => custody_failure_code(failure),
            Self::Context(code) | Self::Validation(code) => code,
        }
    }
}

/// Classifies `e` into the error class and code every bridge and the browser
/// client report.
///
/// This is the one mapping from an [`EventLogError`]. The match is exhaustive
/// with no wildcard arm, so a new variant does not compile until it gets a
/// code here.
#[must_use]
pub const fn classify_event_log_error(e: &EventLogError) -> EventLogErrorClass<'_> {
    use EventLogErrorClass as K;
    match e {
        EventLogError::Custody(failure) => K::Custody(failure),
        // An event that breaks the log's hash chain, signature, sequence or
        // §5.4.5 billing rule is refused at insert.
        EventLogError::PrevHashMismatch { .. }
        | EventLogError::InvalidSignature { .. }
        | EventLogError::SequenceMismatch { .. }
        | EventLogError::ChunksBilledMismatch { .. } => K::Validation(VALID_7020),
        // An inclusion claim names a leaf index past the end of the log.
        EventLogError::LeafIndexOutOfBounds { .. } => K::Validation(VALID_7022),
        EventLogError::AbsenceProofForPresentEvent => K::Context(CTX_2150),
        EventLogError::EmptyLog => K::Context(CTX_2151),
        // An event or payload that cannot be serialized: no code names the
        // case, so it takes the context's generic operation failure.
        EventLogError::SerializationFailed(_) => K::Context(CTX_2001),
    }
}
