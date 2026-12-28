//! Error hierarchy and mapping for the napi-rs bridge.
//!
//! Rust `Result<T, ScpNapiError>` maps to JS `Promise` rejection. Each variant
//! carries a stable error code string (`SCP-{CATEGORY}-{NUMBER}`) for
//! programmatic handling in TypeScript.
//!
//! The error code categories match `.docs/standards/sdk-common.md`:
//!
//! | Prefix | Range | Category |
//! |--------|-------|----------|
//! | `SCP-IDENT-` | 1000-1999 | Identity errors |
//! | `SCP-CTX-` | 2000-2999 | Context errors |
//! | `SCP-PERM-` | 3000-3999 | UCAN / permission errors |
//! | `SCP-CRYPTO-` | 4000-4999 | Cryptographic errors |
//! | `SCP-TRANS-` | 5000-5999 | Transport errors |
//! | `SCP-OUTLET-` | 6000-6999 | Outlet errors |
//! | `SCP-VALID-` | 7000-7999 | Validation errors |
//!
//! # napi-rs error model
//!
//! napi-rs maps `napi::Error` (which wraps a `Status` and a reason string) to
//! JS `Error` objects. Functions that return `napi::Result<T>` reject the
//! returned Promise when they fail. `ScpNapiError` implements `Into<napi::Error>`
//! so bridge functions can use `?` to propagate errors.
//!
//! See ADR-022 in `.docs/adrs/phase-4.md`.

use napi::Status;
use scp_ffi_common::error_codes as codes;

// ---------------------------------------------------------------------------
// ScpNapiError — unified error type for the napi bridge layer
// ---------------------------------------------------------------------------

/// Unified error type for the napi-rs bridge.
///
/// Each variant maps to one category in the cross-SDK error hierarchy defined
/// in `.docs/standards/sdk-common.md`. The `message` and `code` fields are
/// embedded in the JS `Error` message string so the TypeScript wrapper can
/// parse them into typed `ScpError` subclasses.
///
/// # TypeScript error mapping
///
/// The JS `Error.message` property has the format:
/// `"[{code}] {category} error: {message}"`.
/// The TypeScript SDK parses the bracketed code prefix to select the
/// appropriate `ScpError` subclass.
#[derive(Debug, thiserror::Error)]
pub enum ScpNapiError {
    /// An identity operation failed (DID creation, resolution, key rotation).
    #[error("[{code}] identity error: {message}")]
    Identity {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-IDENT-1001`).
        code: String,
    },

    /// A context lifecycle operation failed (create, join, leave, close, send).
    #[error("[{code}] context error: {message}")]
    Context {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-CTX-2001`).
        code: String,
    },

    /// A capability or governance permission check failed.
    #[error("[{code}] permission error: {message}")]
    Permission {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-PERM-3001`).
        code: String,
    },

    /// A cryptographic operation failed (MLS, sender keys, encryption).
    ///
    /// Messages never include key material or internal crypto state.
    #[error("[{code}] crypto error: {message}")]
    Crypto {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-CRYPTO-4001`).
        code: String,
    },

    /// A transport operation failed (connection, send, subscription).
    #[error("[{code}] transport error: {message}")]
    Transport {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-TRANS-5001`).
        code: String,
    },

    /// A outlet operation failed (registration, invocation, verification).
    #[error("[{code}] outlet error: {message}")]
    Outlet {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-OUTLET-6001`).
        code: String,
    },

    /// Input validation failed (malformed data, schema mismatch, constraint violation).
    #[error("[{code}] validation error: {message}")]
    Validation {
        /// Human-readable error message.
        message: String,
        /// Stable error code (e.g. `SCP-VALID-7001`).
        code: String,
    },

    /// A §6.2.4 cross-context outlet-invocation saga aborted (ADR-049 §3a).
    ///
    /// The code tells its causes apart.
    ///
    /// napi-rs collapses every `ScpNapiError` to a single `napi::Error` whose
    /// only payload is a message string (the TypeScript SDK reverses the
    /// `[{code}]` prefix into a typed `ScpError`). So the load-bearing
    /// structured datum — the rate-limit back-off hint — is appended to the
    /// message in a machine-parseable `(retry_after_ms=…)` suffix that the TS
    /// wrapper reads. `retry_after_ms` is rendered as a literal `null` when
    /// `None` (NEVER `0`): a `0` would read as "retry immediately" and re-trip
    /// the same hard limit. The field stays `Option<u64>` here so the value is
    /// read STRUCTURALLY off `SagaAbortReason::RateLimited`, never re-parsed.
    #[error(
        "[{code}] saga aborted: {message} (retry_after_ms={})",
        retry_after_ms.map_or_else(|| "null".to_owned(), |v| v.to_string())
    )]
    SagaAborted {
        /// Human-readable detail.
        message: String,
        /// Stable error code.
        code: String,
        /// Rate-limit back-off hint in milliseconds, or `None` (never `0`).
        retry_after_ms: Option<u64>,
    },

    /// A §6.2.4 saga exhausted its Commit retries and may have diverged
    /// (ADR-049 §3a).
    ///
    /// The durable `saga_id` operator-repair handle is appended to the message
    /// in a machine-parseable `(saga_id=…)` suffix for the TS wrapper, and held
    /// STRUCTURALLY in the variant.
    #[error("[{code}] saga needs repair: {message} (saga_id={saga_id})")]
    SagaNeedsRepair {
        /// Human-readable detail.
        message: String,
        /// The canonical `SCP-SAGA-13065` code.
        code: String,
        /// The durable saga identifier — the operator-repair handle.
        saga_id: String,
    },

    /// A §6.2.4 saga's participant context set overlapped an in-flight saga
    /// (§5.15.4).
    ///
    /// The contended context id is appended to the message in a
    /// machine-parseable `(contended_context=…)` suffix for the TS wrapper, and
    /// held STRUCTURALLY in the variant.
    #[error("[{code}] saga busy: {message} (contended_context={contended_context})")]
    SagaBusy {
        /// Human-readable detail.
        message: String,
        /// The canonical `SCP-SAGA-13066` code.
        code: String,
        /// The shared context id that forced serialization.
        contended_context: String,
    },
}

impl From<ScpNapiError> for napi::Error {
    fn from(e: ScpNapiError) -> Self {
        Self::new(Status::GenericFailure, e.to_string())
    }
}

// ---------------------------------------------------------------------------
// From<scp-core error types> for ScpNapiError
// ---------------------------------------------------------------------------

/// A bridge wait that could not drive its future (`scp_ffi_common::block_on`)
/// reports `SCP-CTX-2001`, as the `PyO3` bridge does.
impl From<scp_ffi_common::bridge_wait::BridgeBlockOnError> for ScpNapiError {
    fn from(e: scp_ffi_common::bridge_wait::BridgeBlockOnError) -> Self {
        Self::Context {
            message: e.to_string(),
            code: codes::CTX_2001.to_owned(),
        }
    }
}

impl From<scp_identity::dht::IdentityError> for ScpNapiError {
    fn from(e: scp_identity::dht::IdentityError) -> Self {
        use scp_identity::dht::IdentityError as IE;
        use scp_platform::PreRotationCustodyError as PE;

        // A custody failure keeps its custody code (key-not-found is
        // SCP-CRYPTO-4006), not the generic identity code.
        let e = match e {
            IE::Platform(pe) => return Self::from(pe),
            other => other,
        };

        if let IE::PreRotation(pre_err) = &e {
            let code = match pre_err {
                PE::HandleNotFound => codes::IDENT_1047,
                PE::Unavailable(_) => codes::IDENT_1048,
                PE::UserDeclined => codes::IDENT_1049,
                PE::Storage(_) => codes::IDENT_1050,
                PE::InvalidCallbackResponse(_) => codes::IDENT_1051,
                PE::CommitmentMismatch => codes::IDENT_1052,
            };
            return Self::Identity {
                message: format!("{e}"),
                code: code.to_owned(),
            };
        }

        // `MigrationPublishFailed` is the typed recovery handle from
        // `DidDht::migrate_identity` (phase-1 surface). Structured
        // partial-state plumbing lands in subsequent PRs — this arm only
        // surfaces the code + message body.
        if matches!(&e, IE::MigrationPublishFailed { .. }) {
            return Self::Identity {
                message: format!("{e}"),
                code: codes::IDENT_1053.to_owned(),
            };
        }

        Self::Identity {
            message: format!(
                "{e} — check DID format, key custody configuration, or DHT connectivity"
            ),
            code: codes::IDENT_1001.to_owned(),
        }
    }
}

/// Extracts a leading `SCP-XXX-NNNN` error code from a message body, if any.
///
/// Mirrors the `PyO3` bridge's `extract_scp_code` helper. Used to recover
/// economy (12xxx) and outlet-invocation (6xxx) codes embedded inside
/// `ContextError::PermissionDenied(String)` so TypeScript callers can
/// check `.code` instead of string-matching the message body.
pub(crate) fn extract_scp_code(message: &str) -> Option<String> {
    let trimmed = message.trim_start();
    let rest = trimmed.strip_prefix("SCP-")?;
    let end = rest.find(|c: char| c == ':' || c.is_whitespace())?;
    let suffix = &rest[..end];
    let (category, number) = suffix.split_once('-')?;
    if category.is_empty()
        || !category.chars().all(|c| c.is_ascii_alphabetic())
        || number.is_empty()
        || !number.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some(format!("SCP-{category}-{number}"))
}

impl From<scp_core::context::ContextError> for ScpNapiError {
    /// Maps through the shared [`classify_context_error`], so every
    /// `ContextError` variant carries the same code in every binding.
    ///
    /// [`classify_context_error`]: scp_ffi_common::context_error_class::classify_context_error
    fn from(e: scp_core::context::ContextError) -> Self {
        Self::from_context_error(format!("{e}"), &e)
    }
}

impl ScpNapiError {
    /// The bridge error for `e`, reported with `message`, by the class and code
    /// the shared `classify_context_error` names. A variant with no dedicated
    /// code ([`ContextErrorClass::Generic`]) reports `SCP-CTX-2001` with a hint.
    ///
    /// [`ContextErrorClass::Generic`]: scp_ffi_common::context_error_class::ContextErrorClass::Generic
    pub(crate) fn from_context_error(message: String, e: &scp_core::context::ContextError) -> Self {
        use scp_ffi_common::context_error_class::{ContextErrorClass as K, classify_context_error};
        match classify_context_error(e) {
            K::Custody(failure) => Self::custody_failure(message, failure),
            K::Context(code) => Self::Context {
                message,
                code: code.to_owned(),
            },
            K::Generic => Self::Context {
                message: format!("{message} — verify context state, membership, and permissions"),
                code: codes::CTX_2001.to_owned(),
            },
            K::Validation(code) => Self::Validation {
                message,
                code: code.to_owned(),
            },
            K::Crypto(code) => Self::Crypto {
                message,
                code: code.to_owned(),
            },
            // Recover an embedded SCP-PERM-/SCP-OUTLET-/SCP-ECON- code from the
            // runtime's `PermissionDenied(String)` so the typed-envelope
            // contract holds for outlet-economy failures. The residual
            // `SCP-OUTLET-` branch catches outlet diagnostics the runtime still
            // emits as a raw `PermissionDenied` (the settle-path
            // `SCP-OUTLET-6089` carrier).
            K::PermissionDenied(msg) => {
                let code = extract_scp_code(msg).unwrap_or_else(|| codes::PERM_3001.to_owned());
                if code.starts_with("SCP-PERM-") {
                    Self::Permission { message, code }
                } else if code.starts_with("SCP-OUTLET-") {
                    Self::Outlet { message, code }
                } else {
                    Self::Context { message, code }
                }
            }
            K::Outlet(code) => Self::Outlet {
                message,
                code: code.to_owned(),
            },
        }
    }
}

impl From<scp_core::context::builder::ContextCreationError> for ScpNapiError {
    fn from(e: scp_core::context::builder::ContextCreationError) -> Self {
        // A wrapped error with a dedicated code keeps it, the one rule every
        // bridge applies (`coded_creation_failure`): the core's empty-ceiling
        // rejection keeps its validation code (construction.md M2), a create
        // refused because Supervisor shutdown began keeps SCP-CTX-2138
        // (ADR-049 Decision 16), and a custody failure keeps its custody code
        // (ADR-006 2026-09-29 amendment).
        let e = match scp_ffi_common::context_error_class::coded_creation_failure(e) {
            Ok(inner) => return inner.into(),
            Err(e) => e,
        };
        Self::Context {
            message: format!(
                "context creation failed: {e} — check context parameters and identity"
            ),
            code: codes::CTX_2002.to_owned(),
        }
    }
}

impl From<scp_core::context::templates::TemplateError> for ScpNapiError {
    fn from(e: scp_core::context::templates::TemplateError) -> Self {
        Self::Context {
            message: format!(
                "template validation failed: {e} — ensure context params match the template"
            ),
            code: codes::CTX_2003.to_owned(),
        }
    }
}

impl From<scp_core::context::roles::RoleError> for ScpNapiError {
    fn from(e: scp_core::context::roles::RoleError) -> Self {
        Self::Context {
            message: format!(
                "role operation failed: {e} — verify role definitions and member permissions"
            ),
            code: codes::CTX_2004.to_owned(),
        }
    }
}

impl From<scp_core::context::ttl::TtlError> for ScpNapiError {
    fn from(e: scp_core::context::ttl::TtlError) -> Self {
        Self::Context {
            message: format!(
                "TTL operation failed: {e} — check TTL configuration and context state"
            ),
            code: codes::CTX_2005.to_owned(),
        }
    }
}

impl From<scp_core::context::promotion::PromotionError> for ScpNapiError {
    fn from(e: scp_core::context::promotion::PromotionError) -> Self {
        Self::Context {
            message: format!(
                "context promotion failed: {e} — verify eligibility and governance rules"
            ),
            code: codes::CTX_2006.to_owned(),
        }
    }
}

impl From<scp_core::context::outlets::OutletError> for ScpNapiError {
    fn from(e: scp_core::context::outlets::OutletError) -> Self {
        Self::Outlet {
            message: format!(
                "outlet operation failed: {e} — check outlet registration, permissions, and input schema"
            ),
            code: codes::OUTLET_6001.to_owned(),
        }
    }
}

impl From<scp_core::context::outlets::invoke::InvocationError> for ScpNapiError {
    fn from(e: scp_core::context::outlets::invoke::InvocationError) -> Self {
        Self::Outlet {
            message: format!(
                "outlet invocation failed: {e} — verify outlet ID, input, and caller permissions"
            ),
            code: codes::OUTLET_6002.to_owned(),
        }
    }
}

impl From<scp_core::context::outlets::schema::SchemaValidationError> for ScpNapiError {
    fn from(e: scp_core::context::outlets::schema::SchemaValidationError) -> Self {
        Self::Validation {
            message: format!(
                "schema validation failed: {e} — check input against the outlet's JSON Schema"
            ),
            code: codes::VALID_7001.to_owned(),
        }
    }
}

impl From<scp_core::crypto::mls::error::MlsError> for ScpNapiError {
    fn from(e: scp_core::crypto::mls::error::MlsError) -> Self {
        use scp_core::crypto::mls::error::MlsError as E;
        let code = match &e {
            E::LeafAttestationDecode(_) => codes::CRYPTO_4068,
            E::AttestationSignerNotP256 => codes::CRYPTO_4069,
            // A custody refusal keeps the custody failure's own code.
            E::AttestationSign(scp_crypto::SignError::Custody(failure)) => {
                return Self::custody_failure(format!("attested leaf mint failed: {e}"), failure);
            }
            E::AttestationSign(_) => codes::CRYPTO_4070,
            E::OwnLeafNotAttested => codes::CRYPTO_4071,
            E::TreeKey(error) => scp_core::error_codes::tree_key_error_code(error),
            E::LeafMap(_) => codes::CRYPTO_4073,
            E::TreeInstall(error) => error.code(),
            _ => codes::CRYPTO_4001,
        };
        Self::Crypto {
            message: format!(
                "MLS operation failed: {e} — check group state and member key packages"
            ),
            code: code.to_owned(),
        }
    }
}

impl From<scp_core::crypto::sender_keys::SenderKeyError> for ScpNapiError {
    fn from(e: scp_core::crypto::sender_keys::SenderKeyError) -> Self {
        if let scp_core::crypto::sender_keys::SenderKeyError::Custody(failure) = &e {
            return Self::custody_failure(format!("sender key operation failed: {e}"), failure);
        }
        Self::Crypto {
            message: format!(
                "sender key operation failed: {e} — verify key material and encryption parameters"
            ),
            code: codes::CRYPTO_4002.to_owned(),
        }
    }
}

impl From<scp_core::crypto::ucan::UcanError> for ScpNapiError {
    fn from(e: scp_core::crypto::ucan::UcanError) -> Self {
        if let scp_core::crypto::ucan::UcanError::Custody(failure) = &e {
            return Self::custody_failure(format!("UCAN signing failed: {e}"), failure);
        }
        // Canonical UCAN→error-code mapping — see `scp-ffi/src/error.rs`
        // for the full rationale. All bridges route through the shared
        // `scp_ffi_common::ucan_errors` module.
        let code = scp_ffi_common::ucan_errors::ucan_error_code(&e).to_owned();
        Self::Permission {
            message: format!(
                "{e} — check token format, signatures, time bounds, and capability chain"
            ),
            code,
        }
    }
}

impl From<scp_core::envelope::EnvelopeError> for ScpNapiError {
    fn from(e: scp_core::envelope::EnvelopeError) -> Self {
        if let scp_core::envelope::EnvelopeError::Custody(failure) = &e {
            return Self::custody_failure(format!("envelope operation failed: {e}"), failure);
        }
        Self::Crypto {
            message: format!(
                "envelope operation failed: {e} — check payload size, signing keys, and encryption state"
            ),
            code: codes::CRYPTO_4003.to_owned(),
        }
    }
}

impl From<scp_event_log::EventLogError> for ScpNapiError {
    fn from(e: scp_event_log::EventLogError) -> Self {
        Self::event_log_failure(format!("event log operation failed: {e}"), &e)
    }
}

impl From<scp_core::provenance::ProvenanceError> for ScpNapiError {
    fn from(e: scp_core::provenance::ProvenanceError) -> Self {
        Self::Validation {
            message: format!("provenance validation failed: {e} — check cross-context chain depth"),
            code: codes::VALID_7002.to_owned(),
        }
    }
}

impl From<scp_core::trust::TrustError> for ScpNapiError {
    /// The code comes from the shared table, so a challenge refusal carries
    /// its own code on every bridge. A class-arm refusal is a crypto
    /// failure, reported as the `ContextError::ClassArm` it carries
    /// (`SCP-CRYPTO-4074`).
    fn from(e: scp_core::trust::TrustError) -> Self {
        if let scp_core::trust::TrustError::ChallengeRequestClassArm(arm) = e {
            return Self::from(scp_core::context::ContextError::from(arm));
        }
        Self::Validation {
            message: scp_ffi_common::error_codes::trust_error_message(&e),
            code: scp_ffi_common::error_codes::trust_error_code(&e).to_owned(),
        }
    }
}

impl From<scp_core::uri::ScpUriError> for ScpNapiError {
    fn from(e: scp_core::uri::ScpUriError) -> Self {
        Self::Validation {
            message: format!("invalid SCP URI: {e} — check URI format (scp://relay/context-id)"),
            code: codes::VALID_7004.to_owned(),
        }
    }
}

impl From<scp_core::well_known::WellKnownValidationError> for ScpNapiError {
    fn from(e: scp_core::well_known::WellKnownValidationError) -> Self {
        Self::Validation {
            message: format!("well-known validation failed: {e} — check relay configuration"),
            code: codes::VALID_7005.to_owned(),
        }
    }
}

impl From<scp_core::discovery::DiscoveryError> for ScpNapiError {
    fn from(e: scp_core::discovery::DiscoveryError) -> Self {
        Self::Context {
            message: format!(
                "discovery operation failed: {e} — check relay connectivity and search parameters"
            ),
            code: codes::CTX_2008.to_owned(),
        }
    }
}

impl ScpNapiError {
    /// A custody failure the runtime carried as a typed
    /// [`CustodyFailure`](scp_crypto::CustodyFailure), coded by
    /// [`custody_failure_code`](scp_core::error_codes::custody_failure_code).
    pub(crate) fn custody_failure(message: String, e: &scp_crypto::CustodyFailure) -> Self {
        use scp_ffi_common::error_codes::{self as ec, CustodyFailureClass as Class};
        let code = scp_core::error_codes::custody_failure_code(e).to_owned();
        match ec::custody_failure_class(e.kind) {
            Class::Identity => Self::Identity { message, code },
            Class::Validation => Self::Validation { message, code },
            Class::Crypto => Self::Crypto { message, code },
            Class::Transport => Self::Transport { message, code },
        }
    }
}

impl ScpNapiError {
    /// A failed checkpoint generation, coded as [`Self::event_log_failure`]
    /// codes it.
    pub(crate) fn checkpoint_error(e: &scp_event_log::EventLogError) -> Self {
        Self::event_log_failure(format!("checkpoint generation failed: {e}"), e)
    }

    /// A failed event-log call: the class and code
    /// `scp_core::error_codes::classify_event_log_error` gives `e`, and a
    /// custody failure keeps its custody class ([`Self::custody_failure`]).
    pub(crate) fn event_log_failure(message: String, e: &scp_event_log::EventLogError) -> Self {
        use scp_core::error_codes::{EventLogErrorClass as K, classify_event_log_error};
        match classify_event_log_error(e) {
            K::Custody(failure) => Self::custody_failure(message, failure),
            K::Context(code) => Self::Context {
                message,
                code: code.to_owned(),
            },
            K::Validation(code) => Self::Validation {
                message,
                code: code.to_owned(),
            },
        }
    }
}

impl From<scp_platform::PlatformError> for ScpNapiError {
    fn from(e: scp_platform::PlatformError) -> Self {
        // Every variant takes its code from `custody_failure_code`, so a bare
        // and a wrapped `PlatformError` report the same code. A storage,
        // attestation or push failure is not a key custody failure, so its
        // message is the error's own text and never blames key custody.
        let failure = scp_crypto::CustodyFailure::from(&e);
        let message = if scp_ffi_common::error_codes::is_key_custody_failure(failure.kind) {
            format!("platform key operation failed: {e} — check key custody configuration")
        } else {
            e.to_string()
        };
        Self::custody_failure(message, &failure)
    }
}

impl From<serde_json::Error> for ScpNapiError {
    fn from(e: serde_json::Error) -> Self {
        Self::Validation {
            message: format!("JSON serialization/deserialization failed: {e} — check input format"),
            code: codes::VALID_7006.to_owned(),
        }
    }
}

impl From<scp_ffi_common::validate::ValidationError> for ScpNapiError {
    fn from(e: scp_ffi_common::validate::ValidationError) -> Self {
        Self::Validation {
            message: e.message,
            code: codes::VALID_7000.to_owned(),
        }
    }
}

impl From<scp_ffi_common::bridge_instance::HandleAffinityError> for ScpNapiError {
    fn from(e: scp_ffi_common::bridge_instance::HandleAffinityError) -> Self {
        // Sanitized message — never exposes the raw ids. PERM_3030 lets
        // callers programmatically distinguish this from other permission
        // errors.
        Self::Permission {
            message: format!("{e}"),
            code: codes::PERM_3030.to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

impl From<scp_ffi_common::custody_request::CustodyRequestError> for ScpNapiError {
    /// Maps a custody request spec `03-identity.md` §3.2.2 rejects onto the
    /// code its table gives. A seed misuse (`SCP-VALID-7009`) and a string
    /// outside the vocabulary (`SCP-VALID-7005`) are malformed input, so they
    /// surface as validation errors; a missing or misplaced provider and an
    /// `in_memory` request on a shipped build name a key store this call
    /// cannot reach, so they surface as identity errors.
    fn from(e: scp_ffi_common::custody_request::CustodyRequestError) -> Self {
        use scp_ffi_common::custody_request::CustodyRequestError as E;
        let code = e.code().to_owned();
        let message = e.to_string();
        match e {
            E::SeedWithoutInMemory | E::Unrecognized { .. } => Self::Validation { message, code },
            E::OsKeystoreWithoutProvider
            | E::ProviderWithOtherRequest { .. }
            | E::InMemoryRequiresTestingBuild => Self::Identity { message, code },
        }
    }
}

impl From<&scp_ffi_common::custody_file::FileCustodyError> for ScpNapiError {
    /// Maps a custody `"encrypted_file"` input failure onto the codes
    /// `.docs/standards/sdk-common.md` §Custody request lists, as the `PyO3`
    /// bridge does: an unset, empty or relative environment variable is
    /// something the caller sets (`SCP-VALID-7001`); a key directory or key
    /// file this process cannot open is something the caller repairs or
    /// restores (`SCP-IDENT-1008`).
    fn from(e: &scp_ffi_common::custody_file::FileCustodyError) -> Self {
        use scp_ffi_common::custody_file::FileCustodyError as E;
        match e {
            E::HomeUnset | E::HomeNotAbsolute { .. } | E::PassphraseUnset => Self::Validation {
                message: e.to_string(),
                code: codes::VALID_7001.to_owned(),
            },
            E::DirectoryCreate { .. } | E::Open { .. } => Self::Identity {
                message: e.to_string(),
                code: codes::IDENT_1008.to_owned(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
//
// Regression tests pinning each `PreRotationCustodyError` variant to its
// typed error code on the NAPI bridge. Mirrors the PyO3 tests in
// `crates/scp-ffi/src/error.rs` (same function names, same semantics) so
// any future re-ordering or accidental swap of match arms in the
// `From<scp_identity::dht::IdentityError>` impl above breaks here, not at the
// TypeScript SDK boundary where it would be harder to diagnose.

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;
    use scp_platform::PreRotationCustodyError;

    fn code_of(e: ScpNapiError) -> String {
        match e {
            ScpNapiError::Identity { code, .. } => code,
            other => panic!("expected ScpNapiError::Identity, got {other:?}"),
        }
    }

    /// The custody error table (ADR-006 2026-09-29, 2026-10-11 and
    /// 2026-10-12 amendments; `sdk-common.md` error codes): for every custody
    /// failure kind, every carrier this bridge maps reports the row's class
    /// and code. The carriers are a `CustodyFailure` inside `EnvelopeError`,
    /// `ContextError` (through `From`, which a join takes, and through the
    /// supervisor-failure path a Welcome join, a restore, a reserve and an
    /// invite take), `ContextCreationError` (through `From` and through the
    /// flattening `context_create` applies), `SenderKeyError`, `UcanError` and
    /// `EventLogError` (through `From` and through the checkpoint path), and
    /// each bare `PlatformError` of that kind.
    #[test]
    fn custody_failures_carry_the_custody_codes_in_every_carrier() {
        use scp_core::context::ContextError;
        use scp_core::context::builder::ContextCreationError;
        use scp_ffi_common::error_codes::CustodyFailureClass as Class;
        use scp_ffi_common::test_helpers::{custody_code_rows, custody_failure};
        fn class_and_code(e: &ScpNapiError) -> (&'static str, String) {
            match e {
                ScpNapiError::Identity { code, .. } => ("identity", code.clone()),
                ScpNapiError::Crypto { code, .. } => ("crypto", code.clone()),
                ScpNapiError::Validation { code, .. } => ("validation", code.clone()),
                ScpNapiError::Transport { code, .. } => ("transport", code.clone()),
                other => panic!("not a custody error class: {other:?}"),
            }
        }
        for row in custody_code_rows() {
            let class = match row.class {
                Class::Identity => "identity",
                Class::Crypto => "crypto",
                Class::Validation => "validation",
                Class::Transport => "transport",
            };
            let expected = (class, row.code.to_owned());
            let failure = || custody_failure(row.kind);
            let wrapped =
                || ContextCreationError::StateTransition(ContextError::Custody(failure()));
            let carriers: [(&str, ScpNapiError); 10] = [
                (
                    "EnvelopeError",
                    scp_core::envelope::EnvelopeError::Custody(failure()).into(),
                ),
                ("ContextError", ContextError::Custody(failure()).into()),
                (
                    "ContextError via typed_supervisor_failure",
                    crate::context::typed_supervisor_failure(
                        "context_join_from_welcome",
                        codes::CTX_2013,
                        &ContextError::Custody(failure()),
                    ),
                ),
                (
                    "ContextError via typed_supervisor_failure (restore)",
                    crate::context::typed_supervisor_failure(
                        "restore_context",
                        codes::CTX_2064,
                        &ContextError::Custody(failure()),
                    ),
                ),
                ("ContextCreationError", wrapped().into()),
                (
                    "ContextCreationError via create_context_failure",
                    crate::context::create_context_failure(wrapped()),
                ),
                (
                    "SenderKeyError",
                    scp_core::crypto::sender_keys::SenderKeyError::Custody(failure()).into(),
                ),
                (
                    "UcanError",
                    scp_core::crypto::ucan::UcanError::Custody(failure()).into(),
                ),
                (
                    "EventLogError",
                    scp_event_log::EventLogError::Custody(failure()).into(),
                ),
                (
                    "EventLogError via checkpoint_error",
                    ScpNapiError::checkpoint_error(&scp_event_log::EventLogError::Custody(
                        failure(),
                    )),
                ),
            ];
            for (carrier, error) in carriers {
                assert_eq!(
                    class_and_code(&error),
                    expected,
                    "{:?} as a CustodyFailure in {carrier}",
                    row.kind
                );
            }
            for platform_error in row.platform_errors {
                let debug = format!("{platform_error:?}");
                assert_eq!(
                    class_and_code(&platform_error.into()),
                    expected,
                    "{:?} as the bare PlatformError {debug}",
                    row.kind
                );
            }
        }
    }

    #[test]
    fn pre_rotation_handle_not_found_surfaces_typed_code() {
        let err: ScpNapiError =
            scp_identity::dht::IdentityError::PreRotation(PreRotationCustodyError::HandleNotFound)
                .into();
        assert_eq!(code_of(err), codes::IDENT_1047);
    }

    #[test]
    fn pre_rotation_unavailable_surfaces_typed_code() {
        let err: ScpNapiError = scp_identity::dht::IdentityError::PreRotation(
            PreRotationCustodyError::Unavailable("hardware key not connected".into()),
        )
        .into();
        assert_eq!(code_of(err), codes::IDENT_1048);
    }

    #[test]
    fn pre_rotation_user_declined_surfaces_typed_code() {
        let err: ScpNapiError =
            scp_identity::dht::IdentityError::PreRotation(PreRotationCustodyError::UserDeclined)
                .into();
        assert_eq!(code_of(err), codes::IDENT_1049);
    }

    #[test]
    fn pre_rotation_storage_surfaces_typed_code() {
        let err: ScpNapiError = scp_identity::dht::IdentityError::PreRotation(
            PreRotationCustodyError::Storage("disk full".into()),
        )
        .into();
        assert_eq!(code_of(err), codes::IDENT_1050);
    }

    #[test]
    fn pre_rotation_invalid_callback_response_surfaces_typed_code() {
        let err: ScpNapiError = scp_identity::dht::IdentityError::PreRotation(
            PreRotationCustodyError::InvalidCallbackResponse("handle is empty".into()),
        )
        .into();
        assert_eq!(code_of(err), codes::IDENT_1051);
    }

    #[test]
    fn pre_rotation_commitment_mismatch_surfaces_typed_code() {
        let err: ScpNapiError = scp_identity::dht::IdentityError::PreRotation(
            PreRotationCustodyError::CommitmentMismatch,
        )
        .into();
        assert_eq!(code_of(err), codes::IDENT_1052);
    }

    #[test]
    fn non_pre_rotation_identity_errors_keep_generic_envelope() {
        let err: ScpNapiError =
            scp_identity::dht::IdentityError::InvalidDidFormat("bad".into()).into();
        assert_eq!(code_of(err), codes::IDENT_1001);
    }

    /// Extracts the code from a `ScpNapiError::Context` (or panics).
    fn context_code_of(e: ScpNapiError) -> String {
        match e {
            ScpNapiError::Context { code, .. } => code,
            other => panic!("expected ScpNapiError::Context, got {other:?}"),
        }
    }

    /// ADR-049 §10: `ContextError::ActorBusy` must surface the dedicated
    /// SCP-CTX-2130 code, NOT the catch-all SCP-CTX-2001.
    #[test]
    fn actor_busy_surfaces_ctx_2130() {
        let err: ScpNapiError =
            scp_core::context::ContextError::ActorBusy("ctx-1".to_owned()).into();
        assert_eq!(context_code_of(err), codes::CTX_2130);
    }

    /// Spec 05 §5.3.2 item 4: a refused execution of an unrecorded proposal
    /// surfaces SCP-CTX-2009, not the catch-all SCP-CTX-2001.
    #[test]
    fn proposal_not_recorded_surfaces_ctx_2009() {
        let err: ScpNapiError = scp_core::context::ContextError::ProposalNotRecorded {
            proposal_id: "07".repeat(32),
        }
        .into();
        assert_eq!(context_code_of(err), codes::CTX_2009);
    }

    /// Spec 05 §5.13.2 item 2 (a): a parent's refusals of a child creation
    /// surface SCP-CTX-2010, 2047 and 2029, not the catch-all SCP-CTX-2001.
    #[test]
    fn child_creation_refusals_surface_their_codes() {
        for (err, expected) in [
            (
                scp_core::context::ContextError::ChildParamsUnmatched {
                    proposal_id: "07".repeat(32),
                },
                codes::CTX_2010,
            ),
            (
                scp_core::context::ContextError::ChildParentNotListed {
                    context_id: "ctx-parent".to_owned(),
                },
                codes::CTX_2047,
            ),
            (
                scp_core::context::ContextError::ChildCeilingExceedsParent {
                    capabilities: vec!["messages:write".to_owned()],
                },
                codes::CTX_2029,
            ),
        ] {
            let err: ScpNapiError = err.into();
            assert_eq!(context_code_of(err), expected);
        }
    }

    /// construction.md M2: the core's empty-ceiling rejection, which reaches
    /// the bridge wrapped in `ContextCreationError::StateTransition`, keeps
    /// `SCP-VALID-7005`; every other creation failure keeps `SCP-CTX-2002`.
    #[test]
    fn creation_ceiling_required_keeps_valid_7005() {
        use scp_core::context::builder::ContextCreationError as CCE;
        let err: ScpNapiError =
            CCE::StateTransition(scp_core::context::ContextError::CeilingRequired(
                scp_core::context::CeilingDeclaration::Empty,
            ))
            .into();
        match err {
            ScpNapiError::Validation { code, .. } => assert_eq!(code, codes::VALID_7005),
            other => panic!("expected Validation, got {other:?}"),
        }
        let err: ScpNapiError =
            CCE::StateTransition(scp_core::context::ContextError::CeilingImmutable).into();
        assert_eq!(context_code_of(err), codes::CTX_2002);
    }

    /// construction.md M2: a create that declared no usable ceiling surfaces
    /// as a validation error, not a context error: an absent or null ceiling
    /// with `SCP-VALID-7004`, an empty one with `SCP-VALID-7005`.
    #[test]
    fn ceiling_required_surfaces_valid_7004_or_7005() {
        use scp_core::context::CeilingDeclaration as D;
        for (declared, expected) in [
            (D::Absent, codes::VALID_7004),
            (D::Null, codes::VALID_7004),
            (D::Empty, codes::VALID_7005),
        ] {
            let err: ScpNapiError =
                scp_core::context::ContextError::CeilingRequired(declared).into();
            match err {
                ScpNapiError::Validation { code, .. } => assert_eq!(code, expected, "{declared:?}"),
                other => panic!("expected ScpNapiError::Validation, got {other:?}"),
            }
        }
    }

    /// ADR-049 §10: a poisoned context must surface the dedicated
    /// SCP-CTX-2134 code, NOT the catch-all SCP-CTX-2001.
    #[test]
    fn context_poisoned_surfaces_ctx_2134() {
        let err: ScpNapiError =
            scp_core::context::ContextError::ContextPoisoned("ctx-1".to_owned()).into();
        assert_eq!(context_code_of(err), codes::CTX_2134);
    }

    /// ADR-049 §10: an unrecoverable actor crash must surface the dedicated
    /// SCP-CTX-2135 code, distinct from the poison code and the catch-all.
    #[test]
    fn actor_crashed_surfaces_ctx_2135() {
        let err: ScpNapiError =
            scp_core::context::ContextError::ActorCrashed("ctx-1".to_owned()).into();
        assert_eq!(context_code_of(err), codes::CTX_2135);
    }

    /// ADR-049 §9: a key package single-use replay must surface the dedicated
    /// SCP-CTX-2136 code, distinct from the catch-all and from `InvalidState`.
    #[test]
    fn key_package_replay_surfaces_ctx_2136() {
        let err: ScpNapiError =
            scp_core::context::ContextError::KeyPackageReplay("kp".to_owned()).into();
        assert_eq!(context_code_of(err), codes::CTX_2136);
    }

    /// ADR-049 Decision 16: an operation the Supervisor refused because
    /// shutdown began must surface the dedicated SCP-CTX-2138 code, distinct
    /// from the catch-all.
    #[test]
    fn supervisor_shut_down_surfaces_ctx_2138() {
        let err: ScpNapiError =
            scp_core::context::ContextError::SupervisorShutDown("spawn".to_owned()).into();
        assert_eq!(context_code_of(err), codes::CTX_2138);
        let err: ScpNapiError = scp_core::context::builder::ContextCreationError::StateTransition(
            scp_core::context::ContextError::SupervisorShutDown("spawn".to_owned()),
        )
        .into();
        assert_eq!(context_code_of(err), codes::CTX_2138);
        let err: ScpNapiError = scp_core::context::builder::ContextCreationError::StateTransition(
            scp_core::context::ContextError::CeilingImmutable,
        )
        .into();
        assert_eq!(context_code_of(err), codes::CTX_2002);
    }

    /// Spec §17.6 "One Opener per Durable Directory": a held lock and a closed
    /// store carry their registered storage codes, and a generic storage error
    /// is a custody failure, `SCP-CRYPTO-4060`.
    #[test]
    fn storage_platform_errors_carry_registered_codes() {
        let held: ScpNapiError = scp_platform::PlatformError::StorageLockHeld {
            dir: "/tmp/scp".to_owned(),
            lock_path: "/tmp/scp/scp.db.lock".to_owned(),
        }
        .into();
        assert!(
            matches!(&held, ScpNapiError::Validation { code, .. } if code == codes::STORAGE_8005),
            "{held:?}"
        );
        let closed: ScpNapiError = scp_platform::PlatformError::StorageClosed.into();
        assert!(
            matches!(&closed, ScpNapiError::Validation { code, .. } if code == codes::STORAGE_8006),
            "{closed:?}"
        );
        let other: ScpNapiError = scp_platform::PlatformError::StorageError("io".to_owned()).into();
        assert!(
            matches!(&other, ScpNapiError::Crypto { code, .. } if code == codes::CRYPTO_4060),
            "{other:?}"
        );
    }

    /// ADR-006's 2026-10-12 amendment: a device attestation failure, each
    /// push failure kind and an unsupported operation reach the caller with
    /// their own registered code, never the key custody code
    /// `SCP-CRYPTO-4060`, and an attestation or push failure's message does
    /// not blame key custody.
    #[test]
    fn attestation_push_and_unsupported_platform_errors_carry_their_own_codes() {
        use scp_platform::{PlatformError, PushFailureKind};
        let push = |kind| PlatformError::PushError {
            kind,
            detail: "x".to_owned(),
        };
        for (error, variant, expected_code, blames_custody) in [
            (
                PlatformError::AttestationError("x".to_owned()),
                "identity",
                codes::ATTEST_9001,
                false,
            ),
            (
                push(PushFailureKind::WakePayloadInvalid),
                "transport",
                codes::TRANS_5080,
                false,
            ),
            (
                push(PushFailureKind::RegistrationRejected),
                "transport",
                codes::TRANS_5081,
                false,
            ),
            (
                push(PushFailureKind::VerifierUnavailable),
                "transport",
                codes::TRANS_5082,
                false,
            ),
            (
                push(PushFailureKind::PlatformUnavailable),
                "transport",
                codes::TRANS_5083,
                false,
            ),
            (
                push(PushFailureKind::ProviderFailed),
                "transport",
                codes::TRANS_5084,
                false,
            ),
            (
                PlatformError::Unsupported("x"),
                "crypto",
                codes::CRYPTO_4061,
                true,
            ),
        ] {
            let debug = format!("{error:?}");
            let (got_variant, message, code) = match ScpNapiError::from(error) {
                ScpNapiError::Identity { message, code } => ("identity", message, code),
                ScpNapiError::Transport { message, code } => ("transport", message, code),
                ScpNapiError::Crypto { message, code } => ("crypto", message, code),
                other => panic!("{debug}: unexpected variant {other:?}"),
            };
            assert_eq!(
                (got_variant, code.as_str()),
                (variant, expected_code),
                "{debug}"
            );
            assert_eq!(
                message.contains("key custody"),
                blames_custody,
                "{debug}: {message}"
            );
        }
    }

    /// Spec §17.6 and ADR-006's SCP-307 amendment: every `PlatformError`
    /// variant reaches the caller with one code, whether it arrives bare or
    /// wrapped in a `CustodyFailure` (here inside `ContextError::Custody`). A
    /// real closed `SqliteStorage` supplies the `StorageClosed`, which must
    /// report `SCP-STORAGE-8006` on the wrapped path, not `SCP-CRYPTO-4060`.
    #[tokio::test]
    async fn platform_errors_keep_one_code_bare_or_wrapped_in_a_custody_failure() {
        use scp_platform::Storage as _;
        fn variant_and_code(e: &ScpNapiError) -> (&'static str, String) {
            match e {
                ScpNapiError::Identity { code, .. } => ("identity", code.clone()),
                ScpNapiError::Crypto { code, .. } => ("crypto", code.clone()),
                ScpNapiError::Validation { code, .. } => ("validation", code.clone()),
                ScpNapiError::Transport { code, .. } => ("transport", code.clone()),
                other => panic!("unexpected custody error variant: {other:?}"),
            }
        }
        fn push(kind: scp_platform::PushFailureKind) -> scp_platform::PlatformError {
            scp_platform::PlatformError::PushError {
                kind,
                detail: "x".to_owned(),
            }
        }
        fn wrapped(e: &scp_platform::PlatformError) -> ScpNapiError {
            scp_core::context::ContextError::Custody(scp_crypto::CustodyFailure::from(e)).into()
        }

        let Ok(dir) = tempfile::tempdir() else {
            panic!("create a tempdir");
        };
        let Ok(fence) = scp_sqlite_pools::ConnectionFence::new() else {
            panic!("construct the connection fence");
        };
        let storage =
            match scp_platform::sqlite::SqliteStorage::new(&fence, dir.path(), &[0x5a; 32]) {
                Ok(storage) => storage,
                Err(e) => panic!("open the store: {e}"),
            };
        if let Err(e) = storage.close() {
            panic!("close the store: {e}");
        }
        let closed = match storage.retrieve("custody/next_id").await {
            Err(e) => e,
            Ok(v) => panic!("a closed store refuses every operation, got {v:?}"),
        };
        assert!(
            matches!(closed, scp_platform::PlatformError::StorageClosed),
            "{closed:?}"
        );
        assert_eq!(
            variant_and_code(&wrapped(&closed)),
            ("validation", codes::STORAGE_8006.to_owned())
        );

        for error in [
            closed,
            scp_platform::PlatformError::StorageLockHeld {
                dir: "/tmp/scp".to_owned(),
                lock_path: "/tmp/scp/scp.db.lock".to_owned(),
            },
            scp_platform::PlatformError::KeyNotFound,
            scp_platform::PlatformError::PseudonymRejected("x".to_owned()),
            scp_platform::PlatformError::WrongKeyType {
                expected: scp_platform::traits::KeyType::P256Signing,
                actual: scp_platform::traits::KeyType::HpkeP256,
            },
            scp_platform::PlatformError::NotIdentityKey,
            scp_platform::PlatformError::StorageError("io".to_owned()),
            scp_platform::PlatformError::AttestationError("x".to_owned()),
            push(scp_platform::PushFailureKind::WakePayloadInvalid),
            push(scp_platform::PushFailureKind::RegistrationRejected),
            push(scp_platform::PushFailureKind::VerifierUnavailable),
            push(scp_platform::PushFailureKind::PlatformUnavailable),
            push(scp_platform::PushFailureKind::ProviderFailed),
            scp_platform::PlatformError::CustodyError("x".to_owned()),
            scp_platform::PlatformError::Unsupported("x"),
        ] {
            let wrapped_error = wrapped(&error);
            let debug = format!("{error:?}");
            let bare: ScpNapiError = error.into();
            assert_eq!(
                variant_and_code(&bare),
                variant_and_code(&wrapped_error),
                "{debug}"
            );
        }

        // A storage call raises the two §17.6 conditions too, so a bare one
        // reports the error's own text, never a key-custody diagnosis.
        for (error, expected_code) in [
            (
                scp_platform::PlatformError::StorageClosed,
                codes::STORAGE_8006,
            ),
            (
                scp_platform::PlatformError::StorageLockHeld {
                    dir: "/tmp/scp".to_owned(),
                    lock_path: "/tmp/scp/scp.db.lock".to_owned(),
                },
                codes::STORAGE_8005,
            ),
        ] {
            let expected_message = error.to_string();
            let bare: ScpNapiError = error.into();
            match bare {
                ScpNapiError::Validation { message, code } => {
                    assert_eq!(message, expected_message);
                    assert_eq!(code, expected_code);
                }
                other => panic!("expected a validation error, got {other:?}"),
            }
        }
    }

    /// §5.9: a `RestoreAccess` with nothing to restore must surface the
    /// dedicated SCP-CTX-2137 code, distinct from the catch-all SCP-CTX-2001.
    /// The same code is surfaced by the `PyO3` bridge for
    /// cross-bridge parity.
    #[test]
    fn nothing_to_restore_surfaces_ctx_2137() {
        let err: ScpNapiError = scp_core::context::ContextError::NothingToRestore(
            "no suspended capabilities to restore for did:dht:zsubject".to_owned(),
        )
        .into();
        assert_eq!(context_code_of(err), codes::CTX_2137);
    }

    /// Regression guard: an unrelated `ContextError` still falls through to
    /// the catch-all SCP-CTX-2001 — the poison/crash arms are narrow.
    #[test]
    fn generic_context_error_keeps_ctx_2001() {
        let err: ScpNapiError =
            scp_core::context::ContextError::MembershipFailed("nope".to_owned()).into();
        assert_eq!(context_code_of(err), codes::CTX_2001);
    }

    /// SCP-OUT-031 PR-2a (SECURITY): the outlet reserve-gate context-not-active
    /// carrier must surface as the STRUCTURED, state-free `SCP-OUTLET-6101`
    /// outlet error — the raw lifecycle state MUST NOT leak to the FFI caller
    /// (this gate runs before authz on the unary invoke path). Cross-bridge
    /// parity with the `PyO3` + `UniFFI` bridges.
    #[test]
    fn outlet_context_not_active_surfaces_structured_state_free() {
        let err: ScpNapiError = scp_core::context::ContextError::OutletContextNotActive {
            current_state: scp_core::context::ContextState::Closing,
        }
        .into();
        let (message, code) = match err {
            ScpNapiError::Outlet { message, code } => (message, code),
            other => panic!("expected ScpNapiError::Outlet, got {other:?}"),
        };
        assert_eq!(
            code,
            scp_core::context::outlets::error_codes::CODE_PROTOCOL_SESSION
        );
        assert!(
            !message.contains("Closing"),
            "raw lifecycle state must NOT leak to the FFI caller: {message}"
        );
        assert!(
            message.contains("protocol.context-closed-mid-stream"),
            "{message}"
        );
    }

    /// A leaf attestation body that does not decode reports
    /// `SCP-CRYPTO-4068` (spec 09 §9.5.2), and every other MLS error keeps
    /// `SCP-CRYPTO-4001`.
    #[test]
    fn leaf_attestation_decode_maps_to_crypto_4068() {
        use scp_core::crypto::mls::error::MlsError;
        use scp_core::crypto::mls::leaf_attestation::LeafAttestationDecodeError;
        let crypto_code = |e: ScpNapiError| match e {
            ScpNapiError::Crypto { code, .. } => code,
            other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
        };
        assert_eq!(
            crypto_code(
                MlsError::LeafAttestationDecode(LeafAttestationDecodeError::RoleUnknown).into()
            ),
            "SCP-CRYPTO-4068"
        );
        assert_eq!(
            crypto_code(MlsError::GroupNotActive.into()),
            "SCP-CRYPTO-4001"
        );
    }

    /// The attested-mint errors (spec 09 §9.7.1): a signer without a P-256
    /// key reports `SCP-CRYPTO-4069`, a custody refusal to sign reports the
    /// custody failure's own code and class, and any other sign failure
    /// reports `SCP-CRYPTO-4070`.
    #[test]
    fn attested_mint_errors_map_to_their_codes() {
        use scp_core::crypto::mls::error::MlsError;
        use scp_crypto::{CustodyFailure, CustodyFailureKind, SignError};
        let failure = CustodyFailure {
            kind: CustodyFailureKind::KeyNotFound,
            detail: "destroyed".to_owned(),
        };
        let crypto_code = |e: ScpNapiError| match e {
            ScpNapiError::Crypto { code, .. } => code,
            other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
        };
        assert_eq!(
            crypto_code(MlsError::AttestationSignerNotP256.into()),
            "SCP-CRYPTO-4069"
        );
        assert_eq!(
            crypto_code(MlsError::AttestationSign(SignError::Backend("enclave".to_owned())).into()),
            "SCP-CRYPTO-4070"
        );
        assert_eq!(
            crypto_code(
                MlsError::AttestationSign(SignError::KeyUnavailable("gone".to_owned())).into()
            ),
            "SCP-CRYPTO-4070"
        );
        let refused = MlsError::AttestationSign(SignError::Custody(failure.clone()));
        let expected = ScpNapiError::custody_failure(
            format!("attested leaf mint failed: {refused}"),
            &failure,
        );
        let custody: ScpNapiError = refused.into();
        assert_eq!(format!("{custody:?}"), format!("{expected:?}"));
        assert!(!format!("{custody:?}").contains("SCP-CRYPTO-4070"));
    }

    /// A replacement mint of a group whose own leaf carries no attestation
    /// reports `SCP-CRYPTO-4071` (spec 09 §9.7.1), not the generic
    /// `SCP-CRYPTO-4001`.
    #[test]
    fn own_leaf_not_attested_maps_to_crypto_4071() {
        use scp_core::crypto::mls::error::MlsError;
        let code = match ScpNapiError::from(MlsError::OwnLeafNotAttested) {
            ScpNapiError::Crypto { code, .. } => code,
            other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
        };
        assert_eq!(code, "SCP-CRYPTO-4071");
    }

    /// Every in-group signature the tree-key arm rejects, one value of each
    /// `TreeKeyError` variant, reports `SCP-CRYPTO-4072` (spec 09 §9.7.1),
    /// not the generic `SCP-CRYPTO-4001`.
    #[test]
    fn tree_key_error_maps_to_crypto_4072() {
        use scp_core::context::tree_key::TreeKeyError;
        use scp_core::crypto::mls::error::MlsError;
        let variants = [
            TreeKeyError::NoEntry {
                epoch: 1,
                leaf_index: 0,
            },
            TreeKeyError::Closed {
                epoch: 1,
                leaf_index: 0,
            },
            TreeKeyError::Stale {
                epoch: 1,
                leaf_index: 0,
            },
            TreeKeyError::Contested {
                epoch: 1,
                leaf_index: 0,
            },
            TreeKeyError::SignerMismatch,
            TreeKeyError::NotActive,
            TreeKeyError::ActiveKeyInvalid,
            TreeKeyError::SignatureInvalid,
            TreeKeyError::LeafKeyHashMismatch,
            TreeKeyError::LeafKeyInvalid,
            TreeKeyError::LeafSignatureInvalid,
            TreeKeyError::ActiveSignaturePending,
            TreeKeyError::EpochMismatch {
                envelope_epoch: 2,
                epoch: 1,
            },
            TreeKeyError::PreimageUnencodable,
            TreeKeyError::ContextMismatch,
            TreeKeyError::ProvenanceHashMismatch,
            TreeKeyError::VersionIncompatible { version: 0x0200 },
        ];
        for error in variants {
            // A variant added to `TreeKeyError` fails this match, so the
            // list above names every one.
            match error {
                TreeKeyError::NoEntry { .. }
                | TreeKeyError::Closed { .. }
                | TreeKeyError::Stale { .. }
                | TreeKeyError::Contested { .. }
                | TreeKeyError::SignerMismatch
                | TreeKeyError::NotActive
                | TreeKeyError::ActiveKeyInvalid
                | TreeKeyError::SignatureInvalid
                | TreeKeyError::LeafKeyHashMismatch
                | TreeKeyError::LeafKeyInvalid
                | TreeKeyError::LeafSignatureInvalid
                | TreeKeyError::ActiveSignaturePending
                | TreeKeyError::EpochMismatch { .. }
                | TreeKeyError::PreimageUnencodable
                | TreeKeyError::ContextMismatch
                | TreeKeyError::ProvenanceHashMismatch
                | TreeKeyError::VersionIncompatible { .. } => {}
            }
            let code = match ScpNapiError::from(MlsError::TreeKey(error)) {
                ScpNapiError::Crypto { code, .. } => code,
                other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
            };
            assert_eq!(code, "SCP-CRYPTO-4072", "{error}");
        }
    }

    /// A challenge request refused under the attestation arm keeps the
    /// arm's typed reason to the bridge, which reports it as a crypto
    /// failure with `SCP-CRYPTO-4074`, a stale key state included.
    #[test]
    fn challenge_request_class_arm_maps_to_crypto_4074() {
        use scp_core::crypto::class_arm::ClassArmError;
        use scp_core::trust::TrustError;
        for arm in [
            ClassArmError::StaleKeyState,
            ClassArmError::SignatureInvalid,
        ] {
            match ScpNapiError::from(TrustError::ChallengeRequestClassArm(arm)) {
                ScpNapiError::Crypto { code, .. } => assert_eq!(code, "SCP-CRYPTO-4074", "{arm}"),
                other => panic!("expected Crypto, got {other:?}"),
            }
        }
    }

    /// A signature a class arm rejects reports `SCP-CRYPTO-4074` (spec 09
    /// §9.7.1), not a generic code: first a rejection the participation
    /// verifier returns, then one value of each `ClassArmError` variant, each
    /// carried as the `ContextError` a runtime verifier returns.
    #[test]
    fn class_arm_error_maps_to_crypto_4074() {
        use scp_core::context::ContextError;
        use scp_core::crypto::anchored_key::AnchoredKeyError;
        use scp_core::crypto::class_arm::ClassArmError;
        use scp_core::trust::participation_p256::{
            ParticipationProfileP256, sign_participation_p256, verify_participation_p256,
        };
        let code_of = |error: ClassArmError| match ScpNapiError::from(ContextError::from(error)) {
            ScpNapiError::Crypto { code, .. } => code,
            other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
        };
        let mut profile = ParticipationProfileP256 {
            subject_did: scp_did::DID::from("scp:subject"),
            signer_public_key: [0; 33],
            participation_duration_secs: 1,
            governance_actions_against: 0,
            governance_actions_by: 0,
            outlet_invocation_count: 0,
            context_creation_count: 0,
            role_progression_count: 0,
            attestation_count: 0,
            updated_at: 1_700_000_000,
            event_log_root: [0; 32],
            signature: [0; 64],
        };
        sign_participation_p256(&mut profile, &[7; 32], "ctx:a").unwrap();
        let key = profile.signer_public_key;
        profile.participation_duration_secs += 1;
        let rejected = verify_participation_p256(&profile, &key).unwrap_err();
        assert_eq!(rejected, ClassArmError::SignatureInvalid);
        assert_eq!(code_of(rejected), "SCP-CRYPTO-4074");

        let variants = [
            ClassArmError::Key(AnchoredKeyError::HeadNotOnChain),
            ClassArmError::KeyNotHeld,
            ClassArmError::SignatureInvalid,
            ClassArmError::StaleKeyState,
            ClassArmError::CompromisedWithoutFirstSeen { from: 1 },
            ClassArmError::AfterBoundary,
            ClassArmError::PreimageUnencodable,
        ];
        for error in variants {
            // A variant added to `ClassArmError` fails this match, so the
            // list above names every one.
            match &error {
                ClassArmError::Key(_)
                | ClassArmError::KeyNotHeld
                | ClassArmError::SignatureInvalid
                | ClassArmError::StaleKeyState
                | ClassArmError::CompromisedWithoutFirstSeen { .. }
                | ClassArmError::AfterBoundary
                | ClassArmError::PreimageUnencodable => {}
            }
            assert_eq!(code_of(error), "SCP-CRYPTO-4074", "{error}");
        }
    }

    /// Every leaf map store failure, one value of each `LeafMapError`
    /// variant, reports `SCP-CRYPTO-4073` (spec 09 §9.7.1), not the generic
    /// `SCP-CRYPTO-4001`.
    #[test]
    fn leaf_map_error_maps_to_crypto_4073() {
        use scp_core::context::tree_key::{EpochAlreadyMapped, LeafMapDecodeError};
        use scp_core::crypto::mls::error::MlsError;
        use scp_core::crypto::mls::leaf_map_store::LeafMapError;
        let variants = [
            LeafMapError::Decode(LeafMapDecodeError::Truncated),
            LeafMapError::EpochAlreadyMapped(EpochAlreadyMapped(1)),
            LeafMapError::LeafNotAttested { leaf_index: 0 },
            LeafMapError::LeafAttestation {
                leaf_index: 0,
                error:
                    scp_core::crypto::mls::leaf_attestation::LeafAttestationDecodeError::RoleUnknown,
            },
            LeafMapError::LeafKeyNotP256 { leaf_index: 0 },
            LeafMapError::Storage("storage lock poisoned".to_owned()),
            LeafMapError::Group(Box::new(MlsError::GroupDestroyed)),
            LeafMapError::NoContextParams,
            LeafMapError::KeyPositionsMismatch,
            LeafMapError::ContextLeafCount { count: 0 },
        ];
        for error in variants {
            // A variant added to `LeafMapError` fails this match, so the
            // list above names every one.
            match &error {
                LeafMapError::Decode(_)
                | LeafMapError::EpochAlreadyMapped(_)
                | LeafMapError::LeafNotAttested { .. }
                | LeafMapError::LeafAttestation { .. }
                | LeafMapError::LeafKeyNotP256 { .. }
                | LeafMapError::Storage(_)
                | LeafMapError::Group(_)
                | LeafMapError::NoContextParams
                | LeafMapError::KeyPositionsMismatch
                | LeafMapError::ContextLeafCount { .. } => {}
            }
            let shown = error.to_string();
            let code = match ScpNapiError::from(MlsError::LeafMap(error)) {
                ScpNapiError::Crypto { code, .. } => code,
                other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
            };
            assert_eq!(code, "SCP-CRYPTO-4073", "{shown}");
        }
    }

    /// Every refused tree install, one value of each `TreeInstallError`
    /// variant, reports `SCP-CRYPTO-4075` (spec 09 §9.7.1, "a member that
    /// installs a tree it did not build"), not the generic `SCP-CRYPTO-4001`.
    #[test]
    fn tree_install_error_maps_to_crypto_4075() {
        use scp_core::context::key_positions::InstallRefusal;
        use scp_core::crypto::mls::error::MlsError;
        use scp_core::crypto::mls::leaf_checks::LeafCheckError;
        use scp_core::crypto::mls::leaf_map_store::LeafMapError;
        use scp_core::crypto::mls::tree_install::TreeInstallError;
        let variants = [
            TreeInstallError::Positions(InstallRefusal::HashMismatch),
            TreeInstallError::LeafCheck {
                leaf_index: 1,
                error: LeafCheckError::SignatureInvalid,
            },
            TreeInstallError::LeafMap(LeafMapError::NoContextParams),
        ];
        for error in variants {
            // A variant added to `TreeInstallError` fails this match, so the
            // list above names every one.
            match &error {
                TreeInstallError::Positions(_)
                | TreeInstallError::LeafCheck { .. }
                | TreeInstallError::LeafMap(_) => {}
            }
            let shown = error.to_string();
            let code = match ScpNapiError::from(MlsError::TreeInstall(error)) {
                ScpNapiError::Crypto { code, .. } => code,
                other => panic!("expected ScpNapiError::Crypto, got {other:?}"),
            };
            assert_eq!(code, "SCP-CRYPTO-4075", "{shown}");
        }
    }
}

/// Spec 05 §5.4.4 and `.docs/standards/sdk-common.md` (outlet error
/// contract): every valid and supplementary outlet error fixture, built as
/// the `ContextError::Outlet` surface the runtime produces with the fixture's
/// `source_chain`, passes through this bridge's production
/// `From<ContextError>` conversion and arrives as an outlet error with the
/// fixture's code and the text `[<code>] <class>: <slug>`, carrying none of
/// the fixture's message, detail or chain text. The bridge carries no retry,
/// detail, source chain, pad nonce or registration event id.
#[cfg(test)]
mod outlet_fixture_bridge_tests {
    use super::ScpNapiError;
    use scp_core::context::ContextError;
    use scp_core::context::outlets::errors::OutletErrorSurface;

    const FIXTURES_JSON: &str =
        include_str!("../../../../tests/conformance/vectors/outlet_error_fixtures.json");

    /// Every string value under `value`, the detail's `shape` tag excepted.
    fn strings_in(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(items) => items.iter().for_each(|v| strings_in(v, out)),
            serde_json::Value::Object(map) => map
                .iter()
                .filter(|(key, _)| key.as_str() != "shape")
                .for_each(|(_, v)| strings_in(v, out)),
            _ => {}
        }
    }

    /// The fixture's `bridge_envelopes.napi` text around `message`: what this
    /// bridge raises for an outlet error with `code` and `message`, and what
    /// the SDK that reads this bridge parses.
    fn enveloped(file: &serde_json::Value, code: &str, message: &str) -> Result<String, String> {
        let template = file["bridge_envelopes"]["napi"]
            .as_str()
            .ok_or("the fixture file names no napi envelope")?;
        Ok(template
            .replace(&format!("{{{}}}", "code"), code)
            .replace(&format!("{{{}}}", "message"), message))
    }

    #[test]
    fn every_classed_bridge_message_is_the_text_this_bridge_raises() -> Result<(), String> {
        let file: serde_json::Value =
            serde_json::from_str(FIXTURES_JSON).map_err(|e| e.to_string())?;
        let entries = file["bridge_messages"]
            .as_array()
            .ok_or("fixture section bridge_messages is not an array")?;
        let mut classed = 0_usize;
        for entry in entries.iter().filter(|e| !e["class"].is_null()) {
            let name = entry["name"].as_str().unwrap_or_default();
            let code = entry["code"]
                .as_str()
                .ok_or("a bridge message without a code")?;
            let message = entry["message"]
                .as_str()
                .ok_or("a bridge message without a message")?;
            let surface: OutletErrorSurface = serde_json::from_value(serde_json::json!({
                "class": entry["class"],
                "code": code,
                "slug": entry["slug"],
                "retry": { "policy": "never" },
                "detail": serde_json::Value::Null,
                "source_chain": [],
            }))
            .map_err(|e| format!("bridge message {name}: {e}"))?;
            assert_eq!(
                napi::Error::from(ScpNapiError::from(ContextError::Outlet(Box::new(
                    surface.clone()
                ))))
                .reason,
                enveloped(&file, code, message)?,
                "bridge message {name}"
            );
            classed += 1;
        }
        assert!(
            classed >= 2,
            "the classed bridge messages crossed: {classed}"
        );
        Ok(())
    }

    #[test]
    fn every_outlet_fixture_crosses_this_bridge_as_its_code_and_surface_text() -> Result<(), String>
    {
        let file: serde_json::Value =
            serde_json::from_str(FIXTURES_JSON).map_err(|e| e.to_string())?;
        let mut seen = 0_usize;
        let mut chained = 0_usize;
        for section in ["fixtures", "supplementary"] {
            let entries = file[section]
                .as_array()
                .ok_or_else(|| format!("fixture section {section} is not an array"))?;
            for f in entries {
                let name = f["name"].as_str().unwrap_or_default();
                let chain = f
                    .get("source_chain")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([]));
                let surface: OutletErrorSurface = serde_json::from_value(serde_json::json!({
                    "class": f["class"],
                    "code": f["code"],
                    "slug": f["slug"],
                    "retry": f["retry"],
                    "detail": f.get("detail").cloned().unwrap_or(serde_json::Value::Null),
                    "source_chain": chain,
                }))
                .map_err(|e| format!("fixture {name}: {e}"))?;
                if !surface.source_chain.is_empty() {
                    chained += 1;
                }
                let expected = format!(
                    "[{}] {}: {}",
                    surface.code,
                    surface.class.as_wire(),
                    surface.slug
                );
                let want_code = surface.code.clone();
                // The text the SDK parses, byte for byte.
                assert_eq!(
                    napi::Error::from(ScpNapiError::from(ContextError::Outlet(Box::new(
                        surface.clone()
                    ))))
                    .reason,
                    enveloped(&file, &want_code, &expected)?,
                    "fixture {name}"
                );
                let bridged = ScpNapiError::from(ContextError::Outlet(Box::new(surface)));
                let rendered = format!("{bridged:?}");
                let ScpNapiError::Outlet { message, code } = bridged else {
                    return Err(format!("fixture {name}: not an outlet error: {rendered}"));
                };
                assert_eq!(code, want_code, "fixture {name}");
                assert_eq!(message, expected, "fixture {name}");
                let mut texts = Vec::new();
                strings_in(&f["message"], &mut texts);
                strings_in(&f["detail"], &mut texts);
                strings_in(&f["source_chain"], &mut texts);
                for text in texts {
                    if !text.is_empty() && !expected.contains(&text) {
                        assert!(
                            !rendered.contains(&text),
                            "fixture {name} carries {text:?}: {rendered}"
                        );
                    }
                }
                seen += 1;
            }
        }
        assert!(
            seen > 68,
            "every valid and supplementary fixture crossed: {seen}"
        );
        assert!(chained >= 3, "the chained fixtures crossed: {chained}");
        Ok(())
    }
}
