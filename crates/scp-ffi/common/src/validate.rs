//! Shared input validation for FFI bridge boundaries.
//!
//! All FFI bridges (`PyO3`, napi-rs, `UniFFI`) validate string inputs before
//! passing them to scp-core. This module provides the shared validation
//! functions used across all bridge layers.
//!
//! # Design rationale
//!
//! Defense-in-depth: these validators catch malformed input at the FFI
//! boundary with clear, actionable error messages rather than allowing
//! invalid data to propagate into Rust internals where failures are harder
//! to diagnose.
//!
//! All validators are O(n) string scans with no allocations on the happy
//! path. They return `Result<(), ValidationError>` so callers can convert
//! to their bridge-specific error type via `From`/`Into`.
//!
//! See GitHub issue #104, #446, and ADR-013 sections 3-7 (bridge function
//! signatures).

use std::fmt;

// ---------------------------------------------------------------------------
// ValidationError — bridge-agnostic validation error
// ---------------------------------------------------------------------------

/// A validation error from the shared FFI input validation layer.
///
/// Each bridge converts this to its own error type:
/// - `PyO3`: `ScpPyError::ValidationError`
/// - NAPI: `ScpNapiError::Validation`
/// - `UniFFI`: `ScpError::Validation`
#[derive(Debug, Clone)]
pub struct ValidationError {
    /// Human-readable error message describing what failed and why.
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ValidationError {}

impl ValidationError {
    /// Creates a new validation error with the given message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum length for a context ID (64 hex chars = 32 bytes).
pub const MAX_CONTEXT_ID_LEN: usize = 256;

/// Maximum length for a DID string. did:dht DIDs are typically ~60 chars;
/// allow generous headroom for other methods.
pub const MAX_DID_LEN: usize = 512;

/// Maximum length for an outlet name.
pub const MAX_OUTLET_NAME_LEN: usize = 256;

/// Maximum length for an outlet ID (spec §5.4.1).
pub const MAX_OUTLET_ID_LEN: usize = 128;

/// Maximum length for a capability URI string.
pub const MAX_CAPABILITY_URI_LEN: usize = 1024;

/// Maximum length for a UCAN token string (JWT format). UCAN tokens with
/// deep delegation chains can be large; 64 KiB is a generous upper bound.
pub const MAX_UCAN_TOKEN_LEN: usize = 65_536;

/// Maximum length for an MCP handle ID.
pub const MAX_MCP_HANDLE_LEN: usize = 256;

/// Maximum length for a relay URL.
pub const MAX_RELAY_URL_LEN: usize = 2048;

/// Maximum length for a transport mode string.
pub const MAX_TRANSPORT_MODE_LEN: usize = 64;

/// Maximum length for a storage path (filesystem directory for `SQLite`, etc.).
///
/// 4 KiB is comfortably above POSIX `PATH_MAX` (4096) and Windows
/// `MAX_PATH` (260) in their long-path forms. Defends against accidental
/// or malicious oversized inputs without rejecting legitimate deeply
/// nested project paths.
pub const MAX_STORAGE_PATH_LEN: usize = 4096;

/// Maximum length for a deploy ID (matches `scp-core::context::broadcast_content::MAX_DEPLOY_ID_BYTES`).
pub const MAX_DEPLOY_ID_LEN: usize = 128;

/// Maximum length for an attestation platform string (e.g., "github.com").
pub const MAX_ATTESTATION_PLATFORM_LEN: usize = 256;

/// Maximum length for an attestation platform handle (e.g., "@alice").
pub const MAX_ATTESTATION_HANDLE_LEN: usize = 256;

/// Maximum length for an attestation proof JSON string.
pub const MAX_ATTESTATION_PROOF_LEN: usize = 65_536;

/// Maximum number of identity link attestations per DID (spec §3.5.3).
///
/// The service record's cap on `ScpIdentityLinkAttestation` entries,
/// which every FFI bridge attestation store shares, so the record and the
/// store hold one bound.
pub const MAX_IDENTITY_LINK_ATTESTATIONS_PER_DID: usize =
    scp_protocol::node::MAX_IDENTITY_LINK_ENTRIES;

/// Maximum length for a role name (spec §5.9).
pub const MAX_ROLE_NAME_LEN: usize = 256;

/// Maximum length for a context name (spec §5.9).
pub const MAX_CONTEXT_NAME_LEN: usize = 256;

/// Maximum length for a context description (spec §5.9).
pub const MAX_CONTEXT_DESCRIPTION_LEN: usize = 4096;

/// Maximum length for an outlet description (spec 05 §5.4.1).
pub const MAX_OUTLET_DESCRIPTION_LEN: usize =
    scp_protocol::context::outlets::MAX_OUTLET_DESCRIPTION_BYTES;

/// Maximum length for a governance action reason/purpose field.
pub const MAX_GOVERNANCE_REASON_LEN: usize = 4096;

/// Maximum length for a payment adapter reference (spec §19.1).
pub const MAX_PAYMENT_ADAPTER_REF_LEN: usize = 256;

// ---------------------------------------------------------------------------
// String emptiness and length
// ---------------------------------------------------------------------------

/// Validates that a string is non-empty and within the given length limit.
fn validate_non_empty(
    value: &str,
    field_name: &str,
    max_len: usize,
) -> Result<(), ValidationError> {
    if value.is_empty() {
        return Err(ValidationError::new(format!(
            "{field_name} must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(ValidationError::new(format!(
            "{field_name} exceeds maximum length ({} > {max_len} bytes)",
            value.len()
        )));
    }
    Ok(())
}

/// Validates that a string contains no control characters (U+0000..U+001F,
/// U+007F..U+009F). Control characters in identifiers can cause log injection,
/// display confusion, and format string issues.
fn reject_control_chars(value: &str, field_name: &str) -> Result<(), ValidationError> {
    if let Some(pos) = value.chars().position(char::is_control) {
        return Err(ValidationError::new(format!(
            "{field_name} contains control character at position {pos}"
        )));
    }
    Ok(())
}

/// HTML-special characters that could enable injection when string fields
/// are serialized for SDK consumers or rendered in UIs.
const HTML_SPECIAL_CHARS: [char; 5] = ['<', '>', '&', '"', '\''];

/// Rejects strings containing HTML-special characters (`<`, `>`, `&`, `"`, `'`).
/// These characters create injection vectors when user-controlled fields are
/// serialized into JSON for SDK consumers or rendered in downstream UIs.
fn reject_html_special_chars(value: &str, field_name: &str) -> Result<(), ValidationError> {
    if let Some((pos, ch)) = value
        .chars()
        .enumerate()
        .find(|(_, c)| HTML_SPECIAL_CHARS.contains(c))
    {
        return Err(ValidationError::new(format!(
            "{field_name} contains HTML-special character U+{:04X} at position {pos}",
            ch as u32
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Context ID validation
// ---------------------------------------------------------------------------

/// Validates a context ID string.
///
/// Context IDs are 64-character hex strings (32 bytes, per section 18.4.1) when
/// generated by scp-core, but the bridge also accepts shorter IDs for
/// testing. Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_CONTEXT_ID_LEN`]
/// - Alphanumeric + hyphens + underscores only (hex chars plus test IDs)
/// - No control characters
///
/// # Errors
///
/// Returns [`ValidationError`] if the context ID is empty,
/// too long, contains control characters, or contains invalid characters.
pub fn validate_context_id(context_id: &str) -> Result<(), ValidationError> {
    validate_non_empty(context_id, "context_id", MAX_CONTEXT_ID_LEN)?;
    reject_control_chars(context_id, "context_id")?;

    if !context_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ValidationError::new(format!(
            "context_id contains invalid characters: expected alphanumeric, \
             hyphens, or underscores, got {context_id:?}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Deploy ID validation
// ---------------------------------------------------------------------------

/// Validates a deploy ID string.
///
/// Deploy IDs are 1-128 byte ASCII identifiers used by broadcast content
/// delivery (spec section 18.11.9). Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_DEPLOY_ID_LEN`] (128 bytes)
/// - ASCII alphanumeric + hyphens + underscores only
/// - No control characters
///
/// # Errors
///
/// Returns [`ValidationError`] if the deploy ID is empty, too long,
/// contains control characters, or contains invalid characters.
pub fn validate_deploy_id(deploy_id: &str) -> Result<(), ValidationError> {
    validate_non_empty(deploy_id, "deploy_id", MAX_DEPLOY_ID_LEN)?;
    reject_control_chars(deploy_id, "deploy_id")?;

    if !deploy_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ValidationError::new(format!(
            "deploy_id contains invalid characters: expected alphanumeric, \
             hyphens, or underscores, got {deploy_id:?}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// DID string validation
// ---------------------------------------------------------------------------

/// Validates a DID string.
///
/// DIDs must match the `did:{method}:{id}` format per the W3C DID Core
/// specification. Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_DID_LEN`] (512 bytes)
/// - Starts with `did:`
/// - Contains at least two `:` separators (method + id)
/// - Method is non-empty lowercase alphanumeric
/// - No control characters
///
/// # Errors
///
/// Returns [`ValidationError`] if the DID is empty, exceeds 512 bytes,
/// missing the `did:` prefix, missing the method or ID, method is not
/// lowercase alphanumeric, or contains control characters.
pub fn validate_did(did: &str) -> Result<(), ValidationError> {
    validate_non_empty(did, "DID", MAX_DID_LEN)?;
    reject_control_chars(did, "DID")?;

    if !did.starts_with("did:") {
        return Err(ValidationError::new(format!(
            "DID must start with 'did:', got {did:?}"
        )));
    }

    // Must have at least `did:method:id` (two colons).
    let rest = &did[4..];
    if !rest.contains(':') {
        return Err(ValidationError::new(format!(
            "DID must match 'did:{{method}}:{{id}}' format, got {did:?}"
        )));
    }

    // Method must be non-empty and lowercase alphanumeric.
    let method = rest.split(':').next().unwrap_or("");
    if method.is_empty()
        || !method
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(ValidationError::new(format!(
            "DID method must be non-empty lowercase alphanumeric, got {method:?} in {did:?}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Outlet name / ID validation
// ---------------------------------------------------------------------------

/// Validates an outlet name string.
///
/// Outlet names are human-readable identifiers used in outlet registration.
/// Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_OUTLET_NAME_LEN`]
/// - No control characters
/// - No characters that could cause issues in format strings (`{`, `}`)
///
/// # Errors
///
/// Returns [`ValidationError`] if the outlet name is empty,
/// too long, contains control characters, or contains format string
/// characters.
pub fn validate_outlet_name(name: &str) -> Result<(), ValidationError> {
    validate_non_empty(name, "outlet name", MAX_OUTLET_NAME_LEN)?;
    reject_control_chars(name, "outlet name")?;
    reject_html_special_chars(name, "outlet name")?;

    if name.contains('{') || name.contains('}') {
        return Err(ValidationError::new(format!(
            "outlet name must not contain '{{' or '}}' (format string risk), got {name:?}"
        )));
    }

    Ok(())
}

/// Validates an outlet ID string.
///
/// Outlet IDs are derived from outlet names (e.g., `outlet-my-outlet`). Per spec
/// §5.4.1, outlet IDs must contain only lowercase alphanumeric characters,
/// hyphens, and underscores (`[a-z0-9_-]`). Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_OUTLET_ID_LEN`] (128 chars per §5.4.1)
/// - Characters restricted to `[a-z0-9_-]`
/// - No control characters
/// - Not one of the built-in MCP tool names §5.4.1 reserves
///   ([`scp_protocol::context::outlets::RESERVED_OUTLET_IDS`])
///
/// # Errors
///
/// Returns [`ValidationError`] if the outlet ID is empty,
/// too long, contains control characters, contains characters outside
/// the `[a-z0-9_-]` class, or is reserved for a built-in tool.
pub fn validate_outlet_id(outlet_id: &str) -> Result<(), ValidationError> {
    validate_non_empty(outlet_id, "outlet_id", MAX_OUTLET_ID_LEN)?;
    reject_control_chars(outlet_id, "outlet_id")?;

    if !outlet_id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(ValidationError::new(format!(
            "outlet_id contains invalid characters: expected [a-z0-9_-], got {outlet_id:?}"
        )));
    }

    if scp_protocol::context::outlets::RESERVED_OUTLET_IDS.contains(&outlet_id) {
        return Err(ValidationError::new(format!(
            "outlet_id {outlet_id:?} is reserved for a built-in tool"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Capability URI validation
// ---------------------------------------------------------------------------

/// Validates a capability URI string.
///
/// Capability URIs follow one of these patterns:
/// - `scp:ctx:{context_id}/{action}` -- context-scoped capability
/// - Bare capability (e.g., `messages:write`) -- resolved against context
///
/// Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_CAPABILITY_URI_LEN`]
/// - No control characters
///
/// # Errors
///
/// Returns [`ValidationError`] if the capability URI is empty,
/// too long, or contains control characters.
pub fn validate_capability_uri(uri: &str) -> Result<(), ValidationError> {
    validate_non_empty(uri, "capability URI", MAX_CAPABILITY_URI_LEN)?;
    reject_control_chars(uri, "capability URI")?;
    reject_html_special_chars(uri, "capability URI")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// UCAN token validation
// ---------------------------------------------------------------------------

/// Validates a UCAN token string (JWT format) at the boundary.
///
/// This is a lightweight structural check -- full JWT validation is handled
/// by scp-core's `parse_ucan`. The boundary check enforces:
/// - Non-empty
/// - Length <= [`MAX_UCAN_TOKEN_LEN`]
/// - No control characters other than those in the base64url alphabet
///
/// # Errors
///
/// Returns [`ValidationError`] if the token is empty, too long,
/// or contains control characters.
pub fn validate_ucan_token(token: &str) -> Result<(), ValidationError> {
    validate_non_empty(token, "UCAN token", MAX_UCAN_TOKEN_LEN)?;
    // JWT tokens should not contain newlines or other control chars
    // (base64url alphabet is [A-Za-z0-9_.-]).  Use the shared helper for
    // consistent error message format (includes position info).
    reject_control_chars(token, "UCAN token")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// MCP handle validation
// ---------------------------------------------------------------------------

/// Validates an MCP server or client handle string.
///
/// Handles are opaque hex IDs generated by the bridge (e.g.,
/// `mcp-server-{hex}`). Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_MCP_HANDLE_LEN`]
/// - No control characters
///
/// # Errors
///
/// Returns [`ValidationError`] if the handle is empty, too
/// long, or contains control characters.
pub fn validate_mcp_handle(handle: &str) -> Result<(), ValidationError> {
    validate_non_empty(handle, "MCP handle", MAX_MCP_HANDLE_LEN)?;
    reject_control_chars(handle, "MCP handle")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Relay URL validation
// ---------------------------------------------------------------------------

/// Validates a relay URL string.
///
/// Relay URLs must be valid WebSocket or HTTP URLs. Validation enforces:
/// - Non-empty
/// - Length <= [`MAX_RELAY_URL_LEN`]
/// - No control characters (CRLF injection defense)
/// - Starts with a recognized scheme (`ws://`, `wss://`, `http://`, `https://`)
///
/// # Errors
///
/// Returns [`ValidationError`] if the URL is empty, too long,
/// contains control characters, or does not start with a valid scheme.
pub fn validate_relay_url(url: &str) -> Result<(), ValidationError> {
    validate_non_empty(url, "relay URL", MAX_RELAY_URL_LEN)?;
    reject_control_chars(url, "relay URL")?;

    let valid_scheme = url.starts_with("ws://")
        || url.starts_with("wss://")
        || url.starts_with("http://")
        || url.starts_with("https://");

    if !valid_scheme {
        return Err(ValidationError::new(format!(
            "relay URL must start with ws://, wss://, http://, or https://, got {url:?}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Storage path validation (#1543 PR-C security follow-up)
// ---------------------------------------------------------------------------

/// Validates a filesystem path string supplied as caller input to a
/// storage backend (e.g., the `SQLite` directory passed to
/// `SCP.with_storage({"type": "sqlite", "path": ...})`).
///
/// Defense-in-depth at the FFI boundary, mirroring the project's
/// pattern for every other caller-supplied string (DID, relay URL,
/// outlet name, etc.). The caller is in-process trusted code, but
/// the consistency matters: error and tracing paths may otherwise
/// surface unsanitized control characters from this single un-validated
/// string into logs (log injection via embedded ANSI / CRLF).
///
/// Checks:
/// - Non-empty.
/// - Length <= [`MAX_STORAGE_PATH_LEN`] (4 KiB).
/// - No control characters (U+0000–U+001F, U+007F–U+009F) — covers NUL,
///   CRLF, ANSI escape sequences, etc.
///
/// Does NOT enforce any specific filesystem semantics:
/// - Relative vs. absolute is the caller's choice.
/// - `..` traversal is allowed — paths are resolved by the OS, and the
///   caller is in-process trusted code that already has whatever
///   filesystem privileges the process has.
/// - Path existence / writability is checked by the storage backend
///   (`SqliteStorage::new`) at open time, not here.
///
/// # Errors
///
/// Returns [`ValidationError`] if the path is empty, exceeds
/// [`MAX_STORAGE_PATH_LEN`], or contains a control character.
pub fn validate_storage_path(path: &str) -> Result<(), ValidationError> {
    validate_non_empty(path, "storage path", MAX_STORAGE_PATH_LEN)?;
    reject_control_chars(path, "storage path")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Transport mode validation
// ---------------------------------------------------------------------------

/// Validates a transport mode string.
///
/// Accepted values: `"stdio"`, `"sse"`.
///
/// # Errors
///
/// Returns [`ValidationError`] if the mode is empty or not one
/// of the accepted values.
pub fn validate_transport_mode(mode: &str) -> Result<(), ValidationError> {
    validate_non_empty(mode, "transport mode", MAX_TRANSPORT_MODE_LEN)?;

    match mode {
        "stdio" | "sse" => Ok(()),
        _ => Err(ValidationError::new(format!(
            "transport must be 'stdio' or 'sse', got {mode:?}"
        ))),
    }
}

/// Validates a caller-supplied governance proposal id, hex-encoded, and
/// returns the decoded 32-byte value.
///
/// A proposal id is a 32-byte value. The hex string must decode cleanly and
/// yield exactly 32 bytes. This is the bridge-boundary equivalent of the
/// native parsers (`hex::decode` + `try_into::<[u8; 32]>`): it rejects
/// non-hex input and any length other than 64 hex characters / 32 bytes, so
/// no bridge can silently truncate or zero-pad a malformed id into a
/// well-formed-looking one.
///
/// Returns the decoded `[u8; 32]` so callers that need the bytes (e.g. a
/// bridge's `GovernanceActionExecuted` leaf) decode exactly once. Callers
/// that only need validation can `?` and discard the value.
///
/// # Errors
///
/// Returns [`ValidationError`] if `proposal_id_hex` is not valid hex or does
/// not decode to exactly 32 bytes.
pub fn validate_proposal_id_hex(proposal_id_hex: &str) -> Result<[u8; 32], ValidationError> {
    let bytes = hex::decode(proposal_id_hex)
        .map_err(|e| ValidationError::new(format!("proposal id is not valid hex: {e}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        ValidationError::new(format!(
            "proposal id must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ))
    })
}

// ---------------------------------------------------------------------------
// User-controlled string validation (§9.1A, #1601)
// ---------------------------------------------------------------------------

/// Validates a user-controlled string field: non-empty, within length limit,
/// no control characters (U+0000–U+001F, U+007F–U+009F), no HTML-special
/// characters (`<`, `>`, `&`, `"`, `'`).
fn validate_user_string(
    value: &str,
    field_name: &str,
    max_len: usize,
) -> Result<(), ValidationError> {
    validate_non_empty(value, field_name, max_len)?;
    reject_control_chars(value, field_name)?;
    reject_html_special_chars(value, field_name)?;
    Ok(())
}

/// Validates a role name (governance actions, role definitions). Max 256 bytes.
///
/// # Errors
///
/// Returns [`ValidationError`] per [`validate_user_string`] rules.
pub fn validate_role_name(role: &str) -> Result<(), ValidationError> {
    validate_user_string(role, "role name", MAX_ROLE_NAME_LEN)
}

/// Validates a context name (context metadata). Max 256 bytes.
///
/// # Errors
///
/// Returns [`ValidationError`] per [`validate_user_string`] rules.
pub fn validate_context_name(name: &str) -> Result<(), ValidationError> {
    validate_user_string(name, "context name", MAX_CONTEXT_NAME_LEN)
}

/// Validates a context description (context metadata). Max 4096 bytes.
///
/// # Errors
///
/// Returns [`ValidationError`] per [`validate_user_string`] rules.
pub fn validate_context_description(description: &str) -> Result<(), ValidationError> {
    validate_user_string(
        description,
        "context description",
        MAX_CONTEXT_DESCRIPTION_LEN,
    )
}

/// Validates a governance action reason or purpose string. Max 4096 bytes.
///
/// Rejects empty strings, whitespace-only strings (audit-evasion defense),
/// control characters, HTML-special characters, and strings exceeding the
/// length limit.
///
/// # Errors
///
/// Returns [`ValidationError`] per [`validate_user_string`] rules, plus
/// an additional check that the string is not whitespace-only.
pub fn validate_governance_reason(reason: &str) -> Result<(), ValidationError> {
    validate_user_string(reason, "governance reason", MAX_GOVERNANCE_REASON_LEN)?;
    if !has_visible_content(reason) {
        return Err(ValidationError::new(
            "governance reason must contain visible content".to_string(),
        ));
    }
    Ok(())
}

/// Returns `true` if `s` contains at least one character that is neither
/// whitespace nor a zero-width / invisible format character.
fn has_visible_content(s: &str) -> bool {
    s.chars().any(|c| {
        !c.is_whitespace()
            && !matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{2029}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

/// Validates a payment adapter reference (§19.1). Max 256 bytes.
///
/// # Errors
///
/// Returns [`ValidationError`] per [`validate_user_string`] rules.
pub fn validate_payment_adapter_ref(adapter_ref: &str) -> Result<(), ValidationError> {
    validate_user_string(
        adapter_ref,
        "payment adapter ref",
        MAX_PAYMENT_ADAPTER_REF_LEN,
    )
}

// ---------------------------------------------------------------------------
// Outlet registration strings (spec 05 §5.4.1)
// ---------------------------------------------------------------------------

/// Validates every operator-authored string of an outlet registration.
///
/// The name goes through [`validate_outlet_name`]; the description (non-empty with visible
/// content); the operator and the cost's payee ([`validate_did`]); and each
/// catalog template, test-vector description and cost formula. Every text is
/// free of control and HTML-special characters. The §5.4.1 length bounds are
/// the terms check's, not this filter's.
///
/// The destructuring names every field of the terms, so a field added to
/// them does not compile here until this filter decides whether it is text.
///
/// # Errors
///
/// Returns [`ValidationError`] naming the first string refused.
pub fn validate_outlet_terms_strings(
    terms: &scp_protocol::context::outlets::OutletRegistrationTerms,
) -> Result<(), ValidationError> {
    use scp_protocol::context::outlets::{
        MessageTemplate, OutletCost, OutletRegistrationTerms, OutletTestVector,
    };
    let OutletRegistrationTerms {
        outlet_id: _,
        kind: _,
        reads_context: _,
        declared_capabilities: _,
        name,
        description,
        schema: _,
        implementation_hash: _,
        test_vectors,
        operator_did,
        cost,
        message_catalog,
        registered_at: _,
    } = terms;
    validate_outlet_name(name)?;
    validate_non_empty(
        description,
        "outlet description",
        MAX_OUTLET_DESCRIPTION_LEN,
    )?;
    validate_outlet_text(description, "outlet description")?;
    if !has_visible_content(description) {
        return Err(ValidationError::new(
            "outlet description must contain visible content".to_owned(),
        ));
    }
    validate_did(&operator_did.0)?;
    for MessageTemplate { key, template } in message_catalog {
        validate_outlet_text(key, "message_catalog key")?;
        validate_outlet_text(template, "message_catalog template")?;
    }
    for OutletTestVector {
        input: _,
        expected_output: _,
        description,
    } in test_vectors
    {
        validate_outlet_text(description, "test vector description")?;
    }
    if let Some(OutletCost {
        amount: _,
        currency: _,
        payee,
        cost_formula,
    }) = cost
    {
        validate_did(&payee.0)?;
        if let Some(formula) = cost_formula {
            validate_outlet_text(formula, "cost_formula")?;
        }
    }
    Ok(())
}

/// `value` holds no control and no HTML-special character.
fn validate_outlet_text(value: &str, field_name: &str) -> Result<(), ValidationError> {
    reject_control_chars(value, field_name)?;
    reject_html_special_chars(value, field_name)
}

// ---------------------------------------------------------------------------
// Governance action string validation (#1601)
// ---------------------------------------------------------------------------

/// Validates all user-controlled string fields on a `GovernanceAction`.
///
/// Called from all FFI bridge `governance_propose` functions after JSON
/// deserialization and before passing the action to the `ContextManager`.
///
/// Covers role names, reason/purpose text, payment adapter refs, and
/// nested string fields inside `ContextParams` and `OutletRegistrationTerms`.
///
/// # Errors
///
/// Returns [`ValidationError`] if any string field contains control
/// characters, HTML-special characters, or exceeds its maximum length.
pub fn validate_governance_action_strings(
    action: &scp_protocol::context::governance::GovernanceAction,
) -> Result<(), ValidationError> {
    use scp_protocol::context::governance::GovernanceAction;

    match action {
        GovernanceAction::AddMember { role, .. } => {
            validate_role_name(role)?;
        }
        GovernanceAction::ChangeRole { new_role, .. } => {
            validate_role_name(new_role)?;
        }
        GovernanceAction::RemoveMember {
            reason: Some(r), ..
        }
        | GovernanceAction::CloseContext {
            reason: Some(r), ..
        }
        | GovernanceAction::RotateContentKeys {
            reason: Some(r), ..
        } => {
            if !r.is_empty() {
                validate_governance_reason(r)?;
            }
        }
        GovernanceAction::ResetMember { reason, .. } => {
            validate_governance_reason(reason)?;
        }
        GovernanceAction::ProposeContextMigration {
            reason,
            new_context_params,
            ..
        } => {
            validate_governance_reason(reason)?;
            validate_context_params_strings(new_context_params)?;
        }
        GovernanceAction::ApproveSpend { purpose, .. } => {
            validate_governance_reason(purpose)?;
        }
        GovernanceAction::SetEconomicPolicy { policy } => {
            validate_economic_policy_strings(policy)?;
        }
        GovernanceAction::RegisterOutlet { registration } => {
            validate_outlet_terms_strings(registration)?;
        }
        GovernanceAction::ModifyCeiling { new_ceiling } => {
            // Ceiling-entry grammar enforcement at the FFI boundary (spec
            // §5.3.1.1), defense-in-depth on top of the runtime construction
            // invariant (`ContextRoleState::set_ceiling`) and the propose-time
            // check in `execute_modify_ceiling`. A malformed ceiling proposal is
            // rejected before it ever reaches the `ContextManager`. Validate the
            // PARSED enum (`validate_as_ceiling_entry`), the canonical form the
            // runtime enforces, so the boundary check and the enforced parse agree
            // (BLACK-003).
            for cap in new_ceiling {
                cap.validate_as_ceiling_entry().map_err(|e| {
                    ValidationError::new(format!(
                        "ModifyCeiling: malformed ceiling entry (spec §5.3.1.1): {e}"
                    ))
                })?;
            }
        }
        GovernanceAction::ModifyPseudonymRotationPolicy {
            new_policy: Some(policy),
        } => {
            // §9.10.4.1 validity criterion at the FFI boundary, ahead of the
            // runtime's check in `execute_modify_pseudonym_rotation_policy`.
            policy.validate().map_err(|e| {
                ValidationError::new(format!(
                    "ModifyPseudonymRotationPolicy: invalid policy (spec §9.10.4.1): {e}"
                ))
            })?;
        }
        // Variants without user-controlled string fields.
        GovernanceAction::RemoveMember { reason: None, .. }
        | GovernanceAction::CloseContext { reason: None, .. }
        | GovernanceAction::RotateContentKeys { reason: None, .. }
        | GovernanceAction::RemoveOutlet { .. }
        | GovernanceAction::CreateChildContext { .. }
        | GovernanceAction::ExtendTtl { .. }
        | GovernanceAction::TransferAdmin { .. }
        | GovernanceAction::RevokeAccess { .. }
        | GovernanceAction::RestoreAccess { .. }
        | GovernanceAction::ModifyPruningPolicy { .. }
        | GovernanceAction::AddSigner { .. }
        | GovernanceAction::RemoveSigner { .. }
        | GovernanceAction::ModifyThreshold { .. }
        | GovernanceAction::EstablishOutletInterface { .. }
        | GovernanceAction::ResolveConflict { .. }
        | GovernanceAction::PromoteContext
        | GovernanceAction::SuspendCapability { .. }
        | GovernanceAction::SuspendAccess { .. }
        | GovernanceAction::ReconfigureGovernance { .. }
        | GovernanceAction::LockEconomicPolicy
        | GovernanceAction::ModifyHardRateLimit { .. }
        | GovernanceAction::ModifyPseudonymRotationPolicy { new_policy: None }
        | GovernanceAction::CancelContextMigration => {}
    }
    Ok(())
}

/// Validates every user-authored string of a proposal input.
///
/// [`validate_governance_action_strings`] checks its action, and for a
/// `CreateChildContext` the strings of its `child_params` are checked too:
/// the role names, outlet names and payment adapter refs of `c_child`, and
/// each operator's role.
///
/// # Errors
///
/// Returns [`ValidationError`] for the first string field that fails its
/// check.
pub(crate) fn validate_proposal_input_strings(
    input: &scp_protocol::context::governance::ProposalInput,
) -> Result<(), ValidationError> {
    validate_governance_action_strings(input.action())?;
    if let Some(child) = input.child_params() {
        validate_context_params_strings(child.c_child().params())?;
        for role in child.roles() {
            validate_role_name(role)?;
        }
    }
    Ok(())
}

/// Validates string fields inside an [`EconomicPolicy`](scp_protocol::economy::EconomicPolicy).
fn validate_economic_policy_strings(
    policy: &scp_protocol::economy::types::EconomicPolicy,
) -> Result<(), ValidationError> {
    for adapter in &policy.payment_adapters {
        validate_payment_adapter_ref(adapter)?;
    }
    Ok(())
}

/// Validates user-controlled string fields inside a [`ContextParams`](scp_protocol::context::ContextParams).
///
/// Checks role names in role definitions and payment adapter refs in
/// economic policy. Each genesis outlet header's name is also validated; a
/// header carries its description as a hash only.
fn validate_context_params_strings(
    params: &scp_protocol::context::params::ContextParams,
) -> Result<(), ValidationError> {
    for role_def in &params.roles {
        validate_role_name(&role_def.name)?;
    }
    for header in &params.outlets {
        validate_outlet_name(header.name())?;
    }
    if let Some(policy) = &params.economic_policy {
        validate_economic_policy_strings(policy)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON value type name
// ---------------------------------------------------------------------------

/// Returns a human-readable type name for a [`serde_json::Value`] variant.
///
/// Used in error messages when schema or test-vector validation encounters an
/// unexpected JSON type (e.g. "expected a JSON object, got array").
#[must_use]
pub const fn json_value_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

// ---------------------------------------------------------------------------
// Attestation field validation
// ---------------------------------------------------------------------------

/// Validates the input fields for an identity link attestation creation.
///
/// Enforces size limits on `platform`, `handle`, and `proof` to prevent
/// unbounded input sizes in all FFI bridges. Limits are defined by
/// [`MAX_ATTESTATION_PLATFORM_LEN`], [`MAX_ATTESTATION_HANDLE_LEN`], and
/// [`MAX_ATTESTATION_PROOF_LEN`].
///
/// # Errors
///
/// Returns [`ValidationError`] if any field is empty or exceeds its limit.
pub fn validate_attestation_fields(
    platform: &str,
    handle: &str,
    proof: &str,
) -> Result<(), ValidationError> {
    validate_non_empty(platform, "platform", MAX_ATTESTATION_PLATFORM_LEN)?;
    reject_control_chars(platform, "platform")?;
    reject_html_special_chars(platform, "platform")?;
    validate_non_empty(handle, "handle", MAX_ATTESTATION_HANDLE_LEN)?;
    reject_control_chars(handle, "handle")?;
    reject_html_special_chars(handle, "handle")?;
    validate_non_empty(proof, "proof", MAX_ATTESTATION_PROOF_LEN)?;
    reject_control_chars(proof, "proof")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Fixed-length byte narrowing
// ---------------------------------------------------------------------------

/// The wire names of the four `ContextReadAreas` bits (spec 05 §5.4.1), in
/// bit order: messages `0x01`, event log `0x02`, membership `0x04`, outlet
/// registry `0x08`.
pub const OUTLET_READ_AREA_NAMES: [&str; 4] =
    ["messages", "event_log", "membership", "outlet_registry"];

/// The `ContextReadAreas` bit set an outlet definition's read-area names
/// select: the union of each name's bit. An empty list selects no area.
///
/// The Python and TypeScript bridges carry read areas as these names; the
/// `UniFFI` bridge carries its own enum and needs no parsing.
///
/// # Errors
///
/// Returns [`ValidationError`] naming the first entry that is not one of
/// [`OUTLET_READ_AREA_NAMES`].
pub fn parse_outlet_read_areas<S: AsRef<str>>(
    names: &[S],
) -> Result<scp_protocol::context::outlets::ContextReadAreas, ValidationError> {
    use scp_protocol::context::outlets::ContextReadAreas;
    names
        .iter()
        .try_fold(ContextReadAreas::NONE, |areas, name| {
            let name = name.as_ref();
            OUTLET_READ_AREA_NAMES
                .iter()
                .position(|known| *known == name)
                .and_then(|bit| ContextReadAreas::from_bits(1 << bit).ok())
                .map(|area| areas.union(area))
                .ok_or_else(|| {
                    ValidationError::new(format!(
                        "reads_context entry {name:?} is not one of {OUTLET_READ_AREA_NAMES:?}"
                    ))
                })
        })
}

/// Narrows a byte slice to a fixed-length `[u8; N]` array, returning a
/// human-readable message on length mismatch.
///
/// All three FFI bridges narrow caller-supplied `Vec<u8>` / `Buffer` /
/// `Uint8Array` parameters to fixed-length arrays (most commonly the
/// 32-byte `testing_seed`). This helper centralizes the `TryFrom` +
/// length-mismatch-message pattern so bridges agree on wording — each
/// bridge wraps the returned `String` in its own error type with the
/// appropriate `SCP-VALID-XXXX` code.
///
/// # Errors
///
/// Returns `Err` with a message of the form `"{field} must be exactly
/// {N} bytes, got {actual}"` when `bytes.len() != N`.
pub fn expect_fixed_bytes<const N: usize>(bytes: &[u8], field: &str) -> Result<[u8; N], String> {
    <[u8; N]>::try_from(bytes)
        .map_err(|_| format!("{field} must be exactly {N} bytes, got {}", bytes.len()))
}

/// Narrows a byte slice to a zeroize-wrapped `Zeroizing<[u8; N]>`.
///
/// Same contract as [`expect_fixed_bytes`], but the returned array is
/// wrapped in `zeroize::Zeroizing` so it is overwritten when dropped.
/// Use for private-key material (sender keys,
/// any 32-byte Ed25519 seed or P-256 scalar): the common shape is `raw Vec<u8>
/// → narrow → Zeroizing<[u8; 32]>` and this helper eliminates the
/// repeated `Zeroizing::new(expect_fixed_bytes::<32>(...))` dance.
///
/// # Errors
///
/// Same as [`expect_fixed_bytes`] — length-mismatch string.
pub fn expect_fixed_bytes_zeroized<const N: usize>(
    bytes: &[u8],
    field: &str,
) -> Result<zeroize::Zeroizing<[u8; N]>, String> {
    expect_fixed_bytes::<N>(bytes, field).map(zeroize::Zeroizing::new)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // -- Context ID --

    #[test]
    fn valid_hex_context_id() {
        let hex_id = "a".repeat(64);
        assert!(validate_context_id(&hex_id).is_ok());
    }

    #[test]
    fn valid_test_context_id_with_hyphens() {
        assert!(validate_context_id("ctx-test-123").is_ok());
    }

    #[test]
    fn empty_context_id_rejected() {
        let err = validate_context_id("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn context_id_with_control_chars_rejected() {
        let err = validate_context_id("abc\0def").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn context_id_with_special_chars_rejected() {
        let err = validate_context_id("abc/def").unwrap_err();
        assert!(err.message.contains("invalid characters"));
    }

    #[test]
    fn context_id_too_long_rejected() {
        let long_id = "a".repeat(MAX_CONTEXT_ID_LEN + 1);
        let err = validate_context_id(&long_id).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- Deploy ID --

    #[test]
    fn valid_deploy_id() {
        assert!(validate_deploy_id("deploy-abc-123").is_ok());
    }

    #[test]
    fn valid_deploy_id_with_underscores() {
        assert!(validate_deploy_id("deploy_v2_final").is_ok());
    }

    #[test]
    fn empty_deploy_id_rejected() {
        let err = validate_deploy_id("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn deploy_id_with_special_chars_rejected() {
        let err = validate_deploy_id("deploy/abc").unwrap_err();
        assert!(err.message.contains("invalid characters"));
    }

    #[test]
    fn deploy_id_with_control_chars_rejected() {
        let err = validate_deploy_id("deploy\0id").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn deploy_id_too_long_rejected() {
        let long_id = "a".repeat(MAX_DEPLOY_ID_LEN + 1);
        let err = validate_deploy_id(&long_id).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    #[test]
    fn deploy_id_at_max_length_accepted() {
        let id = "a".repeat(MAX_DEPLOY_ID_LEN);
        assert!(validate_deploy_id(&id).is_ok());
    }

    // -- DID --

    #[test]
    fn valid_did_dht() {
        assert!(validate_did("did:dht:z6Mkabcdef").is_ok());
    }

    #[test]
    fn valid_did_key() {
        assert!(validate_did("did:key:z6Mkabcdef").is_ok());
    }

    #[test]
    fn empty_did_rejected() {
        let err = validate_did("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn did_without_prefix_rejected() {
        let err = validate_did("not-a-did").unwrap_err();
        assert!(err.message.contains("must start with 'did:'"));
    }

    #[test]
    fn did_without_id_rejected() {
        let err = validate_did("did:dht").unwrap_err();
        assert!(err.message.contains("did:{method}:{id}"));
    }

    #[test]
    fn did_with_empty_method_rejected() {
        let err = validate_did("did::something").unwrap_err();
        assert!(err.message.contains("method must be non-empty"));
    }

    #[test]
    fn did_with_uppercase_method_rejected() {
        let err = validate_did("did:DHT:z6Mk").unwrap_err();
        assert!(err.message.contains("lowercase alphanumeric"));
    }

    #[test]
    fn did_too_long_rejected() {
        let long_did = format!("did:dht:{}", "a".repeat(MAX_DID_LEN));
        let err = validate_did(&long_did).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    #[test]
    fn did_with_control_chars_rejected() {
        let err = validate_did("did:dht:\nz6Mk").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    // -- Outlet name --

    #[test]
    fn valid_outlet_name() {
        assert!(validate_outlet_name("my-outlet").is_ok());
    }

    #[test]
    fn empty_outlet_name_rejected() {
        let err = validate_outlet_name("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn outlet_name_with_braces_rejected() {
        let err = validate_outlet_name("outlet-{name}").unwrap_err();
        assert!(err.message.contains("format string risk"));
    }

    #[test]
    fn outlet_name_too_long_rejected() {
        let long_name = "a".repeat(MAX_OUTLET_NAME_LEN + 1);
        let err = validate_outlet_name(&long_name).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- Outlet ID --

    #[test]
    fn valid_outlet_id() {
        assert!(validate_outlet_id("outlet-my-outlet").is_ok());
    }

    #[test]
    fn valid_outlet_id_with_underscores_and_digits() {
        assert!(validate_outlet_id("my_outlet_42").is_ok());
    }

    #[test]
    fn empty_outlet_id_rejected() {
        let err = validate_outlet_id("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn outlet_id_with_uppercase_rejected() {
        let err = validate_outlet_id("Outlet-My-Outlet").unwrap_err();
        assert!(err.message.contains("invalid characters"));
        assert!(err.message.contains("[a-z0-9_-]"));
    }

    #[test]
    fn outlet_id_with_spaces_rejected() {
        let err = validate_outlet_id("outlet my outlet").unwrap_err();
        assert!(err.message.contains("invalid characters"));
    }

    #[test]
    fn outlet_id_with_special_chars_rejected() {
        let err = validate_outlet_id("outlet/my.outlet").unwrap_err();
        assert!(err.message.contains("invalid characters"));
    }

    #[test]
    fn outlet_id_too_long_rejected() {
        let long_id = "a".repeat(MAX_OUTLET_ID_LEN + 1);
        let err = validate_outlet_id(&long_id).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    /// An outlet id that spells a built-in MCP tool name is refused on every
    /// bridge, which all validate through this function (§5.4.1, reserved
    /// outlet ids).
    #[test]
    fn outlet_id_reserved_for_a_builtin_tool_rejected() {
        for reserved in scp_protocol::context::outlets::RESERVED_OUTLET_IDS {
            let err = validate_outlet_id(reserved).unwrap_err();
            assert!(err.message.contains("reserved"), "{reserved}: {err:?}");
        }
        assert!(validate_outlet_id("send_messages").is_ok());
    }

    #[test]
    fn outlet_id_at_max_length_accepted() {
        let id = "a".repeat(MAX_OUTLET_ID_LEN);
        assert!(validate_outlet_id(&id).is_ok());
    }

    /// Each read-area name selects its own bit, a list selects their union,
    /// and any other name is refused.
    #[test]
    fn each_read_area_name_selects_its_own_bit() {
        for (name, bits) in [
            ("messages", 0x01),
            ("event_log", 0x02),
            ("membership", 0x04),
            ("outlet_registry", 0x08),
        ] {
            assert_eq!(
                parse_outlet_read_areas(&[name]).unwrap().bits(),
                bits,
                "{name}"
            );
        }
        assert_eq!(
            parse_outlet_read_areas(&["outlet_registry", "messages"])
                .unwrap()
                .bits(),
            0x09
        );
        assert_eq!(parse_outlet_read_areas::<&str>(&[]).unwrap().bits(), 0);
        for other in ["Messages", "event-log", ""] {
            assert_eq!(
                parse_outlet_read_areas(&[other]).map_err(|err| err.message),
                Err(format!(
                    "reads_context entry {other:?} is not one of {OUTLET_READ_AREA_NAMES:?}"
                )),
            );
        }
    }

    /// The outlet-terms filter refuses an HTML-special or control character
    /// in each operator-authored text, and a payee that is no DID.
    #[test]
    fn outlet_terms_strings_refuse_each_text_field() {
        use scp_protocol::context::outlets::{
            MessageTemplate, OutletCost, OutletRegistrationTerms, OutletSchema, OutletTestVector,
        };
        type TermsEdit = fn(&mut OutletRegistrationTerms);
        let terms = || OutletRegistrationTerms {
            outlet_id: "outlet-x".to_owned(),
            kind: scp_protocol::context::outlets::OutletKind::Action,
            reads_context: scp_protocol::context::outlets::ContextReadAreas::NONE,
            declared_capabilities: Vec::new(),
            name: "X".to_owned(),
            description: "Does x".to_owned(),
            schema: OutletSchema {
                input_schema: serde_json::json!({}),
                output_schema: serde_json::json!({}),
                aggregate_schema: None,
            },
            implementation_hash: [0; 32],
            test_vectors: vec![OutletTestVector {
                input: serde_json::json!({}),
                expected_output: serde_json::json!({}),
                description: "v".to_owned(),
            }],
            operator_did: "did:dht:op".into(),
            cost: Some(OutletCost {
                amount: scp_protocol::economy::Amount(1),
                currency: scp_protocol::economy::CurrencyCode::from_code("USD").unwrap(),
                payee: "did:dht:payee".into(),
                cost_formula: Some("f".to_owned()),
            }),
            message_catalog: vec![MessageTemplate::try_new("k", "t").unwrap()],
            registered_at: 0,
        };
        assert!(validate_outlet_terms_strings(&terms()).is_ok());
        // Each row's refusal is the one its field's own check gives.
        let edits: [(&str, TermsEdit, Result<(), ValidationError>); 8] = [
            (
                "name",
                |t| t.name = "<x>".to_owned(),
                validate_outlet_name("<x>"),
            ),
            (
                "description",
                |t| t.description = "a\u{0}".to_owned(),
                validate_outlet_text("a\u{0}", "outlet description"),
            ),
            (
                "blank description",
                |t| t.description = "\u{200B}".to_owned(),
                Err(ValidationError::new(
                    "outlet description must contain visible content".to_owned(),
                )),
            ),
            (
                "operator",
                |t| t.operator_did = "op".into(),
                validate_did("op"),
            ),
            (
                "template",
                |t| t.message_catalog = vec![MessageTemplate::try_new("k", "it's").unwrap()],
                validate_outlet_text("it's", "message_catalog template"),
            ),
            (
                "vector description",
                |t| t.test_vectors[0].description = "a&b".to_owned(),
                validate_outlet_text("a&b", "test vector description"),
            ),
            (
                "payee",
                |t| t.cost.iter_mut().for_each(|c| c.payee = "payee".into()),
                validate_did("payee"),
            ),
            (
                "cost formula",
                |t| {
                    t.cost
                        .iter_mut()
                        .for_each(|c| c.cost_formula = Some("\n".to_owned()));
                },
                validate_outlet_text("\n", "cost_formula"),
            ),
        ];
        for (field, edit, expected) in edits {
            let mut refused = terms();
            edit(&mut refused);
            let expected = expected.map_err(|err| err.message);
            assert!(
                expected.is_err(),
                "{field}: its own check refuses the value"
            );
            assert_eq!(
                validate_outlet_terms_strings(&refused).map_err(|err| err.message),
                expected,
                "{field}"
            );
        }
    }

    // -- Capability URI --

    #[test]
    fn valid_scoped_capability_uri() {
        assert!(validate_capability_uri("scp:ctx:abc123/messages:write").is_ok());
    }

    #[test]
    fn valid_bare_capability() {
        assert!(validate_capability_uri("messages:write").is_ok());
    }

    #[test]
    fn empty_capability_uri_rejected() {
        let err = validate_capability_uri("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    // -- UCAN token --

    #[test]
    fn valid_ucan_token() {
        assert!(
            validate_ucan_token("eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJkaWQ6ZGh0Ono2TWsifQ.sig").is_ok()
        );
    }

    #[test]
    fn empty_ucan_token_rejected() {
        let err = validate_ucan_token("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn ucan_token_with_newlines_rejected() {
        let err = validate_ucan_token("token\ninjection").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn ucan_token_too_long_rejected() {
        let long_token = "a".repeat(MAX_UCAN_TOKEN_LEN + 1);
        let err = validate_ucan_token(&long_token).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- MCP handle --

    #[test]
    fn valid_mcp_handle() {
        assert!(validate_mcp_handle("mcp-server-a1b2c3d4").is_ok());
    }

    #[test]
    fn empty_mcp_handle_rejected() {
        let err = validate_mcp_handle("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    // -- Relay URL --

    #[test]
    fn valid_ws_relay_url() {
        assert!(validate_relay_url("ws://127.0.0.1:9000/scp/v1").is_ok());
    }

    #[test]
    fn valid_wss_relay_url() {
        assert!(validate_relay_url("wss://relay.example.com/scp/v1").is_ok());
    }

    #[test]
    fn valid_http_relay_url() {
        assert!(validate_relay_url("http://localhost:8080").is_ok());
    }

    #[test]
    fn empty_relay_url_rejected() {
        let err = validate_relay_url("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn relay_url_with_invalid_scheme_rejected() {
        let err = validate_relay_url("ftp://relay.example.com").unwrap_err();
        assert!(err.message.contains("must start with"));
    }

    #[test]
    fn relay_url_with_crlf_rejected() {
        let err = validate_relay_url("ws://relay.example.com\r\nHost: evil.com").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn relay_url_too_long_rejected() {
        let long_url = format!("ws://{}", "a".repeat(MAX_RELAY_URL_LEN));
        let err = validate_relay_url(&long_url).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- Transport mode --

    #[test]
    fn valid_transport_modes() {
        assert!(validate_transport_mode("stdio").is_ok());
        assert!(validate_transport_mode("sse").is_ok());
    }

    #[test]
    fn invalid_transport_mode_rejected() {
        let err = validate_transport_mode("grpc").unwrap_err();
        assert!(err.message.contains("'stdio' or 'sse'"));
    }

    #[test]
    fn empty_transport_mode_rejected() {
        let err = validate_transport_mode("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    // -- Storage path --

    #[test]
    fn valid_storage_paths() {
        assert!(validate_storage_path("/tmp/scp-test").is_ok());
        assert!(validate_storage_path("./relative/path").is_ok());
        assert!(validate_storage_path("/absolute/path/to/db").is_ok());
        // `..` traversal is allowed (caller is in-process trusted).
        assert!(validate_storage_path("../parent/dir").is_ok());
    }

    #[test]
    fn empty_storage_path_rejected() {
        let err = validate_storage_path("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn storage_path_too_long_rejected() {
        let long = "a".repeat(MAX_STORAGE_PATH_LEN + 1);
        let err = validate_storage_path(&long).unwrap_err();
        assert!(err.message.contains("exceeds max"));
    }

    #[test]
    fn storage_path_with_control_chars_rejected() {
        // CRLF (log injection vector)
        let err = validate_storage_path("/tmp/db\r\nHEADER: evil").unwrap_err();
        assert!(err.message.contains("control character"));
        // NUL
        let err = validate_storage_path("/tmp/db\0xyz").unwrap_err();
        assert!(err.message.contains("control character"));
        // ANSI escape
        let err = validate_storage_path("/tmp/db\x1b[31mred\x1b[0m").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    // -- Attestation fields --

    #[test]
    fn valid_attestation_fields() {
        assert!(validate_attestation_fields("github.com", "@alice", r#"{"sig":"abc"}"#).is_ok());
    }

    #[test]
    fn attestation_empty_platform_rejected() {
        let err = validate_attestation_fields("", "@alice", "proof").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn attestation_empty_handle_rejected() {
        let err = validate_attestation_fields("github.com", "", "proof").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn attestation_empty_proof_rejected() {
        let err = validate_attestation_fields("github.com", "@alice", "").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn attestation_platform_control_chars_rejected() {
        let err = validate_attestation_fields("git\nhub.com", "@alice", "proof").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn attestation_handle_control_chars_rejected() {
        let err = validate_attestation_fields("github.com", "@al\0ice", "proof").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn attestation_proof_control_chars_rejected() {
        let err =
            validate_attestation_fields("github.com", "@alice", "proof\x1binject").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn attestation_platform_too_long_rejected() {
        let long = "a".repeat(MAX_ATTESTATION_PLATFORM_LEN + 1);
        let err = validate_attestation_fields(&long, "@alice", "proof").unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    #[test]
    fn attestation_handle_too_long_rejected() {
        let long = "a".repeat(MAX_ATTESTATION_HANDLE_LEN + 1);
        let err = validate_attestation_fields("github.com", &long, "proof").unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    #[test]
    fn attestation_proof_too_long_rejected() {
        let long = "a".repeat(MAX_ATTESTATION_PROOF_LEN + 1);
        let err = validate_attestation_fields("github.com", "@alice", &long).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- json_value_type_name --

    #[test]
    fn json_value_type_name_covers_all_variants() {
        assert_eq!(json_value_type_name(&serde_json::Value::Null), "null");
        assert_eq!(
            json_value_type_name(&serde_json::Value::Bool(true)),
            "boolean"
        );
        assert_eq!(json_value_type_name(&serde_json::json!(42)), "number");
        assert_eq!(json_value_type_name(&serde_json::json!("hello")), "string");
        assert_eq!(json_value_type_name(&serde_json::json!([1, 2])), "array");
        assert_eq!(json_value_type_name(&serde_json::json!({"a": 1})), "object");
    }

    // -- Role name --

    #[test]
    fn valid_role_name() {
        assert!(validate_role_name("admin").is_ok());
    }

    #[test]
    fn role_name_with_html_rejected() {
        let err = validate_role_name("<script>admin").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn role_name_with_control_chars_rejected() {
        let err = validate_role_name("admin\0").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn role_name_too_long_rejected() {
        let long = "a".repeat(MAX_ROLE_NAME_LEN + 1);
        let err = validate_role_name(&long).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    #[test]
    fn empty_role_name_rejected() {
        let err = validate_role_name("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    // -- Context name --

    #[test]
    fn valid_context_name() {
        assert!(validate_context_name("My Context").is_ok());
    }

    #[test]
    fn context_name_with_html_rejected() {
        let err = validate_context_name("<b>My Context</b>").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn context_name_with_control_chars_rejected() {
        let err = validate_context_name("My\nContext").unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn context_name_too_long_rejected() {
        let long = "a".repeat(MAX_CONTEXT_NAME_LEN + 1);
        let err = validate_context_name(&long).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- Context description --

    #[test]
    fn valid_context_description() {
        assert!(validate_context_description("A context for collaboration").is_ok());
    }

    #[test]
    fn context_description_with_html_rejected() {
        let err = validate_context_description("test &amp; things").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn context_description_too_long_rejected() {
        let long = "a".repeat(MAX_CONTEXT_DESCRIPTION_LEN + 1);
        let err = validate_context_description(&long).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- Governance reason --

    #[test]
    fn valid_governance_reason() {
        assert!(validate_governance_reason("Member violated community guidelines").is_ok());
    }

    #[test]
    fn governance_reason_with_html_rejected() {
        let err = validate_governance_reason("reason <script>alert(1)</script>").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn governance_reason_too_long_rejected() {
        let long = "a".repeat(MAX_GOVERNANCE_REASON_LEN + 1);
        let err = validate_governance_reason(&long).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    #[test]
    fn governance_reason_empty_string_rejected() {
        let err = validate_governance_reason("").unwrap_err();
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn governance_reason_whitespace_only_rejected() {
        let err = validate_governance_reason("   ").unwrap_err();
        assert!(err.message.contains("visible content"));
    }

    #[test]
    fn governance_reason_zero_width_chars_rejected() {
        let err = validate_governance_reason("\u{200B}").unwrap_err();
        assert!(err.message.contains("visible content"));
        let err2 = validate_governance_reason("\u{200B}\u{200C}\u{FEFF}").unwrap_err();
        assert!(err2.message.contains("visible content"));
    }

    // -- Payment adapter ref --

    #[test]
    fn valid_payment_adapter_ref() {
        assert!(validate_payment_adapter_ref("lightning").is_ok());
    }

    #[test]
    fn payment_adapter_ref_with_html_rejected() {
        let err = validate_payment_adapter_ref("stripe<script>").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn payment_adapter_ref_too_long_rejected() {
        let long = "a".repeat(MAX_PAYMENT_ADAPTER_REF_LEN + 1);
        let err = validate_payment_adapter_ref(&long).unwrap_err();
        assert!(err.message.contains("exceeds maximum length"));
    }

    // -- HTML special char helper --

    #[test]
    fn html_chars_angle_bracket_rejected() {
        let err = reject_html_special_chars("test<value", "field").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
        assert!(err.message.contains("U+003C"));
    }

    #[test]
    fn html_chars_ampersand_rejected() {
        let err = reject_html_special_chars("test&value", "field").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
        assert!(err.message.contains("U+0026"));
    }

    #[test]
    fn html_chars_quote_rejected() {
        let err = reject_html_special_chars("test\"value", "field").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
        assert!(err.message.contains("U+0022"));
    }

    #[test]
    fn html_chars_apostrophe_rejected() {
        let err = reject_html_special_chars("test'value", "field").unwrap_err();
        assert!(err.message.contains("HTML-special character"));
        assert!(err.message.contains("U+0027"));
    }

    #[test]
    fn clean_string_passes_html_check() {
        assert!(reject_html_special_chars("hello world 123-_.", "field").is_ok());
    }

    // -- Governance action string validation --

    /// A child creation input is checked through its `child_params`: a
    /// `c_child` payment adapter ref with an HTML-special character, which
    /// `c`'s encoder admits, is refused, as the same ref is in a migration's
    /// params, and a clean child passes.
    #[test]
    fn validate_proposal_input_strings_checks_child_params() {
        use scp_protocol::context::ChildParams;
        use scp_protocol::context::governance::ProposalInput;
        use scp_protocol::context::params::ContextParams;

        let clean = ChildParams::for_test_of(&ContextParams::for_test()).expect("clean child");
        assert!(
            validate_proposal_input_strings(&ProposalInput::create_child_context(clean)).is_ok()
        );

        let mut params = ContextParams::for_test();
        params.economic_policy = Some(scp_protocol::economy::types::EconomicPolicy {
            locked: false,
            cost_schedule: scp_protocol::economy::types::CostSchedule {
                currency: scp_protocol::economy::types::CurrencyCode::from_code("USD")
                    .expect("USD"),
                per_message: Some(scp_protocol::economy::types::Amount::new(1)),
                per_outlet_call: None,
                per_join: None,
                per_period: None,
                per_byte_stored: None,
            },
            payment_adapters: vec!["<b>".to_owned()],
            pricing_formula: None,
            payee: scp_did::DID::from(ContextParams::TEST_ADMIN),
        });
        let dirty = ChildParams::for_test_of(&params).expect("c admits the adapter ref");
        assert!(
            validate_proposal_input_strings(&ProposalInput::create_child_context(dirty)).is_err()
        );
    }

    #[test]
    fn governance_action_register_outlet_braces_in_name_rejected() {
        use scp_protocol::context::governance::GovernanceAction;
        use scp_protocol::context::outlets::{OutletRegistrationTerms, OutletSchema};

        let action = GovernanceAction::RegisterOutlet {
            registration: Box::new(OutletRegistrationTerms {
                outlet_id: "test-outlet".to_owned(),
                kind: scp_protocol::context::outlets::OutletKind::default(),
                reads_context: scp_protocol::context::outlets::ContextReadAreas::ALL,
                declared_capabilities: Vec::new(),
                name: "outlet-{inject}".to_owned(),
                description: "an outlet".to_owned(),
                schema: OutletSchema {
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: serde_json::json!({"type": "object"}),
                    aggregate_schema: None,
                },
                implementation_hash: [0u8; 32],
                test_vectors: vec![],
                operator_did: scp_did::DID("did:dht:z6MkTest".to_owned()),
                cost: None,
                message_catalog: Vec::new(),
                registered_at: 0,
            }),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(err.message.contains("format string risk"));
    }

    #[test]
    fn governance_action_register_outlet_html_in_description_rejected() {
        use scp_protocol::context::governance::GovernanceAction;
        use scp_protocol::context::outlets::{OutletRegistrationTerms, OutletSchema};

        let action = GovernanceAction::RegisterOutlet {
            registration: Box::new(OutletRegistrationTerms {
                outlet_id: "test-outlet".to_owned(),
                kind: scp_protocol::context::outlets::OutletKind::default(),
                reads_context: scp_protocol::context::outlets::ContextReadAreas::ALL,
                declared_capabilities: Vec::new(),
                name: "my-outlet".to_owned(),
                description: "a <script>alert(1)</script> outlet".to_owned(),
                schema: OutletSchema {
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: serde_json::json!({"type": "object"}),
                    aggregate_schema: None,
                },
                implementation_hash: [0u8; 32],
                test_vectors: vec![],
                operator_did: scp_did::DID("did:dht:z6MkTest".to_owned()),
                cost: None,
                message_catalog: Vec::new(),
                registered_at: 0,
            }),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn governance_action_add_member_valid_role_accepted() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::AddMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            role: "moderator".to_owned(),
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn governance_action_add_member_html_role_rejected() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::AddMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            role: "<admin>".to_owned(),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn governance_action_none_reason_accepted() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: None,
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn remove_member_empty_string_reason_accepted() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: Some(String::new()),
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn remove_member_whitespace_only_reason_rejected() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: Some("   ".to_owned()),
        };
        assert!(validate_governance_action_strings(&action).is_err());
    }

    #[test]
    fn modify_pseudonym_rotation_policy_rejects_invalid_policy_and_accepts_valid_or_none() {
        use scp_protocol::context::PseudonymRotationPolicy;
        use scp_protocol::context::governance::GovernanceAction;

        let action = |new_policy| GovernanceAction::ModifyPseudonymRotationPolicy { new_policy };
        for invalid in [
            PseudonymRotationPolicy {
                interval_secs: None,
                on_membership_change: false,
            },
            PseudonymRotationPolicy {
                interval_secs: Some(599),
                on_membership_change: true,
            },
        ] {
            let err = validate_governance_action_strings(&action(Some(invalid))).unwrap_err();
            assert!(
                err.to_string().contains("ModifyPseudonymRotationPolicy"),
                "{err}"
            );
        }
        let valid = PseudonymRotationPolicy {
            interval_secs: Some(600),
            on_membership_change: false,
        };
        assert!(validate_governance_action_strings(&action(Some(valid))).is_ok());
        assert!(validate_governance_action_strings(&action(None)).is_ok());
    }

    #[test]
    fn remove_member_tab_only_reason_rejected() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: Some("\t".to_owned()),
        };
        assert!(validate_governance_action_strings(&action).is_err());
    }

    #[test]
    fn close_context_empty_string_reason_accepted() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::CloseContext {
            reason: Some(String::new()),
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn rotate_content_keys_empty_string_reason_accepted() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::RotateContentKeys {
            reason: Some(String::new()),
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn governance_action_control_chars_in_reason_rejected() {
        use scp_protocol::context::governance::GovernanceAction;

        let action = GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: Some("bad\0actor".to_owned()),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(err.message.contains("control character"));
    }

    #[test]
    fn governance_action_propose_migration_validates_nested_params() {
        use scp_protocol::context::governance::GovernanceAction;
        use scp_protocol::context::params::ContextParams;
        use scp_protocol::context::roles::RoleDefinition;
        use std::collections::HashSet;

        let mut params = ContextParams::for_test();
        params.roles.push(RoleDefinition {
            name: "role<xss>".to_owned(),
            capabilities: HashSet::new(),
        });

        let action = GovernanceAction::ProposeContextMigration {
            new_context_params: Box::new(params),
            reason: "migration reason".to_owned(),
            grace_period_secs: 604_800,
            auto_invite: false,
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(err.message.contains("HTML-special character"));
    }

    #[test]
    fn governance_action_modify_ceiling_rejects_malformed_entry() {
        use scp_protocol::context::governance::GovernanceAction;
        use scp_protocol::context::roles::Capability;

        // A no-colon custom is a malformed ceiling entry (spec §5.3.1.1).
        let action = GovernanceAction::ModifyCeiling {
            new_ceiling: vec![
                Capability::MessagesRead,
                Capability::Custom("payments".to_owned()),
            ],
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(
            err.message.contains("malformed ceiling entry"),
            "expected a malformed-ceiling-entry rejection, got: {}",
            err.message
        );
    }

    #[test]
    fn governance_action_modify_ceiling_accepts_wellformed_entries() {
        use scp_protocol::context::governance::GovernanceAction;
        use scp_protocol::context::roles::Capability;

        let action = GovernanceAction::ModifyCeiling {
            new_ceiling: vec![
                Capability::MessagesRead,
                Capability::Custom("payments:approve".to_owned()),
                Capability::Custom("billing:*".to_owned()),
                Capability::OutletCallAll,
            ],
        };
        validate_governance_action_strings(&action)
            .expect("well-formed ceiling entries must pass the boundary validator");
    }

    // -- Fixed-length byte narrowing --

    #[test]
    fn expect_fixed_bytes_accepts_exact_length() {
        let bytes = [0_u8; 32];
        let arr: [u8; 32] = expect_fixed_bytes(&bytes, "testing_seed").unwrap();
        assert_eq!(arr, [0_u8; 32]);
    }

    #[test]
    fn expect_fixed_bytes_rejects_short_slice() {
        let bytes = [0_u8; 31];
        let err = expect_fixed_bytes::<32>(&bytes, "testing_seed").unwrap_err();
        assert_eq!(err, "testing_seed must be exactly 32 bytes, got 31");
    }

    #[test]
    fn expect_fixed_bytes_rejects_long_slice() {
        let bytes = [0_u8; 33];
        let err = expect_fixed_bytes::<32>(&bytes, "testing_seed").unwrap_err();
        assert_eq!(err, "testing_seed must be exactly 32 bytes, got 33");
    }

    #[test]
    fn expect_fixed_bytes_rejects_empty_slice() {
        let bytes: [u8; 0] = [];
        let err = expect_fixed_bytes::<32>(&bytes, "testing_seed").unwrap_err();
        assert_eq!(err, "testing_seed must be exactly 32 bytes, got 0");
    }

    #[test]
    fn expect_fixed_bytes_uses_provided_field_name() {
        let bytes = [0_u8; 10];
        let err = expect_fixed_bytes::<32>(&bytes, "session_key").unwrap_err();
        assert!(err.starts_with("session_key must be exactly 32 bytes"));
    }

    // -- Zeroize-wrapped narrowing --

    #[test]
    fn expect_fixed_bytes_zeroized_accepts_exact_length() {
        let bytes = [7_u8; 32];
        let wrapped: zeroize::Zeroizing<[u8; 32]> =
            expect_fixed_bytes_zeroized(&bytes, "sender_key").unwrap();
        // Deref through Zeroizing to compare array contents.
        assert_eq!(*wrapped, [7_u8; 32]);
    }

    #[test]
    fn expect_fixed_bytes_zeroized_rejects_wrong_length() {
        let bytes = [0_u8; 31];
        let err = expect_fixed_bytes_zeroized::<32>(&bytes, "sender_key").unwrap_err();
        assert_eq!(err, "sender_key must be exactly 32 bytes, got 31");
    }

    /// Confirms that `Zeroizing<[u8; N]>` carries the `ZeroizeOnDrop`
    /// marker trait — this is the whole point of the helper. If the
    /// zeroize crate ever drops this impl, the helper loses its
    /// security guarantee and the migration sites should be revisited.
    #[test]
    fn zeroizing_fixed_array_is_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<zeroize::Zeroizing<[u8; 32]>>();
        assert_zeroize_on_drop::<zeroize::Zeroizing<[u8; 64]>>();
    }
}
