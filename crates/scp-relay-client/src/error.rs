//! Protocol-specific error types for the SCP relay wire protocol (shared by the
//! native relay and the in-browser client).
//!
//! Defines `ProtocolErrorCode` constants covering client errors (4xxx) and
//! server errors (5xxx), plus the [`RelayProtocolError`] type for protocol
//! violations detected during serialization, deserialization, or validation.
//!
//! See ADR-004 in `.docs/adrs/phase-1.md` for the full error code specification.

/// Protocol error codes for the SCP relay wire protocol.
///
/// Client errors (4xxx) indicate the request is invalid and MUST NOT be
/// retried as-is. Server errors (5xxx) indicate a transient condition and
/// MAY be retried with exponential backoff or by switching relays.
///
/// Codes are extensible within their ranges. Unknown codes MUST be handled
/// by category (4xxx = do not retry, 5xxx = retry with backoff).
pub mod code {
    // -----------------------------------------------------------------------
    // Client errors (4xxx) -- do not retry same request
    // -----------------------------------------------------------------------

    /// The message could not be parsed (malformed `MessagePack`, missing `op`).
    pub const INVALID_MESSAGE: u16 = 4000;

    /// The `op` field contains an unrecognized operation.
    pub const UNKNOWN_OP: u16 = 4001;

    /// A required field is missing from the message.
    pub const MISSING_FIELD: u16 = 4002;

    /// A field value is invalid (wrong type, out of range, wrong length).
    pub const INVALID_FIELD: u16 = 4003;

    /// The blob exceeds the maximum allowed size (256 KB).
    pub const BLOB_TOO_LARGE: u16 = 4010;

    /// The `blob_ttl` exceeds the maximum allowed value (604800 seconds / 7 days).
    pub const TTL_TOO_LONG: u16 = 4011;

    /// The `limit` in a QUERY exceeds the maximum allowed value (1000).
    pub const LIMIT_EXCEEDED: u16 = 4012;

    /// The client is sending too many requests and has been rate-limited.
    pub const RATE_LIMITED: u16 = 4020;

    /// The client has too many active subscriptions on this connection.
    pub const TOO_MANY_SUBSCRIPTIONS: u16 = 4021;

    /// A node refused a public record at admission (ADR-004 error codes).
    ///
    /// Under `09-security-model.md` §9.10.12 that covers a record that fails a
    /// decoder rule or its identifier-to-routing-id binding, a key-event frame
    /// whose first event the node can place on no chain it holds, an
    /// inception that fails R2's binding, and a retained PUBLISH to a server
    /// that stores no public records. Any other R3 failure is
    /// `KEY_EVENT_ILLEGAL`.
    ///
    /// Do not retry as-is. A node's refusal is availability, never a trust
    /// input: the client re-verifies every record it reads.
    pub const DID_RECORD_REJECTED: u16 = 4040;

    /// A DELETE named a retained record, which no DELETE removes (ADR-004
    /// operation 5, `09-security-model.md` §9.10.12).
    pub const RETAINED_RECORD: u16 = 4041;

    /// A node refused a PUBLISH at its own identity's `KeyPackage` routing id
    /// whose blob is not a `KeyPackage` whose attestation verifies for that
    /// identity (`10-infrastructure-and-self-hosting.md` §10.7.1).
    pub const KEY_PACKAGE_REJECTED: u16 = 4042;

    /// A write the node refuses for want of its proof (ADR-004 operations 1
    /// and 5).
    ///
    /// That is a `DELETE` whose token matches no claim of a stored blob, a
    /// PUBLISH or `DELETE` whose `write_key` does not open the routing id's
    /// guard, or a write-key `DELETE` at a routing id that carries no guard.
    pub const DELETE_UNAUTHORIZED: u16 = 4043;

    /// A node refused a key-event frame that passed admission because an
    /// event in it fails R3.
    ///
    /// The failing step is one of `09-security-model.md` §9.7.4.2 R3's check
    /// order that neither the §9.10.12 decoder rules nor an inception's R2
    /// binding already rejected. The node stored no event of the frame.
    pub const KEY_EVENT_ILLEGAL: u16 = 4044;

    /// The node brokers no bridging (`10-infrastructure-and-self-hosting.md`
    /// §10.12.4): its broker role is `BridgeRole::Disabled`.
    pub const BRIDGE_NOT_SUPPORTED: u16 = 4030;

    /// A registration limit, or a session cap on a `BRIDGE_SESSION_OPEN`
    /// (§10.12.4 **Caps**).
    pub const BRIDGE_LIMIT_EXCEEDED: u16 = 4031;

    /// The target routing ID is registered with no connection at this bridge
    /// node.
    pub const BRIDGE_TARGET_NOT_FOUND: u16 = 4032;

    /// A `BRIDGE_DATA`, `BRIDGE_SESSION_CREDIT` or `BRIDGE_SESSION_CLOSE`
    /// named a session ID greater than every session ID opened on the
    /// connection it arrived on (§10.12.4 **Closing**).
    pub const BRIDGE_SESSION_UNKNOWN: u16 = 4033;

    /// Bridge registration authentication failed (SCP-247, §10.12.4).
    ///
    /// The `BRIDGE_REGISTER` message had a missing, invalid, or expired
    /// Ed25519 signature, or the signing DID does not map to the claimed
    /// `routing_id`. The client should fix its signature and retry.
    pub const BRIDGE_AUTH_FAILED: u16 = 4034;

    /// The `BRIDGE_SESSION_CLOSE` code of a session the bridge closed because
    /// a `BRIDGE_DATA` exceeded its sender's credit (§10.12.4
    /// **Backpressure**).
    pub const BRIDGE_FLOW_VIOLATION: u16 = 4035;

    /// A push registration or deregistration was rejected (ADR-004, §10.7.1).
    ///
    /// The registrant's identifier does not resolve, the signature does not
    /// verify (including a signature over another relay's canonical URL), the
    /// verifying key is not `Current` in the `#active` role, the message does
    /// not decode, or a registration's `routing_ids` list is empty.
    pub const PUSH_REGISTRATION_REJECTED: u16 = 4060;

    /// The relay has no push sender configured for the message's platform.
    pub const PUSH_PLATFORM_UNAVAILABLE: u16 = 4061;

    /// The push message's `timestamp` falls outside the relay's skew window
    /// (`09-security-model.md` §9.18.13) or is not newer than the last one the
    /// relay accepted for the registration key.
    pub const PUSH_REGISTRATION_STALE: u16 = 4062;

    /// The relay's push role is `Disabled`; it rejects every PUBLISH to its
    /// reserved push routing ID.
    pub const PUSH_NOT_SUPPORTED: u16 = 4063;

    /// The identity identifier already holds the per-relay cap of push
    /// registrations (§9.18.13) and the message names a registration key the
    /// relay does not hold.
    pub const PUSH_REGISTRATION_LIMIT: u16 = 4064;

    // -----------------------------------------------------------------------
    // Server errors (5xxx) -- retry with backoff or switch relay
    // -----------------------------------------------------------------------

    /// An unexpected internal error occurred on the relay.
    pub const INTERNAL_ERROR: u16 = 5000;

    /// The relay's storage is full and cannot accept new blobs.
    pub const STORAGE_FULL: u16 = 5001;

    /// The relay is shutting down. Clients should reconnect to another relay.
    pub const SHUTTING_DOWN: u16 = 5002;

    /// The relay has no verifier that can check a push signature against a
    /// key state, so it accepts no push message and changes no registration.
    pub const PUSH_VERIFIER_UNAVAILABLE: u16 = 5003;

    /// The push registrant's key-state resolution was inconclusive or did not
    /// finish in time; the relay changed no registration.
    pub const PUSH_KEY_STATE_UNAVAILABLE: u16 = 5004;

    /// Returns `true` if the error code indicates a client error (4xxx).
    ///
    /// Client errors mean the request is invalid and MUST NOT be retried as-is.
    #[must_use]
    pub const fn is_client_error(code: u16) -> bool {
        code >= 4000 && code < 5000
    }

    /// Returns `true` if the error code indicates a server error (5xxx).
    ///
    /// Server errors indicate a transient condition and MAY be retried with
    /// exponential backoff or by switching relays.
    #[must_use]
    pub const fn is_server_error(code: u16) -> bool {
        code >= 5000 && code < 6000
    }
}

/// Protocol-level errors for the SCP relay wire protocol.
///
/// These errors occur during message validation, serialization, or
/// deserialization -- before or after the message reaches the wire.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RelayProtocolError {
    /// A message failed serialization to `MessagePack`.
    #[error("serialization failed: {0}")]
    SerializationFailed(String),

    /// A message failed deserialization from `MessagePack`. The variant
    /// holds no decoder text: that text quotes the frame's own bytes (an
    /// unknown tag or field name), and a frame comes from a party the
    /// reader does not trust.
    #[error("deserialization failed: the bytes are not a well-formed message")]
    DeserializationFailed,

    /// A constraint validation failed on a client message.
    #[error("validation failed: {0}")]
    ValidationFailed(String),

    /// The message exceeds the maximum allowed size.
    #[error("message too large: {size} bytes (max {max})")]
    MessageTooLarge {
        /// Actual message size in bytes.
        size: usize,
        /// Maximum allowed size in bytes.
        max: usize,
    },

    /// A PUBLISH whose `retain` and `blob_ttl` keys name no lifetime
    /// (`09-security-model.md` §9.10.12).
    #[error("PUBLISH lifetime: {error}")]
    Lifetime {
        /// The PUBLISH's `ref`, when it fits `MAX_REF_ID_LEN`.
        ref_id: Option<String>,
        /// Which forbidden combination it carries.
        error: crate::protocol::LifetimeError,
    },

    /// A `DELETE` whose four proof fields name no
    /// [`DeleteProof`](crate::DeleteProof) (ADR-004 operation 5).
    #[error("DELETE proof: {error}")]
    DeleteProof {
        /// The DELETE's `ref`, when it fits `MAX_REF_ID_LEN`.
        ref_id: Option<String>,
        /// Why the fields name no proof.
        error: crate::protocol::DeleteProofError,
    },
}

impl RelayProtocolError {
    /// The ADR-004 code a relay answers this error with: the lifetime's own
    /// code for [`Lifetime`](Self::Lifetime), `4000` `INVALID_MESSAGE` for a
    /// frame that does not decode or exceeds the size cap, and `4003`
    /// `INVALID_FIELD` for a decoded message that fails a constraint.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::Lifetime { error, .. } => error.code(),
            Self::DeleteProof { error, .. } => error.code(),
            Self::ValidationFailed(_) => code::INVALID_FIELD,
            Self::SerializationFailed(_)
            | Self::DeserializationFailed
            | Self::MessageTooLarge { .. } => code::INVALID_MESSAGE,
        }
    }

    /// The `ref` a reply to this error echoes, when the error carries one.
    #[must_use]
    pub fn ref_id(&self) -> Option<String> {
        match self {
            Self::Lifetime { ref_id, .. } | Self::DeleteProof { ref_id, .. } => ref_id.clone(),
            Self::SerializationFailed(_)
            | Self::DeserializationFailed
            | Self::ValidationFailed(_)
            | Self::MessageTooLarge { .. } => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::code;

    #[test]
    fn client_error_codes_are_in_4xxx_range() {
        let client_codes = [
            code::INVALID_MESSAGE,
            code::UNKNOWN_OP,
            code::MISSING_FIELD,
            code::INVALID_FIELD,
            code::BLOB_TOO_LARGE,
            code::TTL_TOO_LONG,
            code::LIMIT_EXCEEDED,
            code::RATE_LIMITED,
            code::TOO_MANY_SUBSCRIPTIONS,
            code::BRIDGE_NOT_SUPPORTED,
            code::BRIDGE_LIMIT_EXCEEDED,
            code::BRIDGE_TARGET_NOT_FOUND,
            code::BRIDGE_AUTH_FAILED,
            code::BRIDGE_SESSION_UNKNOWN,
            code::BRIDGE_FLOW_VIOLATION,
            code::PUSH_REGISTRATION_REJECTED,
            code::PUSH_PLATFORM_UNAVAILABLE,
            code::PUSH_REGISTRATION_STALE,
            code::PUSH_NOT_SUPPORTED,
            code::PUSH_REGISTRATION_LIMIT,
            code::DELETE_UNAUTHORIZED,
        ];

        for c in client_codes {
            assert!(
                code::is_client_error(c),
                "code {c} should be a client error"
            );
            assert!(
                !code::is_server_error(c),
                "code {c} should not be a server error"
            );
        }
    }

    #[test]
    fn server_error_codes_are_in_5xxx_range() {
        let server_codes = [
            code::INTERNAL_ERROR,
            code::STORAGE_FULL,
            code::SHUTTING_DOWN,
            code::PUSH_VERIFIER_UNAVAILABLE,
            code::PUSH_KEY_STATE_UNAVAILABLE,
        ];

        for c in server_codes {
            assert!(
                code::is_server_error(c),
                "code {c} should be a server error"
            );
            assert!(
                !code::is_client_error(c),
                "code {c} should not be a client error"
            );
        }
    }

    #[test]
    fn is_client_error_boundaries() {
        assert!(!code::is_client_error(3999));
        assert!(code::is_client_error(4000));
        assert!(code::is_client_error(4999));
        assert!(!code::is_client_error(5000));
    }

    #[test]
    fn is_server_error_boundaries() {
        assert!(!code::is_server_error(4999));
        assert!(code::is_server_error(5000));
        assert!(code::is_server_error(5999));
        assert!(!code::is_server_error(6000));
    }

    #[test]
    fn error_code_constants_match_specification() {
        assert_eq!(code::INVALID_MESSAGE, 4000);
        assert_eq!(code::UNKNOWN_OP, 4001);
        assert_eq!(code::MISSING_FIELD, 4002);
        assert_eq!(code::INVALID_FIELD, 4003);
        assert_eq!(code::BLOB_TOO_LARGE, 4010);
        assert_eq!(code::TTL_TOO_LONG, 4011);
        assert_eq!(code::LIMIT_EXCEEDED, 4012);
        assert_eq!(code::RATE_LIMITED, 4020);
        assert_eq!(code::TOO_MANY_SUBSCRIPTIONS, 4021);
        assert_eq!(code::DID_RECORD_REJECTED, 4040);
        assert_eq!(code::RETAINED_RECORD, 4041);
        assert_eq!(code::KEY_PACKAGE_REJECTED, 4042);
        assert_eq!(code::KEY_EVENT_ILLEGAL, 4044);
        assert_eq!(code::BRIDGE_NOT_SUPPORTED, 4030);
        assert_eq!(code::BRIDGE_LIMIT_EXCEEDED, 4031);
        assert_eq!(code::BRIDGE_TARGET_NOT_FOUND, 4032);
        assert_eq!(code::BRIDGE_SESSION_UNKNOWN, 4033);
        assert_eq!(code::BRIDGE_AUTH_FAILED, 4034);
        assert_eq!(code::BRIDGE_FLOW_VIOLATION, 4035);
        assert_eq!(code::INTERNAL_ERROR, 5000);
        assert_eq!(code::STORAGE_FULL, 5001);
        assert_eq!(code::SHUTTING_DOWN, 5002);
        assert_eq!(code::PUSH_REGISTRATION_REJECTED, 4060);
        assert_eq!(code::PUSH_PLATFORM_UNAVAILABLE, 4061);
        assert_eq!(code::PUSH_REGISTRATION_STALE, 4062);
        assert_eq!(code::PUSH_NOT_SUPPORTED, 4063);
        assert_eq!(code::PUSH_REGISTRATION_LIMIT, 4064);
        assert_eq!(code::PUSH_VERIFIER_UNAVAILABLE, 5003);
        assert_eq!(code::PUSH_KEY_STATE_UNAVAILABLE, 5004);
    }

    #[test]
    fn native_protocol_error_display() {
        use super::RelayProtocolError;

        let err = RelayProtocolError::SerializationFailed("bad data".to_string());
        assert_eq!(err.to_string(), "serialization failed: bad data");

        let err = RelayProtocolError::DeserializationFailed;
        assert_eq!(
            err.to_string(),
            "deserialization failed: the bytes are not a well-formed message"
        );

        let err = RelayProtocolError::ValidationFailed("blob too large".to_string());
        assert_eq!(err.to_string(), "validation failed: blob too large");
    }
}
