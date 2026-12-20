//! A host assignment: an operator's `#active`-signed statement of the host
//! key and host wrapping key one context runs under.
//!
//! Source: `05-contexts.md` §5.16.5 "Host assignment":
//!
//! ```text
//! assignment_digest = SHA-256("SCP-CONTEXT-HOST-ASSIGN-V1:" ‖ genesis_hash (32) ‖ operator (32) ‖ BE64(assign_seq)
//!                             ‖ host_key (33) ‖ host_wrap_key (33) ‖ key_state_head (32))
//! assignment        = operator ‖ BE64(assign_seq) ‖ host_key ‖ host_wrap_key ‖ key_state_head ‖ signature (64)
//! ```

use scp_crypto::p256::{P256Error, P256PublicKey, SIGNATURE_LEN};
use scp_did::Identifier;
use sha2::{Digest, Sha256};

use crate::bytes::Reader;
use crate::crypto::anchored_key::AnchoredKeyError;

/// The domain separator of `assignment_digest`.
pub const HOST_ASSIGN_TAG: &[u8; 27] = b"SCP-CONTEXT-HOST-ASSIGN-V1:";

/// The length of an `assignment`: `operator`, `BE64(assign_seq)`,
/// `host_key`, `host_wrap_key`, `key_state_head` and `signature`.
pub const HOST_ASSIGNMENT_LEN: usize = 202;

const _: () = assert!(32 + 8 + 33 + 33 + 32 + SIGNATURE_LEN == HOST_ASSIGNMENT_LEN);

/// A host assignment as its bytes carry it. Its fields are public because
/// every value of them is a well-formed assignment; whether one counts is
/// what a reader's check decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostAssignment {
    /// The operator whose `#active` key signs the assignment.
    pub operator: Identifier,
    /// The operator's sequence for its assignments in this context.
    pub assign_seq: u64,
    /// The host key, a SEC1 compressed P-256 point.
    pub host_key: [u8; 33],
    /// The host wrapping key listed beside `host_key`, a SEC1 compressed
    /// P-256 point.
    pub host_wrap_key: [u8; 33],
    /// The preimage digest of the operator's key-event log event whose
    /// `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The signature over `assignment_digest`.
    pub signature: [u8; SIGNATURE_LEN],
}

/// The key field of an assignment that does not decode as a P-256 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssignmentKeyField {
    /// `host_key`.
    HostKey,
    /// `host_wrap_key`.
    HostWrapKey,
}

/// Why an assignment is void for a reader (`05-contexts.md` §5.16.5 "Host
/// assignment").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoidCause {
    /// `key_state_head` is not an event on the reader's adopted key-event
    /// log.
    HeadNotOnChain,
    /// The event at sequence `at`, after `key_state_head`, lists the signing
    /// `#active` key in a condition other than `Current`.
    ActiveKeyDropped {
        /// The event's sequence.
        at: u64,
    },
    /// The `RootRecovery` at sequence `at` follows `key_state_head`.
    RootRecovered {
        /// The recovery's sequence.
        at: u64,
    },
}

/// Why bytes are not an assignment, or why an assignment does not count for
/// a reader.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HostAssignmentError {
    /// The bytes are not 202 long.
    #[error("an assignment is 202 bytes, not {0}")]
    Length(usize),
    /// A key field does not decode as a P-256 point.
    #[error("{0:?} is not a P-256 point")]
    NotAPoint(AssignmentKeyField),
    /// The operator's key could not be read from the key state handed in.
    #[error("operator key: {0}")]
    Key(#[from] AnchoredKeyError),
    /// The signature does not verify under the operator's `#active` key.
    #[error("assignment signature: {0}")]
    Signature(#[from] P256Error),
    /// The operator's key state at `key_state_head` lists `host_key` in a
    /// `Host` entry whose host wrapping key is not `host_wrap_key`.
    #[error("the operator's host entry lists another host wrapping key")]
    HostPairNotListed,
    /// The assignment is void for this reader.
    #[error("the assignment is void: {0:?}")]
    Void(VoidCause),
}

impl HostAssignment {
    /// The assignment's 202 bytes.
    #[must_use]
    pub const fn encode(&self) -> [u8; HOST_ASSIGNMENT_LEN] {
        let mut out = [0u8; HOST_ASSIGNMENT_LEN];
        let (operator, rest) = out.split_at_mut(32);
        operator.copy_from_slice(self.operator.as_bytes());
        let (assign_seq, rest) = rest.split_at_mut(8);
        assign_seq.copy_from_slice(&self.assign_seq.to_be_bytes());
        let (host_key, rest) = rest.split_at_mut(33);
        host_key.copy_from_slice(&self.host_key);
        let (host_wrap_key, rest) = rest.split_at_mut(33);
        host_wrap_key.copy_from_slice(&self.host_wrap_key);
        let (key_state_head, signature) = rest.split_at_mut(32);
        key_state_head.copy_from_slice(&self.key_state_head);
        signature.copy_from_slice(&self.signature);
        out
    }

    /// Reads an assignment from exactly 202 bytes whose two keys decode as
    /// P-256 points.
    ///
    /// # Errors
    ///
    /// [`HostAssignmentError::Length`] for any other length, and
    /// [`HostAssignmentError::NotAPoint`] naming the first key field that
    /// is no point.
    pub fn decode(bytes: &[u8]) -> Result<Self, HostAssignmentError> {
        let exact: &[u8; HOST_ASSIGNMENT_LEN] = bytes
            .try_into()
            .map_err(|_| HostAssignmentError::Length(bytes.len()))?;
        let mut reader = Reader::new(exact);
        let length = || HostAssignmentError::Length(bytes.len());
        let assignment = Self {
            operator: Identifier::from_bytes(reader.array().ok_or_else(length)?),
            assign_seq: reader.be64().ok_or_else(length)?,
            host_key: reader.array().ok_or_else(length)?,
            host_wrap_key: reader.array().ok_or_else(length)?,
            key_state_head: reader.array().ok_or_else(length)?,
            signature: reader.array().ok_or_else(length)?,
        };
        P256PublicKey::from_sec1(&assignment.host_key)
            .map_err(|_| HostAssignmentError::NotAPoint(AssignmentKeyField::HostKey))?;
        P256PublicKey::from_sec1(&assignment.host_wrap_key)
            .map_err(|_| HostAssignmentError::NotAPoint(AssignmentKeyField::HostWrapKey))?;
        Ok(assignment)
    }

    /// `assignment_digest` for the context `genesis_hash`, which the
    /// operator's `#active` key signs.
    #[must_use]
    pub fn assignment_digest(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HOST_ASSIGN_TAG);
        hasher.update(genesis_hash);
        hasher.update(self.operator.as_bytes());
        hasher.update(self.assign_seq.to_be_bytes());
        hasher.update(self.host_key);
        hasher.update(self.host_wrap_key);
        hasher.update(self.key_state_head);
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests;
