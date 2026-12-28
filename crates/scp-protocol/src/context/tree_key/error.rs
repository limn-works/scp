//! The errors of the tree-key arm and of the leaf map (`09-security-model.md`
//! §9.7.1). No variant carries key bytes or signature bytes.

/// Why the tree-key arm rejected an in-group signature (§9.7.1, "How a
/// verifier resolves a `signing_key_id` fragment: four arms", "Tree-key
/// arm"; "The leaf map").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TreeKeyError {
    /// The leaf map holds no entry for the leaf in the epoch whose secrets
    /// decrypted the carrying message.
    #[error("no leaf map entry for leaf {leaf_index} in epoch {epoch}")]
    NoEntry {
        /// The epoch the lookup read.
        epoch: u64,
        /// The MLS sender's leaf index.
        leaf_index: u32,
    },
    /// A later Commit made the leaf stale or contested and closed its entry
    /// in this earlier epoch.
    #[error("leaf {leaf_index} is closed in epoch {epoch}")]
    Closed {
        /// The epoch the lookup read.
        epoch: u64,
        /// The MLS sender's leaf index.
        leaf_index: u32,
    },
    /// The leaf is stale in the epoch.
    #[error("leaf {leaf_index} is stale in epoch {epoch}")]
    Stale {
        /// The epoch the lookup read.
        epoch: u64,
        /// The MLS sender's leaf index.
        leaf_index: u32,
    },
    /// The leaf is contested in the epoch, which is at or after the Commit
    /// that recorded the contest.
    #[error("leaf {leaf_index} is contested in epoch {epoch}")]
    Contested {
        /// The epoch the lookup read.
        epoch: u64,
        /// The MLS sender's leaf index.
        leaf_index: u32,
    },
    /// The signer the payload names is not the identifier the leaf's
    /// `0xFF03` attestation binds, or is not an identifier's canonical text
    /// form.
    #[error("the payload's signer is not the identifier the sender leaf binds")]
    SignerMismatch,
    /// A governance record's `leaf_key_hash` is not SHA-256 of the sender
    /// leaf's `signature_key` (`05-contexts.md` §5.9.1 check 2).
    #[error("the record's leaf_key_hash does not name the sender leaf's signature_key")]
    LeafKeyHashMismatch,
    /// The sender leaf's `signature_key` is not a composite public key
    /// (`09-security-model.md` §9.5).
    #[error("the sender leaf's signature_key is not a composite public key")]
    LeafKeyInvalid,
    /// A governance proposal's or vote's signature does not verify under the
    /// sender leaf's `signature_key` over the record's whole §9.5.1 preimage
    /// and the context string `SCP-LEAF-SIGNATURE-V1` (§9.5).
    #[error("the record's signature does not verify under the sender leaf's signature_key")]
    LeafSignatureInvalid,
    /// A member's leaf a Commit carries names a composite signature under
    /// its `#active` key, which this verifier cannot check yet: the leaf map
    /// records the P-256 `active_key`.
    // Stub — see PQ-014.
    #[error("a member leaf's composite #active signature is not verified yet")]
    ActiveSignaturePending,
    /// The payload's `signing_key_id` is not `#active`.
    #[error("signing_key_id is not #active")]
    NotActive,
    /// The entry's `active_key` is not a valid SEC1 P-256 point.
    #[error("the leaf's attested active_key is not a valid P-256 point")]
    ActiveKeyInvalid,
    /// The signature does not verify under the leaf's `active_key` over the
    /// recomputed digest.
    #[error("the signature does not verify under the leaf's active_key")]
    SignatureInvalid,
    /// An inner envelope's `epoch` field is not the MLS epoch whose secrets
    /// decrypted it (§9.8.1, inner check 1).
    #[error("the envelope names epoch {envelope_epoch}, decrypted under epoch {epoch}")]
    EpochMismatch {
        /// The envelope's `epoch` field.
        envelope_epoch: u64,
        /// The epoch whose secrets decrypted the carrying message.
        epoch: u64,
    },
    /// The payload's §9.5.1 preimage cannot be built: a field exceeds the
    /// 4-byte length prefix, or an inner envelope's provenance does not
    /// serialize.
    #[error("the payload's signed preimage cannot be encoded")]
    PreimageUnencodable,
    /// An inner envelope's carried `context_id` is not the receiver's
    /// context, which its signature covers.
    #[error("the envelope's context_id is not the receiver's context")]
    ContextMismatch,
    /// An inner envelope's carried `provenance_hash` is not the hash of its
    /// provenance, which its signature covers (§9.8.1, "verify
    /// `provenance_hash`").
    #[error("the envelope's provenance_hash is not the hash of its provenance")]
    ProvenanceHashMismatch,
    /// An inner envelope's major version is not this implementation's
    /// (`13-versioning-and-protocol-evolution.md` §13.5).
    #[error("the envelope's version {version:#06x} has another major version")]
    VersionIncompatible {
        /// The envelope's `version` field.
        version: u16,
    },
}

/// Why bytes are not one epoch's encoded [`LeafMap`](super::LeafMap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafMapDecodeError {
    /// The bytes end before the count or before the entries it announces.
    #[error("leaf map bytes are truncated")]
    Truncated,
    /// Bytes follow the last entry.
    #[error("leaf map bytes carry {0} trailing bytes")]
    TrailingBytes(usize),
    /// An entry's `leaf_index` is not above the previous entry's.
    #[error("leaf map index {0} is not above the previous index")]
    IndexOrder(u32),
    /// An entry's status byte is not 0, 1 or 2.
    #[error("leaf map status byte {0} is not 0, 1 or 2")]
    Status(u8),
    /// An entry's `closed` byte is not 0 or 1.
    #[error("leaf map closed byte {0} is not 0 or 1")]
    ClosedFlag(u8),
}

/// A map for this epoch is already held: a map is written once, by the
/// merge that starts its epoch or by the installer (§9.7.1, "Writing it").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a leaf map for epoch {0} is already written")]
pub struct EpochAlreadyMapped(pub u64);
