//! Merkle tree operations for the event log.
//!
//! Implements the append-only Merkle tree following the Certificate
//! Transparency (RFC 6962) structure with domain separation prefixes per
//! Section 2.1. Leaf nodes are `SHA-256(0x00 || serialized_event)`. Interior
//! nodes are `SHA-256(0x01 || left_child || right_child)`. The domain
//! separation prevents second preimage attacks where a crafted payload could
//! make a leaf hash collide with an interior node hash.
//!
//! # Operations
//!
//! - [`append`] -- Append a verified event to the log.
//! - [`root`] -- Return the current Merkle root hash (O(1)).
//! - [`event_count`] -- Return the number of events in the log.
//!
//! See ADR-011 in `.docs/adrs/phase-2.md`.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{Event, EventLog, EventLogError, EventType, LeafForm};
use scp_crypto::verify_ed25519_signature;
use scp_did::extract_public_key_from_did;

/// The genesis sentinel hash used as `prev_hash` for the first event.
///
/// This is `[0u8; 32]` -- all zeros.
pub const GENESIS_PREV_HASH: [u8; 32] = [0u8; 32];

// ---------------------------------------------------------------------------
// Public operations
// ---------------------------------------------------------------------------

/// Appends an event to the event log.
///
/// 1. Verifies `event.sequence` matches the expected next sequence.
/// 2. Verifies `event.prev_hash` matches the hash of the last leaf
///    (or the genesis sentinel for the first event).
/// 3. Verifies the event signature against `event.actor_did`.
/// 4. Serializes the event and computes `leaf_hash = SHA-256(0x00 || serialize(event))`
///    (RFC 6962 Section 2.1 leaf domain separation).
/// 5. Appends the leaf hash and incrementally updates affected interior
///    nodes — O(log n) per append.
/// 6. Returns the leaf index (position in the log).
///
/// # Errors
///
/// Returns [`EventLogError::SequenceMismatch`] if the sequence is wrong.
/// Returns [`EventLogError::PrevHashMismatch`] if the hash chain is broken.
/// Returns [`EventLogError::InvalidSignature`] if the signature is invalid.
/// Returns [`EventLogError::SerializationFailed`] if serialization fails.
///
/// See ADR-011 acceptance criterion 2.
pub fn append(log: &mut EventLog, event: &Event) -> Result<u64, EventLogError> {
    require_retired_form(log)?;
    let expected_sequence = event_count(log);

    // 1. Verify sequence.
    if event.sequence != expected_sequence {
        return Err(EventLogError::SequenceMismatch {
            expected: expected_sequence,
            actual: event.sequence,
        });
    }

    // 2. Verify prev_hash.
    let expected_prev_hash = if log.leaves.is_empty() {
        GENESIS_PREV_HASH
    } else {
        // The prev_hash should match the last leaf hash.
        log.leaves[log.leaves.len() - 1]
    };

    if !bool::from(event.prev_hash.ct_eq(&expected_prev_hash)) {
        return Err(EventLogError::PrevHashMismatch {
            sequence: event.sequence,
        });
    }

    // 3. Verify signature.
    verify_event_signature(event)?;

    // 4. Serialize and hash with 0x00 leaf domain prefix (RFC 6962 §2.1).
    let leaf_hash = leaf_hash(event)?;

    // 5. Append leaf and incrementally update tree — O(log n).
    let leaf_index = log.leaves.len() as u64;
    log.leaves.push(leaf_hash);
    incremental_update(log);

    // 6. Store the full event payload for retrieval (#303, #330).
    log.push_event(event.clone());

    Ok(leaf_index)
}

/// Appends an event to the event log **without** Ed25519 signature verification.
///
/// # Why this exists
///
/// The MCP FFI bridge (`crates/scp-ffi/src/mcp.rs`) calls
/// `ContextProvider::invoke_outlet` synchronously from within the tokio runtime.
/// The `KeyCustody` signing trait is async, and calling `block_on` from inside
/// the tokio runtime panics ("Cannot block the current thread from within a
/// runtime"). Because signing key material cannot be accessed synchronously,
/// events emitted from this path carry an empty signature (`Vec::new()`).
///
/// # What it still guarantees
///
/// - **Sequence ordering**: the event's `sequence` must match the expected next
///   index, preventing out-of-order insertion.
/// - **Hash chain integrity**: `prev_hash` must match the last leaf hash (or
///   the genesis sentinel for the first event), preserving append-only ordering.
/// - **Merkle commitment**: the event is serialized and hashed with the same
///   RFC 6962 `0x00` leaf domain prefix mechanism used by [`append`], but the
///   empty signature means leaf hashes will differ from equivalent signed
///   events. The event is committed to the Merkle tree.
///
/// # Security limitation
///
/// **Events appended through this function are NOT cryptographically signed.**
/// The `signature` field is empty. This means:
///
/// - A compromised in-process attacker with write access to the `EventLog`
///   could inject fabricated events (e.g., fake `OutletInvokedEvent` entries)
///   that pass sequence and hash-chain validation but carry no proof of origin.
/// - External verifiers cannot distinguish between legitimate unsigned events
///   and injected ones — both have empty signatures.
/// - The threat is limited to in-process attackers because the `EventLog` is
///   not network-accessible and the calling code controls the event content.
///
/// # Threat model
///
/// Only **trusted in-process callers** should use this function. The caller
/// must control the event content and the `EventLog` reference. Current
/// legitimate callers:
///
/// - `FfiBridgeProvider::invoke_outlet` in `crates/scp-ffi/src/mcp.rs`
///   (emits `OutletInvokedEvent` per ADR-010 criterion 3)
/// - Test code
///
/// # Migration plan
///
/// When async FFI is available (SCP-214 wires `KeyCustodyProvider` into all
/// bridges), this function should be replaced by calls to [`append`] with
/// properly signed events. The migration path:
///
/// 1. Make `ContextProvider::invoke_outlet` async (or use a signing channel).
/// 2. Obtain the actor's `KeyCustody` handle in the FFI bridge.
/// 3. Sign the event via `KeyCustody::sign()` before appending.
/// 4. Replace all `append_unsigned_event` call sites with [`append`].
/// 5. Remove this function and its tests.
///
/// See `.docs/lessons/unsigned-event-mcp-bridge.md` for the full writeup.
///
/// # Errors
///
/// Returns [`EventLogError::SequenceMismatch`] if the sequence is wrong.
/// Returns [`EventLogError::PrevHashMismatch`] if the hash chain is broken.
/// Returns [`EventLogError::SerializationFailed`] if serialization fails.
pub fn append_unsigned_event(log: &mut EventLog, event: &Event) -> Result<u64, EventLogError> {
    require_retired_form(log)?;
    let expected_sequence = event_count(log);

    // 1. Verify sequence.
    if event.sequence != expected_sequence {
        return Err(EventLogError::SequenceMismatch {
            expected: expected_sequence,
            actual: event.sequence,
        });
    }

    // 2. Verify prev_hash.
    let expected_prev_hash = if log.leaves.is_empty() {
        GENESIS_PREV_HASH
    } else {
        log.leaves[log.leaves.len() - 1]
    };

    if !bool::from(event.prev_hash.ct_eq(&expected_prev_hash)) {
        return Err(EventLogError::PrevHashMismatch {
            sequence: event.sequence,
        });
    }

    // 3. Serialize and hash with 0x00 leaf domain prefix (RFC 6962 §2.1).
    let leaf_hash = leaf_hash(event)?;

    // 4. Append leaf and incrementally update tree — O(log n).
    let leaf_index = log.leaves.len() as u64;
    log.leaves.push(leaf_hash);
    incremental_update(log);

    // 5. Store the full event payload for retrieval (#303, #330).
    log.push_event(event.clone());

    Ok(leaf_index)
}

/// Refuses a crate-root [`Event`] append to a log that holds another form.
// Stub — see SCP-336
const fn require_retired_form(log: &EventLog) -> Result<(), EventLogError> {
    match log.leaf_form() {
        LeafForm::Retired => Ok(()),
        LeafForm::Current => Err(EventLogError::LeafFormMismatch {
            offered: LeafForm::Retired,
            log: LeafForm::Current,
        }),
    }
}

/// Appends a [`crate::leaf::Event`] to a log of the [`LeafForm::Current`]
/// form.
///
/// It checks the leaf's `sequence` and `prev_hash` against the log as
/// [`append`] does. A context leaf's and a member's leaf are accepted by derivation or
/// signature before they reach the log (`09-security-model.md` §9.5.2), so
/// this append checks the chain only.
///
/// # Errors
///
/// Returns [`EventLogError::LeafFormMismatch`] if the log holds the retired
/// form, [`EventLogError::SequenceMismatch`] if the sequence is wrong, and
/// [`EventLogError::PrevHashMismatch`] if the hash chain is broken.
pub fn append_leaf(log: &mut EventLog, leaf: &crate::leaf::Event) -> Result<u64, EventLogError> {
    if log.leaf_form() != LeafForm::Current {
        return Err(EventLogError::LeafFormMismatch {
            offered: LeafForm::Current,
            log: log.leaf_form(),
        });
    }
    let expected_sequence = event_count(log);
    if leaf.sequence() != expected_sequence {
        return Err(EventLogError::SequenceMismatch {
            expected: expected_sequence,
            actual: leaf.sequence(),
        });
    }
    let expected_prev_hash = log.leaves.last().copied().unwrap_or(GENESIS_PREV_HASH);
    if !bool::from(leaf.prev_hash().ct_eq(&expected_prev_hash)) {
        return Err(EventLogError::PrevHashMismatch {
            sequence: leaf.sequence(),
        });
    }
    let leaf_index = log.leaves.len() as u64;
    log.leaves.push(leaf.leaf_hash());
    incremental_update(log);
    Ok(leaf_index)
}

/// Returns the current Merkle root hash.
///
/// - If the log is empty, returns `SHA-256("")` per spec §25.8 Vector 15.
/// - If the log has one leaf, the root is that leaf hash.
/// - Otherwise, the root is the single element at the top interior layer.
///
/// This is O(1) -- the root is always maintained during appends.
///
/// See ADR-011 acceptance criterion 6.
#[must_use]
pub fn root(log: &EventLog) -> [u8; 32] {
    if log.leaves.is_empty() {
        return empty_tree_root();
    }

    if log.tree.is_empty() {
        // Single leaf -- the leaf hash is the root.
        return log.leaves[0];
    }

    // The root is the single element at the top layer.
    let top_layer = &log.tree[log.tree.len() - 1];
    if top_layer.len() == 1 {
        return top_layer[0];
    }

    // If the top layer has more than one element, we need to go higher.
    // This shouldn't happen with a correctly maintained tree, but handle
    // gracefully by returning the hash of the top layer.
    // In practice, `recompute_tree` always produces a single root.
    top_layer[0]
}

/// Returns the number of events in the log.
///
/// See ADR-011 acceptance criterion 7.
#[must_use]
pub const fn event_count(log: &EventLog) -> u64 {
    log.leaves.len() as u64
}

/// Recomputes the interior tree for an `EventLog` from its current leaves.
///
/// This is a `pub(crate)` entry point for use by `EventLog::rebuild_tree()`
/// after a `push_leaf_raw()` call. It performs the same full-tree recompute
/// as the internal `recompute_tree()` helper.
pub(crate) fn recompute_raw(log: &mut EventLog) {
    recompute_tree(log);
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Returns `SHA-256("")` -- the Merkle root for an empty event log.
///
/// Per spec §25.8 Vector 15, the empty tree root is the hash of the empty
/// string, NOT `[0u8; 32]`. This distinguishes "empty log" from the genesis
/// `prev_hash` sentinel (`GENESIS_PREV_HASH = [0u8; 32]`).
#[must_use]
pub(crate) fn empty_tree_root() -> [u8; 32] {
    let hash = Sha256::digest(b"");
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

/// Serializes the full event (including signature) for Merkle leaf hashing.
///
/// The leaf hash is a commitment to the complete, signed event. This is
/// distinct from [`compute_event_canonical_hash`], which excludes the
/// signature field to produce the message that gets signed.
fn serialize_event_for_hashing(event: &Event) -> Result<Vec<u8>, EventLogError> {
    // We serialize the full event including signature for the leaf hash.
    // The leaf hash is a commitment to the complete event (including its
    // signature), which is the standard approach in event logs.
    rmp_serde::to_vec(event).map_err(|e| EventLogError::SerializationFailed(e.to_string()))
}

/// Computes the RFC 6962 leaf hash for an event: `SHA-256(0x00 ‖ rmp_serde(event))`.
///
/// This is the canonical Merkle leaf preimage used by both [`append`] and
/// [`append_unsigned_event`]. It is exposed so consumers that hold an
/// [`Event`] (e.g. FFI bridge event-log surfaces) can reproduce the exact leaf
/// hash a verifier would compute, without re-deriving the domain-separation
/// scheme. The `0x00` prefix provides RFC 6962 §2.1 domain separation from
/// interior nodes (which use `0x01`).
///
/// # Errors
///
/// Returns [`EventLogError::SerializationFailed`] if event serialization fails.
pub fn leaf_hash(event: &Event) -> Result<[u8; 32], EventLogError> {
    let serialized = serialize_event_for_hashing(event)?;
    Ok(rfc6962_leaf_hash(&serialized))
}

/// The RFC 6962 §2.1 leaf hash of a leaf's bytes: `SHA-256(0x00 ‖ bytes)`
/// (`09-security-model.md` §9.5). Every leaf form hashes through this one
/// function.
pub(crate) fn rfc6962_leaf_hash(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Verifies the Ed25519 signature of an event against the actor's DID.
///
/// The signature covers a canonical hash of all event fields except the
/// signature itself.
/// Verifies the Ed25519 signature on an event (M16).
///
/// Extracts the signer's public key from `event.actor_did`, recomputes the
/// canonical event hash, and verifies the signature. This function is used
/// both during `append` (for new events) and during sync reconciliation
/// (for events received from remote peers).
///
/// # Errors
///
/// Returns [`EventLogError::InvalidSignature`] if the signature is invalid
/// or the public key cannot be extracted from the DID.
pub fn verify_event_signature(event: &Event) -> Result<(), EventLogError> {
    let public_key_bytes = extract_public_key_from_did(&event.actor_did).map_err(|reason| {
        EventLogError::InvalidSignature {
            sequence: event.sequence,
            reason,
        }
    })?;
    let canonical_hash = compute_event_canonical_hash(event);
    verify_ed25519_signature(&public_key_bytes, &canonical_hash, &event.signature).map_err(
        |reason| EventLogError::InvalidSignature {
            sequence: event.sequence,
            reason,
        },
    )
}

/// Verifies signatures on a batch of events during sync reconciliation (M16).
///
/// Iterates through the provided events and verifies each event's Ed25519
/// signature. Returns the index and error of the first failing event, or
/// `Ok(())` if all events pass.
///
/// This is the entry point for M16 (event verification during reconciliation).
/// Callers in the sync module should call this on received events before
/// applying them to local state.
///
/// # Errors
///
/// Returns [`EventLogError::InvalidSignature`] for the first event that
/// fails signature verification.
pub fn verify_event_batch(events: &[Event]) -> Result<(), EventLogError> {
    for event in events {
        verify_event_signature(event)?;
    }
    Ok(())
}

/// Computes the canonical hash of an event for signature purposes.
///
/// This is the content that must be signed by the actor's Ed25519 key.
/// The hash covers all event fields except the signature itself.
///
/// ```text
/// SHA-256("SCP-EVENT-V1:" || event_type_tag || len(actor_did) || actor_did
///         || timestamp_BE || sequence_BE || len(payload) || payload
///         || prev_hash)
/// ```
///
/// Variable-length fields (`actor_did`, `payload.data`) are prefixed with
/// their length as a 4-byte big-endian u32 to prevent field-boundary
/// ambiguity. The `SCP-EVENT-V1:` domain separator prevents cross-protocol
/// hash confusion.
///
/// Used by [`append`] for signature verification and by FFI bridge layers
/// that need to sign events before appending.
#[must_use]
pub fn compute_event_canonical_hash(event: &Event) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"SCP-EVENT-V1:");

    // Length-prefix closure for variable-length fields.
    #[allow(clippy::cast_possible_truncation)]
    let length_prefix = |hasher: &mut Sha256, bytes: &[u8]| {
        hasher.update((bytes.len() as u32).to_be_bytes());
        hasher.update(bytes);
    };

    // Event type as a tag byte (fixed-width u16).
    hasher.update(event_type_tag(&event.event_type).to_be_bytes());
    length_prefix(&mut hasher, event.actor_did.as_bytes());
    hasher.update(event.timestamp.to_be_bytes());
    hasher.update(event.sequence.to_be_bytes());
    length_prefix(&mut hasher, &event.payload.data);
    hasher.update(event.prev_hash); // 32B fixed

    hasher.finalize().to_vec()
}

/// Returns a stable numeric tag for each event type variant.
///
/// Used in canonical hash computation. The tag values are protocol constants
/// and must never change.
#[must_use]
pub const fn event_type_tag(event_type: &EventType) -> u16 {
    match event_type {
        EventType::ContextCreated => 0,
        EventType::ContextClosing => 1,
        EventType::ContextClosed => 2,
        EventType::ContextExpired => 3,
        EventType::MemberJoined => 4,
        EventType::MemberLeft => 5,
        EventType::RoleAssigned => 6,
        EventType::TokenRevoked => 7,
        EventType::MessageSent => 8,
        EventType::OutletRegistered => 9,
        EventType::OutletUpdated => 10,
        EventType::OutletInvoked => 11,
        EventType::OutletVerified => 12,
        EventType::OutletInterfaceEstablished => 13,
        EventType::GovernanceAction => 14,
        EventType::ConsistencyCheckpoint => 15,
        // 16 retired: AbsenceProofRequested, withdrawn with the rate limit it
        // recorded (ADR-011 amendment 2026-12-27).
        EventType::MemberBlocked => 17,
        EventType::KeyEpochAdvance => 18,
        EventType::MediaSessionStarted => 19,
        EventType::MediaSessionEnded => 20,
        EventType::PaymentReceived => 21,
        EventType::EconomicPolicyChanged => 22,
        EventType::EconomicPolicyApplied => 33,
        EventType::SpendingUcanGranted => 23,
        EventType::SpendingUcanRevoked => 24,
        // Governance event types (ADR-031 §8)
        EventType::GovernanceProposalCreated => 25,
        EventType::GovernanceVoteCast => 26,
        EventType::GovernanceVoteWithdrawn => 27,
        EventType::GovernanceProposalResolved => 28,
        // 29 and 30 retired: the governance conflict-detected and
        // conflict-resolved events, withdrawn with the governance freeze
        // (ADR-066, Consequences).
        EventType::GovernanceDeadlockRecovery => 31,
        EventType::GovernanceActionExecuted => 32,
        // Provenance event types (issue #586)
        EventType::ProvenanceAttached => 34,
        EventType::ProvenanceReceived => 35,
        // Typed-event unification variants (ADR-011 Amendment). Tags 36..=75
        // are assigned in ADR declaration order, with tag 59 retired (see the
        // PseudonymAnnounced removal note below). Tags 76..=77 (below) are the
        // ADR-011 Amendment §6 cross-context-saga carve-out. Tags 0-35 above are
        // protocol constants and MUST NOT change.
        EventType::AdminTransferred => 36,
        EventType::CeilingModified => 37,
        EventType::GovernanceProposalRecorded => 38,
        EventType::ThresholdModified => 39,
        EventType::SignerAdded => 40,
        EventType::SignerRemoved => 41,
        EventType::ChildContextCreated => 42,
        EventType::ContextPromoted => 43,
        EventType::ContentKeysRotated => 44,
        EventType::MemberReset => 45,
        EventType::MemberSuspended => 46,
        EventType::MemberSuspendedAll => 47,
        EventType::MemberUnblocked => 48,
        EventType::AccessRestored => 49,
        EventType::GovernanceReconfigured => 50,
        // 51 retired: GovernanceFreezeExpired, withdrawn with the governance
        // freeze (ADR-066, Consequences).
        EventType::HardRateLimitModified => 52,
        EventType::EconomicPolicyLocked => 53,
        EventType::ContextMigrationStarted => 54,
        EventType::OutletRemoved => 55,
        EventType::PruningPolicyModified => 56,
        EventType::CommitBroadcasted => 57,
        EventType::CommitBroadcastPending => 58,
        // 59 retired: PseudonymAnnounced removed — a §9.10.4 routing-bootstrap
        // ContextEvent signal, not a durable Merkle event (ADR-011 Amendment).
        // The tag value is intentionally left as a gap so every other variant's
        // canonical tag (and the §25 KAT preimages) stays byte-stable.
        EventType::ContextTombstoned => 60,
        EventType::ContextMigrationCancelled => 61,
        EventType::TtlExtended => 62,
        EventType::TtlExtensionRejected => 63,
        EventType::AccessRevoked => 64,
        EventType::SpendApproved => 65,
        EventType::PaymentCaptureFailed => 66,
        EventType::ConsequenceTriggered => 67,
        EventType::ConsequenceEnforced => 68,
        EventType::ConsequenceEnforcementFailed => 69,
        EventType::ConsequenceEscalatedToSuspendAll => 70,
        EventType::CommitBroadcastSucceeded => 71,
        EventType::CommitBroadcastFailed => 72,
        EventType::RecoveryEpochAdvanced => 73,
        EventType::AppBound => 74,
        EventType::AppUnbound => 75,
        // Cross-context outlet-call saga (ADR-011 Amendment §6 carve-out). Tags
        // 76..=77 are the next free values after the current max (75); tag 59
        // stays retired. These are convergent commit-ordered durable leaves.
        EventType::CrossContextOutletInvoked => 76,
        EventType::CrossContextDivergenceMarker => 77,
        // ADR-031 amendment of 2026-10-12 (spec 09 §9.10.4.1): the next free
        // tag after 77.
        EventType::PseudonymRotationPolicyModified => 78,
        // ADR-066 decisions 24 and 40 (spec 25 Vector 32 rows 79 and 80).
        EventType::Checkpoint => 79,
        EventType::KeyPositionRecorded => 80,
    }
}

/// Incrementally updates the interior tree after a single leaf append.
///
/// Only recomputes the nodes along the path from the new leaf to the root
/// — O(log n) per append instead of rebuilding the entire tree O(n).
///
/// RFC 6962 structure: odd nodes are promoted (not duplicated).
///
/// Incremental path-only recompute (M1 performance fix) rather than a full
/// O(n) tree rebuild on every append.
fn incremental_update(log: &mut EventLog) {
    let n = log.leaves.len();

    if n <= 1 {
        log.tree.clear();
        return;
    }

    // For the very first pair (n == 2), bootstrap the tree.
    if n == 2 {
        log.tree.clear();
        log.tree
            .push(vec![hash_pair(&log.leaves[0], &log.leaves[1])]);
        return;
    }

    // Index of the new leaf in the leaf layer.
    let mut idx = n - 1;

    // Layer 0: pairs from the leaf layer.
    let layer_0_parent_count = n.div_ceil(2);

    // Ensure tree layer 0 exists and has enough capacity.
    if log.tree.is_empty() {
        log.tree.push(Vec::new());
    }
    let layer_0 = &mut log.tree[0];
    layer_0.resize(layer_0_parent_count, [0u8; 32]);

    // Recompute the affected parent at idx/2.
    let parent_idx = idx / 2;
    let left_child = parent_idx * 2;
    if left_child + 1 < n {
        layer_0[parent_idx] = hash_pair(&log.leaves[left_child], &log.leaves[left_child + 1]);
    } else {
        // Odd node: promoted per RFC 6962.
        layer_0[parent_idx] = log.leaves[left_child];
    }

    idx = parent_idx;

    // Walk up the remaining layers, recomputing only the affected node.
    let mut level = 0;
    loop {
        let current_layer_len = log.tree[level].len();
        if current_layer_len <= 1 {
            // This layer is the root; trim any layers above it.
            log.tree.truncate(level + 1);
            break;
        }

        let next_layer_len = current_layer_len.div_ceil(2);
        let next_level = level + 1;

        // Ensure the next layer exists and has the right size.
        if next_level >= log.tree.len() {
            log.tree.push(vec![[0u8; 32]; next_layer_len]);
        } else {
            log.tree[next_level].resize(next_layer_len, [0u8; 32]);
        }

        let parent_idx = idx / 2;
        let left_child = parent_idx * 2;

        // Compute the parent from its two children in tree[level].
        if left_child + 1 < current_layer_len {
            let hash = hash_pair(
                &log.tree[level][left_child],
                &log.tree[level][left_child + 1],
            );
            log.tree[next_level][parent_idx] = hash;
        } else {
            // Odd node: promoted.
            log.tree[next_level][parent_idx] = log.tree[level][left_child];
        }

        idx = parent_idx;
        level = next_level;
    }
}

/// Recomputes the entire interior tree from the leaf layer.
///
/// Used by `recompute_raw` for bulk reconstruction (e.g.,
/// `TruncatedEventLog::push_leaf_raw`). Single-leaf appends use
/// [`incremental_update`] instead for O(log n) performance.
///
/// RFC 6962 structure: if a layer has an odd number of nodes, the last node
/// is promoted directly to the next level (not hashed with itself).
fn recompute_tree(log: &mut EventLog) {
    log.tree.clear();

    if log.leaves.len() <= 1 {
        // 0 or 1 leaves: no interior nodes needed.
        return;
    }

    let mut current_layer: &[[u8; 32]] = &log.leaves;
    let mut owned_layer: Vec<[u8; 32]>;

    loop {
        let parent_count = current_layer.len().div_ceil(2);
        let mut parents = Vec::with_capacity(parent_count);

        let mut i = 0;
        while i < current_layer.len() {
            if i + 1 < current_layer.len() {
                // Hash pair: SHA-256(0x01 || left || right)
                parents.push(hash_pair(&current_layer[i], &current_layer[i + 1]));
            } else {
                // Odd node: promote directly to the next level per RFC 6962.
                parents.push(current_layer[i]);
            }
            i += 2;
        }

        log.tree.push(parents.clone());

        if parents.len() == 1 {
            // We've reached the root.
            break;
        }

        owned_layer = parents;
        current_layer = &owned_layer;
    }
}

/// Computes `SHA-256(0x01 || left || right)` for an interior node.
///
/// This is the RFC 6962 Section 2.1 interior node hash function. The `0x01`
/// prefix provides domain separation from leaf hashes (which use `0x00`),
/// preventing second preimage attacks.
pub(crate) fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::EventPayload;
    use crate::test_helpers::{did_from_pubkey, leaf_hash_from_event, sign_event, test_keypair};

    // -----------------------------------------------------------------------
    // append updates tree and root correctly
    // -----------------------------------------------------------------------

    #[test]
    fn append_updates_tree_and_root_correctly() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        // Append first event.
        let event0 = sign_event(
            EventType::ContextCreated,
            &did,
            1_000_000,
            0,
            b"genesis".to_vec(),
            GENESIS_PREV_HASH,
            &signing_key,
        );

        let idx0 = append(&mut log, &event0).unwrap();
        assert_eq!(idx0, 0);
        assert_eq!(event_count(&log), 1);

        // Root of a single-leaf tree is the leaf hash itself.
        let leaf0_hash = leaf_hash_from_event(&event0);
        assert_eq!(root(&log), leaf0_hash);

        // Append second event.
        let event1 = sign_event(
            EventType::MemberJoined,
            &did,
            1_000_001,
            1,
            b"alice joined".to_vec(),
            leaf0_hash,
            &signing_key,
        );

        let idx1 = append(&mut log, &event1).unwrap();
        assert_eq!(idx1, 1);
        assert_eq!(event_count(&log), 2);

        // Root should be SHA-256(0x01 || leaf0 || leaf1).
        let leaf1_hash = leaf_hash_from_event(&event1);
        let expected_root = hash_pair(&leaf0_hash, &leaf1_hash);
        assert_eq!(root(&log), expected_root);
    }

    // -----------------------------------------------------------------------
    // append rejects event with wrong prev_hash
    // -----------------------------------------------------------------------

    #[test]
    fn append_rejects_wrong_prev_hash() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        // First event with correct genesis prev_hash.
        let event0 = sign_event(
            EventType::ContextCreated,
            &did,
            1_000_000,
            0,
            b"genesis".to_vec(),
            GENESIS_PREV_HASH,
            &signing_key,
        );
        append(&mut log, &event0).unwrap();

        // Second event with wrong prev_hash.
        let wrong_prev_hash = [0xFF; 32];
        let event1 = sign_event(
            EventType::MemberJoined,
            &did,
            1_000_001,
            1,
            b"bad".to_vec(),
            wrong_prev_hash,
            &signing_key,
        );

        let result = append(&mut log, &event1);
        assert!(result.is_err());
        match result {
            Err(EventLogError::PrevHashMismatch { sequence }) => {
                assert_eq!(sequence, 1);
            }
            other => panic!("expected PrevHashMismatch, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // append rejects event with invalid signature
    // -----------------------------------------------------------------------

    #[test]
    fn append_rejects_invalid_signature() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        // Create event with a tampered signature.
        let mut event0 = sign_event(
            EventType::ContextCreated,
            &did,
            1_000_000,
            0,
            b"genesis".to_vec(),
            GENESIS_PREV_HASH,
            &signing_key,
        );

        // Tamper with the signature.
        event0.signature = vec![0xFF; 64];

        let result = append(&mut log, &event0);
        assert!(result.is_err());
        match result {
            Err(EventLogError::InvalidSignature { sequence, .. }) => {
                assert_eq!(sequence, 0);
            }
            other => panic!("expected InvalidSignature, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // append rejects event signed by wrong key
    // -----------------------------------------------------------------------

    #[test]
    fn append_rejects_wrong_signer() {
        let (verifying_key, _signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);

        // Sign with a different key.
        let (_other_verifying, other_signing) = test_keypair();

        let mut log = EventLog::new("ctx-test".to_owned());
        let event0 = sign_event(
            EventType::ContextCreated,
            &did, // DID points to first keypair
            1_000_000,
            0,
            b"genesis".to_vec(),
            GENESIS_PREV_HASH,
            &other_signing, // But signed with different key
        );

        let result = append(&mut log, &event0);
        assert!(result.is_err());
        match result {
            Err(EventLogError::InvalidSignature { sequence, .. }) => {
                assert_eq!(sequence, 0);
            }
            other => panic!("expected InvalidSignature, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // root is O(1) and consistent after multiple appends
    // -----------------------------------------------------------------------

    #[test]
    fn root_consistent_after_multiple_appends() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        // Empty log root is SHA-256(""), not [0u8; 32] (spec §25.8 Vector 15).
        assert_eq!(root(&log), empty_tree_root());

        let mut prev_hash = GENESIS_PREV_HASH;
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::new();

        // Append 10 events and verify root is consistent.
        for i in 0..10u64 {
            let event = sign_event(
                EventType::MessageSent,
                &did,
                1_000_000 + i,
                i,
                format!("message {i}").into_bytes(),
                prev_hash,
                &signing_key,
            );

            append(&mut log, &event).unwrap();

            let leaf_hash = leaf_hash_from_event(&event);
            leaf_hashes.push(leaf_hash);
            prev_hash = leaf_hash;

            // Root should always be accessible.
            let current_root = root(&log);
            assert_ne!(current_root, [0u8; 32]);

            // Root should match manual computation.
            let expected = compute_root_manually(&leaf_hashes);
            assert_eq!(current_root, expected, "root mismatch at event {i}");
        }
    }

    // -----------------------------------------------------------------------
    // event_count returns correct count
    // -----------------------------------------------------------------------

    #[test]
    fn event_count_returns_correct_count() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        assert_eq!(event_count(&log), 0);

        let mut prev_hash = GENESIS_PREV_HASH;
        for i in 0..5u64 {
            let event = sign_event(
                EventType::MessageSent,
                &did,
                1_000_000 + i,
                i,
                format!("msg {i}").into_bytes(),
                prev_hash,
                &signing_key,
            );

            append(&mut log, &event).unwrap();
            assert_eq!(event_count(&log), i + 1);

            let leaf_hash = leaf_hash_from_event(&event);
            prev_hash = leaf_hash;
        }
    }

    // -----------------------------------------------------------------------
    // append rejects wrong sequence
    // -----------------------------------------------------------------------

    #[test]
    fn append_rejects_wrong_sequence() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        // Event with sequence 5 when we expect 0.
        let event = sign_event(
            EventType::ContextCreated,
            &did,
            1_000_000,
            5, // Wrong sequence
            b"genesis".to_vec(),
            GENESIS_PREV_HASH,
            &signing_key,
        );

        let result = append(&mut log, &event);
        assert!(result.is_err());
        match result {
            Err(EventLogError::SequenceMismatch { expected, actual }) => {
                assert_eq!(expected, 0);
                assert_eq!(actual, 5);
            }
            other => panic!("expected SequenceMismatch, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // all 21 event types are valid
    // -----------------------------------------------------------------------

    #[test]
    fn all_event_types_append_successfully() {
        let (verifying_key, signing_key) = test_keypair();
        let did = did_from_pubkey(&verifying_key);
        let mut log = EventLog::new("ctx-test".to_owned());

        let event_types = [
            EventType::ContextCreated,
            EventType::ContextClosing,
            EventType::ContextClosed,
            EventType::ContextExpired,
            EventType::MemberJoined,
            EventType::MemberLeft,
            EventType::RoleAssigned,
            EventType::TokenRevoked,
            EventType::MessageSent,
            EventType::OutletRegistered,
            EventType::OutletUpdated,
            EventType::OutletInvoked,
            EventType::OutletVerified,
            EventType::OutletInterfaceEstablished,
            EventType::GovernanceAction,
            EventType::ConsistencyCheckpoint,
            EventType::MemberBlocked,
            EventType::KeyEpochAdvance,
            EventType::MediaSessionStarted,
            EventType::MediaSessionEnded,
            EventType::PaymentReceived,
            EventType::EconomicPolicyChanged,
            EventType::EconomicPolicyApplied,
            EventType::SpendingUcanGranted,
            EventType::SpendingUcanRevoked,
        ];

        let mut prev_hash = GENESIS_PREV_HASH;
        for (i, event_type) in event_types.iter().enumerate() {
            let event = sign_event(
                *event_type,
                &did,
                1_000_000 + i as u64,
                i as u64,
                format!("event {i}").into_bytes(),
                prev_hash,
                &signing_key,
            );

            let idx = append(&mut log, &event).unwrap();
            assert_eq!(idx, i as u64);

            let leaf_hash = leaf_hash_from_event(&event);
            prev_hash = leaf_hash;
        }

        assert_eq!(event_count(&log), event_types.len() as u64);
    }

    // -----------------------------------------------------------------------
    // did:dht format support
    // -----------------------------------------------------------------------

    #[test]
    fn append_supports_did_dht_format() {
        let (verifying_key, signing_key) = test_keypair();

        // Encode as did:dht:z<z-base-32(pubkey)>.
        let z32 = zbase32::encode(verifying_key.as_bytes());
        let did = format!("did:dht:z{z32}");

        let mut log = EventLog::new("ctx-test".to_owned());
        let event = sign_event(
            EventType::ContextCreated,
            &did,
            1_000_000,
            0,
            b"genesis".to_vec(),
            GENESIS_PREV_HASH,
            &signing_key,
        );

        let idx = append(&mut log, &event).unwrap();
        assert_eq!(idx, 0);
    }

    // -----------------------------------------------------------------------
    // Helper: manually compute Merkle root from leaf hashes
    // -----------------------------------------------------------------------

    fn compute_root_manually(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            return empty_tree_root();
        }
        if leaves.len() == 1 {
            return leaves[0];
        }

        let mut current: Vec<[u8; 32]> = leaves.to_vec();
        while current.len() > 1 {
            let mut next = Vec::new();
            let mut i = 0;
            while i < current.len() {
                if i + 1 < current.len() {
                    next.push(hash_pair(&current[i], &current[i + 1]));
                } else {
                    // Odd node: promote directly per RFC 6962.
                    next.push(current[i]);
                }
                i += 2;
            }
            current = next;
        }
        current[0]
    }

    // -----------------------------------------------------------------------
    // length prefix prevents field boundary ambiguity
    // -----------------------------------------------------------------------

    #[test]
    fn length_prefix_prevents_field_boundary_ambiguity() {
        // Two events that differ only by shifting bytes between actor_did
        // and payload. Without length prefixes these would hash identically.
        let event_a = Event {
            event_type: EventType::MessageSent,
            actor_did: "did:key:AB".into(),
            timestamp: 1000,
            sequence: 0,
            payload: EventPayload {
                data: b"CD".to_vec(),
            },
            prev_hash: [0u8; 32],
            signature: Vec::new(),
        };

        let event_b = Event {
            event_type: EventType::MessageSent,
            actor_did: "did:key:ABC".into(),
            timestamp: 1000,
            sequence: 0,
            payload: EventPayload {
                data: b"D".to_vec(),
            },
            prev_hash: [0u8; 32],
            signature: Vec::new(),
        };

        let hash_a = compute_event_canonical_hash(&event_a);
        let hash_b = compute_event_canonical_hash(&event_b);

        assert_ne!(
            hash_a, hash_b,
            "shifting bytes between actor_did and payload must produce different hashes"
        );
    }

    // -----------------------------------------------------------------------
    // append_unsigned_event: happy path
    // -----------------------------------------------------------------------

    #[test]
    fn append_unsigned_event_records_leaf_and_updates_root() {
        let mut log = EventLog::new("ctx-unsigned-test".to_owned());

        let event = Event {
            event_type: EventType::OutletInvoked,
            actor_did: "did:dht:z6MkTest".into(),
            timestamp: 1_000_000,
            sequence: 0,
            payload: EventPayload {
                data: b"outlet invoked payload".to_vec(),
            },
            prev_hash: GENESIS_PREV_HASH,
            signature: Vec::new(), // No signature required.
        };

        let idx = append_unsigned_event(&mut log, &event).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(event_count(&log), 1);
        assert_ne!(
            root(&log),
            [0u8; 32],
            "root should be non-zero after append"
        );

        // Verify leaf hash uses the RFC 6962 domain prefix.
        let serialized = rmp_serde::to_vec(&event).unwrap();
        let mut hasher = Sha256::new();
        hasher.update([0x00]);
        hasher.update(&serialized);
        let expected_leaf: [u8; 32] = hasher.finalize().into();
        assert_eq!(log.leaves()[0], expected_leaf);
    }

    // -----------------------------------------------------------------------
    // append_unsigned_event: sequential appends
    // -----------------------------------------------------------------------

    #[test]
    fn append_unsigned_event_sequential_appends() {
        let mut log = EventLog::new("ctx-unsigned-seq".to_owned());

        let event0 = Event {
            event_type: EventType::OutletInvoked,
            actor_did: "did:dht:z6MkTest".into(),
            timestamp: 1_000_000,
            sequence: 0,
            payload: EventPayload {
                data: b"first".to_vec(),
            },
            prev_hash: GENESIS_PREV_HASH,
            signature: Vec::new(),
        };

        let idx0 = append_unsigned_event(&mut log, &event0).unwrap();
        assert_eq!(idx0, 0);

        // Second event with correct prev_hash.
        let event1 = Event {
            event_type: EventType::OutletInvoked,
            actor_did: "did:dht:z6MkTest".into(),
            timestamp: 1_000_001,
            sequence: 1,
            payload: EventPayload {
                data: b"second".to_vec(),
            },
            prev_hash: log.leaves()[0],
            signature: Vec::new(),
        };

        let idx1 = append_unsigned_event(&mut log, &event1).unwrap();
        assert_eq!(idx1, 1);
        assert_eq!(event_count(&log), 2);
    }

    // -----------------------------------------------------------------------
    // append_unsigned_event: rejects wrong sequence
    // -----------------------------------------------------------------------

    #[test]
    fn append_unsigned_event_rejects_wrong_sequence() {
        let mut log = EventLog::new("ctx-unsigned-seq-err".to_owned());

        let event = Event {
            event_type: EventType::OutletInvoked,
            actor_did: "did:dht:z6MkTest".into(),
            timestamp: 1_000_000,
            sequence: 5, // Wrong: should be 0.
            payload: EventPayload {
                data: b"bad".to_vec(),
            },
            prev_hash: GENESIS_PREV_HASH,
            signature: Vec::new(),
        };

        let result = append_unsigned_event(&mut log, &event);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::SequenceMismatch {
                expected: 0,
                actual: 5
            }
        ));
    }

    // -----------------------------------------------------------------------
    // append_unsigned_event: rejects wrong prev_hash
    // -----------------------------------------------------------------------

    #[test]
    fn append_unsigned_event_rejects_wrong_prev_hash() {
        let mut log = EventLog::new("ctx-unsigned-prev-err".to_owned());

        let event = Event {
            event_type: EventType::OutletInvoked,
            actor_did: "did:dht:z6MkTest".into(),
            timestamp: 1_000_000,
            sequence: 0,
            payload: EventPayload {
                data: b"bad".to_vec(),
            },
            prev_hash: [0xFF; 32], // Wrong: should be GENESIS_PREV_HASH.
            signature: Vec::new(),
        };

        let result = append_unsigned_event(&mut log, &event);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::PrevHashMismatch { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // empty tree root matches spec §25.8 Vector 15: SHA-256("")
    // -----------------------------------------------------------------------

    #[test]
    fn empty_tree_root_is_sha256_of_empty_string() {
        let log = EventLog::new("ctx-empty-root".to_owned());
        let r = root(&log);

        // Spec §25.8 Vector 15: SHA-256("") =
        // e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let expected =
            hex::decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .unwrap();

        assert_eq!(
            r.as_slice(),
            expected.as_slice(),
            "empty Merkle root must be SHA-256(\"\"), not [0u8; 32]"
        );

        // Must differ from GENESIS_PREV_HASH (which stays [0u8; 32]).
        assert_ne!(
            r, GENESIS_PREV_HASH,
            "empty root and genesis prev_hash must be distinct values"
        );
    }

    // -----------------------------------------------------------------------
    // Provenance event type tags (issue #586)
    // -----------------------------------------------------------------------

    #[test]
    fn provenance_event_type_tags_are_correct() {
        assert_eq!(event_type_tag(&EventType::ProvenanceAttached), 34);
        assert_eq!(event_type_tag(&EventType::ProvenanceReceived), 35);
    }

    // -----------------------------------------------------------------------
    // Closed-taxonomy tag invariants (ADR-011 typed-event unification):
    //   - tags 0-35 are protocol constants and MUST NOT change;
    //   - the 39 unification variants occupy tags 36..=75 with tag 59 retired
    //     (PseudonymAnnounced removed — a routing-bootstrap ContextEvent signal);
    //   - the 2 ADR-011 Amendment §6 cross-context-saga variants occupy 76..=77;
    //   - `PseudonymRotationPolicyModified` (ADR-031 amendment) occupies 78;
    //   - `Checkpoint` and `KeyPositionRecorded` (ADR-066) occupy 79 and 80;
    //   - tag 16 is retired (`AbsenceProofRequested`, ADR-011 amendment
    //     2026-12-27);
    //   - tags 29, 30 and 51 are retired (the governance conflict-detected,
    //     conflict-resolved and freeze-expired events, ADR-066 Consequences);
    //   - all 76 tags are distinct.
    // -----------------------------------------------------------------------

    /// The complete `EventType` taxonomy in ADR declaration order, used to
    /// cross-check against `event_type_tag`.
    const ALL_EVENT_TYPES: [EventType; 76] = [
        EventType::ContextCreated,
        EventType::ContextClosing,
        EventType::ContextClosed,
        EventType::ContextExpired,
        EventType::MemberJoined,
        EventType::MemberLeft,
        EventType::RoleAssigned,
        EventType::TokenRevoked,
        EventType::MessageSent,
        EventType::OutletRegistered,
        EventType::OutletUpdated,
        EventType::OutletInvoked,
        EventType::OutletVerified,
        EventType::OutletInterfaceEstablished,
        EventType::GovernanceAction,
        EventType::ConsistencyCheckpoint,
        EventType::MemberBlocked,
        EventType::KeyEpochAdvance,
        EventType::MediaSessionStarted,
        EventType::MediaSessionEnded,
        EventType::PaymentReceived,
        EventType::EconomicPolicyChanged,
        EventType::EconomicPolicyApplied,
        EventType::SpendingUcanGranted,
        EventType::SpendingUcanRevoked,
        EventType::GovernanceProposalCreated,
        EventType::GovernanceVoteCast,
        EventType::GovernanceVoteWithdrawn,
        EventType::GovernanceProposalResolved,
        EventType::GovernanceDeadlockRecovery,
        EventType::GovernanceActionExecuted,
        EventType::ProvenanceAttached,
        EventType::ProvenanceReceived,
        EventType::AdminTransferred,
        EventType::CeilingModified,
        EventType::GovernanceProposalRecorded,
        EventType::ThresholdModified,
        EventType::SignerAdded,
        EventType::SignerRemoved,
        EventType::ChildContextCreated,
        EventType::ContextPromoted,
        EventType::ContentKeysRotated,
        EventType::MemberReset,
        EventType::MemberSuspended,
        EventType::MemberSuspendedAll,
        EventType::MemberUnblocked,
        EventType::AccessRestored,
        EventType::GovernanceReconfigured,
        EventType::HardRateLimitModified,
        EventType::EconomicPolicyLocked,
        EventType::ContextMigrationStarted,
        EventType::OutletRemoved,
        EventType::PruningPolicyModified,
        EventType::CommitBroadcasted,
        EventType::CommitBroadcastPending,
        EventType::ContextTombstoned,
        EventType::ContextMigrationCancelled,
        EventType::TtlExtended,
        EventType::TtlExtensionRejected,
        EventType::AccessRevoked,
        EventType::SpendApproved,
        EventType::PaymentCaptureFailed,
        EventType::ConsequenceTriggered,
        EventType::ConsequenceEnforced,
        EventType::ConsequenceEnforcementFailed,
        EventType::ConsequenceEscalatedToSuspendAll,
        EventType::CommitBroadcastSucceeded,
        EventType::CommitBroadcastFailed,
        EventType::RecoveryEpochAdvanced,
        EventType::AppBound,
        EventType::AppUnbound,
        EventType::CrossContextOutletInvoked,
        EventType::CrossContextDivergenceMarker,
        EventType::PseudonymRotationPolicyModified,
        EventType::Checkpoint,
        EventType::KeyPositionRecorded,
    ];

    #[test]
    fn all_event_type_tags_are_distinct() {
        let mut tags: Vec<u16> = ALL_EVENT_TYPES.iter().map(event_type_tag).collect();
        assert_eq!(tags.len(), 76, "taxonomy must enumerate all 76 variants");
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(
            tags.len(),
            76,
            "all 76 EventType tags must be distinct (no two variants share a tag)"
        );
        // Tags 16 (AbsenceProofRequested removed), 29, 30 and 51 (the
        // governance conflict-detected, conflict-resolved and freeze-expired
        // events removed) and 59 (PseudonymAnnounced removed) are retired; the
        // tag space is therefore 0..=80 minus {16, 29, 30, 51, 59}. These are
        // the only gaps.
        assert!(
            !tags.contains(&59),
            "tag 59 is retired and must not be reused (PseudonymAnnounced removal)"
        );
        assert!(
            !tags.contains(&16),
            "tag 16 is retired and must not be reused (AbsenceProofRequested removal)"
        );
        assert!(
            !tags.contains(&29) && !tags.contains(&30) && !tags.contains(&51),
            "tags 29, 30 and 51 are retired and must not be reused (governance freeze events removal)"
        );
    }

    #[test]
    fn protocol_constant_tags_0_through_35_are_unchanged() {
        // These tags are wire-protocol constants. Changing any of them breaks
        // canonical hash compatibility with already-signed leaves. The
        // out-of-order assignments (EconomicPolicyApplied=33) are deliberate
        // historical gap fills and are pinned here.
        assert_eq!(event_type_tag(&EventType::ContextCreated), 0);
        assert_eq!(event_type_tag(&EventType::ContextClosing), 1);
        assert_eq!(event_type_tag(&EventType::ContextClosed), 2);
        assert_eq!(event_type_tag(&EventType::ContextExpired), 3);
        assert_eq!(event_type_tag(&EventType::MemberJoined), 4);
        assert_eq!(event_type_tag(&EventType::MemberLeft), 5);
        assert_eq!(event_type_tag(&EventType::RoleAssigned), 6);
        assert_eq!(event_type_tag(&EventType::TokenRevoked), 7);
        assert_eq!(event_type_tag(&EventType::MessageSent), 8);
        assert_eq!(event_type_tag(&EventType::OutletRegistered), 9);
        assert_eq!(event_type_tag(&EventType::OutletUpdated), 10);
        assert_eq!(event_type_tag(&EventType::OutletInvoked), 11);
        assert_eq!(event_type_tag(&EventType::OutletVerified), 12);
        assert_eq!(event_type_tag(&EventType::OutletInterfaceEstablished), 13);
        assert_eq!(event_type_tag(&EventType::GovernanceAction), 14);
        assert_eq!(event_type_tag(&EventType::ConsistencyCheckpoint), 15);
        assert_eq!(event_type_tag(&EventType::MemberBlocked), 17);
        assert_eq!(event_type_tag(&EventType::KeyEpochAdvance), 18);
        assert_eq!(event_type_tag(&EventType::MediaSessionStarted), 19);
        assert_eq!(event_type_tag(&EventType::MediaSessionEnded), 20);
        assert_eq!(event_type_tag(&EventType::PaymentReceived), 21);
        assert_eq!(event_type_tag(&EventType::EconomicPolicyChanged), 22);
        assert_eq!(event_type_tag(&EventType::SpendingUcanGranted), 23);
        assert_eq!(event_type_tag(&EventType::SpendingUcanRevoked), 24);
        assert_eq!(event_type_tag(&EventType::GovernanceProposalCreated), 25);
        assert_eq!(event_type_tag(&EventType::GovernanceVoteCast), 26);
        assert_eq!(event_type_tag(&EventType::GovernanceVoteWithdrawn), 27);
        assert_eq!(event_type_tag(&EventType::GovernanceProposalResolved), 28);
        assert_eq!(event_type_tag(&EventType::GovernanceDeadlockRecovery), 31);
        assert_eq!(event_type_tag(&EventType::GovernanceActionExecuted), 32);
        assert_eq!(event_type_tag(&EventType::EconomicPolicyApplied), 33);
        assert_eq!(event_type_tag(&EventType::ProvenanceAttached), 34);
        assert_eq!(event_type_tag(&EventType::ProvenanceReceived), 35);
    }

    #[test]
    fn unification_variant_tags_occupy_36_through_77() {
        // The 39 typed-event unification variants occupy tags 36..=75 in ADR
        // declaration order, with tag 59 retired (PseudonymAnnounced removed).
        // The 2 ADR-011 Amendment §6 cross-context-saga variants occupy tags
        // 76..=77.
        assert_eq!(event_type_tag(&EventType::AdminTransferred), 36);
        assert_eq!(event_type_tag(&EventType::CeilingModified), 37);
        assert_eq!(event_type_tag(&EventType::GovernanceProposalRecorded), 38);
        assert_eq!(event_type_tag(&EventType::ThresholdModified), 39);
        assert_eq!(event_type_tag(&EventType::SignerAdded), 40);
        assert_eq!(event_type_tag(&EventType::SignerRemoved), 41);
        assert_eq!(event_type_tag(&EventType::ChildContextCreated), 42);
        assert_eq!(event_type_tag(&EventType::ContextPromoted), 43);
        assert_eq!(event_type_tag(&EventType::ContentKeysRotated), 44);
        assert_eq!(event_type_tag(&EventType::MemberReset), 45);
        assert_eq!(event_type_tag(&EventType::MemberSuspended), 46);
        assert_eq!(event_type_tag(&EventType::MemberSuspendedAll), 47);
        assert_eq!(event_type_tag(&EventType::MemberUnblocked), 48);
        assert_eq!(event_type_tag(&EventType::AccessRestored), 49);
        assert_eq!(event_type_tag(&EventType::GovernanceReconfigured), 50);
        assert_eq!(event_type_tag(&EventType::HardRateLimitModified), 52);
        assert_eq!(event_type_tag(&EventType::EconomicPolicyLocked), 53);
        assert_eq!(event_type_tag(&EventType::ContextMigrationStarted), 54);
        assert_eq!(event_type_tag(&EventType::OutletRemoved), 55);
        assert_eq!(event_type_tag(&EventType::PruningPolicyModified), 56);
        assert_eq!(event_type_tag(&EventType::CommitBroadcasted), 57);
        assert_eq!(event_type_tag(&EventType::CommitBroadcastPending), 58);
        // Tag 59 retired: PseudonymAnnounced removed (routing-bootstrap signal).
        assert_eq!(event_type_tag(&EventType::ContextTombstoned), 60);
        assert_eq!(event_type_tag(&EventType::ContextMigrationCancelled), 61);
        assert_eq!(event_type_tag(&EventType::TtlExtended), 62);
        assert_eq!(event_type_tag(&EventType::TtlExtensionRejected), 63);
        assert_eq!(event_type_tag(&EventType::AccessRevoked), 64);
        assert_eq!(event_type_tag(&EventType::SpendApproved), 65);
        assert_eq!(event_type_tag(&EventType::PaymentCaptureFailed), 66);
        assert_eq!(event_type_tag(&EventType::ConsequenceTriggered), 67);
        assert_eq!(event_type_tag(&EventType::ConsequenceEnforced), 68);
        assert_eq!(event_type_tag(&EventType::ConsequenceEnforcementFailed), 69);
        assert_eq!(
            event_type_tag(&EventType::ConsequenceEscalatedToSuspendAll),
            70
        );
        assert_eq!(event_type_tag(&EventType::CommitBroadcastSucceeded), 71);
        assert_eq!(event_type_tag(&EventType::CommitBroadcastFailed), 72);
        assert_eq!(event_type_tag(&EventType::RecoveryEpochAdvanced), 73);
        assert_eq!(event_type_tag(&EventType::AppBound), 74);
        assert_eq!(event_type_tag(&EventType::AppUnbound), 75);
        // Cross-context-saga carve-out (ADR-011 Amendment §6): the next free
        // tags after 75 (tag 59 stays retired).
        assert_eq!(event_type_tag(&EventType::CrossContextOutletInvoked), 76);
        assert_eq!(event_type_tag(&EventType::CrossContextDivergenceMarker), 77);
        assert_eq!(
            event_type_tag(&EventType::PseudonymRotationPolicyModified),
            78
        );
    }

    /// ADR-066 decisions 24 and 40 add `Checkpoint` and `KeyPositionRecorded`
    /// at tags 79 and 80 (spec 25 Vector 32).
    #[test]
    fn keri_variant_tags_occupy_79_and_80() {
        assert_eq!(event_type_tag(&EventType::Checkpoint), 79);
        assert_eq!(event_type_tag(&EventType::KeyPositionRecorded), 80);
    }

    #[test]
    fn provenance_events_append_unsigned() {
        use crate::DID;

        let mut log = EventLog::new("ctx-prov-test".to_owned());

        // Append a ProvenanceAttached event.
        let event_attached = Event {
            event_type: EventType::ProvenanceAttached,
            actor_did: DID::from(
                "did:key:aabbccdd00112233445566778899aabbccdd00112233445566778899aabbccdd"
                    .to_owned(),
            ),
            timestamp: 1_000_000,
            sequence: 0,
            payload: EventPayload {
                data: vec![0xAA; 32], // Simulated SHA-256 hash of provenance record
            },
            prev_hash: GENESIS_PREV_HASH,
            signature: Vec::new(),
        };
        let idx = append_unsigned_event(&mut log, &event_attached).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(event_count(&log), 1);

        // Append a ProvenanceReceived event.
        let prev = log.leaves()[0];
        let event_received = Event {
            event_type: EventType::ProvenanceReceived,
            actor_did: DID::from(
                "did:key:aabbccdd00112233445566778899aabbccdd00112233445566778899aabbccdd"
                    .to_owned(),
            ),
            timestamp: 1_000_001,
            sequence: 1,
            payload: EventPayload {
                data: vec![0xBB; 32],
            },
            prev_hash: prev,
            signature: Vec::new(),
        };
        let idx = append_unsigned_event(&mut log, &event_received).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(event_count(&log), 2);

        // Verify events are retrievable.
        let retrieved_0 = log.get_event(0).unwrap();
        assert!(matches!(
            retrieved_0.event_type,
            EventType::ProvenanceAttached
        ));

        let retrieved_1 = log.get_event(1).unwrap();
        assert!(matches!(
            retrieved_1.event_type,
            EventType::ProvenanceReceived
        ));
    }
}
