//! A genesis record's operator set and its public commitment.
//!
//! Source: `05-contexts.md` §5.16.6 "Genesis Record" and §5.16.4 "Operators
//! and Operator Set":
//!
//! ```text
//! operator_set = BE32(operator_threshold) ‖ BE32(n) ‖ n × operator (32) ‖ leaf_operator (32)
//! set_digest   = SHA-256(OPERATOR_SET_TAG ‖ operator_set)
//! genesis_hash = SHA-256(GENESIS_TAG ‖ set_digest ‖ rest_digest)
//! ```
//!
//! [`OPERATOR_SET_TAG`] and [`GENESIS_TAG`] hold the two domain separators.
//!
//! A party that holds `operator_set` and `rest_digest` recomputes
//! `genesis_hash` with [`genesis_hash_from_commitment`] (§5.16.6 "Public
//! commitment"); it reads no `genesis_rest` and no `ContextParams`. Every
//! [`OperatorSet`] value passed the operator-set checks of §5.16.6, because
//! [`OperatorSet::new`], [`OperatorSet::decode`] and
//! [`OperatorSet::decode_exact`] run the same checks and no other constructor
//! exists. A [`SetDigest`] comes only from [`set_digest`], so
//! [`genesis_hash`] commits only to a set that passed them.
//!
//! [`OperatorSet::decode`] rejects an `n` outside 1 to 8 before it reads an
//! operator, and it allocates nothing: the operators sit in a fixed array of
//! [`MAX_OPERATORS`] slots (`09-security-model.md` §9.10.12, "it sizes no
//! allocation from `n`").
//!
//! The record built on the set, its strict parser and its digests are in
//! `record.rs`: [`UnsignedGenesis`], [`GenesisRecord`], [`context_id`].
//! The verification of its signatures and of a standing pair's consent as
//! log-anchored evidence is in `verify.rs`: [`GenesisRecord::verify`] gives
//! the one [`VerifiedGenesis`].

use std::fmt;

use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::host_assignment::AssignmentInForce;
use super::params::ContextMetadataKey;

/// The domain separator of `set_digest` (`09-security-model.md` §9.18.2).
pub const OPERATOR_SET_TAG: &[u8; 28] = b"SCP-CONTEXT-OPERATOR-SET-V1:";

/// The domain separator of `genesis_hash` (`09-security-model.md` §9.18.2).
pub const GENESIS_TAG: &[u8; 23] = b"SCP-CONTEXT-GENESIS-V2:";

/// The domain separator of `rest_digest` (`09-security-model.md` §9.18.2).
pub const REST_TAG: &[u8; 28] = b"SCP-CONTEXT-GENESIS-REST-V1:";

/// The domain separator of `context_id` (`09-security-model.md` §9.18.2).
pub const CONTEXT_ID_TAG: &[u8; 18] = b"SCP-CONTEXT-ID-V1:";

/// The domain separator of `operator_set_hash` (`09-security-model.md`
/// §9.18.2).
pub const OPERATOR_SET_HASH_TAG: &[u8; 28] = b"SCP-CONTEXT-OPERATOR-SET-V2:";

/// The domain separator of the MLS group ID (`09-security-model.md`
/// §9.18.2).
pub const MLS_GROUP_ID_TAG: &[u8; 20] = b"SCP-MLS-GROUP-ID-V1:";

/// The domain separator of a standing pair's `pair_digest`
/// (`09-security-model.md` §9.18.2).
pub const STANDING_PAIR_TAG: &[u8; 21] = b"SCP-STANDING-PAIR-V1:";

/// The domain separator of a standing pair's consent digest, which `id_lo`
/// signs (`09-security-model.md` §9.18.2).
pub const STANDING_CONSENT_TAG: &[u8; 24] = b"SCP-STANDING-CONSENT-V1:";

/// The bytes of a genesis record's `predecessor` (§5.16.6).
pub const PREDECESSOR_LEN: usize = 136;

/// The bytes of a standing pair's consent tail, `key_state_head (32) ‖
/// consent (4,732)` (§5.16.6 "Strict parsing").
pub const CONSENT_TAIL_LEN: usize = 32 + scp_crypto::signature_field::SCP_SIGNATURE_BYTES;

/// The most operators an operator set lists, and the most record signatures
/// one record carries (§5.16.6, "`n` is 1 to `MAX_OPERATORS` (8)";
/// `09-security-model.md` §9.18.11).
pub const MAX_OPERATORS: usize = 8;

/// The bytes of `operator_threshold` and `n`.
const OPERATOR_SET_PREFIX_LEN: usize = 4 + 4;

/// The bytes of one operator identifier, and of `leaf_operator`.
const IDENTIFIER_LEN: usize = 32;

/// Why a genesis operator set is refused. Each variant is one refusal of
/// §5.16.6 "Strict parsing" and "Public commitment"; no variant carries text
/// read from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GenesisError {
    /// The bytes end before the operator set does: `needed` bytes are the
    /// whole set, of which `len` were present.
    #[error("operator set needs {needed} bytes and {len} are present")]
    Truncated {
        /// The bytes the operator set takes, as far as the reader could
        /// compute it.
        needed: usize,
        /// The bytes present.
        len: usize,
    },
    /// Bytes follow the operator set in an input that holds only the set:
    /// the input has `len` bytes and the set took `consumed` of them.
    #[error("input of {len} bytes holds an operator set of {consumed} bytes and more")]
    TrailingBytes {
        /// The bytes of the input.
        len: usize,
        /// The bytes the operator set took.
        consumed: usize,
    },
    /// `n` lies outside 1 to [`MAX_OPERATORS`].
    #[error("operator set lists {0} operators, outside 1 to 8")]
    OperatorCount(u64),
    /// The operator at `index` sorts below the one before it.
    #[error("operator {index} sorts below the operator before it")]
    OperatorsOutOfOrder {
        /// The position of the operator, from 0.
        index: usize,
    },
    /// The operator at `index` repeats the one before it.
    #[error("operator {index} repeats the operator before it")]
    RepeatedOperator {
        /// The position of the operator, from 0.
        index: usize,
    },
    /// `operator_threshold` lies outside 1 to `n`.
    #[error("operator threshold {threshold} lies outside 1 to {count}")]
    Threshold {
        /// The `operator_threshold` the set carries.
        threshold: u32,
        /// The operators the set lists.
        count: usize,
    },
    /// `leaf_operator` is none of the listed operators.
    #[error("leaf operator is not among the operators")]
    LeafOperatorNotListed,
}

/// A context's genesis operator set (§5.16.4, §5.16.6): its operators in
/// ascending byte order with none repeated, from 1 to 8 of them, a
/// threshold from 1 to their count, and a leaf operator among them.
///
/// Only [`OperatorSet::new`], [`OperatorSet::decode`] and
/// [`OperatorSet::decode_exact`] build one, and each runs every check above
/// through the same two functions, so no value breaks one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperatorSet {
    operator_threshold: u32,
    /// The number of listed operators, 1 to [`MAX_OPERATORS`].
    count: u8,
    /// The operators in slots `0..count`; every later slot holds
    /// [`Identifier::ZERO`], so the derived equality and hash read only the
    /// listed operators' values.
    operators: [Identifier; MAX_OPERATORS],
    leaf_operator: Identifier,
}

impl OperatorSet {
    /// Builds an operator set from its three fields.
    ///
    /// # Errors
    ///
    /// [`GenesisError::OperatorCount`] when `operators` holds 0 or more than
    /// 16 identifiers; [`GenesisError::OperatorsOutOfOrder`] or
    /// [`GenesisError::RepeatedOperator`] when they are not in strictly
    /// ascending byte order; [`GenesisError::Threshold`] when
    /// `operator_threshold` lies outside 1 to their count; and
    /// [`GenesisError::LeafOperatorNotListed`] when `leaf_operator` is none of
    /// them.
    pub fn new(
        operator_threshold: u32,
        operators: &[Identifier],
        leaf_operator: Identifier,
    ) -> Result<Self, GenesisError> {
        let count = match u32::try_from(operators.len()) {
            Ok(n) => checked_count(n)?,
            Err(_) => return Err(GenesisError::OperatorCount(operators.len() as u64)),
        };
        let mut slots = [Identifier::ZERO; MAX_OPERATORS];
        for (slot, operator) in slots.iter_mut().zip(operators) {
            *slot = *operator;
        }
        let set = Self {
            operator_threshold,
            count,
            operators: slots,
            leaf_operator,
        };
        set.check()?;
        Ok(set)
    }

    /// Reads an operator set from the start of `bytes`, a prefix of a longer
    /// input, and returns it with the number of bytes it took, 40 + 32n, so
    /// the caller reads what follows it. The genesis record is that caller:
    /// `genesis_rest` follows `operator_set` (§5.16.6), and so does the rest
    /// of a node-list record (`09-security-model.md` §9.6.3). A caller whose
    /// input holds the set alone uses [`OperatorSet::decode_exact`].
    ///
    /// The reader rejects `n` outside 1 to 8 before it reads an operator,
    /// and it allocates nothing.
    ///
    /// # Errors
    ///
    /// [`GenesisError::Truncated`] when `bytes` end before the set does: its
    /// `needed` is 8 when `bytes` end inside `operator_threshold` or `n`, and
    /// 40 + 32n after that. [`GenesisError::OperatorCount`] when `n` lies
    /// outside 1 to 8, and every error [`OperatorSet::new`] returns for the
    /// fields read.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), GenesisError> {
        let truncated = |needed| GenesisError::Truncated {
            needed,
            len: bytes.len(),
        };
        let (prefix, rest) = bytes
            .split_first_chunk::<OPERATOR_SET_PREFIX_LEN>()
            .ok_or_else(|| truncated(OPERATOR_SET_PREFIX_LEN))?;
        let [t0, t1, t2, t3, n0, n1, n2, n3] = *prefix;
        let operator_threshold = u32::from_be_bytes([t0, t1, t2, t3]);
        let count = checked_count(u32::from_be_bytes([n0, n1, n2, n3]))?;
        let consumed = encoded_len(count);
        let (listed, rest) = rest
            .split_at_checked(usize::from(count) * IDENTIFIER_LEN)
            .ok_or_else(|| truncated(consumed))?;
        let (leaf_operator, _) = rest
            .split_first_chunk::<IDENTIFIER_LEN>()
            .ok_or_else(|| truncated(consumed))?;
        let mut slots = [Identifier::ZERO; MAX_OPERATORS];
        for (slot, chunk) in slots.iter_mut().zip(listed.as_chunks::<IDENTIFIER_LEN>().0) {
            *slot = Identifier::from_bytes(*chunk);
        }
        let set = Self {
            operator_threshold,
            count,
            operators: slots,
            leaf_operator: Identifier::from_bytes(*leaf_operator),
        };
        set.check()?;
        Ok((set, consumed))
    }

    /// Reads an operator set from an input that holds the set and nothing
    /// else, such as the baseline record's `operator_set` field, which
    /// carries its own length (§5.16.6 "Join bundle"). Bytes after the set
    /// are refused, so the set's digests and a digest over the whole field
    /// cover the same bytes.
    ///
    /// # Errors
    ///
    /// [`GenesisError::TrailingBytes`] when bytes follow the set, and every
    /// error [`OperatorSet::decode`] returns.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, GenesisError> {
        let (set, consumed) = Self::decode(bytes)?;
        if consumed != bytes.len() {
            return Err(GenesisError::TrailingBytes {
                len: bytes.len(),
                consumed,
            });
        }
        Ok(set)
    }

    /// The operator set's bytes: `BE32(operator_threshold) ‖ BE32(n) ‖
    /// n × operator ‖ leaf_operator`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(encoded_len(self.count));
        out.extend_from_slice(&self.operator_threshold.to_be_bytes());
        out.extend_from_slice(&u32::from(self.count).to_be_bytes());
        for operator in self.operators() {
            out.extend_from_slice(operator.as_bytes());
        }
        out.extend_from_slice(self.leaf_operator.as_bytes());
        out
    }

    /// The record signatures a record needs (§5.16.5), from 1 to `n`.
    #[must_use]
    pub const fn operator_threshold(&self) -> u32 {
        self.operator_threshold
    }

    /// The operators, in ascending byte order.
    #[must_use]
    pub fn operators(&self) -> &[Identifier] {
        // `count` is 1 to `MAX_OPERATORS` in every value, so the range lies
        // inside the array.
        &self.operators[..usize::from(self.count)]
    }

    /// The operator whose host key attests the context leaf (§5.16.3).
    #[must_use]
    pub const fn leaf_operator(&self) -> Identifier {
        self.leaf_operator
    }

    /// Runs the operator-set checks of §5.16.6 "Public commitment" on a set
    /// whose count already lies within 1 to 8.
    fn check(&self) -> Result<(), GenesisError> {
        let listed = self.operators();
        for (index, pair) in listed.windows(2).enumerate() {
            if let [before, after] = pair {
                if after == before {
                    return Err(GenesisError::RepeatedOperator { index: index + 1 });
                }
                if after < before {
                    return Err(GenesisError::OperatorsOutOfOrder { index: index + 1 });
                }
            }
        }
        if self.operator_threshold == 0 || self.operator_threshold > u32::from(self.count) {
            return Err(GenesisError::Threshold {
                threshold: self.operator_threshold,
                count: usize::from(self.count),
            });
        }
        if !listed.contains(&self.leaf_operator) {
            return Err(GenesisError::LeafOperatorNotListed);
        }
        Ok(())
    }
}

/// Writes the threshold, the listed operators and the leaf operator; the
/// count and the unused slots stay out of the output.
impl fmt::Debug for OperatorSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorSet")
            .field("operator_threshold", &self.operator_threshold)
            .field("operators", &self.operators())
            .field("leaf_operator", &self.leaf_operator)
            .finish_non_exhaustive()
    }
}

/// An operator set's `set_digest` (§5.16.4, §5.16.6).
///
/// Only [`set_digest`] builds one, so a `SetDigest` always commits to an
/// [`OperatorSet`] that passed the §5.16.6 operator-set checks, and
/// [`genesis_hash`] cannot take `rest_digest` in its place. Code outside this
/// module cannot build one from 32 bytes:
///
/// ```compile_fail,E0423
/// use scp_protocol::context::genesis::SetDigest;
/// let forged = SetDigest([0u8; 32]);
/// ```
///
/// and cannot pass two raw digests to [`genesis_hash`]:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::genesis::genesis_hash;
/// let hash = genesis_hash(&[0u8; 32], &[0u8; 32]);
/// ```
///
/// `crates/scp-protocol/tests/genesis_set_digest_surface.rs` is the positive
/// control for both blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SetDigest([u8; 32]);

impl SetDigest {
    /// The digest's 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// `set_digest` = SHA-256([`OPERATOR_SET_TAG`] ‖ `operator_set`) (§5.16.4,
/// §5.16.6).
#[must_use]
pub fn set_digest(operator_set: &OperatorSet) -> SetDigest {
    SetDigest(
        Sha256::new()
            .chain_update(OPERATOR_SET_TAG)
            .chain_update(operator_set.encode())
            .finalize()
            .into(),
    )
}

/// `genesis_hash` = SHA-256([`GENESIS_TAG`] ‖ `set_digest` ‖ `rest_digest`)
/// (§5.16.6).
#[must_use]
pub fn genesis_hash(set_digest: &SetDigest, rest_digest: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(genesis_signed_preimage(set_digest, rest_digest)).into()
}

/// The preimage of `genesis_hash`, the bytes each genesis operator signs.
///
/// It is [`GENESIS_TAG`] ‖ `set_digest` ‖ `rest_digest`, which each
/// operator's `#active` key signs under `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md` §9.5, "A
/// signature over a §9.5.1 structure signs the whole §9.5.1 preimage").
#[must_use]
pub fn genesis_signed_preimage(set_digest: &SetDigest, rest_digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(GENESIS_TAG.len() + 64);
    out.extend_from_slice(GENESIS_TAG);
    out.extend_from_slice(set_digest.as_bytes());
    out.extend_from_slice(rest_digest);
    out
}

/// Recomputes `genesis_hash` from a genesis operator set and `rest_digest`
/// alone (§5.16.6 "Public commitment").
///
/// When the result equals a `genesis_hash` the caller authenticated
/// separately, `operator_set` is that context's genesis operator set.
#[must_use]
pub fn genesis_hash_from_commitment(
    operator_set: &OperatorSet,
    rest_digest: &[u8; 32],
) -> [u8; 32] {
    genesis_hash(&set_digest(operator_set), rest_digest)
}

/// `context_id` = `"ctx-"` ‖ lowercase hex of SHA-256([`CONTEXT_ID_TAG`] ‖
/// `genesis_hash`) (§5.16.6 "Context identifier").
#[must_use]
pub fn context_id(genesis_hash: &[u8; 32]) -> String {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(CONTEXT_ID_TAG)
        .chain_update(genesis_hash)
        .finalize()
        .into();
    format!("ctx-{}", hex::encode(digest))
}

/// `operator_set_hash` over `operator_set` and the assignments in force
/// (§5.16.4; §5.16.6 check 6).
///
/// The hash is SHA-256([`OPERATOR_SET_HASH_TAG`] ‖ `operator_set` ‖
/// `BE32(m)` ‖ `m` × `assignment_digest`), assignment i being operator
/// i's, all for one context at one position.
///
/// # Errors
///
/// [`GenesisRecordError::AssignmentCount`] when `assignments` does not hold
/// one assignment per operator; [`GenesisRecordError::AssignmentOperator`]
/// when assignment i is not operator i's;
/// [`GenesisRecordError::AssignmentContext`] and
/// [`GenesisRecordError::AssignmentPosition`] when assignment i names
/// another `genesis_hash` or another position than assignment 0.
pub fn operator_set_hash(
    operator_set: &OperatorSet,
    assignments: &[AssignmentInForce],
) -> Result<[u8; 32], GenesisRecordError> {
    let operators = operator_set.operators();
    let first = match assignments.first() {
        Some(first) if assignments.len() == operators.len() => first,
        _ => {
            return Err(GenesisRecordError::AssignmentCount {
                expected: operators.len(),
                got: assignments.len(),
            });
        }
    };
    let mut digests = Vec::with_capacity(assignments.len());
    for (index, (operator, in_force)) in operators.iter().zip(assignments).enumerate() {
        if in_force.operator() != operator {
            return Err(GenesisRecordError::AssignmentOperator { index });
        }
        if in_force.genesis_hash() != first.genesis_hash() {
            return Err(GenesisRecordError::AssignmentContext { index });
        }
        if in_force.position() != first.position() {
            return Err(GenesisRecordError::AssignmentPosition { index });
        }
        digests.push(
            in_force
                .assignment()
                .assignment_digest(in_force.genesis_hash()),
        );
    }
    Ok(operator_set_hash_over(operator_set, &digests))
}

/// SHA-256([`OPERATOR_SET_HASH_TAG`] ‖ `operator_set` ‖ `BE32(m)` ‖
/// `digests`), for `digests` that hold one assignment digest per operator,
/// so `m` is the set's `n`.
fn operator_set_hash_over(operator_set: &OperatorSet, digests: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = Sha256::new()
        .chain_update(OPERATOR_SET_HASH_TAG)
        .chain_update(operator_set.encode())
        .chain_update(u32::from(operator_set.count).to_be_bytes());
    for digest in digests {
        hasher.update(digest);
    }
    hasher.finalize().into()
}

/// The MLS group ID = SHA-256([`MLS_GROUP_ID_TAG`] ‖ `genesis_hash` ‖
/// `context_metadata_key`) (§5.16.2 "Start"; §5.16.6 check 2).
#[must_use]
pub fn mls_group_id(
    genesis_hash: &[u8; 32],
    context_metadata_key: &ContextMetadataKey,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(MLS_GROUP_ID_TAG)
        .chain_update(genesis_hash)
        .chain_update(context_metadata_key.as_bytes())
        .finalize()
        .into()
}

/// A standing pair's `pair_digest`, or `None` when `a` and `b` are one
/// identifier.
///
/// `pair_digest` = SHA-256([`STANDING_PAIR_TAG`] ‖ `id_lo` ‖ `id_hi`), over
/// the pair's two identifiers in ascending byte order (§5.15.8, §5.16.6
/// `pair_digest` row); a pair has two members, so one identifier twice
/// names no pair.
#[must_use]
pub fn pair_digest(a: &Identifier, b: &Identifier) -> Option<[u8; 32]> {
    let (id_lo, id_hi) = match a.as_bytes().cmp(b.as_bytes()) {
        std::cmp::Ordering::Less => (a, b),
        std::cmp::Ordering::Greater => (b, a),
        std::cmp::Ordering::Equal => return None,
    };
    Some(
        Sha256::new()
            .chain_update(STANDING_PAIR_TAG)
            .chain_update(id_lo.as_bytes())
            .chain_update(id_hi.as_bytes())
            .finalize()
            .into(),
    )
}

/// The digest naming `id_lo`'s consent to a standing pair's genesis record
/// whose operators exclude it (§5.16.6 "Standing pair"): SHA-256 of
/// [`standing_consent_preimage`].
#[must_use]
pub fn standing_consent_digest(
    genesis_hash: &[u8; 32],
    id_lo: &Identifier,
    key_state_head: &[u8; 32],
) -> [u8; 32] {
    Sha256::digest(standing_consent_preimage(
        genesis_hash,
        id_lo,
        key_state_head,
    ))
    .into()
}

/// The standing consent preimage, the bytes `id_lo` signs.
///
/// It is [`STANDING_CONSENT_TAG`] ‖ `genesis_hash` ‖ `id_lo` ‖
/// `key_state_head`, `key_state_head` being `id_lo`'s at signing, which
/// `id_lo`'s `#active` key signs under `SCP-ACTIVE-SIGNATURE-V1`
/// (`09-security-model.md` §9.5).
#[must_use]
pub fn standing_consent_preimage(
    genesis_hash: &[u8; 32],
    id_lo: &Identifier,
    key_state_head: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(STANDING_CONSENT_TAG.len() + 96);
    out.extend_from_slice(STANDING_CONSENT_TAG);
    out.extend_from_slice(genesis_hash);
    out.extend_from_slice(id_lo.as_bytes());
    out.extend_from_slice(key_state_head);
    out
}

/// `operator_set` and `rest_digest` recompute a genesis hash other than the
/// one checked. It carries nothing from the input, so a refusal reports no
/// bytes a sender chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("operator set and rest digest commit to another genesis hash")]
pub struct CommitmentMismatch;

/// Decides whether `operator_set` and `rest_digest` commit to
/// `genesis_hash` (§5.16.6 "Public commitment"): whether
/// [`genesis_hash_from_commitment`] recomputes it.
///
/// Every caller that checks a commitment calls this function and compares
/// no hash itself, so one recompute decides every commitment check.
///
/// # Errors
///
/// [`CommitmentMismatch`] when the recomputed hash is another.
pub(crate) fn check_commitment(
    operator_set: &OperatorSet,
    rest_digest: &[u8; 32],
    genesis_hash: &[u8; 32],
) -> Result<(), CommitmentMismatch> {
    if genesis_hash_from_commitment(operator_set, rest_digest) == *genesis_hash {
        Ok(())
    } else {
        Err(CommitmentMismatch)
    }
}

/// A `genesis_hash` recomputed from an operator set and a remainder digest.
///
/// It is recomputed under §5.16.6 and equals a hash the holder named: for
/// a node-list reader, the `genesis_hash` of its `NodeListPointer`
/// (`09-security-model.md` §9.6.3 step 1).
///
/// No genesis record was verified, so it is not a [`HeldGenesis`], and it
/// reaches neither a submission check nor a log-anchored assignment check:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::genesis::CommittedGenesis;
/// use scp_protocol::context::{CheckInput, SenderRole, Submission};
/// fn check(submission: Submission, committed: &CommittedGenesis) {
///     let _ = submission.check(CheckInput {
///         genesis: committed,
///         sender_role: SenderRole::Member,
///     });
/// }
/// ```
///
/// ```compile_fail,E0308
/// use scp_protocol::context::genesis::CommittedGenesis;
/// use scp_protocol::context::HostAssignment;
/// fn anchored(a: &HostAssignment, committed: &CommittedGenesis, state: &scp_kel::ResolvedState) {
///     let _ = a.verify_anchored(committed, state);
/// }
/// ```
///
/// The positive control, a reader's acceptance under it:
///
/// ```
/// use scp_protocol::context::genesis::{CommittedGenesis, ReaderGenesis};
/// use scp_protocol::context::HostAssignment;
/// use scp_protocol::crypto::anchored_key::FreshState;
/// fn current(a: &HostAssignment, committed: &CommittedGenesis, state: &FreshState<'_, scp_kel::ResolvedState>) {
///     let _ = a.accept_current(ReaderGenesis::Committed(committed), state);
/// }
/// ```
///
/// [`HeldGenesis`]: super::submission::HeldGenesis
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommittedGenesis([u8; 32]);

impl CommittedGenesis {
    /// The value for `authenticated` when `operator_set` and `rest_digest`
    /// commit to it: the one constructor, which decides through
    /// [`check_commitment`] and compares no hash itself.
    ///
    /// `authenticated` is a hash the caller holds from outside the record,
    /// never the record's own `genesis_hash` field, which the record's
    /// decoder checks the same way.
    ///
    /// # Errors
    ///
    /// [`CommitmentMismatch`] when the recomputed hash is another.
    pub fn verify(
        operator_set: &OperatorSet,
        rest_digest: &[u8; 32],
        authenticated: &[u8; 32],
    ) -> Result<Self, CommitmentMismatch> {
        check_commitment(operator_set, rest_digest, authenticated)?;
        Ok(Self(*authenticated))
    }

    /// The `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The genesis a reader decides a host assignment for: a verified genesis
/// record's [`HeldGenesis`], or a [`CommittedGenesis`] a node-list reader
/// holds.
///
/// [`HeldGenesis`]: super::submission::HeldGenesis
#[derive(Debug, Clone, Copy)]
pub enum ReaderGenesis<'a> {
    /// The `genesis_hash` a verified genesis record gives.
    Held(&'a super::submission::HeldGenesis),
    /// The `genesis_hash` an operator set and a remainder digest commit to.
    Committed(&'a CommittedGenesis),
}

impl ReaderGenesis<'_> {
    /// The `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        match self {
            Self::Held(held) => held.genesis_hash(),
            Self::Committed(committed) => committed.genesis_hash(),
        }
    }
}

/// The bytes of an operator set that lists `count` operators: 40 + 32n.
fn encoded_len(count: u8) -> usize {
    OPERATOR_SET_PREFIX_LEN + usize::from(count) * IDENTIFIER_LEN + IDENTIFIER_LEN
}

/// Narrows `n` to an operator count of 1 to [`MAX_OPERATORS`]; both
/// [`OperatorSet::new`] and [`OperatorSet::decode`] bound `n` here.
fn checked_count(n: u32) -> Result<u8, GenesisError> {
    match u8::try_from(n) {
        Ok(count) if (1..=MAX_OPERATORS).contains(&usize::from(count)) => Ok(count),
        _ => Err(GenesisError::OperatorCount(u64::from(n))),
    }
}

#[cfg(test)]
mod tests;

mod record;
mod verify;

pub use record::{
    ConsentTail, GenesisField, GenesisOperator, GenesisRecord, GenesisRecordError, Predecessor,
    UnsignedGenesis, UnsignedGenesisFields,
};
pub(crate) use record::{check_operator_entries, check_operator_roles};
pub use verify::{GenesisCheck, PairCheck, VerifiedGenesis};

#[cfg(test)]
mod record_tests;

#[cfg(test)]
mod verify_tests;
