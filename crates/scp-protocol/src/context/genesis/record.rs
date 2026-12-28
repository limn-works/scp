//! The genesis record's remainder and its strict parser (`05-contexts.md`
//! §5.16.6):
//!
//! ```text
//! genesis_rest   = params_hash (32)
//!                  ‖ n × (key_state_head (32) ‖ BE8(len(role)) ‖ role)
//!                  ‖ creator (32) ‖ pair_digest (32)
//!                  ‖ BE8(has_predecessor) ‖ [predecessor (136)]
//!                  ‖ BE64(created_at_secs) ‖ nonce (32)
//! rest_digest    = SHA-256(REST_TAG ‖ genesis_rest)
//! genesis_record = operator_set ‖ genesis_rest ‖ n × signature (4,732)
//!                  ‖ [key_state_head (32) ‖ consent (4,732)]
//! ```
//!
//! [`UnsignedGenesis::new`] and [`GenesisRecord::decode`] run one set of
//! field checks, and [`UnsignedGenesis::into_record`] and
//! [`GenesisRecord::decode`] one tail rule, so a record a creator builds
//! and a record a reader parses pass the same refusals. The checks are
//! those of §5.16.6 check 3 that read the record and `c`: operators and
//! roles, `creator`, SHA-256(`c`) against `params_hash`, and the
//! governance clauses. This module verifies no signature.

use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::{
    CONSENT_TAIL_LEN, GenesisError, OperatorSet, PREDECESSOR_LEN, REST_TAG, SetDigest,
    genesis_hash, genesis_signed_preimage, set_digest,
};
use crate::bytes::Reader;
use crate::context::governance::GovernanceModelConfig;
use crate::context::params::{ContextMode, ContextParams, GenesisParams};
use crate::context::roles::{
    Capability, CapabilityCeiling, MAX_ROLE_NAME_LENGTH, builtin_author, builtin_roles,
    check_threshold_counts, mode_role_names,
};
use crate::crypto::anchored_key::AnchoredKeyError;

/// The bytes of `params_hash`, the first field of `genesis_rest`.
const PARAMS_HASH_LEN: usize = 32;

/// The role every genesis record's `creator` holds (§5.16.6 `creator` row).
const CREATOR_ROLE: &str = "admin";

/// The field of a genesis record inside which its bytes end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenesisField {
    /// `params_hash`.
    ParamsHash,
    /// The `key_state_head` of operator `index`.
    KeyStateHead {
        /// The operator's position, from 0.
        index: usize,
    },
    /// The `BE8(len(role))` of operator `index`.
    RoleLength {
        /// The operator's position, from 0.
        index: usize,
    },
    /// The `role` of operator `index`.
    Role {
        /// The operator's position, from 0.
        index: usize,
    },
    /// `creator`.
    Creator,
    /// `pair_digest`.
    PairDigest,
    /// `BE8(has_predecessor)`.
    HasPredecessor,
    /// `predecessor`.
    Predecessor,
    /// `BE64(created_at_secs)`.
    CreatedAt,
    /// `nonce`.
    Nonce,
    /// The signature of operator `index`.
    Signature {
        /// The operator's position, from 0.
        index: usize,
    },
}

/// Why a genesis record is refused. Each variant is one refusal of §5.16.6
/// "Strict parsing" or check 3; no variant carries text read from the
/// input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GenesisRecordError {
    /// The operator set is refused ([`OperatorSet::decode`]).
    #[error("genesis operator set: {0}")]
    OperatorSet(#[from] GenesisError),
    /// The bytes end inside a field.
    #[error("genesis record ends inside {0:?}")]
    Truncated(GenesisField),
    /// Operator `index`'s role is not 1 to 64 bytes.
    #[error("role {index} is {len} bytes, outside 1 to 64")]
    RoleLength {
        /// The operator's position, from 0.
        index: usize,
        /// The role's length in bytes.
        len: usize,
    },
    /// Operator `index`'s role is not UTF-8.
    #[error("role {index} is not UTF-8")]
    RoleNotUtf8 {
        /// The operator's position, from 0.
        index: usize,
    },
    /// `has_predecessor` is neither 0 nor 1.
    #[error("has_predecessor is {0}, neither 0 nor 1")]
    HasPredecessor(u8),
    /// Operator `index`'s signature field breaks a rule of
    /// `09-security-model.md` §9.5 "The signature field".
    #[error("operator {index}'s signature field: {error}")]
    SignatureField {
        /// The operator's position, from 0.
        index: usize,
        /// The rule the field breaks.
        error: SignatureFieldError,
    },
    /// The consent tail's signature field breaks a rule of §9.5 "The
    /// signature field".
    #[error("consent signature field: {0}")]
    ConsentField(SignatureFieldError),
    /// A consent tail follows the signatures of a record whose
    /// `pair_digest` is zero.
    #[error("{len} bytes follow the signatures of a record whose pair_digest is zero")]
    TailWithoutPair {
        /// The bytes after the last signature.
        len: usize,
    },
    /// A consent tail follows the signatures of a record whose `n` is not 1.
    #[error("a consent tail follows the signatures of a record with {count} operators")]
    TailWithOperatorCount {
        /// The operators the record lists.
        count: usize,
    },
    /// The bytes after the last signature are neither 0 nor 4,764.
    #[error("{len} bytes follow the signatures, neither 0 nor 4764")]
    TrailingBytes {
        /// The bytes after the last signature.
        len: usize,
    },
    /// The operator entries given number other than the operators.
    #[error("{got} operator entries for {expected} operators")]
    OperatorEntries {
        /// The operators the operator set lists.
        expected: usize,
        /// The operator entries given.
        got: usize,
    },
    /// The signatures given number other than the operators.
    #[error("{got} signatures for {expected} operators")]
    SignatureCount {
        /// The operators the operator set lists.
        expected: usize,
        /// The signatures given.
        got: usize,
    },
    /// `creator` is none of the operators.
    #[error("creator is not among the operators")]
    CreatorNotListed,
    /// SHA-256(`c`) is not `params_hash`.
    #[error("SHA-256(c) is not the record's params_hash")]
    ParamsHashMismatch,
    /// Operator `index`'s role names neither a built-in role of the
    /// context's mode nor a role of `c`.
    #[error("role {index} names neither a built-in role of the mode nor a role of c")]
    RoleNotDefined {
        /// The operator's position, from 0.
        index: usize,
    },
    /// `creator`'s role is not `admin`.
    #[error("creator's role is not admin")]
    CreatorNotAdmin,
    /// Under `SingleAdmin`, `admin_did` is not `creator`.
    #[error("SingleAdmin admin_did is not creator")]
    AdminNotCreator,
    /// Under `Threshold`, signer `index` is not an operator whose role
    /// grants `GovernanceVote`.
    #[error("Threshold signer {index} is not an operator whose role grants governance:vote")]
    SignerNotVotingOperator {
        /// The signer's position in `signers`, from 0.
        index: usize,
    },
    /// The assignments given number other than the operators.
    #[error("{got} assignments in force for {expected} operators")]
    AssignmentCount {
        /// The operators the operator set lists.
        expected: usize,
        /// The assignments given.
        got: usize,
    },
    /// Assignment `index` is not operator `index`'s.
    #[error("assignment {index} is not operator {index}'s")]
    AssignmentOperator {
        /// The assignment's position, from 0.
        index: usize,
    },
    /// Assignment `index` verified for another context than assignment 0.
    #[error("assignment {index} is for another context than assignment 0")]
    AssignmentContext {
        /// The assignment's position, from 0.
        index: usize,
    },
    /// Assignment `index` is in force at another position than assignment 0.
    #[error("assignment {index} is in force at another position than assignment 0")]
    AssignmentPosition {
        /// The assignment's position, from 0.
        index: usize,
    },
    /// Under `Threshold`, the policy names no signer or more than 64, or its
    /// `threshold` lies outside 1 to the number of signers (§5.13.3
    /// "Governance policy"). The parser of `c` refuses such a policy first,
    /// so only a `ContextParams` that no `c` holds reaches this variant.
    #[error(
        "Threshold names {signers} signers with threshold {threshold}, outside 1 to 64 signers and 1 to the signer count"
    )]
    ThresholdOutOfRange {
        /// The policy's `threshold`.
        threshold: u32,
        /// The policy's signers.
        signers: usize,
    },
    /// The resolved key states given number other than the operators.
    #[error("{got} resolved key states for {expected} operators")]
    OperatorStates {
        /// The operators the operator set lists.
        expected: usize,
        /// The resolved key states given.
        got: usize,
    },
    /// Resolved key state `index` is not operator `index`'s.
    #[error("resolved key state {index} is not operator {index}'s")]
    OperatorStateMismatch {
        /// The operator's position, from 0.
        index: usize,
    },
    /// Operator `index`'s `#active` key could not be read at its
    /// `key_state_head`.
    #[error("operator {index}'s key: {error}")]
    OperatorKey {
        /// The operator's position, from 0.
        index: usize,
        /// Why the key could not be read.
        error: AnchoredKeyError,
    },
    /// Operator `index`'s chain lists its signing key `Compromised` and the
    /// verifier holds no first-seen record (`09-security-model.md` §9.7.1).
    #[error("operator {index}'s key is Compromised from {from} and no first-seen record exists")]
    CompromisedUnrecorded {
        /// The operator's position, from 0.
        index: usize,
        /// The position the `Compromised` entry names.
        from: u64,
    },
    /// Operator `index`'s signature does not verify over `genesis_hash`
    /// under its `#active` key at its `key_state_head`.
    #[error("operator {index}'s signature does not verify over genesis_hash")]
    OperatorSignature {
        /// The operator's position, from 0.
        index: usize,
    },
    /// The verifier checks no standing pair and the record's `pair_digest`
    /// is not zero.
    #[error("the record founds a standing pair and no pair was given to check")]
    PairNotExpected,
    /// The verifier checks a standing pair and the record's `pair_digest`
    /// is zero.
    #[error("a standing pair was given and the record founds none")]
    PairExpected,
    /// The pair given names one identifier twice, or its `id_lo` key state
    /// is not the lower member's.
    #[error("the pair given is not two identifiers with id_lo's key state")]
    PairMembers,
    /// The record's `pair_digest` is not the one the pair given determines.
    #[error("pair_digest is not the given pair's")]
    PairDigestMismatch,
    /// Operator `index` is neither `id_lo` nor `id_hi`.
    #[error("operator {index} is neither member of the pair")]
    OperatorOutsidePair {
        /// The operator's position, from 0.
        index: usize,
    },
    /// `id_lo` is an operator and the record carries a consent tail.
    #[error("id_lo is an operator and the record carries a consent tail")]
    ConsentWithIdLoOperator,
    /// `id_lo` is not an operator and the record carries no consent tail.
    #[error("id_lo is not an operator and the record carries no consent tail")]
    ConsentMissing,
    /// `id_lo`'s `#active` key could not be read at the tail's
    /// `key_state_head`.
    #[error("id_lo's key: {0}")]
    ConsentKey(AnchoredKeyError),
    /// `id_lo`'s chain lists its consent key `Compromised` and the verifier
    /// holds no first-seen record.
    #[error("id_lo's key is Compromised from {from} and no first-seen record exists")]
    ConsentCompromisedUnrecorded {
        /// The position the `Compromised` entry names.
        from: u64,
    },
    /// The consent does not verify over the standing consent digest.
    #[error("id_lo's consent does not verify over the standing consent digest")]
    ConsentSignature,
    /// A standing pair's `c` carries an `epoch_retention` other than
    /// `STANDING_PAIR_EPOCH_RETENTION` (§5.15.8).
    #[error("a standing pair's c carries epoch_retention {epoch_retention}, not 8")]
    PairEpochRetention {
        /// The `epoch_retention` `c` carries.
        epoch_retention: u32,
    },
}

/// The i-th pair of `genesis_rest`: operator i's key-state head at signing
/// and its role (§5.16.6 `key_state_head`, `role` row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisOperator {
    /// The operator's key-state head at signing.
    pub key_state_head: [u8; 32],
    /// The operator's role, 1 to 64 bytes of UTF-8.
    pub role: String,
}

/// The 136-byte `predecessor` of a genesis record that re-founds an older
/// context (§5.16.6 `has_predecessor`, `predecessor` row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Predecessor {
    /// The old context's genesis hash.
    pub old_genesis_hash: [u8; 32],
    /// The last position of the old chain the re-founder verified.
    pub last_position: u64,
    /// The entry digest at `last_position`.
    pub last_entry_digest: [u8; 32],
    /// The hash of the evidence that justifies re-founding.
    pub evidence_hash: [u8; 32],
    /// The RFC 6962 root over the old chain's item hashes from position 0
    /// to `last_position`.
    pub carried_root: [u8; 32],
}

impl Predecessor {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.old_genesis_hash);
        out.extend_from_slice(&self.last_position.to_be_bytes());
        out.extend_from_slice(&self.last_entry_digest);
        out.extend_from_slice(&self.evidence_hash);
        out.extend_from_slice(&self.carried_root);
    }

    /// Takes [`PREDECESSOR_LEN`] bytes from `reader` and parses them, or
    /// returns `None` when fewer remain.
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let bytes: [u8; PREDECESSOR_LEN] = reader.array()?;
        let mut fields = Reader::new(&bytes);
        let predecessor = Self {
            old_genesis_hash: fields.array()?,
            last_position: fields.be64()?,
            last_entry_digest: fields.array()?,
            evidence_hash: fields.array()?,
            carried_root: fields.array()?,
        };
        (fields.remaining() == 0).then_some(predecessor)
    }
}

/// The 4,764-byte consent tail of a standing pair's genesis whose
/// operators exclude `id_lo` (§5.16.6 "Standing pair").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentTail {
    /// `id_lo`'s key-state head at signing.
    pub key_state_head: [u8; 32],
    /// `id_lo`'s `#active` signature over the preimage of the standing
    /// consent digest.
    pub consent: ScpSignature,
}

/// The fields of a genesis record before its operators sign it: the input
/// of [`UnsignedGenesis::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedGenesisFields {
    /// The genesis operator set.
    pub operator_set: OperatorSet,
    /// The genesis `ContextParams` as `c`; the record's `params_hash` is
    /// SHA-256(`c`).
    pub params: GenesisParams,
    /// One entry per operator, in operator order.
    pub operators: Vec<GenesisOperator>,
    /// The creator, an operator whose role is `admin`.
    pub creator: Identifier,
    /// A standing pair's pair digest, or 32 zero bytes.
    pub pair_digest: [u8; 32],
    /// The context this record re-founds, if any.
    pub predecessor: Option<Predecessor>,
    /// Unix seconds at which the operators built the record.
    pub created_at_secs: u64,
    /// 32 bytes the creator drew from a CSPRNG for this record.
    pub nonce: [u8; 32],
}

/// The parsed fields of `genesis_rest`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rest {
    params_hash: [u8; 32],
    operators: Vec<GenesisOperator>,
    creator: Identifier,
    pair_digest: [u8; 32],
    predecessor: Option<Predecessor>,
    created_at_secs: u64,
    nonce: [u8; 32],
}

/// A genesis record before its operators sign it: an operator set, `c`,
/// and a `genesis_rest` that passed the field checks of §5.16.6 check 3.
///
/// Only [`UnsignedGenesis::new`] and [`GenesisRecord::decode`] build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedGenesis {
    operator_set: OperatorSet,
    params: GenesisParams,
    rest: Rest,
    genesis_rest: Vec<u8>,
}

impl UnsignedGenesis {
    /// Writes `genesis_rest` with `params_hash` = SHA-256(`c`) of
    /// `fields.params`, after the field checks a reader runs.
    ///
    /// # Errors
    ///
    /// [`GenesisRecordError::OperatorEntries`] when `fields.operators` does
    /// not hold one entry per operator; [`GenesisRecordError::RoleLength`],
    /// [`GenesisRecordError::CreatorNotListed`],
    /// [`GenesisRecordError::RoleNotDefined`],
    /// [`GenesisRecordError::CreatorNotAdmin`],
    /// [`GenesisRecordError::AdminNotCreator`],
    /// [`GenesisRecordError::SignerNotVotingOperator`] and
    /// [`GenesisRecordError::ThresholdOutOfRange`] as
    /// [`GenesisRecord::decode`] returns them.
    pub fn new(fields: UnsignedGenesisFields) -> Result<Self, GenesisRecordError> {
        let UnsignedGenesisFields {
            operator_set,
            params,
            operators,
            creator,
            pair_digest,
            predecessor,
            created_at_secs,
            nonce,
        } = fields;
        let rest = Rest {
            params_hash: params.params_hash(),
            operators,
            creator,
            pair_digest,
            predecessor,
            created_at_secs,
            nonce,
        };
        check_fields(&operator_set, &params, &rest)?;
        let genesis_rest = encode_rest(&rest)?;
        Ok(Self {
            operator_set,
            params,
            rest,
            genesis_rest,
        })
    }

    /// The record's `set_digest`.
    #[must_use]
    pub fn set_digest(&self) -> SetDigest {
        set_digest(&self.operator_set)
    }

    /// The record's `rest_digest`: SHA-256([`REST_TAG`] ‖ `genesis_rest`).
    #[must_use]
    pub fn rest_digest(&self) -> [u8; 32] {
        rest_digest(&self.genesis_rest)
    }

    /// The record's `genesis_hash`, the name of what each operator signs.
    #[must_use]
    pub fn genesis_hash(&self) -> [u8; 32] {
        genesis_hash(&self.set_digest(), &self.rest_digest())
    }

    /// The preimage of `genesis_hash`: the bytes each operator's `#active`
    /// key signs under `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md`
    /// §9.5).
    #[must_use]
    pub fn signed_preimage(&self) -> Vec<u8> {
        genesis_signed_preimage(&self.set_digest(), &self.rest_digest())
    }

    /// The signed record: `signatures` one per operator in operator order,
    /// and `consent` the consent tail of a standing pair whose operators
    /// exclude `id_lo`.
    ///
    /// # Errors
    ///
    /// [`GenesisRecordError::SignatureCount`] when `signatures` does not
    /// hold one signature per operator, and
    /// [`GenesisRecordError::TailWithoutPair`] or
    /// [`GenesisRecordError::TailWithOperatorCount`] when `consent` is given
    /// to a record whose `pair_digest` is zero or whose `n` is not 1.
    pub fn into_record(
        self,
        signatures: Vec<ScpSignature>,
        consent: Option<ConsentTail>,
    ) -> Result<GenesisRecord, GenesisRecordError> {
        let count = self.operator_set.operators().len();
        if signatures.len() != count {
            return Err(GenesisRecordError::SignatureCount {
                expected: count,
                got: signatures.len(),
            });
        }
        let tail_len = consent.as_ref().map_or(0, |_| CONSENT_TAIL_LEN);
        check_tail(&self.rest.pair_digest, count, tail_len)?;
        let mut bytes = self.operator_set.encode();
        bytes.extend_from_slice(&self.genesis_rest);
        for signature in &signatures {
            bytes.extend_from_slice(signature.as_bytes());
        }
        if let Some(tail) = &consent {
            bytes.extend_from_slice(&tail.key_state_head);
            bytes.extend_from_slice(tail.consent.as_bytes());
        }
        Ok(GenesisRecord {
            unsigned: self,
            signatures,
            consent,
            bytes,
        })
    }
}

/// A genesis record whose bytes passed §5.16.6 "Strict parsing" and the
/// field checks of check 3. Its signatures are not verified.
///
/// Only [`UnsignedGenesis::into_record`] and [`GenesisRecord::decode`]
/// build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisRecord {
    unsigned: UnsignedGenesis,
    signatures: Vec<ScpSignature>,
    consent: Option<ConsentTail>,
    bytes: Vec<u8>,
}

impl GenesisRecord {
    /// Reads a genesis record from `bytes` in the order of §5.16.6 "Strict
    /// parsing": `operator_set` through [`OperatorSet::decode`] before any
    /// other read and before any allocation, then `genesis_rest` with `n`
    /// from the set. The field checks of check 3 against `params`, the
    /// genesis `c` the reader holds, run next, as on the constructor path;
    /// then the `n` signatures and the tail are read.
    ///
    /// # Errors
    ///
    /// [`GenesisRecordError::OperatorSet`] for an operator set
    /// [`OperatorSet::decode`] refuses; [`GenesisRecordError::Truncated`]
    /// when the bytes end inside a field; [`GenesisRecordError::RoleLength`],
    /// [`GenesisRecordError::RoleNotUtf8`] and
    /// [`GenesisRecordError::HasPredecessor`] for a field out of its form;
    /// [`GenesisRecordError::TrailingBytes`],
    /// [`GenesisRecordError::TailWithoutPair`] and
    /// [`GenesisRecordError::TailWithOperatorCount`] for bytes after the
    /// signatures; and [`GenesisRecordError::CreatorNotListed`],
    /// [`GenesisRecordError::ParamsHashMismatch`],
    /// [`GenesisRecordError::RoleNotDefined`],
    /// [`GenesisRecordError::CreatorNotAdmin`],
    /// [`GenesisRecordError::AdminNotCreator`],
    /// [`GenesisRecordError::SignerNotVotingOperator`] and
    /// [`GenesisRecordError::ThresholdOutOfRange`] from the field checks.
    pub fn decode(bytes: &[u8], params: GenesisParams) -> Result<Self, GenesisRecordError> {
        let (operator_set, set_len) = OperatorSet::decode(bytes)?;
        let count = operator_set.operators().len();
        let (_, after_set) = bytes
            .split_at_checked(set_len)
            .ok_or(GenesisRecordError::Truncated(GenesisField::ParamsHash))?;
        let mut reader = Reader::new(after_set);
        let rest = read_rest(&mut reader, count)?;
        let rest_len = after_set.len().saturating_sub(reader.remaining());
        let (genesis_rest, _) = after_set
            .split_at_checked(rest_len)
            .ok_or(GenesisRecordError::Truncated(GenesisField::Nonce))?;
        // The field checks run before the signatures and the tail are read,
        // in the order the constructor path runs them, so a record with two
        // faults gets one variant from both paths.
        check_fields(&operator_set, &params, &rest)?;
        let mut signatures = Vec::with_capacity(count);
        for index in 0..count {
            let field = reader
                .take(SCP_SIGNATURE_BYTES)
                .ok_or(GenesisRecordError::Truncated(GenesisField::Signature {
                    index,
                }))?;
            signatures.push(
                ScpSignature::decode(field)
                    .map_err(|error| GenesisRecordError::SignatureField { index, error })?,
            );
        }
        let tail = reader.rest();
        check_tail(&rest.pair_digest, count, tail.len())?;
        let consent = match tail.split_first_chunk::<32>() {
            Some((key_state_head, consent)) => Some(ConsentTail {
                key_state_head: *key_state_head,
                consent: ScpSignature::decode(consent).map_err(GenesisRecordError::ConsentField)?,
            }),
            None => None,
        };
        Ok(Self {
            unsigned: UnsignedGenesis {
                operator_set,
                params,
                rest,
                genesis_rest: genesis_rest.to_vec(),
            },
            signatures,
            consent,
            bytes: bytes.to_vec(),
        })
    }

    /// The record's bytes; [`GenesisRecord::decode`] of them returns an
    /// equal record.
    #[must_use]
    pub fn encode(&self) -> &[u8] {
        &self.bytes
    }

    /// The genesis operator set.
    #[must_use]
    pub const fn operator_set(&self) -> &OperatorSet {
        &self.unsigned.operator_set
    }

    /// The genesis `ContextParams` as `c`.
    #[must_use]
    pub const fn params(&self) -> &GenesisParams {
        &self.unsigned.params
    }

    /// `params_hash`, which equals SHA-256(`c`) of [`Self::params`].
    #[must_use]
    pub const fn params_hash(&self) -> [u8; 32] {
        self.unsigned.rest.params_hash
    }

    /// One entry per operator, in operator order.
    #[must_use]
    pub fn operators(&self) -> &[GenesisOperator] {
        &self.unsigned.rest.operators
    }

    /// The creator, an operator whose role is `admin`.
    #[must_use]
    pub const fn creator(&self) -> Identifier {
        self.unsigned.rest.creator
    }

    /// A standing pair's pair digest, or 32 zero bytes.
    #[must_use]
    pub const fn pair_digest(&self) -> [u8; 32] {
        self.unsigned.rest.pair_digest
    }

    /// The context this record re-founds, if any.
    #[must_use]
    pub const fn predecessor(&self) -> Option<&Predecessor> {
        self.unsigned.rest.predecessor.as_ref()
    }

    /// Unix seconds at which the operators built the record.
    #[must_use]
    pub const fn created_at_secs(&self) -> u64 {
        self.unsigned.rest.created_at_secs
    }

    /// The 32 bytes the creator drew from a CSPRNG for this record.
    #[must_use]
    pub const fn nonce(&self) -> [u8; 32] {
        self.unsigned.rest.nonce
    }

    /// One signature per operator, in operator order.
    #[must_use]
    pub fn signatures(&self) -> &[ScpSignature] {
        &self.signatures
    }

    /// The consent tail, if the record carries one.
    #[must_use]
    pub const fn consent(&self) -> Option<&ConsentTail> {
        self.consent.as_ref()
    }

    /// `genesis_rest`'s bytes.
    #[must_use]
    pub fn genesis_rest(&self) -> &[u8] {
        &self.unsigned.genesis_rest
    }

    /// The record's `set_digest`.
    #[must_use]
    pub fn set_digest(&self) -> SetDigest {
        self.unsigned.set_digest()
    }

    /// The record's `rest_digest`.
    #[must_use]
    pub fn rest_digest(&self) -> [u8; 32] {
        self.unsigned.rest_digest()
    }

    /// The record's `genesis_hash`.
    #[must_use]
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.unsigned.genesis_hash()
    }

    /// The record's `rest_digest` computed with `params_hash` replaced:
    /// SHA-256([`REST_TAG`] ‖ `params_hash` ‖ `genesis_rest` after its own
    /// `params_hash`). A genesis outlet's context term reads it with
    /// SHA-256(`c_0`) as `rest_digest_0` (§5.4.1 "Signature scope"); this
    /// is the one place that rewrites `params_hash`.
    pub(crate) fn rest_digest_with(&self, params_hash: &[u8; 32]) -> [u8; 32] {
        // Every `genesis_rest` starts with its 32-byte `params_hash`:
        // `encode_rest` writes it first, and `decode` keeps the bytes
        // `read_rest` read from it on, `params_hash` first. So the range
        // lies inside the bytes.
        let after_params_hash = &self.unsigned.genesis_rest[PARAMS_HASH_LEN..];
        Sha256::new()
            .chain_update(REST_TAG)
            .chain_update(params_hash)
            .chain_update(after_params_hash)
            .finalize()
            .into()
    }
}

/// `rest_digest` = SHA-256([`REST_TAG`] ‖ `genesis_rest`) (§5.16.6).
pub(super) fn rest_digest(genesis_rest: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(REST_TAG)
        .chain_update(genesis_rest)
        .finalize()
        .into()
}

/// Reads `genesis_rest`'s fields for `count` operators, refusing a role
/// length outside 1 to 64, a role that is not UTF-8 and a
/// `has_predecessor` other than 0 or 1 as it reads them.
fn read_rest(reader: &mut Reader<'_>, count: usize) -> Result<Rest, GenesisRecordError> {
    use GenesisRecordError::Truncated;
    let params_hash = reader.array().ok_or(Truncated(GenesisField::ParamsHash))?;
    let mut operators = Vec::with_capacity(count);
    for index in 0..count {
        let key_state_head = reader
            .array()
            .ok_or(Truncated(GenesisField::KeyStateHead { index }))?;
        let len = usize::from(
            reader
                .byte()
                .ok_or(Truncated(GenesisField::RoleLength { index }))?,
        );
        check_role_len(index, len)?;
        let role = reader
            .take(len)
            .ok_or(Truncated(GenesisField::Role { index }))?;
        let role = std::str::from_utf8(role)
            .map_err(|_| GenesisRecordError::RoleNotUtf8 { index })?
            .to_owned();
        operators.push(GenesisOperator {
            key_state_head,
            role,
        });
    }
    let creator = Identifier::from_bytes(reader.array().ok_or(Truncated(GenesisField::Creator))?);
    let pair_digest = reader.array().ok_or(Truncated(GenesisField::PairDigest))?;
    let predecessor = match reader
        .byte()
        .ok_or(Truncated(GenesisField::HasPredecessor))?
    {
        0 => None,
        1 => Some(Predecessor::read(reader).ok_or(Truncated(GenesisField::Predecessor))?),
        other => return Err(GenesisRecordError::HasPredecessor(other)),
    };
    let created_at_secs = reader.be64().ok_or(Truncated(GenesisField::CreatedAt))?;
    let nonce = reader.array().ok_or(Truncated(GenesisField::Nonce))?;
    Ok(Rest {
        params_hash,
        operators,
        creator,
        pair_digest,
        predecessor,
        created_at_secs,
        nonce,
    })
}

/// Writes `genesis_rest` from fields that passed [`check_fields`].
fn encode_rest(rest: &Rest) -> Result<Vec<u8>, GenesisRecordError> {
    let mut out = rest.params_hash.to_vec();
    for (index, operator) in rest.operators.iter().enumerate() {
        let len =
            u8::try_from(operator.role.len()).map_err(|_| GenesisRecordError::RoleLength {
                index,
                len: operator.role.len(),
            })?;
        out.extend_from_slice(&operator.key_state_head);
        out.push(len);
        out.extend_from_slice(operator.role.as_bytes());
    }
    out.extend_from_slice(rest.creator.as_bytes());
    out.extend_from_slice(&rest.pair_digest);
    match &rest.predecessor {
        Some(predecessor) => {
            out.push(1);
            predecessor.encode(&mut out);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&rest.created_at_secs.to_be_bytes());
    out.extend_from_slice(&rest.nonce);
    Ok(out)
}

/// A role is 1 to [`MAX_ROLE_NAME_LENGTH`] bytes (§5.16.6 `role` row).
const fn check_role_len(index: usize, len: usize) -> Result<(), GenesisRecordError> {
    if len == 0 || len > MAX_ROLE_NAME_LENGTH {
        return Err(GenesisRecordError::RoleLength { index, len });
    }
    Ok(())
}

/// A listed operator's role as §5.16.6 check 3 reads it: a genesis
/// record's [`GenesisOperator`] or a child creation proposal's role
/// (`05-contexts.md` §5.9.1 `child_params`), whose operators carry no
/// `key_state_head`.
pub trait OperatorRole {
    /// The operator's role.
    fn role(&self) -> &str;
}

impl OperatorRole for GenesisOperator {
    fn role(&self) -> &str {
        &self.role
    }
}

impl OperatorRole for String {
    fn role(&self) -> &str {
        self
    }
}

/// The field checks of §5.16.6 check 3 that read the record and `c`, in
/// this order: one entry per operator; each role 1 to 64 bytes; `creator`
/// among the operators; SHA-256(`c`) equal to `params_hash`; each role a
/// built-in role of the mode or a role of `c`; `creator`'s role `admin`;
/// then the governance clauses. [`UnsignedGenesis::new`] and
/// [`GenesisRecord::decode`] both call it.
fn check_fields(
    operator_set: &OperatorSet,
    params: &GenesisParams,
    rest: &Rest,
) -> Result<(), GenesisRecordError> {
    let listed = operator_set.operators();
    check_operator_entries(listed, &rest.operators, rest.creator)?;
    if params.params_hash() != rest.params_hash {
        return Err(GenesisRecordError::ParamsHashMismatch);
    }
    check_operator_roles(listed, &rest.operators, rest.creator, params.params())
}

/// Check 3's clauses that read the operators alone, in this order: one
/// entry per listed operator, each role 1 to 64 bytes, and `creator` among
/// the operators. The genesis record and a child creation proposal's
/// `child_params` (`05-contexts.md` §5.9.1 check 3) run it, then
/// [`check_operator_roles`].
///
/// # Errors
///
/// [`GenesisRecordError::OperatorEntries`],
/// [`GenesisRecordError::RoleLength`] and
/// [`GenesisRecordError::CreatorNotListed`].
pub fn check_operator_entries<R: OperatorRole>(
    listed: &[Identifier],
    operators: &[R],
    creator: Identifier,
) -> Result<(), GenesisRecordError> {
    if operators.len() != listed.len() {
        return Err(GenesisRecordError::OperatorEntries {
            expected: listed.len(),
            got: operators.len(),
        });
    }
    for (index, operator) in operators.iter().enumerate() {
        check_role_len(index, operator.role().len())?;
    }
    creator_role(listed, operators, creator).map(|_| ())
}

/// Check 3's clauses that read the operators against `context`, the
/// parameters `c` holds, in this order: each role a built-in role of the
/// mode or a role of `c`'s `roles`, `creator`'s role `admin`, then the
/// governance clauses ([`check_governance`]).
///
/// # Errors
///
/// [`GenesisRecordError::RoleNotDefined`],
/// [`GenesisRecordError::CreatorNotListed`] for a `creator` that
/// [`check_operator_entries`] would refuse,
/// [`GenesisRecordError::CreatorNotAdmin`] and the errors of
/// [`check_governance`].
pub fn check_operator_roles<R: OperatorRole>(
    listed: &[Identifier],
    operators: &[R],
    creator: Identifier,
    context: &ContextParams,
) -> Result<(), GenesisRecordError> {
    for (index, operator) in operators.iter().enumerate() {
        if !role_defined(context, operator.role()) {
            return Err(GenesisRecordError::RoleNotDefined { index });
        }
    }
    if creator_role(listed, operators, creator)? != CREATOR_ROLE {
        return Err(GenesisRecordError::CreatorNotAdmin);
    }
    check_governance(listed, operators, creator, context)
}

/// `creator`'s role among operators `listed` with entries `operators`.
fn creator_role<'a, R: OperatorRole>(
    listed: &[Identifier],
    operators: &'a [R],
    creator: Identifier,
) -> Result<&'a str, GenesisRecordError> {
    listed
        .iter()
        .zip(operators)
        .find(|(operator, _)| **operator == creator)
        .map(|(_, entry)| entry.role())
        .ok_or(GenesisRecordError::CreatorNotListed)
}

/// Check 3's governance clauses for operators `listed` with entries
/// `operators`: under `SingleAdmin`, `admin_did` is `creator`; under
/// `Threshold`, the policy names 1 to 64 signers and a `threshold` from 1
/// to their number ([`check_threshold_counts`]), and every signer is an
/// operator whose role grants `GovernanceVote`.
pub(super) fn check_governance<R: OperatorRole>(
    listed: &[Identifier],
    operators: &[R],
    creator: Identifier,
    context: &ContextParams,
) -> Result<(), GenesisRecordError> {
    match &context.governance {
        GovernanceModelConfig::SingleAdmin { admin_did } => {
            if admin_did.0 != creator.to_string() {
                return Err(GenesisRecordError::AdminNotCreator);
            }
        }
        GovernanceModelConfig::Threshold {
            signers, threshold, ..
        } => {
            check_threshold_counts(signers.len(), *threshold).map_err(|_| {
                GenesisRecordError::ThresholdOutOfRange {
                    threshold: *threshold,
                    signers: signers.len(),
                }
            })?;
            for (index, signer) in signers.iter().enumerate() {
                let votes = listed.iter().zip(operators).any(|(operator, entry)| {
                    signer.0 == operator.to_string() && role_grants_vote(context, entry.role())
                });
                if !votes {
                    return Err(GenesisRecordError::SignerNotVotingOperator { index });
                }
            }
        }
        GovernanceModelConfig::Majority { .. } | GovernanceModelConfig::Unanimity { .. } => {}
    }
    Ok(())
}

/// Whether `role` names a built-in role of the context's mode (§5.5.1) or
/// a role of `c`'s `roles`.
fn role_defined(context: &ContextParams, role: &str) -> bool {
    mode_role_names(context.mode).contains(&role) || context.roles.iter().any(|r| r.name == role)
}

/// Whether `role` grants `GovernanceVote` in the context: the role's
/// definition, built-in over the context's ceiling (§5.5.1) or of `c`'s
/// `roles`, holds it, and so does the ceiling.
fn role_grants_vote(context: &ContextParams, role: &str) -> bool {
    let ceiling = CapabilityCeiling::new(context.ceiling.iter().cloned());
    if !ceiling.contains(&Capability::GovernanceVote) {
        return false;
    }
    let mode_roles = match context.mode {
        ContextMode::Encrypted => Vec::new(),
        ContextMode::Broadcast => vec![builtin_author(&ceiling)],
    };
    builtin_roles(&ceiling)
        .into_iter()
        .chain(mode_roles)
        .chain(context.roles.iter().cloned())
        .filter(|definition| definition.name == role)
        .any(|definition| {
            definition
                .capabilities
                .contains(&Capability::GovernanceVote)
        })
}

/// §5.16.6 "Strict parsing": no bytes after the last signature, or exactly
/// [`CONSENT_TAIL_LEN`] bytes on a record whose `pair_digest` is not zero
/// and whose `n` is 1.
const fn check_tail(
    pair_digest: &[u8; 32],
    count: usize,
    len: usize,
) -> Result<(), GenesisRecordError> {
    if len == 0 {
        return Ok(());
    }
    if len != CONSENT_TAIL_LEN {
        return Err(GenesisRecordError::TrailingBytes { len });
    }
    if is_zero(pair_digest) {
        return Err(GenesisRecordError::TailWithoutPair { len });
    }
    if count != 1 {
        return Err(GenesisRecordError::TailWithOperatorCount { count });
    }
    Ok(())
}

/// Whether all 32 bytes are zero.
const fn is_zero(bytes: &[u8; 32]) -> bool {
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != 0 {
            return false;
        }
        at += 1;
    }
    true
}
