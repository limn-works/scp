//! Head re-attestation (`05-contexts.md` §5.16.5, "Head re-attestation").
//!
//! After an operator marks a host key `Compromised`, a threshold of
//! operators sign, with their `#active` keys, a re-attestation of an entry
//! at or after the record that appends the successor assignment. A
//! collector assembles the operators' `reattest_post`s into one
//! `head_reattestation`; a verifier counts it and accepts every entry it
//! covers without re-checking that entry's record signatures against a
//! key's current status. [`reattestation_signable`] is the member client's
//! rule for which entry its operator may sign.

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::acceptance::OperatorStates;
use super::chain::{ChainItem, HostKeyStanding, ReceivedChainEntry, item_hash};
use super::context_record::ContextRecord;
use super::first_seen::{FirstSeenMark, FirstSeenSet};
use super::genesis::{MAX_OPERATORS, OperatorSet, ReaderGenesis};
use super::head_route::ReattestPost;
use super::host_assignment::{AssignmentInForce, HostAssignment, HostAssignmentError};
use super::submission::{FirstSeen, HeldGenesis, ItemBytes, ItemKind};
use crate::crypto::anchored_key::{AnchoredKey, FreshState, active_at};

/// The domain tag of `reattest_digest`.
pub const HEAD_REATTEST_TAG: &[u8] = b"SCP-CONTEXT-HEAD-REATTEST-V1:";

/// The bytes of a `head_reattestation` before its entries:
/// `BE64(position) ‖ entry_digest ‖ BE32(k)`.
pub const HEAD_REATTESTATION_HEADER_LEN: usize = 8 + 32 + 4;

/// The bytes of one `head_reattestation` entry:
/// `operator ‖ key_state_head ‖ signature`.
pub const REATTEST_SIG_LEN: usize = 32 + 32 + SCP_SIGNATURE_BYTES;

const _: () = assert!(HEAD_REATTESTATION_HEADER_LEN == 44);
const _: () = assert!(REATTEST_SIG_LEN == 4796);

/// `reattest_digest`, SHA-256 of [`head_reattest_preimage`].
#[must_use]
pub fn head_reattest_digest(
    genesis_hash: &[u8; 32],
    position: u64,
    entry_digest: &[u8; 32],
    operator: &Identifier,
    key_state_head: &[u8; 32],
) -> [u8; 32] {
    Sha256::digest(head_reattest_preimage(
        genesis_hash,
        position,
        entry_digest,
        operator,
        key_state_head,
    ))
    .into()
}

/// The head reattestation preimage, the bytes an operator signs.
///
/// It is `"SCP-CONTEXT-HEAD-REATTEST-V1:" ‖ genesis_hash ‖ BE64(position) ‖
/// entry_digest ‖ operator ‖ key_state_head`, which the operator's
/// `#active` key signs under `SCP-ACTIVE-SIGNATURE-V1`
/// (`09-security-model.md` §9.5).
#[must_use]
pub fn head_reattest_preimage(
    genesis_hash: &[u8; 32],
    position: u64,
    entry_digest: &[u8; 32],
    operator: &Identifier,
    key_state_head: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD_REATTEST_TAG.len() + 136);
    out.extend_from_slice(HEAD_REATTEST_TAG);
    out.extend_from_slice(genesis_hash);
    out.extend_from_slice(&position.to_be_bytes());
    out.extend_from_slice(entry_digest);
    out.extend_from_slice(operator.as_bytes());
    out.extend_from_slice(key_state_head);
    out
}

/// One entry of a `head_reattestation`. Its fields are public because every
/// value of them is well formed; [`HeadReattestation::verify`] decides
/// whether it counts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReattestSig {
    /// The signing operator.
    pub operator: Identifier,
    /// The key-state head of the operator's log whose `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The signature over the preimage of `reattest_digest`.
    pub signature: ScpSignature,
}

/// Why a head re-attestation was refused.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReattestError {
    /// The bytes are not `44 + 4796k` long for the `k` they state.
    #[error("head_reattestation is not 44 + 4796k bytes for its k")]
    Length,
    /// An entry's signature field breaks a rule of `09-security-model.md`
    /// §9.5 "The signature field".
    #[error("head_reattestation entry signature field: {0}")]
    SignatureField(scp_crypto::signature_field::SignatureFieldError),
    /// More than `MAX_OPERATORS` entries.
    #[error("head_reattestation has more than MAX_OPERATORS entries")]
    TooManyEntries,
    /// An entry's operator sorts below the one before it.
    #[error("head_reattestation entries are out of ascending operator order")]
    OutOfOrder,
    /// Two entries name one operator.
    #[error("head_reattestation names one operator twice")]
    RepeatedOperator,
    /// Fewer than `operator_threshold` distinct operators of the set remain
    /// after the dropped entries.
    #[error("{counted} of {threshold} operators counted")]
    BelowThreshold {
        /// The distinct operators counted.
        counted: u32,
        /// The operator set's `operator_threshold`.
        threshold: u32,
    },
    /// An entry's `previous_hash` is not the preceding entry's
    /// `entry_digest`, or its position does not follow the preceding one.
    #[error("the entry at position {position} does not link to the one before it")]
    NotLinked {
        /// The unlinked entry's position.
        position: u64,
    },
    /// The entries do not end at the re-attested position with its
    /// `entry_digest`, or there are none.
    #[error("the entries do not end at the re-attested entry")]
    EndsElsewhere,
    /// An entry is of another context than the re-attestation's.
    #[error("an entry is of another context")]
    ContextMismatch,
}

/// A head re-attestation: one entry per signing operator, in ascending byte
/// order of operators, over one (`position`, `entry_digest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadReattestation {
    position: u64,
    entry_digest: [u8; 32],
    sigs: Vec<ReattestSig>,
}

/// What [`HeadReattestation::verify`] takes besides the re-attestation.
#[derive(Debug, Clone, Copy)]
pub struct ReattestCheck<'a> {
    /// The verifier's held genesis.
    pub genesis: &'a HeldGenesis,
    /// The operator set in force at the re-attested entry.
    pub operator_set: &'a OperatorSet,
    /// The verifier's adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The verifier's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1, log-anchored class).
    pub now: SystemTime,
    /// The verifier's first-seen records (`09-security-model.md` §9.7.1),
    /// read for each entry by the digest its signature covers.
    pub first_seen: &'a FirstSeenSet,
}

/// A head re-attestation that counts, for one context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedReattestation {
    genesis_hash: [u8; 32],
    position: u64,
    entry_digest: [u8; 32],
    counted: Vec<Identifier>,
    marks: Vec<FirstSeenMark>,
}

/// The entries a counted head re-attestation covers.
///
/// It holds the (position, `entry_digest`) of each entry [`CountedReattestation::covers`] checked,
/// at consecutive positions ending at the re-attested one, each linked to
/// the one before it by its `previous_hash`. A caller accepts an entry by
/// [`Self::covers_entry`] only, so no entry it did not check is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveredEntries {
    genesis_hash: [u8; 32],
    entries: Vec<(u64, [u8; 32])>,
}

impl CoveredEntries {
    /// The context's `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// Whether the entry at `position` with `entry_digest` is one the
    /// re-attestation covers.
    #[must_use]
    pub fn covers_entry(&self, position: u64, entry_digest: &[u8; 32]) -> bool {
        self.entries
            .iter()
            .any(|(at, digest)| *at == position && digest == entry_digest)
    }
}

impl HeadReattestation {
    /// Reads a `head_reattestation`. `k` is bounded by `MAX_OPERATORS`
    /// before any entry is read.
    ///
    /// # Errors
    ///
    /// [`ReattestError::Length`], [`ReattestError::TooManyEntries`],
    /// [`ReattestError::SignatureField`], [`ReattestError::OutOfOrder`] and
    /// [`ReattestError::RepeatedOperator`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ReattestError> {
        let (header, body) = bytes
            .split_at_checked(HEAD_REATTESTATION_HEADER_LEN)
            .ok_or(ReattestError::Length)?;
        let (position, rest) = header.split_at(8);
        let (entry_digest, k) = rest.split_at(32);
        let k = usize::try_from(u32::from_be_bytes(to_array(k)))
            .map_err(|_| ReattestError::TooManyEntries)?;
        if k > MAX_OPERATORS {
            return Err(ReattestError::TooManyEntries);
        }
        if body.len() != k * REATTEST_SIG_LEN {
            return Err(ReattestError::Length);
        }
        let sigs = body
            .as_chunks::<REATTEST_SIG_LEN>()
            .0
            .iter()
            .map(|chunk| {
                let (operator, rest) = chunk.split_at(32);
                let (key_state_head, signature) = rest.split_at(32);
                Ok(ReattestSig {
                    operator: Identifier::from_bytes(to_array(operator)),
                    key_state_head: to_array(key_state_head),
                    signature: ScpSignature::decode(signature)
                        .map_err(ReattestError::SignatureField)?,
                })
            })
            .collect::<Result<Vec<_>, ReattestError>>()?;
        check_order(&sigs)?;
        Ok(Self {
            position: u64::from_be_bytes(to_array(position)),
            entry_digest: to_array(entry_digest),
            sigs,
        })
    }

    /// The re-attestation's `44 + 4796k` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HEAD_REATTESTATION_HEADER_LEN + self.sigs.len() * REATTEST_SIG_LEN);
        out.extend_from_slice(&self.position.to_be_bytes());
        out.extend_from_slice(&self.entry_digest);
        // `k` is at most `MAX_OPERATORS`: `decode` and `assemble` bound it.
        out.extend_from_slice(
            &u32::try_from(self.sigs.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for sig in &self.sigs {
            out.extend_from_slice(sig.operator.as_bytes());
            out.extend_from_slice(&sig.key_state_head);
            out.extend_from_slice(sig.signature.as_bytes());
        }
        out
    }

    /// The re-attested entry's position.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// The re-attested entry's `entry_digest`.
    #[must_use]
    pub const fn entry_digest(&self) -> &[u8; 32] {
        &self.entry_digest
    }

    /// The entries, in ascending byte order of operators.
    #[must_use]
    pub fn sigs(&self) -> &[ReattestSig] {
        &self.sigs
    }

    /// A collector's assembly of `posts` into the re-attestation of
    /// (`position`, `entry_digest`).
    ///
    /// It keeps the posts that name that pair, drops a post whose identity
    /// is outside `operator_set`, the set in force at the re-attested entry,
    /// drops a post of an operator with no held state or whose signature does not verify under the
    /// `#active` key its operator's log lists `Current` at its
    /// `key_state_head`, keeps of two posts from one operator the one whose
    /// `key_state_head` is later on that operator's log (either one when the
    /// two heads are equal), and sorts the entries by operator. Whether a
    /// key is `Compromised` is the verifier's to decide, so the collector
    /// does not read it.
    ///
    /// # Errors
    ///
    /// [`ReattestError::TooManyEntries`] when the kept posts name more than
    /// `MAX_OPERATORS` operators, which no operator set of at most
    /// `MAX_OPERATORS` operators allows.
    pub fn assemble(
        genesis: &HeldGenesis,
        position: u64,
        entry_digest: [u8; 32],
        posts: &[ReattestPost],
        operator_set: &OperatorSet,
        operator_states: &OperatorStates,
        now: SystemTime,
    ) -> Result<Self, ReattestError> {
        let mut kept: Vec<(ReattestSig, u64)> = Vec::new();
        for post in posts {
            if post.position != position
                || post.entry_digest != entry_digest
                || !operator_set.operators().contains(&post.operator)
            {
                continue;
            }
            let Some(state) = operator_states.get(&post.operator) else {
                continue;
            };
            let sig = ReattestSig {
                operator: post.operator,
                key_state_head: post.key_state_head,
                signature: post.signature.clone(),
            };
            if signing_key(genesis, position, &entry_digest, &sig, state, now).is_none() {
                continue;
            }
            let Ok(sequence) = state.sequence_of(&post.key_state_head) else {
                continue;
            };
            match kept
                .iter_mut()
                .find(|(held, _)| held.operator == sig.operator)
            {
                Some(held) if sequence > held.1 => *held = (sig, sequence),
                Some(_) => {}
                None => kept.push((sig, sequence)),
            }
        }
        if kept.len() > MAX_OPERATORS {
            return Err(ReattestError::TooManyEntries);
        }
        let mut sigs: Vec<ReattestSig> = kept.into_iter().map(|(sig, _)| sig).collect();
        sigs.sort_by(|a, b| a.operator.as_bytes().cmp(b.operator.as_bytes()));
        Ok(Self {
            position,
            entry_digest,
            sigs,
        })
    }

    /// The verifier's count of the re-attestation.
    ///
    /// The entries' order is checked again, then an entry is dropped when
    /// its operator is outside the set or has no held state, when its
    /// signature does not verify under the `#active` key its operator's log
    /// lists `Current` at its `key_state_head`, or when its operator's log
    /// marks that key `Compromised` outside the verifier's first-seen
    /// record. The re-attestation counts when the remaining entries name at
    /// least `operator_threshold` distinct operators.
    ///
    /// # Errors
    ///
    /// [`ReattestError::OutOfOrder`], [`ReattestError::RepeatedOperator`]
    /// and [`ReattestError::BelowThreshold`].
    pub fn verify(&self, check: ReattestCheck<'_>) -> Result<CountedReattestation, ReattestError> {
        check_order(&self.sigs)?;
        let mut counted: Vec<Identifier> = Vec::new();
        let mut marks: Vec<FirstSeenMark> = Vec::new();
        for sig in &self.sigs {
            if !check.operator_set.operators().contains(&sig.operator) {
                continue;
            }
            let Some(state) = check.operator_states.get(&sig.operator) else {
                continue;
            };
            match signing_key(
                check.genesis,
                self.position,
                &self.entry_digest,
                sig,
                state,
                check.now,
            ) {
                Some((HostKeyStanding::Uncompromised, digest)) => {
                    counted.push(sig.operator);
                    marks.push(FirstSeenMark::verified(digest));
                }
                Some((HostKeyStanding::Compromised { .. }, digest))
                    if check.first_seen.standing(&digest) == FirstSeen::Recorded =>
                {
                    counted.push(sig.operator);
                }
                Some((HostKeyStanding::Compromised { .. }, _)) | None => {}
            }
        }
        // `counted` holds at most `MAX_OPERATORS` distinct operators.
        let count = u32::try_from(counted.len()).unwrap_or(u32::MAX);
        let threshold = check.operator_set.operator_threshold();
        if count < threshold {
            return Err(ReattestError::BelowThreshold {
                counted: count,
                threshold,
            });
        }
        Ok(CountedReattestation {
            genesis_hash: *check.genesis.genesis_hash(),
            position: self.position,
            entry_digest: self.entry_digest,
            counted,
            marks,
        })
    }
}

impl CountedReattestation {
    /// The re-attested entry's position.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// The re-attested entry's `entry_digest`.
    #[must_use]
    pub const fn entry_digest(&self) -> &[u8; 32] {
        &self.entry_digest
    }

    /// The counted operators, in ascending byte order.
    #[must_use]
    pub fn counted(&self) -> &[Identifier] {
        &self.counted
    }

    /// The first-seen mark of each counted entry whose key its operator's
    /// log does not list `Compromised` (`09-security-model.md` §9.7.1): the
    /// entry's `head_reattest_digest`, which binds the context, the
    /// re-attested entry, the operator and its `key_state_head`. A member
    /// that verifies the re-attestation at first sight records these in
    /// its [`FirstSeenSet`].
    #[must_use]
    pub fn first_seen_marks(&self) -> &[FirstSeenMark] {
        &self.marks
    }

    /// The entries of `entries` the re-attestation covers: they hold
    /// consecutive positions, each entry's `previous_hash` is the preceding
    /// entry's `entry_digest`, every entry is of this context, and the last
    /// one is the re-attested entry. The first entry's own `previous_hash`
    /// is the caller's to link to the chain it holds.
    ///
    /// # Errors
    ///
    /// [`ReattestError::ContextMismatch`], [`ReattestError::NotLinked`] and
    /// [`ReattestError::EndsElsewhere`].
    pub fn covers(&self, entries: &[ReceivedChainEntry]) -> Result<CoveredEntries, ReattestError> {
        if entries
            .iter()
            .any(|entry| entry.fields().genesis_hash != self.genesis_hash)
        {
            return Err(ReattestError::ContextMismatch);
        }
        for pair in entries.windows(2) {
            let (before, after) = (pair[0].fields(), pair[1].fields());
            if before.position.checked_add(1) != Some(after.position)
                || after.previous_hash != before.entry_digest()
            {
                return Err(ReattestError::NotLinked {
                    position: after.position,
                });
            }
        }
        match (entries.first(), entries.last()) {
            (Some(_), Some(last))
                if last.fields().position == self.position
                    && last.entry_digest() == self.entry_digest =>
            {
                Ok(CoveredEntries {
                    genesis_hash: self.genesis_hash,
                    entries: entries
                        .iter()
                        .map(|entry| (entry.fields().position, entry.entry_digest()))
                        .collect(),
                })
            }
            _ => Err(ReattestError::EndsElsewhere),
        }
    }
}

/// The standing of the `#active` key that `sig` verifies under at its
/// `key_state_head` over the re-attestation of (`position`,
/// `entry_digest`), with the digest it verified, or `None` when the head is not on the log, the log
/// lists no one `#active` key there, or the signature does not verify.
fn signing_key(
    genesis: &HeldGenesis,
    position: u64,
    entry_digest: &[u8; 32],
    sig: &ReattestSig,
    state: &ResolvedState,
    now: SystemTime,
) -> Option<(HostKeyStanding, [u8; 32])> {
    let (key, standing) = match FreshState::check(state, now)
        .and_then(|fresh| active_at(&fresh, &sig.operator, &sig.key_state_head))
        .ok()?
    {
        AnchoredKey::Uncompromised(key) => (key, HostKeyStanding::Uncompromised),
        AnchoredKey::Compromised { key, from } => (key, HostKeyStanding::Compromised { from }),
    };
    let preimage = head_reattest_preimage(
        genesis.genesis_hash(),
        position,
        entry_digest,
        &sig.operator,
        &sig.key_state_head,
    );
    composite::verify(
        &key,
        &preimage,
        SignatureContext::Active,
        sig.signature.signature(),
    )
    .ok()?;
    Some((standing, Sha256::digest(&preimage).into()))
}

/// Entries in strictly ascending byte order of operators.
fn check_order(sigs: &[ReattestSig]) -> Result<(), ReattestError> {
    for pair in sigs.windows(2) {
        match pair[0].operator.as_bytes().cmp(pair[1].operator.as_bytes()) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => return Err(ReattestError::RepeatedOperator),
            std::cmp::Ordering::Greater => return Err(ReattestError::OutOfOrder),
        }
    }
    Ok(())
}

fn to_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

/// The entry an operator's member client is asked to re-attest.
#[derive(Debug, Clone, Copy)]
pub enum ReattestTarget<'a> {
    /// An entry its verified chain holds: `held` is the `entry_digest` the
    /// chain holds at `position`, or `None` when it holds none there.
    Held {
        /// The re-attested position.
        position: u64,
        /// The `entry_digest` to sign.
        entry_digest: [u8; 32],
        /// The `entry_digest` the verified chain holds at `position`.
        held: Option<[u8; 32]>,
    },
    /// A move record that follows the verified chain's last entry.
    Move {
        /// The move record's chain entry.
        entry: &'a ReceivedChainEntry,
        /// The entry's item, the encoded context record.
        item: ItemBytes<'a>,
        /// The verified chain's last entry: its position and `entry_digest`.
        chain_head: (u64, [u8; 32]),
    },
}

/// What [`reattestation_signable`] reads.
#[derive(Debug, Clone, Copy)]
pub struct SignableInput<'a> {
    /// The member's held genesis.
    pub genesis: &'a HeldGenesis,
    /// The entry to re-attest.
    pub target: ReattestTarget<'a>,
    /// The member client's own operator.
    pub own_operator: &'a Identifier,
    /// Its own operator's newest assignment.
    pub own_newest: &'a HostAssignment,
    /// Each operator's assignment in force at the move record's position,
    /// as `assignments_in_force_at` returns it there: the assignments in
    /// force before the move. A held target does not read it.
    pub in_force: &'a [AssignmentInForce],
    /// The member's adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The verifier's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1, log-anchored class).
    pub now: SystemTime,
}

/// Why a member client may not sign a re-attestation of an entry.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignRefusal {
    /// The verified chain holds no entry at the position.
    #[error("the verified chain holds no entry at the position")]
    NotHeld,
    /// The verified chain holds another `entry_digest` at the position.
    #[error("the verified chain holds another entry at the position")]
    OtherDigest,
    /// The move entry does not follow the verified chain's last entry.
    #[error("the move entry does not follow the verified chain's last entry")]
    NotLinked,
    /// The move entry's `item_hash` is not the item's.
    #[error("the move entry's item_hash is not its item's")]
    ItemHashMismatch,
    /// The item is not a move record.
    #[error("the item is not a move record")]
    NotMoveRecord,
    /// The move entry carries no record signature, or one that is not under
    /// a host key its operator's log marks `Compromised`.
    #[error("the move entry is not signed only under Compromised host keys")]
    MoveNotUnderCompromisedKeys,
    /// The move record does not carry the client's own operator's newest
    /// assignment.
    #[error("the move record does not carry its own operator's newest assignment")]
    LacksOwnNewest,
    /// Another assignment the move record carries is not accepted as that
    /// operator's current assignment.
    #[error("a carried assignment is not its operator's current assignment")]
    OtherAssignmentNotCurrent {
        /// The operator.
        operator: Identifier,
    },
    /// An assignment in force the caller passed is of another context, or
    /// in force at a position other than the move record's.
    #[error("an assignment in force is of another context or another position")]
    InForceElsewhere,
    /// Another assignment the move record carries is not ordered above that
    /// operator's assignment in force.
    #[error("a carried assignment is not ordered above its operator's assignment in force")]
    NotOrderedAbove {
        /// The operator.
        operator: Identifier,
    },
}

/// Whether an operator's member client may sign a re-attestation of
/// `input.target` (§5.16.5, "Head re-attestation", first sentence after
/// the formats).
///
/// A held entry is signable when the verified chain holds its
/// `entry_digest` at its position. A move record is signable when it
/// follows the verified chain's last entry, its `item_hash` is its item's,
/// its item is a move record, every record signature on it is under a host
/// key its operator's log marks `Compromised`, it carries the client's own
/// operator's newest assignment, and every other assignment it carries is
/// accepted as its operator's current assignment and ordered above that
/// operator's assignment in force.
///
/// RCTX-034 calls it before it signs and posts a `reattest_post`.
///
/// # Errors
///
/// The [`SignRefusal`] of the first rule the target fails.
pub fn reattestation_signable(input: SignableInput<'_>) -> Result<(), SignRefusal> {
    match input.target {
        ReattestTarget::Held {
            entry_digest, held, ..
        } => match held {
            None => Err(SignRefusal::NotHeld),
            Some(held) if held != entry_digest => Err(SignRefusal::OtherDigest),
            Some(_) => Ok(()),
        },
        ReattestTarget::Move {
            entry,
            item,
            chain_head,
        } => move_signable(&input, entry, item, chain_head),
    }
}

/// The move branch of [`reattestation_signable`].
fn move_signable(
    input: &SignableInput<'_>,
    entry: &ReceivedChainEntry,
    item: ItemBytes<'_>,
    chain_head: (u64, [u8; 32]),
) -> Result<(), SignRefusal> {
    let genesis_hash = input.genesis.genesis_hash();
    let fields = entry.fields();
    if fields.genesis_hash != *genesis_hash
        || chain_head.0.checked_add(1) != Some(fields.position)
        || fields.previous_hash != chain_head.1
    {
        return Err(SignRefusal::NotLinked);
    }
    let hashed = item_hash(
        genesis_hash,
        ChainItem::Context {
            kind: ItemKind::ContextRecord,
            item,
        },
    )
    .map_err(|_| SignRefusal::ItemHashMismatch)?;
    if hashed != fields.item_hash {
        return Err(SignRefusal::ItemHashMismatch);
    }
    let Ok(ContextRecord::Move(carried)) = ContextRecord::decode(item) else {
        return Err(SignRefusal::NotMoveRecord);
    };
    if input.in_force.iter().any(|in_force| {
        in_force.genesis_hash() != genesis_hash || in_force.position() != fields.position
    }) {
        return Err(SignRefusal::InForceElsewhere);
    }
    let all_compromised = !entry.signatures().is_empty()
        && entry.signatures().iter().all(|sig| {
            input
                .operator_states
                .get(&sig.operator)
                .and_then(|state| sig.verify_log_anchored(entry, state, input.now).ok())
                .is_some_and(|counted| {
                    matches!(counted.standing(), HostKeyStanding::Compromised { .. })
                })
        });
    if !all_compromised {
        return Err(SignRefusal::MoveNotUnderCompromisedKeys);
    }
    if input.own_newest.operator != *input.own_operator
        || !carried
            .as_slice()
            .iter()
            .any(|assignment| assignment.is_same_assignment(input.own_newest, genesis_hash))
    {
        return Err(SignRefusal::LacksOwnNewest);
    }
    for assignment in carried.as_slice() {
        if assignment.operator == *input.own_operator {
            continue;
        }
        let operator = assignment.operator;
        let state = input
            .operator_states
            .get(&operator)
            .ok_or(SignRefusal::OtherAssignmentNotCurrent { operator })?;
        let verified = FreshState::check(state, input.now)
            .map_err(HostAssignmentError::Key)
            .and_then(|fresh| assignment.accept_current(ReaderGenesis::Held(input.genesis), &fresh))
            .map_err(|_| SignRefusal::OtherAssignmentNotCurrent { operator })?;
        let above = input
            .in_force
            .iter()
            .find(|in_force| *in_force.operator() == operator)
            .and_then(|in_force| in_force.assignment().order(state))
            .is_some_and(|before| verified.order() > before);
        if !above {
            return Err(SignRefusal::NotOrderedAbove { operator });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
