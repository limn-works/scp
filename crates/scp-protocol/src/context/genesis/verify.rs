//! A genesis record's signatures and a standing pair's consent, verified as
//! log-anchored evidence (`05-contexts.md` §5.16.6 "Who signs", "Standing
//! pair", check 4; §5.15.8; `09-security-model.md` §9.7.1).
//!
//! [`GenesisRecord::verify`] is the one way to a [`VerifiedGenesis`]
//! outside tests: it reads each operator's `#active` key at that
//! operator's `key_state_head` from the operator's resolved key state,
//! verifies the operator's composite signature over the preimage of
//! `genesis_hash` under it with the `#active` context string, and runs
//! the standing-pair validity rule. A pair record verifies only under
//! [`PairCheck::Pair`], so a verifier that does not hold both identifiers of
//! the pair accepts no pair record.

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositePublicKey};
use scp_did::Identifier;
use scp_kel::ResolvedState;

use super::{
    ConsentTail, GenesisRecord, GenesisRecordError, context_id, genesis_signed_preimage,
    mls_group_id, pair_digest, standing_consent_digest, standing_consent_preimage,
};
use crate::context::first_seen::{FirstSeenMark, FirstSeenSet, genesis_sig_key};
use crate::context::params::{GenesisParams, STANDING_PAIR_EPOCH_RETENTION};
use crate::context::submission::FirstSeen;
use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, FreshState, active_at};

/// What [`GenesisRecord::verify`] takes besides the record.
#[derive(Debug, Clone, Copy)]
pub struct GenesisCheck<'a> {
    /// One resolved key state per operator, in operator order: the state a
    /// resolution of that operator's key-event log accepted.
    pub operator_states: &'a [ResolvedState],
    /// The verifier's first-seen records (`09-security-model.md` §9.7.1),
    /// read for each operator signature and for the consent by that
    /// signature's own mark.
    pub first_seen: &'a FirstSeenSet,
    /// The verifier's current time: each operator state must be fresh at
    /// it (`09-security-model.md` §9.7.1, log-anchored class).
    pub now: SystemTime,
    /// Whether the verifier checks a standing pair, and which.
    pub pair: PairCheck<'a>,
}

/// The standing pair a verifier checks the record against (§5.16.6
/// "Standing pair"). A required choice: no verifier skips the pair rule by
/// leaving a field out.
#[derive(Debug, Clone, Copy)]
pub enum PairCheck<'a> {
    /// The verifier expects a record that founds no standing pair, so a
    /// record whose `pair_digest` is not zero is refused.
    NotAPair,
    /// The verifier holds both identifiers of the pair it expects.
    Pair {
        /// The pair's two identifiers, in either order.
        members: [Identifier; 2],
        /// `id_lo`'s resolved key state, the lower member's, under which
        /// a consent tail verifies.
        id_lo_state: &'a ResolvedState,
    },
}

/// A genesis record whose operator signatures verified as log-anchored
/// evidence over its `genesis_hash`, and which met the standing-pair
/// validity rule the verifier asked for (§5.16.6 check 4).
///
/// Its fields are private. Outside the `testing` feature only
/// [`GenesisRecord::verify`] builds one, so code outside this crate cannot
/// build one from a record it did not verify:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::genesis::{GenesisRecord, VerifiedGenesis};
/// fn forge(record: GenesisRecord, genesis_hash: [u8; 32]) -> VerifiedGenesis {
///     VerifiedGenesis { record, genesis_hash }
/// }
/// ```
///
/// `crates/scp-protocol/tests/genesis_record_surface.rs` is the positive
/// control: code outside the crate decodes a record, holds it as verified
/// and builds the held `genesis_hash` and genesis outlet term from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGenesis {
    record: GenesisRecord,
    genesis_hash: [u8; 32],
    /// The first-seen mark of each signature that verified under a key
    /// its signer's log does not list `Compromised`.
    marks: Vec<FirstSeenMark>,
}

impl VerifiedGenesis {
    /// A verified genesis record for tests and fuzz targets, without
    /// verification: spec 25 Vector 101's key-state heads are fixtures that
    /// no key-event log holds.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_testing(record: GenesisRecord) -> Self {
        let genesis_hash = record.genesis_hash();
        Self {
            record,
            genesis_hash,
            marks: Vec::new(),
        }
    }

    /// The first-seen mark of each signature this verification checked
    /// under a key its signer's log does not list `Compromised`
    /// (`09-security-model.md` §9.7.1): an operator signature's binds
    /// `genesis_hash`, the operator and its `key_state_head`, and a
    /// consent's is its `standing_consent_digest`. A member that verifies
    /// the record at first sight records these in its
    /// [`FirstSeenSet`](crate::context::first_seen::FirstSeenSet).
    #[must_use]
    pub fn first_seen_marks(&self) -> &[FirstSeenMark] {
        &self.marks
    }

    /// The record's `genesis_hash`, the value each operator signed.
    #[must_use]
    pub const fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// The verified record.
    #[must_use]
    pub const fn record(&self) -> &GenesisRecord {
        &self.record
    }

    /// The record's genesis `ContextParams` as `c`.
    #[must_use]
    pub const fn params(&self) -> &GenesisParams {
        self.record.params()
    }

    /// The context's `context_id`, from this record's own `genesis_hash`
    /// (§5.16.6 "Context identifier"). A production caller takes the
    /// identifier here and not from [`super::context_id`], whose raw
    /// 32-byte input also accepts a `rest_digest`.
    #[must_use]
    pub fn context_id(&self) -> String {
        context_id(&self.genesis_hash)
    }

    /// The context's MLS group ID, from this record's own `genesis_hash`
    /// and its `c`'s `context_metadata_key` (§5.16.2 "Start"; §5.16.6
    /// check 2). A production caller takes the group ID here and not from
    /// [`super::mls_group_id`], whose raw 32-byte input also accepts a
    /// `rest_digest`.
    #[must_use]
    pub fn mls_group_id(&self) -> [u8; 32] {
        mls_group_id(
            &self.genesis_hash,
            &self.params().params().context_metadata_key,
        )
    }
}

impl GenesisRecord {
    /// Verifies the record as §5.16.6 check 4 states: the standing-pair
    /// validity rule under `check.pair`, then each operator's signature over
    /// `genesis_hash` as log-anchored evidence, then a consent tail's
    /// signature. The strict parsing and check 3's field checks already ran
    /// when the record was built or decoded.
    ///
    /// A signature verifies under the `#active` key that operator's resolved
    /// state lists `Current` at the operator's `key_state_head`, so a later
    /// rotation leaves it valid. A key the chain lists `Compromised`
    /// verifies only when `check.first_seen` holds that signature's mark
    /// (`09-security-model.md` §9.7.1).
    ///
    /// # Errors
    ///
    /// [`GenesisRecordError::OperatorStates`] when `check.operator_states`
    /// does not hold one state per operator. Under
    /// [`PairCheck::NotAPair`], [`GenesisRecordError::PairNotExpected`] for a
    /// record whose `pair_digest` is not zero. Under [`PairCheck::Pair`]:
    /// [`GenesisRecordError::PairExpected`] for a record whose `pair_digest`
    /// is zero, [`GenesisRecordError::PairMembers`],
    /// [`GenesisRecordError::PairDigestMismatch`],
    /// [`GenesisRecordError::OperatorOutsidePair`],
    /// [`GenesisRecordError::ConsentWithIdLoOperator`],
    /// [`GenesisRecordError::ConsentMissing`] and
    /// [`GenesisRecordError::PairEpochRetention`]. Per operator:
    /// [`GenesisRecordError::OperatorStateMismatch`],
    /// [`GenesisRecordError::OperatorKey`],
    /// [`GenesisRecordError::CompromisedUnrecorded`] and
    /// [`GenesisRecordError::OperatorSignature`]. For the consent:
    /// [`GenesisRecordError::ConsentKey`],
    /// [`GenesisRecordError::ConsentCompromisedUnrecorded`] and
    /// [`GenesisRecordError::ConsentSignature`].
    pub fn verify(self, check: GenesisCheck<'_>) -> Result<VerifiedGenesis, GenesisRecordError> {
        let operators = self.operator_set().operators();
        if check.operator_states.len() != operators.len() {
            return Err(GenesisRecordError::OperatorStates {
                expected: operators.len(),
                got: check.operator_states.len(),
            });
        }
        let consent = check_pair(&self, check.pair)?;
        let genesis_hash = self.genesis_hash();
        let signed = genesis_signed_preimage(&self.set_digest(), &self.rest_digest());
        let mut marks = Vec::with_capacity(operators.len() + 1);
        for (index, ((operator, state), (entry, signature))) in operators
            .iter()
            .zip(check.operator_states)
            .zip(self.operators().iter().zip(self.signatures()))
            .enumerate()
        {
            if state.identifier() != operator {
                return Err(GenesisRecordError::OperatorStateMismatch { index });
            }
            let mark = genesis_sig_key(&genesis_hash, operator, &entry.key_state_head);
            let (key, uncompromised) = anchored_key(
                state,
                check.now,
                operator,
                &entry.key_state_head,
                check.first_seen.standing(&mark),
            )
            .map_err(|refusal| match refusal {
                KeyRefusal::Key(error) => GenesisRecordError::OperatorKey { index, error },
                KeyRefusal::CompromisedUnrecorded { from } => {
                    GenesisRecordError::CompromisedUnrecorded { index, from }
                }
            })?;
            composite::verify(
                &key,
                &signed,
                SignatureContext::Active,
                signature.signature(),
            )
            .map_err(|_| GenesisRecordError::OperatorSignature { index })?;
            if uncompromised {
                marks.push(FirstSeenMark::verified(mark));
            }
        }
        if let Some((id_lo, id_lo_state, tail)) = consent {
            let digest = standing_consent_digest(&genesis_hash, &id_lo, &tail.key_state_head);
            let (key, uncompromised) = anchored_key(
                id_lo_state,
                check.now,
                &id_lo,
                &tail.key_state_head,
                check.first_seen.standing(&digest),
            )
            .map_err(|refusal| match refusal {
                KeyRefusal::Key(error) => GenesisRecordError::ConsentKey(error),
                KeyRefusal::CompromisedUnrecorded { from } => {
                    GenesisRecordError::ConsentCompromisedUnrecorded { from }
                }
            })?;
            composite::verify(
                &key,
                &standing_consent_preimage(&genesis_hash, &id_lo, &tail.key_state_head),
                SignatureContext::Active,
                tail.consent.signature(),
            )
            .map_err(|_| GenesisRecordError::ConsentSignature)?;
            if uncompromised {
                marks.push(FirstSeenMark::verified(digest));
            }
        }
        Ok(VerifiedGenesis {
            record: self,
            genesis_hash,
            marks,
        })
    }
}

/// Why a signer's key could not be used, before the caller names the
/// signer in its own variant.
enum KeyRefusal {
    Key(AnchoredKeyError),
    CompromisedUnrecorded { from: u64 },
}

/// The `#active` key `signer`'s resolved `state` lists `Current` at
/// `key_state_head`, with whether the chain leaves it uncompromised;
/// refused when the chain lists it `Compromised` and the verifier holds no
/// first-seen record of the signature (§9.7.1).
fn anchored_key(
    state: &ResolvedState,
    now: SystemTime,
    signer: &Identifier,
    key_state_head: &[u8; 32],
    first_seen: FirstSeen,
) -> Result<(CompositePublicKey, bool), KeyRefusal> {
    match (
        FreshState::check(state, now)
            .and_then(|fresh| active_at(&fresh, signer, key_state_head))
            .map_err(KeyRefusal::Key)?,
        first_seen,
    ) {
        (AnchoredKey::Uncompromised(key), _) => Ok((key, true)),
        (AnchoredKey::Compromised { key, .. }, FirstSeen::Recorded) => Ok((key, false)),
        (AnchoredKey::Compromised { from, .. }, FirstSeen::Unrecorded) => {
            Err(KeyRefusal::CompromisedUnrecorded { from })
        }
    }
}

/// The standing-pair validity rule (§5.16.6 "Standing pair", §5.15.8 gate
/// (a0)) under `pair`. Returns `id_lo`, its state and the consent tail when
/// the record carries one, whose signature the caller verifies after the
/// operators'.
fn check_pair<'a>(
    record: &'a GenesisRecord,
    pair: PairCheck<'a>,
) -> Result<Option<(Identifier, &'a ResolvedState, &'a ConsentTail)>, GenesisRecordError> {
    let digest = record.pair_digest();
    let founds_pair = digest != [0; 32];
    let (members, id_lo_state) = match pair {
        PairCheck::NotAPair if founds_pair => return Err(GenesisRecordError::PairNotExpected),
        PairCheck::NotAPair => return Ok(None),
        PairCheck::Pair { .. } if !founds_pair => return Err(GenesisRecordError::PairExpected),
        PairCheck::Pair {
            members,
            id_lo_state,
        } => (members, id_lo_state),
    };
    let [a, b] = members;
    let (id_lo, id_hi) = if a.as_bytes() < b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let expected = pair_digest(&id_lo, &id_hi).ok_or(GenesisRecordError::PairMembers)?;
    if id_lo_state.identifier() != &id_lo {
        return Err(GenesisRecordError::PairMembers);
    }
    if digest != expected {
        return Err(GenesisRecordError::PairDigestMismatch);
    }
    let operators = record.operator_set().operators();
    if let Some(index) = operators
        .iter()
        .position(|operator| *operator != id_lo && *operator != id_hi)
    {
        return Err(GenesisRecordError::OperatorOutsidePair { index });
    }
    let consent = match (operators.contains(&id_lo), record.consent()) {
        (true, Some(_)) => return Err(GenesisRecordError::ConsentWithIdLoOperator),
        (false, None) => return Err(GenesisRecordError::ConsentMissing),
        (true, None) => None,
        (false, Some(tail)) => Some((id_lo, id_lo_state, tail)),
    };
    let epoch_retention = record.params().params().epoch_retention;
    if epoch_retention != STANDING_PAIR_EPOCH_RETENTION {
        return Err(GenesisRecordError::PairEpochRetention {
            epoch_retention: epoch_retention.get(),
        });
    }
    Ok(consent)
}
