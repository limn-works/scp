//! Tests of the genesis record's verification (`05-contexts.md` §5.16.6
//! "Who signs", "Standing pair", check 4; §5.15.8) and of the values a
//! verified record gives.
//!
//! Operators are `test_kel` identities whose `key_state_head` is on their
//! logs, so each signature verifies through the log-anchored path; spec 25
//! Vector 101's heads are fixtures that no log holds, so its signatures are
//! checked under its §25.2 keys alone. Pair and consent digests are
//! assembled here from the §5.16.6 grammar, not taken from the functions
//! under test.

use std::num::NonZeroU32;
use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{DID, Identifier, KeyCondition};
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::record_tests::{
    VECTOR_101_ADMIN_SEED, VECTOR_101_MEMBER_SEED, vector_101_record, vector_111_params,
};
use super::*;
use crate::context::first_seen::FirstSeenSet;
use crate::context::outlets::{HeldGenesisOutletTerm, OutletContext, OutletRegistrationHeader};
use crate::context::params::{ContextMetadataKey, ContextParams, GenesisParams, VECTOR_111_C};
use crate::context::submission::{
    CheckInput, HeaderField, HeldGenesis, SenderRole, Submission, SubmissionError, SubmissionKind,
};
use crate::context::test_fixtures::{TestOperator, sign_active, two_operators};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::forgeries::Forgery;
use crate::test_kel;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// `ContextParams::for_test` with `creator` as its single admin and `edit`
/// applied, as `c`.
fn params_for(
    creator: Identifier,
    edit: impl FnOnce(&mut ContextParams),
) -> TestResult<GenesisParams> {
    let mut params = ContextParams::for_test_by(&DID::from(creator.to_string()));
    edit(&mut params);
    Ok(GenesisParams::encode(&params)?)
}

/// An unsigned record over `operators`, given in ascending byte order, each
/// at its log's head: `creator` the admin and leaf operator, every other
/// operator a member, threshold 1.
fn unsigned_with(
    operators: &[&TestOperator],
    creator: Identifier,
    pair_digest: [u8; 32],
    params: GenesisParams,
) -> TestResult<UnsignedGenesis> {
    let identifiers: Vec<Identifier> = operators.iter().map(|op| op.operator()).collect();
    let entries = operators
        .iter()
        .map(|op| GenesisOperator {
            key_state_head: op.id.head,
            role: if op.operator() == creator {
                "admin"
            } else {
                "member"
            }
            .to_owned(),
        })
        .collect();
    Ok(UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: OperatorSet::new(1, &identifiers, creator)?,
        params,
        operators: entries,
        creator,
        pair_digest,
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: [0x4e; 32],
    })?)
}

/// [`unsigned_with`] under [`params_for`] with no edit.
fn unsigned(
    operators: &[&TestOperator],
    creator: Identifier,
    pair_digest: [u8; 32],
) -> TestResult<UnsignedGenesis> {
    unsigned_with(
        operators,
        creator,
        pair_digest,
        params_for(creator, |_| {})?,
    )
}

/// `test_kel`'s key of `seed` signing `preimage` whole under
/// `SCP-ACTIVE-SIGNATURE-V1`.
fn sign(seed: u8, preimage: &[u8]) -> TestResult<ScpSignature> {
    sign_active(seed, preimage)
}

/// Whether `signature` verifies under `seed`'s public key over `preimage`
/// under `SCP-ACTIVE-SIGNATURE-V1`.
fn verifies(seed: u8, preimage: &[u8], signature: &ScpSignature) -> TestResult<bool> {
    Ok(composite::verify(
        &test_kel::public_key(seed)?,
        preimage,
        SignatureContext::Active,
        signature.signature(),
    )
    .is_ok())
}

/// `unsigned` signed over the preimage of its `genesis_hash` by the
/// `#active` key of each of `signers`, in order, with `consent`.
fn signed(
    unsigned: UnsignedGenesis,
    signers: &[&TestOperator],
    consent: Option<ConsentTail>,
) -> TestResult<GenesisRecord> {
    let preimage = unsigned.signed_preimage();
    let signatures = signers
        .iter()
        .map(|op| sign(op.active, &preimage))
        .collect::<TestResult<Vec<_>>>()?;
    Ok(unsigned.into_record(signatures, consent)?)
}

/// SHA-256(`"SCP-STANDING-PAIR-V1:"` ‖ `lo` ‖ `hi`), assembled here.
fn pair_digest_of(lo: &TestOperator, hi: &TestOperator) -> [u8; 32] {
    let mut preimage = b"SCP-STANDING-PAIR-V1:".to_vec();
    preimage.extend_from_slice(lo.operator().as_bytes());
    preimage.extend_from_slice(hi.operator().as_bytes());
    Sha256::digest(&preimage).into()
}

/// `"SCP-STANDING-CONSENT-V1:"` ‖ `genesis_hash` ‖ `id_lo` ‖
/// `key_state_head`, the consent's signed preimage, assembled here.
fn consent_preimage_of(
    genesis_hash: &[u8; 32],
    id_lo: &Identifier,
    key_state_head: &[u8; 32],
) -> Vec<u8> {
    let mut preimage = b"SCP-STANDING-CONSENT-V1:".to_vec();
    preimage.extend_from_slice(genesis_hash);
    preimage.extend_from_slice(id_lo.as_bytes());
    preimage.extend_from_slice(key_state_head);
    preimage
}

/// `id_lo`'s consent tail at its log's head over `unsigned`'s
/// `genesis_hash`, signed by `signer`'s `#active` key.
fn consent_by(
    signer: &TestOperator,
    id_lo: &TestOperator,
    unsigned: &UnsignedGenesis,
) -> TestResult<ConsentTail> {
    let preimage = consent_preimage_of(&unsigned.genesis_hash(), &id_lo.operator(), &id_lo.id.head);
    assert_eq!(
        standing_consent_preimage(&unsigned.genesis_hash(), &id_lo.operator(), &id_lo.id.head),
        preimage
    );
    Ok(ConsentTail {
        key_state_head: id_lo.id.head,
        consent: sign(signer.active, &preimage)?,
    })
}

/// A verifier's first-seen set that holds no record.
const NO_RECORDS: &FirstSeenSet = &FirstSeenSet::new();

/// A set holding the first-seen marks `verified` returned.
fn recorded(verified: &VerifiedGenesis) -> FirstSeenSet {
    let mut set = FirstSeenSet::new();
    for mark in verified.first_seen_marks() {
        set.record(*mark);
    }
    set
}

/// A check against `states` with no pair and no first-seen record.
fn not_a_pair(states: &[ResolvedState]) -> GenesisCheck<'_> {
    GenesisCheck {
        now: SystemTime::now(),
        operator_states: states,
        first_seen: NO_RECORDS,
        pair: PairCheck::NotAPair,
    }
}

/// A check against `states` for the pair `lo`, `hi`, with `lo_state` as
/// `id_lo`'s state, the members given high first.
fn as_pair<'a>(
    states: &'a [ResolvedState],
    lo: &TestOperator,
    hi: &TestOperator,
    lo_state: &'a ResolvedState,
) -> GenesisCheck<'a> {
    GenesisCheck {
        now: SystemTime::now(),
        operator_states: states,
        first_seen: NO_RECORDS,
        pair: PairCheck::Pair {
            members: [hi.operator(), lo.operator()],
            id_lo_state: lo_state,
        },
    }
}

/// Two operators, ascending, and a third identity.
fn three() -> TestResult<([TestOperator; 2], TestOperator)> {
    Ok((two_operators(0x10, 0x20)?, TestOperator::new(0x30)?))
}

/// Vector 101's two signatures verify over the preimage of its
/// `genesis_hash` (`"SCP-CONTEXT-GENESIS-V1:"` ‖ `set_digest` ‖
/// `rest_digest`) under `SCP-ACTIVE-SIGNATURE-V1`, the member's under its
/// key and the admin's under its, and not under each other's, nor over the
/// 32-byte `genesis_hash` itself.
#[test]
fn vector_101_signatures_verify_over_the_genesis_preimage() -> TestResult {
    let record = vector_101_record()?;
    let preimage = genesis_signed_preimage(&record.set_digest(), &record.rest_digest());
    let [member_sig, admin_sig] = record.signatures() else {
        return Err("Vector 101 carries two signatures".into());
    };
    assert!(verifies(VECTOR_101_MEMBER_SEED, &preimage, member_sig)?);
    assert!(verifies(VECTOR_101_ADMIN_SEED, &preimage, admin_sig)?);
    assert!(!verifies(VECTOR_101_ADMIN_SEED, &preimage, member_sig)?);
    assert!(!verifies(VECTOR_101_MEMBER_SEED, &preimage, admin_sig)?);
    assert!(!verifies(
        VECTOR_101_ADMIN_SEED,
        &record.genesis_hash(),
        admin_sig
    )?);
    Ok(())
}

/// Criterion 3: a two-operator record whose signatures each verify under
/// the signer's `#active` key at its `key_state_head` verifies, and the
/// verified record keeps the record's `genesis_hash`.
#[test]
fn operator_signatures_verify_log_anchored() -> TestResult {
    let ([a, b], _) = three()?;
    let record = signed(unsigned(&[&a, &b], a.operator(), [0; 32])?, &[&a, &b], None)?;
    let hash = record.genesis_hash();
    let states = [a.state()?, b.state()?];
    let verified = record.clone().verify(not_a_pair(&states))?;
    assert_eq!(verified.genesis_hash(), hash);
    assert_eq!(verified.record(), &record);
    assert_eq!(verified.params(), record.params());
    Ok(())
}

/// Criterion 3: operator 1's signature made by a third identity's key is
/// refused, although that key verifies it.
///
/// Mutant killed: a verifier that accepts a signature that any key the
/// caller handed in verifies.
#[test]
fn signature_by_unnamed_key_is_rejected() -> TestResult {
    let ([a, b], third) = three()?;
    let unsigned = unsigned(&[&a, &b], a.operator(), [0; 32])?;
    let preimage = unsigned.signed_preimage();
    let forged = sign(third.active, &preimage)?;
    assert!(verifies(third.active, &preimage, &forged)?);
    let record = unsigned.into_record(vec![sign(a.active, &preimage)?, forged], None)?;
    let states = [a.state()?, b.state()?];
    assert_eq!(
        record.verify(not_a_pair(&states)),
        Err(GenesisRecordError::OperatorSignature { index: 1 })
    );
    Ok(())
}

/// Operator 1's signature made by its own `#active` key as `forgery` over
/// the record's preimage is refused, where its genuine signature verifies
/// (`09-security-model.md` §9.5: the whole preimage under
/// `SCP-ACTIVE-SIGNATURE-V1`, never a digest of it, and both parts).
fn operator_signature_forgery_is_rejected(forgery: Forgery) -> TestResult {
    let ([a, b], _) = three()?;
    let unsigned = unsigned(&[&a, &b], a.operator(), [0; 32])?;
    let preimage = unsigned.signed_preimage();
    let first = sign(a.active, &preimage)?;
    let states = [a.state()?, b.state()?];
    let genuine = unsigned
        .clone()
        .into_record(vec![first.clone(), sign(b.active, &preimage)?], None)?;
    assert!(genuine.verify(not_a_pair(&states)).is_ok());
    let forged = forgery.sign(
        &test_kel::key(b.active)?,
        &preimage,
        SignatureContext::Active,
    )?;
    let record = unsigned.into_record(vec![first, forged], None)?;
    assert_eq!(
        record.verify(not_a_pair(&states)),
        Err(GenesisRecordError::OperatorSignature { index: 1 }),
        "{forgery:?}"
    );
    Ok(())
}

/// Operator 1's signature over the preimage's SHA-256 is refused.
///
/// Mutant killed: the verifier hashing the preimage first.
#[test]
fn operator_signature_over_digest_is_rejected() -> TestResult {
    operator_signature_forgery_is_rejected(Forgery::OverDigest)
}

/// Operator 1's signature under another context string is refused.
///
/// Mutant killed: the verifier verifying under `SignatureContext::Host`.
#[test]
fn operator_signature_under_other_context_is_rejected() -> TestResult {
    operator_signature_forgery_is_rejected(Forgery::OtherContext)
}

/// Operator 1's signature whose P-384 part alone verifies is refused.
#[test]
fn operator_signature_p384_part_only_is_rejected() -> TestResult {
    operator_signature_forgery_is_rejected(Forgery::P384Only)
}

/// A state of another identity in operator 1's place is refused before its
/// key is read, even when that identity's key made the signature.
#[test]
fn operator_state_of_another_identity_is_rejected() -> TestResult {
    let ([a, b], third) = three()?;
    let unsigned = unsigned(&[&a, &b], a.operator(), [0; 32])?;
    let preimage = unsigned.signed_preimage();
    let record = unsigned.into_record(
        vec![sign(a.active, &preimage)?, sign(third.active, &preimage)?],
        None,
    )?;
    let states = [a.state()?, third.state()?];
    assert_eq!(
        record.verify(not_a_pair(&states)),
        Err(GenesisRecordError::OperatorStateMismatch { index: 1 })
    );
    Ok(())
}

/// One state for two operators, and three, are each refused.
#[test]
fn operator_states_count_must_match() -> TestResult {
    let ([a, b], third) = three()?;
    let record = signed(unsigned(&[&a, &b], a.operator(), [0; 32])?, &[&a, &b], None)?;
    let one = [a.state()?];
    assert_eq!(
        record.clone().verify(not_a_pair(&one)),
        Err(GenesisRecordError::OperatorStates {
            expected: 2,
            got: 1
        })
    );
    let three_states = [a.state()?, b.state()?, third.state()?];
    assert_eq!(
        record.verify(not_a_pair(&three_states)),
        Err(GenesisRecordError::OperatorStates {
            expected: 2,
            got: 3
        })
    );
    Ok(())
}

/// A `key_state_head` that names no event of the operator's chain is
/// refused with the key reader's error.
#[test]
fn head_off_the_operators_chain_is_rejected() -> TestResult {
    let ([a, b], _) = three()?;
    let mut b_elsewhere = b.clone();
    b_elsewhere.id.head = [0x77; 32];
    let record = signed(
        unsigned(&[&a, &b_elsewhere], a.operator(), [0; 32])?,
        &[&a, &b],
        None,
    )?;
    let states = [a.state()?, b.state()?];
    assert_eq!(
        record.verify(not_a_pair(&states)),
        Err(GenesisRecordError::OperatorKey {
            index: 1,
            error: AnchoredKeyError::HeadNotOnChain
        })
    );
    Ok(())
}

/// A signature made before its operator rotated `#active` still verifies,
/// under the key `Current` at the record's `key_state_head`.
///
/// Mutant killed: reading the key at the head of the operator's log.
#[test]
fn signature_after_rotation_verifies_at_key_state_head() -> TestResult {
    let ([a, b], _) = three()?;
    let record = signed(unsigned(&[&a, &b], a.operator(), [0; 32])?, &[&a, &b], None)?;
    let rotated = b.id.clone().rotate(0x26)?;
    assert_ne!(rotated.head, b.id.head);
    let states = [a.state()?, rotated.resolved()?];
    assert_eq!(
        record.clone().verify(not_a_pair(&states))?.record(),
        &record
    );
    Ok(())
}

/// A signature under a key the operator's chain later lists `Compromised`
/// verifies only for a verifier that holds a first-seen record of that
/// signature, one its own verification before the mark returned
/// (`09-security-model.md` §9.7.1). The marks of one record's signatures
/// admit no signature of another record under the same key.
#[test]
fn compromised_key_needs_first_seen() -> TestResult {
    let ([a, b], _) = three()?;
    let record = signed(unsigned(&[&a, &b], a.operator(), [0; 32])?, &[&a, &b], None)?;
    let before = [a.state()?, b.state()?];
    let seen = recorded(&record.clone().verify(not_a_pair(&before))?);
    assert_eq!(seen.len(), 2);
    let dropped =
        a.id.clone()
            .rotate_dropping(0x16, KeyCondition::Compromised)?;
    let states = [dropped.resolved()?, b.state()?];
    assert_eq!(
        record.clone().verify(not_a_pair(&states)),
        Err(GenesisRecordError::CompromisedUnrecorded { index: 0, from: 2 })
    );
    let check = GenesisCheck {
        first_seen: &seen,
        ..not_a_pair(&states)
    };
    let verified = record.clone().verify(check)?;
    assert_eq!(verified.record(), &record);
    // Only b's signature verified under a key its log leaves uncompromised.
    assert_eq!(verified.first_seen_marks().len(), 1);
    let other = signed(unsigned(&[&a, &b], b.operator(), [0; 32])?, &[&a, &b], None)?;
    assert_ne!(other.genesis_hash(), record.genesis_hash());
    assert_eq!(
        other.verify(check),
        Err(GenesisRecordError::CompromisedUnrecorded { index: 0, from: 2 })
    );
    Ok(())
}

/// A pair record whose one operator is `id_hi` verifies with `id_lo`'s
/// consent, signed over the standing consent digest at `id_lo`'s
/// `key_state_head`; one whose operators include `id_lo` verifies without a
/// tail, with one operator and with both.
#[test]
fn pair_consent_verifies_log_anchored() -> TestResult {
    let ([lo, hi], _) = three()?;
    let digest = pair_digest_of(&lo, &hi);
    let (lo_state, hi_state) = (lo.state()?, hi.state()?);

    let unsigned_hi = unsigned(&[&hi], hi.operator(), digest)?;
    let tail = consent_by(&lo, &lo, &unsigned_hi)?;
    let record = signed(unsigned_hi, &[&hi], Some(tail.clone()))?;
    let states = [hi.state()?];
    let verified = record.verify(as_pair(&states, &lo, &hi, &lo_state))?;
    assert_eq!(verified.record().consent(), Some(&tail));

    let lo_only = signed(unsigned(&[&lo], lo.operator(), digest)?, &[&lo], None)?;
    let states = [lo.state()?];
    lo_only.verify(as_pair(&states, &lo, &hi, &lo_state))?;

    let both = signed(
        unsigned(&[&lo, &hi], lo.operator(), digest)?,
        &[&lo, &hi],
        None,
    )?;
    let states = [lo.state()?, hi_state];
    both.verify(as_pair(&states, &lo, &hi, &lo_state))?;
    Ok(())
}

/// Criterion 7: a pair record whose operators include `id_lo` and that
/// carries a consent tail is refused.
#[test]
fn pair_record_with_id_lo_operator_and_consent_is_rejected() -> TestResult {
    let ([lo, hi], _) = three()?;
    let unsigned = unsigned(&[&lo], lo.operator(), pair_digest_of(&lo, &hi))?;
    let tail = consent_by(&lo, &lo, &unsigned)?;
    let record = signed(unsigned, &[&lo], Some(tail))?;
    let (states, lo_state) = ([lo.state()?], lo.state()?);
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::ConsentWithIdLoOperator)
    );
    Ok(())
}

/// Criterion 7: a pair record whose operators exclude `id_lo` and that has
/// no consent tail is refused.
#[test]
fn pair_record_without_id_lo_and_without_consent_is_rejected() -> TestResult {
    let ([lo, hi], _) = three()?;
    let record = signed(
        unsigned(&[&hi], hi.operator(), pair_digest_of(&lo, &hi))?,
        &[&hi],
        None,
    )?;
    let (states, lo_state) = ([hi.state()?], lo.state()?);
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::ConsentMissing)
    );
    Ok(())
}

/// Criterion 7: a pair record whose `c` carries `epoch_retention` 7 is
/// refused; the same record with 8 verifies.
#[test]
fn pair_record_with_epoch_retention_7_is_rejected() -> TestResult {
    let ([lo, hi], _) = three()?;
    let digest = pair_digest_of(&lo, &hi);
    let with = |retention: u32| -> TestResult<GenesisRecord> {
        let params = params_for(lo.operator(), |p| {
            p.epoch_retention = NonZeroU32::new(retention).unwrap_or(NonZeroU32::MIN);
        })?;
        signed(
            unsigned_with(&[&lo], lo.operator(), digest, params)?,
            &[&lo],
            None,
        )
    };
    let (states, lo_state) = ([lo.state()?], lo.state()?);
    assert_eq!(
        with(7)?.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::PairEpochRetention { epoch_retention: 7 })
    );
    with(8)?.verify(as_pair(&states, &lo, &hi, &lo_state))?;
    Ok(())
}

/// A pair record whose `pair_digest` is over another pair than the one the
/// checker holds is refused (§5.15.8 gate (a0)).
#[test]
fn pair_record_with_other_pair_digest_is_rejected() -> TestResult {
    let ([lo, hi], third) = three()?;
    let other = if lo.operator().as_bytes() < third.operator().as_bytes() {
        pair_digest_of(&lo, &third)
    } else {
        pair_digest_of(&third, &lo)
    };
    let record = signed(unsigned(&[&lo], lo.operator(), other)?, &[&lo], None)?;
    let (states, lo_state) = ([lo.state()?], lo.state()?);
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::PairDigestMismatch)
    );
    Ok(())
}

/// A pair record that lists an operator neither `id_lo` nor `id_hi` is
/// refused (§5.15.8 "Who instantiates", §5.16.6 "Standing pair").
#[test]
fn pair_record_with_outside_operator_is_rejected() -> TestResult {
    let ([lo, hi], third) = three()?;
    let (ops, third_at) = if lo.operator().as_bytes() < third.operator().as_bytes() {
        ([&lo, &third], 1)
    } else {
        ([&third, &lo], 0)
    };
    let record = signed(
        unsigned(&ops, lo.operator(), pair_digest_of(&lo, &hi))?,
        &ops,
        None,
    )?;
    let states = [ops[0].state()?, ops[1].state()?];
    let lo_state = lo.state()?;
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::OperatorOutsidePair { index: third_at })
    );
    Ok(())
}

/// A consent signed by `id_hi`'s key in place of `id_lo`'s is refused, and
/// so is `id_lo`'s signature over another `genesis_hash`.
#[test]
fn consent_by_other_key_is_rejected() -> TestResult {
    let ([lo, hi], _) = three()?;
    let digest = pair_digest_of(&lo, &hi);
    let (states, lo_state) = ([hi.state()?], lo.state()?);

    let unsigned_hi = unsigned(&[&hi], hi.operator(), digest)?;
    let by_hi = consent_by(&hi, &lo, &unsigned_hi)?;
    let record = signed(unsigned_hi, &[&hi], Some(by_hi))?;
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::ConsentSignature)
    );

    let unsigned_hi = unsigned(&[&hi], hi.operator(), digest)?;
    let wrong = ConsentTail {
        key_state_head: lo.id.head,
        consent: sign(
            lo.active,
            &consent_preimage_of(&[0x09; 32], &lo.operator(), &lo.id.head),
        )?,
    };
    let record = signed(unsigned_hi, &[&hi], Some(wrong))?;
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::ConsentSignature)
    );
    Ok(())
}

/// `id_lo`'s consent made by its own key as `forgery` over the consent's
/// preimage is refused (`09-security-model.md` §9.5).
fn consent_forgery_is_rejected(forgery: Forgery) -> TestResult {
    let ([lo, hi], _) = three()?;
    let (states, lo_state) = ([hi.state()?], lo.state()?);
    let unsigned_hi = unsigned(&[&hi], hi.operator(), pair_digest_of(&lo, &hi))?;
    let preimage = consent_preimage_of(&unsigned_hi.genesis_hash(), &lo.operator(), &lo.id.head);
    let forged = ConsentTail {
        key_state_head: lo.id.head,
        consent: forgery.sign(
            &test_kel::key(lo.active)?,
            &preimage,
            SignatureContext::Active,
        )?,
    };
    let record = signed(unsigned_hi, &[&hi], Some(forged))?;
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::ConsentSignature),
        "{forgery:?}"
    );
    Ok(())
}

/// `id_lo`'s consent over the consent preimage's SHA-256 is refused.
///
/// Mutant killed: the consent verifier hashing the preimage first.
#[test]
fn consent_over_its_digest_is_rejected() -> TestResult {
    consent_forgery_is_rejected(Forgery::OverDigest)
}

/// `id_lo`'s consent under another context string is refused.
#[test]
fn consent_under_other_context_is_rejected() -> TestResult {
    consent_forgery_is_rejected(Forgery::OtherContext)
}

/// `id_lo`'s consent whose P-384 part alone verifies is refused.
#[test]
fn consent_p384_part_only_is_rejected() -> TestResult {
    consent_forgery_is_rejected(Forgery::P384Only)
}

/// A consent at a `key_state_head` off `id_lo`'s chain is refused with the
/// key reader's error, and a consent key `id_lo`'s chain later lists
/// `Compromised` verifies only under a first-seen record.
#[test]
fn consent_key_is_read_log_anchored() -> TestResult {
    let ([lo, hi], _) = three()?;
    let digest = pair_digest_of(&lo, &hi);
    let states = [hi.state()?];

    let unsigned_hi = unsigned(&[&hi], hi.operator(), digest)?;
    let mut off_chain = consent_by(&lo, &lo, &unsigned_hi)?;
    off_chain.key_state_head = [0x78; 32];
    let record = signed(unsigned_hi, &[&hi], Some(off_chain))?;
    let lo_state = lo.state()?;
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::ConsentKey(
            AnchoredKeyError::HeadNotOnChain
        ))
    );

    let unsigned_hi = unsigned(&[&hi], hi.operator(), digest)?;
    let tail = consent_by(&lo, &lo, &unsigned_hi)?;
    let record = signed(unsigned_hi, &[&hi], Some(tail))?;
    let seen = recorded(
        &record
            .clone()
            .verify(as_pair(&states, &lo, &hi, &lo_state))?,
    );
    assert_eq!(seen.len(), 2);
    let dropped = lo
        .id
        .clone()
        .rotate_dropping(0x16, KeyCondition::Compromised)?
        .resolved()?;
    assert_eq!(
        record.clone().verify(as_pair(&states, &lo, &hi, &dropped)),
        Err(GenesisRecordError::ConsentCompromisedUnrecorded { from: 2 })
    );
    let check = GenesisCheck {
        first_seen: &seen,
        ..as_pair(&states, &lo, &hi, &dropped)
    };
    record.verify(check)?;
    Ok(())
}

/// Ruling S3: a verifier that checks no pair refuses a pair record, and one
/// that checks a pair refuses a record that founds none.
#[test]
fn not_a_pair_check_refuses_pair_record() -> TestResult {
    let ([lo, hi], _) = three()?;
    let record = signed(
        unsigned(&[&lo], lo.operator(), pair_digest_of(&lo, &hi))?,
        &[&lo],
        None,
    )?;
    let states = [lo.state()?];
    assert_eq!(
        record.verify(not_a_pair(&states)),
        Err(GenesisRecordError::PairNotExpected)
    );
    Ok(())
}

/// A pair check against a record whose `pair_digest` is zero is refused.
#[test]
fn pair_check_refuses_non_pair_record() -> TestResult {
    let ([lo, hi], _) = three()?;
    let record = signed(unsigned(&[&lo], lo.operator(), [0; 32])?, &[&lo], None)?;
    let (states, lo_state) = ([lo.state()?], lo.state()?);
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &lo_state)),
        Err(GenesisRecordError::PairExpected)
    );
    Ok(())
}

/// A pair check that names one identifier twice, or hands in `id_hi`'s
/// state as `id_lo`'s, is refused.
#[test]
fn pair_check_refuses_malformed_pair() -> TestResult {
    let ([lo, hi], _) = three()?;
    let record = signed(
        unsigned(&[&lo], lo.operator(), pair_digest_of(&lo, &hi))?,
        &[&lo],
        None,
    )?;
    let (states, lo_state, hi_state) = ([lo.state()?], lo.state()?, hi.state()?);
    let twice = GenesisCheck {
        pair: PairCheck::Pair {
            members: [lo.operator(), lo.operator()],
            id_lo_state: &lo_state,
        },
        ..not_a_pair(&states)
    };
    assert_eq!(
        record.clone().verify(twice),
        Err(GenesisRecordError::PairMembers)
    );
    assert_eq!(
        record.verify(as_pair(&states, &lo, &hi, &hi_state)),
        Err(GenesisRecordError::PairMembers)
    );
    Ok(())
}

/// `standing_consent_digest` hashes the 120-byte preimage: the 24-byte
/// separator, `genesis_hash`, `id_lo` and `key_state_head`.
#[test]
fn standing_consent_digest_hashes_its_preimage() {
    let id_lo = Identifier::from_bytes([0x31; 32]);
    let mut preimage = b"SCP-STANDING-CONSENT-V1:".to_vec();
    preimage.extend_from_slice(&[0x41; 32]);
    preimage.extend_from_slice(&[0x31; 32]);
    preimage.extend_from_slice(&[0x51; 32]);
    assert_eq!(preimage.len(), 120);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(
        standing_consent_digest(&[0x41; 32], &id_lo, &[0x51; 32]),
        expected
    );
}

/// `pair_digest` hashes the lower identifier first in either argument
/// order, and refuses one identifier twice.
#[test]
fn pair_digest_sorts_and_refuses_equal_members() {
    let lo = Identifier::from_bytes([0x31; 32]);
    let hi = Identifier::from_bytes([0x32; 32]);
    let mut preimage = b"SCP-STANDING-PAIR-V1:".to_vec();
    preimage.extend_from_slice(&[0x31; 32]);
    preimage.extend_from_slice(&[0x32; 32]);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(pair_digest(&lo, &hi), Some(expected));
    assert_eq!(pair_digest(&hi, &lo), Some(expected));
    assert_eq!(pair_digest(&lo, &lo), None);
}

/// `VerifiedGenesis::context_id` and `mls_group_id` equal the free
/// functions over the record's own `genesis_hash`, Vector 101's values
/// among them, and differ from those over its `rest_digest`.
///
/// Mutant killed: either accessor computing over `rest_digest`.
#[test]
fn verified_genesis_derives_its_ids_from_its_genesis_hash() -> TestResult {
    let record = vector_101_record()?;
    let hash = record.genesis_hash();
    let rest = record.rest_digest();
    let key = record.params().params().context_metadata_key.clone();
    let verified = VerifiedGenesis::for_testing(record);
    assert_eq!(verified.context_id(), context_id(&hash));
    assert_eq!(
        verified.context_id(),
        "ctx-2dd43cdeca7275f33b63f803002cf0b690c0afc37f34c088c4ec69fdced1d9bd"
    );
    assert_ne!(verified.context_id(), context_id(&rest));
    assert_eq!(verified.mls_group_id(), mls_group_id(&hash, &key));
    assert_eq!(
        hex::encode(verified.mls_group_id()),
        "de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd1"
    );
    assert_ne!(verified.mls_group_id(), mls_group_id(&rest, &key));
    Ok(())
}

/// Criterion 6 through the verified record: two records whose `c` differ
/// only in `context_metadata_key` verify to two group IDs.
#[test]
fn verified_records_differing_only_in_metadata_key_give_different_group_ids() -> TestResult {
    let ([a, b], _) = three()?;
    let states = [a.state()?, b.state()?];
    let group_id = |key: [u8; 32]| -> TestResult<[u8; 32]> {
        let params = params_for(a.operator(), |p| {
            p.context_metadata_key = ContextMetadataKey::from_bytes(key);
        })?;
        let record = signed(
            unsigned_with(&[&a, &b], a.operator(), [0; 32], params)?,
            &[&a, &b],
            None,
        )?;
        Ok(record.verify(not_a_pair(&states))?.mls_group_id())
    };
    assert_ne!(group_id([0x11; 32])?, group_id([0x12; 32])?);
    assert_eq!(group_id([0x11; 32])?, group_id([0x11; 32])?);
    Ok(())
}

/// Vector 101's `set_digest`, which Vector 111's genesis term reads.
const VECTOR_101_SET_DIGEST: &str =
    "0478b4ae56341b01a2b401bafb14d7272749104e4f3541a16f4751cc28fd4130";

/// Vector 111's `rest_digest_0`.
const VECTOR_111_REST_DIGEST_0: &str =
    "1ae3ca9865052c0ac84fc8673c1ccf677ccbf7c1de6d6236876b123aab7200a0";

fn hex32(text: &str) -> TestResult<[u8; 32]> {
    Ok(hex::decode(text)?.try_into().map_err(|_| "not 32 bytes")?)
}

/// Vector 111's genesis outlet header: the one entry of its `c`'s
/// `outlets`, read out of `c`.
fn vector_111_header() -> TestResult<OutletRegistrationHeader> {
    let c: serde_json::Value = serde_json::from_str(VECTOR_111_C)?;
    let entry = c
        .get("outlets")
        .and_then(|outlets| outlets.get(0))
        .and_then(serde_json::Value::as_str)
        .ok_or("Vector 111's c lists one outlet")?;
    Ok(OutletRegistrationHeader::decode(&hex::decode(entry)?)?)
}

/// Vector 101's record, decoded under Vector 111's `c`, held as verified.
fn vector_101_verified() -> TestResult<VerifiedGenesis> {
    let bytes = vector_101_record()?.encode().to_vec();
    Ok(VerifiedGenesis::for_testing(GenesisRecord::decode(
        &bytes,
        vector_111_params()?,
    )?))
}

/// A reseat request that passes every header check of `Submission::check`
/// (§5.12.3.4), naming `genesis_hash`: its `side` is written out from the
/// grammar with a 5-byte key package.
fn reseat_naming(genesis_hash: [u8; 32]) -> Submission {
    let sender = [0x33; 32];
    let mut side = sender.to_vec();
    side.extend_from_slice(&4u32.to_be_bytes());
    side.extend_from_slice(&11u64.to_be_bytes());
    side.extend_from_slice(&[0xad; 32]);
    side.extend_from_slice(&2u64.to_be_bytes());
    side.extend_from_slice(&5u32.to_be_bytes());
    side.extend_from_slice(b"kpkg!");
    side.extend_from_slice(&[0x51; 64]);
    Submission {
        kind: SubmissionKind::ReseatRequest,
        genesis_hash,
        sender: Identifier::from_bytes(sender),
        leaf_index: 4,
        sender_seq: 0,
        side,
        mls: Vec::new(),
    }
}

/// Criterion 8: the verified record yields the held `genesis_hash` that
/// `Submission::check` takes; a submission naming it passes, and one
/// naming another context is refused with reason 11.
///
/// Mutant killed: `HeldGenesis::from_verified` holding the record's
/// `rest_digest`.
#[test]
fn held_genesis_comes_from_the_verified_record() -> TestResult {
    let ([a, b], _) = three()?;
    let states = [a.state()?, b.state()?];
    let verified = signed(unsigned(&[&a, &b], a.operator(), [0; 32])?, &[&a, &b], None)?
        .verify(not_a_pair(&states))?;
    let held = HeldGenesis::from_verified(&verified);
    assert_eq!(held.genesis_hash(), &verified.genesis_hash());
    let check = |submission: Submission| {
        submission.check(CheckInput {
            genesis: &held,
            sender_role: SenderRole::Member,
        })
    };
    check(reseat_naming(verified.genesis_hash()))?;
    let refused = check(reseat_naming(verified.record().rest_digest()));
    assert_eq!(
        refused,
        Err(SubmissionError::HeaderMismatch(HeaderField::GenesisHash))
    );
    assert_eq!(refused.map_err(|e| e.refusal_reason().code()), Err(11));
    Ok(())
}

/// Criterion 9: Vector 111's genesis term derives through
/// `HeldGenesisOutletTerm::from_verified` from Vector 101's record under
/// Vector 111's `c`, and Vector 111's header digest is SHA-256 of the
/// header's V3 preimage under it.
///
/// Mutants killed: `rest_digest_0` over `params_hash` in place of
/// `params_hash_0`, and over the whole record in place of `genesis_rest`.
#[test]
fn vector_111_genesis_term_derives_from_the_verified_record() -> TestResult {
    let verified = vector_101_verified()?;
    let held = HeldGenesisOutletTerm::from_verified(&verified);
    assert_eq!(
        held,
        HeldGenesisOutletTerm::for_testing(
            hex32(VECTOR_101_SET_DIGEST)?,
            hex32(VECTOR_111_REST_DIGEST_0)?
        )
    );
    assert_eq!(
        hex::encode(held.term()),
        "590269d8364d67a796b54d20c6a46ad07afb8d0442336b0f175dffe1fba5c681"
    );
    let header = vector_111_header()?;
    let context = OutletContext::Genesis(held);
    let digest = header.digest(&context);
    assert_eq!(
        hex::encode(digest),
        "838482363007d3e909735b67c5f42d27e1f6a72ed2c2a163f6364ae7b4b19f80"
    );
    let expected: [u8; 32] = Sha256::digest(header.preimage(&context)).into();
    assert_eq!(digest, expected);
    Ok(())
}

/// Criterion 9: a genesis record of another context, the same `c` and
/// operators with another `nonce`, yields another term, under which
/// Vector 111's header has another preimage, so the operator's signature
/// over its own context's preimage verifies nothing here.
///
/// Mutant killed: a term computed from `set_digest` alone.
#[test]
fn another_contexts_term_refuses_vector_111s_header() -> TestResult {
    let fields = UnsignedGenesisFields {
        nonce: [0x6f; 32],
        ..super::record_tests::vector_101_fields()?
    };
    let unsigned = UnsignedGenesis::new(fields)?;
    let preimage = unsigned.signed_preimage();
    let signatures = vec![
        sign(VECTOR_101_MEMBER_SEED, &preimage)?,
        sign(VECTOR_101_ADMIN_SEED, &preimage)?,
    ];
    let other = VerifiedGenesis::for_testing(unsigned.into_record(signatures, None)?);
    let held = HeldGenesisOutletTerm::from_verified(&other);
    let own = HeldGenesisOutletTerm::from_verified(&vector_101_verified()?);
    assert_ne!(held.term(), own.term());
    let header = vector_111_header()?;
    let other_context = OutletContext::Genesis(held);
    let own_context =
        OutletContext::Genesis(HeldGenesisOutletTerm::from_verified(&vector_101_verified()?));
    assert_ne!(
        header.preimage(&other_context),
        header.preimage(&own_context)
    );
    let own_signature = sign(VECTOR_101_ADMIN_SEED, &header.preimage(&own_context))?;
    assert!(!verifies(
        VECTOR_101_ADMIN_SEED,
        &header.preimage(&other_context),
        &own_signature
    )?);
    Ok(())
}

/// `09-security-model.md` §9.7.1, log-anchored class: check 4 verifies each
/// operator's signature under a state fresh at the verifier's time, at the
/// last instant inside `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`, and
/// refuses the first operator's at the bound itself.
#[test]
fn genesis_refused_under_stale_operator_state() -> TestResult {
    let ([a, b], _) = three()?;
    let record = signed(unsigned(&[&a, &b], a.operator(), [0; 32])?, &[&a, &b], None)?;
    let at = SystemTime::now();
    let states = [a.id.resolved_at(at)?, b.id.resolved_at(at)?];
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let verified = record.clone().verify(GenesisCheck {
        now: inside,
        ..not_a_pair(&states)
    })?;
    assert_eq!(verified.record(), &record);
    assert_eq!(
        record.verify(GenesisCheck {
            now: past,
            ..not_a_pair(&states)
        }),
        Err(GenesisRecordError::OperatorKey {
            index: 0,
            error: AnchoredKeyError::StaleKeyState,
        })
    );
    Ok(())
}
