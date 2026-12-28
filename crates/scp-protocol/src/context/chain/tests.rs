//! Chain entry and record signature tests (`05-contexts.md` §5.16.5), with
//! known answers from spec 25 Vectors 109 and 115 over the fields that
//! carry no signature (`.docs/specs/25-test-vectors.md`).

use crate::crypto::anchored_key::FreshState;
use scp_crypto::composite::CompositeSigningKey;
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::genesis::{MAX_OPERATORS, ReaderGenesis};
use crate::context::host_assignment::{
    AssignmentInForce, CurrentAssignment, HostAssignment, VoidCause, current_assignment,
};
use crate::context::submission::{CheckInput, HeldGenesis, SenderRole, Submission, SubmissionKind};
use crate::context::test_fixtures::{
    CarryingRecord, VECTOR_115_MESSAGE_SUBMISSION_HASH, VECTOR_115_RESUBMISSION, assigned_signers,
    fixture, unchecked_signature, vector_101_genesis_hash,
};
use crate::test_kel::{Identity, TestResult, incept, key, key_id, public_key};

/// A record signature under `host`, built as a running context's signer
/// builds one: the host key signs the whole `signer_digest` preimage under
/// `SCP-HOST-SIGNATURE-V1` (`09-security-model.md` §9.5).
fn sign(
    record_digest: &[u8; 32],
    operator: Identifier,
    host: &CompositeSigningKey,
    key_state_head: [u8; 32],
) -> TestResult<RecordSig> {
    let host_key_id = *host.public_key().key_id().as_bytes();
    let signature = ScpSignature::from_composite(&host.sign(
        &signer_preimage(record_digest, &operator, &host_key_id, &key_state_head),
        SignatureContext::Host,
    )?)?;
    Ok(RecordSig {
        operator,
        host_key_id,
        key_state_head,
        record_digest: *record_digest,
        signature,
    })
}

/// `fields` with a record signature of each of two operators over its
/// `entry_digest`, pushed in descending operator order.
fn signed_entry(fields: ChainEntryFields) -> TestResult<ChainEntry> {
    let mut entry = ChainEntry::new(fields)?;
    for (assignment, host) in assigned_signers(&fields.genesis_hash)?.iter().rev() {
        assert_eq!(
            assignment.host_key_id,
            *host.public_key().key_id().as_bytes()
        );
        entry.push_signature(sign(
            &entry.entry_digest(),
            assignment.operator,
            host,
            assignment.key_state_head,
        )?)?;
    }
    Ok(entry)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[test]
fn entry0_previous_is_sha256_of_the_zero_byte() {
    assert_eq!(ENTRY0_PREVIOUS, sha256(&[0]));
}

/// Vector 109's two entries at position 7, by their headers.
fn vector_109_fields(item_label: &str) -> TestResult<ChainEntryFields> {
    Ok(ChainEntryFields {
        genesis_hash: vector_101_genesis_hash()?,
        position: 7,
        item_hash: fixture(item_label),
        previous_hash: fixture("equivocation previous entry"),
    })
}

/// Spec 25 Vector 109's two `entry_digest`s.
#[test]
fn entry_digest_matches_vector_109_e1_and_e2() -> TestResult {
    assert_eq!(
        hex::encode(vector_109_fields("equivocation item a")?.entry_digest()),
        "58b7845fc359f6ad527780737f3df0eef851018c1a2875013b05c4c800498436"
    );
    assert_eq!(
        hex::encode(vector_109_fields("equivocation item b")?.entry_digest()),
        "9ee26e22920c591d3f11da1019da085a67b8cfedcd3ef02a7a6fb23963e69952"
    );
    Ok(())
}

/// Position 0 takes the genesis record as its item and SHA-256(0x00) as its
/// `previous_hash`, as built and as read.
#[test]
fn position_0_entry_has_genesis_item_and_sha256_zero_previous() -> TestResult {
    let genesis_hash = [0x1d; 32];
    let founding = ChainEntryFields {
        genesis_hash,
        position: 0,
        item_hash: genesis_hash,
        previous_hash: ENTRY0_PREVIOUS,
    };
    assert_eq!(item_hash(&genesis_hash, ChainItem::Genesis)?, genesis_hash);
    let entry = ChainEntry::new(founding)?;
    assert_eq!(
        ReceivedChainEntry::decode(&entry.encode())?.fields(),
        &founding
    );
    for broken in [
        ChainEntryFields {
            item_hash: [0x1e; 32],
            ..founding
        },
        ChainEntryFields {
            previous_hash: [0; 32],
            ..founding
        },
    ] {
        assert_eq!(ChainEntry::new(broken), Err(ChainError::FoundingEntry));
        let mut bytes = Vec::new();
        broken.write(&mut bytes);
        bytes.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            ReceivedChainEntry::decode(&bytes),
            Err(ChainError::FoundingEntry)
        );
    }
    let later = ChainEntryFields {
        position: 1,
        item_hash: [0x1e; 32],
        previous_hash: [0; 32],
        ..founding
    };
    assert_eq!(ChainEntry::new(later)?.fields(), &later);
    Ok(())
}

/// `submission` checked as a member's in Vector 101's context.
fn checked(submission: Submission) -> TestResult<CheckedSubmission> {
    Ok(submission.check(CheckInput {
        genesis: &HeldGenesis::for_testing(vector_101_genesis_hash()?),
        sender_role: SenderRole::Member,
    })?)
}

/// Spec 25 Vector 115: a resubmission's item is its inner submission, so
/// its `item_hash` is the inner `submission_hash`, not the resubmission's.
///
/// Mutant (run, then restored): the outer hash for kind 0x05.
#[test]
fn item_hash_of_resubmission_is_inner_submission_hash() -> TestResult {
    let resubmission = checked(Submission::decode(ItemBytes::new(&hex::decode(
        VECTOR_115_RESUBMISSION,
    )?)?)?)?;
    assert_eq!(
        hex::encode(item_hash(
            &vector_101_genesis_hash()?,
            ChainItem::Member(&resubmission)
        )?),
        VECTOR_115_MESSAGE_SUBMISSION_HASH
    );
    Ok(())
}

/// A re-seat request (kind 0x04) is no chain item.
#[test]
fn item_hash_of_reseat_request_refused() -> TestResult {
    let sender = [0x42; 32];
    let mut side = sender.to_vec();
    side.extend_from_slice(&4u32.to_be_bytes());
    side.extend_from_slice(&11u64.to_be_bytes());
    side.extend_from_slice(&[0xad; 32]);
    side.extend_from_slice(&2u64.to_be_bytes());
    side.extend_from_slice(&5u32.to_be_bytes());
    side.extend_from_slice(b"kpkg!");
    side.extend_from_slice(&[0x51; 64]);
    let reseat = checked(Submission {
        kind: SubmissionKind::ReseatRequest,
        genesis_hash: vector_101_genesis_hash()?,
        sender: Identifier::from_bytes(sender),
        leaf_index: 4,
        sender_seq: 0,
        side,
        mls: Vec::new(),
    })?;
    assert_eq!(
        item_hash(&vector_101_genesis_hash()?, ChainItem::Member(&reseat)),
        Err(ChainError::ReseatRequestIsNoItem)
    );
    Ok(())
}

/// A context leaf's item hash is SHA-256 of the item separator, the kind
/// byte and the item, so one item under two kinds hashes apart.
#[test]
fn context_item_hash_binds_kind() -> TestResult {
    let genesis_hash = [0x1d; 32];
    for (kind, byte) in [
        (ItemKind::ContextCommit, 0x10),
        (ItemKind::ContextRecord, 0x11),
    ] {
        let mut preimage = b"SCP-CONTEXT-ITEM-V1:".to_vec();
        preimage.push(byte);
        preimage.extend_from_slice(b"item");
        assert_eq!(
            item_hash(
                &genesis_hash,
                ChainItem::Context {
                    kind,
                    item: ItemBytes::new(b"item")?
                }
            )?,
            sha256(&preimage)
        );
    }
    Ok(())
}

/// A header at position 3 followed by `BE32(k)` and the record signatures
/// of operators `[b; 32]` for each `b` in `operators`, each naming one host
/// key and carrying one well-formed signature field (the codec verifies no
/// signature).
fn wire(count: u32, operators: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    }
    .write(&mut bytes);
    bytes.extend_from_slice(&count.to_be_bytes());
    let signature = unchecked_signature()?;
    for operator in operators {
        bytes.extend_from_slice(&[*operator; 32]);
        bytes.extend_from_slice(&[0x61; 32]);
        bytes.extend_from_slice(&[0x62; 32]);
        bytes.extend_from_slice(signature.as_bytes());
    }
    Ok(bytes)
}

/// A record signature of operator `[b; 32]` over `record_digest`, with
/// a well-formed signature field over nothing.
fn filler_sig(record_digest: [u8; 32], b: u8) -> TestResult<RecordSig> {
    Ok(RecordSig {
        operator: Identifier::from_bytes([b; 32]),
        host_key_id: [0x61; 32],
        key_state_head: [0x62; 32],
        record_digest,
        signature: unchecked_signature()?,
    })
}

/// PQ-015: `MAX_OPERATORS` is 8 (`09-security-model.md` §9.18.11). Seven
/// and eight record signatures are read; a count of 9 is refused before any
/// signature byte is read, so a buffer holding only the header and
/// `BE32(9)` gives `TooManySignatures`. A built entry refuses a ninth
/// signature too.
///
/// Mutants (each run, then restored): `count >= MAX_OPERATORS`; the bound
/// checked after the signature reads.
#[test]
fn chain_entry_record_sigs_over_max_operators_rejected() -> TestResult {
    assert_eq!(MAX_OPERATORS, 8);
    for k in [7u8, 8] {
        let operators: Vec<u8> = (1..=k).collect();
        let read = ReceivedChainEntry::decode(&wire(u32::from(k), &operators)?)?;
        assert_eq!(read.signatures().len(), usize::from(k));
    }
    assert_eq!(
        ReceivedChainEntry::decode(&wire(9, &[])?),
        Err(ChainError::TooManySignatures(9))
    );
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    for b in 1..=8 {
        entry.push_signature(filler_sig(entry.entry_digest(), b)?)?;
    }
    assert_eq!(
        entry.push_signature(filler_sig(entry.entry_digest(), 9)?),
        Err(ChainError::TooManySignatures(9))
    );
    let operators: Vec<u8> = (1..=8).collect();
    assert_eq!(entry.encode(), wire(8, &operators)?);
    Ok(())
}

/// PQ-015: a `chain_entry` at its maximum, `MAX_OPERATORS` record
/// signatures, is 104 + 4 + 8 × 4,828 = 38,732 bytes
/// (`09-security-model.md` §9.18.11), and reads back whole.
#[test]
fn chain_entry_of_max_record_sigs_is_38732_bytes() -> TestResult {
    let operators: Vec<u8> = (1..=8).collect();
    let bytes = wire(8, &operators)?;
    assert_eq!(bytes.len(), 38_732);
    assert_eq!(ReceivedChainEntry::decode(&bytes)?.encode(), bytes);
    Ok(())
}

/// Record signatures are read in ascending byte order of operators; a
/// built entry places each pushed signature in that order.
#[test]
fn chain_entry_record_sigs_out_of_order_rejected() -> TestResult {
    assert_eq!(
        ReceivedChainEntry::decode(&wire(2, &[2, 1])?),
        Err(ChainError::SignatureOrder)
    );
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    for b in [3, 1, 2] {
        entry.push_signature(filler_sig(entry.entry_digest(), b)?)?;
    }
    assert_eq!(entry.encode(), wire(3, &[1, 2, 3])?);
    Ok(())
}

/// Two record signatures of one operator are refused, read or pushed.
#[test]
fn chain_entry_two_sigs_of_one_operator_rejected() -> TestResult {
    assert_eq!(
        ReceivedChainEntry::decode(&wire(2, &[1, 1])?),
        Err(ChainError::DuplicateOperator)
    );
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    entry.push_signature(filler_sig(entry.entry_digest(), 1)?)?;
    assert_eq!(
        entry.push_signature(filler_sig(entry.entry_digest(), 1)?),
        Err(ChainError::DuplicateOperator)
    );
    Ok(())
}

/// Bytes cut inside each field name that field, a byte after the last
/// record signature is refused, a malformed signature field is refused, and
/// a whole entry of two record signatures re-encodes from its fields to its
/// bytes.
///
/// Mutant (run, then restored): `ReceivedChainEntry::encode` writes the
/// signatures in reverse order.
#[test]
fn chain_entry_truncated_in_each_field_names_it() -> TestResult {
    let whole = wire(1, &[1])?;
    for (len, field) in [
        (31, ChainField::GenesisHash),
        (39, ChainField::Position),
        (71, ChainField::ItemHash),
        (103, ChainField::PreviousHash),
        (107, ChainField::SignatureCount),
        (108 + RECORD_SIG_LEN - 1, ChainField::RecordSignature),
    ] {
        assert_eq!(
            ReceivedChainEntry::decode(&whole[..len]),
            Err(ChainError::Truncated(field))
        );
    }
    let mut trailing = whole.clone();
    trailing.push(0);
    assert_eq!(
        ReceivedChainEntry::decode(&trailing),
        Err(ChainError::TrailingBytes(1))
    );
    let mut bad_field = whole.clone();
    bad_field[108 + 96..108 + 98].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(matches!(
        ReceivedChainEntry::decode(&bad_field),
        Err(ChainError::RecordSig(RecordSigError::SignatureField(_)))
    ));
    let read = ReceivedChainEntry::decode(&whole)?;
    assert_eq!(read.signatures()[0].encode().as_slice(), &whole[108..]);
    let two = wire(2, &[1, 2])?;
    assert_eq!(ReceivedChainEntry::decode(&two)?.encode(), two);
    Ok(())
}

/// PQ-015: a record signature is 4,828 bytes, `operator ‖ host_key_id ‖
/// key_state_head ‖ signature (4,732)`, and two operators' signatures over a
/// Vector 109 entry read back to the bytes they were built from.
#[test]
fn record_sig_is_4828_bytes() -> TestResult {
    assert_eq!(RECORD_SIG_LEN, 4828);
    for label in ["equivocation item a", "equivocation item b"] {
        let entry = signed_entry(vector_109_fields(label)?)?;
        let bytes = entry.encode();
        assert_eq!(bytes.len(), 104 + 4 + 2 * RECORD_SIG_LEN);
        let read = ReceivedChainEntry::decode(&bytes)?;
        for (sig, held) in read.signatures().iter().zip(entry.signatures()) {
            assert_eq!(sig.encode(), held.encode());
            assert_eq!(held.encode().len(), RECORD_SIG_LEN);
        }
    }
    Ok(())
}

/// A member item checked for Vector 101's context hashes into no other
/// context's chain.
///
/// Mutant (run, then restored): the context comparison deleted.
#[test]
fn member_item_hash_refuses_other_context() -> TestResult {
    let resubmission = checked(Submission::decode(ItemBytes::new(&hex::decode(
        VECTOR_115_RESUBMISSION,
    )?)?)?)?;
    assert_eq!(
        item_hash(&[0x1d; 32], ChainItem::Member(&resubmission)),
        Err(ChainError::ItemForOtherContext)
    );
    Ok(())
}

/// The context the record-signature tests below sign in.
const CONTEXT: [u8; 32] = [0x6c; 32];
/// The position of [`record`]'s entry.
const POSITION: u64 = 3;
/// An operator's root, `#active`, next and host key seeds.
const ROOT: u8 = 0x21;
const ACTIVE: u8 = 0x22;
const NEXT: u8 = 0x23;
const HOST: (u8, u8) = (0x24, 0x25);

/// The chain entry of [`CONTEXT`] at `position`, with no signature yet.
fn entry_at(position: u64) -> TestResult<ChainEntry> {
    Ok(ChainEntry::new(ChainEntryFields {
        genesis_hash: CONTEXT,
        position,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?)
}

/// The chain entry the log-anchored tests sign, at [`POSITION`].
fn record() -> TestResult<ChainEntry> {
    entry_at(POSITION)
}

/// An operator with `HOST` installed at sequence 1.
fn operator() -> TestResult<Identity> {
    incept(ROOT, ACTIVE, NEXT)?.install_hosts(&[HOST])
}

/// A record signature over [`record`] by `id`'s operator under `key(host)`
/// at `head`, as received.
fn received(id: &Identity, host: u8, head: [u8; 32]) -> TestResult<ReceivedRecordSig> {
    Ok(ReceivedRecordSig::decode(
        &sign(&record()?.entry_digest(), id.identifier, &key(host)?, head)?.encode(),
    )?)
}

/// A host key a `KeyState` lists `Retired` at the named head is not
/// `Current` there.
#[test]
fn record_sig_rejected_under_host_key_retired_at_head() -> TestResult {
    let retired = operator()?.drop_host(HOST.0, KeyCondition::Retired)?;
    assert_eq!(
        received(&retired, HOST.0, retired.head)?.verify_log_anchored(
            &record()?,
            &retired.resolved()?,
            SystemTime::now()
        ),
        Err(RecordSigError::Key(AnchoredKeyError::HostKeyNotCurrent))
    );
    Ok(())
}

/// A host key a `KeyState` lists `Compromised` at the named head is not
/// `Current` there.
#[test]
fn record_sig_rejected_under_host_key_compromised_at_head() -> TestResult {
    let marked = operator()?.drop_host(HOST.0, KeyCondition::Compromised)?;
    assert_eq!(
        received(&marked, HOST.0, marked.head)?.verify_log_anchored(
            &record()?,
            &marked.resolved()?,
            SystemTime::now()
        ),
        Err(RecordSigError::Key(AnchoredKeyError::HostKeyNotCurrent))
    );
    Ok(())
}

/// PQ-015: the `#active` key signs no record. Its `key_id` is the one the
/// signature names, but the operator's key state lists that key in no
/// `Host` role, so the signature is refused before it is verified.
#[test]
fn record_sig_rejected_under_key_not_host_role_at_head() -> TestResult {
    let id = operator()?;
    assert_eq!(
        received(&id, ACTIVE, id.head)?.verify_log_anchored(
            &record()?,
            &id.resolved()?,
            SystemTime::now()
        ),
        Err(RecordSigError::Key(AnchoredKeyError::HostKeyNotCurrent))
    );
    Ok(())
}

/// `05-contexts.md` §5.16.5 "Attribution": a later retirement of the host
/// key leaves a signature at an earlier head counted, over its own record
/// only.
///
/// Mutant (run, then restored): the host entry read at the chain's head in
/// place of `key_state_head`.
#[test]
fn record_sig_counts_after_later_retirement() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    let retired = id.drop_host(HOST.0, KeyCondition::Retired)?;
    let state = retired.resolved()?;
    let counted = sig.verify_log_anchored(&record()?, &state, SystemTime::now())?;
    assert_eq!(counted.standing(), HostKeyStanding::Uncompromised);
    assert_eq!(counted.sig(), &sig);
    assert!(matches!(
        sig.verify_log_anchored(&entry_at(POSITION + 1)?, &state, SystemTime::now()),
        Err(RecordSigError::Signature(_))
    ));
    Ok(())
}

/// A counted signature names the record it verified over and that record's
/// context, so a count cannot attribute it to another record.
///
/// Mutant (run, then restored): `CountedRecordSig.record_digest` all zero.
#[test]
fn counted_record_sig_names_its_record() -> TestResult {
    let id = operator()?;
    let entry = record()?;
    let counted = received(&id, HOST.0, id.head)?.verify_log_anchored(
        &entry,
        &id.resolved()?,
        SystemTime::now(),
    )?;
    assert_eq!(counted.record_digest(), &entry.entry_digest());
    assert_eq!(counted.genesis_hash(), &CONTEXT);
    Ok(())
}

/// Another identity's log, even one listing the same host key, decides
/// nothing about this operator's signature.
///
/// Mutant (run, then restored): the operator check deleted.
#[test]
fn record_sig_rejected_with_other_operators_state() -> TestResult {
    let id = operator()?;
    let other = incept(0x31, 0x32, 0x33)?.install_hosts(&[HOST])?;
    assert_eq!(
        received(&id, HOST.0, id.head)?.verify_log_anchored(
            &record()?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(RecordSigError::OperatorMismatch)
    );
    Ok(())
}

/// RCTX-008 criterion 7: a signature at a head where the host key was
/// `Current` counts, and names the `Compromised` mark a later event wrote.
///
/// Mutant (run, then restored): `standing()` always `Uncompromised`.
#[test]
fn record_sig_under_later_compromised_host_key_names_the_mark() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    let marked = id.drop_host(HOST.0, KeyCondition::Compromised)?;
    assert_eq!(
        sig.verify_log_anchored(&record()?, &marked.resolved()?, SystemTime::now())?
            .standing(),
        HostKeyStanding::Compromised { from: 2 }
    );
    Ok(())
}

/// A signature field whose bytes do not verify is refused as a failed
/// composite signature: here the first byte of the ML-DSA-87 part, after
/// the field's `BE16(len)`, is flipped.
///
/// Mutant (run, then restored): `verify_record_signature` returns `Ok`
/// once the key ids match.
#[test]
fn record_sig_rejected_with_a_flipped_signature_byte() -> TestResult {
    let id = operator()?;
    let mut bytes = received(&id, HOST.0, id.head)?.encode();
    bytes[96 + 2] ^= 0x01;
    let sig = ReceivedRecordSig::decode(&bytes)?;
    assert!(matches!(
        sig.verify_log_anchored(&record()?, &id.resolved()?, SystemTime::now()),
        Err(RecordSigError::Signature(_))
    ));
    Ok(())
}

/// The positive control of `push_signature`'s `compile_fail` doctest, in a
/// test target `cargo nextest` runs.
#[test]
fn push_signature_takes_a_record_sig() -> TestResult {
    let mut entry = ChainEntry::new(vector_109_fields("equivocation item b")?)?;
    let sig: RecordSig = filler_sig(entry.entry_digest(), 1)?;
    entry.push_signature(sig.clone())?;
    assert_eq!(entry.signatures(), &[sig]);
    Ok(())
}

/// The `#active` key a rotation installs.
const ROTATED: u8 = 0x26;
/// A second host pair a later `KeyState` adds.
const HOST_2: (u8, u8) = (0x27, 0x28);

/// `id`'s assignment of `HOST` in `context`, signed by its `#active` key at
/// its head, verified with `verify_anchored`, and in force at `position`.
fn assigned(id: &Identity, context: [u8; 32], position: u64) -> TestResult<AssignmentInForce> {
    let mut assignment = HostAssignment {
        operator: id.identifier,
        assign_seq: 0,
        host_key_id: key_id(HOST.0)?,
        host_wrap_key_id: crate::test_kel::wrap_key_id(HOST.1)?,
        key_state_head: id.head,
        signature: unchecked_signature()?,
    };
    assignment.signature =
        crate::context::test_fixtures::sign_active(ACTIVE, &assignment.signed_preimage(&context))?;
    let anchored = assignment.verify_anchored(
        &HeldGenesis::for_testing(context),
        &id.resolved()?,
        SystemTime::now(),
    )?;
    Ok(AssignmentInForce::for_testing(anchored, position))
}

/// A request over `record` under `assignment`, at `at`'s head.
fn request(
    assignment: &AssignmentInForce,
    record: &ChainEntry,
    at: &Identity,
) -> TestResult<Result<RecordSigRequest, RecordSigRequestError>> {
    Ok(RecordSigRequest::new(RecordSigRequestConfig {
        record,
        assignment: SigningAssignment::InForce(assignment),
        operator_state: &at.resolved()?,
        now: SystemTime::now(),
    }))
}

/// RCTX-008 criteria 3 and 5: a request's signature, made by the host key
/// over `signed_preimage()` under `SCP-HOST-SIGNATURE-V1`, is a
/// `RecordSig` that names its record and that a receiver counts as
/// log-anchored evidence. `signed_preimage()` is the preimage of
/// `signer_digest` over the record's `entry_digest`, the operator, the host
/// key's `key_id` and the head; a later `KeyState` that adds a host key
/// moves the head the request names. The test is also the positive control of `RecordSig`'s
/// `compile_fail` doctest.
///
/// Mutant (run, then restored): the assignment's `key_state_head` named in
/// place of the operator's head.
#[test]
fn signed_record_sig_verifies_log_anchored() -> TestResult {
    let id = operator()?;
    let assignment = assigned(&id, CONTEXT, POSITION)?;
    let later = id.install_hosts(&[HOST_2])?;
    let entry = record()?;
    let request = request(&assignment, &entry, &later)??;
    assert_eq!(request.operator(), &later.identifier);
    assert_eq!(request.host_key_id(), &key_id(HOST.0)?);
    assert_eq!(
        request.host_wrap_key_id(),
        &crate::test_kel::wrap_key_id(HOST.1)?
    );
    assert_eq!(request.key_state_head(), &later.head);
    let preimage = signer_preimage(
        &entry.entry_digest(),
        &later.identifier,
        &key_id(HOST.0)?,
        &later.head,
    );
    assert_eq!(request.signed_preimage(), preimage);
    assert_eq!(
        sha256(&preimage),
        signer_digest(
            &entry.entry_digest(),
            &later.identifier,
            &key_id(HOST.0)?,
            &later.head
        )
    );
    let signature = host_signs(&request)?;
    let sig = request.signed(signature)?;
    assert_eq!(sig.record_digest(), &entry.entry_digest());
    let counted = ReceivedRecordSig::decode(&sig.encode())?.verify_log_anchored(
        &entry,
        &later.resolved()?,
        SystemTime::now(),
    )?;
    assert_eq!(counted.standing(), HostKeyStanding::Uncompromised);
    assert_eq!(counted.sig().encode(), sig.encode());
    Ok(())
}

/// A record signature over the entry at position 2 joins no other entry:
/// the entry at position 3 refuses it.
///
/// Mutant (run, then restored): the digest comparison in `push_signature`
/// deleted.
#[test]
fn push_signature_refuses_signature_over_other_record() -> TestResult {
    let id = operator()?;
    let earlier = entry_at(2)?;
    let request = request(&assigned(&id, CONTEXT, 2)?, &earlier, &id)??;
    let signature = host_signs(&request)?;
    let sig = request.signed(signature)?;
    let mut entry = record()?;
    assert_eq!(
        entry.push_signature(sig.clone()),
        Err(ChainError::SignatureForOtherRecord)
    );
    let mut own = earlier;
    own.push_signature(sig.clone())?;
    assert_eq!(own.signatures(), &[sig]);
    Ok(())
}

/// `HOST`'s key's signature over `request`'s preimage under
/// `SCP-HOST-SIGNATURE-V1`, as a host custody makes it.
fn host_signs(request: &RecordSigRequest) -> TestResult<ScpSignature> {
    crate::context::test_fixtures::sign_with(
        HOST.0,
        &request.signed_preimage(),
        SignatureContext::Host,
    )
}

/// A signature by a key other than the host key, and the host key's
/// signature under the `#active` context string, build no `RecordSig`.
///
/// Mutant (run, then restored): the verification in `signed` deleted.
#[test]
fn record_sig_request_signed_refuses_other_key() -> TestResult {
    let id = operator()?;
    let assignment = assigned(&id, CONTEXT, POSITION)?;
    let entry = record()?;
    let other = request(&assignment, &entry, &id)??;
    let by_active = crate::context::test_fixtures::sign_with(
        ACTIVE,
        &other.signed_preimage(),
        SignatureContext::Host,
    )?;
    assert!(matches!(
        other.signed(by_active),
        Err(RecordSigError::Signature(_))
    ));
    let twin = request(&assignment, &entry, &id)??;
    let wrong_context = crate::context::test_fixtures::sign_with(
        HOST.0,
        &twin.signed_preimage(),
        SignatureContext::Active,
    )?;
    assert!(matches!(
        twin.signed(wrong_context),
        Err(RecordSigError::Signature(_))
    ));
    Ok(())
}

/// Another identity's key state, which lists the same host pair, builds no
/// request for the operator.
///
/// Mutant (run, then restored): the identity comparison deleted.
#[test]
fn record_sig_request_rejects_other_operators_state() -> TestResult {
    let assignment = assigned(&operator()?, CONTEXT, POSITION)?;
    let other = incept(0x31, 0x32, 0x33)?.install_hosts(&[HOST])?;
    assert_eq!(
        request(&assignment, &record()?, &other)?,
        Err(RecordSigRequestError::OperatorMismatch)
    );
    Ok(())
}

/// An assignment in force in another context signs no record of this one.
///
/// Mutant (run, then restored): the context comparison deleted.
#[test]
fn record_sig_request_rejects_other_context() -> TestResult {
    let id = operator()?;
    let elsewhere = assigned(&id, [0x6d; 32], POSITION)?;
    assert_eq!(
        request(&elsewhere, &record()?, &id)?,
        Err(RecordSigRequestError::ContextMismatch)
    );
    Ok(())
}

/// An assignment in force at an earlier position signs no later record.
///
/// Mutant (run, then restored): the position comparison deleted.
#[test]
fn record_sig_request_rejects_other_position() -> TestResult {
    let id = operator()?;
    let earlier = assigned(&id, CONTEXT, POSITION - 1)?;
    assert_eq!(
        request(&earlier, &record()?, &id)?,
        Err(RecordSigRequestError::PositionMismatch)
    );
    Ok(())
}

/// A `KeyState` that retires the host key leaves the assignment valid and
/// the host key not `Current` at the head.
///
/// Mutant (run, then restored): the host-key check deleted.
#[test]
fn record_sig_request_stale_after_host_key_drop() -> TestResult {
    let id = operator()?;
    let assignment = assigned(&id, CONTEXT, POSITION)?;
    let retired = id.drop_host(HOST.0, KeyCondition::Retired)?;
    assert_eq!(
        request(&assignment, &record()?, &retired)?,
        Err(RecordSigRequestError::Stale(StaleCause::HostKeyNotCurrent))
    );
    Ok(())
}

/// An `#active` rotation voids the assignment while the host key stays
/// `Current`.
///
/// Mutant (run, then restored): the void test deleted.
#[test]
fn record_sig_request_stale_after_active_rotation() -> TestResult {
    let id = operator()?;
    let assignment = assigned(&id, CONTEXT, POSITION)?;
    let rotated = id.rotate(ROTATED)?;
    assert_eq!(
        request(&assignment, &record()?, &rotated)?,
        Err(RecordSigRequestError::Stale(StaleCause::Void(
            VoidCause::ActiveKeyDropped { at: 2 }
        )))
    );
    Ok(())
}

/// `id`'s current assignment of `HOST` in `CONTEXT` at `assign_seq`: signed
/// by its `#active` key at its head, accepted by `accept_current`, and
/// chosen by `current_assignment`.
fn current(id: &Identity, assign_seq: u64) -> TestResult<CurrentAssignment> {
    let mut assignment = HostAssignment {
        operator: id.identifier,
        assign_seq,
        host_key_id: key_id(HOST.0)?,
        host_wrap_key_id: crate::test_kel::wrap_key_id(HOST.1)?,
        key_state_head: id.head,
        signature: unchecked_signature()?,
    };
    assignment.signature =
        crate::context::test_fixtures::sign_active(ACTIVE, &assignment.signed_preimage(&CONTEXT))?;
    let genesis = HeldGenesis::for_testing(CONTEXT);
    let state = id.resolved()?;
    let verified = assignment.accept_current(
        ReaderGenesis::Held(&genesis),
        &FreshState::check(&state, SystemTime::now())?,
    )?;
    Ok(current_assignment(
        ReaderGenesis::Held(&genesis),
        &[verified],
        &state,
    )?)
}

/// A record of `CONTEXT` that carries `assignments`.
fn carrying(assignments: Vec<HostAssignment>) -> CarryingRecord {
    CarryingRecord {
        genesis_hash: CONTEXT,
        assignments,
        digest: [0x5a; 32],
    }
}

/// A request over `record` under the current assignment `current`, at
/// `at`'s head.
fn request_current(
    current: &CurrentAssignment,
    record: &dyn SignedRecord,
    at: &Identity,
) -> TestResult<Result<RecordSigRequest, RecordSigRequestError>> {
    Ok(RecordSigRequest::new(RecordSigRequestConfig {
        record,
        assignment: SigningAssignment::Current(current),
        operator_state: &at.resolved()?,
        now: SystemTime::now(),
    }))
}

/// `05-contexts.md` §5.16.5 "Record signature": a record that carries its
/// signers' assignments is signed under the current assignment it carries,
/// and the signature names the record and verifies under its own host key.
#[test]
fn record_sig_request_signs_under_a_carried_current_assignment() -> TestResult {
    let id = operator()?;
    let current = current(&id, 0)?;
    let record = carrying(vec![current.assignment().clone()]);
    let request = request_current(&current, &record, &id)??;
    assert_eq!(request.host_key_id(), &key_id(HOST.0)?);
    assert_eq!(request.key_state_head(), &id.head);
    let signature = host_signs(&request)?;
    let sig = request.signed(signature)?;
    assert_eq!(sig.record_digest(), &record.record_digest());
    ReceivedRecordSig::decode(&sig.encode())?.verify_under_key(&record, &public_key(HOST.0)?)?;
    Ok(())
}

/// A current assignment the record does not carry, here one of another
/// `assign_seq`, signs nothing.
///
/// Mutant (run, then restored): the carried check in `RecordSigRequest::new`
/// deleted.
#[test]
fn record_sig_request_refuses_a_current_assignment_the_record_does_not_carry() -> TestResult {
    let id = operator()?;
    let record = carrying(vec![current(&id, 1)?.assignment().clone()]);
    assert_eq!(
        request_current(&current(&id, 0)?, &record, &id)?,
        Err(RecordSigRequestError::NotCarried)
    );
    Ok(())
}

/// An assignment in force signs no record that carries its signers'
/// assignments, even when the record carries that assignment.
#[test]
fn record_sig_request_refuses_an_assignment_in_force_for_a_carrying_record() -> TestResult {
    let id = operator()?;
    let in_force = assigned(&id, CONTEXT, POSITION)?;
    let record = carrying(vec![in_force.assignment().clone()]);
    assert_eq!(
        RecordSigRequest::new(RecordSigRequestConfig {
            record: &record,
            assignment: SigningAssignment::InForce(&in_force),
            operator_state: &id.resolved()?,
            now: SystemTime::now(),
        }),
        Err(RecordSigRequestError::RuleMismatch)
    );
    Ok(())
}

/// A current assignment signs no chain entry.
///
/// Mutant (run, then restored): `Current` accepted for an `InForceAt`
/// record.
#[test]
fn record_sig_request_refuses_a_current_assignment_for_a_chain_entry() -> TestResult {
    let id = operator()?;
    assert_eq!(
        request_current(&current(&id, 0)?, &record()?, &id)?,
        Err(RecordSigRequestError::RuleMismatch)
    );
    Ok(())
}

/// `verify_under_key` reads no key-event log: a signature verifies under
/// the key handed in when that key's `key_id` is the one the signature
/// names, and one naming a `key_state_head` that is no event of any chain
/// verifies as well.
#[test]
fn verify_under_key_accepts_a_signature_under_the_named_key() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    sig.verify_under_key(&record()?, &public_key(HOST.0)?)?;
    let retired = received(&id, HOST.0, [0x77; 32])?;
    retired.verify_under_key(&record()?, &public_key(HOST.0)?)?;
    Ok(())
}

/// PQ-015: a public key whose `key_id` is not the signature's
/// `host_key_id` is refused before any signature is checked, so a valid
/// signature by that other key verifies nothing; a signature over another
/// record does not verify.
///
/// Mutant (run, then restored): the `key_id` comparison in
/// `verify_record_signature` deleted.
#[test]
fn verify_under_key_refuses_another_key_id_or_record() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    assert!(matches!(
        sig.verify_under_key(&entry_at(POSITION + 1)?, &public_key(HOST.0)?),
        Err(RecordSigError::Signature(_))
    ));
    assert_eq!(
        sig.verify_under_key(&record()?, &public_key(HOST_2.0)?),
        Err(RecordSigError::KeyIdMismatch)
    );
    let mut renamed = received(&id, HOST_2.0, id.head)?;
    renamed.host_key_id = key_id(HOST.0)?;
    assert_eq!(
        renamed.verify_under_key(&record()?, &public_key(HOST_2.0)?),
        Err(RecordSigError::KeyIdMismatch)
    );
    Ok(())
}

/// PQ-015: the log-anchored verifier takes the host key from the
/// operator's key state by the `host_key_id` the signature names. A
/// signature by host key B that names host key A's `key_id` reads A's
/// public key there and fails, so no key the state lists in another entry
/// verifies it.
#[test]
fn record_sig_naming_another_host_key_id_is_refused() -> TestResult {
    let id = operator()?.install_hosts(&[HOST_2])?;
    let mut bytes = sign(
        &record()?.entry_digest(),
        id.identifier,
        &key(HOST_2.0)?,
        id.head,
    )?
    .encode();
    bytes[32..64].copy_from_slice(&key_id(HOST.0)?);
    assert!(matches!(
        ReceivedRecordSig::decode(&bytes)?.verify_log_anchored(
            &record()?,
            &id.resolved()?,
            SystemTime::now()
        ),
        Err(RecordSigError::Signature(_))
    ));
    Ok(())
}

/// Every count-prefixed list of record signatures reads through
/// `read_record_sigs`. The chain-entry, node-list, receipt, refusal and
/// address-record decoders each call it, and the only
/// `ReceivedRecordSig::decode` call in those files is the one inside it,
/// so no inline reader with its own bound can return.
#[test]
fn every_record_sig_list_reads_through_read_record_sigs() {
    let chain = include_str!("../chain.rs");
    let list = include_str!("../../node/list.rs");
    let decode = "ReceivedRecordSig::decode(&";
    assert!(chain.contains("let signatures = read_record_sigs(reader)"));
    assert!(list.contains("read_record_sigs(reader)"));
    assert_eq!(chain.matches(decode).count(), 1);
    let reader = chain
        .split("pub(crate) fn read_record_sigs(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .unwrap_or_default();
    assert!(reader.contains(decode));
    assert_eq!(list.matches(decode).count(), 0);
    let answer = include_str!("../answer.rs");
    let address = include_str!("../address_record.rs");
    assert_eq!(answer.matches("read_record_sigs(&mut reader)").count(), 2);
    assert_eq!(address.matches("read_record_sigs(&mut reader)").count(), 1);
    assert_eq!(answer.matches(decode).count(), 0);
    assert_eq!(address.matches(decode).count(), 0);
}

/// `09-security-model.md` §9.7.1, log-anchored class: a record signature
/// counts under an operator state fresh at the reader's time, at the last
/// instant inside `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`, and is
/// refused at the bound itself, before its host key is read.
#[test]
fn record_sig_refused_under_stale_operator_state() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    let at = SystemTime::now();
    let state = id.resolved_at(at)?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    assert_eq!(
        sig.verify_log_anchored(&record()?, &state, inside)?.sig(),
        &sig
    );
    assert_eq!(
        sig.verify_log_anchored(&record()?, &state, past),
        Err(RecordSigError::Key(AnchoredKeyError::StaleKeyState))
    );
    Ok(())
}

/// `09-security-model.md` §9.7.1: a record signature is requested only over
/// an operator state fresh at the signer's time, because a host key an
/// older state lists `Current` may be one a later event dropped. A state
/// exactly `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` old is refused as
/// `KeyStateNotFresh` before its host key is read; at the last instant
/// inside the bound the request is made.
#[test]
fn record_sig_request_refused_under_stale_operator_state() -> TestResult {
    let id = operator()?;
    let assignment = assigned(&id, CONTEXT, POSITION)?;
    let at = SystemTime::now();
    let state = id.resolved_at(at)?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let record = record()?;
    let request_at = |now| {
        RecordSigRequest::new(RecordSigRequestConfig {
            record: &record,
            assignment: SigningAssignment::InForce(&assignment),
            operator_state: &state,
            now,
        })
    };
    assert!(request_at(inside).is_ok());
    assert_eq!(
        request_at(past).err(),
        Some(RecordSigRequestError::Stale(StaleCause::KeyStateNotFresh))
    );
    Ok(())
}
