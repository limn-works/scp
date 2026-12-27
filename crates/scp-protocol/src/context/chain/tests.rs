//! Chain entry and record signature tests (`05-contexts.md` §5.16.5), with
//! known answers from spec 25 Vectors 109, 111, 113 and 115
//! (`.docs/specs/25-test-vectors.md`).

use crate::crypto::anchored_key::FreshState;
use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::genesis::ReaderGenesis;
use crate::context::host_assignment::{
    AssignmentInForce, CurrentAssignment, HostAssignment, VoidCause, current_assignment,
};
use crate::context::submission::{CheckInput, HeldGenesis, SenderRole, Submission, SubmissionKind};
use crate::context::test_fixtures::{
    CarryingRecord, VECTOR_111_ADMIN_ASSIGNMENT, VECTOR_111_MEMBER_ASSIGNMENT,
    VECTOR_115_MESSAGE_SUBMISSION_HASH, VECTOR_115_RESUBMISSION, fixture, high_s,
    vector_101_genesis_hash,
};
use crate::test_kel::{Identity, TestResult, host_point, incept, key, point};

/// Spec 25 Vector 109's host private scalars.
const HOST_SCALAR_MEMBER: &str = "b787bf39f3fe57004e8b12dcf73af1b455c35e7a76ae12cd2f700ac3fd2a7ef4";
const HOST_SCALAR_ADMIN: &str = "0faadf2e078d21c26a9c7532546c7261b031835705bb36a3ca8db457921e8c5f";

fn array<const N: usize>(hex_text: &str) -> TestResult<[u8; N]> {
    Ok(hex::decode(hex_text)?
        .try_into()
        .map_err(|_| "hex is not the expected length")?)
}

/// A record signature under `host`, built as a running context's signer
/// builds one: the host key signs `signer_digest` in RFC 6979 form.
fn sign(
    record_digest: &[u8; 32],
    operator: Identifier,
    host: &P256SecretKey,
    key_state_head: [u8; 32],
) -> TestResult<RecordSig> {
    let host_key = host.public_key().to_compressed();
    let signature = sign_prehash_rfc6979(
        host,
        &signer_digest(record_digest, &operator, &host_key, &key_state_head),
    )?;
    Ok(RecordSig {
        operator,
        host_key,
        key_state_head,
        record_digest: *record_digest,
        signature,
    })
}

/// Vector 111's two genesis operators, member first (ascending bytes), each
/// with its Vector 109 host key and its genesis head as Vector 111's
/// assignment names it.
fn genesis_operators() -> TestResult<[(HostAssignment, P256SecretKey); 2]> {
    Ok([
        (
            HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?,
            P256SecretKey::from_scalar_bytes(&array(HOST_SCALAR_MEMBER)?)?,
        ),
        (
            HostAssignment::decode(&hex::decode(VECTOR_111_ADMIN_ASSIGNMENT)?)?,
            P256SecretKey::from_scalar_bytes(&array(HOST_SCALAR_ADMIN)?)?,
        ),
    ])
}

/// `fields` with a record signature of each genesis operator over its
/// `entry_digest`, pushed admin first.
fn signed_entry(fields: ChainEntryFields) -> TestResult<ChainEntry> {
    let mut entry = ChainEntry::new(fields)?;
    for (assignment, host) in genesis_operators()?.iter().rev() {
        assert_eq!(assignment.host_key, host.public_key().to_compressed());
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

/// Spec 25 Vector 113: the start record `0x01 ‖ BE32(2) ‖` both of Vector
/// 111's assignments is a context record (kind 0x11) at position 1, whose
/// `previous_hash` is the founding entry's digest; its entry with both
/// operators' record signatures hashes to the printed `se`.
///
/// Mutants (each run, then restored): `ENTRY0_PREVIOUS` all zero; `kind`
/// omitted from the item preimage.
#[test]
fn entry_digest_matches_vector_113_position_1() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let mut start = vec![0x01, 0, 0, 0, 2];
    start.extend(hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?);
    start.extend(hex::decode(VECTOR_111_ADMIN_ASSIGNMENT)?);
    let founding = ChainEntryFields {
        genesis_hash,
        position: 0,
        item_hash: item_hash(&genesis_hash, ChainItem::Genesis)?,
        previous_hash: ENTRY0_PREVIOUS,
    };
    let fields = ChainEntryFields {
        genesis_hash,
        position: 1,
        item_hash: item_hash(
            &genesis_hash,
            ChainItem::Context {
                kind: ItemKind::ContextRecord,
                item: ItemBytes::new(&start)?,
            },
        )?,
        previous_hash: founding.entry_digest(),
    };
    assert_eq!(
        hex::encode(fields.entry_digest()),
        "21002069d34bcb32f1d2976ae56c52ee689fb99ca9755392f504ec5c62c988b6"
    );
    assert_eq!(
        hex::encode(sha256(&signed_entry(fields)?.encode())),
        "6ccb8e09165b4b7ec3873da7040e34795e0959c93388db6d11eae6ebe5faeda5"
    );
    Ok(())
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
        "367b817f620fac7376c41cf318e48eac89968f2cc3049b0482970113998430e4"
    );
    assert_eq!(
        hex::encode(vector_109_fields("equivocation item b")?.entry_digest()),
        "3eb939e655463218fab7dc79f71a744ffcd8e469d7d9d3db8a08ae1247a4bb63"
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
/// of operators `[b; 32]` for each `b` in `operators`, each under one host
/// key (the codec reads no signature).
fn wire(count: u32, operators: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    }
    .write(&mut bytes);
    bytes.extend_from_slice(&count.to_be_bytes());
    for operator in operators {
        bytes.extend_from_slice(&[*operator; 32]);
        bytes.extend_from_slice(&point(0x61));
        bytes.extend_from_slice(&[0x62; 32]);
        bytes.extend_from_slice(&[0x63; 64]);
    }
    bytes
}

/// A record signature of operator `[b; 32]` over `record_digest`, with
/// filler signature bytes.
fn filler_sig(record_digest: [u8; 32], b: u8) -> RecordSig {
    RecordSig {
        operator: Identifier::from_bytes([b; 32]),
        host_key: point(0x61),
        key_state_head: [0x62; 32],
        record_digest,
        signature: [0x63; 64],
    }
}

/// RCTX-008 criterion 6: 15 and 16 record signatures are read; a count of
/// 17 is refused before any signature byte is read, so a buffer holding
/// only the header and `BE32(17)` gives `TooManySignatures`. A built entry
/// refuses a 17th signature too.
///
/// Mutants (each run, then restored): `count >= MAX_OPERATORS`; the bound
/// checked after the signature reads.
#[test]
fn chain_entry_record_sigs_over_max_operators_rejected() -> TestResult {
    for k in [15u8, 16] {
        let operators: Vec<u8> = (1..=k).collect();
        let read = ReceivedChainEntry::decode(&wire(u32::from(k), &operators))?;
        assert_eq!(read.signatures().len(), usize::from(k));
    }
    assert_eq!(
        ReceivedChainEntry::decode(&wire(17, &[])),
        Err(ChainError::TooManySignatures(17))
    );
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    for b in 1..=16 {
        entry.push_signature(filler_sig(entry.entry_digest(), b))?;
    }
    assert_eq!(
        entry.push_signature(filler_sig(entry.entry_digest(), 17)),
        Err(ChainError::TooManySignatures(17))
    );
    let operators: Vec<u8> = (1..=16).collect();
    assert_eq!(entry.encode(), wire(16, &operators));
    Ok(())
}

/// Record signatures are read in ascending byte order of operators; a
/// built entry places each pushed signature in that order.
#[test]
fn chain_entry_record_sigs_out_of_order_rejected() -> TestResult {
    assert_eq!(
        ReceivedChainEntry::decode(&wire(2, &[2, 1])),
        Err(ChainError::SignatureOrder)
    );
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    for b in [3, 1, 2] {
        entry.push_signature(filler_sig(entry.entry_digest(), b))?;
    }
    assert_eq!(entry.encode(), wire(3, &[1, 2, 3]));
    Ok(())
}

/// Two record signatures of one operator are refused, read or pushed.
#[test]
fn chain_entry_two_sigs_of_one_operator_rejected() -> TestResult {
    assert_eq!(
        ReceivedChainEntry::decode(&wire(2, &[1, 1])),
        Err(ChainError::DuplicateOperator)
    );
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: [0x1d; 32],
        position: 3,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    entry.push_signature(filler_sig(entry.entry_digest(), 1))?;
    assert_eq!(
        entry.push_signature(filler_sig(entry.entry_digest(), 1)),
        Err(ChainError::DuplicateOperator)
    );
    Ok(())
}

/// Bytes cut inside each field name that field, a byte after the last
/// record signature is refused, a host key that is no point is refused, and
/// a whole entry of two record signatures re-encodes from its fields to its
/// bytes.
///
/// Mutant (run, then restored): `ReceivedChainEntry::encode` writes the
/// signatures in reverse order.
#[test]
fn chain_entry_truncated_in_each_field_names_it() -> TestResult {
    let whole = wire(1, &[1]);
    for (len, field) in [
        (31, ChainField::GenesisHash),
        (39, ChainField::Position),
        (71, ChainField::ItemHash),
        (103, ChainField::PreviousHash),
        (107, ChainField::SignatureCount),
        (108 + 160, ChainField::RecordSignature),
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
    let mut no_point = whole.clone();
    no_point[108 + 32] = 0x05;
    assert_eq!(
        ReceivedChainEntry::decode(&no_point),
        Err(ChainError::RecordSig(RecordSigError::NotAPoint))
    );
    let read = ReceivedChainEntry::decode(&whole)?;
    assert_eq!(read.signatures()[0].encode().as_slice(), &whole[108..]);
    let two = wire(2, &[1, 2]);
    assert_eq!(ReceivedChainEntry::decode(&two)?.encode(), two);
    Ok(())
}

/// RCTX-008 criterion 2: spec 25 Vector 109's two 430-byte chain entries,
/// rebuilt from its host scalars, hash to the printed values, and each
/// record signature counts as log-anchored evidence nowhere without its
/// operator's log (checked below with test logs).
#[test]
fn record_sig_is_161_bytes_and_matches_vector_109() -> TestResult {
    for (label, sha) in [
        (
            "equivocation item a",
            "bdaf1e32f935c09a72dc543cd4c1d1c20dc96b50db81eec129adf1b404384812",
        ),
        (
            "equivocation item b",
            "eea343d9ce21c1991b43f38d4e1733e413efadf60f1a43994b10415df0f241bc",
        ),
    ] {
        let entry = signed_entry(vector_109_fields(label)?)?;
        let bytes = entry.encode();
        assert_eq!(bytes.len(), 430);
        assert_eq!(hex::encode(sha256(&bytes)), sha);
        let read = ReceivedChainEntry::decode(&bytes)?;
        for (sig, held) in read.signatures().iter().zip(entry.signatures()) {
            assert_eq!(sig.encode(), held.encode());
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
        &sign(&record()?.entry_digest(), id.identifier, &key(host), head)?.encode(),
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

/// The `#active` key signs no record: it is in no host role.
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
    assert_eq!(
        sig.verify_log_anchored(&entry_at(POSITION + 1)?, &state, SystemTime::now()),
        Err(RecordSigError::Signature(P256Error::VerificationFailed))
    );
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

/// The `n − s` twin of a valid record signature is refused.
///
/// Mutant (run, then restored): `verify_prehash_lenient` in place of the
/// strict check.
#[test]
fn record_sig_rejected_high_s() -> TestResult {
    let id = operator()?;
    let mut sig = received(&id, HOST.0, id.head)?;
    sig.signature = high_s(&sig.signature);
    assert_eq!(
        sig.verify_log_anchored(&record()?, &id.resolved()?, SystemTime::now()),
        Err(RecordSigError::Signature(P256Error::HighS))
    );
    Ok(())
}

/// The positive control of `push_signature`'s `compile_fail` doctest, in a
/// test target `cargo nextest` runs.
#[test]
fn push_signature_takes_a_record_sig() -> TestResult {
    let mut entry = ChainEntry::new(vector_109_fields("equivocation item b")?)?;
    let sig: RecordSig = filler_sig(entry.entry_digest(), 1);
    entry.push_signature(sig)?;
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
        host_key: host_point(HOST.0),
        host_wrap_key: host_point(HOST.1),
        key_state_head: id.head,
        signature: [0; 64],
    };
    assignment.signature =
        sign_prehash_rfc6979(&key(ACTIVE), &assignment.assignment_digest(&context))?;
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
/// over `digest()`, is a `RecordSig` that names its record and that a
/// receiver counts as log-anchored evidence. `digest()` is `signer_digest`
/// over the record's `entry_digest`, the operator, the host key and the
/// head; a later `KeyState` that adds a host key moves the head the request
/// names. The test is also the positive control of `RecordSig`'s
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
    assert_eq!(request.host_key(), &point(HOST.0));
    assert_eq!(request.host_wrap_key(), &point(HOST.1));
    assert_eq!(request.key_state_head(), &later.head);
    assert_eq!(
        request.digest(),
        signer_digest(
            &entry.entry_digest(),
            &later.identifier,
            &point(HOST.0),
            &later.head
        )
    );
    let signature = sign_prehash_rfc6979(&key(HOST.0), &request.digest())?;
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
    let signature = sign_prehash_rfc6979(&key(HOST.0), &request.digest())?;
    let sig = request.signed(signature)?;
    let mut entry = record()?;
    assert_eq!(
        entry.push_signature(sig),
        Err(ChainError::SignatureForOtherRecord)
    );
    let mut own = earlier;
    own.push_signature(sig)?;
    assert_eq!(own.signatures(), &[sig]);
    Ok(())
}

/// A signature by a key other than the host key, and the high-S twin of the
/// host key's own signature, build no `RecordSig`.
///
/// Mutant (run, then restored): the verification in `signed` deleted.
#[test]
fn record_sig_request_signed_refuses_other_key() -> TestResult {
    let id = operator()?;
    let assignment = assigned(&id, CONTEXT, POSITION)?;
    let entry = record()?;
    let other = request(&assignment, &entry, &id)??;
    let by_active = sign_prehash_rfc6979(&key(ACTIVE), &other.digest())?;
    assert_eq!(
        other.signed(by_active),
        Err(RecordSigError::Signature(P256Error::VerificationFailed))
    );
    let twin = request(&assignment, &entry, &id)??;
    let low = sign_prehash_rfc6979(&key(HOST.0), &twin.digest())?;
    assert_eq!(
        twin.signed(high_s(&low)),
        Err(RecordSigError::Signature(P256Error::HighS))
    );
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
        host_key: host_point(HOST.0),
        host_wrap_key: host_point(HOST.1),
        key_state_head: id.head,
        signature: [0; 64],
    };
    assignment.signature =
        sign_prehash_rfc6979(&key(ACTIVE), &assignment.assignment_digest(&CONTEXT))?;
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
    let record = carrying(vec![*current.assignment()]);
    let request = request_current(&current, &record, &id)??;
    assert_eq!(request.host_key(), &point(HOST.0));
    assert_eq!(request.key_state_head(), &id.head);
    let signature = sign_prehash_rfc6979(&key(HOST.0), &request.digest())?;
    let sig = request.signed(signature)?;
    assert_eq!(sig.record_digest(), &record.record_digest());
    ReceivedRecordSig::decode(&sig.encode())?.verify_own_key(&record)?;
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
    let record = carrying(vec![*current(&id, 1)?.assignment()]);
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
    let record = carrying(vec![*in_force.assignment()]);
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

/// `verify_own_key` reads no key-event log: a signature verifies under the
/// host key it names, and one naming a `key_state_head` that is no event of
/// any chain verifies as well.
#[test]
fn verify_own_key_accepts_a_signature_under_its_own_host_key() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    sig.verify_own_key(&record()?)?;
    let retired = received(&id, HOST.0, [0x77; 32])?;
    retired.verify_own_key(&record()?)?;
    Ok(())
}

/// A signature over another record, under another key than the one it
/// names, or in high-S form does not verify.
///
/// Mutant (run, then restored): `verify_own_key` verifies over the bare
/// `record_digest` in place of `signer_digest`.
#[test]
fn verify_own_key_refuses_another_record_key_or_high_s() -> TestResult {
    let id = operator()?;
    let sig = received(&id, HOST.0, id.head)?;
    assert_eq!(
        sig.verify_own_key(&entry_at(POSITION + 1)?),
        Err(RecordSigError::Signature(P256Error::VerificationFailed))
    );
    let mut other_key = sig;
    other_key.host_key = point(HOST_2.0);
    assert_eq!(
        other_key.verify_own_key(&record()?),
        Err(RecordSigError::Signature(P256Error::VerificationFailed))
    );
    let mut high = sig;
    high.signature = high_s(&sig.signature);
    assert_eq!(
        high.verify_own_key(&record()?),
        Err(RecordSigError::Signature(P256Error::HighS))
    );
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
