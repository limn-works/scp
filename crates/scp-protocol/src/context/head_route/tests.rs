//! Tests of the head-route records, their seal and the head-route reader
//! (`05-contexts.md` §5.16.7; spec 25 Vectors 103, 112 and 121).

use scp_crypto::SignatureContext;
use scp_crypto::composite;
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::chain::{ChainEntry, ChainEntryFields, RECORD_SIG_LEN, RecordSig};
use crate::context::join_key::JoinKeySeal;
use crate::context::record_carrier::{
    CarrierRead, CarrierRecord, MAX_RECORD_CHUNK_BYTES, OpenedLabel, PostedRecord, ReadPost,
};
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::{
    TestOperator, fixture, fixture_key, sign_active, spec_bytes, two_operators,
    unchecked_signature, vector_101_genesis_hash,
};
use crate::test_kel::{Identity, TestResult, incept, key};

/// A chain entry at `position` of the context `genesis_hash` with `count`
/// record signatures of ascending fixture operators, each naming a fixture
/// host key id with a well-formed signature field. The signatures verify
/// under nothing: the decoders read them as bytes.
fn entry_bytes(genesis_hash: [u8; 32], position: u64, count: u32) -> TestResult<Vec<u8>> {
    let field = unchecked_signature()?;
    let mut out = genesis_hash.to_vec();
    out.extend_from_slice(&position.to_be_bytes());
    out.extend_from_slice(&fixture("head route item hash"));
    out.extend_from_slice(&fixture("head route previous hash"));
    out.extend_from_slice(&count.to_be_bytes());
    for operator in 1..=count {
        let mut sig = [0x11u8; RECORD_SIG_LEN];
        sig[..32].fill(u8::try_from(operator).unwrap_or(u8::MAX));
        sig[96..].copy_from_slice(field.as_bytes());
        out.extend_from_slice(&sig);
    }
    Ok(out)
}

fn entry(genesis_hash: [u8; 32], position: u64, count: u32) -> TestResult<ReceivedChainEntry> {
    Ok(ReceivedChainEntry::decode(&entry_bytes(
        genesis_hash,
        position,
        count,
    )?)?)
}

fn genesis() -> [u8; 32] {
    fixture("head route genesis")
}

/// A member's log with `#active` seed `active`, and the head fields it signs
/// at its head.
fn member(seed: u8) -> TestResult<Identity> {
    incept(seed, seed + 1, seed + 2)
}

fn head_fields(member: &Identity, genesis_hash: [u8; 32]) -> HeadFields {
    HeadFields {
        genesis_hash,
        position: 3,
        entry_digest: fixture("head route entry digest"),
        last_sent_sequence: 7,
        member: member.identifier,
        leaf_index: 1,
        key_state_head: member.head,
    }
}

/// A head record of `member` at its head signed by its `#active` key seed
/// `active`.
fn signed_head(member: &Identity, active: u8) -> TestResult<HeadRecord> {
    let fields = head_fields(member, genesis());
    let signature = sign_active(active, &fields.signed_preimage())?;
    Ok(HeadRecord::new(fields, signature, entry(genesis(), 3, 2)?))
}

#[test]
fn head_record_round_trips() -> TestResult {
    let record = signed_head(&member(0x31)?, 0x32)?;
    let bytes = record.encode();
    assert_eq!(HEAD_RECORD_FIXED_LEN, 4848);
    assert_eq!(
        bytes.len(),
        HEAD_RECORD_FIXED_LEN + 4 + 104 + 4 + 2 * RECORD_SIG_LEN
    );
    let decoded = HeadRecord::decode(genesis(), &bytes)?;
    assert_eq!(decoded, record);
    assert_eq!(decoded.encode(), bytes);
    assert_eq!(decoded.fields().position, 3);
    assert_eq!(decoded.fields().last_sent_sequence, 7);
    assert_eq!(decoded.fields().leaf_index, 1);
    assert_eq!(decoded.entry().signatures().len(), 2);
    Ok(())
}

/// The fixed part one byte short, and `len(e)` one under, equal to and one
/// over the bytes left.
#[test]
fn head_record_rejects_trailing_bytes() -> TestResult {
    let bytes = signed_head(&member(0x31)?, 0x32)?.encode();
    assert_eq!(
        HeadRecord::decode(genesis(), &bytes[..HEAD_RECORD_FIXED_LEN - 1]),
        Err(HeadRouteError::Truncated(HeadRouteField::Signature))
    );
    assert_eq!(
        HeadRecord::decode(genesis(), &bytes[..HEAD_RECORD_FIXED_LEN + 3]),
        Err(HeadRouteError::Truncated(HeadRouteField::EntryLength))
    );
    let entry_len = bytes.len() - HEAD_RECORD_FIXED_LEN - 4;
    for (len, refusal) in [
        (
            entry_len - 1,
            Some(HeadRouteError::EntryLength(u32::try_from(entry_len - 1)?)),
        ),
        (entry_len, None),
        (
            entry_len + 1,
            Some(HeadRouteError::EntryLength(u32::try_from(entry_len + 1)?)),
        ),
    ] {
        let mut changed = bytes.clone();
        changed[HEAD_RECORD_FIXED_LEN..HEAD_RECORD_FIXED_LEN + 4]
            .copy_from_slice(&u32::try_from(len)?.to_be_bytes());
        assert_eq!(
            HeadRecord::decode(genesis(), &changed).err(),
            refusal,
            "len(e) = {len}"
        );
    }
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(
        HeadRecord::decode(genesis(), &longer),
        Err(HeadRouteError::EntryLength(u32::try_from(entry_len)?))
    );
    Ok(())
}

/// The appended `e` with 7 and 8 record signatures decodes; with 9 the
/// chain-entry decoder refuses it before reading a signature.
#[test]
fn head_record_entry_over_max_operators_rejected() -> TestResult {
    let record = signed_head(&member(0x31)?, 0x32)?;
    let fixed = &record.encode()[..HEAD_RECORD_FIXED_LEN];
    for (count, refusal) in [
        (7, None),
        (8, None),
        (
            9,
            Some(HeadRouteError::Entry(ChainError::TooManySignatures(9))),
        ),
    ] {
        let e = entry_bytes(genesis(), 3, count)?;
        let mut bytes = fixed.to_vec();
        write_entry(&mut bytes, &e);
        assert_eq!(
            HeadRecord::decode(genesis(), &bytes).err(),
            refusal,
            "{count} signatures"
        );
        let mut post = Vec::new();
        write_entry(&mut post, &e);
        assert_eq!(
            DivergencePost::decode(&post).err(),
            refusal,
            "divergence post, {count} signatures"
        );
    }
    Ok(())
}

/// Signed at the member's head, the signature stays valid after the member
/// rotates `#active`, because it is read at `key_state_head`.
#[test]
fn head_record_signature_verifies_log_anchored() -> TestResult {
    let alice = member(0x31)?;
    let record = signed_head(&alice, 0x32)?;
    assert_eq!(
        record.verify_signature(&alice.resolved()?, SystemTime::now())?,
        ActiveKeyStanding::Uncompromised
    );
    let rotated = alice.rotate(0x35)?;
    assert_eq!(
        record.verify_signature(&rotated.resolved()?, SystemTime::now())?,
        ActiveKeyStanding::Uncompromised
    );
    Ok(())
}

#[test]
fn head_record_signature_rejects_other_identitys_state() -> TestResult {
    let alice = member(0x31)?;
    let record = signed_head(&alice, 0x32)?;
    let bob = member(0x41)?;
    assert_eq!(
        record.verify_signature(&bob.resolved()?, SystemTime::now()),
        Err(HeadRouteError::Key(AnchoredKeyError::IdentityMismatch))
    );
    // A head off the member's own chain names no key.
    let mut off_chain = head_fields(&alice, genesis());
    off_chain.key_state_head = fixture("head off the chain");
    let signature = sign_active(0x32, &off_chain.signed_preimage())?;
    let off = HeadRecord::new(off_chain, signature, entry(genesis(), 3, 2)?);
    assert_eq!(
        off.verify_signature(&alice.resolved()?, SystemTime::now()),
        Err(HeadRouteError::Key(AnchoredKeyError::HeadNotOnChain))
    );
    Ok(())
}

/// A head record read under another context's `genesis_hash` binds another
/// `head_digest`, so its signature does not verify.
#[test]
fn head_record_signature_rejects_other_genesis() -> TestResult {
    let alice = member(0x31)?;
    let bytes = signed_head(&alice, 0x32)?.encode();
    let other = HeadRecord::decode(fixture("another genesis"), &bytes)?;
    assert!(matches!(
        other.verify_signature(&alice.resolved()?, SystemTime::now()),
        Err(HeadRouteError::Signature(_))
    ));
    assert_eq!(
        HeadRecord::decode(genesis(), &bytes)?
            .verify_signature(&alice.resolved()?, SystemTime::now()),
        Ok(ActiveKeyStanding::Uncompromised)
    );
    Ok(())
}

/// PQ-015: the head record's signature is the `#active` key's composite
/// signature over the whole preimage `"SCP-CONTEXT-HEAD-V1:"` ‖
/// `genesis_hash` ‖ `BE64(position)` ‖ `entry_digest` ‖
/// `BE64(last_sent_sequence)` ‖ `member` ‖ `BE32(leaf_index)` ‖
/// `key_state_head` under `SCP-ACTIVE-SIGNATURE-V1`; `head_digest` is its
/// SHA-256. One over the digest, or under the host context string, is
/// refused.
#[test]
fn head_record_signs_its_whole_preimage() -> TestResult {
    let alice = member(0x31)?;
    let fields = head_fields(&alice, genesis());
    let mut expected = HEAD_TAG.to_vec();
    expected.extend_from_slice(&genesis());
    expected.extend_from_slice(&3u64.to_be_bytes());
    expected.extend_from_slice(&fixture("head route entry digest"));
    expected.extend_from_slice(&7u64.to_be_bytes());
    expected.extend_from_slice(alice.identifier.as_bytes());
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&alice.head);
    assert_eq!(fields.signed_preimage(), expected);
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&expected).into();
    assert_eq!(fields.head_digest(), digest);
    let record = signed_head(&alice, 0x32)?;
    composite::verify(
        &crate::test_kel::public_key(0x32)?,
        &expected,
        SignatureContext::Active,
        record.signature().signature(),
    )?;
    let over_digest = HeadRecord::new(fields, sign_active(0x32, &digest)?, entry(genesis(), 3, 2)?);
    let under_host = HeadRecord::new(
        fields,
        crate::context::test_fixtures::sign_with(0x32, &expected, SignatureContext::Host)?,
        entry(genesis(), 3, 2)?,
    );
    for bad in [over_digest, under_host] {
        assert!(matches!(
            bad.verify_signature(&alice.resolved()?, SystemTime::now()),
            Err(HeadRouteError::Signature(_))
        ));
    }
    Ok(())
}

/// A later `KeyState` that drops the signing key `Compromised` leaves the
/// signature valid and names the mark.
#[test]
fn head_record_signature_names_later_compromise() -> TestResult {
    let alice = member(0x31)?;
    let record = signed_head(&alice, 0x32)?;
    let compromised = alice.rotate_dropping(0x35, KeyCondition::Compromised)?;
    assert_eq!(
        record.verify_signature(&compromised.resolved()?, SystemTime::now())?,
        ActiveKeyStanding::Compromised { from: 1 }
    );
    Ok(())
}

/// A head record posts in one blob under HEAD, as `0x00 ‖ R`.
#[test]
fn head_record_posts_single_under_head_label() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let record = signed_head(&member(0x31)?, 0x32)?;
    let PostedRecord::Single { blob } = (CarrierRecord::HeadRecord {
        record: &record,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a head record was chunked".into());
    };
    let opened = seal.open_under(SealLabel::Head, &blob)?;
    assert_eq!(opened[0], 0x00);
    assert_eq!(opened[1..], record.encode()[..]);
    Ok(())
}

#[test]
fn divergence_post_round_trips() -> TestResult {
    let post = DivergencePost::new(entry(genesis(), 5, 3)?);
    let bytes = post.encode();
    assert_eq!(bytes.len(), 4 + 104 + 4 + 3 * RECORD_SIG_LEN);
    assert_eq!(bytes[..4], u32::try_from(bytes.len() - 4)?.to_be_bytes());
    let decoded = DivergencePost::decode(&bytes)?;
    assert_eq!(decoded, post);
    assert_eq!(decoded.encode(), bytes);
    assert_eq!(decoded.entry().fields().position, 5);
    Ok(())
}

/// `len(e)` one under, equal to and one over the bytes left, and a prefix
/// cut short.
#[test]
fn divergence_post_rejects_length_other_than_rest() -> TestResult {
    let bytes = DivergencePost::new(entry(genesis(), 5, 3)?).encode();
    let entry_len = bytes.len() - 4;
    for (len, refusal) in [
        (
            entry_len - 1,
            Some(HeadRouteError::EntryLength(u32::try_from(entry_len - 1)?)),
        ),
        (entry_len, None),
        (
            entry_len + 1,
            Some(HeadRouteError::EntryLength(u32::try_from(entry_len + 1)?)),
        ),
    ] {
        let mut changed = bytes.clone();
        changed[..4].copy_from_slice(&u32::try_from(len)?.to_be_bytes());
        assert_eq!(
            DivergencePost::decode(&changed).err(),
            refusal,
            "len(e) = {len}"
        );
    }
    assert_eq!(
        DivergencePost::decode(&bytes[..3]),
        Err(HeadRouteError::Truncated(HeadRouteField::EntryLength))
    );
    Ok(())
}

/// A divergence post posts in one blob under DIVERGENCE, as `0x00 ‖ R`.
#[test]
fn divergence_post_posts_single_under_divergence_label() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let post = DivergencePost::new(entry(genesis(), 5, 3)?);
    let PostedRecord::Single { blob } = (CarrierRecord::DivergencePost {
        post: &post,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a divergence post was chunked".into());
    };
    let opened = seal.open_under(SealLabel::Divergence, &blob)?;
    assert_eq!(opened[0], 0x00);
    assert_eq!(opened[1..], post.encode()[..]);
    assert_eq!(
        seal.open_under(SealLabel::Head, &blob),
        Err(JoinKeyError::Open)
    );
    Ok(())
}

/// The founding confirmation `operator` signs with `#active` seed `active`,
/// naming `operator`'s head.
fn confirmation(operator: &Identity, active: u8) -> TestResult<FoundingConfirmation> {
    confirmation_at(operator, operator.head, active)
}

fn confirmation_at(
    operator: &Identity,
    key_state_head: [u8; 32],
    active: u8,
) -> TestResult<FoundingConfirmation> {
    let mut confirmation = FoundingConfirmation {
        operator: operator.identifier,
        key_state_head,
        entry_digest_2: fixture("head route entry digest 2"),
        signature: unchecked_signature()?,
    };
    confirmation.signature = sign_active(active, &confirmation.signed_preimage(&genesis()))?;
    Ok(confirmation)
}

#[test]
fn founding_confirmation_verifies_log_anchored() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    confirmation.verify_log_anchored(&genesis(), &operator.resolved()?, SystemTime::now())?;
    let bytes = confirmation.encode();
    assert_eq!(FoundingConfirmation::decode(&bytes)?, confirmation);
    Ok(())
}

/// The operator rotates `#active` after signing; the confirmation, read at
/// its `key_state_head`, still verifies.
#[test]
fn founding_confirmation_verifies_after_later_rotation() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    let rotated = operator.rotate(0x65)?;
    confirmation.verify_log_anchored(&genesis(), &rotated.resolved()?, SystemTime::now())?;
    Ok(())
}

/// Signed by the later `#active` while naming the earlier head: the key
/// `Current` at that head did not sign.
#[test]
fn founding_confirmation_rejects_key_not_current_at_head() -> TestResult {
    let operator = member(0x61)?;
    let first_head = operator.head;
    let rotated = operator.rotate(0x65)?;
    let confirmation = confirmation_at(&rotated, first_head, 0x65)?;
    assert!(matches!(
        confirmation.verify_log_anchored(&genesis(), &rotated.resolved()?, SystemTime::now()),
        Err(HeadRouteError::Signature(_))
    ));
    // The same key at the head where it is `Current` verifies.
    confirmation_at(&rotated, rotated.head, 0x65)?.verify_log_anchored(
        &genesis(),
        &rotated.resolved()?,
        SystemTime::now(),
    )?;
    Ok(())
}

/// A later `KeyState` drops the signing key `Compromised`: refused, naming
/// the position.
#[test]
fn founding_confirmation_rejects_compromised_active() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    let compromised = operator.rotate_dropping(0x65, KeyCondition::Compromised)?;
    assert_eq!(
        confirmation.verify_log_anchored(&genesis(), &compromised.resolved()?, SystemTime::now()),
        Err(HeadRouteError::CompromisedActive { from: 1 })
    );
    let superseded = member(0x61)?.rotate_dropping(0x65, KeyCondition::Superseded)?;
    confirmation.verify_log_anchored(&genesis(), &superseded.resolved()?, SystemTime::now())?;
    Ok(())
}

#[test]
fn founding_confirmation_rejects_other_genesis() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    assert!(matches!(
        confirmation.verify_log_anchored(
            &fixture("another genesis"),
            &operator.resolved()?,
            SystemTime::now()
        ),
        Err(HeadRouteError::Signature(_))
    ));
    assert_ne!(
        confirmation.founding_digest(&genesis()),
        confirmation.founding_digest(&fixture("another genesis"))
    );
    let mut expected = FOUNDING_OK_TAG.to_vec();
    expected.extend_from_slice(&genesis());
    expected.extend_from_slice(operator.identifier.as_bytes());
    expected.extend_from_slice(&operator.head);
    expected.extend_from_slice(&fixture("head route entry digest 2"));
    assert_eq!(confirmation.signed_preimage(&genesis()), expected);
    Ok(())
}

#[test]
fn founding_confirmation_rejects_other_identitys_state() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    let other = member(0x71)?;
    assert_eq!(
        confirmation.verify_log_anchored(&genesis(), &other.resolved()?, SystemTime::now()),
        Err(HeadRouteError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

#[test]
fn founding_confirmation_rejects_other_length() -> TestResult {
    let bytes = confirmation(&member(0x61)?, 0x62)?.encode();
    assert_eq!(FOUNDING_CONFIRMATION_LEN, 4828);
    assert_eq!(bytes.len(), 4828);
    let mut long = bytes.clone();
    long.push(0);
    for (input, refusal) in [
        (&bytes[..4827], Some(4827)),
        (&bytes[..], None),
        (&long[..], Some(4829)),
    ] {
        assert_eq!(
            FoundingConfirmation::decode(input).err(),
            refusal.map(|found| HeadRouteError::Length {
                expected: FOUNDING_CONFIRMATION_LEN,
                found,
            })
        );
    }
    Ok(())
}

/// A founding confirmation posts in one blob under FOUNDING.
#[test]
fn founding_confirmation_posts_single_under_founding_label() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let confirmation = confirmation(&member(0x61)?, 0x62)?;
    let PostedRecord::Single { blob } = (CarrierRecord::FoundingConfirmation {
        confirmation: &confirmation,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a founding confirmation was chunked".into());
    };
    let opened = seal.open_under(SealLabel::Founding, &blob)?;
    assert_eq!(opened[0], 0x00);
    assert_eq!(opened[1..], confirmation.encode()[..]);
    Ok(())
}

/// An assignment of a fixture operator whose identifier is 32 bytes of
/// `operator`, so assignments of ascending `operator` stand in ascending
/// order. Its signature verifies under nothing: the decoder reads it as
/// bytes.
fn fake_assignment(operator: u8) -> TestResult<HostAssignment> {
    Ok(HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: 1,
        host_key_id: [0x01; 32],
        host_wrap_key_id: [0x02; 32],
        key_state_head: fixture("close notice assignment head"),
        signature: unchecked_signature()?,
    })
}

/// `assignments` as the checked list a notice holds.
fn listed(assignments: &[HostAssignment]) -> TestResult<AssignmentList> {
    Ok(AssignmentList::new(assignments.to_vec())?)
}

const LEAF_KEY: [u8; 32] = [0xa7; 32];

fn build_notice(
    entry: ReceivedChainEntry,
    item: &[u8],
    assignments: Vec<HostAssignment>,
) -> Result<CloseNotice, HeadRouteError> {
    CloseNotice::new(CloseNoticeConfig {
        entry,
        item: ItemBytes::new(item).map_err(HeadRouteError::ItemTooLong)?,
        leaf_key: Zeroizing::new(LEAF_KEY),
        sender_leaf_index: 4,
        assignments,
    })
}

fn notice_with(
    entry: ReceivedChainEntry,
    item: &[u8],
    assignments: Vec<HostAssignment>,
) -> TestResult<CloseNotice> {
    Ok(build_notice(entry, item, assignments)?)
}

/// A close notice's bytes with `count` as `m` and `assignments` after it,
/// whatever their number and order.
fn notice_bytes(entry: &[u8], item: &[u8], count: u32, assignments: &[HostAssignment]) -> Vec<u8> {
    let mut out = Vec::new();
    write_entry(&mut out, entry);
    out.extend_from_slice(&u32::try_from(item.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(item);
    out.extend_from_slice(&LEAF_KEY);
    out.extend_from_slice(&4u32.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for assignment in assignments {
        out.extend_from_slice(&assignment.encode());
    }
    out
}

#[test]
fn close_notice_round_trips_and_exposes_parts() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    let assignments = vec![fake_assignment(0x10)?, fake_assignment(0x20)?];
    let notice = notice_with(entry.clone(), b"closing commit item", assignments.clone())?;
    let bytes = notice.encode();
    assert!(
        *bytes == notice_bytes(&entry.encode(), b"closing commit item", 2, &assignments),
        "the notice's bytes differ from the layout"
    );
    let decoded = CloseNotice::decode(&bytes)?;
    assert_eq!(decoded.entry(), &entry);
    assert_eq!(decoded.item(), b"closing commit item");
    assert!(decoded.leaf_key() == &LEAF_KEY, "leaf_key differs");
    assert_eq!(decoded.sender_leaf_index(), 4);
    assert_eq!(decoded.assignments(), &assignments[..]);
    assert!(decoded.encode() == bytes, "the re-encoded notice differs");
    Ok(())
}

#[test]
fn close_notice_rejects_unsorted_assignments() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    let descending = vec![fake_assignment(0x20)?, fake_assignment(0x10)?];
    assert_eq!(
        build_notice(entry.clone(), b"item", descending.clone()).err(),
        Some(HeadRouteError::AssignmentOrder)
    );
    assert_eq!(
        CloseNotice::decode(&notice_bytes(&entry.encode(), b"item", 2, &descending)).err(),
        Some(HeadRouteError::AssignmentOrder)
    );
    Ok(())
}

#[test]
fn close_notice_rejects_duplicate_operator() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    let twice = vec![fake_assignment(0x10)?, fake_assignment(0x10)?];
    assert_eq!(
        build_notice(entry.clone(), b"item", twice.clone()).err(),
        Some(HeadRouteError::AssignmentOrder)
    );
    assert_eq!(
        CloseNotice::decode(&notice_bytes(&entry.encode(), b"item", 2, &twice)).err(),
        Some(HeadRouteError::AssignmentOrder)
    );
    Ok(())
}

/// A notice with no assignment is refused through `new` and `decode`,
/// because no record signature of its entry could count (§5.16.6 check
/// 11); the assignment list's reader refuses `m` of 0.
#[test]
fn close_notice_rejects_no_assignments() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    assert_eq!(
        build_notice(entry.clone(), b"item", Vec::new()).err(),
        Some(HeadRouteError::NoAssignments)
    );
    assert_eq!(
        CloseNotice::decode(&notice_bytes(&entry.encode(), b"item", 0, &[])).err(),
        Some(HeadRouteError::NoAssignments)
    );
    Ok(())
}

/// The reader stops at the first rule the bytes break: assignments out of
/// order ahead of a cut-short assignment are refused for their order.
#[test]
fn close_notice_order_fault_precedes_a_later_truncation() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    let bytes = notice_bytes(
        &entry.encode(),
        b"item",
        3,
        &[fake_assignment(0x20)?, fake_assignment(0x10)?],
    );
    assert_eq!(
        CloseNotice::decode(&bytes).err(),
        Some(HeadRouteError::AssignmentOrder)
    );
    Ok(())
}

/// `m` of 7 and 8 accepted, 9 refused through `new` and `decode`, and
/// `m = u32::MAX` over a 60-byte tail refused before any allocation.
#[test]
fn close_notice_assignments_at_max_operators() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    for (count, refusal) in [
        (7u8, None),
        (8, None),
        (9, Some(HeadRouteError::TooManyAssignments(9))),
    ] {
        let assignments: Vec<HostAssignment> = (1..=count)
            .map(fake_assignment)
            .collect::<TestResult<_>>()?;
        assert_eq!(
            build_notice(entry.clone(), b"item", assignments.clone()).err(),
            refusal,
            "new, m = {count}"
        );
        let bytes = notice_bytes(&entry.encode(), b"item", u32::from(count), &assignments);
        assert_eq!(
            CloseNotice::decode(&bytes).err(),
            refusal,
            "decode, m = {count}"
        );
    }
    let mut bytes = notice_bytes(&entry.encode(), b"item", u32::MAX, &[]);
    bytes.extend_from_slice(&[0u8; 60]);
    assert_eq!(
        CloseNotice::decode(&bytes).err(),
        Some(HeadRouteError::TooManyAssignments(u32::MAX))
    );
    Ok(())
}

/// `len(i)` past `MAX_ITEM_BYTES` over 10 bytes is refused as too long;
/// at and one under the bound, over 10 bytes, the item is cut short.
#[test]
fn close_notice_item_length_checked_before_read() -> TestResult {
    let entry = entry(genesis(), 9, 2)?.encode();
    for (len, refusal) in [
        (
            MAX_ITEM_BYTES + 1,
            HeadRouteError::ItemTooLong(ItemTooLong(MAX_ITEM_BYTES + 1)),
        ),
        (
            MAX_ITEM_BYTES,
            HeadRouteError::Truncated(HeadRouteField::Item),
        ),
        (
            MAX_ITEM_BYTES - 1,
            HeadRouteError::Truncated(HeadRouteField::Item),
        ),
    ] {
        let mut bytes = Vec::new();
        write_entry(&mut bytes, &entry);
        bytes.extend_from_slice(&u32::try_from(len)?.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            CloseNotice::decode(&bytes).err(),
            Some(refusal),
            "len(i) = {len}"
        );
    }
    Ok(())
}

#[test]
fn close_notice_rejects_trailing_bytes() -> TestResult {
    let notice = notice_with(
        entry(genesis(), 9, 2)?,
        b"item",
        vec![fake_assignment(0x10)?],
    )?;
    let mut bytes = notice.encode();
    bytes.push(0);
    assert_eq!(
        CloseNotice::decode(&bytes).err(),
        Some(HeadRouteError::TrailingBytes(1))
    );
    let bytes = notice.encode();
    assert_eq!(
        CloseNotice::decode(&bytes[..bytes.len() - 1]).err(),
        Some(HeadRouteError::Truncated(HeadRouteField::Assignment))
    );
    Ok(())
}

#[test]
fn close_notice_debug_prints_no_key_byte() -> TestResult {
    let notice = notice_with(
        entry(genesis(), 9, 2)?,
        b"item",
        vec![fake_assignment(0x10)?],
    )?;
    let debug = format!("{notice:?}");
    assert!(debug.starts_with("CloseNotice"), "unexpected Debug form");
    assert!(!debug.contains("167"), "Debug prints a leaf_key byte");
    assert!(!debug.contains("a7"), "Debug prints a leaf_key byte");
    Ok(())
}

/// A chain entry of `genesis_hash` at position 9 signed by each of
/// `signers` under its host key at its head.
fn signed_entry(
    genesis_hash: [u8; 32],
    signers: &[&TestOperator],
) -> TestResult<ReceivedChainEntry> {
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash,
        position: 9,
        item_hash: fixture("close notice item hash"),
        previous_hash: fixture("close notice previous hash"),
    })?;
    for signer in signers {
        let sig = RecordSig::sign_for_testing(
            &entry,
            signer.operator(),
            &key(signer.host.0)?,
            signer.id.head,
        )?;
        entry.push_signature(sig)?;
    }
    Ok(ReceivedChainEntry::decode(&entry.encode())?)
}

/// Two operators, a threshold of 2, their states, and their assignments in
/// the context `genesis()`.
struct CloseSet {
    operators: [TestOperator; 2],
    set: OperatorSet,
    states: OperatorStates,
    assignments: Vec<HostAssignment>,
}

fn close_set() -> TestResult<CloseSet> {
    let operators = two_operators(0x81, 0x91)?;
    let ids = [operators[0].operator(), operators[1].operator()];
    Ok(CloseSet {
        set: OperatorSet::new(2, &ids, ids[0])?,
        states: OperatorStates::new(vec![operators[0].state()?, operators[1].state()?])?,
        assignments: vec![
            operators[0].assignment(&genesis(), 1)?,
            operators[1].assignment(&genesis(), 1)?,
        ],
        operators,
    })
}

impl CloseSet {
    fn check(&self) -> CloseNoticeCheck<'_> {
        CloseNoticeCheck {
            now: SystemTime::now(),
            genesis_hash: genesis(),
            operator_set: &self.set,
            operator_states: &self.states,
        }
    }
}

/// A notice longer than one blob posts as a first blob and chunks: its
/// chunks open under CLOSE-CHUNK and not under CLOSE, its `A` passes the
/// check, and the reassembled `R` decodes to the notice.
#[test]
fn close_notice_chunked_round_trips() -> TestResult {
    let close = close_set()?;
    let entry = signed_entry(genesis(), &[&close.operators[0], &close.operators[1]])?;
    let item = vec![0x5a; MAX_RECORD_CHUNK_BYTES + 1_000];
    let notice = notice_with(entry, &item, close.assignments.clone())?;
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let PostedRecord::Chunked { first_blob, chunks } = (CarrierRecord::CloseNotice {
        notice: &notice,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a notice past one blob was posted whole".into());
    };
    assert_eq!(chunks.len(), 2);
    for chunk in &chunks {
        assert_eq!(
            seal.open_under(SealLabel::Close, &chunk.blob),
            Err(JoinKeyError::Open)
        );
        assert!(seal.open_under(SealLabel::CloseChunk, &chunk.blob).is_ok());
    }
    let check = close.check();
    let HeadRouteRecord::CloseFirst(post) = seal.open_head_route_blob(&first_blob)? else {
        return Err("a close notice's first blob read as another kind".into());
    };
    let ReadPost::First(first) = (CarrierRead::CloseNotice {
        check: &check,
        seal: &seal,
    })
    .read_opened_post(post)?
    else {
        return Err("a first blob read as a single blob".into());
    };
    let mut head = first.authorize()?;
    let routes = head.chunk_routes();
    for (index, chunk) in (0u32..).zip(&chunks) {
        assert_eq!(routes[usize::try_from(index)?], chunk.route);
        head.accept_chunk(index, &chunk.blob)?;
    }
    let record = head.finish()?;
    assert!(record == notice.encode(), "the reassembled notice differs");
    let checked = check.check(ReceivedCloseNotice::decode(&record)?)?;
    assert_eq!(checked.item(), &item[..]);

    // A notice of one blob posts as `0x00 ‖ R` under CLOSE.
    let small = notice_with(notice.entry().clone(), b"item", close.assignments.clone())?;
    let PostedRecord::Single { blob } = (CarrierRecord::CloseNotice {
        notice: &small,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a small notice was chunked".into());
    };
    let HeadRouteRecord::Close(received) = seal.open_head_route_blob(&blob)? else {
        return Err("a close notice read as another kind".into());
    };
    let read = check.check(received)?;
    assert!(read.encode() == small.encode(), "the read notice differs");
    Ok(())
}

/// A first blob whose `A` differs from the reassembled notice's in one field
/// holds no record: `finish` compares each field of `A` with `R`'s, `e`
/// (field 0) and the assignment field (field 1), and refuses the first that
/// differs; an `A` equal to `R`'s fields passes.
#[test]
fn close_notice_finish_compares_a_with_r() -> TestResult {
    use crate::context::record_carrier::{CarrierError, CarrierKind, post_record, testing};
    let notice = notice_with(
        entry(genesis(), 9, 2)?,
        &vec![0x5a; MAX_RECORD_CHUNK_BYTES + 1_000],
        vec![fake_assignment(0x10)?],
    )?;
    let entry_field = notice.entry().encode();
    let assignment_field = notice.assignment_field();
    let other_entry = entry(genesis(), 10, 2)?.encode();
    let other_assignments = notice_with(
        notice.entry().clone(),
        b"item",
        vec![fake_assignment(0x20)?],
    )?
    .assignment_field();
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    for (head, refusal) in [
        (
            [&other_entry[..], &assignment_field[..]],
            Some(CarrierError::FieldMismatch(0)),
        ),
        (
            [&entry_field[..], &other_assignments[..]],
            Some(CarrierError::FieldMismatch(1)),
        ),
        ([&entry_field[..], &assignment_field[..]], None),
    ] {
        let PostedRecord::Chunked { first_blob, chunks } =
            post_record(CarrierKind::CloseNotice, &notice.encode(), &head, &seal)?
        else {
            return Err("a notice past one blob was posted whole".into());
        };
        let HeadRouteRecord::CloseFirst(post) = seal.open_head_route_blob(&first_blob)? else {
            return Err("a close notice's first blob read as another kind".into());
        };
        let ReadPost::First(first) = (CarrierRead::CloseNotice {
            check: &testing::PassingCheck,
            seal: &seal,
        })
        .read_opened_post(post)?
        else {
            return Err("a first blob read as a single blob".into());
        };
        let mut head = first.authorize()?;
        for (index, chunk) in (0u32..).zip(&chunks) {
            head.accept_chunk(index, &chunk.blob)?;
        }
        assert_eq!(head.finish().err(), refusal);
    }
    Ok(())
}

/// `e` signed by one of two operators at a threshold of 2 is refused before
/// any chunk; signed by both, it passes.
#[test]
fn close_notice_head_check_refuses_below_threshold() -> TestResult {
    let close = close_set()?;
    let one = signed_entry(genesis(), &[&close.operators[0]])?;
    assert_eq!(
        close
            .check()
            .check_signers(&one, &listed(&close.assignments)?),
        Err(HeadRouteError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    let both = signed_entry(genesis(), &[&close.operators[0], &close.operators[1]])?;
    close
        .check()
        .check_signers(&both, &listed(&close.assignments)?)?;
    let other = signed_entry(
        fixture("another genesis"),
        &[&close.operators[0], &close.operators[1]],
    )?;
    assert_eq!(
        close
            .check()
            .check_signers(&other, &listed(&close.assignments)?),
        Err(HeadRouteError::OtherContext)
    );
    // Through the carrier's sealed check, the refusal is the head check's.
    let refused = notice_with(one, b"item", close.assignments.clone())?;
    let fields = vec![refused.entry().encode(), refused.assignment_field()];
    assert_eq!(
        sealed::CheckHead::check(&close.check(), &fields),
        Err(HeadRefusal)
    );
    Ok(())
}

/// An operator whose signature verifies under its host key, but whose
/// assignment in the notice names another host key, is not counted.
#[test]
fn close_notice_head_check_refuses_unnamed_host_key() -> TestResult {
    let close = close_set()?;
    let both = signed_entry(genesis(), &[&close.operators[0], &close.operators[1]])?;
    let mut assignments = close.assignments.clone();
    assignments[1].host_key_id = crate::test_kel::key_id(0x7a)?;
    assert_eq!(
        close.check().check_signers(&both, &listed(&assignments)?),
        Err(HeadRouteError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    Ok(())
}

/// A signature whose host key a later `KeyState` marks `Compromised` is not
/// counted: the reader did not first see the notice.
#[test]
fn close_notice_head_check_refuses_compromised_host_key() -> TestResult {
    let mut close = close_set()?;
    let both = signed_entry(genesis(), &[&close.operators[0], &close.operators[1]])?;
    let host = close.operators[1].host.0;
    let dropped = close.operators[1]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    close.states = OperatorStates::new(vec![close.operators[0].state()?, dropped.resolved()?])?;
    assert_eq!(
        close
            .check()
            .check_signers(&both, &listed(&close.assignments)?),
        Err(HeadRouteError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    Ok(())
}

fn reattest_post() -> TestResult<ReattestPost> {
    Ok(ReattestPost {
        position: 12,
        entry_digest: fixture("reattest entry digest"),
        operator: Identifier::from_bytes(fixture("reattest operator")),
        key_state_head: fixture("reattest key state head"),
        signature: unchecked_signature()?,
    })
}

/// PQ-015: a re-attestation post is `BE64(position)` ‖ `entry_digest` ‖
/// `operator` ‖ `key_state_head` ‖ the 4,732-byte signature field, 4,836
/// bytes.
#[test]
fn reattest_post_round_trips_at_4836_bytes() -> TestResult {
    let post = reattest_post()?;
    let bytes = post.encode();
    assert_eq!(REATTEST_POST_LEN, 4836);
    assert_eq!(bytes.len(), 4836);
    assert_eq!(&bytes[104..], post.signature.as_bytes().as_slice());
    assert_eq!(bytes[..8], 12u64.to_be_bytes());
    assert_eq!(bytes[8..40], fixture("reattest entry digest"));
    assert_eq!(bytes[40..72], fixture("reattest operator"));
    assert_eq!(bytes[72..104], fixture("reattest key state head"));
    assert_eq!(ReattestPost::decode(&bytes)?, post);
    Ok(())
}

#[test]
fn reattest_post_rejects_other_length() -> TestResult {
    let bytes = reattest_post()?.encode();
    let mut long = bytes.clone();
    long.push(0);
    for (input, refusal) in [
        (&bytes[..4835], Some(4835)),
        (&bytes[..], None),
        (&long[..], Some(4837)),
    ] {
        assert_eq!(
            ReattestPost::decode(input).err(),
            refusal.map(|found| HeadRouteError::Length {
                expected: REATTEST_POST_LEN,
                found,
            })
        );
    }
    Ok(())
}

/// Sealed under REATTEST, the reader returns a re-attestation post; the
/// same bytes sealed under HEAD do not read as one.
#[test]
fn reattest_post_opens_only_under_its_label() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let post = reattest_post()?;
    let PostedRecord::Single { blob } = (CarrierRecord::ReattestPost {
        post: &post,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a reattest post was chunked".into());
    };
    let HeadRouteRecord::Reattest(read) = seal.open_head_route_blob(&blob)? else {
        return Err("a reattest post read as another kind".into());
    };
    assert_eq!(read, post);
    assert_eq!(
        seal.open_under(SealLabel::Head, &blob),
        Err(JoinKeyError::Open)
    );
    let mut plaintext = vec![0x00];
    plaintext.extend_from_slice(&post.encode());
    let under_head = seal.seal_under(SealLabel::Head, &plaintext)?;
    assert_eq!(
        seal.open_head_route_blob(&under_head).err(),
        Some(HeadRouteError::Truncated(HeadRouteField::Signature)),
        "168 bytes under HEAD read as a head record"
    );
    Ok(())
}

/// A signature by an operator outside the reader's operator set is not
/// counted, though its signer has a state the reader holds and an
/// assignment the notice carries: with it the count would reach the
/// threshold of 2, without it the count is 1.
#[test]
fn close_notice_head_check_refuses_signer_outside_operator_set() -> TestResult {
    let mut operators = [
        TestOperator::new(0x81)?,
        TestOperator::new(0x91)?,
        TestOperator::new(0xa1)?,
    ];
    operators.sort_by(|a, b| a.operator().as_bytes().cmp(b.operator().as_bytes()));
    let [inside, outside] = [&operators[0], &operators[2]];
    let other = &operators[1];
    let set = OperatorSet::new(2, &[inside.operator(), other.operator()], inside.operator())?;
    let states = OperatorStates::new(vec![inside.state()?, other.state()?, outside.state()?])?;
    let check = CloseNoticeCheck {
        now: SystemTime::now(),
        genesis_hash: genesis(),
        operator_set: &set,
        operator_states: &states,
    };
    let signed = signed_entry(genesis(), &[inside, outside])?;
    let assignments = vec![
        inside.assignment(&genesis(), 1)?,
        outside.assignment(&genesis(), 1)?,
    ];
    assert_eq!(
        check.check_signers(&signed, &listed(&assignments)?),
        Err(HeadRouteError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    // The positive control: the second operator of the set signs in the
    // outsider's place.
    let signed = signed_entry(genesis(), &[inside, other])?;
    let assignments = vec![
        inside.assignment(&genesis(), 1)?,
        other.assignment(&genesis(), 1)?,
    ];
    check.check_signers(&signed, &listed(&assignments)?)?;
    Ok(())
}

/// One blob of each kind, posted through its `CarrierRecord` variant (or
/// sealed under its label for the two kinds this part posts no entry for),
/// returns its kind from the reader.
#[test]
fn head_route_blob_opens_under_its_one_label() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let member = member(0x31)?;
    let head = signed_head(&member, 0x32)?;
    let divergence = DivergencePost::new(entry(genesis(), 5, 3)?);
    let confirmation = confirmation(&member, 0x32)?;
    let notice = notice_with(
        entry(genesis(), 9, 2)?,
        b"item",
        vec![fake_assignment(0x10)?],
    )?;
    let reattest = reattest_post()?;
    let blobs = [
        single(CarrierRecord::HeadRecord {
            record: &head,
            seal: &seal,
        })?,
        single(CarrierRecord::DivergencePost {
            post: &divergence,
            seal: &seal,
        })?,
        single(CarrierRecord::FoundingConfirmation {
            confirmation: &confirmation,
            seal: &seal,
        })?,
        single(CarrierRecord::CloseNotice {
            notice: &notice,
            seal: &seal,
        })?,
        single(CarrierRecord::ReattestPost {
            post: &reattest,
            seal: &seal,
        })?,
        seal.seal_under(SealLabel::Resubmit, b"\x00resubmission")?,
        seal.seal_under(SealLabel::Misconduct, b"\x00attestation")?,
        seal.seal_under(SealLabel::Evidence, b"\x00evidence")?,
    ];
    let read: Vec<HeadRouteRecord> = blobs
        .iter()
        .map(|blob| seal.open_head_route_blob(blob))
        .collect::<Result<_, _>>()?;
    let [
        HeadRouteRecord::Head(read_head),
        HeadRouteRecord::Divergence(read_divergence),
        HeadRouteRecord::Founding(read_confirmation),
        HeadRouteRecord::Close(read_notice),
        HeadRouteRecord::Reattest(read_reattest),
        HeadRouteRecord::Resubmission(read_resubmission),
        HeadRouteRecord::Misconduct(read_misconduct),
        HeadRouteRecord::Evidence(read_evidence),
    ] = &read[..]
    else {
        return Err(format!("kinds read: {read:?}").into());
    };
    assert_eq!(read_head, &head);
    assert_eq!(read_divergence, &divergence);
    assert_eq!(read_confirmation, &confirmation);
    assert!(
        read_notice.0.encode() == notice.encode(),
        "the read notice differs"
    );
    assert_eq!(read_reattest, &reattest);
    assert_eq!(read_resubmission, b"resubmission");
    assert_eq!(read_misconduct, b"attestation");
    assert_eq!(read_evidence.label(), OpenedLabel::Evidence);
    Ok(())
}

/// The blob of one single-blob post.
fn single(record: CarrierRecord<'_>) -> TestResult<Vec<u8>> {
    match record.post()? {
        PostedRecord::Single { blob } => Ok(blob),
        PostedRecord::Chunked { .. } => Err("a single-blob record was chunked".into()),
    }
}

/// R3: each `CarrierRecord` variant this part adds posts under the label
/// of its own kind, which the reader names.
#[test]
fn each_kind_posts_under_its_label() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let member = member(0x31)?;
    let head = signed_head(&member, 0x32)?;
    let divergence = DivergencePost::new(entry(genesis(), 5, 3)?);
    let confirmation = confirmation(&member, 0x32)?;
    let notice = notice_with(
        entry(genesis(), 9, 2)?,
        b"item",
        vec![fake_assignment(0x10)?],
    )?;
    let reattest = reattest_post()?;
    for (record, label) in [
        (
            CarrierRecord::HeadRecord {
                record: &head,
                seal: &seal,
            },
            SealLabel::Head,
        ),
        (
            CarrierRecord::DivergencePost {
                post: &divergence,
                seal: &seal,
            },
            SealLabel::Divergence,
        ),
        (
            CarrierRecord::FoundingConfirmation {
                confirmation: &confirmation,
                seal: &seal,
            },
            SealLabel::Founding,
        ),
        (
            CarrierRecord::CloseNotice {
                notice: &notice,
                seal: &seal,
            },
            SealLabel::Close,
        ),
        (
            CarrierRecord::ReattestPost {
                post: &reattest,
                seal: &seal,
            },
            SealLabel::Reattest,
        ),
    ] {
        let blob = single(record)?;
        let opened: Vec<SealLabel> = HEAD_ROUTE_LABELS
            .into_iter()
            .filter(|l| seal.open_under(*l, &blob).is_ok())
            .collect();
        assert_eq!(opened, [label]);
    }
    Ok(())
}

/// A blob sealed for another context, or under another join key, opens
/// under no label and is discarded.
#[test]
fn head_route_blob_opening_under_no_label_discarded() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let post = DivergencePost::new(entry(genesis(), 5, 3)?);
    let blob = single(CarrierRecord::DivergencePost {
        post: &post,
        seal: &seal,
    })?;
    assert!(matches!(
        seal.open_head_route_blob(&blob)?,
        HeadRouteRecord::Divergence(_)
    ));
    let other_context = HeadRouteSeal::new(&key, fixture("another genesis"));
    assert_eq!(
        other_context.open_head_route_blob(&blob).err(),
        Some(HeadRouteError::NoLabelOpens)
    );
    let other_key = JoinKey::generate()?;
    assert_eq!(
        HeadRouteSeal::new(&other_key, genesis())
            .open_head_route_blob(&blob)
            .err(),
        Some(HeadRouteError::NoLabelOpens)
    );
    assert_eq!(
        seal.open_head_route_blob(&[0u8; 47]).err(),
        Some(HeadRouteError::Seal(JoinKeyError::SealTooShort(47)))
    );
    Ok(())
}

/// An opener that opens under HEAD and CLOSE: the blob names no kind. The
/// selection tries all eight labels whatever opens.
#[test]
fn head_route_blob_opening_under_two_labels_discarded() {
    let mut tried = Vec::new();
    let selected = select_label(|label| {
        tried.push(label);
        if matches!(label, SealLabel::Head | SealLabel::Close) {
            Ok(vec![0x00])
        } else {
            Err(JoinKeyError::Open)
        }
    });
    assert_eq!(selected.err(), Some(HeadRouteError::SeveralLabelsOpen));
    assert_eq!(tried, HEAD_ROUTE_LABELS);
    let mut tried = Vec::new();
    let one = select_label(|label| {
        tried.push(label);
        if label == SealLabel::Head {
            Ok(vec![0x00])
        } else {
            Err(JoinKeyError::Open)
        }
    });
    assert_eq!(one.ok().map(|(label, _)| label), Some(SealLabel::Head));
    assert_eq!(tried, HEAD_ROUTE_LABELS);
}

/// GCM's field product: blocks as big-endian `u128`, bit 0 of the block the
/// top bit (NIST SP 800-38D §6.3).
fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 {
            (v >> 1) ^ (0xe1 << 120)
        } else {
            v >> 1
        };
    }
    z
}

/// `x^(2^128 - 2)`, the inverse of a non-zero `x`.
fn gf_inv(x: u128) -> u128 {
    let mut r = 1u128 << 127;
    for bit in (0..128).rev() {
        r = gf_mul(r, r);
        if bit != 0 {
            r = gf_mul(r, x);
        }
    }
    r
}

/// For the AES-256 key a head-route seal derives under `label` from the
/// salt `salt`: `H` = AES(0^128) and `E(J0)` = AES(0^96 ‖ BE32(1)).
fn gcm_subkeys(label: SealLabel, salt: &[u8; 32]) -> TestResult<(u128, u128)> {
    use aes::Aes256;
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use hkdf::Hkdf;
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), &fixture("join key"))
        .expand(label.as_bytes(), k.as_mut())
        .map_err(|_| "HKDF expand")?;
    let cipher = Aes256::new(GenericArray::from_slice(k.as_ref()));
    let mut h = GenericArray::from([0u8; 16]);
    cipher.encrypt_block(&mut h);
    let mut j0 = [0u8; 16];
    j0[15] = 1;
    let mut ej0 = GenericArray::from(j0);
    cipher.encrypt_block(&mut ej0);
    Ok((
        u128::from_be_bytes(h.into()),
        u128::from_be_bytes(ej0.into()),
    ))
}

/// One blob that AES-256-GCM, which commits to no key, opens under both the
/// HEAD and the CLOSE seal: a one-block ciphertext `X` solved so the two
/// keys' tags agree. With `aad` = `genesis_hash` (blocks `A1`, `A2`) and the
/// length block `L`, each key's tag is `A1·H⁴ ⊕ A2·H³ ⊕ X·H² ⊕ L·H ⊕
/// E(J0)`, so `X = (A1(H1⁴⊕H2⁴) ⊕ A2(H1³⊕H2³) ⊕ L(H1⊕H2) ⊕ E1 ⊕ E2) /
/// (H1⊕H2)²`. Both openings are checked first, so the blob is one a
/// two-label reader would read; the head-route reader, the one public read
/// of a blob at a head route, holds no record for it.
#[test]
fn head_route_blob_opening_under_two_real_seals_holds_no_record() -> TestResult {
    let genesis_hash = genesis();
    let salt = fixture("two-label collision salt");
    let (h1, e1) = gcm_subkeys(SealLabel::Head, &salt)?;
    let (h2, e2) = gcm_subkeys(SealLabel::Close, &salt)?;
    let a1 = u128::from_be_bytes(genesis_hash[..16].try_into()?);
    let a2 = u128::from_be_bytes(genesis_hash[16..].try_into()?);
    let l = (256u128 << 64) | 128;
    let pow = |h: u128, n: u32| (1..n).fold(h, |acc, _| gf_mul(acc, h));
    let rhs = gf_mul(a1, pow(h1, 4) ^ pow(h2, 4))
        ^ gf_mul(a2, pow(h1, 3) ^ pow(h2, 3))
        ^ gf_mul(l, h1 ^ h2)
        ^ e1
        ^ e2;
    let x = gf_mul(rhs, gf_inv(gf_mul(h1 ^ h2, h1 ^ h2)));
    let tag = gf_mul(a1, pow(h1, 4))
        ^ gf_mul(a2, pow(h1, 3))
        ^ gf_mul(x, pow(h1, 2))
        ^ gf_mul(l, h1)
        ^ e1;
    let mut blob = salt.to_vec();
    blob.extend_from_slice(&x.to_be_bytes());
    blob.extend_from_slice(&tag.to_be_bytes());
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis_hash);
    assert!(
        seal.open_under(SealLabel::Head, &blob).is_ok(),
        "HEAD opens"
    );
    assert!(
        seal.open_under(SealLabel::Close, &blob).is_ok(),
        "CLOSE opens"
    );
    assert_eq!(
        seal.open_head_route_blob(&blob).err(),
        Some(HeadRouteError::SeveralLabelsOpen)
    );
    Ok(())
}

/// A first blob under a label whose kind travels in one blob is refused with
/// the error that names it (ruling S10 (a)).
#[test]
fn head_route_first_blob_of_single_kind_refused() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let record = signed_head(&member(0x31)?, 0x32)?.encode();
    let mut first = vec![0x01];
    first.extend_from_slice(&record);
    assert_eq!(
        seal.open_head_route_blob(&seal.seal_under(SealLabel::Head, &first)?)
            .err(),
        Some(HeadRouteError::FirstBlobOfSingleBlobKind)
    );
    let mut single = vec![0x00];
    single.extend_from_slice(&record);
    assert!(matches!(
        seal.open_head_route_blob(&seal.seal_under(SealLabel::Head, &single)?)?,
        HeadRouteRecord::Head(_)
    ));
    assert_eq!(
        seal.open_head_route_blob(&seal.seal_under(SealLabel::Head, &[])?)
            .err(),
        Some(HeadRouteError::Form(CarrierError::Empty))
    );
    Ok(())
}

/// `UnknownForm` names only a form byte the form rule does not define: 0x02
/// under any label, a single-blob kind's or a chunked kind's.
#[test]
fn head_route_undefined_form_byte_refused() -> TestResult {
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    for label in [SealLabel::Divergence, SealLabel::Close, SealLabel::Evidence] {
        assert_eq!(
            seal.open_head_route_blob(&seal.seal_under(label, &[0x02, 0x00])?)
                .err(),
            Some(HeadRouteError::Form(CarrierError::UnknownForm(0x02))),
            "{label:?}"
        );
    }
    Ok(())
}

/// A close notice's chunks open under no head-route label; its first blob
/// reads as a close notice's first blob, which a close-notice read reads
/// and a founding-evidence read refuses.
#[test]
fn close_notice_chunk_opens_under_no_head_route_label() -> TestResult {
    let close = close_set()?;
    let entry = signed_entry(genesis(), &[&close.operators[0], &close.operators[1]])?;
    let notice = notice_with(
        entry,
        &vec![0x5a; MAX_RECORD_CHUNK_BYTES + 1_000],
        close.assignments.clone(),
    )?;
    let key = fixture_key();
    let seal = HeadRouteSeal::new(&key, genesis());
    let PostedRecord::Chunked { first_blob, chunks } = (CarrierRecord::CloseNotice {
        notice: &notice,
        seal: &seal,
    })
    .post()?
    else {
        return Err("a notice past one blob was posted whole".into());
    };
    for chunk in &chunks {
        assert_eq!(
            seal.open_head_route_blob(&chunk.blob).err(),
            Some(HeadRouteError::NoLabelOpens)
        );
    }
    let HeadRouteRecord::CloseFirst(post) = seal.open_head_route_blob(&first_blob)? else {
        return Err("a close notice's first blob read as another kind".into());
    };
    let check = close.check();
    let read = CarrierRead::CloseNotice {
        check: &check,
        seal: &seal,
    };
    let ReadPost::First(first) = read.read_opened_post(post)? else {
        return Err("a first blob read as a single blob".into());
    };
    assert_eq!(first.chunk_count(), 2);
    let HeadRouteRecord::CloseFirst(post) = seal.open_head_route_blob(&first_blob)? else {
        return Err("a close notice's first blob read as another kind".into());
    };
    let passing = crate::context::record_carrier::testing::PassingCheck;
    let evidence_read = CarrierRead::Evidence {
        founding: &passing,
        drop: &passing,
        observation: &passing,
        seal: &seal,
    };
    assert_eq!(
        evidence_read.read_opened_post(post).err(),
        Some(CarrierError::OtherLabel {
            posted: OpenedLabel::Close,
            read: OpenedLabel::Evidence,
        })
    );
    Ok(())
}

/// Spec 25 Vector 112's `entry_digest_3`.
const VECTOR_112_ENTRY_DIGEST_3: &str =
    "801f9020b4252eb4f9d0b2c4e6051c9f15401e1ca020ed2f01427c41562eee3f";

/// Spec 25 Vector 101's member operator, "genesis operator member".
const VECTOR_101_MEMBER: &str = "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40";

fn array32(hex_value: &str) -> TestResult<[u8; 32]> {
    Ok(hex::decode(hex_value)?
        .try_into()
        .map_err(|_| "not 32 bytes")?)
}

/// `0x00 ‖ record` sealed under `label` with the salt fixture `salt`, as
/// the generator seals it.
fn sealed_single(label: SealLabel, salt: &str, record: &[u8]) -> TestResult<Vec<u8>> {
    let key = fixture_key();
    let mut plaintext = vec![0x00];
    plaintext.extend_from_slice(record);
    Ok(
        JoinKeySeal::new(&key, vector_101_genesis_hash()?).seal_with_fixed_salt(
            label,
            &fixture(salt),
            &plaintext,
        )?,
    )
}

/// Spec 25 Vector 121's head fields and their `head_digest`, which no key
/// enters: position 3, Vector 112's `entry_digest_3`, last sent sequence
/// 7, Vector 101's member at leaf 1 and its genesis head.
#[test]
fn head_digest_matches_vector_121() -> TestResult {
    let fields = HeadFields {
        genesis_hash: vector_101_genesis_hash()?,
        position: 3,
        entry_digest: array32(VECTOR_112_ENTRY_DIGEST_3)?,
        last_sent_sequence: 7,
        member: Identifier::from_bytes(array32(VECTOR_101_MEMBER)?),
        leaf_index: 1,
        key_state_head: fixture("member genesis head"),
    };
    assert_eq!(
        hex::encode(fields.head_digest()),
        "b6b080c6fb0ab644216ef130bc6710260034a9223002d48672ab090c4ad139d6"
    );
    Ok(())
}

/// A head record and a divergence post sealed under their labels with a
/// fixed salt open, through the head-route reader, to the records sealed.
#[test]
fn head_record_and_divergence_post_open_under_their_labels() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let alice = member(0x31)?;
    let fields = head_fields(&alice, genesis_hash);
    let record = HeadRecord::new(
        fields,
        sign_active(0x32, &fields.signed_preimage())?,
        entry(genesis_hash, 3, 2)?,
    );
    let bytes = record.encode();
    let sealed = sealed_single(SealLabel::Head, "head record seal salt", &bytes)?;
    let key = fixture_key();
    let HeadRouteRecord::Head(read) =
        HeadRouteSeal::new(&key, genesis_hash).open_head_route_blob(&sealed)?
    else {
        return Err("a head record read as another kind".into());
    };
    assert_eq!(read, record);
    let post = DivergencePost::new(entry(genesis_hash, 3, 2)?);
    let sealed = sealed_single(
        SealLabel::Divergence,
        "divergence post seal salt",
        &post.encode(),
    )?;
    let HeadRouteRecord::Divergence(read) =
        HeadRouteSeal::new(&key, genesis_hash).open_head_route_blob(&sealed)?
    else {
        return Err("a divergence post read as another kind".into());
    };
    assert_eq!(read, post);
    Ok(())
}

/// Spec 25 Vector 103's `founding_digest`, which no key enters: Vector
/// 101's admin at its genesis head confirming the fixture "founding entry
/// digest 2".
#[test]
fn founding_digest_matches_vector_103() -> TestResult {
    let admin = Identifier::from_bytes(
        <sha2::Sha256 as sha2::Digest>::digest(
            b"SCP test vector identifier genesis operator admin",
        )
        .into(),
    );
    let confirmation = FoundingConfirmation {
        operator: admin,
        key_state_head: fixture("admin genesis head"),
        entry_digest_2: fixture("founding entry digest 2"),
        signature: unchecked_signature()?,
    };
    assert_eq!(
        hex::encode(confirmation.founding_digest(&vector_101_genesis_hash()?)),
        "93653006347697cd1171193ef08cbbb23ec73c2aa3352a27a169eac07516113e"
    );
    Ok(())
}

/// RFC 9420 §2.1.2's variable-length size, then `data`.
fn mls_opaque(data: &[u8]) -> TestResult<Vec<u8>> {
    let len = u32::try_from(data.len())?;
    let mut out = match len {
        0..64 => vec![u8::try_from(len)?],
        64..16_384 => (0x4000 | u16::try_from(len)?).to_be_bytes().to_vec(),
        _ => (0x8000_0000 | len).to_be_bytes().to_vec(),
    };
    out.extend_from_slice(data);
    Ok(out)
}

/// Vector 112's item, rebuilt as the generator builds it from the printed
/// block body and additional data and the fixtures.
fn vector_112_item(leaf_key: &[u8; 32]) -> TestResult<Vec<u8>> {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    let body = spec_bytes("block body (238 bytes):")?;
    let aad = spec_bytes("block additional data:")?;
    let group_id = spec_bytes("group_id:")?;
    let mut plaintext = u32::try_from(body.len())?.to_be_bytes().to_vec();
    plaintext.extend_from_slice(&body);
    plaintext.resize(32_768, 0);
    let nonce = &Sha256::digest(b"SCP test vector governance leaf nonce")[..12];
    let sealed_block = Aes256Gcm::new(leaf_key.into())
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "AES-256-GCM refused the block")?;
    let mut block = b"SCPG\x01".to_vec();
    block.extend_from_slice(nonce);
    block.extend_from_slice(&u32::try_from(sealed_block.len())?.to_be_bytes());
    block.extend_from_slice(&sealed_block);
    assert_eq!(block.len(), 32_805);
    let mut mls = vec![0x00, 0x01, 0x00, 0x02];
    mls.extend_from_slice(&mls_opaque(&group_id)?);
    mls.extend_from_slice(&1u64.to_be_bytes());
    mls.push(0x03);
    mls.extend_from_slice(&mls_opaque(&block)?);
    mls.extend_from_slice(&mls_opaque(&fixture("encrypted sender data"))?);
    let ciphertext = Sha256::digest(b"SCP test vector private message ciphertext");
    mls.extend_from_slice(&mls_opaque(
        &[ciphertext.as_slice(), ciphertext.as_slice()].concat(),
    )?);
    let mut item = vec![0x03];
    item.extend_from_slice(&16u32.to_be_bytes());
    item.extend_from_slice(&[0u8; 16]);
    item.extend_from_slice(&u32::try_from(mls.len())?.to_be_bytes());
    item.extend_from_slice(&mls);
    Ok(item)
}

/// Spec 25 Vector 112's close-notice item, rebuilt from the printed block
/// body, and its item hash, which no key enters; a notice carrying it
/// round-trips through each accessor and seals as `0x00 ‖ notice` under
/// CLOSE.
#[test]
fn close_notice_matches_vector_112() -> TestResult {
    let leaf_key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(
        b"SCP test vector governance leaf key",
    )));
    let item = vector_112_item(&leaf_key)?;
    assert_eq!(item.len(), 32_979);
    let mut item_preimage = b"SCP-CONTEXT-ITEM-V1:\x10".to_vec();
    item_preimage.extend_from_slice(&item);
    assert_eq!(
        hex::encode(Sha256::digest(&item_preimage)),
        "0bb3d6ec2346177aad9a0bc5d0472cd9827d57ca2a9ba36f7da395fb6bef9142"
    );
    let entry = entry(vector_101_genesis_hash()?, 3, 2)?;
    let assignments = vec![fake_assignment(0x10)?, fake_assignment(0x20)?];
    let notice = CloseNotice::new(CloseNoticeConfig {
        entry: entry.clone(),
        item: ItemBytes::new(&item)?,
        leaf_key: leaf_key.clone(),
        sender_leaf_index: 0,
        assignments: assignments.clone(),
    })?;
    let bytes = notice.encode();
    assert_eq!(
        bytes.len(),
        4 + entry.encode().len() + 4 + 32_979 + 32 + 4 + 4 + 2 * HOST_ASSIGNMENT_LEN
    );
    // Vector 112's notice, around its 9,764-byte chain entry, is 52,523
    // bytes; its signatures are randomized, so the vector fixes its length
    // here and its bytes only in the generator.
    assert_eq!(
        4 + 9_764 + 4 + 32_979 + 32 + 4 + 4 + 2 * HOST_ASSIGNMENT_LEN,
        52_527
    );
    let decoded = CloseNotice::decode(&bytes)?;
    assert_eq!(decoded.entry(), &entry);
    assert_eq!(decoded.item(), &item[..]);
    assert!(decoded.leaf_key() == &*leaf_key, "leaf_key differs");
    assert_eq!(decoded.sender_leaf_index(), 0);
    assert_eq!(decoded.assignments(), &assignments[..]);
    let sealed = sealed_single(SealLabel::Close, "close notice seal salt", &bytes)?;
    assert_eq!(sealed.len(), 1 + bytes.len() + 48);
    Ok(())
}
