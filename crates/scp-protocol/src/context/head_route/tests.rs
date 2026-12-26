//! Tests of the head-route records, their seal and the head-route reader
//! (`05-contexts.md` §5.16.7; spec 25 Vectors 103, 112, 119 and 121).

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;

use super::*;
use crate::context::chain::{ChainEntry, ChainEntryFields, RECORD_SIG_LEN, RecordSig};
use crate::context::record_carrier::{
    CarrierRead, CarrierRecord, MAX_RECORD_CHUNK_BYTES, PostedRecord, ReadPost,
};
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::{TestOperator, fixture, fixture_key, two_operators};
use crate::test_kel::{Identity, TestResult, incept, key, point};

/// A chain entry at `position` of the context `genesis_hash` with `count`
/// record signatures of ascending fixture operators, each under a host key
/// that decodes as a point. The signatures verify under nothing: the
/// decoders read them as bytes.
fn entry_bytes(genesis_hash: [u8; 32], position: u64, count: u32) -> Vec<u8> {
    let mut out = genesis_hash.to_vec();
    out.extend_from_slice(&position.to_be_bytes());
    out.extend_from_slice(&fixture("head route item hash"));
    out.extend_from_slice(&fixture("head route previous hash"));
    out.extend_from_slice(&count.to_be_bytes());
    for operator in 1..=count {
        let mut sig = [0x11u8; RECORD_SIG_LEN];
        sig[..32].fill(u8::try_from(operator).unwrap_or(u8::MAX));
        sig[32..65].copy_from_slice(&point(1));
        out.extend_from_slice(&sig);
    }
    out
}

fn entry(genesis_hash: [u8; 32], position: u64, count: u32) -> TestResult<ReceivedChainEntry> {
    Ok(ReceivedChainEntry::decode(&entry_bytes(
        genesis_hash,
        position,
        count,
    ))?)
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
    let signature = sign_prehash_rfc6979(&key(active), &fields.head_digest())?;
    Ok(HeadRecord::new(fields, signature, entry(genesis(), 3, 2)?))
}

#[test]
fn head_record_round_trips() -> TestResult {
    let record = signed_head(&member(0x31)?, 0x32)?;
    let bytes = record.encode();
    assert_eq!(bytes.len(), HEAD_RECORD_FIXED_LEN + 4 + 104 + 4 + 2 * 161);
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

/// The appended `e` with 15 and 16 record signatures decodes; with 17 the
/// chain-entry decoder refuses it before reading a signature.
#[test]
fn head_record_entry_over_max_operators_rejected() -> TestResult {
    let record = signed_head(&member(0x31)?, 0x32)?;
    let fixed = &record.encode()[..HEAD_RECORD_FIXED_LEN];
    for (count, refusal) in [
        (15, None),
        (16, None),
        (
            17,
            Some(HeadRouteError::Entry(ChainError::TooManySignatures(17))),
        ),
    ] {
        let e = entry_bytes(genesis(), 3, count);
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
        record.verify_signature(&alice.resolved()?)?,
        ActiveKeyStanding::Uncompromised
    );
    let rotated = alice.rotate(0x35)?;
    assert_eq!(
        record.verify_signature(&rotated.resolved()?)?,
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
        record.verify_signature(&bob.resolved()?),
        Err(HeadRouteError::Key(AnchoredKeyError::IdentityMismatch))
    );
    // A head off the member's own chain names no key.
    let mut off_chain = head_fields(&alice, genesis());
    off_chain.key_state_head = fixture("head off the chain");
    let signature = sign_prehash_rfc6979(&key(0x32), &off_chain.head_digest())?;
    let off = HeadRecord::new(off_chain, signature, entry(genesis(), 3, 2)?);
    assert_eq!(
        off.verify_signature(&alice.resolved()?),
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
    assert_eq!(
        other.verify_signature(&alice.resolved()?),
        Err(HeadRouteError::Signature(P256Error::VerificationFailed))
    );
    assert_eq!(
        HeadRecord::decode(genesis(), &bytes)?.verify_signature(&alice.resolved()?),
        Ok(ActiveKeyStanding::Uncompromised)
    );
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
        record.verify_signature(&compromised.resolved()?)?,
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
    assert_eq!(bytes.len(), 4 + 104 + 4 + 3 * 161);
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
        signature: [0; SIGNATURE_LEN],
    };
    confirmation.signature =
        sign_prehash_rfc6979(&key(active), &confirmation.founding_digest(&genesis()))?;
    Ok(confirmation)
}

#[test]
fn founding_confirmation_verifies_log_anchored() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    confirmation.verify_log_anchored(&genesis(), &operator.resolved()?)?;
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
    confirmation.verify_log_anchored(&genesis(), &rotated.resolved()?)?;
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
    assert_eq!(
        confirmation.verify_log_anchored(&genesis(), &rotated.resolved()?),
        Err(HeadRouteError::Signature(P256Error::VerificationFailed))
    );
    // The same key at the head where it is `Current` verifies.
    confirmation_at(&rotated, rotated.head, 0x65)?
        .verify_log_anchored(&genesis(), &rotated.resolved()?)?;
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
        confirmation.verify_log_anchored(&genesis(), &compromised.resolved()?),
        Err(HeadRouteError::CompromisedActive { from: 1 })
    );
    let superseded = member(0x61)?.rotate_dropping(0x65, KeyCondition::Superseded)?;
    confirmation.verify_log_anchored(&genesis(), &superseded.resolved()?)?;
    Ok(())
}

#[test]
fn founding_confirmation_rejects_other_genesis() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    assert_eq!(
        confirmation.verify_log_anchored(&fixture("another genesis"), &operator.resolved()?),
        Err(HeadRouteError::Signature(P256Error::VerificationFailed))
    );
    assert_ne!(
        confirmation.founding_digest(&genesis()),
        confirmation.founding_digest(&fixture("another genesis"))
    );
    Ok(())
}

#[test]
fn founding_confirmation_rejects_other_identitys_state() -> TestResult {
    let operator = member(0x61)?;
    let confirmation = confirmation(&operator, 0x62)?;
    let other = member(0x71)?;
    assert_eq!(
        confirmation.verify_log_anchored(&genesis(), &other.resolved()?),
        Err(HeadRouteError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

#[test]
fn founding_confirmation_rejects_other_length() -> TestResult {
    let bytes = confirmation(&member(0x61)?, 0x62)?.encode();
    let mut long = bytes.to_vec();
    long.push(0);
    for (input, refusal) in [
        (&bytes[..159], Some(159)),
        (&bytes[..], None),
        (&long[..], Some(161)),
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
fn fake_assignment(operator: u8) -> HostAssignment {
    HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: 1,
        host_key: point(1),
        host_wrap_key: point(2),
        key_state_head: fixture("close notice assignment head"),
        signature: [0x11; SIGNATURE_LEN],
    }
}

const LEAF_KEY: [u8; 16] = [0xa7; 16];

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
    let assignments = vec![fake_assignment(0x10), fake_assignment(0x20)];
    let notice = notice_with(entry.clone(), b"closing commit item", assignments.clone())?;
    let bytes = notice.encode();
    assert_eq!(
        bytes,
        notice_bytes(&entry.encode(), b"closing commit item", 2, &assignments)
    );
    let decoded = CloseNotice::decode(&bytes)?;
    assert_eq!(decoded.entry(), &entry);
    assert_eq!(decoded.item(), b"closing commit item");
    assert!(decoded.leaf_key() == &LEAF_KEY, "leaf_key differs");
    assert_eq!(decoded.sender_leaf_index(), 4);
    assert_eq!(decoded.assignments(), &assignments[..]);
    assert_eq!(decoded.encode(), bytes);
    Ok(())
}

#[test]
fn close_notice_rejects_unsorted_assignments() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    let descending = vec![fake_assignment(0x20), fake_assignment(0x10)];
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
    let twice = vec![fake_assignment(0x10), fake_assignment(0x10)];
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

/// `m` of 15 and 16 accepted, 17 refused through `new` and `decode`, and
/// `m = u32::MAX` over a 60-byte tail refused before any allocation.
#[test]
fn close_notice_assignments_at_max_operators() -> TestResult {
    let entry = entry(genesis(), 9, 2)?;
    for (count, refusal) in [
        (15u8, None),
        (16, None),
        (17, Some(HeadRouteError::TooManyAssignments(17))),
    ] {
        let assignments: Vec<HostAssignment> = (1..=count).map(fake_assignment).collect();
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
        vec![fake_assignment(0x10)],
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
        vec![fake_assignment(0x10)],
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
            &key(signer.host.0),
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
    let ReadPost::First(first) = (CarrierRead::CloseNotice {
        check: &check,
        seal: &seal,
    })
    .read(&first_blob)?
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
    assert_eq!(record, notice.encode());
    assert_eq!(CloseNotice::decode(&record)?.item(), &item[..]);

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
    let ReadPost::Single(read) = (CarrierRead::CloseNotice {
        check: &check,
        seal: &seal,
    })
    .read(&blob)?
    else {
        return Err("a single blob read as a first blob".into());
    };
    assert_eq!(read, small.encode());
    Ok(())
}

/// `e` signed by one of two operators at a threshold of 2 is refused before
/// any chunk; signed by both, it passes.
#[test]
fn close_notice_head_check_refuses_below_threshold() -> TestResult {
    let close = close_set()?;
    let one = signed_entry(genesis(), &[&close.operators[0]])?;
    assert_eq!(
        close.check().check_signers(&one, &close.assignments),
        Err(HeadRouteError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    let both = signed_entry(genesis(), &[&close.operators[0], &close.operators[1]])?;
    close.check().check_signers(&both, &close.assignments)?;
    let other = signed_entry(
        fixture("another genesis"),
        &[&close.operators[0], &close.operators[1]],
    )?;
    assert_eq!(
        close.check().check_signers(&other, &close.assignments),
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
    assignments[1].host_key = point(0x7a);
    assert_eq!(
        close.check().check_signers(&both, &assignments),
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
        close.check().check_signers(&both, &close.assignments),
        Err(HeadRouteError::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    Ok(())
}
