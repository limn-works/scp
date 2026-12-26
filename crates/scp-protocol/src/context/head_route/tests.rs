//! Tests of the head-route records, their seal and the head-route reader
//! (`05-contexts.md` §5.16.7; spec 25 Vectors 103, 112, 119 and 121).

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;

use super::*;
use crate::context::chain::RECORD_SIG_LEN;
use crate::context::record_carrier::{CarrierRecord, PostedRecord};
use crate::context::test_fixtures::{fixture, fixture_key};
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
