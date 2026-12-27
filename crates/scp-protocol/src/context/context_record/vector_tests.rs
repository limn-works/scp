//! Spec 25 Vector 122: the context records of Vector 111's context and the
//! move record's digest (`05-contexts.md` §5.16.2, §5.16.3). Every expected
//! value is read from spec 25.

use super::*;
use crate::context::chain::{ChainItem, item_hash};
use crate::context::submission::ItemKind;
use crate::context::test_fixtures::{
    fixture, spec_bytes, vector_101_genesis_hash, vector_111_signers,
};
use crate::test_kel::TestResult;

/// A 32-byte value spec 25 prints under `header`.
fn spec_digest(header: &str) -> TestResult<[u8; 32]> {
    Ok(spec_bytes(header)?
        .try_into()
        .map_err(|_| format!("{header:?} is not 32 bytes"))?)
}

/// The `item_hash` of the context record `item`.
fn record_item_hash(item: &[u8]) -> TestResult<[u8; 32]> {
    Ok(item_hash(
        &vector_101_genesis_hash()?,
        ChainItem::Context {
            kind: ItemKind::ContextRecord,
            item: ItemBytes::new(item)?,
        },
    )?)
}

/// Vector 111's two assignments, member first.
fn vector_111_list() -> TestResult<AssignmentList> {
    let [(member, _), (admin, _)] = vector_111_signers()?;
    Ok(AssignmentList::new(vec![member, admin])?)
}

/// The start record of Vector 111's two assignments is Vector 113's `si`,
/// as Vector 122 prints it, with its `item_hash`.
///
/// Mutant (run, then restored): `AssignmentList::write` emits the
/// assignments in reverse order.
#[test]
fn start_record_is_vector_113_si() -> TestResult {
    let expected = spec_bytes("start record si (409 bytes):")?;
    let record = ContextRecord::Start(vector_111_list()?);
    let item = record.encode()?;
    assert_eq!(item.as_slice(), expected);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    assert_eq!(
        record_item_hash(&expected)?,
        spec_digest("start record si item_hash:")?
    );
    Ok(())
}

/// The member's host-change record is Vector 122's.
#[test]
fn host_change_record_matches_vector_122() -> TestResult {
    let expected = spec_bytes("host-change record, member (203 bytes):")?;
    let [(member, _), _] = vector_111_signers()?;
    let record = ContextRecord::HostChange(member);
    assert_eq!(record.encode()?.as_slice(), expected);
    assert_eq!(ContextRecord::decode(ItemBytes::new(&expected)?)?, record);
    assert_eq!(
        record_item_hash(&expected)?,
        spec_digest("host-change record item_hash:")?
    );
    Ok(())
}

/// The move record of Vector 111's two assignments has Vector 122's
/// `item_hash`, and its `move_record_digest` at position 3 is Vector 122's.
///
/// Mutants (run, then restored): the digest omits `BE32(m)`; the digest
/// hashes each 202-byte assignment in place of its `assignment_digest`.
#[test]
fn move_record_digest_matches_vector_122() -> TestResult {
    let list = vector_111_list()?;
    let record = ContextRecord::Move(list.clone());
    let item = record.encode()?;
    assert_eq!(
        record_item_hash(item.as_slice())?,
        spec_digest("move record item_hash:")?
    );
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    assert_eq!(
        move_record_digest(&vector_101_genesis_hash()?, 3, &list),
        spec_digest("move_record_digest, position 3:")?
    );
    Ok(())
}

/// Each of Vector 122's six phase records decodes to the fields its text
/// names, re-encodes to its bytes, and has the `phase_digest` it prints
/// under its sender's `genesis_hash`; each saga's records chain through
/// `previous_phase_digest`.
///
/// Mutants (run, then restored): the digest hashes `payload` in place of
/// `SHA-256(payload)`; the digest omits `from_genesis_hash`; an Abort
/// writes its reason as `BE32`.
#[test]
fn phase_digest_matches_vector_122() -> TestResult {
    let a = vector_101_genesis_hash()?;
    let b = fixture("vector 122 peer genesis");
    let envelope = fixture("vector 122 invocation envelope").to_vec();
    let rows = [
        (
            "Prepare",
            174,
            "vector 122 saga id",
            a,
            b,
            PhasePayload::Prepare {
                envelope: envelope.clone(),
            },
            true,
        ),
        (
            "Prepared",
            142,
            "vector 122 saga id",
            b,
            a,
            PhasePayload::Prepared,
            false,
        ),
        (
            "Commit",
            142,
            "vector 122 saga id",
            a,
            b,
            PhasePayload::Commit,
            false,
        ),
        (
            "Committed",
            174,
            "vector 122 saga id",
            b,
            a,
            PhasePayload::Committed {
                receipt: fixture("vector 122 receipt").to_vec(),
            },
            false,
        ),
        (
            "second saga Prepare",
            174,
            "vector 122 abort saga id",
            a,
            b,
            PhasePayload::Prepare { envelope },
            true,
        ),
        (
            "second saga Abort",
            144,
            "vector 122 abort saga id",
            a,
            b,
            PhasePayload::Abort { reason: 1 },
            false,
        ),
    ];
    let mut previous = [0u8; 32];
    for (name, len, saga, from, to, payload, first) in rows {
        let bytes = spec_bytes(&format!("phase record, {name} ({len} bytes):"))?;
        let ContextRecord::Phase(body) = ContextRecord::decode(ItemBytes::new(&bytes)?)? else {
            return Err(format!("{name} is no phase record").into());
        };
        if first {
            previous = [0; 32];
        }
        assert_eq!(body.saga_id, fixture(saga), "{name}");
        assert_eq!(body.to_genesis_hash, to, "{name}");
        assert_eq!(body.previous_phase_digest, previous, "{name}");
        assert_eq!(body.payload, payload, "{name}");
        let record = ContextRecord::Phase(body.clone());
        assert_eq!(record.encode()?.as_slice(), bytes, "{name}");
        let digest = body.phase_digest(&from);
        assert_eq!(
            digest,
            spec_digest(&format!("phase_digest, {name}:"))?,
            "{name}"
        );
        previous = digest;
    }
    Ok(())
}
