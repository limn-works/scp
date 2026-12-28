//! The keep rule (`09-security-model.md` §9.7.1 item 2, "Fetching").

use super::{ChainFetch, FeedVerdict, HeldTip, TipFetch};
use crate::node::key_events::encode_key_event_frame;
use crate::test_kel::{Identity, TestResult, incept};

/// X's log from inception through `rotations` `KeyState`s.
fn log(rotations: u8) -> TestResult<Identity> {
    (0..rotations).try_fold(incept(1, 2, 3)?, |identity, seed| {
        identity.rotate(seed.wrapping_add(10))
    })
}

/// The tip at `identity`'s head.
fn head(identity: &Identity) -> TestResult<HeldTip> {
    Ok(HeldTip {
        identifier: identity.identifier,
        seq: u64::try_from(identity.units().len())?
            .checked_sub(1)
            .ok_or("an empty log")?,
        event_digest: identity.head,
    })
}

/// One frame of `identity`'s events `from..to`.
fn frame(identity: &Identity, from: usize, to: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity
        .units()
        .get(from..to)
        .ok_or("the log is shorter than the range")?
        .iter()
        .map(Vec::as_slice)
        .collect();
    Ok(encode_key_event_frame(
        &identity.identifier,
        u64::try_from(from)?,
        &units,
    )?)
}

/// Every event of `identity` in one frame.
fn whole(identity: &Identity) -> TestResult<Vec<u8>> {
    frame(identity, 0, identity.units().len())
}

/// `bytes` with its last byte changed, as `NodePolicy::CorruptRecords`
/// serves a blob: the last event's signature field no longer verifies.
fn corrupted(mut bytes: Vec<u8>) -> TestResult<Vec<u8>> {
    let last = bytes.last_mut().ok_or("an empty blob")?;
    *last ^= 0x01;
    Ok(bytes)
}

/// A node that serves events beyond the recorded `seq` completes the tip
/// with the chain through the recorded `seq` and keeps nothing past it.
#[test]
fn an_event_past_the_recorded_seq_is_not_kept() -> TestResult {
    let recorded = log(3)?;
    let longer = recorded.clone().rotate(40)?.rotate(41)?;
    let tip = head(&recorded)?;
    let mut fetch = ChainFetch::new(&[tip]);
    assert_eq!(
        fetch.feed(&recorded.identifier, &[whole(&longer)?]),
        FeedVerdict::Complete
    );
    let TipFetch::Complete(chain) = fetch.finish().get(&tip) else {
        return Err("the tip is not complete".into());
    };
    assert_eq!(chain.head_sequence(), 3);
    assert_eq!(chain.head_digest(), recorded.head);
    assert_eq!(chain.digest_at(4), None);
    Ok(())
}

/// A node whose events reach the tip but fail the check order costs one
/// fetch: the tip stays open, and an honest second node completes it.
#[test]
fn a_forged_event_costs_one_fetch() -> TestResult {
    let x = log(2)?;
    let tip = head(&x)?;
    let mut fetch = ChainFetch::new(&[tip]);
    assert_eq!(
        fetch.feed(&x.identifier, &[corrupted(whole(&x)?)?]),
        FeedVerdict::DigestMismatch
    );
    assert!(!fetch.is_complete());
    assert_eq!(fetch.routing_ids().len(), 1);
    assert_eq!(fetch.clone().finish().get(&tip), TipFetch::Invalid);
    assert_eq!(
        fetch.feed(&x.identifier, &[whole(&x)?]),
        FeedVerdict::Complete
    );
    assert!(fetch.is_complete());
    assert_eq!(
        fetch.routing_ids(),
        [] as [(scp_did::Identifier, [u8; 32]); 0]
    );
    Ok(())
}

/// A node missing one event of the walk leaves the tip open, and a node
/// that serves the rest is never joined with it.
#[test]
fn two_nodes_are_never_joined_into_one_chain() -> TestResult {
    let x = log(4)?;
    let tip = head(&x)?;
    let mut fetch = ChainFetch::new(&[tip]);
    assert_eq!(
        fetch.feed(&x.identifier, &[frame(&x, 0, 2)?]),
        FeedVerdict::Progress
    );
    assert_eq!(
        fetch.feed(&x.identifier, &[frame(&x, 2, 5)?]),
        FeedVerdict::Progress
    );
    assert_eq!(fetch.finish().get(&tip), TipFetch::Missing);
    Ok(())
}

/// One node may serve the log in several frames; a blob that is no frame of
/// the identity is ignored.
#[test]
fn split_frames_complete_and_foreign_blobs_are_ignored() -> TestResult {
    let x = log(4)?;
    let other = incept(5, 6, 7)?;
    let tip = head(&x)?;
    let mut fetch = ChainFetch::new(&[tip]);
    let blobs = vec![
        whole(&other)?,
        b"not a frame".to_vec(),
        frame(&x, 2, 5)?,
        frame(&x, 0, 2)?,
    ];
    assert_eq!(fetch.feed(&x.identifier, &blobs), FeedVerdict::Complete);
    Ok(())
}

/// A tip whose digest no served event carries stays open, whatever events
/// share its `seq`.
#[test]
fn an_invented_head_names_no_fetchable_chain() -> TestResult {
    let x = log(2)?;
    let invented = HeldTip {
        event_digest: [0xEE; 32],
        ..head(&x)?
    };
    let mut fetch = ChainFetch::new(&[invented]);
    assert_eq!(
        fetch.feed(&x.identifier, &[whole(&x)?]),
        FeedVerdict::Progress
    );
    assert_eq!(fetch.finish().get(&invented), TipFetch::Missing);
    Ok(())
}

/// Two tips of one identity, a head and a `presented` tip on another
/// branch, complete from one answer, each with its own chain.
#[test]
fn every_tip_of_an_identity_completes_from_one_answer() -> TestResult {
    let prefix = log(2)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let tips = [head(&a)?, head(&b)?];
    let mut fetch = ChainFetch::new(&tips);
    assert_eq!(
        fetch.feed(&a.identifier, &[whole(&a)?, frame(&b, 3, 4)?]),
        FeedVerdict::Complete
    );
    let fetched = fetch.finish();
    for tip in &tips {
        let TipFetch::Complete(chain) = fetched.get(tip) else {
            return Err("a tip is not complete".into());
        };
        assert_eq!(chain.head_digest(), tip.event_digest);
    }
    Ok(())
}
