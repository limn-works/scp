//! SCP-007: the publisher's per-entry decisions, the retry schedule, the
//! rate counter and the identity-link entries (`03-identity.md` §3.5.3,
//! §3.10.5, §3.10.6).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashSet;
use std::future::Future;
use std::time::{Duration, SystemTime};

use scp_did::{DID, NodeUrl};

use super::*;
use crate::crypto::class_arm::ClassArmError;
use crate::identity::attestation::{
    ATTESTATION_TYPE_IDENTITY_LINK, AttestationClaim, AttestationEvidence, IdentityLinkAttestation,
    VerificationMethod,
};
use crate::identity::attestation_composite::{
    CompositeIdentityLinkAttestation, identity_link_preimage,
};
use crate::node::service::{
    IDENTITY_LINK_ATTESTATION_TYPE, IdentityLinkEntryError, IdentityLinkError,
    MAX_IDENTITY_LINK_ENTRIES, identity_link_entries, verify_identity_link,
};
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::attestation::RevocationStatus;

fn url(name: &str) -> TestResult<NodeUrl> {
    Ok(NodeUrl::new(&format!("wss://{name}.example/scp/v1"))?)
}

/// A log of `events` events: the inception and `events − 1` rotations.
fn log_of(events: u8) -> TestResult<Identity> {
    let mut log = incept(0x31, 0x32, 0x33)?;
    for seed in 1..events {
        log = log.rotate(0x40 + seed)?;
    }
    Ok(log)
}

fn units(log: &Identity) -> Vec<&[u8]> {
    log.units().iter().map(Vec::as_slice).collect()
}

/// The chain digests `served` carries, folded blob by blob as a publisher
/// folds a page.
fn held_in(log: &Identity, digests: &[[u8; 32]], served: &[Vec<u8>]) -> HashSet<[u8; 32]> {
    let chain: HashSet<[u8; 32]> = digests.iter().copied().collect();
    served
        .iter()
        .flat_map(|blob| own_digests_in(&log.identifier, blob, &chain))
        .collect()
}

/// Twenty events cut into a frame of `MAX_EVENTS_PER_FRAME` and a frame of
/// the rest, in sequence order.
///
/// Mutant: cut frames of `MAX_EVENTS_PER_FRAME + 1` events.
#[test]
fn segment_cuts_frames_of_at_most_max_events() -> TestResult {
    let log = log_of(20)?;
    let chain = units(&log);
    let frames = segment(&log.identifier, &chain, 0, frame_ceiling(None))?;
    let decoded: Vec<(u64, usize)> = frames
        .iter()
        .map(|frame| {
            decode_key_event_frame(frame)
                .map(|frame| (frame.first().sequence(), frame.event_count()))
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(decoded, vec![(0, 16), (16, 4)]);
    Ok(())
}

/// A ceiling one byte below one frame's fixed prefix plus the largest event
/// admits no segment; at exactly that size it admits frames of one event.
///
/// Mutant: drop the frame overhead from the size check.
#[test]
fn segment_refuses_a_ceiling_below_one_event() -> TestResult {
    let log = log_of(3)?;
    let chain = units(&log);
    let largest = chain.iter().map(|unit| unit.len()).max().ok_or("no unit")?;
    let fits = KEY_EVENT_FRAME_OVERHEAD + largest;
    assert_eq!(
        segment(&log.identifier, &chain, 0, fits - 1),
        Err(SegmentError::TooLarge)
    );
    let frames = segment(&log.identifier, &chain, 0, fits)?;
    assert!(frames.iter().all(|frame| frame.len() <= fits));
    assert_ne!(frames, [] as [Vec<u8>; 0]);
    Ok(())
}

/// An entry holding the chain's first events gets frames opening at the
/// first event it lacks; an entry holding all of them gets none.
///
/// Mutant: open the frames at sequence zero.
#[test]
fn plan_opens_at_the_first_lacking_event() -> TestResult {
    let log = log_of(5)?;
    let chain = units(&log);
    let digests = chain_digests(&chain)?;
    let entry = url("a")?;
    let held_three = vec![encode_key_event_frame(&log.identifier, 0, &chain[..3])?];
    let held = held_in(&log, &digests, &held_three);
    let none = HashSet::new();
    let facts = EntryFacts {
        url: &entry,
        routing_id: [7; 32],
        held: &held,
        exhausted: true,
        discarded: &none,
        declared_ceiling: None,
        non_conforming: &none,
    };
    let EntryPlan::Send {
        frames,
        short: None,
    } = plan_entry(&log.identifier, &chain, &digests, &facts)?
    else {
        return Err("the plan sends nothing".into());
    };
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].first, frames[0].end), (3, 5));
    assert_eq!(
        decode_key_event_frame(&frames[0].frame)?.first().sequence(),
        3
    );

    let all = held_in(
        &log,
        &digests,
        &[encode_key_event_frame(&log.identifier, 0, &chain)?],
    );
    let facts = EntryFacts {
        held: &all,
        ..facts
    };
    assert_eq!(
        plan_entry(&log.identifier, &chain, &digests, &facts)?,
        EntryPlan::Held
    );
    Ok(())
}

/// A frame recorded non-conforming at an entry is not planned there again,
/// and is planned at another entry.
///
/// Mutant: ignore the recorded keys.
#[test]
fn plan_skips_a_frame_recorded_non_conforming() -> TestResult {
    let log = log_of(2)?;
    let chain = units(&log);
    let digests = chain_digests(&chain)?;
    let (a, b) = (url("a")?, url("b")?);
    let routing = [9; 32];
    let frame = encode_key_event_frame(&log.identifier, 0, &chain)?;
    let refused: HashSet<[u8; 32]> = [frame_refusal_key(&a, &routing, &frame)].into();
    let empty = HashSet::new();
    let at = |entry| EntryFacts {
        url: entry,
        routing_id: routing,
        held: &empty,
        exhausted: true,
        discarded: &empty,
        declared_ceiling: None,
        non_conforming: &refused,
    };
    assert_eq!(
        plan_entry(&log.identifier, &chain, &digests, &at(&a))?,
        EntryPlan::NotSent(NotSentReason::NonConforming)
    );
    assert!(matches!(
        plan_entry(&log.identifier, &chain, &digests, &at(&b))?,
        EntryPlan::Send { short: None, .. }
    ));
    Ok(())
}

/// After an unexhausted walk that served events 0 and 2 of five, the plan
/// opens after event 2, the last one served; after an exhausted walk it
/// opens at event 1, the first one lacking.
///
/// Mutant: plan an unexhausted walk from its first gap.
#[test]
fn plan_after_an_unexhausted_walk_opens_after_the_last_served_event() -> TestResult {
    let log = log_of(5)?;
    let chain = units(&log);
    let digests = chain_digests(&chain)?;
    let entry = url("a")?;
    let held: HashSet<[u8; 32]> = [digests[0], digests[2]].into();
    let none = HashSet::new();
    let facts = EntryFacts {
        url: &entry,
        routing_id: [7; 32],
        held: &held,
        exhausted: false,
        discarded: &none,
        declared_ceiling: None,
        non_conforming: &none,
    };
    let opens = |facts: &EntryFacts<'_>| -> TestResult<usize> {
        match plan_entry(&log.identifier, &chain, &digests, facts)? {
            EntryPlan::Send { frames, .. } => Ok(frames[0].first),
            other => Err(format!("the plan sends nothing: {other:?}").into()),
        }
    };
    assert_eq!(opens(&facts)?, 3);
    assert_eq!(
        opens(&EntryFacts {
            exhausted: true,
            ..facts
        })?,
        1
    );
    Ok(())
}

/// A recorded own discard at event 3 of five stops the plan before it: an
/// entry holding events 0 and 1 is sent event 2 and then reads
/// `OwnEventDiscarded`, and an entry holding events 0 to 2 is sent nothing
/// and reads `OwnEventDiscarded`.
///
/// Mutant: frame the discarded event again.
#[test]
fn plan_stops_before_a_discarded_own_event() -> TestResult {
    let log = log_of(5)?;
    let chain = units(&log);
    let digests = chain_digests(&chain)?;
    let entry = url("a")?;
    let discarded: HashSet<[u8; 32]> = [digests[3]].into();
    let two: HashSet<[u8; 32]> = digests[..2].iter().copied().collect();
    let none = HashSet::new();
    let facts = EntryFacts {
        url: &entry,
        routing_id: [7; 32],
        held: &two,
        exhausted: true,
        discarded: &discarded,
        declared_ceiling: None,
        non_conforming: &none,
    };
    let EntryPlan::Send {
        frames,
        short: Some(NotSentReason::OwnEventDiscarded),
    } = plan_entry(&log.identifier, &chain, &digests, &facts)?
    else {
        return Err("the plan does not stop at the discarded event".into());
    };
    assert_eq!(frames.len(), 1);
    assert_eq!((frames[0].first, frames[0].end), (2, 3));
    let three: HashSet<[u8; 32]> = digests[..3].iter().copied().collect();
    assert_eq!(
        plan_entry(
            &log.identifier,
            &chain,
            &digests,
            &EntryFacts {
                held: &three,
                ..facts
            }
        )?,
        EntryPlan::NotSent(NotSentReason::OwnEventDiscarded)
    );
    Ok(())
}

/// A served frame folds into the chain digests it carries and nothing
/// else: a frame of another identifier, and an event of a fork the chain
/// does not hold, add no digest.
///
/// Mutant: keep every digest a frame of the identifier carries.
#[test]
fn a_served_frame_folds_into_chain_digests_only() -> TestResult {
    let log = log_of(3)?;
    let chain = units(&log);
    let digests = chain_digests(&chain)?;
    let set: HashSet<[u8; 32]> = digests.iter().copied().collect();
    let fork = log_of(2)?.rotate(0x7a)?;
    let fork_units = units(&fork);
    let fork_frame = encode_key_event_frame(&log.identifier, 0, &fork_units)?;
    assert_eq!(
        own_digests_in(&log.identifier, &fork_frame, &set),
        digests[..2].to_vec()
    );
    let other = incept(0x51, 0x52, 0x53)?;
    let other_frame = encode_key_event_frame(&other.identifier, 0, &units(&other))?;
    assert_eq!(
        own_digests_in(&log.identifier, &other_frame, &set),
        [] as [[u8; 32]; 0]
    );
    assert_eq!(
        own_digests_in(&log.identifier, b"not a frame", &set),
        [] as [[u8; 32]; 0]
    );
    Ok(())
}

/// A chain whose second unit carries sequence 2 is refused before any
/// frame is built: an event's sequence is its predecessor's plus one.
///
/// Mutant: read the sequence off the position.
#[test]
fn chain_digests_refuses_a_sequence_gap() -> TestResult {
    let log = log_of(3)?;
    let gapped = [log.units()[0].as_slice(), log.units()[2].as_slice()];
    assert_eq!(
        chain_digests(&gapped),
        Err(ChainShapeError::SequenceMismatch { index: 1, found: 2 })
    );
    assert_eq!(chain_digests(&[]), Err(ChainShapeError::Empty));
    Ok(())
}

/// 30 s, 1 min, 2 min, 4 min, 8 min, 16 min, then 30 min for every later
/// failure.
///
/// Mutant: double past the sixth failure.
#[test]
fn retry_schedule_doubles_to_the_cap() {
    let delays: Vec<u64> = (0..=9).map(|n| publish_retry_delay(n).as_secs()).collect();
    assert_eq!(
        delays,
        vec![0, 30, 60, 120, 240, 480, 960, 1_800, 1_800, 1_800]
    );
    assert_eq!(publish_retry_delay(u32::MAX), Duration::from_mins(30));
    assert_eq!(PUBLISH_DEGRADED_AFTER, 6);
}

/// The counter's wait is the time until the oldest send of the trailing
/// minute leaves it.
///
/// Mutant: count from the newest send.
#[test]
fn counter_measures_the_wait_from_the_oldest_send() -> TestResult {
    let entry = url("a")?;
    let mut counter = PublishCounter::default();
    counter.record(&entry, 1_000);
    counter.record(&entry, 1_010);
    assert_eq!(counter.retry_after(&entry, 1_020), 40);
    assert_eq!(counter.retry_after(&entry, 1_065), 5);
    assert_eq!(counter.retry_after(&url("b")?, 1_020), 60);
    Ok(())
}

/// An attestation of `log`'s identifier for `platform` and `handle`, with
/// the registry's method for that platform, signed by `log`'s `#active`
/// key `active`.
fn attestation(
    log: &Identity,
    active: u8,
    platform: &str,
    handle: &str,
) -> TestResult<CompositeIdentityLinkAttestation> {
    let issuer = DID::from(log.identifier.to_string());
    let unsigned = IdentityLinkAttestation {
        id: IdentityLinkAttestation::compute_id(&issuer, platform, handle, 1_000),
        attestation_type: Cow::Borrowed(ATTESTATION_TYPE_IDENTITY_LINK),
        issuer: issuer.clone(),
        subject: issuer,
        issued_at: 1_000,
        expires_at: None,
        claim: AttestationClaim::new(platform.to_owned(), handle.to_owned(), None),
        evidence: AttestationEvidence {
            method: crate::identity::attestation::registry_verification_method(platform)
                .unwrap_or(VerificationMethod::Oauth),
            proof: "proof".to_owned(),
            verified_at: 1_000,
            verifier_did: None,
        },
        revocation_status: RevocationStatus::Active,
        signature: Vec::new(),
    };
    let signature = crate::crypto::forgeries::sign_active(
        &key(active)?,
        identity_link_preimage(&unsigned)?.as_bytes(),
    )?;
    Ok(CompositeIdentityLinkAttestation::new(unsigned, signature))
}

/// Signs `attestation` again, after a field changed, with the key of
/// `seed`.
fn sign(attestation: &mut CompositeIdentityLinkAttestation, seed: u8) -> TestResult {
    attestation.signature = crate::crypto::forgeries::sign_active(
        &key(seed)?,
        attestation.signing_preimage()?.as_bytes(),
    )?;
    Ok(())
}

/// The `#active` seed of [`log_of`]'s identity.
const ACTIVE_SEED: u8 = 0x32;

/// Each active attestation becomes one entry indexed per platform; a
/// revoked one becomes none; a 65th active attestation is refused.
///
/// Mutant: index across platforms rather than within one.
#[test]
fn identity_link_entries_index_per_platform() -> TestResult {
    let log = log_of(1)?;
    let state = log.resolved()?;
    let now = SystemTime::now();
    let text = log.identifier.to_string();
    let mut revoked = attestation(&log, ACTIVE_SEED, "github.com", "gone")?;
    revoked.revocation_status = RevocationStatus::Revoked {
        revoked_at: 2_000,
        reason: String::new(),
        revoked_by: revoked.issuer.clone(),
    };
    sign(&mut revoked, ACTIVE_SEED)?;
    let list = [
        attestation(&log, ACTIVE_SEED, "github.com", "octocat")?,
        attestation(&log, ACTIVE_SEED, "mastodon", "a")?,
        revoked,
        attestation(&log, ACTIVE_SEED, "mastodon", "b")?,
    ];
    let entries = identity_link_entries(&log.identifier, &state, &list, now)?;
    let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            format!("{text}#attestation-github.com--0"),
            format!("{text}#attestation-mastodon--0"),
            format!("{text}#attestation-mastodon--1"),
        ]
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry.entry_type == IDENTITY_LINK_ATTESTATION_TYPE)
    );
    assert_eq!(entries[1].service_endpoint, list[1].id);

    let many: Vec<CompositeIdentityLinkAttestation> = (0..=MAX_IDENTITY_LINK_ENTRIES)
        .map(|n| attestation(&log, ACTIVE_SEED, "github.com", &format!("h{n}")))
        .collect::<TestResult<_>>()?;
    assert_eq!(
        identity_link_entries(&log.identifier, &state, &many, now),
        Err(IdentityLinkEntryError::TooMany(
            MAX_IDENTITY_LINK_ENTRIES + 1
        ))
    );
    Ok(())
}

/// The builder refuses, each with its typed error: another identity's
/// attestation, an `id` copied from another handle, a signature by a key
/// that is not `#active`, an unregistered platform, a platform carrying a
/// fragment delimiter, a method the registry does not name, a subject other
/// than the issuer, and an expired attestation.
///
/// Mutants: skip any one check.
#[test]
fn identity_link_entries_refuse_an_unverified_attestation() -> TestResult {
    let log = log_of(1)?;
    let state = log.resolved()?;
    let now = SystemTime::now();
    let check = |attestation: &CompositeIdentityLinkAttestation| {
        identity_link_entries(
            &log.identifier,
            &state,
            std::slice::from_ref(attestation),
            now,
        )
    };
    let refused = |error| Err(IdentityLinkEntryError::Refused { index: 0, error });

    let other = incept(0x51, 0x52, 0x53)?;
    assert_eq!(
        check(&attestation(&other, 0x52, "github.com", "x")?),
        refused(IdentityLinkError::ForeignIssuer)
    );

    let mut copied = attestation(&log, ACTIVE_SEED, "github.com", "octocat")?;
    copied.id = attestation(&log, ACTIVE_SEED, "github.com", "someone")?.id;
    sign(&mut copied, ACTIVE_SEED)?;
    assert_eq!(check(&copied), refused(IdentityLinkError::IdMismatch));

    let foreign_signer = attestation(&log, 0x31, "github.com", "octocat")?;
    assert!(matches!(
        check(&foreign_signer),
        Err(IdentityLinkEntryError::Refused {
            index: 0,
            error: IdentityLinkError::Signature(_)
        })
    ));

    assert_eq!(
        check(&attestation(&log, ACTIVE_SEED, "myspace", "tom")?),
        refused(IdentityLinkError::PlatformUnregistered)
    );
    assert_eq!(
        check(&attestation(&log, ACTIVE_SEED, "mastodon:a#b", "tom")?),
        refused(IdentityLinkError::PlatformUnregistered)
    );

    let mut wrong_method = attestation(&log, ACTIVE_SEED, "github.com", "octocat")?;
    wrong_method.evidence.method = VerificationMethod::Oauth;
    sign(&mut wrong_method, ACTIVE_SEED)?;
    assert_eq!(
        check(&wrong_method),
        refused(IdentityLinkError::MethodMismatch)
    );

    let mut other_subject = attestation(&log, ACTIVE_SEED, "github.com", "octocat")?;
    other_subject.subject = DID::from(other.identifier.to_string());
    sign(&mut other_subject, ACTIVE_SEED)?;
    assert_eq!(
        check(&other_subject),
        refused(IdentityLinkError::SubjectNotIssuer)
    );

    let mut expired = attestation(&log, ACTIVE_SEED, "github.com", "octocat")?;
    expired.expires_at = Some(1_500);
    sign(&mut expired, ACTIVE_SEED)?;
    assert_eq!(check(&expired), refused(IdentityLinkError::Expired));

    assert_eq!(
        verify_identity_link(
            &log.identifier,
            &attestation(&log, ACTIVE_SEED, "github.com", "octocat")?,
            &state,
            now
        ),
        Ok(())
    );
    Ok(())
}

/// A revoked attestation gets no entry and refuses nothing else, while
/// `verify_identity_link` refuses it with `Revoked`; an attestation checked
/// under another identity's `ResolvedState` is refused at the key, and the
/// expiry second itself is expired (§3.5.3, §3.5.4 step 4).
///
/// Mutants: drop the revocation check; take the key from any state handed
/// in; expire only after `expires_at`.
#[test]
fn identity_link_checks_refuse_revoked_foreign_state_and_the_expiry_second() -> TestResult {
    let log = log_of(1)?;
    let state = log.resolved()?;
    let now = SystemTime::now();
    let mut revoked = attestation(&log, ACTIVE_SEED, "github.com", "octocat")?;
    revoked.revocation_status = RevocationStatus::Revoked {
        revoked_at: 1_200,
        reason: String::new(),
        revoked_by: DID::from(log.identifier.to_string()),
    };
    sign(&mut revoked, ACTIVE_SEED)?;
    let kept = attestation(&log, ACTIVE_SEED, "mastodon", "a")?;
    let entries = identity_link_entries(
        &log.identifier,
        &state,
        &[revoked.clone(), kept.clone()],
        now,
    )?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].service_endpoint, kept.id);
    assert_eq!(
        verify_identity_link(&log.identifier, &revoked, &state, now),
        Err(IdentityLinkError::Revoked)
    );

    let other = incept(0x51, 0x52, 0x53)?;
    assert_eq!(
        verify_identity_link(&log.identifier, &kept, &other.resolved_at(now)?, now),
        Err(IdentityLinkError::Signature(ClassArmError::Key(
            crate::crypto::anchored_key::AnchoredKeyError::IdentityMismatch
        )))
    );

    let mut expiring = attestation(&log, ACTIVE_SEED, "github.com", "octocat")?;
    let now_secs = now.duration_since(std::time::UNIX_EPOCH)?.as_secs();
    expiring.expires_at = Some(now_secs);
    sign(&mut expiring, ACTIVE_SEED)?;
    assert_eq!(
        verify_identity_link(&log.identifier, &expiring, &state, now),
        Err(IdentityLinkError::Expired)
    );
    expiring.expires_at = Some(now_secs + 1);
    sign(&mut expiring, ACTIVE_SEED)?;
    assert_eq!(
        verify_identity_link(&log.identifier, &expiring, &state, now),
        Ok(())
    );
    Ok(())
}

/// A recording publisher: every PUBLISH it was handed, answering `Stored`.
#[derive(Default)]
struct Recorder(RefCell<Vec<Sent>>);

/// One PUBLISH: the node's URL, the routing id and the blob.
type Sent = (String, [u8; 32], Vec<u8>);

impl NodePublisher for Recorder {
    type PublishError = &'static str;

    fn publish_retained(
        &self,
        url: &NodeUrl,
        routing_id: [u8; 32],
        blob: Vec<u8>,
    ) -> impl Future<Output = Result<PublishAnswer, &'static str>> + MaybeSend {
        self.0
            .borrow_mut()
            .push((url.as_str().to_owned(), routing_id, blob));
        std::future::ready(Ok(PublishAnswer::Stored))
    }
}

/// Polls `future` to completion: the recorder answers at once.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

/// The plan's frames go out through the `NodePublisher` port, one PUBLISH
/// per frame, in sequence order, at the routing id the facts name.
///
/// Mutant: send the frames in reverse.
#[test]
fn planned_frames_go_out_through_the_port() -> TestResult {
    let log = log_of(18)?;
    let chain = units(&log);
    let digests = chain_digests(&chain)?;
    let entry = url("a")?;
    let none = HashSet::new();
    let facts = EntryFacts {
        url: &entry,
        routing_id: [5; 32],
        held: &none,
        exhausted: true,
        discarded: &none,
        declared_ceiling: None,
        non_conforming: &none,
    };
    let EntryPlan::Send { frames, .. } = plan_entry(&log.identifier, &chain, &digests, &facts)?
    else {
        return Err("the plan sends nothing".into());
    };
    let port = Recorder::default();
    for frame in &frames {
        assert_eq!(
            block_on(port.publish_retained(&entry, facts.routing_id, frame.frame.clone())),
            Ok(PublishAnswer::Stored)
        );
    }
    let sent = port.0.into_inner();
    let firsts: Vec<u64> = sent
        .iter()
        .map(|(_, _, blob)| decode_key_event_frame(blob).map(|frame| frame.first().sequence()))
        .collect::<Result<_, _>>()?;
    assert_eq!(firsts, vec![0, 16]);
    assert!(
        sent.iter()
            .all(|(to, routing, _)| to == entry.as_str() && *routing == [5; 32])
    );
    Ok(())
}
