#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B1, the context link's wire bytes: a submission a running context reads
//! before it decrypts (`05-contexts.md` §5.16.5 "Submission"), with its
//! `ad`, its MLSMessage header, its `authenticated_data` forms, its Commit
//! `side` or re-seat request, a context Commit item, and a subscriber
//! envelope.
//!
//! The same bytes reach every decoder, so one corpus covers the outer
//! submission and each structure it carries. A decoded submission is
//! checked in the member role and in the subscriber role against Vector
//! 101's `genesis_hash`, which every seed names.
//!
//! I1: no input panics a decoder or a check. Every input a decoder accepts
//! re-encodes to exactly its bytes, because each form is canonical:
//! fixed-width fields and exact length prefixes with no byte after the last
//! field. Each `authenticated_data` reader accepts an input exactly when its
//! length is its form's one length, and a member Commit's `ad` and block
//! are its first 99 and last 32,805 bytes. A decoded Commit `side` holds a
//! `signatures` field of at most 502,532 bytes. A checked submission holds the
//! submission and SHA-256 of its bytes; a checked resubmission carries, as
//! its `side`, an inner submission that re-encodes to it, and its receipt
//! names SHA-256(`side`).
//!
//! The subscriber role's key state is a test identity's, not Vector 116's
//! subscriber's (spec 25 gives that subscriber no key-event log). The seed
//! `seed_subscriber_submission_accepted` is that identity's submission,
//! signed by its `#active` at its inception head, so mutations of it reach
//! the signature verification. The target reports on stderr, separately,
//! how many inputs the subscriber check refused at the key lookup, refused
//! at the signature, and accepted. The identity's chain lists no key
//! `Compromised`, so no input reaches the first-seen refusal.

use std::cell::Cell;
use std::time::SystemTime;

use libfuzzer_sys::fuzz_target;
use scp_kel::ResolvedState;
use scp_protocol::context::{
    CheckInput, CheckedKind, CommitSide, ContextCommitItem, ContextLeafCommitAad, FirstSeen,
    GOVERNANCE_LEAF_BLOCK_LEN, HeldGenesis, ItemBytes, MEMBER_COMMIT_AAD_LEN, MemberCommitAad,
    MessageAad, MlsMessageHeader, ReceiptSubject, ReseatRequest, SUBMIT_AD_LEN, SenderRole,
    Submission, SubmissionError, SubmitAd, SubscriberEnvelope, SubscriberSignatureError,
};
use scp_protocol::context::governance::wire::MAX_SIGNATURES_FIELD_BYTES;
use scp_protocol::test_kel::incept;
use sha2::{Digest, Sha256};

/// Vector 101's `genesis_hash`, which every seed names.
const GENESIS_HASH: [u8; 32] = [
    0x1d, 0x14, 0x18, 0xa4, 0x88, 0x27, 0xd1, 0x56, 0x40, 0x18, 0x5b, 0x4a, 0xd5, 0xab, 0xd6, 0x1b,
    0xb6, 0x86, 0xe7, 0xec, 0xb4, 0xc3, 0xb3, 0x69, 0xa4, 0xc1, 0x16, 0xbf, 0x4c, 0x59, 0x3b, 0xb7,
];

thread_local! {
    /// A test identity's resolved key state, for the subscriber role, and
    /// the instant just after its resolution, the time every check reads,
    /// so the state stays fresh however long the run lasts.
    static KEY_STATE: Option<(ResolvedState, SystemTime)> = incept(0x01, 0x02, 0x03)
        .ok()
        .and_then(|identity| identity.resolved().ok())
        .map(|state| (state, SystemTime::now()));
    /// Subscriber checks refused at the key lookup.
    static SUBSCRIBER_KEY: Cell<u64> = const { Cell::new(0) };
    /// Subscriber checks refused at the signature verification.
    static SUBSCRIBER_SIGNATURE: Cell<u64> = const { Cell::new(0) };
    /// Subscriber checks that accepted.
    static SUBSCRIBER_ACCEPTED: Cell<u64> = const { Cell::new(0) };
    /// Kind-0x05 inputs the member check accepted.
    static RESUBMISSIONS_ACCEPTED: Cell<u64> = const { Cell::new(0) };
}

/// Adds one to `counter` and reports it on stderr at each power of two.
fn note(counter: &'static std::thread::LocalKey<Cell<u64>>, what: &str) {
    counter.with(|count| {
        let n = count.get() + 1;
        count.set(n);
        if n.is_power_of_two() {
            eprintln!("fuzz_context_submission: {n} inputs {what}");
        }
    });
}

fn check_submission(data: &[u8], submission: &Submission) {
    let held = HeldGenesis::for_testing(GENESIS_HASH);
    let own: [u8; 32] = Sha256::digest(data).into();
    if let Ok(checked) = submission.clone().check(CheckInput {
        genesis: &held,
        sender_role: SenderRole::Member,
    }) {
        assert_eq!(checked.submission(), submission);
        assert_eq!(checked.submission_hash(), &own);
        if let CheckedKind::Resubmission { inner } = checked.kind() {
            assert_eq!(
                inner.submission().encode().unwrap().as_slice(),
                submission.side
            );
            assert_eq!(
                checked.receipt_subject(),
                ReceiptSubject::Hash(Sha256::digest(&submission.side).into())
            );
            note(&RESUBMISSIONS_ACCEPTED, "accepted as a member resubmission");
        }
    }
    KEY_STATE.with(|key_state| {
        let Some((key_state, now)) = key_state else {
            return;
        };
        let checked = submission.clone().check(CheckInput {
            genesis: &held,
            sender_role: SenderRole::Subscriber {
                key_state,
                now: *now,
                first_seen: FirstSeen::Unrecorded,
            },
        });
        match checked {
            Ok(checked) => {
                assert_eq!(checked.submission(), submission);
                note(&SUBSCRIBER_ACCEPTED, "accepted by the subscriber check");
            }
            Err(SubmissionError::SubscriberSignature(SubscriberSignatureError::Key(_))) => {
                note(&SUBSCRIBER_KEY, "refused at the subscriber key lookup");
            }
            Err(SubmissionError::SubscriberSignature(SubscriberSignatureError::Signature(_))) => {
                note(&SUBSCRIBER_SIGNATURE, "refused at the subscriber signature");
            }
            Err(SubmissionError::SubscriberSignature(
                SubscriberSignatureError::CompromisedUnrecorded { from },
            )) => panic!("the test identity lists no key Compromised, yet from {from}"),
            Err(_) => {}
        }
    });
}

fuzz_target!(|data: &[u8]| {
    let item_bytes = ItemBytes::new(data).ok();
    if let Some(submission) = item_bytes.and_then(|bytes| Submission::decode(bytes).ok()) {
        assert_eq!(submission.encode().unwrap().as_slice(), data);
        check_submission(data, &submission);
    }
    if let Ok(bytes) = <&[u8; SUBMIT_AD_LEN]>::try_from(data) {
        if let Ok(ad) = SubmitAd::decode(bytes) {
            assert_eq!(ad.encode().as_slice(), data);
        }
    }
    if let Ok(side) = CommitSide::decode(data) {
        assert!(side.signatures.len() <= MAX_SIGNATURES_FIELD_BYTES);
        assert_eq!(side.encode().unwrap(), data);
    }
    if let Ok(request) = ReseatRequest::decode(data) {
        assert_eq!(request.encode().unwrap(), data);
    }
    if let Ok(envelope) = SubscriberEnvelope::decode(data) {
        assert_eq!(envelope.encode().unwrap(), data);
    }
    if let Some(item) = item_bytes.and_then(|bytes| ContextCommitItem::decode(bytes).ok()) {
        assert_eq!(item.encode().unwrap().as_slice(), data);
        if let Ok(checked) = item.clone().check() {
            assert_eq!(checked.item(), &item);
        }
    }
    if let Ok(header) = MlsMessageHeader::decode(data) {
        assert!(header.authenticated_data.len() <= data.len());
    }
    let member_commit = MemberCommitAad::read(data);
    assert_eq!(member_commit.is_ok(), data.len() == MEMBER_COMMIT_AAD_LEN);
    if let Ok(read) = member_commit {
        assert_eq!(read.ad.as_slice(), &data[..SUBMIT_AD_LEN]);
        assert_eq!(read.block.as_slice(), &data[SUBMIT_AD_LEN..]);
    }
    assert_eq!(
        ContextLeafCommitAad::read(data).is_ok(),
        data.len() == GOVERNANCE_LEAF_BLOCK_LEN
    );
    assert_eq!(MessageAad::read(data).is_ok(), data.len() == SUBMIT_AD_LEN);
});
