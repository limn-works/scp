#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B1, the context link's wire bytes: a submission a running context reads
//! before it decrypts (`05-contexts.md` §5.16.5 "Submission"), with its
//! `ad`, its MLSMessage header, its Commit `side` or re-seat request, a
//! context Commit item, and a subscriber envelope.
//!
//! The same bytes reach every decoder, so one corpus covers the outer
//! submission and each structure it carries.
//!
//! I1: no input panics a decoder or a header check. Every input a decoder
//! accepts re-encodes to exactly its bytes, because each form is canonical:
//! fixed-width fields and exact length prefixes with no byte after the last
//! field. `split_authenticated_data` accepts an input exactly when its
//! length is its form's one length. A resubmission whose header checks pass
//! carries, as its `side`, an inner submission that re-encodes to it.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::{
    AadForm, CheckedHeader, CommitSide, ContextCommitItem, ReseatRequest, Submission,
    SubscriberEnvelope, SubmitAd, read_mls_message_header, split_authenticated_data,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(submission) = Submission::decode(data) {
        assert_eq!(submission.encode().unwrap(), data);
        if let Ok(CheckedHeader::Resubmission { inner, .. }) = submission.check_header() {
            assert_eq!(inner.encode().unwrap(), submission.side);
        }
        let _ = submission.check_subscriber();
    }
    if let Ok(ad) = SubmitAd::decode(data) {
        assert_eq!(ad.encode().as_slice(), data);
    }
    if let Ok(side) = CommitSide::decode(data) {
        assert_eq!(side.encode().unwrap(), data);
    }
    if let Ok(request) = ReseatRequest::decode(data) {
        assert_eq!(request.encode().unwrap(), data);
    }
    if let Ok(envelope) = SubscriberEnvelope::decode(data) {
        assert_eq!(envelope.encode().unwrap(), data);
    }
    if let Ok(item) = ContextCommitItem::decode(data) {
        assert_eq!(item.encode().unwrap(), data);
        let _ = item.check_header();
    }
    if let Ok(header) = read_mls_message_header(data) {
        assert!(header.authenticated_data.len() <= data.len());
    }
    for form in [
        AadForm::MemberCommit,
        AadForm::ContextLeafCommit,
        AadForm::MemberApplication,
    ] {
        assert_eq!(
            split_authenticated_data(form, data).is_ok(),
            data.len() == form.aad_len()
        );
    }
});
