#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: an opened blob a member reads from a context's
//! head route, as a single blob or a first blob of a record larger than one
//! blob, for each record kind (`05-contexts.md` §5.16.7 "Records larger than
//! one blob"; `09-security-model.md` §9.18.11).
//!
//! The input stands for the opened blob: the head-route kinds read it as
//! the `OpenedPost` a `PlainSeal` blob stands for, and an invitation bundle
//! through its own read.
//!
//! I1: no input panics the reader. A single blob that reads carries a record
//! of at most `MAX_RECORD_CHUNK_BYTES`, and `0x00` followed by its record is
//! its input. A first blob that reads holds exactly its kind's fields, the
//! first of an evidence row's its tag (0x04 founding, 0x02 drop, 0x03
//! observation), the row the evidence read took from it, an `A`
//! of at most `MAX_RECORD_HEAD_BYTES`, a `len(R)` within its kind's bound and
//! longer than `MAX_RECORD_CHUNK_BYTES`, and
//! `k = ⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`; its fields, `len(R)` and `k`
//! re-encode to every input byte before the `k` chunk hashes, which follow
//! them to the input's end. Authorizing evidence of any row or a close
//! notice names exactly `k` chunk routes, and authorizing an invitation
//! bundle is refused before any.
//!
//! I2: an input whose first byte is 0xff picks a record length from its next
//! four bytes, up to 2 × `MAX_RECORD_CHUNK_BYTES` + 1. Founding evidence of
//! that length posts in one blob exactly when the length is at most
//! `MAX_RECORD_CHUNK_BYTES`, and reads back whole through every carrier step.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::BASELINE_HASH_FORM_HEAD_LEN;
use scp_protocol::context::evidence::{
    Evidence, FoundingCondition, FoundingEvidence, FoundingEvidenceFields,
};
use scp_protocol::context::record_carrier::testing::{PassingCheck, PlainSeal, plain_opened_post};
use scp_protocol::context::record_carrier::{
    CarrierError, CarrierKind, CarrierRead, CarrierRecord, ConsentCheck, HeadRefusal,
    InvitationBundleRead, MAX_RECORD_CHUNK_BYTES, MAX_RECORD_HEAD_BYTES, OpenedLabel, PostedRecord,
    ReadPost,
};

struct Consenting;

impl ConsentCheck for Consenting {
    fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
        Ok(())
    }
}

/// The three reads a blob meets: evidence at a head route, whose row its
/// `A`'s tag names, a close notice there, and an invitation bundle.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Read {
    Evidence,
    CloseNotice,
    InvitationBundle,
}

/// Reads `blob`, posted under `PlainSeal`, under `read`.
fn read(read: Read, blob: &[u8]) -> Result<ReadPost<'static>, CarrierError> {
    let (head_route, label) = match read {
        Read::Evidence => (
            CarrierRead::Evidence {
                founding: &PassingCheck,
                drop: &PassingCheck,
                observation: &PassingCheck,
                seal: &PlainSeal,
            },
            OpenedLabel::Evidence,
        ),
        Read::CloseNotice => (
            CarrierRead::CloseNotice {
                check: &PassingCheck,
                seal: &PlainSeal,
            },
            OpenedLabel::Close,
        ),
        Read::InvitationBundle => {
            return InvitationBundleRead {
                check: &PassingCheck,
                consent: &Consenting,
                seal: &PlainSeal,
            }
            .read(blob);
        }
    };
    head_route.read_opened_post(plain_opened_post(label, blob))
}

/// The tag an evidence row's `A` begins with.
fn row_tag(kind: CarrierKind) -> Option<u8> {
    match kind {
        CarrierKind::FoundingEvidence => Some(0x04),
        CarrierKind::DropEvidence => Some(0x02),
        CarrierKind::ObservationEvidence => Some(0x03),
        CarrierKind::InvitationBundle | CarrierKind::CloseNotice => None,
    }
}

fn read_any(data: &[u8]) {
    for under in [Read::Evidence, Read::InvitationBundle, Read::CloseNotice] {
        match read(under, data) {
            Ok(ReadPost::Single(record)) => {
                assert!(record.len() <= MAX_RECORD_CHUNK_BYTES);
                assert_eq!(data[0], 0x00);
                assert!(*record == data[1..], "a single record is not its input");
            }
            Ok(ReadPost::First(first)) => {
                let kind = first.kind();
                match under {
                    Read::Evidence => assert!(row_tag(kind).is_some()),
                    Read::CloseNotice => assert_eq!(kind, CarrierKind::CloseNotice),
                    Read::InvitationBundle => assert_eq!(kind, CarrierKind::InvitationBundle),
                }
                let fields = first.head_fields();
                assert_eq!(fields.len(), kind.head_field_count());
                if let Some(tag) = row_tag(kind) {
                    assert_eq!(fields[0], [tag]);
                }
                let mut a = Vec::new();
                for field in fields {
                    a.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
                    a.extend_from_slice(field);
                }
                assert!(a.len() <= MAX_RECORD_HEAD_BYTES);
                let k = first.chunk_count();
                assert!(first.record_len() > MAX_RECORD_CHUNK_BYTES as u64);
                assert!(first.record_len() <= kind.max_record_len());
                assert_eq!(
                    u64::try_from(k).unwrap(),
                    first.record_len().div_ceil(MAX_RECORD_CHUNK_BYTES as u64)
                );
                let mut prefix = vec![0x01];
                prefix.extend_from_slice(&u32::try_from(a.len()).unwrap().to_be_bytes());
                prefix.extend_from_slice(&a);
                prefix.extend_from_slice(&first.record_len().to_be_bytes());
                prefix.extend_from_slice(&u32::try_from(k).unwrap().to_be_bytes());
                assert_eq!(&data[..prefix.len()], prefix.as_slice());
                assert_eq!(data.len(), prefix.len() + 32 * k);
                match kind {
                    CarrierKind::FoundingEvidence
                    | CarrierKind::DropEvidence
                    | CarrierKind::ObservationEvidence
                    | CarrierKind::CloseNotice => {
                        assert_eq!(first.authorize().unwrap().chunk_routes().len(), k);
                    }
                    CarrierKind::InvitationBundle => assert_eq!(
                        first.authorize().err(),
                        Some(CarrierError::InvitationBundleRefused)
                    ),
                }
            }
            Err(_) => {}
        }
    }
}

/// Founding evidence of the second condition with every field empty but
/// `bh`, a hash form with no record signature: 53 bytes of framing and
/// [`BH_LEN`]. The length the input picks goes into `operator_set`, so `A`
/// holds the tag, four empty fields and `bh`, within
/// `MAX_RECORD_HEAD_BYTES`.
const EMPTY_EVIDENCE_LEN: usize = 53 + BH_LEN;

/// A baseline hash form with no record signature.
const BH_LEN: usize = BASELINE_HASH_FORM_HEAD_LEN + 4;

/// The hash form at `p_add` 0 with zero hashes and no record signature.
fn empty_bh() -> Vec<u8> {
    let mut bh = vec![0u8; BH_LEN];
    bh[40..44].copy_from_slice(&9u32.to_be_bytes());
    bh
}

fn round_trip(pick: [u8; 4]) {
    let span = 2 * MAX_RECORD_CHUNK_BYTES + 2 - EMPTY_EVIDENCE_LEN;
    let len = EMPTY_EVIDENCE_LEN + usize::try_from(u32::from_be_bytes(pick)).unwrap() % span;
    let evidence = FoundingEvidence::new(FoundingEvidenceFields {
        g: vec![],
        c: vec![],
        si: vec![],
        se: vec![],
        bh: empty_bh(),
        condition: FoundingCondition::OperatorSet {
            governance_state: vec![],
            host_assignments: vec![],
            operator_set: vec![0x6f; len - EMPTY_EVIDENCE_LEN],
        },
    })
    .unwrap();
    let posted = CarrierRecord::FoundingEvidence {
        evidence: &evidence,
        seal: &PlainSeal,
    }
    .post()
    .unwrap();
    let record = match posted {
        PostedRecord::Single { blob } => {
            assert!(len <= MAX_RECORD_CHUNK_BYTES);
            match read(Read::Evidence, &blob).unwrap() {
                ReadPost::Single(record) => record,
                ReadPost::First(_) => panic!("a single blob read as a first blob"),
            }
        }
        PostedRecord::Chunked { first_blob, chunks } => {
            assert!(len > MAX_RECORD_CHUNK_BYTES);
            let ReadPost::First(first) = read(Read::Evidence, &first_blob).unwrap()
            else {
                panic!("a first blob read as a single blob");
            };
            let mut head = first.authorize().unwrap();
            for (index, chunk) in (0u32..).zip(&chunks) {
                head.accept_chunk(index, &chunk.blob).unwrap();
            }
            head.finish().unwrap()
        }
    };
    assert_eq!(record.len(), len);
    assert_eq!(*record, Evidence::Founding(evidence).encode().unwrap());
}

fuzz_target!(|data: &[u8]| {
    read_any(data);
    if let [0xff, a, b, c, d, ..] = *data {
        round_trip([a, b, c, d]);
    }
});
