//! An item encoder refuses an item longer than `MAX_ITEM_BYTES`
//! (`05-contexts.md` §5.16.5 "Submission") before it allocates the item's
//! output, so a refused item never costs a second copy of its fields.
//!
//! This binary installs an allocator that records the largest block
//! requested on a test's own thread while it watches, so a block another
//! test allocates on its thread meanwhile is never counted. An integration test is its own binary,
//! so this `#[global_allocator]` replaces no shipped one
//! (`scripts/check-wiping-allocator.sh` rule 6).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use scp_crypto::p256::{P256SecretKey, SIGNATURE_LEN};
use scp_did::Identifier;
use scp_protocol::context::genesis::OperatorSet;
use scp_protocol::context::governance::state::GovernanceStateValue;
use scp_protocol::context::host_assignment::{CompressedPoint, HostAssignment};
use scp_protocol::context::{
    AssignmentList, BaselineBody, BaselineBodyConfig, BaselineError, BaselineFields, CommitClass,
    ContextCommitItem, ContextRecord, ContextRecordError, MAX_ITEM_BYTES, PhaseBody, PhasePayload,
    Submission, SubmissionError, SubmissionKind,
};

/// Forwards to `System`, recording the largest block size the current
/// thread requests while its `WATCH` is set.
struct Largest;

thread_local! {
    /// The largest block this thread requested since its watch began, or
    /// `None` while it does not watch. A `const` initializer with no
    /// destructor, so reading it allocates nothing.
    static WATCH: Cell<Option<usize>> = const { Cell::new(None) };
}

impl Largest {
    fn record(size: usize) {
        // A thread past its locals' teardown records nothing.
        let _ = WATCH.try_with(|watch| {
            if let Some(largest) = watch.get() {
                watch.set(Some(largest.max(size)));
            }
        });
    }
}

// SAFETY: every method forwards unchanged to `System`, whose contract the
// caller upholds; recording a size touches only a const thread-local and
// allocates nothing.
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::record(layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::record(layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::record(new_size);
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

/// The largest block `run` requests on this thread, with its result.
fn largest_during<T>(run: impl FnOnce() -> T) -> (T, usize) {
    WATCH.with(|watch| watch.set(Some(0)));
    let result = run();
    let largest = WATCH.with(|watch| watch.replace(None)).unwrap_or(0);
    (result, largest)
}

/// A submission whose `side` alone is `MAX_ITEM_BYTES` bytes is refused
/// with no block as large as its `side` allocated.
///
/// Mutant (run, then restored): `ItemBuf::output` without `check_item_len`.
#[test]
fn submission_encode_refuses_before_allocating() {
    let submission = Submission {
        kind: SubmissionKind::ApplicationMessage,
        genesis_hash: [0x11; 32],
        sender: Identifier::from_bytes([0x22; 32]),
        leaf_index: 0,
        sender_seq: 1,
        side: vec![0u8; MAX_ITEM_BYTES],
        mls: Vec::new(),
    };
    let (result, largest) = largest_during(|| submission.encode());
    assert!(matches!(result, Err(SubmissionError::TooLong(_))));
    assert!(largest < MAX_ITEM_BYTES, "allocated {largest} bytes");
}

/// A context Commit item whose `side` alone is `MAX_ITEM_BYTES` bytes is
/// refused with no block as large as its `side` allocated.
#[test]
fn context_commit_item_encode_refuses_before_allocating() {
    let item = ContextCommitItem {
        class: CommitClass::Arrival,
        side: vec![0u8; MAX_ITEM_BYTES],
        mls: Vec::new(),
    };
    let (result, largest) = largest_during(|| item.encode());
    assert!(matches!(result, Err(SubmissionError::TooLong(_))));
    assert!(largest < MAX_ITEM_BYTES, "allocated {largest} bytes");
}

/// A phase record whose Prepare envelope alone is `MAX_ITEM_BYTES` bytes
/// is refused with no block as large as its envelope allocated.
///
/// Mutant (run, then restored): the phase encoder builds its payload into a
/// fresh `Vec` before the length check.
#[test]
fn phase_record_encode_refuses_before_allocating() {
    let record = ContextRecord::Phase(PhaseBody {
        saga_id: [0x5a; 32],
        to_genesis_hash: [0x70; 32],
        from_position: 41,
        from_entry_digest: [0xe4; 32],
        previous_phase_digest: [0x9d; 32],
        payload: PhasePayload::Prepare {
            envelope: vec![0u8; MAX_ITEM_BYTES],
        },
    });
    let (result, largest) = largest_during(|| record.encode());
    assert!(matches!(result, Err(ContextRecordError::TooLong(_))));
    assert!(largest < MAX_ITEM_BYTES, "allocated {largest} bytes");
}

/// A baseline body whose `open_proposals` alone is `MAX_ITEM_BYTES` bytes
/// is refused with no block as large as that field allocated: the body
/// checks its kind-0x11 item length from the field lengths, before any
/// encoding.
///
/// Mutant (run, then restored): `BaselineBody::new` encodes the body to
/// measure it.
#[test]
fn baseline_body_new_refuses_before_allocating() -> Result<(), Box<dyn std::error::Error>> {
    let operator = Identifier::from_bytes([0x10; 32]);
    let fields = BaselineFields {
        genesis_record: Vec::new(),
        governance_state: GovernanceStateValue::decode(
            br#"{"members":[],"memory_scope":"Full","node_list":null,"outlet_policy":{"rules":[]},"outlets":[],"pseudonym_rotation":null,"roles":[],"ttl_deadline":1700003600,"ucan_revocations":[],"voters":[]}"#,
        )?,
        governance_policy: Vec::new(),
        capability_ceiling: Vec::new(),
        economic_policy: Vec::new(),
        key_positions: Vec::new(),
        open_proposals: vec![0u8; MAX_ITEM_BYTES],
        host_assignments: AssignmentList::new(vec![HostAssignment {
            operator,
            assign_seq: 0,
            host_key: CompressedPoint::from(&P256SecretKey::from_scalar_bytes(&[2; 32])?.public_key()),
            host_wrap_key: CompressedPoint::from(&P256SecretKey::from_scalar_bytes(&[3; 32])?.public_key()),
            key_state_head: [0x10; 32],
            signature: [0x11; SIGNATURE_LEN],
        }])?,
        operator_set: OperatorSet::new(1, &[operator], operator)?,
    };
    let (result, largest) = largest_during(|| {
        BaselineBody::new(BaselineBodyConfig {
            p_add: 2,
            entry_digest: [0xe2; 32],
            fields,
        })
    });
    assert!(matches!(result, Err(BaselineError::TooLong(_))));
    assert!(largest < MAX_ITEM_BYTES, "allocated {largest} bytes");
    Ok(())
}

/// Positive control: an encoding under the bound allocates its output, so
/// the allocator records the block the four tests above assert is absent.
#[test]
fn encode_under_the_bound_allocates_its_output() {
    let item = ContextCommitItem {
        class: CommitClass::Arrival,
        side: vec![0u8; 4096],
        mls: Vec::new(),
    };
    let (result, largest) = largest_during(|| item.encode().map(|item| item.as_slice().len()));
    assert_eq!(result, Ok(9 + 4096));
    assert!(largest >= 9 + 4096, "allocated {largest} bytes");
}
