//! `OperatorSet::decode`, and `GenesisRecord::decode` through it, size no
//! allocation from `n` before they check `n` (`05-contexts.md` §5.16.6
//! "Strict parsing"; `09-security-model.md` §9.10.12).
//!
//! A result alone cannot show that a decoder allocated nothing, so this
//! binary installs a global allocator that counts the allocations each
//! thread requests. It lives outside `scp-protocol`'s library, which forbids
//! unsafe code.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use std::num::NonZeroU32;

use scp_did::DID;
use scp_protocol::context::genesis::{
    GenesisError, GenesisRecord, GenesisRecordError, OperatorSet,
};
use scp_protocol::context::params::ContextMetadataKey;
use scp_protocol::context::{ContextParams, GenesisParams, TemplateId};

thread_local! {
    /// Allocations this thread requested. `const` initialisation registers
    /// no destructor, so the allocator reads it without allocating.
    static REQUESTS: Cell<usize> = const { Cell::new(0) };
}

struct CountingAllocator;

// SAFETY: every method forwards to `System` with the caller's arguments, so
// `System`'s guarantees carry over; the count touches no allocated memory.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        REQUESTS.with(|count| count.set(count.get() + 1));
        // SAFETY: forwarded unchanged; the caller upholds `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged; `ptr` came from `System.alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        REQUESTS.with(|count| count.set(count.get() + 1));
        // SAFETY: forwarded unchanged; the caller upholds `realloc`'s contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// `n` = 2^32 − 1 over an 8-byte input: the decoder refuses `n` and requests
/// no allocation on the way.
#[test]
fn decode_refuses_max_count_without_allocating() {
    let input = [0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff];
    let before = REQUESTS.with(Cell::get);
    let result = OperatorSet::decode(&input);
    let requested = REQUESTS.with(Cell::get) - before;
    assert_eq!(
        result,
        Err(GenesisError::OperatorCount(u64::from(u32::MAX)))
    );
    assert_eq!(requested, 0);
}

/// The genesis record parser reads the operator set first: over the same
/// 8-byte input it refuses `n` = 2^32 − 1 and requests no allocation, so
/// it reserves nothing for the operators before `OperatorSet::decode`
/// returns. The parameters are built before the count starts.
#[test]
fn record_decode_refuses_max_count_without_allocating() -> Result<(), Box<dyn std::error::Error>> {
    let params = GenesisParams::encode(&ContextParams::from_template(
        TemplateId::BilateralPersistent,
        &DID::from("scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"),
        NonZeroU32::MIN,
        ContextMetadataKey::from_bytes([0x11; 32]),
    ))?;
    let input = [0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff];
    let before = REQUESTS.with(Cell::get);
    let result = GenesisRecord::decode(&input, params);
    let requested = REQUESTS.with(Cell::get) - before;
    assert_eq!(
        result.err(),
        Some(GenesisRecordError::OperatorSet(
            GenesisError::OperatorCount(u64::from(u32::MAX))
        ))
    );
    assert_eq!(requested, 0);
    Ok(())
}
