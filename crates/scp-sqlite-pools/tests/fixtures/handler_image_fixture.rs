//! A shared library for `tests/handler_image.rs`: it links scp-sqlite-pools,
//! so the exit handler a fence registers lives in this library, as it does in
//! a bridge's extension module (spec §17.6, Connections at Process Exit).

/// Constructs a fence, whose registration pins this library, and leaks it.
/// Returns 0, or 1 when the fence could not be constructed.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn handler_image_fixture_make_fence() -> i32 {
    scp_sqlite_pools::ConnectionFence::new().map_or(1, |fence| {
        std::mem::forget(fence);
        0
    })
}

/// Does nothing, so a host that loads the library, calls this and closes the
/// library leaves nothing that keeps it loaded.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub const extern "C" fn handler_image_fixture_noop() -> i32 {
    0
}
