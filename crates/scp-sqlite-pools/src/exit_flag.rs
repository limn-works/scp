//! A fence's `exiting` flag (crate docs, Connections at process exit).
//!
//! The flag's field is private to this module, so code elsewhere in the crate
//! reads the flag with [`ExitFlag::is_set`] and sets it only through
//! [`ExitFlag::raise_exiting`]. `fence_shared` is that method's one caller,
//! and `tests/fencing_reach.rs` fails when the module gains a method or the
//! writer gains a caller.

use std::sync::atomic::{AtomicBool, Ordering};

/// Clear until the fence raises it; never cleared after that.
#[derive(Default)]
pub struct ExitFlag(AtomicBool);

impl ExitFlag {
    /// Whether the fence has raised the flag.
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Raises the flag. The fence routine alone calls this, before it reads
    /// the open count, and both use `SeqCst`, so an open either sees the flag
    /// or is counted.
    pub fn raise_exiting(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
