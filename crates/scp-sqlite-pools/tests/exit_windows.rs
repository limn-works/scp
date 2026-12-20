//! A Windows executable whose `main` returns through
//! [`scp_sqlite_pools::run_executable`] exits cleanly while threads still run
//! `SQLCipher` statements (spec §17.6, Connections at Process Exit). On
//! Windows the fence registers no exit handler, so the entry function fences
//! before `main` returns.
//!
//! The test re-runs itself in a child process of this test binary
//! (`support/exit_child.rs`). The child starts writers inside
//! `run_executable`, which fences when the body returns, and returns from its
//! one test, so libtest returns from `main` and the CRT runs its exit teardown
//! while the writer threads still exist.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/exit_child.rs"]
mod exit_child;
#[path = "support/keyed.rs"]
mod keyed;

use std::process::ExitCode;
use std::time::Duration;

use exit_child::{assert_all_passed, child_case, child_dir, run_children, start_writers};

#[test]
fn windows_executable_fences_then_returns() {
    const NAME: &str = "windows_executable_fences_then_returns";
    if child_case().is_some() {
        let code = scp_sqlite_pools::run_executable(|fence| async move {
            start_writers(&fence, &child_dir().join("scp.db"), 4);
            tokio::time::sleep(Duration::from_millis(20)).await;
            ExitCode::SUCCESS
        });
        assert_eq!(code, ExitCode::SUCCESS, "the body's exit code comes back");
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "fence-then-return", 100));
}
