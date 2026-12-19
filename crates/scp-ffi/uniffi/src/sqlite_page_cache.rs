//! The `SQLite` page-cache configuration export (spec §17.6, `SQLCipher`
//! configuration).
//!
//! Every SCP `SQLCipher` store open refuses unless the process's one
//! `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` call ran before
//! `SQLite` started. The Swift SDK links this library statically, so the
//! SDK's `AppleStorage` and the host application's own `SQLite` calls share
//! SCP's copy of `SQLite`; each calls this export before its first open. The
//! `PyO3` and napi-rs bridges export the same function.

use scp_ffi_common::error_codes;

use crate::bridge::ScpError;

/// Makes the process's one `SQLite` page-cache configuration call if no store
/// open has made it, and reports its recorded result.
///
/// # Errors
///
/// `SCP-STORAGE-8004` when code in the process started `SQLite` before the
/// call; every SCP `SQLCipher` store open in the process then fails.
#[uniffi::export]
pub fn configure_sqlite_page_cache() -> Result<(), ScpError> {
    scp_platform::sqlite::configure_sqlite_page_cache()
        .map_err(|e| ScpError::storage(error_codes::STORAGE_8004, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No code in this test binary starts `SQLite` before an SCP store open
    /// or this call, so the configuration call ran first and the export
    /// reports success.
    #[test]
    fn configure_sqlite_page_cache_succeeds_when_scp_configures_first() {
        assert!(configure_sqlite_page_cache().is_ok());
    }
}
