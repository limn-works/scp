//! The `SQLite` page-cache configuration export (spec §17.6, `SQLCipher`
//! configuration).
//!
//! Every SCP `SQLCipher` store open refuses unless the process's one
//! `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` call ran before
//! `SQLite` started. Host code that links the same copy of `SQLite` as this
//! addon and opens its own connections calls this export first. The `PyO3`
//! and `UniFFI` bridges export the same function.

use napi_derive::napi;
use scp_ffi_common::error_codes;

use crate::error::ScpNapiError;

/// Makes the process's one `SQLite` page-cache configuration call if no store
/// open has made it, and reports its recorded result.
///
/// # Errors
///
/// `SCP-STORAGE-8004` when code in the process started `SQLite` before the
/// call; every SCP `SQLCipher` store open in the process then fails.
#[napi(js_name = "configureSqlitePageCache")]
pub fn configure_sqlite_page_cache() -> napi::Result<()> {
    scp_platform::sqlite::configure_sqlite_page_cache().map_err(|e| {
        napi::Error::from(ScpNapiError::Validation {
            message: e.to_string(),
            code: error_codes::STORAGE_8004.to_owned(),
        })
    })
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
