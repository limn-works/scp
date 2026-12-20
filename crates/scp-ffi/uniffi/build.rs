//! Build script for `scp-ffi-uniffi`.
//!
//! Generates `UniFFI` scaffolding from the supplementary UDL file (`src/scp.udl`).
//! The UDL defines the namespace anchor; all type exports are proc-macro-driven
//! in `bridge.rs` and `lib.rs`.
//!
//! See ADR-021 in `.docs/adrs/phase-4.md`.

// A build script whose `main` returns an error fails the build;
// `std::process::exit` is banned workspace-wide (spec §17.6, Connections at
// Process Exit).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    uniffi::generate_scaffolding("src/scp.udl")
        .map_err(|e| format!("UDL scaffolding generation failed: {e}"))?;
    Ok(())
}
