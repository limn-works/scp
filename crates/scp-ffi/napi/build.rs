// Minimal napi-rs build setup. Weak napi-C stubs required by the test
// binary (but that MUST NOT be linked into the cdylib) are provided by
// the `scp-ffi-napi-test-stubs` dev-dependency — see that crate's
// build.rs for the full stub set and rationale.
//
// The script also refuses an async export (persistence spec §17.6,
// Connections at Process Exit; `.docs/standards/sdk-common.md` §FFI Async
// Bridging Risks, rule 5). napi-rs compiles `#[napi] async fn` into a future that
// reads the receiver and every borrowed class argument through a pointer
// whose lifetime the macro widens to `'static`. The host frees those objects
// when its environment tears down at process exit, whether or not a call is
// still running, so such a future reads freed memory. An export is therefore
// a synchronous `#[napi]` function that clones what the call reads and
// returns `Env::spawn_future`, whose `'static` bound the compiler checks: a
// future that borrows the receiver or an argument does not compile. Nothing
// the compiler sees can refuse `#[napi] async fn` itself, because the macro
// launders the borrow inside its own expansion, so this script parses every
// source file under `src/` and fails the build on one.
//
// `build_scan.rs` holds the scan and lists what it refuses;
// `tests/build_scan.rs` runs the same code on committed fixtures, so a scan
// that stops refusing fails a test.

include!("build_scan.rs");

fn main() -> Result<(), Refusals> {
    napi_build::setup();
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=build_scan.rs");
    let refusals = scan_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(Refusals(refusals))
    }
}
