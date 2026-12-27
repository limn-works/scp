//! A fence constructed from code in a shared library pins that library, so a
//! host's `dlclose` cannot unmap the exit handler the fence registered (spec
//! §17.6, Connections at Process Exit).
//!
//! The library is the `handler_image_fixture` example, a cdylib that links
//! this crate. Each case runs in a child process of this test binary: the
//! child loads the library, calls one of its functions, closes it, and reports
//! whether the library is still loaded. A library pinned with `RTLD_NODELETE`
//! stays loaded. The control case calls a function that constructs nothing,
//! and the library unloads, which shows the loader unloads this library when
//! nothing pins it.
//!
//! The test runs on Linux only. On macOS the control fails: dyld keeps the
//! fixture loaded after `dlclose` with no fence built, so a pin and its
//! absence look the same there. Windows registers no exit handler.

#![cfg(target_os = "linux")]

use std::ffi::{CString, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The variable that carries the case into the child process.
const CASE_VAR: &str = "SCP_HANDLER_IMAGE_CASE";
/// The line prefix the child reports its result with.
const REPORT: &str = "handler-image: loaded after dlclose = ";

/// The fixture library, from the `examples` directory of the profile this test
/// binary was built in. Cargo builds it there when it builds every target
/// of this crate; a run that selected this test alone did not, so the test
/// builds it with the cargo that built the test.
fn fixture() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    // The shipping Cargo builds a test binary into `<profile>/deps/`. The nightly
    // `.github/ci-nightly/` names builds it into `<profile>/build/<package>/<hash>/out/`.
    let profile_dir = exe
        .ancestors()
        .find(|dir| dir.ends_with("deps") || dir.ends_with("build"))
        .and_then(Path::parent)
        .ok_or_else(|| {
            format!(
                "{} does not sit in <profile>/deps or <profile>/build",
                exe.display()
            )
        })?;
    let path = profile_dir.join("examples").join(format!(
        "{}handler_image_fixture{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ));
    if !path.is_file() {
        build_fixture(profile_dir)?;
    }
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("building the fixture left no {}", path.display()))
    }
}

/// Builds the fixture example into `profile_dir`, the profile directory of
/// this test binary, with the same profile, target directory and target.
fn build_fixture(profile_dir: &Path) -> Result<(), String> {
    let name = |dir: &Path| {
        dir.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .ok_or_else(|| format!("{} has no UTF-8 name", dir.display()))
    };
    // Cargo names the dev profile's directory `debug`, and every other
    // profile's directory after the profile.
    let profile = match name(profile_dir)?.as_str() {
        "debug" => String::from("dev"),
        other => other.to_owned(),
    };
    let parent = profile_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent", profile_dir.display()))?;
    let mut command = Command::new(env!("CARGO"));
    command.args([
        "build",
        "--manifest-path",
        concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
        "--example",
        "handler_image_fixture",
        "--profile",
        &profile,
    ]);
    // Cargo marks the root of a target directory with `CACHEDIR.TAG`. Under
    // a `--target` build the profile directory's parent is the triple's
    // directory instead, one level below that root.
    if parent.join("CACHEDIR.TAG").is_file() {
        command.arg("--target-dir").arg(parent);
    } else {
        let root = parent
            .parent()
            .ok_or_else(|| format!("{} has no parent", parent.display()))?;
        command
            .arg("--target-dir")
            .arg(root)
            .arg("--target")
            .arg(name(parent)?);
    }
    let status = command
        .status()
        .map_err(|e| format!("could not start {command:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} failed to build the fixture: {status}"))
    }
}

/// Loads the fixture, calls `symbol`, closes the fixture, and returns whether
/// it is still loaded.
#[allow(unsafe_code)]
fn load_call_close(symbol: &str) -> Result<bool, String> {
    let path = CString::new(fixture()?.into_os_string().into_encoded_bytes())
        .map_err(|e| format!("fixture path: {e}"))?;
    let name = CString::new(symbol).map_err(|e| format!("symbol: {e}"))?;
    // SAFETY: `path` names the fixture cdylib, whose initializers are Rust's
    // and touch no state of this process.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err("dlopen of the fixture failed".to_owned());
    }
    // SAFETY: `handle` is the live handle `dlopen` returned.
    let address: *mut c_void = unsafe { libc::dlsym(handle, name.as_ptr()) };
    if address.is_null() {
        return Err(format!("the fixture does not export {symbol}"));
    }
    // SAFETY: both fixture functions are `extern "C" fn() -> i32`.
    let function: extern "C" fn() -> i32 = unsafe { std::mem::transmute(address) };
    if function() != 0 {
        return Err(format!("{symbol} reported a failure"));
    }
    // SAFETY: `handle` is live, and nothing of the fixture is used after this.
    if unsafe { libc::dlclose(handle) } != 0 {
        return Err("dlclose failed".to_owned());
    }
    // SAFETY: `RTLD_NOLOAD` only reports whether the library is loaded.
    let again = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    Ok(!again.is_null())
}

/// Runs `case` in a child process and returns what the child reported.
fn run(case: &str) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let output = Command::new(exe)
        .args(["child", "--exact", "--test-threads=1", "--nocapture"])
        .env(CASE_VAR, case)
        .output()
        .map_err(|e| format!("spawn the test binary: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    // The child writes its report to standard error, where libtest's own
    // progress lines do not interleave with it.
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !(output.status.success() && stdout.contains("test result: ok. 1 passed;")) {
        return Err(format!(
            "the {case} child failed: status {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    let line = stderr
        .lines()
        .find_map(|l| l.strip_prefix(REPORT))
        .ok_or_else(|| format!("the {case} child printed no report:\n{stderr}"))?;
    Ok(line.trim() == "true")
}

/// The child: runs the case the parent named, and does nothing when run as a
/// test in the parent.
#[test]
fn child() -> Result<(), String> {
    let Ok(case) = std::env::var(CASE_VAR) else {
        return Ok(());
    };
    let symbol = match case.as_str() {
        "fence" => "handler_image_fixture_make_fence",
        "control" => "handler_image_fixture_noop",
        other => return Err(format!("unknown case {other}")),
    };
    eprintln!("{REPORT}{}", load_call_close(symbol)?);
    Ok(())
}

#[test]
fn a_fence_built_in_a_library_keeps_the_library_loaded_after_dlclose() -> Result<(), String> {
    assert!(
        run("fence")?,
        "the fixture unloaded after dlclose, so the exit handler its fence registered would \
         point into unmapped code at exit"
    );
    Ok(())
}

#[test]
fn the_fixture_unloads_after_dlclose_when_no_fence_was_built() -> Result<(), String> {
    assert!(
        !run("control")?,
        "the fixture stayed loaded without a fence, so the fence case cannot tell a pin \
         from a library this loader never unloads"
    );
    Ok(())
}
