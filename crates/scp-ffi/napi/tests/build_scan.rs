//! Runs the build script's source scan (`build_scan.rs`, which `build.rs`
//! includes) on the committed fixtures under `tests/build_scan/`, so a scan
//! that stops refusing an async napi export fails here (persistence spec
//! §17.6, Connections at Process Exit). The fixtures end in `.fixture`, so
//! neither the compiler nor a gate that reads `.rs` files reads them.

// `build_scan.rs` imports `std::path::Path`.
include!("../build_scan.rs");

/// The fixture `$name`, read at compile time.
macro_rules! fixture {
    ($name:literal) => {
        ($name, include_str!(concat!("build_scan/", $name)))
    };
}

/// Scans `fixture` as though it were the file `relative` under `src/`.
fn scan_fixture(fixture: (&str, &str), relative: &str) -> Vec<String> {
    scan_source(Path::new(relative), fixture.1)
}

/// Asserts that the fixture yields exactly one refusal, at `line`, holding
/// `reason`.
fn assert_refused(fixture: (&str, &str), relative: &str, line: usize, reason: &str) {
    let name = fixture.0;
    let refusals = scan_fixture(fixture, relative);
    let expected = format!("src/{relative}:{line}: ");
    assert!(
        refusals.len() == 1 && refusals[0].starts_with(&expected) && refusals[0].contains(reason),
        "{name}: expected one refusal at {expected} holding {reason:?}, got {refusals:?}"
    );
}

#[test]
fn an_async_export_is_refused() {
    assert_refused(
        fixture!("async_export.fixture"),
        "lib.rs",
        2,
        "`#[napi]` on `async fn export`",
    );
}

#[test]
fn an_async_export_under_a_full_path_is_refused() {
    assert_refused(
        fixture!("async_export_full_path.fixture"),
        "lib.rs",
        2,
        "`#[napi]` on `async fn export`",
    );
}

#[test]
fn an_async_method_exported_through_cfg_attr_is_refused() {
    assert_refused(
        fixture!("async_method_cfg_attr.fixture"),
        "lib.rs",
        6,
        "`#[napi]` on `async fn method`",
    );
}

#[test]
fn a_use_that_renames_napi_is_refused() {
    assert_refused(
        fixture!("use_rename.fixture"),
        "lib.rs",
        1,
        "`use` renames `napi` to `export`",
    );
}

#[test]
fn a_file_that_does_not_parse_is_refused() {
    let refusals = scan_fixture(fixture!("unparsable.fixture"), "lib.rs");
    assert!(
        refusals.len() == 1 && refusals[0].starts_with("src/lib.rs: does not parse"),
        "got {refusals:?}"
    );
}

#[test]
fn a_macro_rules_body_that_names_napi_is_refused() {
    assert_refused(
        fixture!("macro_rules_names_napi.fixture"),
        "lib.rs",
        1,
        "a `macro_rules!` body names `napi`",
    );
}

#[test]
fn a_macro_invocation_holding_a_napi_attribute_is_refused() {
    assert_refused(
        fixture!("invocation_holds_attribute.fixture"),
        "lib.rs",
        1,
        "a macro invocation's tokens hold an attribute naming `napi`",
    );
    assert_refused(
        fixture!("invocation_holds_inner_attribute.fixture"),
        "lib.rs",
        1,
        "a macro invocation's tokens hold an attribute naming `napi`",
    );
}

#[test]
fn a_module_path_outside_src_is_refused() {
    assert_refused(
        fixture!("path_leaves_src.fixture"),
        "lib.rs",
        1,
        "`#[path = \"../outside.rs\"]` names a file outside `src/`",
    );
    assert_refused(
        fixture!("path_leaves_src_from_inline_module.fixture"),
        "a.rs",
        2,
        "`#[path = \"../../../outside.rs\"]` names a file outside `src/`",
    );
    assert_refused(
        fixture!("path_absolute_in_cfg_attr.fixture"),
        "lib.rs",
        1,
        "`#[path = \"/etc/outside.rs\"]` names a file outside `src/`",
    );
}

/// The positive control: synchronous exports, a non-exported async method,
/// imports of `napi`, a module path that stays inside `src/`, and macros that
/// name no `napi` attribute pass.
#[test]
fn synchronous_exports_and_paths_inside_src_are_accepted() {
    let refusals = scan_fixture(fixture!("accepted.fixture"), "sub/file.rs");
    assert!(refusals.is_empty(), "got {refusals:?}");
}

/// The crate's own sources pass, as the build does, and the build's error
/// text lists each refusal.
#[test]
fn the_crate_sources_pass_and_the_error_lists_each_refusal() {
    let refusals = scan_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    assert!(refusals.is_empty(), "got {refusals:?}");

    let shown = format!(
        "{:?}",
        Refusals(scan_fixture(fixture!("async_export.fixture"), "lib.rs"))
    );
    assert!(
        shown.contains("persistence spec §17.6") && shown.contains("  src/lib.rs:2: "),
        "got {shown}"
    );
}
