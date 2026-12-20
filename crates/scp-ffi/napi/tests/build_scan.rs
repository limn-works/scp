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

/// Asserts that the fixture yields exactly the refusals `expected`, each a
/// line and a text the refusal holds, in order.
fn assert_refusals(fixture: (&str, &str), relative: &str, expected: &[(usize, &str)]) {
    let name = fixture.0;
    let refusals = scan_fixture(fixture, relative);
    let matches = refusals.len() == expected.len()
        && refusals
            .iter()
            .zip(expected)
            .all(|(refusal, (line, reason))| {
                refusal.starts_with(&format!("src/{relative}:{line}: ")) && refusal.contains(reason)
            });
    assert!(matches, "{name}: expected {expected:?}, got {refusals:?}");
}

/// Asserts that the fixture yields exactly one refusal, at `line`, holding
/// `reason`.
fn assert_refused(fixture: (&str, &str), relative: &str, line: usize, reason: &str) {
    assert_refusals(fixture, relative, &[(line, reason)]);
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

/// The full path is off the attribute list, and the export is async.
#[test]
fn an_async_export_under_a_full_path_is_refused() {
    assert_refusals(
        fixture!("async_export_full_path.fixture"),
        "lib.rs",
        &[
            (
                1,
                "`#[napi_derive::napi]` is not on the scan's attribute list",
            ),
            (2, "`#[napi]` on `async fn export`"),
        ],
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
fn an_async_fn_exported_through_cfg_attr_is_refused() {
    assert_refused(
        fixture!("cfg_attr_napi_on_async_fn.fixture"),
        "lib.rs",
        2,
        "`#[napi]` on `async fn export`",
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

/// `assert!` is on the macro list, so only the attribute in its tokens is
/// refused.
#[test]
fn a_macro_invocation_holding_a_napi_attribute_is_refused() {
    assert_refused(
        fixture!("invocation_holds_attribute.fixture"),
        "lib.rs",
        2,
        "a macro invocation's tokens hold an attribute naming `napi`",
    );
    assert_refused(
        fixture!("invocation_holds_inner_attribute.fixture"),
        "lib.rs",
        2,
        "a macro invocation's tokens hold an attribute naming `napi`",
    );
}

/// `#[path]` is off the attribute list, directly and inside `cfg_attr`.
#[test]
fn a_module_path_is_refused() {
    assert_refused(
        fixture!("path_leaves_src.fixture"),
        "lib.rs",
        1,
        "`#[path]` is not on the scan's attribute list",
    );
    assert_refused(
        fixture!("path_leaves_src_from_inline_module.fixture"),
        "a.rs",
        2,
        "`#[path]` is not on the scan's attribute list",
    );
    assert_refused(
        fixture!("path_absolute_in_cfg_attr.fixture"),
        "lib.rs",
        1,
        "`#[path]` is not on the scan's attribute list",
    );
}

/// `include!` is refused as an item, with a computed path, and as an
/// expression.
#[test]
fn an_include_is_refused() {
    for name in [
        fixture!("include_item.fixture"),
        fixture!("include_concat.fixture"),
        fixture!("include_expression.fixture"),
    ] {
        assert_refused(
            name,
            "lib.rs",
            1,
            "`include!` reads a file the scan does not read",
        );
    }
}

/// An attribute macro could expand to `#[napi]`, so one off the list is
/// refused, on an `async fn` and inside `cfg_attr`.
#[test]
fn an_attribute_off_the_list_is_refused() {
    assert_refused(
        fixture!("attribute_macro_on_async_fn.fixture"),
        "lib.rs",
        1,
        "`#[my_export]` is not on the scan's attribute list",
    );
    assert_refused(
        fixture!("attribute_macro_in_cfg_attr.fixture"),
        "lib.rs",
        1,
        "`#[my_export]` is not on the scan's attribute list",
    );
    assert_refused(
        fixture!("inner_attribute_off_list.fixture"),
        "lib.rs",
        1,
        "`#[my_inner]` is not on the scan's attribute list",
    );
}

#[test]
fn a_cfg_attr_whose_list_does_not_parse_is_refused() {
    assert_refused(
        fixture!("cfg_attr_unparsable.fixture"),
        "lib.rs",
        1,
        "a `#[cfg_attr]` whose attribute list does not parse",
    );
}

/// A macro off the list is refused in item position and in statement
/// position, where its expansion can also hold items.
#[test]
fn a_macro_off_the_list_is_refused() {
    assert_refused(
        fixture!("item_macro_off_list.fixture"),
        "lib.rs",
        1,
        "`other_crate::make_exports!` in item or statement position is not on the scan's macro list",
    );
    assert_refused(
        fixture!("statement_macro_off_list.fixture"),
        "lib.rs",
        2,
        "`other_crate::make_exports!` in item or statement position is not on the scan's macro list",
    );
}

/// A `macro` 2.0 definition reaches `syn` as unparsed tokens, so its body
/// is never read.
#[test]
fn an_item_syn_does_not_parse_is_refused() {
    assert_refused(
        fixture!("unparsed_item.fixture"),
        "lib.rs",
        3,
        "an item `syn` reads only as unparsed tokens",
    );
}

/// The positive control: synchronous exports, a non-exported async method,
/// imports of `napi`, listed attributes (one inside `cfg_attr`), listed
/// macros in item and statement position, and an expression macro pass.
#[test]
fn synchronous_exports_and_listed_attributes_and_macros_are_accepted() {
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
