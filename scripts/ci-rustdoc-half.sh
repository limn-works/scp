#!/usr/bin/env bash
# Stands in for rustdoc in job rust-doc of ci.yml, which runs one `cargo doc --workspace`
# on two runners. Each runner documents half of the crates and skips the rest, so both see
# the feature set of the whole workspace, which two `cargo doc -p` commands would not.
#
# DOC_HALF is `bindings` for the crates named below, which stand above scp-runtime and
# are documented last, or `runtime` for every other crate, one added later included.
set -euo pipefail

BINDINGS=" _scp_core scp_ffi_common scp_ffi_napi scp_ffi_uniffi scp_core scp_mcp scp_media scp_node scp_testing "

crate=""
previous=""
for argument in "$@"; do
  if [ "$previous" = --crate-name ]; then crate="$argument"; fi
  previous="$argument"
done

# Cargo also asks for the version, and names no crate then.
if [ -n "$crate" ]; then
  half=runtime
  if [[ "$BINDINGS" == *" $crate "* ]]; then half=bindings; fi
  case "${DOC_HALF:-}" in
    "$half") ;;
    runtime | bindings) exit 0 ;;
    *)
      echo "::error::DOC_HALF is '${DOC_HALF:-}', not runtime or bindings" >&2
      exit 1
      ;;
  esac
fi
exec rustdoc "$@"
