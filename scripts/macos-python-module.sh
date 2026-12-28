#!/usr/bin/env bash
# Builds the Python extension module for Apple silicon in two halves, for CI's parity tests.
#
#   scripts/macos-python-module.sh compile   # Linux x64: Rust to a static library
#   scripts/macos-python-module.sh link      # Mac: that library to bindings/python/scp_sdk/
#
# The compile takes minutes and needs no Mac (scripts/apple-cross/zig.py), and Linux runners
# start at once where macOS runners queue. The link takes seconds and is Apple's own.
# `maturin develop` stays the way to build this module on a Mac, and the wheels a release
# ships are built by maturin on a Mac.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
target=aarch64-apple-darwin
library="target/$target/ci-bridge/lib_scp_core.a"

case "${1:-}" in
    compile)
        # shellcheck source=apple-cross/env.sh
        source scripts/apple-cross/env.sh
        # pyo3's build script asks an interpreter for its version, and none here is a Mac's.
        export PYO3_CROSS_PYTHON_VERSION=3.12
        cargo rustc -p scp-ffi --lib --crate-type staticlib --features testing \
            --profile ci-bridge --target "$target"
        [[ -s $library ]] || { echo "no $library was built" >&2; exit 1; }
        ;;
    link)
        module="bindings/python/scp_sdk/_scp_core$(python -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')"
        # -force_load, because pyo3 collects a class's methods through constructors that no
        # symbol refers to, and a linker otherwise leaves out an object nothing refers to.
        # The interpreter that loads the module supplies the Python functions.
        xcrun clang -arch arm64 -mmacosx-version-min=11.0 -dynamiclib -o "$module" \
            -Wl,-force_load,"$library" -Wl,-exported_symbol,_PyInit__scp_core -Wl,-dead_strip \
            -Wl,-undefined,dynamic_lookup \
            -framework CoreFoundation -framework Security -framework SystemConfiguration -liconv
        ;;
    *)
        echo "usage: $0 compile|link" >&2
        exit 2
        ;;
esac
