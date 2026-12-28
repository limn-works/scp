# Sourced: lets cargo compile aarch64-apple-darwin libraries on Linux x64. zig.py says how.
#
# These are exported variables and not steps of a workflow, so that a cache writer and a job
# that reads its entry compile C code under the same ones; cargo compares them.
apple_cross="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export CC_aarch64_apple_darwin="$apple_cross/cc"
export AR_aarch64_apple_darwin="$apple_cross/ar"
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$apple_cross/no-linker"
# The cc crate asks xcrun for this path unless it is set. zig brings its own headers.
export SDKROOT="$apple_cross"
# The build script of libsqlite3-sys picks CommonCrypto only on a Mac, so this names it.
# The second flag leaves out the copy of SQLCipher's log that goes to os_log.
export CFLAGS_aarch64_apple_darwin="-DSQLCIPHER_CRYPTO_CC -DSQLCIPHER_OMIT_LOG_DEVICE"
unset apple_cross
