#!/bin/sh
# Build the static aarch64 binary used by the RE405BE.
set -eu
TARGET=${TARGET:-aarch64-unknown-linux-musl}
if [ -n "${RUST_LLD:-}" ]; then
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$RUST_LLD"
fi
cargo build --release --target "$TARGET" -p aimesh-node
printf 'binary: %s\n' "target/$TARGET/release/aimesh-node"
