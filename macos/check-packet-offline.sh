#!/bin/sh
# Offline verification for Tier 1 adpi-macos-packet (no sudo, no network changes).
set -eu
cd "$(dirname "$0")/.."
export CARGO_BUILD_TARGET="${CARGO_BUILD_TARGET:-aarch64-apple-darwin}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
export CARGO_TARGET_DIR="$PWD/target/mac-packet-offline"

rustfmt --check --edition 2021 \
  crates/adpi-macos-packet/src/main.rs \
  crates/adpi-macos-packet/src/route_guard.rs \
  crates/adpi-macos-packet/src/darwin.rs \
  crates/adpi-macos-packet/src/engine.rs \
  crates/adpi-macos-packet/src/nat.rs \
  crates/adpi-macos-packet/src/proxy_fake.rs

cargo check --manifest-path crates/adpi-macos-packet/Cargo.toml
cargo clippy --manifest-path crates/adpi-macos-packet/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/adpi-macos-packet/Cargo.toml
cargo build --manifest-path crates/adpi-macos-packet/Cargo.toml --release
"$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/adpi-macos-packet" --dry-run config/domains.toml
