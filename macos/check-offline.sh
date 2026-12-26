#!/bin/sh
# Exercise the exact Rust sources without resolving Windows-only workspace packages.
set -eu
cd "$(dirname "$0")/.."
export CARGO_BUILD_TARGET="${CARGO_BUILD_TARGET:-aarch64-apple-darwin}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
mkdir -p target
scratch=$(mktemp -d target/mac-check.XXXXXX)
manifest="$scratch/Cargo.toml"
cat > "$manifest" <<'TOML'
[workspace]
[package]
name="adpi-macos"
version="1.1.3"
edition="2021"
autobins=false
[lib]
crate-type=["rlib","staticlib"]
path="../../crates/adpi-macos/src/lib.rs"
[[bin]]
name="adpi-macos"
path="../../crates/adpi-macos/src/main.rs"
[dependencies]
adpi-core={path="../../crates/adpi-core"}
adpi-config={path="../../crates/adpi-config"}
adpi-model={path="../../crates/adpi-model"}
serde={version="1.0.230",features=["derive"]}
serde_json="1.0.157"
sha2="0.11.0"
toml="1.2"
libc="0.2"
TOML
export CARGO_TARGET_DIR="$PWD/target/mac-offline"
rustfmt --check --edition 2021 \
  crates/adpi-macos/src/lib.rs \
  crates/adpi-macos/src/main.rs \
  crates/adpi-macos/src/profile.rs \
  crates/adpi-macos/src/policy.rs \
  crates/adpi-macos/src/metrics.rs \
  crates/adpi-macos/src/pac.rs \
  crates/adpi-macos/src/tls_split.rs \
  crates/adpi-macos/src/adaptive.rs \
  crates/adpi-macos/src/update.rs \
  crates/adpi-macos/src/files.rs \
  crates/adpi-macos/src/bridge.rs
cargo check --manifest-path "$manifest"
cargo clippy --manifest-path "$manifest" --all-targets -- -D warnings
cargo test --manifest-path "$manifest"
cargo run --quiet --manifest-path "$manifest" -- diagnose github.com < config/domains.toml
python3 -B macos/Tests/test_diagnostics.py "$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/debug/adpi-macos"
cargo build --manifest-path "$manifest" --lib --release
mkdir -p macos/.build/rust
archive=macos/.build/rust/libadpi_macos.a
cp "$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/libadpi_macos.a" "$archive.tmp.$$"
mv "$archive.tmp.$$" "$archive"
