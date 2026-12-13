//! Build script: embeds the payload zip selected by ADPI_PAYLOAD_ZIP.
//!
//! Always tracks the env var. When it points at an existing file, that
//! file is embedded and tracked by path; otherwise a minimal empty zip
//! (22-byte end-of-central-directory record) is written to OUT_DIR so the
//! binary still builds and reports the placeholder at runtime.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=ADPI_PAYLOAD_ZIP");

    if let Some(zip_value) = env::var_os("ADPI_PAYLOAD_ZIP").filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(&zip_value);
        let absolute = if candidate.is_absolute() {
            candidate
        } else {
            let manifest_dir = PathBuf::from(
                env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"),
            );
            manifest_dir.join(candidate)
        };
        if absolute.is_file() {
            println!("cargo:rerun-if-changed={}", absolute.display());
            println!("cargo:rustc-env=ADPI_PAYLOAD_PATH={}", absolute.display());
            return;
        }
        println!(
            "cargo:warning=ADPI_PAYLOAD_ZIP points to a missing file ({}); falling back to the empty placeholder payload",
            absolute.display()
        );
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let placeholder = out_dir.join("payload.zip");
    let mut empty_zip = vec![0u8; 22];
    empty_zip[..4].copy_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    fs::write(&placeholder, empty_zip).expect("write placeholder payload.zip");
    println!(
        "cargo:rustc-env=ADPI_PAYLOAD_PATH={}",
        placeholder.display()
    );
}
