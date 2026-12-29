//! Build script: embeds the payload zip selected by ADPI_PAYLOAD_ZIP and the
//! AdaptiveDPI Windows PE icon resource (`docs/assets/logo.ico`).
//!
//! Always tracks `ADPI_PAYLOAD_ZIP`. When it points at an existing file, that
//! file is embedded and tracked by path; otherwise a minimal empty zip
//! (22-byte end-of-central-directory record) is written to `OUT_DIR` so the
//! binary still builds and reports the placeholder at runtime.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    embed_payload_zip();
    embed_windows_icon();
}

fn embed_payload_zip() {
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

fn embed_windows_icon() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        return;
    }

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set"));
    let ico_path = manifest_dir
        .join("..")
        .join("..")
        .join("docs")
        .join("assets")
        .join("logo.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());

    if !ico_path.is_file() {
        println!(
            "cargo:warning=missing icon asset ({}); building adpi-setup without Windows exe icon",
            ico_path.display()
        );
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    let out_ico = out_dir.join("logo.ico");
    let rc_path = out_dir.join("adpi_setup_icon.rc");
    let obj_path = out_dir.join("adpi_setup_icon.res.o");

    fs::copy(&ico_path, &out_ico).expect("copy logo.ico into OUT_DIR");
    fs::write(&rc_path, "1 ICON \"logo.ico\"\n").expect("write adpi_setup_icon.rc");

    if let Err(err) = fs::remove_file(&obj_path) {
        if err.kind() != ErrorKind::NotFound {
            panic!("failed to remove stale {}: {err}", obj_path.display());
        }
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let candidates: &[&str] = if target_arch == "x86_64" {
        &["windres", "x86_64-w64-mingw32-windres"]
    } else {
        &["windres"]
    };

    for &tool in candidates {
        let mut cmd = Command::new(tool);
        cmd.current_dir(&out_dir).args([
            "--use-temp-file",
            "-i",
            "adpi_setup_icon.rc",
            "-o",
            "adpi_setup_icon.res.o",
            "-O",
            "coff",
        ]);
        if target_arch == "x86_64" {
            cmd.args(["-F", "pe-x86-64"]);
        }

        match cmd.output() {
            Ok(output) if output.status.success() && obj_path.is_file() => {
                println!("cargo:rustc-link-arg-bin=adpi-setup={}", obj_path.display());
                return;
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                for line in stderr.lines().filter(|l| !l.trim().is_empty()) {
                    println!("cargo:warning={tool}: {line}");
                }
                panic!("{tool} exited with status {}", output.status);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                panic!("failed to invoke {tool}: {err}");
            }
        }
    }

    println!(
        "cargo:warning=windres not found; building adpi-setup without embedded Windows exe icon"
    );
}
