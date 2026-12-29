//! Build script: embeds `docs/assets/logo.ico` as the Windows PE icon resource for `adpi-gui.exe`.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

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
            "cargo:warning=missing icon asset ({}); building adpi-gui without Windows exe icon",
            ico_path.display()
        );
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    let out_ico = out_dir.join("logo.ico");
    let rc_path = out_dir.join("adpi_gui_icon.rc");
    let obj_path = out_dir.join("adpi_gui_icon.res.o");

    fs::copy(&ico_path, &out_ico).expect("copy logo.ico into OUT_DIR");
    fs::write(&rc_path, "1 ICON \"logo.ico\"\n").expect("write adpi_gui_icon.rc");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let candidates: &[&str] = if target_arch == "x86_64" {
        &["windres", "x86_64-w64-mingw32-windres"]
    } else {
        &["windres"]
    };

    if let Err(err) = fs::remove_file(&obj_path) {
        if err.kind() != ErrorKind::NotFound {
            panic!("failed to remove stale {}: {err}", obj_path.display());
        }
    }

    for &tool in candidates {
        let mut cmd = Command::new(tool);
        cmd.current_dir(&out_dir).args([
            "--use-temp-file",
            "-i",
            "adpi_gui_icon.rc",
            "-o",
            "adpi_gui_icon.res.o",
            "-O",
            "coff",
        ]);
        if target_arch == "x86_64" {
            cmd.args(["-F", "pe-x86-64"]);
        }

        match cmd.output() {
            Ok(output) if output.status.success() && obj_path.is_file() => {
                println!("cargo:rustc-link-arg-bin=adpi-gui={}", obj_path.display());
                return;
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                println!("cargo:warning={tool} failed for adpi_gui_icon.rc: {stderr}");
                panic!("{tool} exited with status {}", output.status);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                panic!("failed to invoke {tool}: {err}");
            }
        }
    }

    println!(
        "cargo:warning=windres not found; building adpi-gui without embedded Windows exe icon"
    );
}
