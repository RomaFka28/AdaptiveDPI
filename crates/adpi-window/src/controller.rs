//! Controller identity bound into window evidence.
//!
//! The live window is driven by a staged `adpi-window.exe` next to a
//! `hashes.json` manifest written at staging time (SHA-256 plus the build
//! record: commit, command, profile, features, target, rustc, target dir,
//! UTC time). The manifest alone is a claim: this module hashes the running
//! executable, requires the manifest digest to name that same file, and
//! requires the manifest commit to equal the attested (reviewed) commit.
//! The resulting identity travels in every evidence document and its
//! binding, so a pass artifact always names the controller that produced it.

use std::path::{Path, PathBuf};

use crate::hash::FileHasher;
use crate::spec::{COMMIT_HEX_LEN, HASH_HEX_LEN};
use crate::text::{display_path, is_ascii_text, parse_hex_exact, sanitize};

/// Manifest file staged next to the controller executable.
///
/// The operator writes it with `Get-FileHash` at staging time; the window
/// re-hashes both files at use time and refuses on any mismatch.
pub const CONTROLLER_MANIFEST_FILE: &str = "hashes.json";

/// Provenance of the controller executable that ran the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerIdentity {
    /// Absolute path of the running controller executable.
    pub path: String,
    /// SHA-256 of the running controller executable.
    pub sha256: String,
    /// SHA-256 of the staging manifest bytes.
    pub manifest_sha256: String,
    /// Commit recorded in the staging manifest; must equal the run commit.
    pub manifest_commit: String,
    /// SHA-256 of `adpi-cli.exe` recorded in the staging manifest;
    /// must equal `--cli-sha256` before install.
    pub manifest_cli_sha256: String,
    /// SHA-256 of `adpi-service.exe` recorded in the staging manifest;
    /// must equal `--binary-sha256` before install.
    pub manifest_binary_sha256: String,
}

/// Source of the controller identity for one run.
///
/// Production hashes the current executable and reads the manifest staged
/// next to it; tests inject a scripted identity.
pub trait ControllerSource {
    /// Resolves and verifies the controller identity.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the executable or manifest cannot be
    /// read, a hash mismatches, or the manifest is malformed.
    fn identity(&self) -> Result<ControllerIdentity, String>;
}

/// Production controller source: the current executable plus its manifest.
#[derive(Clone, Copy)]
pub struct ProductionController<'a> {
    /// File hashing for the executable and manifest bytes.
    pub hasher: &'a dyn FileHasher,
}

impl ControllerSource for ProductionController<'_> {
    fn identity(&self) -> Result<ControllerIdentity, String> {
        let exe = std::env::current_exe().map_err(|error| {
            sanitize(&format!("cannot locate the controller executable: {error}"))
        })?;
        let manifest = exe.parent().ok_or_else(|| {
            "the controller executable has no parent directory; its manifest cannot be located"
                .to_owned()
        })?;
        read_controller_identity(&exe, &manifest.join(CONTROLLER_MANIFEST_FILE), self.hasher)
    }
}

/// Hashes the controller executable and verifies its staging manifest.
///
/// The manifest must carry the executable SHA-256, the run commit and the
/// staged package hashes (`cli_sha256` for `adpi-cli.exe`, `binary_sha256`
/// for `adpi-service.exe`); the caller compares all three with the attested
/// flags before any side effect. The manifest digest covers the whole file,
/// so binding `manifest_sha256` into evidence binds the package hashes too.
///
/// # Errors
///
/// Returns an ASCII message when a file cannot be read or hashed, the
/// executable hash differs from the manifest, or the manifest is malformed.
pub fn read_controller_identity(
    exe: &Path,
    manifest: &Path,
    hasher: &dyn FileHasher,
) -> Result<ControllerIdentity, String> {
    let sha256 = hasher.sha256_file(exe).map_err(|message| {
        sanitize(&format!("cannot hash the controller executable: {message}"))
    })?;
    parse_hex_exact(&sha256, HASH_HEX_LEN / 2, "controller SHA-256")
        .map_err(|message| sanitize(&format!("controller hash is not SHA-256 hex: {message}")))?;
    let manifest_bytes = std::fs::read(manifest).map_err(|error| {
        sanitize(&format!(
            "cannot read the controller manifest '{}': {error}",
            display_path(manifest)
        ))
    })?;
    if !manifest_bytes.is_ascii() {
        return Err(format!(
            "the controller manifest '{}' is not ASCII",
            display_path(manifest)
        ));
    }
    let manifest_sha256 = hasher
        .sha256_file(manifest)
        .map_err(|message| sanitize(&format!("cannot hash the controller manifest: {message}")))?;
    parse_hex_exact(
        &manifest_sha256,
        HASH_HEX_LEN / 2,
        "controller manifest SHA-256",
    )
    .map_err(|message| {
        sanitize(&format!(
            "controller manifest hash is not SHA-256 hex: {message}"
        ))
    })?;
    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| "the controller manifest is not valid UTF-8".to_owned())?;
    let value: serde_json::Value = serde_json::from_str(&manifest_text)
        .map_err(|error| sanitize(&format!("the controller manifest is not JSON: {error}")))?;
    let manifest_hash = value
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "the controller manifest has no usable 'sha256' field".to_owned())?;
    if !manifest_hash.eq_ignore_ascii_case(&sha256) {
        return Err(
            "the running controller does not match the staging manifest; refusing to run"
                .to_owned(),
        );
    }
    let manifest_commit = value
        .get("commit")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "the controller manifest has no usable 'commit' field".to_owned())?;
    let manifest_commit = parse_hex_exact(
        manifest_commit,
        COMMIT_HEX_LEN / 2,
        "controller manifest commit",
    )
    .map_err(|message| {
        sanitize(&format!(
            "controller manifest commit is not 40 hex: {message}"
        ))
    })?;
    let manifest_cli = value
        .get("cli_sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "the controller manifest has no usable 'cli_sha256' field".to_owned())?;
    let manifest_cli = parse_hex_exact(
        manifest_cli,
        HASH_HEX_LEN / 2,
        "controller manifest cli_sha256",
    )
    .map_err(|message| {
        sanitize(&format!(
            "controller manifest cli_sha256 is not SHA-256 hex: {message}"
        ))
    })?;
    let manifest_binary = value
        .get("binary_sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "the controller manifest has no usable 'binary_sha256' field".to_owned())?;
    let manifest_binary = parse_hex_exact(
        manifest_binary,
        HASH_HEX_LEN / 2,
        "controller manifest binary_sha256",
    )
    .map_err(|message| {
        sanitize(&format!(
            "controller manifest binary_sha256 is not SHA-256 hex: {message}"
        ))
    })?;
    let path = display_path(exe);
    if !is_ascii_text(&path) || path.is_empty() {
        return Err("the controller executable path is not ASCII text".to_owned());
    }
    Ok(ControllerIdentity {
        path,
        sha256: sha256.to_ascii_lowercase(),
        manifest_sha256: manifest_sha256.to_ascii_lowercase(),
        manifest_commit,
        manifest_cli_sha256: manifest_cli,
        manifest_binary_sha256: manifest_binary,
    })
}

/// Canonical install-root SYS a window-created WinDivert service must name.
///
/// The installer copies `WinDivert64.sys` into the product install root;
/// only a service whose registered image path equals this file may be
/// deleted by the verified restore.
///
/// # Errors
///
/// Returns an ASCII message when the product base cannot be located.
pub fn window_install_sys() -> Result<PathBuf, String> {
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .ok_or_else(|| {
            "ProgramFiles is not set; the window install root cannot be located".to_owned()
        })?;
    Ok(program_files
        .join(adpi_win::installer::PRODUCT_NAME)
        .join(adpi_win::installer_windows::WINDIVERT_SYS_FILE))
}

#[cfg(test)]
mod tests {
    use super::{read_controller_identity, window_install_sys};
    use crate::hash::FileHasher;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct ScriptHasher;

    impl FileHasher for ScriptHasher {
        fn sha256_file(&self, path: &Path) -> Result<String, String> {
            let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
            // Deterministic stand-in: the manifest test pins the digest by
            // content, so the hasher maps bytes to a repeatable hex digest.
            let mut digest = [0u8; 32];
            for (index, byte) in bytes.iter().enumerate() {
                digest[index % 32] ^= byte.wrapping_add(index as u8);
            }
            Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
        }
    }

    fn tree() -> std::path::PathBuf {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "adpi-window-ctrl-{pid}-{unique}",
            pid = std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("controller tree");
        dir
    }

    fn write_manifest(dir: &Path, sha256: &str, commit: &str) -> PathBuf {
        write_package_manifest(dir, sha256, commit, &"cc".repeat(32), &"dd".repeat(32))
    }

    fn write_package_manifest(
        dir: &Path,
        sha256: &str,
        commit: &str,
        cli_sha256: &str,
        binary_sha256: &str,
    ) -> PathBuf {
        let manifest = dir.join(super::CONTROLLER_MANIFEST_FILE);
        std::fs::write(
            &manifest,
            serde_json::json!({
                "artifact": "adpi-window.exe",
                "sha256": sha256,
                "commit": commit,
                "cli_sha256": cli_sha256,
                "binary_sha256": binary_sha256,
            })
            .to_string(),
        )
        .expect("manifest");
        manifest
    }

    #[test]
    fn matching_manifest_resolves_the_identity() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let sha256 = hasher.sha256_file(&exe).expect("hash");
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let manifest = write_manifest(&dir, &sha256, commit);
        let identity = read_controller_identity(&exe, &manifest, &hasher).expect("identity");
        assert_eq!(identity.sha256, sha256);
        assert_eq!(identity.manifest_commit, commit);
        assert_eq!(identity.manifest_cli_sha256, "cc".repeat(32));
        assert_eq!(identity.manifest_binary_sha256, "dd".repeat(32));
        assert_eq!(
            identity.manifest_sha256,
            hasher.sha256_file(&manifest).expect("manifest hash")
        );
        assert!(identity.path.ends_with("adpi-window.exe"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn swapped_controller_fails_closed() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let manifest = write_manifest(
            &dir,
            &"aa".repeat(32),
            "0123456789abcdef0123456789abcdef01234567",
        );
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("swapped");
        assert!(
            error.contains("does not match the staging manifest"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_package_hashes_are_rejected() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let sha256 = hasher.sha256_file(&exe).expect("hash");
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let manifest = dir.join(super::CONTROLLER_MANIFEST_FILE);
        std::fs::write(
            &manifest,
            serde_json::json!({"artifact": "adpi-window.exe", "sha256": sha256, "commit": commit})
                .to_string(),
        )
        .expect("manifest");
        let error =
            read_controller_identity(&exe, &manifest, &hasher).expect_err("no package hashes");
        assert!(error.contains("cli_sha256"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_manifest_or_commit_is_rejected() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let error =
            read_controller_identity(&exe, &dir.join("hashes.json"), &hasher).expect_err("missing");
        assert!(
            error.contains("cannot read the controller manifest"),
            "{error}"
        );
        let manifest = dir.join("hashes.json");
        std::fs::write(&manifest, r#"{"sha256": "zz"}"#).expect("manifest");
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("bad hash");
        assert!(
            error.contains("does not match the staging manifest"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn window_install_sys_is_the_product_sys() {
        let sys = window_install_sys().expect("install sys");
        assert_eq!(
            sys.file_name().and_then(|name| name.to_str()),
            Some(adpi_win::installer_windows::WINDIVERT_SYS_FILE)
        );
        assert!(sys
            .parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(adpi_win::installer::PRODUCT_NAME)));
    }
}
