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

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::hash::FileHasher;
use crate::spec::{COMMIT_HEX_LEN, HASH_HEX_LEN};
use crate::text::{display_path, is_ascii_text, parse_hex_exact, sanitize};

/// Manifest file staged next to the controller executable.
///
/// The operator writes it with `Get-FileHash` at staging time; the window
/// re-hashes both files at use time and refuses on any mismatch.
pub const CONTROLLER_MANIFEST_FILE: &str = "hashes.json";

/// Cargo profile the live controller must be built with.
///
/// A debug controller carries debug assertions and a different code shape, so
/// the staged build record must name the release profile the runbook builds.
pub const CONTROLLER_PROFILE: &str = "release";

/// Cargo feature that gates the live parse path.
///
/// `--features live-mode` plus debug assertions is the single supported live
/// build; a manifest without the feature describes a packaging-only binary.
pub const CONTROLLER_LIVE_FEATURE: &str = "live-mode";

/// Cargo target the live controller must be built for.
///
/// The window and its lifecycle contract are verified on the GNU target; an
/// MSVC build speaks a different runtime and is not the reviewed artifact.
pub const CONTROLLER_TARGET: &str = "x86_64-pc-windows-gnu";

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

/// Strictly parsed staging manifest.
///
/// The document is fixed by the runbook: the attested digests and commit plus
/// the human-readable build record. Unknown keys are rejected, so a manifest
/// cannot smuggle a second interpretation of the build; the required keys are
/// checked for presence and type before any digest is compared.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedManifest {
    /// SHA-256 of the controller executable.
    sha256: String,
    /// Reviewed commit the controller was built from.
    commit: String,
    /// SHA-256 of the staged `adpi-cli.exe`.
    cli_sha256: String,
    /// SHA-256 of the staged `adpi-service.exe`.
    binary_sha256: String,
    /// Staged artifact name.
    #[serde(default)]
    artifact: Option<String>,
    /// Branch the controller was built from.
    #[serde(default)]
    branch: Option<String>,
    /// Exact build command.
    #[serde(default)]
    command: Option<String>,
    /// Cargo profile; must be [`CONTROLLER_PROFILE`].
    profile: String,
    /// Cargo features; must contain [`CONTROLLER_LIVE_FEATURE`].
    features: Vec<String>,
    /// Target triple; must be [`CONTROLLER_TARGET`].
    target: String,
    /// `rustc --version` output.
    #[serde(default)]
    rustc: Option<String>,
    /// `CARGO_TARGET_DIR` at build time.
    #[serde(default)]
    target_dir: Option<String>,
    /// Build timestamp in UTC.
    #[serde(default)]
    built_at_utc: Option<String>,
}

impl StagedManifest {
    /// Validates the descriptive build-record fields.
    ///
    /// None of them gates a decision, but each must be printable ASCII so the
    /// manifest stays the operator-readable record the runbook describes.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message naming a field that is not ASCII text.
    fn check_descriptive_fields(&self) -> Result<(), String> {
        for (label, value) in [
            ("artifact", &self.artifact),
            ("branch", &self.branch),
            ("command", &self.command),
            ("rustc", &self.rustc),
            ("target_dir", &self.target_dir),
            ("built_at_utc", &self.built_at_utc),
        ] {
            if let Some(text) = value {
                if !is_ascii_text(text) {
                    return Err(format!(
                        "the controller manifest field '{label}' is not ASCII text"
                    ));
                }
            }
        }
        for (label, text) in [
            ("profile", self.profile.as_str()),
            ("target", self.target.as_str()),
        ] {
            if !is_ascii_text(text) {
                return Err(format!(
                    "the controller manifest field '{label}' is not ASCII text"
                ));
            }
        }
        if self.features.iter().any(|feature| !is_ascii_text(feature)) {
            return Err("the controller manifest field 'features' is not ASCII text".to_owned());
        }
        Ok(())
    }

    /// Enforces the single supported live build record.
    ///
    /// A matching `sha256` alone only proves which bytes run, not what they
    /// were built from: a debug or wrong-target binary with a matching
    /// manifest would otherwise pass. The three gating fields are required by
    /// the strict parse ([`StagedManifest`]) and checked here, so a staging
    /// manifest cannot describe anything but the reviewed release + live-mode
    /// + GNU build.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message naming the build-record field that does not
    /// match the supported live build.
    fn check_build_identity(&self) -> Result<(), String> {
        if self.profile != CONTROLLER_PROFILE {
            return Err(format!(
                "the controller manifest profile '{}' is not a '{CONTROLLER_PROFILE}' build; refusing to run a non-release controller",
                sanitize(&self.profile)
            ));
        }
        if !self
            .features
            .iter()
            .any(|feature| feature == CONTROLLER_LIVE_FEATURE)
        {
            return Err(format!(
                "the controller manifest features [{}] do not include '{CONTROLLER_LIVE_FEATURE}'; the staged controller must be the live-window build",
                self.features
                    .iter()
                    .map(|feature| sanitize(feature))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.target != CONTROLLER_TARGET {
            return Err(format!(
                "the controller manifest target '{}' is not '{CONTROLLER_TARGET}'; refusing to run a controller built for another target",
                sanitize(&self.target)
            ));
        }
        Ok(())
    }
}

/// Rejects a manifest object that repeats a top-level key.
///
/// A derived struct silently keeps the last value of a repeated key, so a
/// second `sha256` or `commit` could shadow the attested one. Strict parsing
/// rejects the document instead of choosing an interpretation.
struct UniqueManifestKeys;

impl<'de> Deserialize<'de> for UniqueManifestKeys {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeysVisitor;

        impl<'de> Visitor<'de> for KeysVisitor {
            type Value = UniqueManifestKeys;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with unique keys")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen: BTreeSet<String> = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate key '{key}'")));
                    }
                    map.next_value::<IgnoredAny>()?;
                }
                Ok(UniqueManifestKeys)
            }
        }

        deserializer.deserialize_map(KeysVisitor)
    }
}

/// Hashes the controller executable and verifies its staging manifest.
///
/// The manifest must carry the executable SHA-256, the run commit and the
/// staged package hashes (`cli_sha256` for `adpi-cli.exe`, `binary_sha256`
/// for `adpi-service.exe`); the caller compares all three with the attested
/// flags before any side effect. The manifest digest covers the whole file,
/// so binding `manifest_sha256` into evidence binds the package hashes too.
/// Parsing is strict: the document must be one JSON object from the fixed
/// field set with no repeated keys, and every digest and commit is compared
/// only after that parse succeeded. The build record is gated too: a
/// matching digest for a debug, packaging-only (no `live-mode`) or
/// wrong-target binary is refused, so the manifest cannot attest a different
/// build than the one the runbook supports.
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
    // Strict parsing comes first: the document must be one JSON object with
    // unique keys from the fixed field set. Only a manifest that parsed
    // cleanly is compared with the running executable, so a malformed or
    // ambiguous document can never be read as an attestation.
    serde_json::from_str::<UniqueManifestKeys>(&manifest_text).map_err(|error| {
        sanitize(&format!(
            "the controller manifest is not a strict JSON object: {error}"
        ))
    })?;
    let manifest: StagedManifest = serde_json::from_str(&manifest_text).map_err(|error| {
        sanitize(&format!(
            "the controller manifest is not a valid staged manifest: {error}"
        ))
    })?;
    manifest
        .check_descriptive_fields()
        .map_err(|message| sanitize(&message))?;
    manifest
        .check_build_identity()
        .map_err(|message| sanitize(&message))?;
    if !manifest.sha256.eq_ignore_ascii_case(&sha256) {
        return Err(
            "the running controller does not match the staging manifest; refusing to run"
                .to_owned(),
        );
    }
    let manifest_commit = parse_hex_exact(
        &manifest.commit,
        COMMIT_HEX_LEN / 2,
        "controller manifest commit",
    )
    .map_err(|message| {
        sanitize(&format!(
            "controller manifest commit is not 40 hex: {message}"
        ))
    })?;
    let manifest_cli = parse_hex_exact(
        &manifest.cli_sha256,
        HASH_HEX_LEN / 2,
        "controller manifest cli_sha256",
    )
    .map_err(|message| {
        sanitize(&format!(
            "controller manifest cli_sha256 is not SHA-256 hex: {message}"
        ))
    })?;
    let manifest_binary = parse_hex_exact(
        &manifest.binary_sha256,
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
        write_package_manifest(dir, sha256, commit)
    }

    /// A staging manifest carrying the supported release + live-mode + GNU
    /// build record, as the runbook writes it.
    fn build_record(sha256: &str, commit: &str) -> serde_json::Value {
        serde_json::json!({
            "artifact": "adpi-window.exe",
            "sha256": sha256,
            "commit": commit,
            "cli_sha256": "cc".repeat(32),
            "binary_sha256": "dd".repeat(32),
            "profile": super::CONTROLLER_PROFILE,
            "features": [super::CONTROLLER_LIVE_FEATURE],
            "target": super::CONTROLLER_TARGET,
        })
    }

    fn write_manifest_value(dir: &Path, manifest: serde_json::Value) -> PathBuf {
        let path = dir.join(super::CONTROLLER_MANIFEST_FILE);
        std::fs::write(&path, manifest.to_string()).expect("manifest");
        path
    }

    fn write_package_manifest(dir: &Path, sha256: &str, commit: &str) -> PathBuf {
        write_manifest_value(dir, build_record(sha256, commit))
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
        // An incomplete document fails strict parsing before any digest is
        // compared, so a partial manifest is never read as an attestation.
        std::fs::write(&manifest, r#"{"sha256": "zz"}"#).expect("manifest");
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("incomplete");
        assert!(error.contains("not a valid staged manifest"), "{error}");
        // A complete document with a wrong executable digest still fails.
        let sha256 = hasher.sha256_file(&exe).expect("hash");
        let manifest = write_package_manifest(
            &dir,
            &"aa".repeat(32),
            "0123456789abcdef0123456789abcdef01234567",
        );
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("bad hash");
        assert!(
            error.contains("does not match the staging manifest"),
            "{error}"
        );
        // A non-hex commit in an otherwise complete document is rejected too.
        let manifest = write_package_manifest(&dir, &sha256, "not-a-commit");
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("bad commit");
        assert!(error.contains("40 hex"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_record_must_be_release_live_gnu() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let sha256 = hasher.sha256_file(&exe).expect("hash");
        let commit = "0123456789abcdef0123456789abcdef01234567";

        // The unmodified build record resolves; each mutation is refused
        // before any digest is compared.
        let manifest = write_manifest_value(&dir, build_record(&sha256, commit));
        read_controller_identity(&exe, &manifest, &hasher).expect("supported build record");

        let mut debug = build_record(&sha256, commit);
        debug["profile"] = serde_json::json!("debug");
        let manifest = write_manifest_value(&dir, debug);
        let error = read_controller_identity(&exe, &manifest, &hasher)
            .expect_err("a debug controller must be refused");
        assert!(error.contains("not a 'release' build"), "{error}");

        let mut wrong_target = build_record(&sha256, commit);
        wrong_target["target"] = serde_json::json!("x86_64-pc-windows-msvc");
        let manifest = write_manifest_value(&dir, wrong_target);
        let error = read_controller_identity(&exe, &manifest, &hasher)
            .expect_err("a wrong-target controller must be refused");
        assert!(error.contains("x86_64-pc-windows-gnu"), "{error}");

        let mut no_live = build_record(&sha256, commit);
        no_live["features"] = serde_json::json!(["other"]);
        let manifest = write_manifest_value(&dir, no_live);
        let error = read_controller_identity(&exe, &manifest, &hasher)
            .expect_err("a packaging-only controller must be refused");
        assert!(error.contains("live-mode"), "{error}");

        // The gating fields are required, not optional: a manifest that omits
        // one fails strict parsing instead of skipping the check.
        for field in ["profile", "features", "target"] {
            let mut missing = build_record(&sha256, commit);
            missing.as_object_mut().expect("object").remove(field);
            let manifest = write_manifest_value(&dir, missing);
            let error = read_controller_identity(&exe, &manifest, &hasher)
                .expect_err("a manifest without the build record must fail");
            assert!(
                error.contains("not a valid staged manifest"),
                "{field}: {error}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_manifest_keys_are_rejected() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let sha256 = hasher.sha256_file(&exe).expect("hash");
        let commit = "0123456789abcdef0123456789abcdef01234567";
        // The second commit shadows the first in a non-strict parse; strict
        // parsing refuses the document instead of choosing one.
        let manifest = dir.join(super::CONTROLLER_MANIFEST_FILE);
        std::fs::write(
            &manifest,
            format!(
                r#"{{"sha256":"{sha256}","commit":"{commit}","commit":"{commit}","cli_sha256":"{cc}","binary_sha256":"{dd}"}}"#,
                cc = "cc".repeat(32),
                dd = "dd".repeat(32),
            ),
        )
        .expect("manifest");
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("duplicate key");
        assert!(error.contains("duplicate key"), "{error}");
        assert!(error.contains("not a strict JSON object"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_manifest_fields_are_rejected() {
        let dir = tree();
        let exe = dir.join("adpi-window.exe");
        std::fs::write(&exe, b"fake controller").expect("exe");
        let hasher = ScriptHasher;
        let sha256 = hasher.sha256_file(&exe).expect("hash");
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let manifest = dir.join(super::CONTROLLER_MANIFEST_FILE);
        std::fs::write(
            &manifest,
            serde_json::json!({
                "artifact": "adpi-window.exe",
                "sha256": sha256,
                "commit": commit,
                "cli_sha256": "cc".repeat(32),
                "binary_sha256": "dd".repeat(32),
                "unexpected": "field",
            })
            .to_string(),
        )
        .expect("manifest");
        let error = read_controller_identity(&exe, &manifest, &hasher).expect_err("unknown field");
        assert!(error.contains("unknown field"), "{error}");
        assert!(error.contains("not a valid staged manifest"), "{error}");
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
