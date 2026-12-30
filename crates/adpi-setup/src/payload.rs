//! Embedded payload extraction and verification.

use std::collections::HashMap;
use std::fmt;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_win::installer_windows::{
    create_secured_directory, validate_ancestor_path, INSTALL_ROOT_SDDL,
};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

static EMBEDDED_PAYLOAD: &[u8] = include_bytes!(env!("ADPI_PAYLOAD_PATH"));

/// Bytes of the payload zip embedded at build time by the build script.
pub fn embedded_payload() -> &'static [u8] {
    EMBEDDED_PAYLOAD
}

/// Errors reported to the user in plain Russian messages.
#[derive(Debug)]
pub enum SetupError {
    /// Built without ADPI_PAYLOAD_ZIP: the embedded archive is empty.
    Placeholder,
    /// An archive entry would escape the extraction directory.
    UnsafeEntry(String),
    /// A file content does not match SHA256SUMS.txt (or is not listed there).
    ChecksumMismatch(String),
    /// The archive has no SHA256SUMS.txt.
    MissingSums,
    /// The embedded bytes are not a readable zip archive.
    Zip(String),
    /// A filesystem operation failed.
    Io(std::io::Error),
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetupError::Placeholder => write!(
                f,
                "В сборке установщика нет встроенного payload. Соберите с ADPI_PAYLOAD_ZIP."
            ),
            SetupError::UnsafeEntry(name) => {
                write!(f, "Небезопасная запись в архиве payload: {name}")
            }
            SetupError::ChecksumMismatch(name) => {
                write!(f, "Несовпадение контрольной суммы файла: {name}")
            }
            SetupError::MissingSums => {
                write!(f, "В payload отсутствует файл SHA256SUMS.txt.")
            }
            SetupError::Zip(message) => {
                write!(f, "Ошибка чтения архива payload: {message}")
            }
            SetupError::Io(error) => write!(f, "Ошибка ввода-вывода: {error}"),
        }
    }
}

impl std::error::Error for SetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SetupError::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SetupError {
    fn from(error: std::io::Error) -> Self {
        SetupError::Io(error)
    }
}

impl From<zip::result::ZipError> for SetupError {
    fn from(error: zip::result::ZipError) -> Self {
        SetupError::Zip(error.to_string())
    }
}

/// Extracted payload in a temporary directory, removed on drop.
#[derive(Debug)]
pub struct TempPayload {
    dir: PathBuf,
}

impl TempPayload {
    fn new() -> Result<Self, SetupError> {
        let base = std::env::temp_dir();
        let dir = create_unique_dir(&base, "AdaptiveDPI-Setup", false)?;
        Ok(TempPayload { dir })
    }

    fn new_secured_in(base: &Path) -> Result<Self, SetupError> {
        let dir = create_protected_staging_subdir(base, ".adpi-setup-payload")?;
        Ok(TempPayload { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Creates a unique ACL-protected directory (SYSTEM/Administrators only, no
/// reparse-points along ancestors) under `base`.
pub(crate) fn create_protected_staging_subdir(
    base: &Path,
    prefix: &str,
) -> Result<PathBuf, SetupError> {
    validate_ancestor_path(base)
        .map_err(|error| SetupError::Io(std::io::Error::other(error.to_string())))?;
    create_unique_dir(base, prefix, true)
}

fn create_unique_dir(base: &Path, prefix: &str, secured: bool) -> Result<PathBuf, SetupError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_error: Option<std::io::Error> = None;
    for _ in 0..10_000 {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{prefix}-{}-{counter}", std::process::id()));
        if secured {
            match std::fs::symlink_metadata(&dir) {
                Ok(_) => {
                    last_error = Some(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "staging directory already exists",
                    ));
                    continue;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(SetupError::Io(error)),
            }
            match create_secured_directory(&dir, INSTALL_ROOT_SDDL) {
                Ok(()) => return Ok(dir),
                Err(error) => {
                    return Err(SetupError::Io(std::io::Error::other(error.to_string())));
                }
            }
        } else {
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(dir),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(error);
                }
                Err(error) => return Err(SetupError::Io(error)),
            }
        }
    }
    Err(SetupError::Io(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "не удалось создать временный каталог payload",
        )
    })))
}

impl Drop for TempPayload {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Extracts the archive under a fresh `AdaptiveDPI-Setup-<pid>-<counter>`
/// directory in the system temp dir and verifies every extracted file
/// against SHA256SUMS.txt (lowercase hex, two spaces, flat file name).
/// Every extracted file except SHA256SUMS.txt itself must be listed.
/// An archive with no entries is the placeholder build.
pub fn extract_and_verify(archive: &[u8]) -> Result<TempPayload, SetupError> {
    if archive.is_empty() {
        return Err(SetupError::Placeholder);
    }
    let payload = TempPayload::new()?;
    extract_into(archive, payload.dir())?;
    verify_payload(payload.dir())?;
    Ok(payload)
}

/// Extracts and verifies the archive into a fresh ACL-protected staging
/// directory under `base` (never `%TEMP%`).
pub fn extract_and_verify_in(archive: &[u8], base: &Path) -> Result<TempPayload, SetupError> {
    if archive.is_empty() {
        return Err(SetupError::Placeholder);
    }
    let payload = TempPayload::new_secured_in(base)?;
    extract_into(archive, payload.dir())?;
    verify_payload(payload.dir())?;
    Ok(payload)
}

/// Maximum total number of bytes extracted from the embedded payload archive.
const MAX_PAYLOAD_EXTRACTED_BYTES: u64 = 128 * 1024 * 1024;

fn extract_into(archive_bytes: &[u8], dir: &Path) -> Result<(), SetupError> {
    extract_into_with_limit(archive_bytes, dir, MAX_PAYLOAD_EXTRACTED_BYTES)
}

fn extract_into_with_limit(
    archive_bytes: &[u8],
    dir: &Path,
    max_bytes: u64,
) -> Result<(), SetupError> {
    let mut archive = ZipArchive::new(Cursor::new(archive_bytes))?;
    if archive.is_empty() {
        return Err(SetupError::Placeholder);
    }
    let mut total_extracted: u64 = 0;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let raw_name = entry.name()?.into_owned();
        let enclosed = entry
            .enclosed_name()
            .ok_or(SetupError::UnsafeEntry(raw_name))?;
        let out_path = dir.join(&enclosed);
        if entry.is_dir() {
            std::fs::create_dir_all(&out_path)?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let remaining = max_bytes.saturating_sub(total_extracted);
        let mut limited = Read::take(&mut entry, remaining.saturating_add(1));
        let mut out_file = std::fs::File::create(&out_path)?;
        let copied = std::io::copy(&mut limited, &mut out_file)?;
        if copied > remaining {
            drop(out_file);
            let _ = std::fs::remove_file(&out_path);
            return Err(SetupError::Zip(format!(
                "превышен допустимый размер распакованных данных ({max_bytes} байт)"
            )));
        }
        total_extracted += copied;
    }
    Ok(())
}

fn verify_payload(dir: &Path) -> Result<(), SetupError> {
    let sums_path = dir.join("SHA256SUMS.txt");
    if !sums_path.is_file() {
        return Err(SetupError::MissingSums);
    }
    let sums_text = std::fs::read_to_string(&sums_path)?;
    let expected = parse_sums(&sums_text)?;
    if expected.is_empty() {
        // An empty sums file lists no files and would verify vacuously as
        // a zero-file payload; treat it like a missing sums file.
        return Err(SetupError::MissingSums);
    }
    for (name, expected_hash) in &expected {
        let path = dir.join(name);
        if !path.is_file() || hash_file(&path)? != *expected_hash {
            return Err(SetupError::ChecksumMismatch(name.clone()));
        }
    }
    for relative in relative_files(dir)? {
        if relative == "SHA256SUMS.txt" {
            continue;
        }
        if !expected.contains_key(&relative) {
            return Err(SetupError::ChecksumMismatch(relative));
        }
    }
    Ok(())
}

fn parse_sums(text: &str) -> Result<HashMap<String, String>, SetupError> {
    let mut expected: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| SetupError::ChecksumMismatch(line.to_owned()))?;
        if hash.len() != 64
            || !hash.chars().all(|ch| ch.is_ascii_hexdigit())
            || name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            return Err(SetupError::ChecksumMismatch(name.to_owned()));
        }
        if expected
            .insert(name.to_owned(), hash.to_ascii_lowercase())
            .is_some()
        {
            return Err(SetupError::ChecksumMismatch(name.to_owned()));
        }
    }
    Ok(expected)
}

fn hash_file(path: &Path) -> Result<String, SetupError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn relative_files(dir: &Path) -> Result<Vec<String>, SetupError> {
    fn walk(dir: &Path, current: &Path, out: &mut Vec<String>) -> Result<(), SetupError> {
        for entry in std::fs::read_dir(current)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                walk(dir, &path, out)?;
            } else if let Ok(relative) = path.strip_prefix(dir) {
                out.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, dir, &mut files)?;
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn digest_hex(data: &[u8]) -> String {
        Sha256::digest(data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in entries {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .expect("start_file");
            writer.write_all(content).expect("write entry");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    fn synthetic_payload_zip_with(content: &[u8], summed_content: &[u8]) -> Vec<u8> {
        let sums = format!("{}  adpi-cli.exe\n", digest_hex(summed_content));
        build_zip(&[
            ("adpi-cli.exe", content),
            ("SHA256SUMS.txt", sums.as_bytes()),
        ])
    }

    fn synthetic_payload_zip() -> Vec<u8> {
        let content = b"fake adpi-cli bytes";
        synthetic_payload_zip_with(content, content)
    }

    fn zip_with_entry(name: &str, content: &[u8]) -> Vec<u8> {
        build_zip(&[(name, content)])
    }

    fn empty_zip_bytes() -> Vec<u8> {
        build_zip(&[])
    }

    #[test]
    fn extract_happy_path_verifies_checksums() {
        let zip = synthetic_payload_zip();
        let payload = extract_and_verify(&zip).expect("valid payload extracts");
        assert!(payload.dir().join("adpi-cli.exe").is_file());
    }

    #[test]
    fn extract_refuses_zip_slip_entry() {
        let zip = zip_with_entry("../evil.txt", b"x");
        let error = extract_and_verify(&zip).expect_err("slip is refused");
        assert!(matches!(error, SetupError::UnsafeEntry(_)));
    }

    #[test]
    fn extract_refuses_checksum_mismatch() {
        let zip = synthetic_payload_zip_with(b"fake adpi-cli byteX", b"fake adpi-cli bytes");
        let error = extract_and_verify(&zip).expect_err("tamper is refused");
        assert!(matches!(error, SetupError::ChecksumMismatch(_)));
    }

    #[test]
    fn extract_refuses_placeholder_empty_archive() {
        let zip = empty_zip_bytes();
        let error = extract_and_verify(&zip).expect_err("placeholder is refused");
        assert!(matches!(error, SetupError::Placeholder));
    }

    #[test]
    fn extract_refuses_unlisted_file() {
        let content = b"fake adpi-cli bytes";
        let sums = format!("{}  adpi-cli.exe\n", digest_hex(content));
        let zip = build_zip(&[
            ("adpi-cli.exe", content),
            ("extra.txt", b"not listed"),
            ("SHA256SUMS.txt", sums.as_bytes()),
        ]);
        let error = extract_and_verify(&zip).expect_err("unlisted file is refused");
        assert!(matches!(error, SetupError::ChecksumMismatch(_)));
    }

    #[test]
    fn temp_payload_drop_removes_tree() {
        let zip = synthetic_payload_zip();
        let dir = {
            let payload = extract_and_verify(&zip).expect("valid payload extracts");
            payload.dir().to_path_buf()
        };
        assert!(!dir.exists());
    }

    #[test]
    fn extract_refuses_missing_sums() {
        let zip = zip_with_entry("adpi-cli.exe", b"fake");
        let error = extract_and_verify(&zip).expect_err("missing sums is refused");
        assert!(matches!(error, SetupError::MissingSums));
    }

    #[test]
    fn extract_refuses_malformed_sums_line() {
        let zip = build_zip(&[
            ("adpi-cli.exe", b"fake adpi-cli bytes"),
            ("SHA256SUMS.txt", b"not-a-hash  adpi-cli.exe\n"),
        ]);
        let error = extract_and_verify(&zip).expect_err("malformed sums is refused");
        assert!(matches!(error, SetupError::ChecksumMismatch(_)));
    }

    #[test]
    fn extract_refuses_duplicate_sums_entries() {
        let content = b"fake adpi-cli bytes";
        let line = format!("{}  adpi-cli.exe\n", digest_hex(content));
        let sums = format!("{line}{line}");
        let zip = build_zip(&[
            ("adpi-cli.exe", content),
            ("SHA256SUMS.txt", sums.as_bytes()),
        ]);
        let error = extract_and_verify(&zip).expect_err("duplicate sums is refused");
        assert!(matches!(error, SetupError::ChecksumMismatch(_)));
    }

    #[test]
    fn extract_refuses_empty_sums_file() {
        let zip = build_zip(&[
            ("adpi-cli.exe", b"fake adpi-cli bytes"),
            ("SHA256SUMS.txt", b""),
        ]);
        let error = extract_and_verify(&zip).expect_err("empty sums is refused");
        assert!(matches!(error, SetupError::MissingSums));
    }

    #[test]
    fn extract_and_verify_in_rejects_relative_base() {
        let zip = synthetic_payload_zip();
        let error = extract_and_verify_in(&zip, Path::new("relative-staging"))
            .expect_err("relative staging base must fail ancestor validation");
        assert!(matches!(error, SetupError::Io(_)));
    }

    #[test]
    fn hash_file_streams_across_multiple_buffers() {
        let dir = TempPayload::new().expect("temp dir");
        let empty_path = dir.dir().join("empty.bin");
        std::fs::write(&empty_path, b"").expect("empty file");
        assert_eq!(hash_file(&empty_path).expect("hash empty"), digest_hex(b""));

        let data: Vec<u8> = (0..(200 * 1024 + 137))
            .map(|index| (index % 251) as u8)
            .collect();
        let multi_path = dir.dir().join("multi.bin");
        std::fs::write(&multi_path, &data).expect("multi-chunk file");
        assert_eq!(
            hash_file(&multi_path).expect("hash multi"),
            digest_hex(&data)
        );
    }

    #[test]
    fn extract_into_with_limit_rejects_archive_exceeding_budget() {
        assert_eq!(MAX_PAYLOAD_EXTRACTED_BYTES, 128 * 1024 * 1024);

        let exact = build_zip(&[("a.bin", &[b'a'; 600]), ("b.bin", &[b'b'; 400])]);
        let ok_dir = TempPayload::new().expect("ok temp dir");
        extract_into_with_limit(&exact, ok_dir.dir(), 1000)
            .expect("archive exactly at limit extracts");
        assert_eq!(
            std::fs::read(ok_dir.dir().join("b.bin"))
                .expect("b.bin")
                .len(),
            400
        );

        let single_over = build_zip(&[("big.bin", &[b'x'; 1001])]);
        let single_dir = TempPayload::new().expect("single over temp dir");
        let err = extract_into_with_limit(&single_over, single_dir.dir(), 1000)
            .expect_err("single oversized entry must fail");
        assert!(matches!(err, SetupError::Zip(_)));
        assert!(!single_dir.dir().join("big.bin").exists());

        let multi_over = build_zip(&[("a.bin", &[b'a'; 600]), ("b.bin", &[b'b'; 401])]);
        let multi_dir = TempPayload::new().expect("multi over temp dir");
        let err = extract_into_with_limit(&multi_over, multi_dir.dir(), 1000)
            .expect_err("cumulative oversized entries must fail");
        assert!(matches!(err, SetupError::Zip(_)));
        assert!(!multi_dir.dir().join("b.bin").exists());
    }
}
