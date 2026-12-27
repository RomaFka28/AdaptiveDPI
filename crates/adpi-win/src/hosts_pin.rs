//! Opt-in pinning of hijacked host names in the system hosts file.
//!
//! Some access providers answer a small set of CDN names with their own
//! caching node. That node completes the TCP handshake but presents a
//! certificate for the provider instead of the site, so the client fails the
//! TLS check no matter how the packets are shaped: it already talks to the
//! wrong address. Packet rewriting cannot move an established connection, and
//! the resolver answer is the only place the hijack is visible.
//!
//! This module keeps one marked block in the hosts file with the address the
//! pinned DoH resolver reports. Only that block is ever touched: text before
//! and after it is copied byte for byte, a malformed block is refused instead
//! of swallowing the rest of the file, and an unreadable (non-UTF-8) file is
//! left alone. Every write goes through a temporary file in the same directory
//! plus an atomic replace, and the original file is backed up once.
//!
//! The pure [`rewrite`] function is testable on every platform; the Windows
//! wrapper adds the resolver-cache flush.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// First line of the managed block.
pub const BLOCK_BEGIN: &str = "# BEGIN AdaptiveDPI DNS pin";
/// Last line of the managed block.
pub const BLOCK_END: &str = "# END AdaptiveDPI DNS pin";
/// System hosts file on a default Windows installation.
pub const HOSTS_FILE: &str = r"C:\Windows\System32\drivers\etc\hosts";

/// Resolves the hosts file below `%SystemRoot%`.
///
/// A Windows installation on another drive, or a redirected system root, would
/// never see a block written to the default path. `HOSTS_FILE` stays as the
/// fallback when the variable is absent.
#[must_use]
pub fn system_hosts_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|root| {
            root.join("System32")
                .join("drivers")
                .join("etc")
                .join("hosts")
        })
        .unwrap_or_else(|| PathBuf::from(HOSTS_FILE))
}
/// Maximum number of pinned names in one block.
pub const MAX_PINS: usize = adpi_config::DNS_PIN_MAX_HOSTS;

/// Addresses written for one name.
///
/// A hosts block cannot express ordering or health, so a handful of addresses
/// gives the client real fallbacks without turning the resolver into a long
/// list of dead edges.
pub const MAX_ADDRESSES_PER_HOST: usize = 4;

/// First backup of the file as it was before the block was added.
const BACKUP_NAME: &str = "hosts.adpi-backup";
/// Sequence counter for unique temporary file names.
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
/// Longest accepted host name.
const MAX_HOST_LEN: usize = 253;
/// Longest accepted single label.
const MAX_LABEL_LEN: usize = 63;

/// One host name pinned to one address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPin {
    /// Normalized lower-case host name.
    pub host: String,
    /// Address the host is pinned to.
    pub address: Ipv4Addr,
}

impl HostPin {
    /// Creates a pin, validating and normalizing the host name.
    ///
    /// # Errors
    ///
    /// Returns [`HostsPinError::InvalidHost`] for a name that is not a plain
    /// ASCII DNS name: empty labels, a wildcard, a trailing dot removed, more
    /// than 253 characters or a label longer than 63 characters.
    pub fn new(host: &str, address: Ipv4Addr) -> Result<Self, HostsPinError> {
        Ok(Self {
            host: normalize_host(host)?,
            address,
        })
    }
}

/// Failure of a hosts-file operation.
#[derive(Debug)]
pub enum HostsPinError {
    /// The host name is not a plain ASCII DNS name.
    InvalidHost(String),
    /// More than [`MAX_PINS`] names were supplied.
    TooManyPins(usize),
    /// More than [`MAX_ADDRESSES_PER_HOST`] addresses were supplied for one
    /// name.
    TooManyAddresses(String),
    /// The block start marker is present without its end marker.
    MalformedBlock,
    /// The hosts file is not valid UTF-8 and was left untouched.
    NotUtf8,
    /// The proposed rewrite failed the independent safety guard.
    UnsafeRewrite,
    /// Reading, writing, backing up or replacing the file failed.
    Io(io::Error),
}

impl fmt::Display for HostsPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost(host) => write!(f, "host {host:?} is not a plain ASCII DNS name"),
            Self::TooManyPins(count) => {
                write!(f, "{count} host names exceed the limit of {MAX_PINS}")
            }
            Self::TooManyAddresses(host) => write!(
                f,
                "host {host:?} exceeds the limit of {MAX_ADDRESSES_PER_HOST} addresses"
            ),
            Self::MalformedBlock => f.write_str(
                "the hosts file has nested or unterminated managed block markers; it was left untouched",
            ),
            Self::NotUtf8 => {
                f.write_str("the hosts file is not valid UTF-8; it was left untouched")
            }
            Self::UnsafeRewrite => f.write_str(
                "hosts rewrite failed the safety guard; refusing to modify unrelated entries",
            ),
            Self::Io(error) => write!(f, "hosts file operation failed: {error}"),
        }
    }
}

impl std::error::Error for HostsPinError {}

impl From<io::Error> for HostsPinError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Renders the managed block for the given pins.
#[must_use]
pub fn render_block(pins: &[HostPin], newline: &str) -> String {
    let mut block = String::with_capacity(64 + pins.len() * 48);
    block.push_str(BLOCK_BEGIN);
    block.push_str(newline);
    for pin in pins {
        block.push_str(&pin.address.to_string());
        block.push(' ');
        block.push_str(&pin.host);
        block.push_str(newline);
    }
    block.push_str(BLOCK_END);
    block.push_str(newline);
    block
}

/// Returns the hosts file text with the managed block replaced by `pins`.
///
/// An empty `pins` slice removes the block. Text outside the block is kept
/// exactly as it was, including its line endings. A file that ends without a
/// newline gets one before the block.
///
/// # Errors
///
/// Returns [`HostsPinError::InvalidHost`], [`HostsPinError::TooManyPins`] or
/// [`HostsPinError::TooManyAddresses`] for invalid input, and
/// [`HostsPinError::MalformedBlock`] when a block is nested or has no matching end
/// marker. Identical `(host, address)` pairs are counted once.
pub fn rewrite(original: &str, pins: &[HostPin]) -> Result<String, HostsPinError> {
    // The same pair can arrive twice when a caller merges answers; collapse it
    // before validation and writing so a re-apply stays byte-identical and a
    // duplicate cannot be mistaken for a fifth address.
    let mut seen = std::collections::BTreeSet::new();
    let unique: Vec<HostPin> = pins
        .iter()
        .filter(|pin| seen.insert((pin.host.clone(), pin.address)))
        .cloned()
        .collect();
    validate_pins(&unique)?;
    let newline = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut body = strip_block(original)?;
    if unique.is_empty() {
        return Ok(body);
    }
    if !body.is_empty() && !body.ends_with('\n') {
        body.push_str(newline);
    }
    body.push_str(&render_block(&unique, newline));
    Ok(body)
}

/// Applies `pins` to the system hosts file.
///
/// # Errors
///
/// Returns [`HostsPinError`] when the file cannot be read, the existing block is
/// malformed, the text is not UTF-8 or the atomic replace fails. A missing file
/// is treated as empty.
pub fn apply(pins: &[HostPin]) -> Result<bool, HostsPinError> {
    apply_at(&system_hosts_path(), pins)
}

/// Removes the managed block from the system hosts file.
///
/// # Errors
///
/// Same as [`apply`]. A file without the block is not rewritten.
pub fn clear() -> Result<bool, HostsPinError> {
    apply(&[])
}

/// Independent guard verifying that a hosts rewrite only touches our managed
/// block and `managed_hosts`, while preserving loopback entries outside the
/// block.
#[must_use]
pub fn is_safe_hosts_rewrite(
    original: &str,
    updated: &str,
    managed_hosts: &BTreeSet<String>,
) -> bool {
    let managed: BTreeSet<String> = managed_hosts
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let Ok((orig_outside, _orig_inside)) = parse_hosts_entries(original) else {
        return false;
    };
    let Ok((upd_outside, upd_inside)) = parse_hosts_entries(updated) else {
        return false;
    };

    // 1. Every non-comment 127.0.0.1 / ::1 entry outside our block must survive.
    for ((ip, host), &orig_count) in &orig_outside {
        if ip == "127.0.0.1" || ip == "::1" {
            let upd_count = upd_outside
                .get(&(ip.clone(), host.clone()))
                .copied()
                .unwrap_or(0);
            if upd_count < orig_count {
                return false;
            }
        }
    }

    // 2. Any removed non-comment entry outside our block must target managed_hosts.
    for ((ip, host), &orig_count) in &orig_outside {
        let upd_count = upd_outside
            .get(&(ip.clone(), host.clone()))
            .copied()
            .unwrap_or(0);
        if upd_count < orig_count && !managed.contains(host) {
            return false;
        }
    }

    // 3. No non-comment entry may be added outside our managed block.
    for ((ip, host), &upd_count) in &upd_outside {
        let orig_count = orig_outside
            .get(&(ip.clone(), host.clone()))
            .copied()
            .unwrap_or(0);
        if upd_count > orig_count {
            return false;
        }
    }

    // 4. Every non-comment entry inside our managed block must target managed_hosts.
    for (_ip, host) in upd_inside.keys() {
        if !managed.contains(host) {
            return false;
        }
    }

    true
}

type HostsEntryCounts = BTreeMap<(String, String), usize>;

fn parse_hosts_entries(text: &str) -> Result<(HostsEntryCounts, HostsEntryCounts), HostsPinError> {
    let mut outside = HostsEntryCounts::new();
    let mut inside = HostsEntryCounts::new();
    let mut in_block = false;
    for line in text.lines() {
        let content = line.trim_start_matches('\u{feff}').trim();
        if content == BLOCK_BEGIN {
            if in_block {
                return Err(HostsPinError::MalformedBlock);
            }
            in_block = true;
            continue;
        }
        if content == BLOCK_END {
            if !in_block {
                return Err(HostsPinError::MalformedBlock);
            }
            in_block = false;
            continue;
        }
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        let content = content.split('#').next().unwrap_or("").trim();
        let mut fields = content.split_whitespace();
        let Some(ip) = fields.next() else {
            continue;
        };
        let ip = ip.to_ascii_lowercase();
        let map = if in_block { &mut inside } else { &mut outside };
        for host in fields {
            let key = (ip.clone(), host.trim_end_matches('.').to_ascii_lowercase());
            *map.entry(key).or_insert(0) += 1;
        }
    }
    if in_block {
        return Err(HostsPinError::MalformedBlock);
    }
    Ok((outside, inside))
}

/// Applies `pins` to the hosts file at `path`.
///
/// Returns true when the file content changed. The original file is backed up
/// once as `hosts.adpi-backup` next to it before the first change.
///
/// # Errors
///
/// Same as [`apply`].
pub fn apply_at(path: &Path, pins: &[HostPin]) -> Result<bool, HostsPinError> {
    let original = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(HostsPinError::Io(error)),
    };
    let text = String::from_utf8(original.clone()).map_err(|_| HostsPinError::NotUtf8)?;
    let updated = rewrite(&text, pins)?;
    if updated == text {
        return Ok(false);
    }
    let mut managed_hosts: BTreeSet<String> = parse_hosts_entries(&text)
        .map(|(_, inside)| inside.into_keys().map(|(_, host)| host).collect())
        .unwrap_or_default();
    for pin in pins {
        if let Ok(normalized) = normalize_host(&pin.host) {
            managed_hosts.insert(normalized);
        }
    }
    if !is_safe_hosts_rewrite(&text, &updated, &managed_hosts) {
        return Err(HostsPinError::UnsafeRewrite);
    }
    if !pins.is_empty() {
        backup_once(path, &original)?;
    }
    write_atomic(path, updated.as_bytes())?;
    if pins.is_empty() {
        discard_restored_backup(path, updated.as_bytes());
    }
    flush_resolver_cache();
    Ok(true)
}

/// Removes the managed block from the hosts file at `path`.
///
/// # Errors
///
/// Same as [`apply_at`].
pub fn clear_at(path: &Path) -> Result<bool, HostsPinError> {
    apply_at(path, &[])
}

/// Reads the pin block that is currently in the hosts file at `path`.
///
/// Lines outside the block and malformed lines inside it are ignored; a
/// missing file is an empty list. The caller uses this to tell a real hijack
/// from its own earlier mapping: a name the block already pins answers with
/// that address, which must not be mistaken for a clean system answer.
///
/// # Errors
///
/// Returns [`HostsPinError::NotUtf8`] for a file that is not UTF-8 and
/// [`HostsPinError::MalformedBlock`] for a nested or unterminated block.
pub fn read_pins(path: &Path) -> Result<Vec<HostPin>, HostsPinError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(HostsPinError::Io(error)),
    };
    let text = String::from_utf8(bytes).map_err(|_| HostsPinError::NotUtf8)?;
    let mut pins = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        // A UTF-8 BOM survives trim(); without this the first BEGIN line is
        // invisible and a file that starts with our block never loses it.
        let content = line.trim_start_matches('\u{feff}').trim();
        if !inside {
            if content == BLOCK_BEGIN {
                inside = true;
            }
            continue;
        }
        if content == BLOCK_BEGIN {
            return Err(HostsPinError::MalformedBlock);
        }
        if content == BLOCK_END {
            inside = false;
            continue;
        }
        if content.starts_with('#') {
            continue;
        }
        let mut fields = content.split_whitespace();
        let (Some(address), Some(host)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(address) = address.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(host) = normalize_host(host) else {
            continue;
        };
        pins.push(HostPin { host, address });
    }
    if inside {
        return Err(HostsPinError::MalformedBlock);
    }
    Ok(pins)
}

fn validate_pins(pins: &[HostPin]) -> Result<(), HostsPinError> {
    // The limit counts names, not lines: one name may carry several addresses
    // so a client can fall back when one CDN edge is unreachable.
    let mut hosts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for pin in pins {
        let host = normalize_host(&pin.host)?;
        let count = hosts.entry(host).or_insert(0);
        *count += 1;
        if *count > MAX_ADDRESSES_PER_HOST {
            return Err(HostsPinError::TooManyAddresses(pin.host.clone()));
        }
    }
    if hosts.len() > MAX_PINS {
        return Err(HostsPinError::TooManyPins(hosts.len()));
    }
    Ok(())
}

fn normalize_host(host: &str) -> Result<String, HostsPinError> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(HostsPinError::InvalidHost(host.to_owned()));
    }
    let mut normalized = String::with_capacity(host.len());
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(HostsPinError::InvalidHost(host.to_owned()));
        }
        if !normalized.is_empty() {
            normalized.push('.');
        }
        normalized.push_str(&label.to_ascii_lowercase());
    }
    Ok(normalized)
}

/// Removes a well-formed managed block, returning the remaining text.
fn strip_block(text: &str) -> Result<String, HostsPinError> {
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    for line in text.split_inclusive('\n') {
        let content = line
            .trim_end_matches(['\r', '\n'])
            .trim_start_matches('\u{feff}')
            .trim();
        if inside {
            if content == BLOCK_BEGIN {
                return Err(HostsPinError::MalformedBlock);
            }
            if content == BLOCK_END {
                inside = false;
            }
            continue;
        }
        if content == BLOCK_BEGIN {
            inside = true;
            continue;
        }
        out.push_str(line);
    }
    if inside {
        return Err(HostsPinError::MalformedBlock);
    }
    Ok(out)
}

fn backup_once(path: &Path, original: &[u8]) -> Result<(), HostsPinError> {
    let backup = backup_path(path);
    if backup.exists() {
        return Ok(());
    }
    let mut file = fs::File::create(&backup).map_err(HostsPinError::Io)?;
    file.write_all(original).map_err(HostsPinError::Io)?;
    file.sync_all().map_err(HostsPinError::Io)
}

fn backup_path(path: &Path) -> PathBuf {
    path.with_file_name(BACKUP_NAME)
}

/// Drops the backup once the file is back to the content it was taken from.
///
/// A hosts file the operator edited after the block was added no longer matches
/// the backup, so that backup is kept: it is then the only copy of the original
/// around, and removing it would lose evidence of what the block changed.
fn discard_restored_backup(path: &Path, current: &[u8]) {
    let backup = backup_path(path);
    let Ok(original) = fs::read(&backup) else {
        return;
    };
    if original == current {
        let _ = fs::remove_file(&backup);
        return;
    }
    // A file without a final newline got one when the block was appended, and
    // that newline survives the removal. Restore the exact original instead of
    // leaving a backup that would never match again.
    for suffix in [&b"\n"[..], &b"\r\n"[..]] {
        let mut repaired = original.clone();
        repaired.extend_from_slice(suffix);
        if repaired == current && write_atomic(path, &original).is_ok() {
            let _ = fs::remove_file(&backup);
            return;
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), HostsPinError> {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temp = path.with_file_name(format!(
        ".hosts.adpi-{}-{stamp}-{sequence}.tmp",
        std::process::id()
    ));
    let mut guard = TempFileGuard::new(temp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&guard.path)
        .map_err(HostsPinError::Io)?;
    file.write_all(bytes).map_err(HostsPinError::Io)?;
    // The data must reach the disk before the replace, otherwise a power
    // loss can leave an empty or truncated hosts file behind.
    file.sync_all().map_err(HostsPinError::Io)?;
    drop(file);
    replace_file(&guard.path, path)?;
    guard.disarm();
    Ok(())
}

/// Replaces `path` with `temp`, keeping the destination's security descriptor.
#[cfg(windows)]
fn replace_file(temp: &Path, path: &Path) -> Result<(), HostsPinError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;

    let temp_wide: Vec<u16> = temp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: both paths are NUL-terminated wide strings that live for the
    // call. No backup name, exclude list or reserved value is passed.
    let replaced = unsafe {
        ReplaceFileW(
            path_wide.as_ptr(),
            temp_wide.as_ptr(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if replaced == 0 {
        let error = io::Error::last_os_error();
        // A hosts file that does not exist yet has no security descriptor to
        // preserve, and ReplaceFileW refuses a missing destination.
        if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return fs::rename(temp, path).map_err(HostsPinError::Io);
        }
        let _ = fs::remove_file(temp);
        return Err(HostsPinError::Io(error));
    }
    Ok(())
}

/// Replaces `path` with `temp` on platforms without `ReplaceFileW`.
#[cfg(not(windows))]
fn replace_file(temp: &Path, path: &Path) -> Result<(), HostsPinError> {
    if let Err(error) = fs::rename(temp, path) {
        let _ = fs::remove_file(temp);
        return Err(HostsPinError::Io(error));
    }
    Ok(())
}

/// Flushes the Windows resolver cache so the new mapping is used immediately.
#[cfg(windows)]
fn flush_resolver_cache() {
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;
    static DNS_FLUSH_RESOLVER_CACHE: OnceLock<Option<DnsFlushResolverCacheFn>> = OnceLock::new();

    let resolved = *DNS_FLUSH_RESOLVER_CACHE.get_or_init(|| {
        let module_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        // SAFETY: `module_name` is NUL-terminated and `LOAD_LIBRARY_SEARCH_SYSTEM32`
        // restricts loading to System32, preventing DLL hijacking. The handle is
        // loaded once per process in `OnceLock` (or freed if the export is absent).
        let module = unsafe {
            LoadLibraryExW(
                module_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return None;
        }
        // SAFETY: `module` is a live handle and the export name is NUL-terminated.
        let Some(proc) =
            (unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) })
        else {
            // SAFETY: `module` was opened above and is not retained without the export.
            unsafe {
                FreeLibrary(module);
            }
            return None;
        };
        // SAFETY: `DnsFlushResolverCache` takes no parameters and returns `BOOL` (`i32`),
        // matching `unsafe extern "system" fn() -> i32`. `module` stays loaded for the
        // lifetime of the process so the function pointer remains valid.
        Some(unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, DnsFlushResolverCacheFn>(
                proc,
            )
        })
    });

    if let Some(flush) = resolved {
        // SAFETY: resolved `DnsFlushResolverCache` takes no arguments and the
        // backing `dnsapi.dll` module remains loaded for the process lifetime.
        unsafe {
            let _ = flush();
        }
    }
}

/// No-op outside Windows: there is no resolver cache to flush in tests.
#[cfg(not(windows))]
fn flush_resolver_cache() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(host: &str, address: &str) -> HostPin {
        HostPin::new(host, address.parse().unwrap()).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "adpi-hosts-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn adds_block_after_existing_lines() {
        let pins = [pin("yt3.ggpht.com", "74.125.131.198")];
        let updated = rewrite("127.0.0.1 localhost\r\n", &pins).unwrap();
        assert_eq!(
            updated,
            "127.0.0.1 localhost\r\n# BEGIN AdaptiveDPI DNS pin\r\n74.125.131.198 yt3.ggpht.com\r\n# END AdaptiveDPI DNS pin\r\n"
        );
    }

    #[test]
    fn rewrite_is_idempotent() {
        let pins = [pin("yt3.ggpht.com", "74.125.131.198")];
        let once = rewrite("127.0.0.1 localhost\n", &pins).unwrap();
        let twice = rewrite(&once, &pins).unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn replaces_changed_address() {
        let first = rewrite("", &[pin("a.example", "1.1.1.1")]).unwrap();
        let second = rewrite(&first, &[pin("a.example", "2.2.2.2")]).unwrap();
        assert!(second.contains("2.2.2.2 a.example"));
        assert!(!second.contains("1.1.1.1"));
        assert_eq!(second.matches(BLOCK_BEGIN).count(), 1);
    }

    #[test]
    fn empty_pins_remove_block_and_keep_the_rest() {
        let text = "before\n# BEGIN AdaptiveDPI DNS pin\n1.1.1.1 a.example\n# END AdaptiveDPI DNS pin\nafter\n";
        assert_eq!(rewrite(text, &[]).unwrap(), "before\nafter\n");
    }

    #[test]
    fn unterminated_block_is_refused() {
        let text = "# BEGIN AdaptiveDPI DNS pin\n1.1.1.1 a.example\n";
        assert!(matches!(
            rewrite(text, &[pin("a.example", "2.2.2.2")]),
            Err(HostsPinError::MalformedBlock)
        ));
    }

    #[test]
    fn missing_trailing_newline_is_repaired() {
        let updated = rewrite("last line", &[pin("a.example", "1.1.1.1")]).unwrap();
        assert!(updated.starts_with("last line\n# BEGIN"));
    }

    #[test]
    fn rejects_wildcard_and_empty_labels() {
        assert!(HostPin::new("*.ggpht.com", "1.1.1.1".parse().unwrap()).is_err());
        assert!(HostPin::new("a..example", "1.1.1.1".parse().unwrap()).is_err());
        assert!(HostPin::new("", "1.1.1.1".parse().unwrap()).is_err());
    }

    #[test]
    fn normalizes_case_and_trailing_dot() {
        let pin = pin("YT3.GGPHT.COM.", "1.1.1.1");
        assert_eq!(pin.host, "yt3.ggpht.com");
    }

    #[test]
    fn too_many_pins_are_refused() {
        let pins: Vec<HostPin> = (0..=MAX_PINS)
            .map(|index| pin(&format!("h{index}.example"), "1.1.1.1"))
            .collect();
        assert!(matches!(
            rewrite("", &pins),
            Err(HostsPinError::TooManyPins(_))
        ));
    }

    #[test]
    fn malformed_markers_leave_the_hosts_file_untouched() {
        let dir = temp_dir("malformed-markers");
        let path = dir.join("hosts");
        let pins = [pin("example.test", "203.0.113.7")];
        for suffix in ["".to_owned(), format!("{BLOCK_BEGIN}\r\n{BLOCK_END}\r\n")] {
            let original = format!("\u{feff}{BLOCK_BEGIN}\r\n127.0.0.1 localhost\r\n{suffix}");
            fs::write(&path, &original).unwrap();
            assert!(matches!(
                read_pins(&path),
                Err(HostsPinError::MalformedBlock)
            ));
            assert!(matches!(
                clear_at(&path),
                Err(HostsPinError::MalformedBlock)
            ));
            assert!(matches!(
                apply_at(&path, &pins),
                Err(HostsPinError::MalformedBlock)
            ));
            assert_eq!(fs::read(&path).unwrap(), original.as_bytes());
            assert!(!backup_path(&path).exists());
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_writes_block_and_backup_once() {
        let dir = temp_dir("apply");
        let path = dir.join("hosts");
        fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let pins = [pin("yt3.ggpht.com", "74.125.131.198")];

        assert!(apply_at(&path, &pins).unwrap());
        assert!(!apply_at(&path, &pins).unwrap());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("74.125.131.198 yt3.ggpht.com"));
        assert_eq!(
            fs::read_to_string(backup_path(&path)).unwrap(),
            "127.0.0.1 localhost\n"
        );

        assert!(clear_at(&path).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "127.0.0.1 localhost\n");
        assert!(
            !backup_path(&path).exists(),
            "the backup is dropped once the file is restored"
        );
        assert!(!clear_at(&path).unwrap());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_bom_before_the_begin_marker_does_not_hide_the_block() {
        let text = format!(
            "\u{feff}{BLOCK_BEGIN}\n203.0.113.7 example.test\n{BLOCK_END}\n127.0.0.1 localhost\n"
        );
        let rest = strip_block(&text).expect("the block is stripped");
        assert_eq!(rest, "127.0.0.1 localhost\n");
    }

    #[test]
    fn read_pins_accepts_a_bom_before_the_block() {
        let dir = temp_dir("bom");
        let path = dir.join("hosts");
        fs::write(
            &path,
            format!("\u{feff}{BLOCK_BEGIN}\n203.0.113.7 example.test\n{BLOCK_END}\n"),
        )
        .unwrap();
        let pins = read_pins(&path).expect("a BOM does not hide the block");
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].host, "example.test");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn read_pins_parses_the_managed_block_only() {
        let dir = temp_dir("read");
        let path = dir.join("hosts");
        fs::write(
            &path,
            "1.2.3.4 outside.example\n# BEGIN AdaptiveDPI DNS pin\n# comment\n74.125.131.198 YT3.GGPHT.COM\nbad line\n# END AdaptiveDPI DNS pin\n",
        )
        .unwrap();

        let pins = read_pins(&path).unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].host, "yt3.ggpht.com");
        assert_eq!(
            pins[0].address,
            "74.125.131.198".parse::<Ipv4Addr>().unwrap()
        );
        assert!(read_pins(&dir.join("missing")).unwrap().is_empty());
        assert!(matches!(
            read_pins(&{
                let broken = dir.join("broken");
                fs::write(&broken, "# BEGIN AdaptiveDPI DNS pin\n1.1.1.1 a.example\n").unwrap();
                broken
            }),
            Err(HostsPinError::MalformedBlock)
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn clearing_restores_a_file_without_a_final_newline() {
        let dir = temp_dir("no-newline");
        let path = dir.join("hosts");
        let original = "127.0.0.1 localhost";
        fs::write(&path, original).unwrap();

        assert!(apply_at(&path, &[pin("yt3.ggpht.com", "74.125.131.198")]).unwrap());
        assert!(clear_at(&path).unwrap());

        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(
            !backup_path(&path).exists(),
            "the added newline is restored so the backup can be dropped"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_file_is_treated_as_empty() {
        let dir = temp_dir("missing");
        let path = dir.join("hosts");
        assert!(apply_at(&path, &[pin("a.example", "1.1.1.1")]).unwrap());
        assert!(fs::read_to_string(&path).unwrap().starts_with(BLOCK_BEGIN));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn one_name_may_carry_several_addresses() {
        let pins = [
            pin("cdn.example", "192.0.2.10"),
            pin("cdn.example", "192.0.2.11"),
        ];
        let text = rewrite("", &pins).unwrap();
        assert!(text.contains("192.0.2.10 cdn.example"), "{text}");
        assert!(text.contains("192.0.2.11 cdn.example"), "{text}");
    }

    #[test]
    fn duplicate_pairs_are_written_once() {
        let same = pin("cdn.example", "192.0.2.10");
        let text = rewrite("", &[same.clone(), same]).unwrap();
        assert_eq!(text.matches("192.0.2.10 cdn.example").count(), 1, "{text}");
    }

    #[test]
    fn safe_hosts_rewrite_preserves_loopback_and_blocks_unmanaged_changes() {
        let managed: BTreeSet<String> = ["yt3.ggpht.com".to_owned()].into_iter().collect();
        let original = "127.0.0.1 localhost\n::1 localhost\n10.0.0.1 corp.internal\n";
        let updated_ok = rewrite(original, &[pin("yt3.ggpht.com", "74.125.131.198")]).unwrap();
        assert!(is_safe_hosts_rewrite(original, &updated_ok, &managed));

        // Removing the managed pin block is allowed.
        let cleared = rewrite(&updated_ok, &[]).unwrap();
        assert!(is_safe_hosts_rewrite(&updated_ok, &cleared, &managed));

        // Deleting 127.0.0.1 localhost must be rejected.
        let dropped_v4 = "::1 localhost\n10.0.0.1 corp.internal\n";
        assert!(!is_safe_hosts_rewrite(original, dropped_v4, &managed));

        // Deleting ::1 localhost must be rejected.
        let dropped_v6 = "127.0.0.1 localhost\n10.0.0.1 corp.internal\n";
        assert!(!is_safe_hosts_rewrite(original, dropped_v6, &managed));

        // Deleting an unrelated host must be rejected.
        let dropped_corp = "127.0.0.1 localhost\n::1 localhost\n";
        assert!(!is_safe_hosts_rewrite(original, dropped_corp, &managed));

        // Adding an unmanaged entry outside the managed block must be rejected.
        let added_outside =
            "127.0.0.1 localhost\n::1 localhost\n10.0.0.1 corp.internal\n1.2.3.4 evil.test\n";
        assert!(!is_safe_hosts_rewrite(original, added_outside, &managed));

        // Adding an unmanaged host inside the managed block must be rejected.
        let added_inside = format!("{original}{BLOCK_BEGIN}\n1.2.3.4 evil.test\n{BLOCK_END}\n");
        assert!(!is_safe_hosts_rewrite(original, &added_inside, &managed));

        // Alias handling: deleting an alias on a 127.0.0.1 line must be rejected.
        let orig_alias = "127.0.0.1 localhost myalias.local\n";
        let dropped_alias = "127.0.0.1 localhost\n";
        assert!(!is_safe_hosts_rewrite(orig_alias, dropped_alias, &managed));

        // Adding an extra alias outside the managed block must be rejected.
        let added_alias_outside = "127.0.0.1 localhost myalias.local evil.test\n";
        assert!(!is_safe_hosts_rewrite(
            orig_alias,
            added_alias_outside,
            &managed
        ));

        // Adding an unmanaged alias on a managed line inside the block must be rejected.
        let added_alias_inside = format!(
            "{original}{BLOCK_BEGIN}\n74.125.131.198 yt3.ggpht.com evil.test\n{BLOCK_END}\n"
        );
        assert!(!is_safe_hosts_rewrite(
            original,
            &added_alias_inside,
            &managed
        ));
    }

    #[test]
    fn too_many_addresses_for_one_name_are_rejected() {
        let pins: Vec<HostPin> = (1..=MAX_ADDRESSES_PER_HOST + 1)
            .map(|index| pin("cdn.example", &format!("192.0.2.{index}")))
            .collect();
        assert!(matches!(
            rewrite("", &pins),
            Err(HostsPinError::TooManyAddresses(host)) if host == "cdn.example"
        ));
    }

    #[test]
    fn the_name_limit_counts_names_not_addresses() {
        let pins: Vec<HostPin> = (0..MAX_PINS)
            .flat_map(|index| {
                [
                    pin(&format!("h{index}.example"), "192.0.2.1"),
                    pin(&format!("h{index}.example"), "192.0.2.2"),
                ]
            })
            .collect();
        assert!(
            rewrite("", &pins).is_ok(),
            "two addresses per name still fit"
        );

        let extra = pin("overflow.example", "192.0.2.3");
        let mut over = pins;
        over.push(extra);
        assert!(matches!(
            rewrite("", &over),
            Err(HostsPinError::TooManyPins(_))
        ));
    }
    #[test]
    fn duplicate_pairs_do_not_count_towards_the_address_limit() {
        let same = pin("cdn.example", "192.0.2.10");
        let pins = vec![same.clone(), same.clone(), same.clone(), same.clone(), same];
        let text = rewrite("", &pins).expect("duplicates collapse before the limit");
        assert_eq!(text.matches("192.0.2.10 cdn.example").count(), 1, "{text}");
    }

    #[test]
    fn a_multi_address_block_is_idempotent_and_reread() {
        let dir = temp_dir("multi-idempotent");
        let path = dir.join("hosts");
        let pins = [
            pin("cdn.example", "192.0.2.10"),
            pin("cdn.example", "192.0.2.11"),
        ];
        assert!(apply_at(&path, &pins).unwrap());
        assert!(
            !apply_at(&path, &pins).unwrap(),
            "a second apply must not rewrite the file"
        );
        let read = read_pins(&path).unwrap();
        assert_eq!(read.len(), 2, "both addresses are read back: {read:?}");
        let _ = fs::remove_dir_all(dir);
    }
    #[test]
    fn a_multi_address_block_is_cleared_byte_exactly() {
        let dir = temp_dir("multi-clear");
        let path = dir.join("hosts");
        let original = "127.0.0.1 localhost\n";
        fs::write(&path, original).unwrap();
        let pins = [
            pin("cdn.example", "192.0.2.10"),
            pin("cdn.example", "192.0.2.11"),
        ];
        assert!(apply_at(&path, &pins).unwrap());
        assert!(clear_at(&path).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let _ = fs::remove_dir_all(dir);
    }
    #[test]
    fn non_utf8_file_is_left_alone() {
        let dir = temp_dir("nonutf8");
        let path = dir.join("hosts");
        fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            apply_at(&path, &[pin("a.example", "1.1.1.1")]),
            Err(HostsPinError::NotUtf8)
        ));
        assert_eq!(fs::read(&path).unwrap(), vec![0xff, 0xfe, 0x00]);
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn flush_resolver_cache_can_be_called_repeatedly_from_system32() {
        flush_resolver_cache();
        flush_resolver_cache();
    }

    #[test]
    fn failed_write_atomic_cleans_up_temporary_file() {
        let dir = temp_dir("write-atomic-cleanup");
        let target_as_dir = dir.join("hosts");
        fs::create_dir_all(&target_as_dir).unwrap();
        let err = write_atomic(&target_as_dir, b"127.0.0.1 localhost\n");
        assert!(err.is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".hosts.adpi-")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files must be cleaned up on failure: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
