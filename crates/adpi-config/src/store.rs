//! Atomic configuration store with a monotonic applied version.
//!
//! The store starts from the three source documents (or a previously persisted
//! snapshot) and only activates a candidate after validation. An activation is
//! persisted as one TOML snapshot written to a temporary file, flushed with
//! fsync and renamed over the previous snapshot. A failure before the rename
//! leaves both the in-memory and on-disk configuration unchanged.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use adpi_core::{Clock, ConfigStore as CoreConfigStore};
use adpi_model::ConfigVersion;
use serde::{Deserialize, Serialize};

use crate::schema::{ConfigBundle, SCHEMA_VERSION};
use crate::validate::ValidationError;
use crate::{validate_bundle, ConfigError, ConfigResult, ConfigWarning};

/// File name of the persisted active snapshot.
pub const ACTIVE_FILE_NAME: &str = "active.toml";

/// File name of the cooperative writer lock.
///
/// The lock is fail-closed: an existing lock file is never taken over, so an
/// operator must remove a lock left behind by a crashed process.
pub const LOCK_FILE_NAME: &str = ".config.lock";

/// Outcome of a successful apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadReport {
    /// Version that was active before the call.
    pub old_version: ConfigVersion,
    /// Version active after the call; equal to the old version for a no-op.
    pub new_version: ConfigVersion,
    /// Non-fatal findings produced while validating the candidate.
    pub warnings: Vec<ConfigWarning>,
    /// Wall-clock time of the call in milliseconds since the Unix epoch.
    ///
    /// Sourced from Clock::wall_clock_ms of the clock injected into the store.
    pub applied_at_ms: u64,
}

/// Clock backed by the operating system.
///
/// The monotonic view uses Instant; the wall-clock view uses SystemTime and is
/// only suitable for audit records.
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// Creates a clock whose monotonic origin is the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn wall_clock_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }
}

/// Read and write access to the active configuration.
///
/// Extends the read-side ConfigStore port from adpi-core with the validated
/// write path. A store is responsible for keeping the last known good bundle
/// active when validation or persistence fails.
pub trait ConfigStore: CoreConfigStore {
    /// Returns a shared snapshot of the active bundle.
    fn current(&self) -> Arc<ConfigBundle>;

    /// Validates a candidate without activating it.
    fn validate(&self, candidate: &ConfigBundle) -> Result<Vec<ConfigWarning>, ValidationError>;

    /// Validates and atomically activates a candidate.
    fn apply(&self, candidate: ConfigBundle) -> ConfigResult<ReloadReport>;

    /// Loads the three source documents and activates them when they changed.
    ///
    /// This is the explicit way to import edits to service.toml, domains.toml
    /// and strategies.toml after an active snapshot exists.
    fn reload_from_sources(&self) -> ConfigResult<ReloadReport>;
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSnapshot {
    version: ConfigVersion,
    config: ConfigBundle,
}

struct ActiveSnapshot {
    version: ConfigVersion,
    bundle: Arc<ConfigBundle>,
    persisted: Option<Vec<u8>>,
}

/// File-backed configuration store.
///
/// Writers of one directory are serialized by a cooperative lock file
/// (LOCK_FILE_NAME) held across the stale-state check and the snapshot rename.
/// The lock excludes other AdaptiveDPI processes but not an arbitrary writer:
/// a non-cooperative replacement of active.toml still returns
/// ConfigError::StaleState instead of being overwritten.
pub struct FileConfigStore {
    directory: PathBuf,
    clock: Arc<dyn Clock + Send + Sync>,
    active: RwLock<ActiveSnapshot>,
}

impl FileConfigStore {
    /// Opens the store in a configuration directory using the supplied clock.
    ///
    /// When active.toml exists it is treated as the last known good snapshot and
    /// the three source documents are ignored. Call reload_from_sources() to
    /// import edits to service.toml, domains.toml or strategies.toml.
    pub fn open(
        directory: impl Into<PathBuf>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> ConfigResult<Self> {
        Self::open_with_warnings(directory, clock).map(|(store, _)| store)
    }

    /// Opens the store and returns warnings produced while loading sources.
    ///
    /// A legacy service.toml without a version field loads successfully and
    /// reports a schema.version_defaulted warning; callers should log it before
    /// the first apply or reload.
    pub fn open_with_warnings(
        directory: impl Into<PathBuf>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> ConfigResult<(Self, Vec<ConfigWarning>)> {
        let directory = directory.into();
        let active_path = directory.join(ACTIVE_FILE_NAME);
        let active_metadata = fs::symlink_metadata(&active_path);
        if let Ok(metadata) = &active_metadata {
            if !metadata.is_file() {
                return Err(ConfigError::IncompatibleSnapshot {
                    path: active_path.clone(),
                    message: "active snapshot path is not a regular file".to_owned(),
                });
            }
        } else if let Err(source) = &active_metadata {
            if source.kind() != io::ErrorKind::NotFound {
                return Err(ConfigError::Io {
                    path: active_path.clone(),
                    source: io::Error::new(source.kind(), source.to_string()),
                });
            }
        }

        let (version, bundle, persisted, mut warnings) = if active_metadata
            .as_ref()
            .is_ok_and(|metadata| metadata.is_file())
        {
            let file = fs::File::open(&active_path).map_err(|source| ConfigError::Io {
                path: active_path.clone(),
                source,
            })?;
            let meta = file.metadata().map_err(|source| ConfigError::Io {
                path: active_path.clone(),
                source,
            })?;
            if !meta.is_file() {
                return Err(ConfigError::IncompatibleSnapshot {
                    path: active_path.clone(),
                    message: "active snapshot path is not a regular file".to_owned(),
                });
            }
            if meta.len() > crate::schema::MAX_CONFIG_FILE_BYTES {
                return Err(ConfigError::Io {
                    path: active_path.clone(),
                    source: io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "configuration file exceeds {} bytes",
                            crate::schema::MAX_CONFIG_FILE_BYTES
                        ),
                    ),
                });
            }
            let mut raw = String::new();
            io::Read::take(file, crate::schema::MAX_CONFIG_FILE_BYTES + 1)
                .read_to_string(&mut raw)
                .map_err(|source| ConfigError::Io {
                    path: active_path.clone(),
                    source,
                })?;
            if raw.len() as u64 > crate::schema::MAX_CONFIG_FILE_BYTES {
                return Err(ConfigError::Io {
                    path: active_path.clone(),
                    source: io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "configuration file exceeds {} bytes",
                            crate::schema::MAX_CONFIG_FILE_BYTES
                        ),
                    ),
                });
            }
            let mut snapshot: PersistedSnapshot =
                toml::from_str(&raw).map_err(|error| ConfigError::IncompatibleSnapshot {
                    path: active_path.clone(),
                    message: error.to_string(),
                })?;
            if snapshot.version.get() == 0 {
                return Err(ConfigError::IncompatibleSnapshot {
                    path: active_path.clone(),
                    message: "snapshot version 0 is invalid".to_owned(),
                });
            }
            snapshot.config.service.resolve_learning();
            if snapshot.config.service.version != SCHEMA_VERSION {
                return Err(ConfigError::IncompatibleSnapshot {
                    path: active_path.clone(),
                    message: format!(
                        "service schema version {} is not supported by this build",
                        snapshot.config.service.version
                    ),
                });
            }
            (
                snapshot.version,
                snapshot.config,
                Some(raw.into_bytes()),
                Vec::new(),
            )
        } else {
            let (bundle, warnings) = ConfigBundle::load_with_warnings(&directory)?;
            (ConfigVersion::INITIAL, bundle, None, warnings)
        };

        warnings.extend(validate_bundle(&bundle).map_err(ConfigError::Validation)?);

        Ok((
            Self {
                directory,
                clock,
                active: RwLock::new(ActiveSnapshot {
                    version,
                    bundle: Arc::new(bundle),
                    persisted,
                }),
            },
            warnings,
        ))
    }

    /// Returns the configuration directory backing this store.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Prepares and activates a candidate while holding the store directory lock.
    ///
    /// The preparation may read the store's source files while cooperating writers
    /// are excluded. Its metadata is returned alongside the activation report.
    pub fn apply_prepared<T, E>(
        &self,
        prepare: impl FnOnce() -> Result<(ConfigBundle, T), E>,
        map_storage_error: impl Fn(&ConfigError) -> E,
    ) -> Result<(ReloadReport, T), E> {
        let _process_lock = PROCESS_WRITE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _lock =
            DirectoryLock::acquire(&self.directory).map_err(|error| map_storage_error(&error))?;
        let (candidate, metadata) = prepare()?;
        let report = self
            .activate(candidate, Vec::new(), false)
            .map_err(|error| map_storage_error(&error))?;
        Ok((report, metadata))
    }

    /// Reloads the source bundle, checking the activation prerequisites while
    /// holding the directory lock.
    ///
    /// # Errors
    ///
    /// Returns the caller's check error or the mapped configuration error.
    pub fn reload_from_sources_checked<E>(
        &self,
        check: impl FnOnce(&ConfigBundle) -> Result<(), E>,
        map_storage_error: impl Fn(ConfigError) -> E,
    ) -> Result<ReloadReport, E> {
        let _process_lock = PROCESS_WRITE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _lock = DirectoryLock::acquire(&self.directory).map_err(&map_storage_error)?;
        let (bundle, warnings) =
            ConfigBundle::load_with_warnings(&self.directory).map_err(&map_storage_error)?;
        check(&bundle)?;
        self.activate(bundle, warnings, true)
            .map_err(map_storage_error)
    }

    /// Validates and persists a candidate while the caller holds the lock.
    fn activate(
        &self,
        mut candidate: ConfigBundle,
        mut warnings: Vec<ConfigWarning>,
        persist_initial: bool,
    ) -> ConfigResult<ReloadReport> {
        candidate.canonicalize()?;
        warnings.extend(validate_bundle(&candidate).map_err(ConfigError::Validation)?);
        let mut active = self.write_active();
        self.verify_persisted(&active)?;
        let applied_at_ms = self.clock.wall_clock_ms();

        let changed = active.bundle.as_ref() != &candidate;
        if !changed && (!persist_initial || active.persisted.is_some()) {
            // Equality excludes the never-persisted learning provenance, so
            // a snapshot-loaded bundle can compare equal to a source-loaded
            // candidate while reporting a different passive-failover source.
            // Refresh the in-memory bundle so status reports the applied
            // source: no version bump and no snapshot rewrite.
            active.bundle = Arc::new(candidate);
            return Ok(ReloadReport {
                old_version: active.version,
                new_version: active.version,
                warnings,
                applied_at_ms,
            });
        }

        let old_version = active.version;
        let new_version = if changed {
            ConfigVersion::new(
                old_version
                    .get()
                    .checked_add(1)
                    .ok_or(ConfigError::VersionOverflow)?,
            )
        } else {
            old_version
        };
        let snapshot = PersistedSnapshot {
            version: new_version,
            config: candidate.clone(),
        };
        let document = toml::Value::try_from(&snapshot)
            .map_err(|error| ConfigError::parse_message(ACTIVE_FILE_NAME, error.to_string()))?;
        let encoded = toml::to_string_pretty(&document)
            .map_err(|error| ConfigError::parse_message(ACTIVE_FILE_NAME, error.to_string()))?;

        write_atomic(&self.directory.join(ACTIVE_FILE_NAME), encoded.as_bytes())?;

        active.version = new_version;
        active.bundle = Arc::new(candidate);
        active.persisted = Some(encoded.into_bytes());

        Ok(ReloadReport {
            old_version,
            new_version,
            warnings,
            applied_at_ms,
        })
    }

    fn verify_persisted(&self, active: &ActiveSnapshot) -> ConfigResult<()> {
        let path = self.directory.join(ACTIVE_FILE_NAME);
        if !path.is_file() {
            return if active.persisted.is_none() {
                Ok(())
            } else {
                Err(stale_state(
                    &path,
                    active.version,
                    "active snapshot disappeared while the store was open",
                ))
            };
        }

        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                return Err(stale_state(
                    &path,
                    active.version,
                    "active snapshot disappeared while the store was open",
                ));
            }
            Err(source) => {
                return Err(ConfigError::Io {
                    path: path.clone(),
                    source,
                });
            }
        };
        if active.persisted.as_deref() == Some(bytes.as_slice()) {
            Ok(())
        } else {
            Err(stale_state(
                &path,
                active.version,
                "another writer replaced the active snapshot",
            ))
        }
    }

    fn read_active(&self) -> RwLockReadGuard<'_, ActiveSnapshot> {
        self.active.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_active(&self) -> RwLockWriteGuard<'_, ActiveSnapshot> {
        self.active.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl CoreConfigStore for FileConfigStore {
    fn current_version(&self) -> ConfigVersion {
        self.read_active().version
    }
}

impl ConfigStore for FileConfigStore {
    fn current(&self) -> Arc<ConfigBundle> {
        Arc::clone(&self.read_active().bundle)
    }

    fn validate(&self, candidate: &ConfigBundle) -> Result<Vec<ConfigWarning>, ValidationError> {
        validate_bundle(candidate)
    }

    fn apply(&self, candidate: ConfigBundle) -> ConfigResult<ReloadReport> {
        let _process_lock = PROCESS_WRITE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _lock = DirectoryLock::acquire(&self.directory)?;
        self.activate(candidate, Vec::new(), false)
    }

    fn reload_from_sources(&self) -> ConfigResult<ReloadReport> {
        self.reload_from_sources_checked(|_| Ok(()), std::convert::identity)
    }
}

static PROCESS_WRITE_LOCK: Mutex<()> = Mutex::new(());
static LOCK_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

/// OS-level cooperative lock file serializing writers of one configuration
/// directory.
///
/// On Windows acquisition opens the lock file with `share_mode(0)` and keeps
/// the handle alive until `Drop`, so the kernel releases the lock automatically
/// if the process crashes. A stale lock file left behind on disk never blocks
/// subsequent acquisitions.
pub struct DirectoryLock {
    path: PathBuf,
    #[cfg(windows)]
    _file: Option<File>,
    #[cfg(not(windows))]
    file: Option<File>,
}

impl DirectoryLock {
    /// Acquires the directory lock for `directory`.
    ///
    /// # Errors
    ///
    /// Returns [ConfigError::Locked] if another writer currently holds the OS
    /// lock, or [ConfigError::Io] on filesystem errors.
    pub fn acquire(directory: &Path) -> ConfigResult<Self> {
        let path = directory.join(LOCK_FILE_NAME);
        #[cfg(windows)]
        {
            const ERROR_SHARING_VIOLATION: i32 = 32;
            const ERROR_LOCK_VIOLATION: i32 = 33;
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).share_mode(0);
            match options.open(&path) {
                Ok(mut file) => {
                    let stamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |elapsed| elapsed.as_nanos());
                    let nonce = format!(
                        "{}-{stamp}-{}",
                        process::id(),
                        LOCK_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                    );
                    let content = format!("pid {}\nnonce {nonce}\n", process::id());
                    if let Err(source) = file
                        .set_len(0)
                        .and_then(|()| file.write_all(content.as_bytes()))
                    {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        return Err(ConfigError::Io { path, source });
                    }
                    Ok(Self {
                        path,
                        _file: Some(file),
                    })
                }
                Err(source)
                    if matches!(
                        source.raw_os_error(),
                        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                    ) =>
                {
                    Err(ConfigError::Locked { path })
                }
                Err(source) => Err(ConfigError::Io { path, source }),
            }
        }
        #[cfg(not(windows))]
        {
            // An OS advisory lock on the open file, like share_mode(0) on
            // Windows, so a file left by a crashed writer never blocks.
            let mut file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
            {
                Ok(file) => file,
                Err(source) => return Err(ConfigError::Io { path, source }),
            };
            match file.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => return Err(ConfigError::Locked { path }),
                Err(fs::TryLockError::Error(source)) => {
                    return Err(ConfigError::Io { path, source });
                }
            }
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let nonce = format!(
                "{}-{stamp}-{}",
                process::id(),
                LOCK_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            );
            if let Err(source) = file
                .set_len(0)
                .and_then(|()| writeln!(file, "pid {}\nnonce {nonce}", process::id()))
            {
                let _ = fs::remove_file(&path);
                return Err(ConfigError::Io { path, source });
            }
            Ok(Self {
                path,
                file: Some(file),
            })
        }
    }
}

impl Drop for DirectoryLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            drop(self._file.take());
            let _ = fs::remove_file(&self.path);
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(&self.path);
            drop(self.file.take());
        }
    }
}

fn stale_state(path: &Path, expected_version: ConfigVersion, message: &str) -> ConfigError {
    ConfigError::StaleState {
        path: path.to_path_buf(),
        expected_version,
        message: message.to_owned(),
    }
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn write_atomic(path: &Path, bytes: &[u8]) -> ConfigResult<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("configuration");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temp_path = directory.join(format!(".{name}.{}.{stamp}.{sequence}.tmp", process::id()));

    let outcome = write_and_replace(&temp_path, path, bytes);
    if outcome.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    outcome.map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_and_replace(temp: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file: File = OpenOptions::new().write(true).create_new(true).open(temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_lock_excludes_concurrent_acquire_and_recovers_after_stale_file() {
        let directory = std::env::temp_dir().join(format!(
            "adpi-lock-owner-{}-{}",
            process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).expect("create lock test directory");
        let path = directory.join(LOCK_FILE_NAME);

        // Simulate a stale lock file left behind on disk after a crash.
        fs::write(&path, b"stale pid 99999\n").expect("write stale lock");
        let lock = DirectoryLock::acquire(&directory).expect("stale lock file recovers");

        let second = DirectoryLock::acquire(&directory);
        assert!(matches!(second, Err(ConfigError::Locked { .. })));

        drop(lock);
        assert!(!path.exists(), "drop cleans up released lock file");
        let reacquired = DirectoryLock::acquire(&directory).expect("reacquire after drop");
        drop(reacquired);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn open_with_warnings_rejects_oversized_active_snapshot() {
        let directory = std::env::temp_dir().join(format!(
            "adpi-oversized-active-{}-{}",
            process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).expect("create test directory");
        let active_path = directory.join(ACTIVE_FILE_NAME);
        let oversized = vec![b'#'; (crate::schema::MAX_CONFIG_FILE_BYTES + 1) as usize];
        fs::write(&active_path, oversized).expect("write oversized active.toml");

        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock::new());
        let err = match FileConfigStore::open_with_warnings(&directory, clock) {
            Ok(_) => panic!("oversized active.toml must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, ConfigError::Io { .. }));
        let _ = fs::remove_dir_all(directory);
    }
}
