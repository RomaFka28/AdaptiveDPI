//! Atomic configuration store with a monotonic applied version.
//!
//! The store starts from the three source documents (or a previously persisted
//! snapshot) and only activates a candidate after validation. An activation is
//! persisted as one TOML snapshot written to a temporary file, flushed with
//! fsync and renamed over the previous snapshot. A failure before the rename
//! leaves both the in-memory and on-disk configuration unchanged.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use adpi_core::{Clock, ConfigStore as CoreConfigStore};
use adpi_model::ConfigVersion;
use serde::{Deserialize, Serialize};

use crate::schema::ConfigBundle;
use crate::validate::ValidationError;
use crate::{validate_bundle, ConfigError, ConfigResult, ConfigWarning};

/// File name of the persisted active snapshot.
pub const ACTIVE_FILE_NAME: &str = "active.toml";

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
/// The store is single-writer: Task 11 must serialize applies through the IPC
/// service. It detects an external replacement of active.toml and returns
/// ConfigError::StaleState instead of overwriting the newer snapshot.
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
        let directory = directory.into();
        let active_path = directory.join(ACTIVE_FILE_NAME);

        let (version, bundle, persisted) = if active_path.is_file() {
            let raw = fs::read_to_string(&active_path).map_err(|source| ConfigError::Io {
                path: active_path.clone(),
                source,
            })?;
            let snapshot: PersistedSnapshot = toml::from_str(&raw)
                .map_err(|error| ConfigError::parse(ACTIVE_FILE_NAME, error))?;
            if snapshot.version.get() == 0 {
                return Err(ConfigError::UnsupportedVersion {
                    file: ACTIVE_FILE_NAME,
                    found: 0,
                });
            }
            (snapshot.version, snapshot.config, Some(raw.into_bytes()))
        } else {
            (
                ConfigVersion::INITIAL,
                ConfigBundle::load(&directory)?,
                None,
            )
        };

        validate_bundle(&bundle).map_err(ConfigError::Validation)?;

        Ok(Self {
            directory,
            clock,
            active: RwLock::new(ActiveSnapshot {
                version,
                bundle: Arc::new(bundle),
                persisted,
            }),
        })
    }

    fn activate(&self, mut candidate: ConfigBundle) -> ConfigResult<ReloadReport> {
        candidate.canonicalize()?;
        let warnings = validate_bundle(&candidate).map_err(ConfigError::Validation)?;
        let mut active = self.write_active();
        self.verify_persisted(&active)?;
        let applied_at_ms = self.clock.wall_clock_ms();

        if active.bundle.as_ref() == &candidate {
            return Ok(ReloadReport {
                old_version: active.version,
                new_version: active.version,
                warnings,
                applied_at_ms,
            });
        }

        let old_version = active.version;
        let new_version = ConfigVersion::new(
            old_version
                .get()
                .checked_add(1)
                .ok_or(ConfigError::VersionOverflow)?,
        );
        let snapshot = PersistedSnapshot {
            version: new_version,
            config: candidate.clone(),
        };
        let document = toml::Value::try_from(&snapshot).map_err(|error| ConfigError::Parse {
            file: ACTIVE_FILE_NAME,
            message: error.to_string(),
        })?;
        let encoded = toml::to_string_pretty(&document).map_err(|error| ConfigError::Parse {
            file: ACTIVE_FILE_NAME,
            message: error.to_string(),
        })?;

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
        self.activate(candidate)
    }

    fn reload_from_sources(&self) -> ConfigResult<ReloadReport> {
        let bundle = ConfigBundle::load(&self.directory)?;
        self.activate(bundle)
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
