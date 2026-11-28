//! Schema migration helpers for configuration documents.
//!
//! Version 1 is the first published schema. Migration currently accepts
//! documents written before the version field existed, injects the version and
//! reports a warning; every other version is rejected instead of guessed.

use crate::schema::{ServiceConfig, SCHEMA_VERSION, SERVICE_FILE};
use crate::{ConfigError, ConfigResult, ConfigWarning};

/// Migrates a service document to the current schema and returns any warnings.
///
/// A missing version is the only legacy form accepted: all other fields must
/// already match the version 1 schema. Unsupported versions fail the load.
pub fn migrate_service_toml(raw: &str) -> ConfigResult<(ServiceConfig, Vec<ConfigWarning>)> {
    let mut document: toml::Table =
        toml::from_str(raw).map_err(|error| ConfigError::parse(SERVICE_FILE, error))?;
    let mut warnings = Vec::new();

    match document.get("version") {
        None => {
            document.insert(
                "version".to_owned(),
                toml::Value::Integer(i64::from(SCHEMA_VERSION)),
            );
            warnings.push(ConfigWarning::new(
                "schema.version_defaulted",
                format!(
                    "service.toml has no version field; assumed schema version {SCHEMA_VERSION}"
                ),
            ));
        }
        Some(toml::Value::Integer(version)) if *version == i64::from(SCHEMA_VERSION) => {}
        Some(toml::Value::Integer(version)) => {
            return Err(ConfigError::UnsupportedVersion {
                file: SERVICE_FILE,
                found: *version,
            });
        }
        Some(_) => {
            return Err(ConfigError::Parse {
                file: SERVICE_FILE,
                message: "version must be an integer".to_owned(),
            });
        }
    }

    let service: ServiceConfig = toml::Value::Table(document)
        .try_into()
        .map_err(|error| ConfigError::parse(SERVICE_FILE, error))?;

    Ok((service, warnings))
}
