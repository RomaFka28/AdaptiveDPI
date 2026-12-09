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
    let document: toml::Table =
        toml::from_str(raw).map_err(|error| ConfigError::parse(SERVICE_FILE, error, raw))?;
    let mut warnings = Vec::new();

    let (document, line_shift) = match document.get("version") {
        None => {
            warnings.push(ConfigWarning::new(
                "schema.version_defaulted",
                format!(
                    "service.toml has no version field; assumed schema version {SCHEMA_VERSION}"
                ),
            ));
            // Re-parse text instead of a reserialized table so TOML spans and
            // line numbers survive in diagnostics. A UTF-8 BOM is legal at the
            // start of a TOML document but nowhere else, so the injected line
            // goes after it.
            let (bom, body) = match raw.strip_prefix('\u{feff}') {
                Some(body) => ("\u{feff}", body),
                None => ("", raw),
            };
            (format!("{bom}version = {SCHEMA_VERSION}\n{body}"), 1)
        }
        Some(toml::Value::Integer(version)) if *version == i64::from(SCHEMA_VERSION) => {
            (raw.to_owned(), 0)
        }
        Some(toml::Value::Integer(version)) => {
            return Err(ConfigError::UnsupportedVersion {
                file: SERVICE_FILE,
                found: *version,
            });
        }
        Some(_) => {
            // Let the typed parser report the type mismatch so the diagnostic
            // keeps the TOML span instead of a bare message.
            return match toml::from_str::<ServiceConfig>(raw) {
                Ok(_) => Err(ConfigError::parse_message(
                    SERVICE_FILE,
                    "version must be an integer",
                )),
                Err(error) => Err(ConfigError::parse(SERVICE_FILE, error, raw)),
            };
        }
    };

    let service: ServiceConfig = toml::from_str(&document)
        .map_err(|error| ConfigError::parse_shifted(SERVICE_FILE, error, &document, line_shift))?;

    Ok((service, warnings))
}
