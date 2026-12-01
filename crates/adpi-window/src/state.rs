//! WinDivert service state and the read-only reader port.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// SCM service name of the official WinDivert driver service.
///
/// The orchestrator and evidence validation gate on this same constant so a
/// status document for any other service can never prove this window's pipeline.
pub const WINDIVERT_SERVICE_NAME: &str = "WinDivert";

/// Observed state of the foreign WinDivert service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindivertState {
    /// The service is registered and running.
    Running,
    /// The service is registered but not running.
    NotRunning,
    /// The service is not registered.
    Absent,
}

impl WindivertState {
    /// Stable text used in journals, evidence and messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::NotRunning => "not_running",
            Self::Absent => "absent",
        }
    }
}

impl fmt::Display for WindivertState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// SCM start type observed with `QueryServiceConfigW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    /// Boot-start driver.
    Boot,
    /// System-start driver.
    System,
    /// Automatic start.
    Automatic,
    /// Manual (demand) start.
    Manual,
    /// Disabled service.
    Disabled,
    /// Value not known to this build; the raw value is journaled as text.
    Unknown,
}

impl ServiceStartType {
    /// Maps an SCM `dwStartType` value; unknown values stay visible as
    /// `Unknown` rather than being silently coerced to a known type.
    #[must_use]
    pub const fn from_raw(value: u32) -> Self {
        match value {
            0 => Self::Boot,
            1 => Self::System,
            2 => Self::Automatic,
            3 => Self::Manual,
            4 => Self::Disabled,
            _ => Self::Unknown,
        }
    }

    /// Stable text used in journals and evidence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::System => "system",
            Self::Automatic => "automatic",
            Self::Manual => "manual",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ServiceStartType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One read-only service observation: state plus the configured start type
/// and image path. Both are journaled so a foreign driver can be identified
/// and restored instead of merely compared by name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceObservation {
    /// Current service state.
    pub state: WindivertState,
    /// SCM start type, or `Unknown` when no config was available.
    pub start_type: ServiceStartType,
    /// SCM image path, or `None` for an absent/unreadable service.
    pub image_path: Option<String>,
    /// Raw start-type values seen by the reader, for unknown SCM values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub raw_start_types: BTreeMap<String, u32>,
}

impl ServiceObservation {
    /// Builds an observation from a state alone (used by read-only fakes).
    #[must_use]
    pub const fn new(state: WindivertState) -> Self {
        Self {
            state,
            start_type: ServiceStartType::Unknown,
            image_path: None,
            raw_start_types: BTreeMap::new(),
        }
    }

    /// True when the start type and image path match another observation.
    #[must_use]
    pub fn config_matches(&self, other: &Self) -> bool {
        self.start_type == other.start_type && self.image_path == other.image_path
    }
}

/// Read-only state source.
///
/// The production implementation queries the local SCM without changing it;
/// tests provide a fake. A read error is fatal for the window because the
/// transition journal would otherwise claim an unknown baseline.
pub trait StateReader {
    /// Reads state, start type and image path without changing the service.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the state cannot be observed.
    fn read(&self) -> Result<ServiceObservation, String>;
}

#[cfg(test)]
mod tests {
    use super::{ServiceObservation, ServiceStartType, WindivertState};

    #[test]
    fn start_types_map_from_scm_values() {
        assert_eq!(ServiceStartType::from_raw(0), ServiceStartType::Boot);
        assert_eq!(ServiceStartType::from_raw(1), ServiceStartType::System);
        assert_eq!(ServiceStartType::from_raw(2), ServiceStartType::Automatic);
        assert_eq!(ServiceStartType::from_raw(3), ServiceStartType::Manual);
        assert_eq!(ServiceStartType::from_raw(4), ServiceStartType::Disabled);
        assert_eq!(ServiceStartType::from_raw(99), ServiceStartType::Unknown);
    }

    #[test]
    fn config_compares_start_type_and_image_path() {
        let mut left = ServiceObservation::new(WindivertState::Running);
        let mut right = left.clone();
        assert!(left.config_matches(&right));
        left.image_path = Some("C:\\drivers\\WinDivert64.sys".to_owned());
        assert!(!left.config_matches(&right));
        right.image_path = left.image_path.clone();
        assert!(left.config_matches(&right));
        left.start_type = ServiceStartType::Manual;
        assert!(!left.config_matches(&right));
    }
}
