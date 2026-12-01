//! WinDivert service state and the read-only reader port.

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
    /// Raw `dwStartType` value seen by the reader, or `None` when no config
    /// was available. Unknown SCM values stay distinguishable here instead
    /// of collapsing into `Unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_start_type: Option<u32>,
}

impl ServiceObservation {
    /// Builds an observation from a state alone (used by read-only fakes).
    #[must_use]
    pub const fn new(state: WindivertState) -> Self {
        Self {
            state,
            start_type: ServiceStartType::Unknown,
            image_path: None,
            raw_start_type: None,
        }
    }

    /// True when the start type, raw start-type value and image path match
    /// another observation. Raw values are compared so two unknown SCM
    /// start types never match each other blindly.
    #[must_use]
    pub fn config_matches(&self, other: &Self) -> bool {
        self.start_type == other.start_type
            && self.raw_start_type == other.raw_start_type
            && self.image_path == other.image_path
    }
}

/// Action a restorer took to return the foreign service to its journaled
/// observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreAction {
    /// The service already matched the journal; nothing was changed.
    None,
    /// The journaled service was stopped by the window and was started again.
    Start,
    /// A service running when the journal expects it stopped was stopped.
    Stop,
    /// A window-created service (pre-window baseline `Absent`) whose current
    /// image path verified as the window install-root SYS was stopped and
    /// deleted, returning the machine to the journaled `Absent` baseline.
    Delete,
    /// The service no longer matches the journal and was deliberately left
    /// untouched (a changed or removed foreign driver is never rewritten,
    /// and a present service whose image path is not the window install-root
    /// SYS is never deleted).
    Refused,
    /// A restore attempt ran but the service did not reach the journal state.
    Failed,
}

impl RestoreAction {
    /// Stable text used in evidence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Delete => "delete",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }

    /// True when the restorer changed the service.
    #[must_use]
    pub const fn is_mutation(self) -> bool {
        matches!(self, Self::Start | Self::Stop | Self::Delete)
    }
}

/// Outcome of one restore attempt against the pre-window journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    /// Service name the journal entry describes.
    pub service: String,
    /// What the restorer did.
    pub action: RestoreAction,
    /// Observation immediately before the restore attempt.
    pub before: ServiceObservation,
    /// Final observation after the attempt.
    pub after: ServiceObservation,
    /// Start/stop polls attempted; zero when nothing was changed.
    pub attempts: u32,
    /// Explanation for [`RestoreAction::Refused`] / [`RestoreAction::Failed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RestoreOutcome {
    /// True when the final observation equals the journaled baseline.
    #[must_use]
    pub fn matches_baseline(&self, baseline: &ServiceObservation) -> bool {
        self.after.state == baseline.state && self.after.config_matches(baseline)
    }
}

/// Restores a foreign service to the journaled pre-window observation.
///
/// The restorer may start or stop the journaled service. It may also delete
/// the service, but only when the pre-window baseline is `Absent` and the
/// currently registered image path verifies as the window install-root SYS
/// (the only service the window itself could have created). It must never
/// rewrite an image path or start type, delete a foreign service, or touch
/// another service. A configuration change, a vanished journaled service, or
/// a present service with a foreign image path is reported as a refusal so
/// the window fails with the journal attached instead of repairing blindly.
pub trait StateRestorer {
    /// Compares the current service with `baseline` and restores its state.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the current state cannot be read at all.
    /// A refusal or a restore that did not reach the baseline is reported as
    /// a [`RestoreOutcome`] with the matching action, never as an error.
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String>;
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

    #[test]
    fn config_compares_raw_start_type_values() {
        let mut left = ServiceObservation {
            state: WindivertState::Running,
            start_type: ServiceStartType::Unknown,
            image_path: None,
            raw_start_type: Some(7),
        };
        let mut right = left.clone();
        assert!(left.config_matches(&right));
        // Two unknown start types with different raw values must not match:
        // the journal would otherwise claim an unchanged foreign driver.
        right.raw_start_type = Some(9);
        assert!(!left.config_matches(&right));
        right.raw_start_type = left.raw_start_type;
        assert!(left.config_matches(&right));
        left.raw_start_type = None;
        assert!(!left.config_matches(&right));
    }
}
