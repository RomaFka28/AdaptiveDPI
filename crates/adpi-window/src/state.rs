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

/// Read-only state source.
///
/// The production implementation queries the local SCM without changing it;
/// tests provide a fake. A read error is fatal for the window because the
/// transition journal would otherwise claim an unknown baseline.
pub trait StateReader {
    /// Reads the current state.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the state cannot be observed.
    fn read(&self) -> Result<WindivertState, String>;
}
