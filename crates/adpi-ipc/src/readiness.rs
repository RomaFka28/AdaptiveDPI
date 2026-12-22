//! Service status fields used to establish readiness from an IPC response.

use serde::Deserialize;

/// Required readiness fields from the extensible service status document.
#[derive(Debug, Deserialize)]
pub struct ServiceReadiness {
    /// Service lifecycle state.
    pub state: String,
    /// Pipeline attachment state.
    pub pipeline: String,
    /// Whether the service has reported a fatal condition.
    pub fatal: bool,
    /// Running service version, absent in older services.
    pub version: Option<String>,
}

impl ServiceReadiness {
    /// Returns true only for a running, attached service without a fatal condition.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state == "running" && self.pipeline == "attached" && !self.fatal
    }

    /// Returns true when the running service reports the expected version.
    #[must_use]
    pub fn matches_version(&self, expected: &str) -> bool {
        self.version.as_deref() == Some(expected)
    }

    /// Returns true only when the expected deployment is operational.
    #[must_use]
    pub fn is_deployment_ready(&self, expected: &str) -> bool {
        self.is_ready() && self.matches_version(expected)
    }
}

#[cfg(test)]
mod tests {
    use super::ServiceReadiness;

    #[test]
    fn deployment_requires_healthy_service_and_expected_version() {
        for (document, expected) in [
            (
                r#"{"state":"running","pipeline":"attached","fatal":false,"version":"2.0"}"#,
                true,
            ),
            (
                r#"{"state":"running","pipeline":"attached","fatal":false,"version":"1.0"}"#,
                false,
            ),
            (
                r#"{"state":"running","pipeline":"attached","fatal":false}"#,
                false,
            ),
            (
                r#"{"state":"running","pipeline":"detached","fatal":false,"version":"2.0"}"#,
                false,
            ),
            (
                r#"{"state":"running","pipeline":"attached","fatal":true,"version":"2.0"}"#,
                false,
            ),
            (
                r#"{"state":"stopped","pipeline":"attached","fatal":false,"version":"2.0"}"#,
                false,
            ),
        ] {
            let status: ServiceReadiness = serde_json::from_str(document).unwrap();
            assert_eq!(status.is_deployment_ready("2.0"), expected, "{document}");
        }
    }
}
