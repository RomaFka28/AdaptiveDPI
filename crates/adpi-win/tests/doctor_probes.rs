//! Contract tests for the read-only doctor probes.
//!
//! The fake probe records how often doctor asks for each observation. The
//! production wiring must probe the service once per run and load the
//! configuration once, because a second SCM query and a second file read can
//! observe a different machine state and change the verdict.

use std::sync::atomic::{AtomicUsize, Ordering};

use adpi_win::doctor::{
    run, CheckStatus, ConfigCheck, ConfigObservation, ConflictReport, DoctorProbes, DriverCheck,
    FailOpenCheck, ServiceCheck,
};

#[derive(Debug, Default)]
struct CountingProbes {
    service: AtomicUsize,
    config: AtomicUsize,
    fail_open: AtomicUsize,
}

impl DoctorProbes for CountingProbes {
    fn service(&self) -> ServiceCheck {
        self.service.fetch_add(1, Ordering::Relaxed);
        ServiceCheck::Running
    }

    fn driver(&self) -> DriverCheck {
        DriverCheck::Unknown
    }

    fn config(&self) -> ConfigObservation {
        self.config.fetch_add(1, Ordering::Relaxed);
        ConfigObservation {
            check: ConfigCheck::Valid,
            queue_capacity: Some(64),
        }
    }

    fn conflicts(&self) -> ConflictReport {
        ConflictReport::default()
    }

    fn fail_open(&self, service: ServiceCheck, queue_capacity: Option<u32>) -> FailOpenCheck {
        self.fail_open.fetch_add(1, Ordering::Relaxed);
        assert_eq!(service, ServiceCheck::Running);
        assert_eq!(queue_capacity, Some(64));
        FailOpenCheck::AdapterNotRunning
    }
}

#[test]
fn doctor_probes_service_and_config_exactly_once_per_run() {
    let probes = CountingProbes::default();

    let report = run(&probes);

    assert_eq!(probes.service.load(Ordering::Relaxed), 1);
    assert_eq!(probes.config.load(Ordering::Relaxed), 1);
    assert_eq!(probes.fail_open.load(Ordering::Relaxed), 1);
    assert_eq!(report.config, ConfigCheck::Valid);
    assert_eq!(report.fail_open, FailOpenCheck::AdapterNotRunning);
    assert_ne!(report.fail_open.status(), CheckStatus::Ok);
}
