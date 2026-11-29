//! Contract tests for the Windows SCM backend.
//!
//! Only the pure registration data and the SCM state translation are exercised:
//! the test process never opens, creates, starts, stops or deletes a service, so
//! it needs neither administrator rights nor a service entry in the SCM database.

#![cfg(windows)]

use std::ffi::OsString;
use std::path::Path;

use adpi_win::service_manager::ServiceState;
use adpi_win::service_manager_windows::{
    manager_access, map_service_state, service_info, ManagerScope, ScmServiceState,
    ServiceErrorControl, ServiceManagerAccess, ServiceStartType, ServiceType,
};

#[test]
fn existing_service_operations_request_connect_only() {
    assert_eq!(
        manager_access(ManagerScope::Existing),
        ServiceManagerAccess::CONNECT
    );
    assert!(!manager_access(ManagerScope::Existing).contains(ServiceManagerAccess::CREATE_SERVICE));
}

#[test]
fn registration_requests_connect_and_create_service() {
    assert_eq!(
        manager_access(ManagerScope::Create),
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE
    );
}

#[test]
fn service_info_registers_adaptive_dpi_as_own_process_demand_service() {
    let executable = Path::new(r"C:\Program Files\AdaptiveDPI\adpi-service.exe");

    let info = service_info(executable);

    assert_eq!(info.name, OsString::from("AdaptiveDPI"));
    assert_eq!(info.display_name, OsString::from("AdaptiveDPI"));
    assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
    assert_eq!(info.start_type, ServiceStartType::OnDemand);
    assert_eq!(info.error_control, ServiceErrorControl::Normal);
    assert!(
        info.launch_arguments.is_empty(),
        "the SCM starts no arguments"
    );
    assert!(
        info.dependencies.is_empty(),
        "the service has no dependencies"
    );
    assert_eq!(info.account_password, None);
}

#[test]
fn service_info_runs_as_local_system_when_account_is_absent() {
    let info = service_info(Path::new(r"C:\AdaptiveDPI\adpi-service.exe"));

    assert_eq!(info.account_name, None, "None means LocalSystem");
}

#[test]
fn service_info_keeps_the_executable_path_unchanged() {
    let executable = Path::new(r"C:\Program Files\Adaptive DPI\adpi-service.exe");

    let info = service_info(executable);

    assert_eq!(info.executable_path, executable);
    assert_eq!(
        info.executable_path,
        Path::new(r"C:\Program Files\Adaptive DPI\adpi-service.exe")
    );
}

#[test]
fn pending_states_keep_their_direction() {
    assert_eq!(
        map_service_state(ScmServiceState::StartPending),
        ServiceState::StartPending
    );
    assert_eq!(
        map_service_state(ScmServiceState::StopPending),
        ServiceState::StopPending
    );
}

#[test]
fn every_scm_state_maps_to_the_control_plane_state() {
    let cases = [
        (ScmServiceState::Stopped, ServiceState::Stopped),
        (ScmServiceState::StartPending, ServiceState::StartPending),
        (ScmServiceState::StopPending, ServiceState::StopPending),
        (ScmServiceState::Running, ServiceState::Running),
        (
            ScmServiceState::ContinuePending,
            ServiceState::ContinuePending,
        ),
        (ScmServiceState::PausePending, ServiceState::PausePending),
        (ScmServiceState::Paused, ServiceState::Paused),
    ];

    for (scm, expected) in cases {
        assert_eq!(map_service_state(scm), expected, "state {scm:?}");
    }
}

#[test]
fn scm_states_never_map_to_not_installed() {
    // NotInstalled is a controller-level observation for a missing service, not
    // an SCM state: a live SCM handle always reports one of the seven states.
    for scm in [
        ScmServiceState::Stopped,
        ScmServiceState::StartPending,
        ScmServiceState::StopPending,
        ScmServiceState::Running,
        ScmServiceState::ContinuePending,
        ScmServiceState::PausePending,
        ScmServiceState::Paused,
    ] {
        assert_ne!(map_service_state(scm), ServiceState::NotInstalled);
    }
}
