//! Contract tests for the Windows SCM backend.
//!
//! The default suite is offline. The ignored maintenance-window checks only
//! read the installed service's configuration after an operator action.

#![cfg(windows)]

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use windows_service::service::{
    ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
};

use adpi_win::service_manager::{ServiceStartMode, ServiceState};
use adpi_win::service_manager_windows::{
    manager_access, map_service_state, new_service_recovery, service_autostart, service_info,
    ManagerScope, ScmServiceState, ServiceErrorControl, ServiceManagerAccess, ServiceStartType,
    ServiceType,
};

fn empty_policy() -> ServiceFailureActions {
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::ZERO),
        reboot_msg: None,
        command: None,
        actions: None,
    }
}

#[test]
fn new_service_recovers_only_twice_after_process_crashes() {
    let policy = new_service_recovery(&empty_policy(), false).expect("fresh registration");
    assert_eq!(
        policy.reset_period,
        ServiceFailureResetPeriod::After(Duration::from_secs(86_400))
    );
    assert_eq!(policy.command, None);
    assert_eq!(policy.reboot_msg, None);
    assert_eq!(
        policy.actions.unwrap(),
        [
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10)
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(60)
            },
            ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::ZERO
            },
        ]
    );
}

#[test]
fn external_recovery_settings_are_preserved_even_if_restarts_are_disabled() {
    assert!(new_service_recovery(&empty_policy(), true).is_none());
    for existing in [
        ServiceFailureActions {
            actions: Some(vec![ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::ZERO,
            }]),
            ..empty_policy()
        },
        ServiceFailureActions {
            command: Some("custom".into()),
            ..empty_policy()
        },
        ServiceFailureActions {
            reboot_msg: Some("notice".into()),
            ..empty_policy()
        },
        ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::Never,
            ..empty_policy()
        },
    ] {
        assert!(new_service_recovery(&existing, false).is_none());
    }
}

/// Run after fresh setup, explicit disable, ordinary start and reinstall with
/// autostart off. Each step must independently report manual start in SCM.
#[test]
#[ignore = "requires an approved maintenance window and an elevated SCM read"]
fn scm_reports_demand_after_fresh_install_or_explicit_disable() {
    assert_eq!(service_autostart(None), Ok(ServiceStartMode::Demand));
}

/// Run after enabling autostart, then again after ordinary start and reinstall.
#[test]
#[ignore = "requires an approved maintenance window and an elevated SCM read"]
fn scm_reports_delayed_auto_after_opt_in() {
    assert_eq!(service_autostart(None), Ok(ServiceStartMode::DelayedAuto));
}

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
