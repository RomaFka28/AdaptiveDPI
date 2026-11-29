//! Installer/CLI contract shares the service pipe endpoint.

use adpi_cli::ServiceInstallPlan;
use adpi_ipc::LocalEndpoint;

const OWNER: &str = "S-1-5-21-1111-2222-3333-1001";
const OTHER: &str = "S-1-5-21-4444-5555-6666-1002";

#[test]
fn install_plan_and_service_agree_on_the_pipe_endpoint() {
    let plan = ServiceInstallPlan;
    let from_plan = plan.pipe_endpoint(OWNER).expect("valid SID");
    let from_service = LocalEndpoint::new(OWNER).expect("valid SID");

    assert_eq!(from_plan, from_service);
    assert_eq!(from_plan.pipe_name(), from_service.pipe_name());
    assert_eq!(from_plan.owner_sid(), OWNER);
}

#[test]
fn different_owner_sids_do_not_share_a_pipe() {
    let plan = ServiceInstallPlan;
    assert_ne!(
        plan.pipe_endpoint(OWNER).unwrap().pipe_name(),
        plan.pipe_endpoint(OTHER).unwrap().pipe_name()
    );
    assert!(plan.pipe_endpoint("S-1-1-0").is_err());
}

#[test]
fn plan_endpoint_is_the_canonical_local_pipe_name() {
    let plan = ServiceInstallPlan;
    let endpoint = plan.pipe_endpoint(OWNER).expect("valid SID");

    assert_eq!(
        endpoint.pipe_name(),
        adpi_ipc::pipe_name(OWNER).expect("valid SID")
    );
    assert!(
        endpoint.pipe_name().starts_with(r"\\.\pipe\AdaptiveDPI."),
        "{}",
        endpoint.pipe_name()
    );
    assert!(!endpoint.pipe_name().to_ascii_lowercase().contains("tcp"));
}

#[test]
fn invalid_owner_sids_never_produce_a_pipe_endpoint() {
    let plan = ServiceInstallPlan;
    assert!(plan.pipe_endpoint("").is_err());
    assert!(plan.pipe_endpoint("owner").is_err());
    assert!(plan.pipe_endpoint("S-1-5-11").is_err());
}
