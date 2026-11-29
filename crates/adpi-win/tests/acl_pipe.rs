//! Real DACL checks for the named pipe server.
//!
//! The security descriptor is applied by `CreateNamedPipeW` and then read back
//! from the actual kernel object, so the test proves the deployed ACL rather
//! than only the SDDL string.

#![cfg(windows)]

use adpi_ipc::{LocalEndpoint, PipeAcl};
use adpi_win::ipc_server::{
    current_user_sid, pipe_name, security_descriptor_sddl, PipeServer, DEFAULT_MAX_INSTANCES,
};

fn acl() -> PipeAcl {
    PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL")
}

fn test_name() -> String {
    format!(
        r"\\.\pipe\AdaptiveDPI.{}.acl.{}",
        current_user_sid().expect("current user SID"),
        std::process::id()
    )
}

#[test]
fn sddl_grants_only_the_owner_and_administrators() {
    let acl = acl();
    let sddl = security_descriptor_sddl(&acl);

    assert!(sddl.starts_with("D:P"), "DACL must be protected: {sddl}");
    assert!(sddl.contains(acl.owner_sid()));
    assert!(sddl.contains("S-1-5-32-544"));

    for broad in ["WD", "AU", "BU", "AN", "BG", "IU", "SU"] {
        assert!(
            !sddl.contains(&format!(";;;{broad})")),
            "broad SID {broad} leaked into {sddl}"
        );
    }
}

#[test]
fn bound_pipe_dacl_contains_exactly_two_allowed_entries() {
    let acl = acl();
    let server = PipeServer::bind_with_name(&test_name(), acl.clone(), DEFAULT_MAX_INSTANCES)
        .expect("pipe instance is created");

    let dacl = server.dacl().expect("DACL is readable");

    assert!(dacl.protected, "inherited ACEs must be excluded");
    assert_eq!(dacl.ace_count, 2);
    assert_eq!(
        dacl.sids,
        vec![acl.owner_sid().to_owned(), "S-1-5-32-544".to_owned()]
    );
}

#[test]
fn pipe_name_rejects_broad_or_malformed_owner_sids() {
    assert!(pipe_name("S-1-1-0").is_err());
    assert!(pipe_name("S-1-5-11").is_err());
    assert!(pipe_name("").is_err());
    assert!(pipe_name("not-a-sid").is_err());
}

#[test]
fn ipc_source_contains_no_network_listener_or_driver_call() {
    let source = include_str!("../src/ipc_server.rs");

    for forbidden in [
        "TcpListener",
        "TcpStream",
        "UdpSocket",
        "ws2_32",
        "WinDivert",
    ] {
        assert!(
            !source.contains(forbidden),
            "ipc_server.rs must stay local to named pipes: found {forbidden}"
        );
    }
}

#[test]
fn service_bind_uses_the_shared_endpoint_name() {
    let sid = current_user_sid().expect("current user SID");
    let server = PipeServer::bind(
        PipeAcl::new(sid.clone()).expect("valid ACL"),
        DEFAULT_MAX_INSTANCES,
    )
    .expect("canonical pipe binds");

    assert_eq!(
        server.name(),
        LocalEndpoint::new(sid).expect("valid SID").pipe_name()
    );
}
