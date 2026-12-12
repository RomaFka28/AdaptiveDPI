//! Real DACL checks for the named pipe server.
//!
//! The security descriptor is applied by `CreateNamedPipeW` and then read back
//! from the actual kernel object, so the test proves the deployed ACL rather
//! than only the SDDL string.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};

use adpi_ipc::{LocalEndpoint, PipeAcl};
use adpi_win::ipc_server::{
    current_user_sid, pipe_name, security_descriptor_sddl, validate_owner_is_user_sid,
    verify_pipe_dacl, IpcServerError, PipeServer, WindowsPipeClient, DEFAULT_MAX_INSTANCES,
};

fn acl() -> PipeAcl {
    PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL")
}

fn unique_name(tag: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!(
        r"\\.\pipe\AdaptiveDPI.{}.{tag}.{}.{}",
        current_user_sid().expect("current user SID"),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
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
    let server =
        PipeServer::bind_with_name(&unique_name("dacl"), acl.clone(), DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");

    let dacl = server.dacl().expect("DACL is readable");

    assert!(dacl.protected, "inherited ACEs must be excluded");
    assert_eq!(dacl.ace_count, 2);
    verify_pipe_dacl(&dacl, &acl)
        .expect("the kernel owner and exact DACL satisfy the pipe trust policy");
    assert_eq!(
        dacl.sids,
        vec![acl.owner_sid().to_owned(), "S-1-5-32-544".to_owned()]
    );
}

#[test]
fn binding_an_occupied_name_reports_the_conflict() {
    let name = unique_name("occupied");
    let first = PipeServer::bind_with_name(&name, acl(), DEFAULT_MAX_INSTANCES)
        .expect("first instance is created");

    let error = match PipeServer::bind_with_name(&name, acl(), DEFAULT_MAX_INSTANCES) {
        Ok(_) => panic!("the canonical name is already occupied"),
        Err(error) => error,
    };
    assert!(
        matches!(error, IpcServerError::NameInUse { .. }),
        "expected NameInUse diagnostics, got {error:?}"
    );

    drop(first);
}

#[test]
fn client_verifies_the_connected_pipe_owner_and_dacl() {
    let sid = current_user_sid().expect("current user SID");

    let good_name = unique_name("verified");
    let _good = PipeServer::bind_with_name(&good_name, acl(), DEFAULT_MAX_INSTANCES)
        .expect("pipe instance is created");
    let client = WindowsPipeClient::connect_name_verified(&good_name, &sid)
        .expect("the owning SID is accepted");
    drop(client);

    let squatted_name = unique_name("squatted");
    let _squatted = PipeServer::bind_with_name(&squatted_name, acl(), DEFAULT_MAX_INSTANCES)
        .expect("pipe instance is created");
    let error = match WindowsPipeClient::connect_name_verified(
        &squatted_name,
        "S-1-5-21-4444-5555-6666-1002",
    ) {
        Ok(_) => panic!("a different owner must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, IpcServerError::DaclMismatch(_)),
        "expected a DACL mismatch, got {error:?}"
    );
}

#[test]
fn client_pins_the_server_process_image() {
    let name = unique_name("server-process");
    let _server = PipeServer::bind_with_name(&name, acl(), DEFAULT_MAX_INSTANCES)
        .expect("pipe instance is created");
    let client = WindowsPipeClient::connect_name(&name).expect("client connects");

    let image = std::env::current_exe().expect("test image");
    let pid = client
        .verify_server_process(&image, false)
        .expect("the test process is the server");
    assert_eq!(pid, std::process::id());

    let foreign = image.with_file_name("not-the-server.exe");
    let error = client
        .verify_server_process(&foreign, false)
        .expect_err("a different image is rejected");
    assert!(
        matches!(error, IpcServerError::ServerProcess(_)),
        "expected a server-process mismatch, got {error:?}"
    );
}

#[test]
fn explicit_owner_sids_must_be_user_accounts() {
    let sid = current_user_sid().expect("current user SID");
    validate_owner_is_user_sid(&sid).expect("the test account resolves to a user");

    for group in ["S-1-5-32-544", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-11"] {
        let error = validate_owner_is_user_sid(group).expect_err("group SIDs are rejected");
        assert!(
            matches!(error, IpcServerError::NotUserSid(_)),
            "expected NotUserSid for {group}, got {error:?}"
        );
    }
}

#[test]
fn pipe_name_rejects_broad_group_or_malformed_owner_sids() {
    for sid in [
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-544",
        "S-1-5-32-545",
        "S-1-5-32-546",
        "",
        "not-a-sid",
    ] {
        assert!(pipe_name(sid).is_err(), "{sid} must not own a pipe");
    }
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
    let server = match PipeServer::bind(
        PipeAcl::new(sid.clone()).expect("valid ACL"),
        DEFAULT_MAX_INSTANCES,
    ) {
        Ok(server) => server,
        Err(error @ IpcServerError::NameInUse { .. }) => {
            // A running service owns the canonical pipe on this machine;
            // the bind assertion only applies where no service is live.
            eprintln!("skip: canonical pipe already bound by a live service ({error})");
            return;
        }
        Err(error) => panic!("canonical pipe binds: {error:?}"),
    };

    assert_eq!(
        server.name(),
        LocalEndpoint::new(sid).expect("valid SID").pipe_name()
    );
}
