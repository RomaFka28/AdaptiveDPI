//! owner.sid is trusted only when its owner and write ACL are installer-owned.

#![cfg(windows)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use adpi_win::ipc_server::current_user_sid;
use adpi_win::owner_file::{
    owner_file_acl_is_trusted, read_owner_sid, FileAce, OwnerFileError, OwnerFilePolicy,
};

fn temp_path(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "adpi-owner-{}-{}-{tag}.sid",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn trusted_policy() -> OwnerFilePolicy {
    OwnerFilePolicy::new([
        current_user_sid().expect("current user SID"),
        "S-1-5-32-544".to_owned(),
        "S-1-5-18".to_owned(),
    ])
}

#[test]
fn installer_file_with_a_trusted_owner_is_read_and_trimmed() {
    let path = temp_path("trusted");
    std::fs::write(&path, "  S-1-5-21-1111-2222-3333-1001\r\n").expect("fixture is written");

    let sid = read_owner_sid(&path, &trusted_policy()).expect("trusted file is read");
    assert_eq!(sid, "S-1-5-21-1111-2222-3333-1001");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn file_owned_by_another_principal_is_not_trusted() {
    let path = temp_path("untrusted-owner");
    std::fs::write(&path, "S-1-5-21-1111-2222-3333-1001").expect("fixture is written");

    let policy = OwnerFilePolicy::new(["S-1-5-21-0000-0000-0000-9999"]);
    let error = read_owner_sid(&path, &policy).expect_err("foreign owner is rejected");
    assert!(
        matches!(error, OwnerFileError::UntrustedOwner(_)),
        "expected UntrustedOwner, got {error:?}"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn write_aces_must_target_a_trusted_principal() {
    let policy = OwnerFilePolicy::new(["S-1-5-18", "S-1-5-32-544"]);
    let read_only_users = FileAce {
        sid: "S-1-5-32-545".to_owned(),
        mask: 0x0000_0001,
    };
    let system_write = FileAce {
        sid: "S-1-5-18".to_owned(),
        mask: 0x4000_0000,
    };
    assert!(
        owner_file_acl_is_trusted("S-1-5-18", &[read_only_users, system_write], &policy).is_ok()
    );

    let everyone_write = FileAce {
        sid: "S-1-1-0".to_owned(),
        mask: 0x4000_0000,
    };
    let error = owner_file_acl_is_trusted("S-1-5-18", &[everyone_write], &policy)
        .expect_err("writable-by-Everyone ACL is rejected");
    assert!(
        matches!(error, OwnerFileError::UntrustedAcl { .. }),
        "expected UntrustedAcl, got {error:?}"
    );
}

#[test]
fn missing_file_is_an_io_error() {
    let path = temp_path("missing");
    let error = read_owner_sid(&path, &OwnerFilePolicy::default()).expect_err("missing file fails");
    assert!(
        matches!(error, OwnerFileError::Io(_)),
        "expected Io, got {error:?}"
    );
}

#[test]
fn invalid_utf8_is_rejected() {
    let path = temp_path("not-utf8");
    std::fs::write(&path, [0xff, 0xfe, 0xfd]).expect("fixture is written");

    let error = read_owner_sid(&path, &trusted_policy()).expect_err("binary file is rejected");
    assert!(
        matches!(&error, OwnerFileError::Io(message) if message == "owner.sid is not valid UTF-8"),
        "expected invalid UTF-8, got {error:?}"
    );

    let _ = std::fs::remove_file(&path);
}
