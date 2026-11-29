//! Тесты pure ACL policy named pipe.

use adpi_ipc::proto::{AclError, PipeAcl, ADMINISTRATORS_SID};

#[test]
fn acl_allows_only_owner_and_administrators() {
    let acl = PipeAcl::new("S-1-5-21-1001-2002-3003-1001").unwrap();
    assert_eq!(acl.owner_sid(), "S-1-5-21-1001-2002-3003-1001");
    assert_eq!(acl.administrators_sid(), ADMINISTRATORS_SID);
    assert!(acl.allows("S-1-5-21-1001-2002-3003-1001"));
    assert!(acl.allows(ADMINISTRATORS_SID));
    assert!(!acl.allows("S-1-5-21-other"));
    assert!(!acl.allows(""));
    assert_eq!(
        acl.allowed_sids(),
        vec!["S-1-5-21-1001-2002-3003-1001", ADMINISTRATORS_SID]
    );
}

#[test]
fn acl_rejects_empty_invalid_and_broad_owner_sids() {
    assert!(PipeAcl::new("").is_err());
    assert!(PipeAcl::new("not-a-sid").is_err());
    assert!(PipeAcl::new("S-1-1-0").is_err());
    assert!(PipeAcl::new("S-1-5-11").is_err());
}

#[test]
fn builtin_group_owner_sids_are_rejected() {
    for sid in [
        "S-1-5-32-544", // BUILTIN\Administrators
        "S-1-5-32-545", // BUILTIN\Users
        "S-1-5-32-546", // BUILTIN\Guests (the review also names Power Users)
        "S-1-5-32-547", // BUILTIN\Power Users
        "S-1-5-4",      // INTERACTIVE
        "S-1-5-113",    // LOCAL
        "S-1-2-1",      // CONSOLE LOGON
        "S-1-3-0",      // CREATOR OWNER
    ] {
        assert_eq!(
            PipeAcl::new(sid),
            Err(AclError::BroadOwner),
            "{sid} must not own the user pipe"
        );
    }
}

#[test]
fn owner_sid_is_canonicalized_before_comparison() {
    let acl = PipeAcl::new("S-1-5-21-0001-0002-0003-1001").expect("valid user SID");

    assert_eq!(acl.owner_sid(), "S-1-5-21-1-2-3-1001");
    assert!(acl.allows("S-1-5-21-1-2-3-1001"));
    assert!(
        acl.allows("s-1-5-21-0001-2-3-1001"),
        "textual forms of one SID must compare equal"
    );
    assert!(!acl.allows("S-1-5-21-1-2-3-1002"));
    assert_eq!(
        acl.allowed_sids(),
        vec!["S-1-5-21-1-2-3-1001", ADMINISTRATORS_SID]
    );
}

#[test]
fn malformed_and_oversized_sids_are_invalid() {
    for sid in [
        "S-1-5",
        "S-1-5-21-",
        "S-1-5-21-4294967296",
        "S-1-05x-21-1",
        "S-1-5-21--1",
        "S-2-5-21-1",
    ] {
        assert_eq!(
            PipeAcl::new(sid),
            Err(AclError::InvalidOwner),
            "{sid} must be rejected as malformed"
        );
    }
}
