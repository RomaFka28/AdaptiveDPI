//! Тесты pure ACL policy named pipe.

use adpi_ipc::proto::{PipeAcl, ADMINISTRATORS_SID};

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
