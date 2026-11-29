//! Тесты pure ACL policy named pipe.

use adpi_ipc::proto::PipeAcl;

#[test]
fn acl_allows_only_owner_and_administrators() {
    let acl = PipeAcl::new("S-1-5-21-owner", "S-1-5-32-544");
    assert!(acl.allows("S-1-5-21-owner"));
    assert!(acl.allows("S-1-5-32-544"));
    assert!(!acl.allows("S-1-5-21-other"));
    assert!(!acl.allows(""));
}

#[test]
fn acl_rejects_empty_identities() {
    let acl = PipeAcl::new("", "");
    assert!(!acl.allows(""));
    assert!(!acl.allows("S-1-5-32-544"));
}
