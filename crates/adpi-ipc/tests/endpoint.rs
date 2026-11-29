//! Единый источник имени канала: одинаковый SID даёт одинаковый pipe,
//! разные SID изолированы.

use adpi_ipc::{pipe_name, LocalEndpoint, PIPE_NAME_PREFIX};

const OWNER: &str = "S-1-5-21-1111-2222-3333-1001";
const OTHER: &str = "S-1-5-21-4444-5555-6666-1002";

#[test]
fn same_owner_sid_yields_the_same_pipe_name() {
    let first = LocalEndpoint::new(OWNER).expect("valid SID");
    let second = LocalEndpoint::new(OWNER).expect("valid SID");

    assert_eq!(first, second);
    assert_eq!(first.pipe_name(), second.pipe_name());
    assert_eq!(first.pipe_name(), pipe_name(OWNER).unwrap());
    assert_eq!(first.pipe_name(), format!("{PIPE_NAME_PREFIX}{OWNER}"));
}

#[test]
fn different_owner_sids_yield_isolated_pipe_names() {
    let first = LocalEndpoint::new(OWNER).expect("valid SID");
    let second = LocalEndpoint::new(OTHER).expect("valid SID");

    assert_ne!(first.pipe_name(), second.pipe_name());
    assert!(first.pipe_name().contains(OWNER));
    assert!(second.pipe_name().contains(OTHER));
    assert_eq!(first.acl().owner_sid(), OWNER);
    assert_eq!(second.acl().owner_sid(), OTHER);
}

#[test]
fn endpoint_rejects_malformed_and_broad_sids() {
    assert!(LocalEndpoint::new("").is_err());
    assert!(LocalEndpoint::new("not-a-sid").is_err());
    assert!(LocalEndpoint::new("S-1-1-0").is_err());
    assert!(LocalEndpoint::new("S-1-5-11").is_err());
}
