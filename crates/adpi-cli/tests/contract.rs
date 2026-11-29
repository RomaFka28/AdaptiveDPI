//! CLI execution and safety-plan contracts.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_cli::{parse, run_with_transport, ExitCode, ServiceInstallPlan, ServiceUninstallPlan};
use adpi_ipc::transport::MemoryTransport;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir() -> std::path::PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("adpi-cli-test-{}-{id}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn status_without_service_returns_runtime_error_not_panic() {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let cli = parse(["adpi", "status"]).unwrap();
    assert_eq!(run_with_transport(&cli, &mut transport), ExitCode::Runtime);
}

#[test]
fn malformed_config_returns_usage_exit_code_two() {
    let dir = temp_dir();
    fs::write(dir.join("service.toml"), "not valid toml").unwrap();
    fs::write(
        dir.join("domains.toml"),
        "version = 1
",
    )
    .unwrap();
    fs::write(
        dir.join("strategies.toml"),
        "version = 1
",
    )
    .unwrap();
    let cli = parse(["adpi", "config", "validate", dir.to_str().unwrap()]).unwrap();
    assert_eq!(
        run_with_transport(&cli, &mut MemoryTransport::pair().0),
        ExitCode::Usage
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn install_and_uninstall_plans_do_not_touch_foreign_components() {
    let install = ServiceInstallPlan::default();
    assert_eq!(install.service_name, "AdaptiveDPI");
    assert!(install.demand_start);
    assert!(!install.install_windivert);

    let uninstall = ServiceUninstallPlan::default();
    assert!(!uninstall.remove_windivert);
    assert!(!uninstall.remove_zapret);
    assert!(!uninstall.remove_routes);
    assert!(!uninstall.remove_dns);
}
