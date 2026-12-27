//! Integration tests for opt-in full-tunnel VPN auto-pause in `ServiceApp`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use adpi_config::{FileConfigStore, SystemClock};
use adpi_ipc::{Command, Request, PROTOCOL_VERSION};
use adpi_service::app::{dispatch, MaintenanceControl};
use adpi_service::ServiceApp;
use adpi_win::vpn::VpnProbeReport;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn config_dir(vpn_auto_pause: bool) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("adpi-vpn-auto-pause-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let mut service = std::fs::read_to_string(repo_root.join("config/service.toml")).unwrap();
    if vpn_auto_pause {
        service = service.replace(
            "auto_switch = false",
            "auto_switch = false\nvpn_auto_pause = true",
        );
    }
    std::fs::write(dir.join("service.toml"), service).unwrap();
    std::fs::copy(
        repo_root.join("config/domains.toml"),
        dir.join("domains.toml"),
    )
    .unwrap();
    std::fs::copy(
        repo_root.join("config/strategies.toml"),
        dir.join("strategies.toml"),
    )
    .unwrap();
    dir
}

fn status(app: &ServiceApp) -> serde_json::Value {
    dispatch(
        app,
        &Request {
            version: PROTOCOL_VERSION,
            request_id: 1,
            command: Command::Status,
        },
    )
    .result
    .expect("status ok")
}

fn vpn_report() -> VpnProbeReport {
    VpnProbeReport {
        checked: true,
        clash_verge_adapters: Vec::new(),
        vpn_adapters: vec!["WireGuard Tunnel".to_owned()],
        best_route_via_vpn: true,
        best_route_via_clash: false,
    }
}

fn clash_report() -> VpnProbeReport {
    VpnProbeReport {
        checked: true,
        clash_verge_adapters: vec!["Mihomo".to_owned()],
        vpn_adapters: Vec::new(),
        best_route_via_vpn: false,
        best_route_via_clash: true,
    }
}

fn clear_report() -> VpnProbeReport {
    VpnProbeReport {
        checked: true,
        clash_verge_adapters: Vec::new(),
        vpn_adapters: Vec::new(),
        best_route_via_vpn: false,
        best_route_via_clash: false,
    }
}

#[derive(Default)]
struct RecordingMaintenance {
    calls: Mutex<Vec<&'static str>>,
}

impl MaintenanceControl for RecordingMaintenance {
    fn pause(&self) -> Result<(), String> {
        self.calls.lock().unwrap().push("pause");
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        self.calls.lock().unwrap().push("resume");
        Ok(())
    }
}

#[test]
fn disabled_by_default_does_not_pause_on_vpn() {
    let dir = config_dir(false);
    let store = Arc::new(FileConfigStore::open(&dir, Arc::new(SystemClock::new())).unwrap());
    let app = ServiceApp::new(None).with_config_store(store);
    app.service_start().unwrap();

    app.apply_vpn_probe(&vpn_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(false));
    assert_eq!(s["vpn_auto_pause"]["enabled"], serde_json::json!(false));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(false));
    assert_eq!(s["vpn_auto_pause"]["vpn_detected"], serde_json::json!(true));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enabled_pauses_on_full_tunnel_vpn_and_resumes_when_gone() {
    let dir = config_dir(true);
    let store = Arc::new(FileConfigStore::open(&dir, Arc::new(SystemClock::new())).unwrap());
    let app = ServiceApp::new(None).with_config_store(store);
    app.service_start().unwrap();

    // Clash Verge alone must never pause.
    app.apply_vpn_probe(&clash_report());
    assert_eq!(status(&app)["paused"], serde_json::json!(false));

    // Unchecked probe must not change state.
    app.apply_vpn_probe(&VpnProbeReport::default());
    assert_eq!(status(&app)["paused"], serde_json::json!(false));

    // Full-tunnel VPN pauses automatically.
    app.apply_vpn_probe(&vpn_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(true));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(true));
    assert_eq!(s["vpn_auto_pause"]["vpn_detected"], serde_json::json!(true));

    // VPN gone -> resumes automatically.
    app.apply_vpn_probe(&clear_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(false));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manual_pause_is_never_overwritten_by_vpn_probe() {
    let dir = config_dir(true);
    let store = Arc::new(FileConfigStore::open(&dir, Arc::new(SystemClock::new())).unwrap());
    let app = ServiceApp::new(None).with_config_store(store);
    let maintenance = Arc::new(RecordingMaintenance::default());
    app.attach_maintenance(maintenance.clone());
    app.service_start().unwrap();

    // Manual pause via IPC.
    dispatch(
        &app,
        &Request {
            version: PROTOCOL_VERSION,
            request_id: 2,
            command: Command::Pause,
        },
    )
    .result
    .unwrap();
    app.service_pause().unwrap();

    // VPN appears then disappears -> must stay manually paused.
    app.apply_vpn_probe(&vpn_report());
    app.apply_vpn_probe(&clear_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(true));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(false));
    assert_eq!(*maintenance.calls.lock().unwrap(), vec!["pause"]);
    let _ = std::fs::remove_dir_all(&dir);
}

struct ForwardingMaintenance {
    app: Mutex<Option<Arc<ServiceApp>>>,
}

impl MaintenanceControl for ForwardingMaintenance {
    fn pause(&self) -> Result<(), String> {
        let app = self
            .app
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .expect("app attached");
        app.service_pause().map_err(|e| e.to_string())
    }

    fn resume(&self) -> Result<(), String> {
        let app = self
            .app
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .expect("app attached");
        app.service_resume().map_err(|e| e.to_string())
    }
}

#[test]
fn scm_forwarding_maintenance_auto_pauses_and_auto_resumes_without_becoming_manual() {
    let dir = config_dir(true);
    let store = Arc::new(FileConfigStore::open(&dir, Arc::new(SystemClock::new())).unwrap());
    let maintenance = Arc::new(ForwardingMaintenance {
        app: Mutex::new(None),
    });
    let app = Arc::new(ServiceApp::new(None).with_config_store(store));
    *maintenance.app.lock().unwrap() = Some(Arc::clone(&app));
    app.attach_maintenance(maintenance);
    app.service_start().unwrap();

    // Auto-pause through SCM-forwarding callback must stay VpnAuto, not Manual.
    app.apply_vpn_probe(&vpn_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(true));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(true));

    // When VPN disconnects, SCM-forwarded auto-pause must auto-resume.
    app.apply_vpn_probe(&clear_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(false));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(false));

    // Explicit manual pause via IPC must survive VPN connect + disconnect.
    dispatch(
        app.as_ref(),
        &Request {
            version: PROTOCOL_VERSION,
            request_id: 3,
            command: Command::Pause,
        },
    )
    .result
    .unwrap();
    app.apply_vpn_probe(&vpn_report());
    app.apply_vpn_probe(&clear_report());
    let s = status(&app);
    assert_eq!(s["paused"], serde_json::json!(true));
    assert_eq!(s["vpn_auto_pause"]["auto_paused"], serde_json::json!(false));
    let _ = std::fs::remove_dir_all(&dir);
}
