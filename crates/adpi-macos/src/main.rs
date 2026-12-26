//! Offline diagnostics, capability inspection, migration preview, and update
//! manifest verification. Never opens a network socket.
use adpi_macos::{
    policy::Policy,
    profile::{capabilities_report, BackendMode, MacProfile},
    update::{verify_manifest, ReleaseManifest, UpdateExpectations},
};
use serde::Serialize;
use std::io::{self, Read};

#[derive(Serialize)]
struct StatusOut {
    provider: &'static str,
    ready: bool,
    scope: &'static str,
}

#[derive(Serialize)]
struct DoctorOut {
    defaults: &'static str,
    signing: &'static str,
    network: &'static str,
}

#[derive(Serialize)]
struct DoctorDetailedOut {
    defaults: &'static str,
    signing: &'static str,
    network: &'static str,
    backend_modes: &'static [&'static str],
    packet_manipulation: bool,
    tls_mitm: bool,
    remote_vpn: bool,
}

#[derive(Serialize)]
struct DecisionOut {
    decision: &'static str,
    reason: &'static str,
}

fn print_json<T: Serialize>(value: &T) -> Result<(), &'static str> {
    let text = serde_json::to_string(value).map_err(|_| "serialization failed")?;
    println!("{text}");
    Ok(())
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "status" => print_json(&StatusOut {
            provider: "not_installed_by_this_tool",
            ready: false,
            scope: "offline",
        }),
        [cmd] if cmd == "doctor" => {
            MacProfile::default_local()
                .validate()
                .map_err(|_| "invalid defaults")?;
            print_json(&DoctorOut {
                defaults: "valid",
                signing: "unchecked",
                network: "untested",
            })
        }
        [cmd, flag] if cmd == "doctor" && flag == "--detailed" => {
            MacProfile::default_local()
                .validate()
                .map_err(|_| "invalid defaults")?;
            print_json(&DoctorDetailedOut {
                defaults: "valid",
                signing: "blocked_requires_apple_developer_team",
                network: "untested",
                backend_modes: &["local_connect_proxy", "transparent_proxy"],
                packet_manipulation: false,
                tls_mitm: false,
                remote_vpn: false,
            })
        }
        [cmd] if cmd == "capabilities" => {
            print_json(&capabilities_report(BackendMode::LocalConnectProxy))
        }
        [cmd] if cmd == "profile" => {
            print!(
                "{}",
                MacProfile::default_local()
                    .to_toml()
                    .map_err(|_| "invalid defaults")?
            );
            Ok(())
        }
        #[cfg(target_os = "macos")]
        [cmd, host, profile, base, rest @ ..] if cmd == "diagnose-files" && rest.len() <= 1 => {
            use adpi_macos::{files::reload_files, policy::Store};
            use std::path::Path;
            let defaults = MacProfile::default_local()
                .to_toml()
                .map_err(|_| "invalid defaults")?;
            let store = Store::new(&defaults, "version=1").map_err(|_| "invalid defaults")?;
            reload_files(
                &store,
                Path::new(profile),
                Path::new(base),
                rest.first().map(Path::new),
            )
            .map_err(|_| "cannot import local configuration")?;
            let snapshot = store.snapshot().map_err(|_| "unavailable")?;
            print_json(&DecisionOut {
                decision: "direct",
                reason: snapshot.policy.reason(host),
            })
        }
        #[cfg(target_os = "macos")]
        [cmd, base, rest @ ..] if cmd == "migrate" && rest.len() <= 1 => {
            use adpi_macos::files::migrate_windows_domains;
            use std::path::Path;
            let report = migrate_windows_domains(
                Path::new(base),
                rest.first().map(Path::new),
                BackendMode::LocalConnectProxy,
            )
            .map_err(|_| "cannot validate migration source")?;
            print_json(&report)
        }
        [cmd, current, team, bundle, ipc, sha] if cmd == "verify-update" => {
            let mut input = String::new();
            io::stdin()
                .take(65_537)
                .read_to_string(&mut input)
                .map_err(|_| "invalid input")?;
            let ipc_version = ipc.parse::<u32>().map_err(|_| "invalid ipc version")?;
            let manifest: ReleaseManifest =
                serde_json::from_str(&input).map_err(|_| "invalid manifest json")?;
            let result = verify_manifest(
                &manifest,
                &UpdateExpectations {
                    current_version: current,
                    expected_team_id: team,
                    expected_bundle_id: bundle,
                    expected_ipc_version: ipc_version,
                    actual_payload_sha256: sha,
                },
            );
            print_json(&result)
        }
        [cmd, host] if cmd == "diagnose" => {
            let mut input = String::new();
            io::stdin()
                .take(adpi_config::schema::MAX_CONFIG_FILE_BYTES + 1)
                .read_to_string(&mut input)
                .map_err(|_| "invalid input")?;
            let policy = Policy::parse(&input).map_err(|_| "invalid domain rules")?;
            print_json(&DecisionOut {
                decision: "direct",
                reason: policy.reason(host),
            })
        }
        _ => Err(
            "usage: adpi-macos status | doctor [--detailed] | capabilities | profile | diagnose HOST < domains.toml | diagnose-files HOST PROFILE BASE [USER] | migrate BASE [USER] | verify-update CURRENT TEAM BUNDLE IPC SHA256 < manifest.json",
        ),
    }
}

fn main() -> std::process::ExitCode {
    if let Err(message) = run() {
        eprintln!("{message}");
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    }
}
