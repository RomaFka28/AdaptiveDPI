//! Static guards for the service binary.
//!
//! The Windows service entrypoint may reach WinDivert only through
//! `adpi_win::production`; it must never call raw WinDivert symbols, install or
//! remove drivers/services, or open a network socket. These checks run on source
//! text so they also fail on a developer machine without a driver.

const SERVICE_SOURCES: &[(&str, &str)] = &[
    ("main.rs", include_str!("../src/main.rs")),
    ("app.rs", include_str!("../src/app.rs")),
    ("lib.rs", include_str!("../src/lib.rs")),
    ("owner.rs", include_str!("../src/owner.rs")),
    ("service.rs", include_str!("../src/service.rs")),
    ("shutdown.rs", include_str!("../src/shutdown.rs")),
    ("windows.rs", include_str!("../src/windows.rs")),
];

#[test]
fn service_sources_never_load_the_driver_or_install_services() {
    for (name, source) in SERVICE_SOURCES {
        for forbidden in [
            "WinDivertBinding",
            "WinDivertOpen",
            "WinDivertRecv",
            "WinDivertSend",
            "WinDivertClose",
            "WinDivertShutdown",
            "WinDivertHelper",
            "adpi_win::divert",
            "adpi_win::windivert_loader",
            "load_from_install_root",
            "CreateServiceW",
            "DeleteService",
            "StartServiceW",
            "ChangeServiceConfigW",
            "OpenSCManagerW",
            "TcpListener",
            "TcpStream",
            "UdpSocket",
            "std::net",
        ] {
            assert!(
                !source.contains(forbidden),
                "{name} must not contain {forbidden}"
            );
        }
    }
}

#[test]
fn service_sources_reach_the_data_path_only_through_production() {
    let windows = include_str!("../src/windows.rs");
    assert!(
        windows.contains("adpi_win::production::start") || windows.contains("production::start"),
        "windows.rs must start the data path through adpi_win::production"
    );
    for forbidden in [
        "adpi_win::divert",
        "adpi_win::windivert_loader",
        "WinDivertOpen",
        "WinDivertRecv",
        "WinDivertSend",
        "WinDivertClose",
        "WinDivertShutdown",
        "WinDivertBinding",
    ] {
        assert!(
            !windows.contains(forbidden),
            "windows.rs must not call the raw WinDivert surface: found {forbidden}"
        );
    }
}

#[test]
fn updater_module_never_opens_a_network_socket() {
    let updater = include_str!("../src/update.rs");
    for forbidden in ["TcpListener", "TcpStream", "UdpSocket", "std::net"] {
        assert!(
            !updater.contains(forbidden),
            "update.rs must not open a socket: found {forbidden}"
        );
    }
}

#[test]
fn service_sources_do_not_defer_work_to_unimplemented_tasks() {
    for (name, source) in SERVICE_SOURCES {
        assert!(
            !source.contains("Task 13") && !source.contains("Task13"),
            "{name} must describe this build, not another task"
        );
    }
}
