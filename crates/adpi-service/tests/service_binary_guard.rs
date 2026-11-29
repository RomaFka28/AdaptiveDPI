//! Static guards for the service binary.
//!
//! The Windows service entrypoint must never load WinDivert, install or remove
//! drivers/services, or open a TCP listener. These checks run on source text so
//! they also fail on a developer machine without a driver.

#[test]
fn service_binary_never_loads_the_driver_or_installs_services() {
    let sources = [
        include_str!("../src/main.rs"),
        include_str!("../src/app.rs"),
    ];

    for source in sources {
        for forbidden in [
            "WinDivertBinding",
            "adpi_win::divert",
            "CreateServiceW",
            "DeleteService",
            "StartServiceW",
            "ChangeServiceConfigW",
            "TcpListener",
            "TcpStream",
            "UdpSocket",
        ] {
            assert!(
                !source.contains(forbidden),
                "service sources must not contain {forbidden}"
            );
        }
    }
}
