// swift-tools-version: 6.0
import PackageDescription
import Foundation

let archive = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent(".build/rust/libadpi_macos.a").path

let package = Package(
    name: "AdaptiveMac",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "AdaptiveCore", targets: ["AdaptiveCore"]),
        .executable(name: "FlowLab", targets: ["FlowLab"]),
        .executable(name: "AdaptiveDPIApp", targets: ["AdaptiveDPIApp"])
    ],
    targets: [
        .target(name: "CAdaptive"),
        .target(
            name: "AdaptiveCore",
            dependencies: ["CAdaptive"],
            linkerSettings: [.unsafeFlags([archive])]
        ),
        .executableTarget(
            name: "FlowLab",
            dependencies: ["AdaptiveCore"]
        ),
        .executableTarget(
            name: "AdaptiveDPIApp",
            dependencies: ["AdaptiveCore"]
        ),
        .testTarget(
            name: "FlowLabTests",
            dependencies: ["AdaptiveCore", "FlowLab"]
        )
    ]
)
