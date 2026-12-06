// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "Egron",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "EgronCore", targets: ["EgronCore"]),
        .library(name: "EgronUI", targets: ["EgronUI"]),
        .executable(name: "Egron", targets: ["Egron"]),
        .executable(name: "egronctl", targets: ["egronctl"]),
    ],
    targets: [
        // Pure model / engine / persistence / backend layer. No UI imports.
        // Default (nonisolated) isolation; every public type is Sendable.
        .target(
            name: "EgronCore",
            linkerSettings: [.linkedLibrary("sqlite3"), .linkedLibrary("bsm")]
        ),
        // SwiftUI layer. Everything is @MainActor by default so screen code
        // never needs isolation annotations.
        .target(
            name: "EgronUI",
            dependencies: ["EgronCore"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .executableTarget(
            name: "Egron",
            dependencies: ["EgronUI", "EgronCore"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        // Command line access to the running app over its per-user socket.
        .executableTarget(name: "egronctl", dependencies: ["EgronCore"]),
        .testTarget(
            name: "EgronCoreTests",
            dependencies: ["EgronCore"]
        ),
        .testTarget(
            name: "EgronUITests",
            dependencies: ["EgronUI", "EgronCore"]
        ),
    ]
)
