// swift-tools-version: 5.7
import PackageDescription

let package = Package(
    name: "tauri-plugin-kestrel-vpn",
    platforms: [
        .iOS(.v14),
        .macOS(.v11)
    ],
    products: [
        .library(
            name: "tauri-plugin-kestrel-vpn",
            type: .static,
            targets: ["tauri-plugin-kestrel-vpn"]
        )
    ],
    dependencies: [
        .package(name: "Tauri", path: "../.tauri/tauri-api")
    ],
    targets: [
        .target(
            name: "tauri-plugin-kestrel-vpn",
            dependencies: [
                .byName(name: "Tauri")
            ],
            path: "Sources"
        )
    ]
)
