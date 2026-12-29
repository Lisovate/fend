// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "fend-vz-helper",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "fend-vz-helper", targets: ["fend-vz-helper"]),
    ],
    targets: [
        .target(
            name: "FendVzCore"
        ),
        .executableTarget(
            name: "fend-vz-helper",
            dependencies: ["FendVzCore"]
        ),
        .testTarget(
            name: "FendVzHelperTests",
            dependencies: ["FendVzCore"]
        ),
    ]
)
