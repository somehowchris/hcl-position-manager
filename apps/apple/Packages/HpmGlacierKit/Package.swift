// swift-tools-version: 6.0
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "HpmGlacierKit",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
        .watchOS(.v11),
    ],
    products: [
        .library(
            name: "HpmGlacierKit",
            targets: ["HpmGlacierKit"]
        ),
    ],
    targets: [
        .target(
            name: "HpmGlacierKit",
            resources: [
                .process("Tokens/Colors.xcassets"),
                .process("Metal/GlacierShaders.metal"),
            ],
            swiftSettings: [
                .swiftLanguageMode(.v6),
                .enableUpcomingFeature("ExistentialAny"),
                .enableUpcomingFeature("ConciseMagicFile"),
                .enableUpcomingFeature("BareSlashRegexLiterals"),
            ]
        ),
        .testTarget(
            name: "HpmGlacierKitTests",
            dependencies: ["HpmGlacierKit"],
            swiftSettings: [
                .swiftLanguageMode(.v6),
                .enableUpcomingFeature("ExistentialAny"),
            ]
        ),
    ]
)
