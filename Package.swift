// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "ietf-rfc-8017",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "IETF RFC 8017", targets: ["IETF RFC 8017"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/ietf-rfc", branch: "main"),
        .package(url: "https://github.com/rule-codes/cardinal", branch: "main"),
        .package(url: "https://github.com/rule-codes/integer", branch: "main"),
        .package(url: "https://github.com/rule-codes/cpu", branch: "main"),
        .package(url: "https://github.com/rule-codes/residue", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-fips-180", branch: "main"),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-8824-1", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-8825-1", branch: "main"),
    ],
    targets: [
        .target(
            name: "IETF RFC 8017",
            dependencies: [
                .product(name: "IETF RFC", package: "ietf-rfc"),
                .product(name: "Cardinal", package: "cardinal"),
                .product(name: "Integer", package: "integer"),
                .product(name: "CPU", package: "cpu"),
                .product(name: "Residue", package: "residue"),
                .product(name: "NIST FIPS 180", package: "nist-fips-180"),
                .product(name: "Byte", package: "byte"),
                .product(name: "ISO 8824-1", package: "iso-8824-1"),
                .product(name: "ISO 8825-1", package: "iso-8825-1"),
            ]
        ),
        .testTarget(
            name: "IETF RFC 8017 Tests",
            dependencies: [
                .target(name: "IETF RFC 8017"),
                .product(name: "CPU", package: "cpu"),
                .product(name: "Byte", package: "byte"),
                .product(name: "Cardinal", package: "cardinal"),
                .product(name: "NIST FIPS 180", package: "nist-fips-180"),
                .product(name: "ISO 8824-1", package: "iso-8824-1"),
                .product(name: "ISO 8825-1", package: "iso-8825-1"),
            ],
            exclude: ["Fixtures"]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
