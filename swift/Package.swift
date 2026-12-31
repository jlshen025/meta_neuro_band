// swift-tools-version: 6.0
import PackageDescription

// BandKit: runtime access to a claimed Meta Neural Band. Apple frameworks only, so any Mac app can link it.
let package = Package(
    name: "BandKit",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "BandKit", targets: ["BandKit"]),
        .library(name: "CollectorCore", targets: ["CollectorCore"]), // the recording format, for apps that record
    ],
    targets: [
        .target(name: "BandKit", path: "sources/band_kit"),
        .executableTarget(name: "bandctl", dependencies: ["BandKit", "CollectorCore", "MetaAccount"], path: "sources/bandctl"),
        .target(name: "MetaAccount", dependencies: ["BandKit"], path: "sources/meta_account"), // only for claiming: network and WebKit
        .target(name: "CollectorCore", dependencies: ["BandKit"], path: "sources/collector_core"),
        .executableTarget(name: "Collector", dependencies: ["BandKit", "CollectorCore"], path: "sources/collector", exclude: ["Info.plist"]),
        .testTarget(name: "CollectorTests", dependencies: ["BandKit", "CollectorCore"], path: "tests/collector_tests"),
        .testTarget(name: "MetaAccountTests", dependencies: ["BandKit", "MetaAccount"], path: "tests/meta_account_tests"),
        .testTarget(name: "BandKitTests", dependencies: ["BandKit"], path: "tests/band_kit_tests"),
    ]
)
