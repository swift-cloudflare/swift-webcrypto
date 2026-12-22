// swift-tools-version:6.4

import PackageDescription

let package = Package(
  name: "Workers",
  platforms: [.macOS(.v15)],
  dependencies: [
    .package(name: "swift-webcrypto", path: "../.."),
    .package(url: "https://github.com/swiftwasm/JavaScriptKit.git", from: "0.65.0"),
  ],
  targets: [
    .executableTarget(
      name: "App",
      dependencies: [
        .product(name: "WebCrypto", package: "swift-webcrypto"),
        .product(name: "JavaScriptKit", package: "JavaScriptKit"),
        .product(name: "JavaScriptEventLoop", package: "JavaScriptKit"),
      ],
      swiftSettings: [.enableUpcomingFeature("NonisolatedNonsendingByDefault")]
    )
  ]
)
