// swift-tools-version:6.3
import PackageDescription

let settings: [SwiftSetting] = [.enableUpcomingFeature("NonisolatedNonsendingByDefault")]

let package = Package(
  name: "swift-webcrypto",
  platforms: [.macOS(.v15)],
  products: [
    .library(name: "WebCrypto", targets: ["WebCrypto"])
  ],
  dependencies: [
    .package(url: "https://github.com/swiftwasm/JavaScriptKit", from: "0.65.0")
  ],
  targets: [
    .target(
      name: "WebCrypto",
      dependencies: [
        .product(name: "JavaScriptKit", package: "JavaScriptKit"),
        .product(name: "JavaScriptEventLoop", package: "JavaScriptKit"),
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "WebCryptoTests",
      dependencies: [
        "WebCrypto",
        .product(name: "JavaScriptEventLoopTestSupport", package: "JavaScriptKit"),
      ],
      swiftSettings: settings
    ),
  ]
)
