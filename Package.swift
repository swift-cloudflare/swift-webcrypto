// swift-tools-version:6.4

import PackageDescription

let settings: [SwiftSetting] = [
  .enableUpcomingFeature("ExistentialAny"),
  .enableUpcomingFeature("InternalImportsByDefault"),
  .enableUpcomingFeature("MemberImportVisibility"),
  .enableUpcomingFeature("InferIsolatedConformances"),
  .enableUpcomingFeature("ImmutableWeakCaptures"),
  .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
  .defaultIsolation(nil),
  .strictMemorySafety(),
  .treatAllWarnings(as: .error),
]

let package = Package(
  name: "swift-webcrypto",
  platforms: [.macOS(.v15)],
  products: [
    .library(name: "WebCrypto", targets: ["WebCrypto"])
  ],
  dependencies: [
    .package(url: "https://github.com/swiftwasm/JavaScriptKit.git", from: "0.65.0")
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
        .target(name: "WebCrypto"),
        .product(name: "JavaScriptEventLoopTestSupport", package: "JavaScriptKit"),
      ],
      swiftSettings: settings
    ),
  ]
)
