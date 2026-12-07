// swift-tools-version:5.5
import PackageDescription

// The Swift half of Faro Ally's push plugin. `Tauri` is the Swift API the
// Tauri build puts next to this package (.tauri/tauri-api).
let package = Package(
  name: "faro-ally-push",
  platforms: [
    .iOS(.v14)
  ],
  products: [
    .library(
      name: "faro-ally-push",
      type: .static,
      targets: ["faro-ally-push"])
  ],
  dependencies: [
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "faro-ally-push",
      dependencies: [
        .byName(name: "Tauri")
      ],
      path: "Sources")
  ]
)
