// swift-tools-version:5.7
import PackageDescription

// The Swift half of Faro Ally's biometric unlock (docs/ALLY-APP.md §9.3):
// the Secure Enclave and Touch ID or Face ID, which have no C API. The
// shell's build script compiles this for a Mac or an iPhone and links it
// (build.rs); Rust calls the `faro_bio_*` functions in Bio.swift.
let package = Package(
  name: "FaroAllyBio",
  platforms: [
    .macOS(.v12),
    .iOS(.v16),
  ],
  products: [
    .library(
      name: "FaroAllyBio",
      type: .static,
      targets: ["FaroAllyBio"])
  ],
  targets: [
    .target(
      name: "FaroAllyBio",
      path: "Sources/FaroAllyBio"),
    .testTarget(
      name: "FaroAllyBioTests",
      dependencies: ["FaroAllyBio"],
      path: "Tests/FaroAllyBioTests"),
  ]
)
