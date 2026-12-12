//! Lists the app's commands, so each gets its own permission and the
//! capability file (capabilities/default.json) can allow exactly those.
//! A command missing from the capability file cannot be called by the
//! pages at all.
//!
//! For a Mac or an iPhone it also compiles the Swift half of the biometric
//! unlock (swift/, docs/ALLY-APP.md §9.3) and links it in.

use std::path::{Path, PathBuf};
use std::process::Command;

const COMMANDS: &[&str] = &[
    "app_info",
    "accounts_list",
    "instance_probe",
    "account_add",
    "account_select",
    "account_remove",
    "account_sign_out",
    "account_set_notifications",
    "signin_start",
    "signin_pending",
    "signin_finish",
    "signin_cancel",
    "api",
    "api_bytes",
    "store_load",
    "store_set",
    "summary",
    "summary_refresh",
    "summary_seen",
    "push_enable",
    "push_disable",
    "settings_get",
    "settings_set",
    "open_external",
    "take_pending_link",
    "bio_status",
    "bio_enable",
    "bio_unlock",
    "bio_disable",
    "secrets_status",
    "secrets_move_to_keyring",
];

/// The oldest systems the app runs on (tauri.conf.json, gen/apple/project.yml
/// and swift/Package.swift say the same).
const MIN_MACOS: &str = "12.0";
const MIN_IOS: &str = "16.0";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn output(command: &mut Command) -> String {
    let out = command
        .output()
        .unwrap_or_else(|e| panic!("couldn't run {command:?}: {e}"));
    assert!(
        out.status.success(),
        "{command:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Compile swift/Sources/FaroAllyBio into a static library for the target
/// and link it. One `swiftc` call, not SwiftPM: the package (Package.swift)
/// is how the Swift is tested, and this is how it gets into the app, the
/// same way for a Mac, an iPhone and a simulator.
fn build_swift() {
    let os = env("CARGO_CFG_TARGET_OS");
    // A development build keeps its secrets in a file and offers no
    // biometric unlock (src/lib.rs), so it has no use for the library.
    if (os != "macos" && os != "ios") || std::env::var_os("CARGO_FEATURE_DEV").is_some() {
        return;
    }
    let sources = Path::new(&env("CARGO_MANIFEST_DIR")).join("swift/Sources/FaroAllyBio");
    println!("cargo:rerun-if-changed={}", sources.display());
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=IPHONEOS_DEPLOYMENT_TARGET");

    let arch = match env("CARGO_CFG_TARGET_ARCH").as_str() {
        "aarch64" => "arm64".to_owned(),
        other => other.to_owned(),
    };
    let target = env("TARGET");
    let simulator = os == "ios" && (target.ends_with("-sim") || arch == "x86_64");
    let (sdk, triple) = if os == "macos" {
        let min = Some(env("MACOSX_DEPLOYMENT_TARGET"))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| MIN_MACOS.to_owned());
        ("macosx", format!("{arch}-apple-macosx{min}"))
    } else {
        let min = Some(env("IPHONEOS_DEPLOYMENT_TARGET"))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| MIN_IOS.to_owned());
        if simulator {
            (
                "iphonesimulator",
                format!("{arch}-apple-ios{min}-simulator"),
            )
        } else {
            ("iphoneos", format!("{arch}-apple-ios{min}"))
        }
    };
    let sdk_path = output(Command::new("xcrun").args(["--sdk", sdk, "--show-sdk-path"]));

    let mut files: Vec<PathBuf> = std::fs::read_dir(&sources)
        .expect("swift/Sources/FaroAllyBio")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "swift"))
        .collect();
    files.sort();
    let out_dir = PathBuf::from(env("OUT_DIR"));
    let lib = out_dir.join("libFaroAllyBio.a");
    let mut swiftc = Command::new("xcrun");
    swiftc
        .args(["--sdk", sdk, "swiftc"])
        .args(["-parse-as-library", "-emit-library", "-static", "-O"])
        .args(["-whole-module-optimization", "-swift-version", "5"])
        .args(["-module-name", "FaroAllyBio"])
        .args(["-target", &triple, "-sdk", &sdk_path])
        .arg("-o")
        .arg(&lib)
        .args(&files);
    let status = swiftc
        .status()
        .unwrap_or_else(|e| panic!("couldn't run swiftc (is Xcode installed?): {e}"));
    assert!(status.success(), "{swiftc:?} failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=FaroAllyBio");
    // Where the Swift runtime the library asks for is found: the system's,
    // and the toolchain's for the pieces that are linked in statically.
    let info = output(Command::new("xcrun").args([
        "--sdk",
        sdk,
        "swiftc",
        "-target",
        &triple,
        "-sdk",
        &sdk_path,
        "-print-target-info",
    ]));
    for path in runtime_library_paths(&info) {
        println!("cargo:rustc-link-search=native={path}");
    }
}

/// The `runtimeLibraryPaths` array of `swiftc -print-target-info` (JSON, and
/// the one thing wanted from it, so no JSON parser in the build).
fn runtime_library_paths(info: &str) -> Vec<String> {
    let Some(start) = info.find("\"runtimeLibraryPaths\"") else {
        return Vec::new();
    };
    let rest = &info[start..];
    let (Some(open), Some(close)) = (rest.find('['), rest.find(']')) else {
        return Vec::new();
    };
    rest[open + 1..close]
        .split(',')
        .map(|s| s.trim().trim_matches('"').replace("\\/", "/"))
        .filter(|s| !s.is_empty())
        .collect()
}

fn main() {
    println!("cargo:rerun-if-env-changed=FARO_ALLY_RELAY_URL");
    build_swift();
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
