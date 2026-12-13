//! Builds the Swift half (ios/) when the target is iOS and sets up the
//! Kotlin half (android/) when it is Android. The plugin has no commands
//! the pages can call: it is used from Rust only.

fn main() {
    // Firebase's client options (src/lib.rs, android/build.gradle.kts).
    for name in ["PROJECT_ID", "APP_ID", "API_KEY", "SENDER_ID"] {
        println!("cargo:rerun-if-env-changed=FARO_ALLY_FCM_{name}");
    }
    tauri_plugin::Builder::new(&[])
        .android_path("android")
        .ios_path("ios")
        .build();
}
