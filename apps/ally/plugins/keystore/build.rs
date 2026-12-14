//! Sets up the Kotlin half (android/) when the target is Android. The plugin
//! has no commands the pages can call: it is used from Rust only.

fn main() {
    tauri_plugin::Builder::new(&[])
        .android_path("android")
        .build();
}
