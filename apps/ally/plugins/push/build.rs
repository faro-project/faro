//! Builds the Swift half (ios/) when the target is iOS. The plugin has no
//! commands the pages can call: it is used from Rust only.

fn main() {
    tauri_plugin::Builder::new(&[]).ios_path("ios").build();
}
