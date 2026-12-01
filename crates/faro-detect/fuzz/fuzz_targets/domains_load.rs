//! `load_domains`: a manifest and the bundle it names, both read from disk.
//! The input is a 2-byte big-endian length, that many bytes of manifest,
//! then the bundle, which is written next to the manifest as `domains.bin`.
//! Must never panic.
#![no_main]

use faro_detect::load_domains;
use libfuzzer_sys::fuzz_target;
use std::fs;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let n = ((usize::from(data[0]) << 8) | usize::from(data[1])).min(data.len() - 2);
    let (manifest, bundle) = data[2..].split_at(n);
    let dir = std::env::temp_dir().join(format!("faro-detect-fuzz-{}", std::process::id()));
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let manifest_path = dir.join("domains.manifest.json");
    if fs::write(&manifest_path, manifest).is_err()
        || fs::write(dir.join("domains.bin"), bundle).is_err()
    {
        return;
    }
    let _ = load_domains(&manifest_path);
});
