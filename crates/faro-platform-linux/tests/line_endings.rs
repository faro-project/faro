//! What Faro puts on a Linux computer has Linux's line endings, also when it
//! comes from a checkout on Windows, where git may write CRLF: `.gitattributes`
//! keeps LF for these files, and this fails where it doesn't.

use std::path::{Path, PathBuf};

/// Every file under `dir`.
fn files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn the_packages_files_have_lf() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../installers/linux");
    let mut found = Vec::new();
    files(&dir, &mut found);
    for file in ["faro-uninstall", "scripts/postinstall"] {
        assert!(found.contains(&dir.join(file)), "{file}: {found:?}");
    }
    // A picture may hold any byte.
    let crlf: Vec<_> = found
        .iter()
        .filter(|f| String::from_utf8(std::fs::read(f).unwrap()).is_ok_and(|t| t.contains('\r')))
        .collect();
    assert!(crlf.is_empty(), "with CR: {crlf:?}");
}

#[test]
fn the_script_in_the_agent_has_lf() {
    let script = faro_platform_linux::kde::front::script(":1.42", 7).expect("an address");
    assert!(!script.contains('\r'));
}
