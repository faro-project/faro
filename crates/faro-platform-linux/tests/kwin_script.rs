//! Faro's KWin script (`src/kde/front.js`), run by Node.js with stand-ins for
//! what KWin gives a script (`kwin_script.js`, which holds the cases): both
//! names Plasma has for things, what is told and when, and that it goes quiet
//! when nobody answers. The script in the real KWin: docs/LINUX.md §19.

use std::path::Path;
use std::process::Command;

#[test]
fn the_script_tells_what_the_agent_reads() {
    use faro_platform_linux::kde::front;
    let dir = tempfile::tempdir().unwrap();
    // `.cjs`: a plain script, whatever package.json lies above it.
    let script = dir.path().join("front.cjs");
    std::fs::write(&script, front::script(":1.42", 7).expect("an address")).unwrap();
    let cases = dir.path().join("cases.cjs");
    std::fs::write(&cases, include_str!("kwin_script.js")).unwrap();
    let run = |cases: &Path| {
        Command::new("node")
            .arg(cases)
            .arg(&script)
            .args([front::AGENT_PATH, front::AGENT_INTERFACE])
            .output()
    };
    let out = match run(&cases) {
        Ok(out) => out,
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI is set, and node can't be run: {e}"
            );
            eprintln!("skipped: cannot run node ({e})");
            return;
        }
    };
    let said = String::from_utf8_lossy(&out.stdout);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}{errors}");
    assert_eq!(said.trim(), "7 cases", "{errors}");
}
