//! The GNOME Shell extension's two copies (`installers/linux/
//! gnome-shell-extension`): the GNOME 45+ one and the GNOME 42 to 44 one
//! must stay the same code, and both must use the names the agent uses
//! (`faro_platform_linux::gnome`). Nothing here runs the extension: Node.js
//! reads it for mistakes in the language, and runs one function of it.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Output};

use faro_platform_linux::{gnome, layout, procfs};

fn installer(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../installers/linux")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn copy(name: &str, file: &str) -> String {
    installer(&format!("gnome-shell-extension/{name}/{file}"))
}

fn metadata(name: &str) -> serde_json::Value {
    serde_json::from_str(&copy(name, "metadata.json")).expect("metadata.json is JSON")
}

/// The GNOME releases a copy says it runs on.
fn releases(name: &str) -> BTreeSet<u32> {
    let list = metadata(name)["shell-version"].clone();
    let list = list.as_array().expect("a list of versions");
    list.iter()
        .map(|v| v.as_str().and_then(|v| v.parse().ok()).expect("a release"))
        .collect()
}

/// Runs Node.js. `None`, and the test is skipped, where there is none; a
/// failure in CI, where a test that silently checks nothing is worse.
fn node(args: &[&std::ffi::OsStr]) -> Option<Output> {
    match Command::new("node").args(args).output() {
        Ok(out) => Some(out),
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI is set, and node can't be run: {e}"
            );
            eprintln!("skipped: cannot run node ({e})");
            None
        }
    }
}

/// A slip anywhere in the file breaks the extension on every GNOME desktop.
#[test]
fn both_files_are_javascript() {
    let dir = tempfile::tempdir().unwrap();
    // As GNOME loads them: a module, and a script.
    for (name, to) in [("esm", "extension.mjs"), ("legacy", "extension.cjs")] {
        let path = dir.path().join(to);
        let text = copy(name, "extension.js");
        for (text, fine) in [(format!("{text}\n}}\n"), false), (text, true)] {
            std::fs::write(&path, text).unwrap();
            let Some(out) = node(&["--check".as_ref(), path.as_os_str()]) else {
                return;
            };
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.success(), fine, "{name}: {said}");
        }
    }
}

/// The part both copies share: from the first constant to the last class.
fn body<'a>(text: &'a str, end: &str) -> &'a str {
    let start = text
        .find("// The control groups a caller")
        .expect("the start of the shared part");
    let end = text.find(end).expect("the end of the shared part");
    &text[start..end]
}

#[test]
fn the_two_copies_are_the_same_code() {
    let esm = copy("esm", "extension.js");
    let legacy = copy("legacy", "extension.js");
    assert_eq!(
        body(&esm, "export default class FaroExtension"),
        body(&legacy, "class FaroExtension {"),
        "esm/extension.js and legacy/extension.js have drifted apart"
    );
}

#[test]
fn the_extension_uses_the_agent_s_names() {
    for name in ["esm", "legacy"] {
        let text = copy(name, "extension.js");
        for (what, value) in [
            ("BUS_NAME", gnome::BUS_NAME),
            ("OBJECT_PATH", gnome::OBJECT_PATH),
            ("INTERFACE", layout::SHELL_INTERFACE),
        ] {
            assert!(
                text.contains(&format!("const {what} = '{value}';")),
                "{name}: {what} is not {value}"
            );
        }
        assert!(text.contains(&format!("const VERSION = {};", gnome::VERSION)));
        // It knows the agent by where the service puts it.
        for (what, value) in [
            ("AGENT_SCOPE", procfs::AGENT_SCOPE_GROUP),
            ("SERVICE_GROUP", procfs::SERVICE_GROUP),
        ] {
            assert!(
                text.contains(&format!("const {what} = '{value}';")),
                "{name}: {what} is not {value}"
            );
        }
        assert!(text.contains(&format!("'{}'", gnome::REFUSED)));
        assert_eq!(metadata(name)["uuid"], layout::GNOME_EXTENSION_UUID);
    }
    // Each GNOME release is listed by one copy only.
    let (esm, legacy) = (releases("esm"), releases("legacy"));
    assert_eq!(legacy.iter().max(), Some(&44));
    assert_eq!(esm.iter().min(), Some(&45));
}

/// The shell tells the agent the version it runs, out of `metadata.json`.
#[test]
fn both_copies_have_the_version_the_agent_was_built_with() {
    for name in ["esm", "legacy"] {
        assert_eq!(metadata(name)["version"], gnome::VERSION, "{name}");
        // Without it a lock would leave the extension running.
        assert_eq!(metadata(name)["session-modes"], serde_json::json!(["user"]));
    }
}

/// Which GNOME each distribution has that `check-packages.sh` installs the
/// packages on. Arch has the newest there is.
const GNOME_OF: &[(&str, u32)] = &[
    ("ubuntu:22.04", 42),
    ("ubuntu:24.04", 46),
    ("ubuntu:26.04", 50),
    ("debian:12", 43),
    ("fedora:44", 50),
    ("fedora:45", 51),
    ("archlinux:latest", 51),
];

/// Releases of [`GNOME_OF`] on which the extension can't run yet. There the
/// app in front isn't known, and allies are told so.
const KNOWN_GAPS: &[u32] = &[];

/// GNOME turns off an extension that doesn't list its release, so the list
/// must keep up with the distributions.
#[test]
fn the_distributions_gnome_releases_are_listed() {
    let script = installer("check-packages.sh");
    let mut images = BTreeSet::new();
    for line in script.lines() {
        let line = line.trim();
        let words = match line.strip_prefix("for image in ") {
            Some(list) => list.trim_end_matches("; do"),
            None => match line.strip_prefix("run ") {
                Some(one) => one.split_whitespace().next().unwrap_or(""),
                None => continue,
            },
        };
        images.extend(words.split_whitespace().filter(|w| w.contains(':')));
    }
    let known: BTreeSet<&str> = GNOME_OF.iter().map(|(image, _)| *image).collect();
    assert_eq!(images, known, "which GNOME does a new distribution have?");
    let listed: BTreeSet<u32> = releases("esm")
        .union(&releases("legacy"))
        .copied()
        .collect();
    for (image, release) in GNOME_OF {
        assert_ne!(
            listed.contains(release),
            KNOWN_GAPS.contains(release),
            "GNOME {release} of {image}: list it, or say that it is missing, not both"
        );
    }
}

/// What `/proc/<pid>/cgroup` can say, and whether a process there is an
/// agent the service started for uid 1000.
const GROUPS: &[(&str, bool)] = &[
    ("0::/user.slice/user-1000.slice/faro-agent-2.scope\n", true),
    ("0::/user.slice/user-1000.slice/faro-agent-c12.scope\n", true),
    // systemd couldn't make the scope.
    ("0::/system.slice/faro-service.service\n", true),
    // A hybrid system also lists the v1 groups; they don't count alone.
    (
        "1:name=systemd:/user.slice/user-1000.slice/faro-agent-2.scope\n0::/user.slice/user-1000.slice/faro-agent-2.scope\n",
        true,
    ),
    (
        "1:name=systemd:/user.slice/user-1000.slice/faro-agent-2.scope\n0::/\n",
        false,
    ),
    (
        "1:name=systemd:/user.slice/user-1000.slice/faro-agent-2.scope\n",
        false,
    ),
    // Where the member's programs are.
    ("0::/user.slice/user-1000.slice/session-2.scope\n", false),
    (
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope\n",
        false,
    ),
    // Groups a member can make: the names, in their own part of the tree.
    (
        "0::/user.slice/user-1000.slice/user@1000.service/faro-agent-2.scope\n",
        false,
    ),
    (
        "0::/user.slice/user-1000.slice/user@1000.service/user.slice/user-1000.slice/faro-agent-2.scope\n",
        false,
    ),
    (
        "0::/user.slice/user-1000.slice/user@1000.service/system.slice/faro-service.service\n",
        false,
    ),
    // Another account's agent, and near misses.
    ("0::/user.slice/user-1001.slice/faro-agent-2.scope\n", false),
    ("0::/user.slice/user-10001.slice/faro-agent-2.scope\n", false),
    ("0::/user.slice/user-1000.slice/faro-agent-.scope\n", false),
    ("0::/user.slice/user-1000.slice/faro-agent-scope\n", false),
    ("0::/user.slice/user-1000.slice/faro-agent-2.scope/x\n", false),
    ("0::/user.slice/user-1000.slice/faro-agent-2/x.scope\n", false),
    ("0::/user.slice/user-1000.slice/faro-agent-2.scope (deleted)\n", false),
    ("0::/../user.slice/user-1000.slice/faro-agent-2.scope\n", false),
    ("0::/system.slice/faro-service.service/x\n", false),
    ("0::/system.slice/faro-service.service2\n", false),
    ("0::/\n", false),
    ("", false),
];

#[test]
fn only_the_groups_root_makes_are_the_agent_s() {
    for (text, agent) in GROUPS {
        assert_eq!(procfs::is_agent_group(text, 1000), *agent, "{text:?}");
    }
}

/// The extension's own `isAgentGroup`, run in Node.js on the same cases.
/// Both copies' text is checked above either way.
#[test]
fn the_extension_and_the_agent_agree_on_the_groups() {
    for name in ["esm", "legacy"] {
        let text = copy(name, "extension.js");
        let start = text.find("const AGENT_SCOPE").expect("the constants");
        let end = start + text[start..].find("const BUS_NAME").expect("their end");
        let f = text.find("function isAgentGroup").expect("the function");
        let f_end = f + text[f..].find("\n}\n").expect("its end") + 3;
        // The cases hold no character that JSON writes differently from
        // Rust's `{:?}`.
        let script = format!(
            "{}{}for (const text of {:?}) console.log(isAgentGroup(text, 1000));",
            &text[start..end],
            &text[f..f_end],
            GROUPS.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
        );
        let Some(out) = node(&["-e".as_ref(), script.as_ref()]) else {
            return;
        };
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let said: Vec<bool> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l == "true")
            .collect();
        let expected: Vec<bool> = GROUPS.iter().map(|(_, agent)| *agent).collect();
        assert_eq!(said, expected, "{name}");
    }
}
