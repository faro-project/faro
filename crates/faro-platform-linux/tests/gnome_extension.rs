//! The GNOME Shell extension's two copies (`installers/linux/
//! gnome-shell-extension`): the GNOME 45+ one and the GNOME 42 to 44 one
//! must stay the same code, and both must use the names the agent uses
//! (`faro_platform_linux::gnome`). Nothing here runs the extension.

use std::path::PathBuf;

use faro_platform_linux::{gnome, layout, procfs};

fn copy(name: &str, file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../installers/linux/gnome-shell-extension")
        .join(name)
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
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
        let metadata = copy(name, "metadata.json");
        assert!(metadata.contains(&format!("\"uuid\": \"{}\"", layout::GNOME_EXTENSION_UUID)));
    }
    // Each GNOME release is listed by one copy only.
    assert!(copy("legacy", "metadata.json").contains("\"44\""));
    assert!(!copy("legacy", "metadata.json").contains("\"45\""));
    assert!(copy("esm", "metadata.json").contains("\"45\""));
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
/// Skipped without `node`; both copies' text is checked above either way.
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
        let out = match std::process::Command::new("node")
            .args(["-e", &script])
            .output()
        {
            Ok(out) => out,
            Err(e) => {
                eprintln!("skipped: cannot run node ({e})");
                return;
            }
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
