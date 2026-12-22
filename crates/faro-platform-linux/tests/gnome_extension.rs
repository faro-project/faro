//! The GNOME Shell extension's two copies (`installers/linux/
//! gnome-shell-extension`): the GNOME 45+ one and the GNOME 42 to 44 one
//! must stay the same code, and both must use the names the agent uses
//! (`faro_platform_linux::gnome`). Nothing here runs the extension.

use std::path::PathBuf;

use faro_platform_linux::{gnome, layout};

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
        .find("// The programs answered")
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
        // It answers the installed agent and nothing else.
        assert!(text.contains(&format!(
            "const AGENT_PROGRAMS = ['{}'];",
            layout::AGENT_PROGRAM
        )));
        let metadata = copy(name, "metadata.json");
        assert!(metadata.contains(&format!("\"uuid\": \"{}\"", layout::GNOME_EXTENSION_UUID)));
    }
    // Each GNOME release is listed by one copy only.
    assert!(copy("legacy", "metadata.json").contains("\"44\""));
    assert!(!copy("legacy", "metadata.json").contains("\"45\""));
    assert!(copy("esm", "metadata.json").contains("\"45\""));
}
