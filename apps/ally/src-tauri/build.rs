//! Lists the app's commands, so each gets its own permission and the
//! capability file (capabilities/default.json) can allow exactly those.
//! A command missing from the capability file cannot be called by the
//! pages at all.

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
];

fn main() {
    println!("cargo:rerun-if-env-changed=FARO_ALLY_RELAY_URL");
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
