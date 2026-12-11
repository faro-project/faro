//! Faro Ally's shell (docs/ALLY-APP-PLAN.md §7): a window around the pages,
//! and the system's side of things the core has no business knowing about:
//! the link handler, notifications, opening at login.
//!
//! Everything else is `faro-ally`'s [`Core`]. The commands in
//! [`commands`] are one call each into it, and they are the only thing the
//! pages can reach: the capability file allows those commands and event
//! listening, and nothing from any plugin.

// Only where its sealed copies are kept in the keychain (`open_core`).
#[cfg(all(target_vendor = "apple", not(feature = "dev")))]
mod biometric;
mod commands;
#[cfg(desktop)]
mod desktop;

use faro_ally::{AppInfo, Core, CoreOptions, Event, Events};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_deep_link::DeepLinkExt;

/// The push relay this build uses, if it was built with one. An instance
/// must name the same relay for push to be offered at all.
const RELAY_URL: Option<&str> = option_env!("FARO_ALLY_RELAY_URL");

/// The service the keychain items are kept under.
#[cfg(all(target_vendor = "apple", not(feature = "dev")))]
const KEYCHAIN_SERVICE: &str = "org.faro-project.ally";

/// Sends the core's events to the window and the system.
struct ShellEvents(AppHandle);

impl Events for ShellEvents {
    fn emit(&self, event: Event) {
        let app = &self.0;
        let sent = match event {
            Event::AccountsChanged(list) => app.emit("accounts-changed", list),
            Event::SummaryChanged(all) => app.emit("summary-changed", all),
            Event::SigninFinished { account } => {
                app.emit("signin-finished", serde_json::json!({ "account": account }))
            }
            Event::SigninFailed(e) => app.emit("signin-failed", e),
            Event::LinkReceived => app.emit("link-received", ()),
            Event::Live(hint) => app.emit("live-hint", hint),
            Event::Notify(n) => {
                // A phone is told by push; while the app is open its pages
                // show the counts.
                #[cfg(desktop)]
                desktop::notify(app, &n);
                #[cfg(not(desktop))]
                let _ = n;
                Ok(())
            }
        };
        if let Err(e) = sent {
            tracing::warn!(error = %e, "an event didn't reach the window");
        }
    }
}

fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        "ios" => "ios",
        "android" => "android",
        _ => "linux",
    }
}

/// The app's name for itself where the person sees their sessions. It
/// names the kind of device and nothing about the person.
fn label() -> &'static str {
    match platform() {
        "macos" => "Faro Ally on Mac",
        "windows" => "Faro Ally on Windows",
        "ios" => "Faro Ally on iPhone",
        "android" => "Faro Ally on Android",
        _ => "Faro Ally on Linux",
    }
}

fn open_core(app: &AppHandle) -> Result<Core, Box<dyn std::error::Error>> {
    let data_dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&data_dir)?;
    // Read once per run, not once per request: a keychain read can ask the
    // person (faro_ally::CachedSecrets says when).
    #[cfg(all(target_vendor = "apple", not(feature = "dev")))]
    let secrets: Arc<dyn faro_ally::SecretStore> = Arc::new(faro_ally::CachedSecrets::new(
        faro_ally::KeychainSecrets::new(KEYCHAIN_SERVICE),
    ));
    // Elsewhere, and in a development build: a file only the user can read.
    #[cfg(not(all(target_vendor = "apple", not(feature = "dev"))))]
    let secrets: Arc<dyn faro_ally::SecretStore> =
        Arc::new(faro_ally::FileSecrets::new(data_dir.join("secrets.json")));

    // Touch ID or Face ID to unlock keys (ALLY-APP.md §9.3), only where
    // the sealed copy it makes is kept in the keychain.
    #[cfg(all(target_vendor = "apple", not(feature = "dev")))]
    let biometrics: Option<Arc<dyn faro_ally::Biometrics>> = Some(Arc::new(biometric::Enclave));
    #[cfg(not(all(target_vendor = "apple", not(feature = "dev"))))]
    let biometrics: Option<Arc<dyn faro_ally::Biometrics>> = None;

    #[cfg(target_os = "ios")]
    let push_tokens = Some(faro_ally_push::tokens(app.clone()));
    #[cfg(not(target_os = "ios"))]
    let push_tokens = None;

    let core = Core::open(CoreOptions {
        data_dir,
        secrets,
        info: AppInfo {
            version: app.package_info().version.to_string(),
            platform: platform().to_owned(),
            mobile: cfg!(mobile),
            dev: cfg!(feature = "dev"),
        },
        label: label().to_owned(),
        relay_url: RELAY_URL.filter(|r| !r.is_empty()).map(str::to_owned),
        push_tokens,
        biometrics,
        events: Arc::new(ShellEvents(app.clone())),
        clock: Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64)
        }),
    })?;
    Ok(core)
}

/// Whether the window may go to `url`: the app's own pages and nothing
/// else. A link that leaves is opened in the system's browser by
/// `open_external`; the window itself never shows another site.
fn is_app_page(url: &tauri::Url) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" => url.host_str() == Some("tauri.localhost"),
        "about" => url.as_str() == "about:blank",
        _ => false,
    }
}

fn open_window(app: &AppHandle) -> tauri::Result<()> {
    let builder =
        tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
            .on_navigation(is_app_page);
    #[cfg(desktop)]
    let builder = builder
        .title("Faro Ally")
        .inner_size(1100.0, 780.0)
        .min_inner_size(380.0, 520.0);
    builder.build()?;
    Ok(())
}

/// A link the system handed the app.
fn link_arrived(app: &AppHandle, url: String) {
    #[cfg(desktop)]
    desktop::show_window(app);
    let core = app.state::<Core>().inner().clone();
    tauri::async_runtime::spawn(async move { core.handle_link(&url).await });
}

fn refresh(app: &AppHandle) {
    let core = app.state::<Core>().inner().clone();
    tauri::async_runtime::spawn(async move {
        core.summary_refresh().await;
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();

    let builder = tauri::Builder::default();
    // First, so a second copy hands its link to this one and exits before
    // it sets anything else up.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
        desktop::show_window(app);
    }));
    let builder = builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init());
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_autostart::init(
        tauri_plugin_autostart::MacosLauncher::LaunchAgent,
        None,
    ));
    #[cfg(target_os = "ios")]
    let builder = builder.plugin(faro_ally_push::init());

    let app = builder
        .setup(|app| {
            let handle = app.handle().clone();
            let core = open_core(&handle)?;
            app.manage(core);
            open_window(&handle)?;
            #[cfg(desktop)]
            desktop::setup(&handle)?;

            let for_links = handle.clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    link_arrived(&for_links, url.to_string());
                }
            });
            refresh(&handle);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::accounts_list,
            commands::instance_probe,
            commands::account_add,
            commands::account_select,
            commands::account_remove,
            commands::account_sign_out,
            commands::account_set_notifications,
            commands::signin_start,
            commands::signin_pending,
            commands::signin_finish,
            commands::signin_cancel,
            commands::api,
            commands::api_bytes,
            commands::store_load,
            commands::store_set,
            commands::summary,
            commands::summary_refresh,
            commands::summary_seen,
            commands::push_enable,
            commands::push_disable,
            commands::settings_get,
            commands::settings_set,
            commands::open_external,
            commands::take_pending_link,
            commands::bio_status,
            commands::bio_enable,
            commands::bio_unlock,
            commands::bio_disable,
        ])
        .build(tauri::generate_context!())
        .expect("Faro Ally couldn't start");

    app.run(|app, event| match event {
        // The app came back to the front on a phone: see what's new.
        #[cfg(mobile)]
        tauri::RunEvent::Resumed => refresh(app),
        // A Mac app runs on without a window (desktop.rs); only Quit quits.
        // Elsewhere, closing the window is how the app is quit.
        #[cfg(target_os = "macos")]
        tauri::RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() {
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen { .. } => desktop::show_window(app),
        _ => {
            let _ = app;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_only_shows_the_apps_own_pages() {
        for ok in [
            "tauri://localhost/",
            "tauri://localhost/app/add?account=x",
            "http://tauri.localhost/supporting",
            "https://tauri.localhost/",
            "about:blank",
        ] {
            assert!(is_app_page(&ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "https://faro.example.org/",
            "https://evil.example/tauri.localhost",
            "http://localhost:5173/",
            "tauri://evil/",
            "file:///etc/passwd",
            "about:srcdoc",
            "data:text/html,hi",
            "javascript:alert(1)",
            "faro-ally://signin",
        ] {
            assert!(!is_app_page(&bad.parse().unwrap()), "{bad}");
        }
    }
}
