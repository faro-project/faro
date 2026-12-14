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
// Likewise, on Windows, where the sealed copy is kept in Credential Manager.
#[cfg(all(windows, not(feature = "dev")))]
mod hello;

use faro_ally::{AppInfo, Core, CoreOptions, Event, Events};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_deep_link::DeepLinkExt;

/// The push relay this build uses, if it was built with one. An instance
/// must name the same relay for push to be offered at all.
const RELAY_URL: Option<&str> = option_env!("FARO_ALLY_RELAY_URL");

/// The service the keychain items (and, on Windows, the credentials: named
/// `org.faro-project.ally/<key>`, and on Linux the Secret Service items'
/// `application` attribute) are kept under.
#[cfg(all(
    any(target_vendor = "apple", windows, target_os = "linux"),
    not(feature = "dev")
))]
const SECRET_SERVICE: &str = "org.faro-project.ally";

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
    // On Windows the app's files are in the local profile: Tauri's data
    // directory there is in the roaming one, which a domain can copy to
    // every PC the person signs in to (ALLY-APP.md §6.4.1).
    #[cfg(windows)]
    let data_dir = app.path().app_local_data_dir()?;
    #[cfg(not(windows))]
    let data_dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&data_dir)?;
    // Read once per run, not once per request: a keychain read can ask the
    // person (faro_ally::CachedSecrets says when).
    #[cfg(all(target_vendor = "apple", not(feature = "dev")))]
    let secrets: Arc<dyn faro_ally::SecretStore> = Arc::new(faro_ally::CachedSecrets::new(
        faro_ally::KeychainSecrets::new(SECRET_SERVICE),
    ));
    // Windows: Credential Manager, kept on this PC only.
    #[cfg(all(windows, not(feature = "dev")))]
    let secrets: Arc<dyn faro_ally::SecretStore> = Arc::new(faro_ally::CachedSecrets::new(
        faro_ally::CredentialSecrets::new(SECRET_SERVICE),
    ));
    // Linux: the Secret Service, or a file when none runs, chosen once and
    // recorded by the core (faro_ally::PlacedSecrets says how).
    #[cfg(all(target_os = "linux", not(feature = "dev")))]
    let secrets: Arc<dyn faro_ally::SecretStore> = Arc::new(faro_ally::CachedSecrets::new(
        faro_ally::PlacedSecrets::new(
            faro_ally::SecretServiceKeyring::new(SECRET_SERVICE),
            faro_ally::FileSecrets::new(data_dir.join("secrets.json")),
        ),
    ));
    // Elsewhere, and in a development build: a file only the user can read.
    #[cfg(not(all(
        any(target_vendor = "apple", windows, target_os = "linux"),
        not(feature = "dev")
    )))]
    let secrets: Arc<dyn faro_ally::SecretStore> =
        Arc::new(faro_ally::FileSecrets::new(data_dir.join("secrets.json")));

    // Touch ID or Face ID to unlock keys (ALLY-APP.md §9.3), only where
    // the sealed copy it makes is kept in the keychain; Windows Hello, only
    // where it is kept in Credential Manager.
    #[cfg(all(target_vendor = "apple", not(feature = "dev")))]
    let biometrics: Option<Arc<dyn faro_ally::Biometrics>> = Some(Arc::new(biometric::Enclave));
    #[cfg(all(windows, not(feature = "dev")))]
    let biometrics: Option<Arc<dyn faro_ally::Biometrics>> = Some(Arc::new(hello::Hello));
    // Android: a Keystore key that needs a Class 3 fingerprint or face. What
    // keeps the copy safe is that key, which no other app can use and which
    // never leaves the TEE or StrongBox, not the file the copy is kept in,
    // so a development build offers it too (to try in an emulator).
    #[cfg(target_os = "android")]
    let biometrics: Option<Arc<dyn faro_ally::Biometrics>> =
        Some(faro_ally_keystore::biometrics(app.clone()));
    #[cfg(not(any(
        all(any(target_vendor = "apple", windows), not(feature = "dev")),
        target_os = "android"
    )))]
    let biometrics: Option<Arc<dyn faro_ally::Biometrics>> = None;

    // A phone, if the build can get a push address at all: an Android
    // build made without Firebase's options can't, and offers no push.
    #[cfg(mobile)]
    let push_tokens = faro_ally_push::configured().then(|| faro_ally_push::tokens(app.clone()));
    #[cfg(not(mobile))]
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

/// The host the pages are served from inside the Android app:
/// `app.androidTauriProtocolHostname` in `tauri.conf.json` (ALLY-APP.md
/// §6.4.3). A test keeps the two the same.
const ANDROID_PAGE_HOST: &str = "ally.faro-project.org";

/// Whether the window may go to `url`: the app's own pages and nothing
/// else. A link that leaves is opened in the system's browser by
/// `open_external`; the window itself never shows another site.
fn is_app_page(url: &tauri::Url) -> bool {
    is_page_of(url, cfg!(target_os = "android"))
}

/// [`is_app_page`], for the Android app or for the others. Android's pages
/// have a host of their own, over `https` only; anywhere else that host is
/// the real one on the internet, which the window must never show.
fn is_page_of(url: &tauri::Url, android: bool) -> bool {
    match (url.scheme(), url.host_str()) {
        ("tauri", Some("localhost")) => true,
        ("http" | "https", Some("tauri.localhost")) => true,
        ("https", Some(ANDROID_PAGE_HOST)) => android,
        ("about", _) => url.as_str() == "about:blank",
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

/// How long the same link is taken to be one delivery, not two.
const SAME_LINK_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// The link last handed to the core, and when. A link that starts the app
/// can reach it twice, once from `get_current` and once as an open-URL
/// event (as on a Mac or an iPhone); a sign-in link works only once, so the
/// second delivery would show a failure for a sign-in that worked.
#[derive(Default)]
struct RecentLink(std::sync::Mutex<Option<(String, std::time::Instant)>>);

impl RecentLink {
    /// Whether `url` is new, as opposed to the one just seen.
    fn is_new(&self, url: &str, now: std::time::Instant) -> bool {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((seen, at)) = last.as_ref() {
            if seen == url && now.duration_since(*at) < SAME_LINK_WITHIN {
                return false;
            }
        }
        *last = Some((url.to_owned(), now));
        true
    }
}

/// A link the system handed the app.
fn link_arrived(app: &AppHandle, url: String) {
    if !app
        .state::<RecentLink>()
        .is_new(&url, std::time::Instant::now())
    {
        return;
    }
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
    // On Android the plugin says when a push arrived while the app is open
    // (Android shows nothing then) or the system changed the push address:
    // look for what is new, which also registers a new address.
    #[cfg(mobile)]
    let builder = builder.plugin(faro_ally_push::init(|app: &AppHandle| {
        if app.try_state::<Core>().is_some() {
            refresh(app);
        }
    }));

    #[cfg(target_os = "android")]
    let builder = builder.plugin(faro_ally_keystore::init());

    let app = builder
        .setup(|app| {
            let handle = app.handle().clone();
            let core = open_core(&handle)?;
            app.manage(core);
            app.manage(RecentLink::default());
            open_window(&handle)?;
            #[cfg(desktop)]
            desktop::setup(&handle)?;

            let for_links = handle.clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    link_arrived(&for_links, url.to_string());
                }
            });
            // The link the app was started with: the listener above is
            // only told of links that arrive while it runs. Asked after it
            // is set up and the core is managed, so nothing is lost on a
            // phone, on Windows or on Linux.
            match app.deep_link().get_current() {
                Ok(Some(urls)) => {
                    for url in urls {
                        link_arrived(&handle, url.to_string());
                    }
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "couldn't ask for the starting link"),
            }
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
            commands::secrets_status,
            commands::secrets_move_to_keyring,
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
    use std::time::{Duration, Instant};

    #[test]
    fn one_link_delivered_twice_is_handled_once() {
        let recent = RecentLink::default();
        let t0 = Instant::now();
        assert!(recent.is_new("faro-ally://signin?token=a", t0));
        // The same link at once, from the other source.
        assert!(!recent.is_new(
            "faro-ally://signin?token=a",
            t0 + Duration::from_millis(300)
        ));
        // Another link is new, and replaces the one remembered.
        assert!(recent.is_new("faro-ally://signin?token=b", t0 + Duration::from_secs(1)));
        assert!(recent.is_new("faro-ally://signin?token=a", t0 + Duration::from_secs(2)));
        // The same link much later is the person trying again.
        assert!(recent.is_new("faro-ally://signin?token=a", t0 + Duration::from_secs(60)));
    }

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

    #[test]
    fn the_android_window_shows_the_pages_at_their_own_host() {
        // Opening an account reloads the pages (`location.assign`), which on
        // Android asks this for `https://ally.faro-project.org/…`.
        for ok in [
            "https://ally.faro-project.org/",
            "https://ally.faro-project.org/supporting/member?id=usr_1",
            "https://ally.faro-project.org/app/add?account=x",
        ] {
            let url = ok.parse().unwrap();
            assert!(is_page_of(&url, true), "{ok}");
            // Off Android that address is a real site.
            assert!(!is_page_of(&url, false), "{ok}");
        }
        for bad in [
            "http://ally.faro-project.org/",
            "https://faro-project.org/",
            "https://evil.ally.faro-project.org/",
            "https://ally.faro-project.org.evil.example/",
            "https://faro.example.org/",
        ] {
            assert!(!is_page_of(&bad.parse().unwrap(), true), "{bad}");
        }
        // What was allowed everywhere still is.
        for ok in ["http://tauri.localhost/", "about:blank"] {
            assert!(is_page_of(&ok.parse().unwrap(), true), "{ok}");
        }
    }

    #[test]
    fn the_android_host_is_the_one_tauri_serves_the_pages_from() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(
            conf["app"]["androidTauriProtocolHostname"].as_str(),
            Some(ANDROID_PAGE_HOST)
        );
    }
}
