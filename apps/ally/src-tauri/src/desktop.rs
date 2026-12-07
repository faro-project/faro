//! What only a computer has: the tray (menu-bar) item, a window that hides
//! instead of quitting, desktop notifications, and the poll while running.

use faro_ally::{AccountSummary, Core, Notification};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

const TRAY: &str = "main";
/// How often the running app asks each instance what is new.
const POLL_EVERY: Duration = Duration::from_secs(120);
/// Added to each wait, at random, so many apps don't ask at once.
const POLL_JITTER_SECS: u64 = 20;

pub fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    // Closing the window hides it; the tray item brings it back.
    if let Some(w) = app.get_webview_window("main") {
        let window = w.clone();
        w.on_window_event(move |event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        });
    }

    let open = MenuItem::with_id(app, "open", "Open Faro Ally", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Faro Ally", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
    let mut tray = TrayIconBuilder::with_id(TRAY)
        .tooltip("Faro Ally")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;

    // The poll, for as long as the app runs (ALLY-APP.md §11).
    let core = app.state::<Core>().inner().clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let mut b = [0u8; 1];
            let _ = getrandom::getrandom(&mut b);
            let jitter = u64::from(b[0]) % (POLL_JITTER_SECS + 1);
            tokio::time::sleep(POLL_EVERY + Duration::from_secs(jitter)).await;
            core.summary_refresh().await;
        }
    });
    Ok(())
}

/// The tray item's tooltip says how much is new. Counts only.
pub fn show_counts(app: &AppHandle, all: &[AccountSummary]) {
    let (mut urgent, mut normal) = (0u64, 0u64);
    for m in all.iter().flat_map(|s| &s.members) {
        urgent += u64::from(m.urgent);
        normal += u64::from(m.normal);
    }
    let text = match (urgent, normal) {
        (0, 0) => "Faro Ally".to_owned(),
        (0, n) => format!("Faro Ally: {n} new"),
        (u, 0) => format!("Faro Ally: {u} urgent"),
        (u, n) => format!("Faro Ally: {u} urgent, {n} new"),
    };
    if let Some(tray) = app.tray_by_id(TRAY) {
        let _ = tray.set_tooltip(Some(text));
    }
}

/// A desktop notification with the core's words: what the alert email
/// says, never anything decrypted.
pub fn notify(app: &AppHandle, n: &Notification) {
    if let Err(e) = app
        .notification()
        .builder()
        .title(&n.title)
        .body(&n.body)
        .show()
    {
        tracing::warn!(error = %e, "a notification wasn't shown");
    }
}
