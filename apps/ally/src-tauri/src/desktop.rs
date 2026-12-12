//! What only a computer has: desktop notifications, the poll and live hints
//! while the app runs, and on a Mac a window that hides instead of quitting.
//!
//! There is no tray or menu-bar item. The app is an ordinary one: it is in
//! the Dock or the taskbar while it runs, and the counts are in its window.

use faro_ally::{Core, Notification};
use std::time::Duration;
use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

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
    // On a Mac, closing the window hides it and the app keeps running, as
    // Mac apps do: it stays in the Dock, clicking it there shows the window
    // again (`RunEvent::Reopen` in lib.rs), and Quit quits. So notifications
    // keep coming with the window closed. On Windows and Linux nothing
    // would be left to bring a hidden window back or to quit from, so
    // closing the window quits the app.
    #[cfg(target_os = "macos")]
    if let Some(w) = app.get_webview_window("main") {
        let window = w.clone();
        w.on_window_event(move |event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        });
    }

    // Live hints: a poll at once when something changes.
    let core = app.state::<Core>().inner().clone();
    tauri::async_runtime::spawn(async move { core.live_run().await });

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
