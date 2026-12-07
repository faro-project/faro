//! The commands the pages call (apps/ally/README.md). Each is one call into
//! the core. Arguments are `snake_case`, as the contract writes them.

use faro_ally::{
    AccountList, AccountSummary, ApiBytes, ApiResponse, AppAccount, AppInfo, BioSecret, BioStatus,
    Core, CoreError, InstanceProbe, PendingLink, PendingSignIn,
};
use serde::Serialize;
use std::collections::BTreeMap;
use tauri::{AppHandle, State};

type Answer<T> = Result<T, CoreError>;

#[tauri::command]
pub fn app_info(core: State<'_, Core>) -> AppInfo {
    core.app_info()
}

#[tauri::command]
pub fn accounts_list(core: State<'_, Core>) -> AccountList {
    core.accounts_list()
}

#[tauri::command]
pub async fn instance_probe(core: State<'_, Core>, url: String) -> Answer<InstanceProbe> {
    core.instance_probe(&url).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn account_add(
    core: State<'_, Core>,
    url: String,
    instance_id: String,
) -> Answer<AppAccount> {
    core.account_add(&url, &instance_id).await
}

#[tauri::command]
pub fn account_select(core: State<'_, Core>, account: String) -> Answer<()> {
    core.account_select(&account)
}

#[tauri::command]
pub async fn account_remove(core: State<'_, Core>, account: String) -> Answer<()> {
    core.account_remove(&account).await
}

#[tauri::command]
pub async fn account_sign_out(core: State<'_, Core>, account: String) -> Answer<()> {
    core.account_sign_out(&account).await
}

#[tauri::command]
pub fn account_set_notifications(
    core: State<'_, Core>,
    account: String,
    on: bool,
) -> Answer<AppAccount> {
    core.account_set_notifications(&account, on)
}

#[tauri::command]
pub async fn signin_start(
    core: State<'_, Core>,
    account: String,
    email: String,
) -> Answer<PendingSignIn> {
    core.signin_start(&account, &email).await
}

#[tauri::command]
pub fn signin_pending(core: State<'_, Core>) -> Vec<PendingSignIn> {
    core.signin_pending()
}

#[tauri::command]
pub async fn signin_finish(core: State<'_, Core>, link: String) -> Answer<AppAccount> {
    core.signin_finish(&link).await
}

#[tauri::command]
pub fn signin_cancel(core: State<'_, Core>, account: String) -> Answer<()> {
    core.signin_cancel(&account)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn api(
    core: State<'_, Core>,
    account: String,
    method: String,
    path: String,
    body: Option<String>,
    max_bytes: Option<usize>,
) -> Answer<ApiResponse> {
    core.api(&account, &method, &path, body, max_bytes).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn api_bytes(
    core: State<'_, Core>,
    account: String,
    path: String,
    max_bytes: Option<usize>,
) -> Answer<ApiBytes> {
    core.api_bytes(&account, &path, max_bytes).await
}

#[tauri::command]
pub fn store_load(core: State<'_, Core>, account: String) -> Answer<BTreeMap<String, String>> {
    core.store_load(&account)
}

#[tauri::command]
pub fn store_set(
    core: State<'_, Core>,
    account: String,
    key: String,
    value: Option<String>,
) -> Answer<()> {
    core.store_set(&account, &key, value.as_deref())
}

#[tauri::command]
pub fn summary(core: State<'_, Core>) -> Vec<AccountSummary> {
    core.summary()
}

#[tauri::command]
pub async fn summary_refresh(core: State<'_, Core>) -> Answer<Vec<AccountSummary>> {
    Ok(core.summary_refresh().await)
}

#[tauri::command]
pub fn summary_seen(core: State<'_, Core>, account: String) -> Answer<()> {
    core.summary_seen(&account)
}

#[tauri::command]
pub async fn push_enable(core: State<'_, Core>, account: String) -> Answer<AppAccount> {
    core.push_enable(&account).await
}

#[tauri::command]
pub async fn push_disable(core: State<'_, Core>, account: String) -> Answer<AppAccount> {
    core.push_disable(&account).await
}

#[derive(Serialize)]
pub struct Settings {
    /// `null` where there is no such thing (a phone).
    open_at_login: Option<bool>,
}

#[tauri::command]
pub fn settings_get(app: AppHandle) -> Settings {
    Settings {
        open_at_login: open_at_login(&app),
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn settings_set(app: AppHandle, open_at_login: bool) -> Answer<Settings> {
    set_open_at_login(&app, open_at_login)?;
    Ok(settings_get(app))
}

#[cfg(desktop)]
fn open_at_login(app: &AppHandle) -> Option<bool> {
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch().is_enabled().ok()
}

#[cfg(desktop)]
fn set_open_at_login(app: &AppHandle, on: bool) -> Answer<()> {
    use tauri_plugin_autostart::ManagerExt;
    let launcher = app.autolaunch();
    if on {
        launcher.enable()
    } else {
        launcher.disable()
    }
    .map_err(|e| CoreError::new("settings", format!("Couldn't change Open at login: {e}")))
}

#[cfg(mobile)]
fn open_at_login(_app: &AppHandle) -> Option<bool> {
    None
}

#[cfg(mobile)]
fn set_open_at_login(_app: &AppHandle, _on: bool) -> Answer<()> {
    Ok(())
}

/// Open a link in the system's browser or mail app, or an enrollment link
/// in Faro's client. The core decides what may leave: `https:`, `mailto:`
/// and a well-formed `faro://enroll` link, nothing else.
#[tauri::command]
pub fn open_external(app: AppHandle, url: String) -> Answer<()> {
    use tauri_plugin_opener::OpenerExt;
    let refused = || CoreError::new("not_allowed", "Faro Ally doesn't open that kind of link.");
    let url = faro_ally::link::external_url(&url).map_err(|_| refused())?;
    app.opener()
        .open_url(url.as_str(), None::<&str>)
        .map_err(|e| CoreError::new("open_failed", format!("Couldn't open the link: {e}")))
}

#[tauri::command]
pub fn take_pending_link(core: State<'_, Core>) -> Option<PendingLink> {
    core.take_pending_link()
}

// Unlocking keys with a fingerprint or face (ALLY-APP.md §9.3). `kind` is
// `member` or `ally`.

#[tauri::command]
pub fn bio_status(core: State<'_, Core>, account: String, kind: String) -> Answer<BioStatus> {
    core.bio_status(&account, &kind)
}

/// Keep a sealed copy of an unlocked key. Asks the person nothing.
#[tauri::command]
pub fn bio_enable(
    core: State<'_, Core>,
    account: String,
    kind: String,
    secret: String,
) -> Answer<BioStatus> {
    let secret = zeroize::Zeroizing::new(secret);
    core.bio_enable(&account, &kind, &secret)
}

/// Ask for the fingerprint or face and answer with the key. The question
/// waits for the person, so it is asked off the window's thread, which
/// keeps drawing and taking clicks meanwhile.
#[tauri::command]
pub async fn bio_unlock(core: State<'_, Core>, account: String, kind: String) -> Answer<BioSecret> {
    let core = core.inner().clone();
    tauri::async_runtime::spawn_blocking(move || core.bio_unlock(&account, &kind))
        .await
        .map_err(|e| {
            CoreError::new(
                "bio_failed",
                format!("The device couldn't open the key ({e})."),
            )
        })?
}

#[tauri::command]
pub fn bio_disable(core: State<'_, Core>, account: String, kind: String) -> Answer<BioStatus> {
    core.bio_disable(&account, &kind)
}
