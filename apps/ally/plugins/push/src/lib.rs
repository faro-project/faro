//! Faro Ally's iOS push plugin (docs/ALLY-APP-PLAN.md §7).
//!
//! It does one thing: get this phone's push address (the APNs device
//! token) from the system, asking the person for permission to show
//! notifications when the core says to. It shows nothing itself. When a
//! push arrives, iOS displays the relay's fixed sentence without running
//! any of the app's code.
//!
//! The Swift half is `ios/Sources/PushPlugin.swift`. No command is exposed
//! to the pages: the core calls [`tokens`] through `PushTokens`.

#![cfg(target_os = "ios")]

use faro_ally::{CoreError, PushToken, PushTokens, TokenFuture};
use faro_proto::push::{PushEnvironment, PushPlatform};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime};

tauri::ios_plugin_binding!(init_plugin_faro_ally_push);

struct Push<R: Runtime>(PluginHandle<R>);

#[derive(Serialize)]
struct TokenArgs {
    prompt: bool,
}

#[derive(Deserialize)]
struct TokenAnswer {
    /// The device token, as lowercase hex.
    token: String,
    /// `sandbox` for a development build, `production` otherwise: the
    /// app's own `aps-environment`.
    environment: String,
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("faro-ally-push")
        .setup(|app, api| {
            let handle = api.register_ios_plugin(init_plugin_faro_ally_push)?;
            app.manage(Push(handle));
            Ok(())
        })
        .build()
}

struct Tokens<R: Runtime>(AppHandle<R>);

/// The core's way to this phone's push address.
pub fn tokens<R: Runtime>(app: AppHandle<R>) -> Arc<dyn PushTokens> {
    Arc::new(Tokens(app))
}

impl<R: Runtime> PushTokens for Tokens<R> {
    fn token(&self, prompt: bool) -> TokenFuture<'_> {
        Box::pin(async move {
            let unavailable =
                |why: String| CoreError::new("push_unavailable", format!("No push address: {why}"));
            let push = self
                .0
                .try_state::<Push<R>>()
                .ok_or_else(|| unavailable("the plugin isn't loaded".into()))?;
            let answer: TokenAnswer = push
                .0
                .run_mobile_plugin_async("token", TokenArgs { prompt })
                .await
                .map_err(|e| {
                    let text = e.to_string();
                    if text.contains("permission_denied") {
                        CoreError::new(
                            "permission_denied",
                            "Notifications are turned off for Faro Ally in Settings.",
                        )
                    } else {
                        unavailable(text)
                    }
                })?;
            let ok = (32..=200).contains(&answer.token.len())
                && answer.token.bytes().all(|b| b.is_ascii_hexdigit());
            if !ok {
                return Err(unavailable(
                    "the system gave an address of the wrong shape".into(),
                ));
            }
            Ok(PushToken {
                platform: PushPlatform::Apns,
                environment: if answer.environment == "sandbox" {
                    PushEnvironment::Sandbox
                } else {
                    PushEnvironment::Production
                },
                token: answer.token.to_ascii_lowercase(),
            })
        })
    }
}
