//! Faro Ally's push plugin for phones (docs/ALLY-APP-PLAN.md §7,
//! docs/ALLY-APP.md §6.4.2 and §6.4.3).
//!
//! It gets this phone's push address from the system (the APNs device
//! token on an iPhone, the FCM registration token on Android), asking the
//! person for permission to show notifications when the core says to. It
//! shows nothing itself. When a push arrives, the system displays the
//! relay's fixed sentence without running any of the app's code.
//!
//! The Swift half is `ios/Sources/PushPlugin.swift`, the Kotlin half
//! `android/src/main/java/org/faro_project/ally/push/`. No command is
//! exposed to the pages: the core calls [`tokens`] through `PushTokens`.
//!
//! On Android the app is built with Firebase's client options
//! (`FARO_ALLY_FCM_*`, read here and by `android/build.gradle.kts`). A
//! build without them has no push: [`configured`] says so, and the shell
//! then gives the core no `PushTokens` at all.

#![cfg(any(target_os = "ios", target_os = "android"))]

#[cfg(target_os = "android")]
use faro_ally::ForgetFuture;
use faro_ally::{CoreError, PushToken, PushTokens, TokenFuture};
use faro_proto::push::{PushEnvironment, PushPlatform};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_faro_ally_push);

/// The Kotlin half's package.
#[cfg(target_os = "android")]
const ANDROID_PACKAGE: &str = "org.faro_project.ally.push";

#[cfg(target_os = "ios")]
const PLATFORM: PushPlatform = PushPlatform::Apns;
#[cfg(target_os = "android")]
const PLATFORM: PushPlatform = PushPlatform::Fcm;

/// Firebase's client options, as the build was given them. Only whether
/// they are all there matters here: the Kotlin half is the one that uses
/// them.
#[cfg(target_os = "android")]
const FCM_OPTIONS: [Option<&str>; 4] = [
    option_env!("FARO_ALLY_FCM_PROJECT_ID"),
    option_env!("FARO_ALLY_FCM_APP_ID"),
    option_env!("FARO_ALLY_FCM_API_KEY"),
    option_env!("FARO_ALLY_FCM_SENDER_ID"),
];

/// Whether this build can get a push address at all. Always on an iPhone;
/// on Android only when it was built with Firebase's options.
pub fn configured() -> bool {
    #[cfg(target_os = "android")]
    let all = FCM_OPTIONS
        .iter()
        .all(|o| o.is_some_and(|v| !v.trim().is_empty()));
    #[cfg(target_os = "ios")]
    let all = true;
    all
}

struct Push<R: Runtime>(PluginHandle<R>);

#[derive(Serialize)]
struct TokenArgs {
    prompt: bool,
}

#[derive(Deserialize)]
struct TokenAnswer {
    /// The push address: the device token as hex (iPhone), or the FCM
    /// registration token as Firebase gave it (Android).
    token: String,
    /// `sandbox` for a development build of the iPhone app, `production`
    /// otherwise: the app's own `aps-environment`. Always `production` on
    /// Android.
    environment: String,
}

/// The channel the Kotlin half tells the core on.
#[cfg(target_os = "android")]
#[derive(Serialize)]
struct WatchArgs {
    handler: tauri::ipc::Channel,
}

/// `on_wake` is called when there may be something new and the app is
/// running: on Android, when a push arrives while the app is in front
/// (Android shows nothing then) and when the system changes the push
/// address. An iPhone has no such moment and never calls it: the app looks
/// when it comes to the front.
pub fn init<R: Runtime>(on_wake: impl Fn(&AppHandle<R>) + Send + Sync + 'static) -> TauriPlugin<R> {
    Builder::new("faro-ally-push")
        .setup(move |app, api| {
            #[cfg(target_os = "ios")]
            let handle = {
                let _ = on_wake;
                api.register_ios_plugin(init_plugin_faro_ally_push)?
            };
            #[cfg(target_os = "android")]
            let handle = {
                let handle = api.register_android_plugin(ANDROID_PACKAGE, "PushPlugin")?;
                let for_wake = app.clone();
                let handler = tauri::ipc::Channel::new(move |_| {
                    on_wake(&for_wake);
                    Ok(())
                });
                // If this fails the app still looks when it comes to the
                // front; it only stops hearing of a push while it is open.
                let _ = handle.run_mobile_plugin::<()>("watch", WatchArgs { handler });
                handle
            };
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

fn no_address(why: &str) -> CoreError {
    CoreError::new("no_push_address", format!("No push address: {why}"))
}

/// What a rejected `token` call means. Each half starts its rejection with
/// one of these words; `no_push_address` is looked for first because it is
/// the one followed by the system's own words.
fn refusal(text: &str) -> CoreError {
    if text.contains("no_push_address") {
        no_address(text)
    } else if text.contains("permission_denied") {
        CoreError::new(
            "permission_denied",
            "Notifications are turned off for Faro Ally in Settings.",
        )
    } else if text.contains("no_play_services") {
        CoreError::new(
            "no_play_services",
            "This phone has no Google Play services, which push on Android needs.",
        )
    } else if text.contains("push_unavailable") {
        CoreError::new("push_unavailable", format!("No push address: {text}"))
    } else {
        no_address(text)
    }
}

/// Whether `token` could be a push address of this platform. The relay
/// checks the same (`relay/src/handle.rs`, `check_token`).
fn shaped(token: &str) -> bool {
    match PLATFORM {
        PushPlatform::Apns => {
            (32..=200).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
        }
        PushPlatform::Fcm => {
            !token.is_empty()
                && token.len() <= faro_proto::push::MAX_TOKEN_LEN
                && token.bytes().all(|b| b.is_ascii_graphic())
        }
    }
}

impl<R: Runtime> PushTokens for Tokens<R> {
    fn token(&self, prompt: bool) -> TokenFuture<'_> {
        Box::pin(async move {
            let push = self
                .0
                .try_state::<Push<R>>()
                .ok_or_else(|| no_address("the plugin isn't loaded"))?;
            let answer: TokenAnswer = push
                .0
                .run_mobile_plugin_async("token", TokenArgs { prompt })
                .await
                .map_err(|e| refusal(&e.to_string()))?;
            if !shaped(&answer.token) {
                return Err(no_address("the system gave an address of the wrong shape"));
            }
            Ok(PushToken {
                platform: PLATFORM,
                environment: if answer.environment == "sandbox" {
                    PushEnvironment::Sandbox
                } else {
                    PushEnvironment::Production
                },
                token: match PLATFORM {
                    PushPlatform::Apns => answer.token.to_ascii_lowercase(),
                    // An FCM token's letters mean what they are.
                    PushPlatform::Fcm => answer.token,
                },
            })
        })
    }

    /// Android: delete the FCM token. An iPhone keeps its device token; the
    /// instance's handle is what was withdrawn.
    #[cfg(target_os = "android")]
    fn forget(&self) -> ForgetFuture<'_> {
        Box::pin(async move {
            if let Some(push) = self.0.try_state::<Push<R>>() {
                let _ = push.0.run_mobile_plugin_async::<()>("forget", ()).await;
            }
        })
    }
}
