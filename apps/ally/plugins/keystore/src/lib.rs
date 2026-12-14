//! Faro Ally's Android Keystore plugin (docs/ALLY-APP.md §9.3, "On
//! Android"): unlocking an account's keys with a Class 3 ("strong")
//! fingerprint or face.
//!
//! The Kotlin half (`android/src/main/java/org/faro_project/ally/keystore/`)
//! keeps one AES-256 key per account in the Android Keystore, which needs
//! the sensor's match for every use, and asks for it with `BiometricPrompt`
//! and a `CryptoObject`. Everything else (the `FAN1` envelope, the prompt's
//! words, what each refusal means) is `faro_ally::android_bio`, where it is
//! tested. No command is exposed to the pages: the core reaches this through
//! [`biometrics`], its `Biometrics`.
//!
//! The Kotlin commands run on Android's UI thread and the calls here wait
//! for them, so none of these may be made on that thread: the shell's `bio_*`
//! commands run them off it.

#![cfg(target_os = "android")]

use faro_ally::android_bio::{Keystore, KeystoreBiometrics, Prompt, Rejection};
use faro_ally::Biometrics;
use faro_proto::encoding::{b64_decode, b64_encode};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::plugin::mobile::PluginInvokeError;
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime};
use zeroize::{Zeroize, Zeroizing};

/// The Kotlin half's package.
const ANDROID_PACKAGE: &str = "org.faro_project.ally.keystore";

struct Plugin<R: Runtime>(PluginHandle<R>);

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("faro-ally-keystore")
        .setup(|app, api| {
            let handle = api.register_android_plugin(ANDROID_PACKAGE, "KeystorePlugin")?;
            app.manage(Plugin(handle));
            Ok(())
        })
        .build()
}

/// The core's way to the Keystore and the prompt.
pub fn biometrics<R: Runtime>(app: AppHandle<R>) -> Arc<dyn Biometrics> {
    Arc::new(KeystoreBiometrics(Android(app)))
}

struct Android<R: Runtime>(AppHandle<R>);

#[derive(Serialize)]
struct AccountArgs<'a> {
    account: &'a str,
}

#[derive(Serialize)]
struct PromptArgs<'a> {
    title: &'a str,
    subtitle: &'a str,
    description: &'a str,
    cancel: &'a str,
}

impl<'a> From<&'a Prompt> for PromptArgs<'a> {
    fn from(p: &'a Prompt) -> Self {
        PromptArgs {
            title: &p.title,
            subtitle: &p.subtitle,
            description: &p.description,
            cancel: &p.cancel,
        }
    }
}

#[derive(Serialize)]
struct SealArgs<'a> {
    account: &'a str,
    /// The seed, base64url: wiped here once sent.
    secret: String,
    context: String,
    #[serde(flatten)]
    prompt: PromptArgs<'a>,
}

#[derive(Serialize)]
struct OpenArgs<'a> {
    account: &'a str,
    iv: String,
    sealed: String,
    context: String,
    #[serde(flatten)]
    prompt: PromptArgs<'a>,
}

#[derive(Deserialize)]
struct StatusAnswer {
    available: String,
}

#[derive(Deserialize)]
struct SealAnswer {
    iv: String,
    sealed: String,
}

#[derive(Deserialize)]
struct OpenAnswer {
    secret: String,
}

fn rejection(e: PluginInvokeError) -> Rejection {
    match e {
        PluginInvokeError::InvokeRejected(r) => Rejection {
            code: r.code,
            message: r.message,
        },
        other => Rejection {
            code: None,
            message: Some(other.to_string()),
        },
    }
}

fn not_loaded() -> Rejection {
    Rejection::new("unavailable", "the plugin isn't loaded")
}

fn bytes(s: &str) -> Result<Vec<u8>, Rejection> {
    b64_decode(s).map_err(|_| Rejection::new("failed", "answer"))
}

impl<R: Runtime> Android<R> {
    fn handle(&self) -> Result<PluginHandle<R>, Rejection> {
        self.0
            .try_state::<Plugin<R>>()
            .map(|p| p.0.clone())
            .ok_or_else(not_loaded)
    }
}

impl<R: Runtime> Keystore for Android<R> {
    fn status(&self) -> Result<String, Rejection> {
        let answer: StatusAnswer = self
            .handle()?
            .run_mobile_plugin("status", ())
            .map_err(rejection)?;
        Ok(answer.available)
    }

    fn seal(
        &self,
        account: &str,
        secret: &[u8],
        aad: &[u8],
        prompt: &Prompt,
    ) -> Result<(Vec<u8>, Vec<u8>), Rejection> {
        let handle = self.handle()?;
        let mut args = SealArgs {
            account,
            secret: b64_encode(secret),
            context: b64_encode(aad),
            prompt: prompt.into(),
        };
        let answer = handle.run_mobile_plugin::<SealAnswer>("seal", &args);
        args.secret.zeroize();
        let answer = answer.map_err(rejection)?;
        Ok((bytes(&answer.iv)?, bytes(&answer.sealed)?))
    }

    fn open(
        &self,
        account: &str,
        iv: &[u8],
        boxed: &[u8],
        aad: &[u8],
        prompt: &Prompt,
    ) -> Result<Zeroizing<Vec<u8>>, Rejection> {
        let args = OpenArgs {
            account,
            iv: b64_encode(iv),
            sealed: b64_encode(boxed),
            context: b64_encode(aad),
            prompt: prompt.into(),
        };
        let mut answer: OpenAnswer = self
            .handle()?
            .run_mobile_plugin("open", &args)
            .map_err(rejection)?;
        let secret = b64_decode(&answer.secret).map(Zeroizing::new);
        answer.secret.zeroize();
        secret.map_err(|_| Rejection::new("failed", "answer"))
    }

    /// Asked for and not waited on: the core may hold its lock here, and a
    /// command on the UI thread may be waiting for that lock.
    fn delete(&self, account: &str) {
        let Ok(handle) = self.handle() else { return };
        let account = account.to_owned();
        tauri::async_runtime::spawn(async move {
            let _ = handle
                .run_mobile_plugin_async::<()>("discard", AccountArgs { account: &account })
                .await;
        });
    }
}
