// Faro Ally's Android push plugin (docs/ALLY-APP.md §6.4.3).
//
// Three commands, called from Rust only (apps/ally/plugins/push/src/lib.rs),
// never by the pages:
//
//   token { prompt } -> { token, environment }
//       This phone's push address: the FCM registration token. With
//       `prompt`, the person is asked to allow notifications if they
//       haven't been. `environment` is always "production" for FCM.
//   forget
//       No account uses push any more: delete the token.
//   watch { handler }
//       The channel the core is told on when a push arrives while the app
//       is open, or when the system changes the token.
//
// The plugin shows nothing itself. The relay sends FCM notification
// messages, so Android shows the relay's fixed sentence without running any
// of this code; a tap opens the app.

package org.faro_project.ally.push

import android.Manifest
import android.app.Activity
import android.os.Build
import android.webkit.WebView
import androidx.core.app.NotificationManagerCompat
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import com.google.firebase.messaging.FirebaseMessaging

@InvokeArg
class TokenArgs {
  var prompt: Boolean = false
}

@InvokeArg
class WatchArgs {
  lateinit var handler: Channel
}

private const val NOTIFICATIONS = "notifications"

@TauriPlugin(
  permissions = [
    Permission(strings = [Manifest.permission.POST_NOTIFICATIONS], alias = NOTIFICATIONS)
  ]
)
class PushPlugin(private val activity: Activity) : Plugin(activity) {
  companion object {
    @Volatile
    private var handler: Channel? = null

    /**
     * Tell the core to look for what is new. Nothing listens until the
     * app's window exists, and then the core looks by itself at start.
     */
    fun wake() {
      try {
        handler?.send(JSObject())
      } catch (_: Throwable) {
        // The core looks again when the app next comes to the front.
      }
    }
  }

  override fun load(webView: WebView) {
    super.load(webView)
    if (Fcm.options != null) {
      // At every start, so Android's settings list both before the first
      // push arrives. This needs nothing from Firebase.
      Fcm.createChannels(activity)
    }
  }

  @Command
  fun token(invoke: Invoke) {
    val args = invoke.parseArgs(TokenArgs::class.java)
    if (Fcm.options == null) {
      invoke.reject(Refusal.NOT_BUILT)
      return
    }
    if (!Fcm.playServices(activity)) {
      invoke.reject(Refusal.NO_PLAY_SERVICES)
      return
    }
    if (allowed()) {
      fetch(invoke)
      return
    }
    // Android 13 and later ask the person. Before that notifications are
    // allowed unless the person turned them off, which only they can undo.
    if (args.prompt && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      requestPermissionForAlias(NOTIFICATIONS, invoke, "permissionAnswered")
    } else {
      invoke.reject(Refusal.PERMISSION)
    }
  }

  @PermissionCallback
  private fun permissionAnswered(invoke: Invoke) {
    if (allowed()) {
      fetch(invoke)
    } else {
      invoke.reject(Refusal.PERMISSION)
    }
  }

  @Command
  fun forget(invoke: Invoke) {
    if (!Fcm.held(activity) || !Fcm.start(activity)) {
      invoke.resolve()
      return
    }
    try {
      FirebaseMessaging.getInstance().deleteToken().addOnCompleteListener { task ->
        // Not deleted (no network, say): still held, and the core asks
        // again at its next refresh.
        if (task.isSuccessful) {
          Fcm.setHeld(activity, false)
        }
        invoke.resolve()
      }
    } catch (_: Exception) {
      invoke.resolve()
    }
  }

  @Command
  fun watch(invoke: Invoke) {
    val args = invoke.parseArgs(WatchArgs::class.java)
    handler = args.handler
    invoke.resolve()
  }

  /** Whether Android will show this app's notifications at all. */
  private fun allowed(): Boolean = NotificationManagerCompat.from(activity).areNotificationsEnabled()

  private fun fetch(invoke: Invoke) {
    try {
      Fcm.start(activity)
      Fcm.setHeld(activity, true)
      FirebaseMessaging.getInstance().token.addOnCompleteListener { task ->
        val token = if (task.isSuccessful) task.result else null
        if (token.isNullOrEmpty()) {
          invoke.reject(Refusal.ofFailure(task.exception?.message))
        } else {
          val answer = JSObject()
          answer.put("token", token)
          answer.put("environment", "production")
          invoke.resolve(answer)
        }
      }
    } catch (e: Exception) {
      invoke.reject(Refusal.ofFailure(e.message))
    }
  }
}
