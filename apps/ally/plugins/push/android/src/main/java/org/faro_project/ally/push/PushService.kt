package org.faro_project.ally.push

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage

/**
 * Firebase's way into the app. A push that arrives while the app is closed
 * or behind another is shown by Firebase's own code before anything here
 * runs: the relay sends notification messages. The two callbacks only tell
 * the core to look, and neither reads what it is given.
 */
class PushService : FirebaseMessagingService() {
  override fun onCreate() {
    // Android can start this service in a process where nothing else of
    // the app has run, and there is no google-services.json to start
    // Firebase from.
    Fcm.start(applicationContext)
    super.onCreate()
  }

  /** The system changed the push address: the core registers the new one. */
  override fun onNewToken(token: String) {
    PushPlugin.wake()
  }

  /**
   * A push arrived while the app is in front. Android shows nothing then;
   * the core fetches what is new and the window shows it.
   */
  override fun onMessageReceived(message: RemoteMessage) {
    PushPlugin.wake()
  }
}
