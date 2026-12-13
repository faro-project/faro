package org.faro_project.ally.push

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailabilityLight
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions

/**
 * Firebase, started by hand. The app has no google-services.json, so
 * Firebase's own start-up finds no options and does nothing: there is no
 * Firebase app, and nothing is sent to Google, until [start] runs. That
 * happens when the person turns push on, and after that whenever the core
 * asks for the push address or a push arrives.
 */
internal object Fcm {
  /** The channel ids the relay names in each send (relay/src/fcm.rs). */
  const val CHANNEL_URGENT = "urgent"
  const val CHANNEL_OTHER = "other"

  private const val PREFS = "faro_ally_push"
  private const val HELD = "address_held"

  /** Null in a build without Firebase's options: no push at all. */
  val options: PushOptions? = PushOptions.from(
    BuildConfig.FCM_PROJECT_ID,
    BuildConfig.FCM_APP_ID,
    BuildConfig.FCM_API_KEY,
    BuildConfig.FCM_SENDER_ID
  )

  /** Start Firebase with the build's options. False if the build has none. */
  @Synchronized
  fun start(context: Context): Boolean {
    val o = options ?: return false
    val app = context.applicationContext
    if (FirebaseApp.getApps(app).isEmpty()) {
      FirebaseApp.initializeApp(
        app,
        FirebaseOptions.Builder()
          .setProjectId(o.projectId)
          .setApplicationId(o.appId)
          .setApiKey(o.apiKey)
          .setGcmSenderId(o.senderId)
          .build()
      )
    }
    return true
  }

  /**
   * Whether this phone may have a token at Firebase: set when Firebase is
   * first started, cleared when the token is deleted. While it is clear,
   * `forget` has nothing to do and doesn't start Firebase to find out.
   */
  fun held(context: Context): Boolean =
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(HELD, false)

  fun setHeld(context: Context, held: Boolean) {
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(HELD, held).apply()
  }

  /**
   * False where Google Play services is missing or turned off, so there is
   * no FCM. An old version that wants an update counts as there: the token
   * request says so itself if it can't work.
   */
  fun playServices(context: Context): Boolean =
    when (GoogleApiAvailabilityLight.getInstance().isGooglePlayServicesAvailable(context)) {
      ConnectionResult.SERVICE_MISSING,
      ConnectionResult.SERVICE_DISABLED,
      ConnectionResult.SERVICE_INVALID -> false
      else -> true
    }

  /**
   * The two channels a push is shown on, so a person can silence one in
   * Android's settings. Making a channel that exists changes nothing the
   * person has set.
   */
  fun createChannels(context: Context) {
    val manager = context.getSystemService(NotificationManager::class.java) ?: return
    val urgent = NotificationChannel(
      CHANNEL_URGENT,
      context.getString(R.string.faro_ally_push_channel_urgent),
      NotificationManager.IMPORTANCE_HIGH
    )
    urgent.description = context.getString(R.string.faro_ally_push_channel_urgent_about)
    val other = NotificationChannel(
      CHANNEL_OTHER,
      context.getString(R.string.faro_ally_push_channel_other),
      NotificationManager.IMPORTANCE_DEFAULT
    )
    other.description = context.getString(R.string.faro_ally_push_channel_other_about)
    manager.createNotificationChannel(urgent)
    manager.createNotificationChannel(other)
  }
}
