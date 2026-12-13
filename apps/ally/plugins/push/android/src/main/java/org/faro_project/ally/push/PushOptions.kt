package org.faro_project.ally.push

/**
 * Firebase's client options for this app, as the build was given them
 * (build.gradle.kts). They identify the app to Firebase and are not secret:
 * every copy of the app carries them.
 */
internal data class PushOptions(
  val projectId: String,
  val appId: String,
  val apiKey: String,
  val senderId: String
) {
  companion object {
    /** All four, or nothing: a build without them has no push. */
    fun from(projectId: String?, appId: String?, apiKey: String?, senderId: String?): PushOptions? {
      val all = listOf(projectId, appId, apiKey, senderId).map { it?.trim().orEmpty() }
      if (all.any { it.isEmpty() }) {
        return null
      }
      return PushOptions(all[0], all[1], all[2], all[3])
    }
  }
}

/**
 * Why `token` gave no push address. Each starts with the word the Rust half
 * looks for (src/lib.rs).
 */
internal object Refusal {
  /** The person hasn't allowed notifications, or said no. */
  const val PERMISSION = "permission_denied"

  /** No Google Play services on this phone, so no FCM. */
  const val NO_PLAY_SERVICES = "no_play_services"

  /** The app was built without Firebase's options. */
  const val NOT_BUILT = "push_unavailable: this build has no Firebase options"

  private const val NO_ADDRESS = "no_push_address"
  private const val LONGEST_REASON = 120

  /**
   * Firebase couldn't give a token. Its own word for why goes along
   * (`SERVICE_NOT_AVAILABLE`, `FIS_AUTH_ERROR`, …), cut short and with
   * nothing but printable ASCII, so it is safe in a log line.
   */
  fun ofFailure(message: String?): String {
    val reason = message.orEmpty()
    if (reason.contains("MISSING_INSTANCEID_SERVICE")) {
      return NO_PLAY_SERVICES
    }
    val plain = reason.filter { it in ' '..'~' }.trim().take(LONGEST_REASON)
    return if (plain.isEmpty()) NO_ADDRESS else "$NO_ADDRESS: $plain"
  }
}
