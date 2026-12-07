package org.faro_project.android

import android.content.Context
import org.faro_project.core.FaroAndroidException

/**
 * What a failed call to the core says to the member: a plain headline for the kind of failure, what
 * to do, and the core's own words for the instance's operator. A certificate that couldn't be
 * verified is never called a network error.
 */
data class ErrorText(val title: String, val body: String, val detail: String?) {
    /** The headline and what to do, as one paragraph. */
    override fun toString() = "$title. $body"

    companion object {
        fun of(context: Context, e: Throwable): ErrorText {
            val detail = e.message?.takeIf { it.isNotBlank() }
            fun text(title: Int, body: Int) = ErrorText(context.getString(title), context.getString(body), detail)
            return when (e) {
                is FaroAndroidException.Certificate -> text(R.string.error_certificate_title, R.string.error_certificate_body)
                is FaroAndroidException.Network -> text(R.string.error_network_title, R.string.error_network_body)
                is FaroAndroidException.Instance -> text(R.string.error_instance_title, R.string.error_instance_body)
                is FaroAndroidException.Integrity -> text(R.string.error_integrity_title, R.string.error_integrity_body)
                is FaroAndroidException.Invalid -> text(R.string.error_invalid_title, R.string.error_invalid_body)
                is FaroAndroidException.State -> text(R.string.error_state_title, R.string.error_state_body)
                else -> text(R.string.error_other_title, R.string.error_other_body)
            }
        }
    }
}
