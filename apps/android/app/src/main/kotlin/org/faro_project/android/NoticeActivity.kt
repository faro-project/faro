package org.faro_project.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.faro_project.android.ui.FaroTheme
import org.faro_project.android.ui.NoticeScreen

/**
 * A full-screen notice from Faro (`show_notice`), such as the sign-in notice and the monthly reminder. A
 * window with an OK button, not only a notification, so Focus modes can't silently drop it. It stays
 * pending until the member taps OK.
 */
class NoticeActivity : ComponentActivity() {
    private var notices by mutableStateOf<List<String>>(emptyList())

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)
        setContent {
            FaroTheme {
                NoticeScreen(notices) {
                    NoticeStore.clear(this)
                    finish()
                }
            }
        }
        load()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        load()
    }

    private fun load() {
        notices = NoticeStore.pending(this)
        if (notices.isEmpty()) finish()
    }
}
