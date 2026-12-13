package org.faro_project.ally

import android.graphics.Color
import android.os.Bundle
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }

  // A web view is white until its page has drawn: at every start, and each
  // time the pages load afresh (opening an account does). Made transparent,
  // it shows the window behind it instead, and themes.xml gives the window
  // the pages' own background colour, by day and by night.
  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    webView.setBackgroundColor(Color.TRANSPARENT)
  }
}
