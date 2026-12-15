package io.prodify.app

import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import org.json.JSONObject

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }

  // The page reads the wallpaper colors through window.ProdifyAndroid (Design style → Expressive → Wallpaper).
  override fun onWebViewCreate(webView: WebView) {
    webView.addJavascriptInterface(SystemColors(), "ProdifyAndroid")
  }

  inner class SystemColors {
    /* Android 12+ builds tonal palettes from the wallpaper (Material You). Returns the middle tone (500) of each:
       accent1 is the source color the app uses as its seed; the others carry the system's own palette style.
       Empty before Android 12. */
    @JavascriptInterface
    fun wallpaperColors(): String {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return ""
      val hex = { id: Int -> String.format("#%06x", getColor(id) and 0xffffff) }
      return JSONObject()
        .put("accent1", hex(android.R.color.system_accent1_500))
        .put("accent2", hex(android.R.color.system_accent2_500))
        .put("accent3", hex(android.R.color.system_accent3_500))
        .put("neutral1", hex(android.R.color.system_neutral1_500))
        .put("neutral2", hex(android.R.color.system_neutral2_500))
        .toString()
    }
  }
}
