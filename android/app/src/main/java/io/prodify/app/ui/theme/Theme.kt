@file:OptIn(ExperimentalMaterial3ExpressiveApi::class)

package io.prodify.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import com.materialkolor.PaletteStyle
import com.materialkolor.dynamicColorScheme

/**
 * Prodify on Android: Material 3 Expressive (expressive motion, shapes and type), colored either from the wallpaper
 * (Android 12+) or from the Prodify accent the person picked, the same accents as the desktop app (Tokens.kt).
 */
@Composable
fun ProdifyTheme(
    accent: String = Tokens.DEFAULT_ACCENT,
    wallpaperColors: Boolean = true,
    dark: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colors = when {
        wallpaperColors && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        else -> remember(accent, dark) {
            val a = Tokens.accents[accent] ?: Tokens.accents.getValue(Tokens.DEFAULT_ACCENT)
            dynamicColorScheme(seedColor = if (dark) a.dark else a.light, isDark = dark, isAmoled = false, style = PaletteStyle.Expressive)
        }
    }
    MaterialExpressiveTheme(
        colorScheme = colors,
        motionScheme = MotionScheme.expressive(),
        content = content,
    )
}
