package com.syconx.ssc.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val Sky = Color(0xFF0EA5E9)
private val Slate = Color(0xFF0F172A)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Slate,
    background = Slate,
    surface = Slate,
    surfaceContainer = Color(0xFF1E293B),
)

private val LightColors = lightColorScheme(
    primary = Sky,
    onPrimary = Color.White,
)

/** Status colours used across screens, readable in light and dark. */
object StatusColors {
    val ok = Color(0xFF16A34A)
    val warn = Color(0xFFD97706)
    val bad = Color(0xFFDC2626)
    val idle = Color(0xFF64748B)
}

@Composable
fun ServerSideControlTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val context = LocalContext.current
    val colors = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        dark -> DarkColors
        else -> LightColors
    }
    MaterialTheme(colorScheme = colors, content = content)
}
