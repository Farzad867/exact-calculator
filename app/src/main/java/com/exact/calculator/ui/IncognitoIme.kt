package com.exact.calculator.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.view.inputmethod.EditorInfo
import androidx.compose.runtime.Composable
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputMethodRequest

/**
 * Wraps vault screens so every text input automatically sets EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING,
 * instructing Android keyboards (Gboard, Samsung Keyboard, SwiftKey, etc.) to enter Incognito / No-Learning mode.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun IncognitoKeyboardScope(content: @Composable () -> Unit) {
    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            val wrapped = PlatformTextInputMethodRequest { outAttrs ->
                val ic = request.createInputConnection(outAttrs)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    outAttrs.imeOptions = outAttrs.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                }
                ic
            }
            nextHandler.startInputMethod(wrapped)
        },
        content = content
    )
}

/**
 * Copies text to clipboard marked with EXTRA_IS_SENSITIVE on Android 13+ so OS clipboard
 * popups and keyboard clipboard histories hide/exclude sensitive vault text.
 */
fun copySensitiveToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, text).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
    }
    cm.setPrimaryClip(clip)
}

/**
 * Clears the system clipboard using Android 9+ clearPrimaryClip() with fallback for API 26-27.
 */
fun clearSystemClipboard(context: Context) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        cm.clearPrimaryClip()
    } else {
        cm.setPrimaryClip(ClipData.newPlainText("", ""))
    }
}
