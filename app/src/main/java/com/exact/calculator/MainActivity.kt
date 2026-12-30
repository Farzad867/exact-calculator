package com.exact.calculator

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.core.content.ContextCompat
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.exact.calculator.calc.CalculatorScreen
import com.exact.calculator.core.VaultRepository
import com.exact.calculator.ui.VaultScreen
import com.exact.calculator.ui.theme.ExactCalculatorTheme

class MainActivity : ComponentActivity() {

    companion object {
        // Grace period while switching to SMS app to copy/paste keys or messages.
        // Screen-off or pressing Lock ALWAYS locks immediately (0ms).
        private const val BACKGROUND_LOCK_GRACE_MS = 60_000L
    }

    private lateinit var repository: VaultRepository
    private var isUnlocked by mutableStateOf(false)
    private var isFirstSetupUnlock by mutableStateOf(false)

    private val lockHandler = Handler(Looper.getMainLooper())
    private var backgroundedAtElapsedMs: Long = 0L
    private val autoLockRunnable = Runnable {
        if (isUnlocked) {
            lockVault()
        }
    }

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF && isUnlocked) {
                lockVault()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        repository = VaultRepository(applicationContext)

        ContextCompat.registerReceiver(
            this,
            screenOffReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        setContent {
            ExactCalculatorTheme {
                if (isUnlocked) {
                    VaultScreen(
                        repository = repository,
                        isFirstSetupUnlock = isFirstSetupUnlock,
                        onLockNow = { lockVault() }
                    )
                } else {
                    CalculatorScreen(
                        onCheckPinOnEquals = { expr ->
                            repository.handleCalculatorEqualsPin(expr)
                        },
                        onUnlocked = { firstSetup ->
                            unlockVault(firstSetup)
                        }
                    )
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        lockHandler.removeCallbacks(autoLockRunnable)
        if (isUnlocked && backgroundedAtElapsedMs > 0L) {
            val awayMs = SystemClock.elapsedRealtime() - backgroundedAtElapsedMs
            if (awayMs >= BACKGROUND_LOCK_GRACE_MS) {
                lockVault()
            }
        }
        backgroundedAtElapsedMs = 0L
    }

    override fun onStop() {
        super.onStop()
        if (!isUnlocked) return

        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val screenInteractive = pm?.isInteractive ?: false
        if (!screenInteractive) {
            // Screen turned off -> lock & wipe RAM immediately
            lockVault()
        } else {
            // User switched apps (e.g. to SMS app to copy/paste key or ciphertext):
            // FLAG_SECURE keeps Recents hidden; auto-lock & wipe RAM after 60s if they don't return.
            backgroundedAtElapsedMs = SystemClock.elapsedRealtime()
            lockHandler.removeCallbacks(autoLockRunnable)
            lockHandler.postDelayed(autoLockRunnable, BACKGROUND_LOCK_GRACE_MS)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        lockHandler.removeCallbacks(autoLockRunnable)
        runCatching { unregisterReceiver(screenOffReceiver) }
        if (::repository.isInitialized) {
            repository.lockAndClearMemory()
        }
    }

    private fun unlockVault(firstSetup: Boolean) {
        lockHandler.removeCallbacks(autoLockRunnable)
        backgroundedAtElapsedMs = 0L
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        isFirstSetupUnlock = firstSetup
        isUnlocked = true
    }

    private fun lockVault() {
        lockHandler.removeCallbacks(autoLockRunnable)
        backgroundedAtElapsedMs = 0L
        isUnlocked = false
        isFirstSetupUnlock = false
        repository.lockAndClearMemory()
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
