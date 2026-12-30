package com.exact.calculator

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.exact.calculator.calc.CalculatorScreen
import com.exact.calculator.core.VaultRepository
import com.exact.calculator.ui.VaultScreen
import com.exact.calculator.ui.theme.ExactCalculatorTheme

class MainActivity : ComponentActivity() {

    private lateinit var repository: VaultRepository
    private var isUnlocked by mutableStateOf(false)
    private var isFirstSetupUnlock by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        repository = VaultRepository(applicationContext)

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

    override fun onStop() {
        super.onStop()
        // Immediately lock and return to stock calculator when leaving the app or locking screen,
        // while keeping the vault open during in-app system dialogs (e.g. camera permission prompt).
        if (isUnlocked) {
            lockVault()
        }
    }

    private fun unlockVault(firstSetup: Boolean) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        isFirstSetupUnlock = firstSetup
        isUnlocked = true
    }

    private fun lockVault() {
        isUnlocked = false
        isFirstSetupUnlock = false
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
