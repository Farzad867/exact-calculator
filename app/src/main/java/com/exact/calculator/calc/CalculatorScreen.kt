package com.exact.calculator.calc

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Backspace
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.exact.calculator.core.PinCheckResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class CalcHistoryItem(
    val expression: String,
    val result: String
)

/**
 * Authentic Material You / AOSP Material 3 Calculator UI.
 * Visually and functionally indistinguishable from Android's stock calculator — zero hidden hints or clues.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CalculatorScreen(
    onCheckPinOnEquals: suspend (String) -> PinCheckResult,
    onUnlocked: (isFirstSetup: Boolean) -> Unit
) {
    var expression by remember { mutableStateOf("") }
    var justEvaluated by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var showScientific by remember { mutableStateOf(false) }
    var useDegrees by remember { mutableStateOf(true) }
    var inverseTrig by remember { mutableStateOf(false) }
    var showHistorySheet by remember { mutableStateOf(false) }
    var isCheckingPin by remember { mutableStateOf(false) }
    val history = remember { mutableStateListOf<CalcHistoryItem>() }

    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val exprScroll = rememberScrollState()

    // Live calculation preview (only shown when expression contains an operator/function)
    val livePreview by remember(expression, useDegrees) {
        derivedStateOf {
            val hasOperator = expression.any {
                it in setOf('+', '−', '×', '÷', '%', '^', '√', '!', 'π', 'e', '(') || it.isLetter()
            }
            if (!hasOperator || expression.isEmpty()) {
                ""
            } else {
                MathEngine.evaluate(expression, useDegrees)?.let { MathEngine.formatResult(it) } ?: ""
            }
        }
    }

    LaunchedEffect(expression) {
        exprScroll.scrollTo(exprScroll.maxValue)
    }

    fun appendToken(token: String) {
        errorMessage = null
        val isOperator = token in setOf("+", "−", "×", "÷", "^")
        if (justEvaluated) {
            if (isOperator || token == "%" || token == "!") {
                justEvaluated = false
            } else {
                expression = ""
                justEvaluated = false
            }
        }

        // Replace trailing binary operator if another binary operator is pressed
        if (isOperator && expression.isNotEmpty()) {
            val last = expression.last()
            if (last in setOf('+', '−', '×', '÷', '^')) {
                if (token == "−" && last in setOf('×', '÷', '^')) {
                    // allow negative exponent/divisor
                } else {
                    expression = expression.dropLast(1) + token
                    return
                }
            }
        }

        // Prevent duplicate decimal point in current number segment
        if (token == ".") {
            val currentSegment = expression.takeLastWhile { it.isDigit() || it == '.' }
            if (currentSegment.contains('.')) return
            if (currentSegment.isEmpty()) {
                expression += "0."
                return
            }
        }

        expression += token
    }

    fun appendSmartParenthesis() {
        errorMessage = null
        if (justEvaluated) {
            expression = ""
            justEvaluated = false
        }
        val opens = expression.count { it == '(' }
        val closes = expression.count { it == ')' }
        val last = expression.lastOrNull()
        val shouldClose = opens > closes && last != null && (last.isDigit() || last == ')' || last == 'π' || last == 'e' || last == '!' || last == '%')
        expression += if (shouldClose) ")" else "("
    }

    fun handleBackspace() {
        errorMessage = null
        justEvaluated = false
        if (expression.isEmpty()) return
        val funcSuffixes = listOf("sin⁻¹(", "cos⁻¹(", "tan⁻¹(", "sin(", "cos(", "tan(", "log(", "ln(")
        val matched = funcSuffixes.firstOrNull { expression.endsWith(it) }
        expression = if (matched != null) {
            expression.dropLast(matched.length)
        } else {
            expression.dropLast(1)
        }
    }

    fun handleClear() {
        expression = ""
        errorMessage = null
        justEvaluated = false
    }

    fun handleEquals() {
        if (expression.isEmpty()) return
        val snapshot = expression

        // Check PIN quietly off-main-thread only if pure >=4-digit integer
        if (snapshot.length >= 4 && snapshot.all { it in '0'..'9' }) {
            if (isCheckingPin) return
            isCheckingPin = true
            scope.launch {
                val pinResult = try {
                    withContext(Dispatchers.Default) {
                        onCheckPinOnEquals(snapshot)
                    }
                } finally {
                    isCheckingPin = false
                }
                when (pinResult) {
                    PinCheckResult.UnlockedFirstSetup -> {
                        expression = ""
                        errorMessage = null
                        justEvaluated = false
                        onUnlocked(true)
                        return@launch
                    }
                    PinCheckResult.Unlocked -> {
                        expression = ""
                        errorMessage = null
                        justEvaluated = false
                        onUnlocked(false)
                        return@launch
                    }
                    PinCheckResult.PanicWiped -> {
                        expression = "0"
                        errorMessage = null
                        justEvaluated = true
                        history.clear()
                        return@launch
                    }
                    PinCheckResult.NotPin -> {
                        // Behave 100% identically to normal calculator (no feedback, no error)
                        justEvaluated = true
                    }
                }
            }
            return
        }

        val evaluated = MathEngine.evaluate(snapshot, useDegrees)
        if (evaluated == null) {
            errorMessage = "Format error"
        } else {
            val formatted = MathEngine.formatResult(evaluated)
            if (formatted != snapshot) {
                history.add(0, CalcHistoryItem(snapshot, formatted))
                if (history.size > 50) history.removeAt(history.lastIndex)
            }
            expression = formatted
            errorMessage = null
            justEvaluated = true
        }
    }

    // Standard Android Calculator always lays out keys in LTR even in Persian locale
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.surface
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(bottom = innerPadding.calculateBottomPadding())
            ) {
                // Top Display Panel (rounded bottom corners like AOSP/Google Material 3 Calculator)
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(bottomStart = 28.dp, bottomEnd = 28.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(0.34f)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .statusBarsPadding()
                            .padding(horizontal = 24.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.SpaceBetween
                    ) {
                        // Subtle top DEG/RAD indicator (standard on stock Android Calculator)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (useDegrees) "DEG" else "RAD",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { useDegrees = !useDegrees }
                                    .padding(horizontal = 6.dp, vertical = 4.dp)
                            )
                            Spacer(Modifier.width(1.dp))
                        }

                        // Expression + Live Preview
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.End
                        ) {
                            val exprFontSize = when {
                                expression.length > 16 -> 32.sp
                                expression.length > 11 -> 42.sp
                                else -> 56.sp
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(exprScroll),
                                horizontalArrangement = Arrangement.End
                            ) {
                                Text(
                                    text = expression.ifEmpty { "0" },
                                    fontSize = exprFontSize,
                                    lineHeight = exprFontSize * 1.15f,
                                    fontWeight = FontWeight.Normal,
                                    color = if (expression.isEmpty())
                                        MaterialTheme.colorScheme.onSurface.copy(alpha = 0.35f)
                                    else
                                        MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    textAlign = TextAlign.End
                                )
                            }

                            Spacer(Modifier.height(6.dp))

                            Text(
                                text = errorMessage ?: livePreview,
                                fontSize = 26.sp,
                                color = if (errorMessage != null)
                                    MaterialTheme.colorScheme.error
                                else
                                    MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                textAlign = TextAlign.End,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(34.dp)
                            )
                        }

                        // Authentic history pull handle pill
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(
                                    interactionSource = remember { MutableInteractionSource() },
                                    indication = null
                                ) { showHistorySheet = true }
                                .padding(top = 4.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Box(
                                modifier = Modifier
                                    .width(36.dp)
                                    .height(4.dp)
                                    .clip(CircleShape)
                                    .background(MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.38f))
                            )
                        }
                    }
                }

                // Scientific row (compact always-visible bar + expandable full scientific keys)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        SciMiniButton("√") { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); appendToken("√(") }
                        SciMiniButton("π") { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); appendToken("π") }
                        SciMiniButton("^") { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); appendToken("^") }
                        SciMiniButton("!") { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); appendToken("!") }
                        IconButton(
                            onClick = { showScientific = !showScientific },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                imageVector = if (showScientific) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown,
                                contentDescription = "Scientific",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    AnimatedVisibility(
                        visible = showScientific,
                        enter = expandVertically(),
                        exit = shrinkVertically()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                            modifier = Modifier.padding(top = 4.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                SciMiniButton(if (useDegrees) "DEG" else "RAD") { useDegrees = !useDegrees }
                                SciMiniButton(if (inverseTrig) "sin⁻¹" else "sin") {
                                    appendToken(if (inverseTrig) "sin⁻¹(" else "sin(")
                                }
                                SciMiniButton(if (inverseTrig) "cos⁻¹" else "cos") {
                                    appendToken(if (inverseTrig) "cos⁻¹(" else "cos(")
                                }
                                SciMiniButton(if (inverseTrig) "tan⁻¹" else "tan") {
                                    appendToken(if (inverseTrig) "tan⁻¹(" else "tan(")
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                SciMiniButton("INV", highlighted = inverseTrig) { inverseTrig = !inverseTrig }
                                SciMiniButton("e") { appendToken("e") }
                                SciMiniButton("ln") { appendToken("ln(") }
                                SciMiniButton("log") { appendToken("log(") }
                            }
                        }
                    }
                }

                // Main 5x4 Material 3 Calculator Keypad
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(0.66f)
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    val numBg = MaterialTheme.colorScheme.surfaceContainerLow
                    val numFg = MaterialTheme.colorScheme.onSurface
                    val opBg = MaterialTheme.colorScheme.secondaryContainer
                    val opFg = MaterialTheme.colorScheme.onSecondaryContainer
                    val acBg = MaterialTheme.colorScheme.tertiaryContainer
                    val acFg = MaterialTheme.colorScheme.onTertiaryContainer
                    val eqBg = MaterialTheme.colorScheme.primaryContainer
                    val eqFg = MaterialTheme.colorScheme.onPrimaryContainer

                    CalcRow(Modifier.weight(1f)) {
                        CalcKey("AC", acBg, acFg, fontSize = 24.sp) { handleClear() }
                        CalcKey("( )", opBg, opFg, fontSize = 24.sp) { appendSmartParenthesis() }
                        CalcKey("%", opBg, opFg, fontSize = 28.sp) { appendToken("%") }
                        CalcKey("÷", opBg, opFg, fontSize = 32.sp) { appendToken("÷") }
                    }
                    CalcRow(Modifier.weight(1f)) {
                        CalcKey("7", numBg, numFg) { appendToken("7") }
                        CalcKey("8", numBg, numFg) { appendToken("8") }
                        CalcKey("9", numBg, numFg) { appendToken("9") }
                        CalcKey("×", opBg, opFg, fontSize = 32.sp) { appendToken("×") }
                    }
                    CalcRow(Modifier.weight(1f)) {
                        CalcKey("4", numBg, numFg) { appendToken("4") }
                        CalcKey("5", numBg, numFg) { appendToken("5") }
                        CalcKey("6", numBg, numFg) { appendToken("6") }
                        CalcKey("−", opBg, opFg, fontSize = 32.sp) { appendToken("−") }
                    }
                    CalcRow(Modifier.weight(1f)) {
                        CalcKey("1", numBg, numFg) { appendToken("1") }
                        CalcKey("2", numBg, numFg) { appendToken("2") }
                        CalcKey("3", numBg, numFg) { appendToken("3") }
                        CalcKey("+", opBg, opFg, fontSize = 32.sp) { appendToken("+") }
                    }
                    CalcRow(Modifier.weight(1f)) {
                        CalcKey("0", numBg, numFg) { appendToken("0") }
                        CalcKey(".", numBg, numFg, fontSize = 32.sp) { appendToken(".") }
                        CalcIconKey(numBg, numFg) { handleBackspace() }
                        CalcKey("=", eqBg, eqFg, fontSize = 34.sp) { handleEquals() }
                    }
                }
            }

            if (showHistorySheet) {
                ModalBottomSheet(
                    onDismissRequest = { showHistorySheet = false }
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "History",
                                style = MaterialTheme.typography.titleMedium
                            )
                            if (history.isNotEmpty()) {
                                TextButton(onClick = { history.clear() }) {
                                    Text("Clear")
                                }
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        if (history.isEmpty()) {
                            Text(
                                text = "No history",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(vertical = 32.dp)
                            )
                        } else {
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 360.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                items(history) { item ->
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(12.dp))
                                            .clickable {
                                                expression = item.result
                                                justEvaluated = true
                                                showHistorySheet = false
                                            }
                                            .padding(12.dp),
                                        horizontalAlignment = Alignment.End
                                    ) {
                                        Text(
                                            text = item.expression,
                                            style = MaterialTheme.typography.bodyLarge,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = item.result,
                                            style = MaterialTheme.typography.headlineSmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                }
                            }
                        }
                        Spacer(Modifier.height(24.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun CalcRow(
    modifier: Modifier = Modifier,
    content: @Composable RowScope.() -> Unit
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
        content = content
    )
}

@Composable
private fun RowScope.CalcKey(
    label: String,
    containerColor: Color,
    contentColor: Color,
    fontSize: androidx.compose.ui.unit.TextUnit = 30.sp,
    onClick: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    Surface(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        shape = CircleShape,
        color = containerColor,
        contentColor = contentColor,
        modifier = Modifier
            .weight(1f)
            .fillMaxHeight()
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = label,
                fontSize = fontSize,
                fontWeight = FontWeight.Normal,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun RowScope.CalcIconKey(
    containerColor: Color,
    contentColor: Color,
    onClick: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    Surface(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        shape = CircleShape,
        color = containerColor,
        contentColor = contentColor,
        modifier = Modifier
            .weight(1f)
            .fillMaxHeight()
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = Icons.AutoMirrored.Outlined.Backspace,
                contentDescription = "Backspace",
                modifier = Modifier.size(26.dp)
            )
        }
    }
}

@Composable
private fun SciMiniButton(
    label: String,
    highlighted: Boolean = false,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(14.dp))
            .background(
                if (highlighted) MaterialTheme.colorScheme.secondaryContainer
                else Color.Transparent
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 6.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 18.sp,
            fontWeight = FontWeight.Medium,
            color = if (highlighted) MaterialTheme.colorScheme.onSecondaryContainer
            else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
