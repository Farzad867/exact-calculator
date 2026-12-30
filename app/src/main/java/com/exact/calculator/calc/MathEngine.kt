package com.exact.calculator.calc

import java.math.BigDecimal
import java.math.MathContext
import java.math.RoundingMode
import kotlin.math.*

/**
 * Full recursive-descent scientific & arithmetic calculator evaluator.
 * Supports: +, -, ×, ÷, %, ^, √, !, π, e, parentheses, implicit multiplication,
 * sin, cos, tan, asin, acos, atan, ln, log, DEG/RAD modes.
 */
object MathEngine {

    fun evaluate(expression: String, useDegrees: Boolean = true): Double? {
        val cleaned = normalizeExpression(expression)
        if (cleaned.isEmpty()) return null
        return try {
            val parser = Parser(cleaned, useDegrees)
            val result = parser.parseExpression()
            if (parser.hasRemaining() || result.isNaN() || result.isInfinite()) null else result
        } catch (_: Exception) {
            null
        }
    }

    fun formatResult(value: Double): String {
        if (value.isNaN() || value.isInfinite()) return "Error"
        // Clean up floating-point dust near zero or integers (e.g., sin(180°) ≈ 1.2e-16)
        val adjusted = if (abs(value) < 1e-12) 0.0 else value
        val absVal = abs(adjusted)

        if (absVal != 0.0 && (absVal >= 1e12 || absVal < 1e-7)) {
            val formatted = String.format(java.util.Locale.US, "%.8E", adjusted)
            return formatted.replace(Regex("0+E"), "E").replace(".E", "E")
        }

        val bd = BigDecimal.valueOf(adjusted)
            .round(MathContext(12, RoundingMode.HALF_UP))
            .stripTrailingZeros()
        val plain = bd.toPlainString()
        return if (plain == "-0") "0" else plain
    }

    private fun normalizeExpression(expr: String): String {
        val trimmed = expr.replace(" ", "")
            .replace("×", "*")
            .replace("÷", "/")
            .replace("−", "-")
            .replace("–", "-")
            .replace(",", "")
        if (trimmed.isEmpty()) return ""

        // Auto-close unmatched opening parentheses for smooth live preview
        val opens = trimmed.count { it == '(' }
        val closes = trimmed.count { it == ')' }
        val balanced = if (opens > closes) trimmed + ")".repeat(opens - closes) else trimmed
        return balanced
    }

    private class Parser(
        private val input: String,
        private val useDegrees: Boolean
    ) {
        private var pos = 0

        fun hasRemaining(): Boolean = pos < input.length

        private fun peek(): Char? = if (pos < input.length) input[pos] else null

        private fun consume(): Char = input[pos++]

        fun parseExpression(): Double {
            var left = parseTerm()
            while (true) {
                when (peek()) {
                    '+' -> {
                        consume()
                        left += parseTerm()
                    }
                    '-' -> {
                        consume()
                        left -= parseTerm()
                    }
                    else -> break
                }
            }
            return left
        }

        private fun parseTerm(): Double {
            var left = parsePower()
            while (true) {
                when (val ch = peek()) {
                    '*' -> {
                        consume()
                        left *= parsePower()
                    }
                    '/' -> {
                        consume()
                        val right = parsePower()
                        if (right == 0.0) throw ArithmeticException("Division by zero")
                        left /= right
                    }
                    // Implicit multiplication: 2π, 2(3), (2)(3), 2√4, 2sin(30)
                    '(', 'π', 'e', '√' -> {
                        left *= parsePower()
                    }
                    else -> {
                        if (ch != null && ch.isLetter()) {
                            left *= parsePower()
                        } else {
                            break
                        }
                    }
                }
            }
            return left
        }

        private fun parsePower(): Double {
            val base = parseUnary()
            return if (peek() == '^') {
                consume()
                val exp = parsePower() // Right-associative
                base.pow(exp)
            } else {
                base
            }
        }

        private fun parseUnary(): Double {
            return when (peek()) {
                '+' -> {
                    consume()
                    parseUnary()
                }
                '-' -> {
                    consume()
                    -parseUnary()
                }
                '√' -> {
                    consume()
                    val v = parseUnary()
                    if (v < 0.0) throw ArithmeticException("Negative sqrt")
                    sqrt(v)
                }
                else -> parsePostfix()
            }
        }

        private fun parsePostfix(): Double {
            var value = parsePrimary()
            while (true) {
                when (peek()) {
                    '!' -> {
                        consume()
                        value = factorial(value)
                    }
                    '%' -> {
                        consume()
                        value /= 100.0
                    }
                    else -> break
                }
            }
            return value
        }

        private fun parsePrimary(): Double {
            val ch = peek() ?: throw IllegalArgumentException("Unexpected end")
            return when {
                ch == '(' -> {
                    consume()
                    val v = parseExpression()
                    if (peek() == ')') consume()
                    v
                }
                ch == 'π' -> {
                    consume()
                    PI
                }
                ch == 'e' && (pos + 1 >= input.length || !input[pos + 1].isLetter()) -> {
                    consume()
                    E
                }
                ch.isDigit() || ch == '.' -> parseNumber()
                ch.isLetter() -> parseFunction()
                else -> throw IllegalArgumentException("Unexpected char: $ch")
            }
        }

        private fun parseNumber(): Double {
            val start = pos
            var hasDot = false
            while (pos < input.length) {
                val c = input[pos]
                if (c.isDigit()) {
                    pos++
                } else if (c == '.' && !hasDot) {
                    hasDot = true
                    pos++
                } else {
                    break
                }
            }
            // Handle scientific E notation (e.g. 1.5E-4)
            if (pos < input.length && (input[pos] == 'E' || input[pos] == 'e') &&
                pos + 1 < input.length && (input[pos + 1].isDigit() || input[pos + 1] == '+' || input[pos + 1] == '-')
            ) {
                pos++
                if (pos < input.length && (input[pos] == '+' || input[pos] == '-')) pos++
                while (pos < input.length && input[pos].isDigit()) pos++
            }
            return input.substring(start, pos).toDouble()
        }

        private fun parseFunction(): Double {
            val start = pos
            while (pos < input.length && (input[pos].isLetter() || input[pos] == '⁻' || input[pos] == '¹')) {
                pos++
            }
            val name = input.substring(start, pos).lowercase()
            val arg = if (peek() == '(') {
                consume()
                val v = parseExpression()
                if (peek() == ')') consume()
                v
            } else {
                parseUnary()
            }

            fun toRad(x: Double) = if (useDegrees) Math.toRadians(x) else x
            fun fromRad(x: Double) = if (useDegrees) Math.toDegrees(x) else x

            return when (name) {
                "sin" -> sin(toRad(arg))
                "cos" -> cos(toRad(arg))
                "tan" -> {
                    val rad = toRad(arg)
                    if (abs(cos(rad)) < 1e-12) throw ArithmeticException("Undefined tan")
                    tan(rad)
                }
                "asin", "sin⁻¹" -> fromRad(asin(arg))
                "acos", "cos⁻¹" -> fromRad(acos(arg))
                "atan", "tan⁻¹" -> fromRad(atan(arg))
                "ln" -> {
                    if (arg <= 0.0) throw ArithmeticException("Invalid ln")
                    ln(arg)
                }
                "log" -> {
                    if (arg <= 0.0) throw ArithmeticException("Invalid log")
                    log10(arg)
                }
                "sqrt" -> {
                    if (arg < 0.0) throw ArithmeticException("Negative sqrt")
                    sqrt(arg)
                }
                else -> throw IllegalArgumentException("Unknown function: $name")
            }
        }

        private fun factorial(v: Double): Double {
            if (v < 0 || v > 170 || v != floor(v)) throw ArithmeticException("Invalid factorial")
            var acc = 1.0
            for (i in 2..v.toInt()) acc *= i
            return acc
        }
    }
}
