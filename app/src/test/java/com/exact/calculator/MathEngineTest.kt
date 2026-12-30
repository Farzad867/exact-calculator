package com.exact.calculator

import com.exact.calculator.calc.MathEngine
import org.junit.Assert.*
import org.junit.Test

class MathEngineTest {

    @Test
    fun basicAndScientificCalculations() {
        assertEquals("14", MathEngine.formatResult(MathEngine.evaluate("2+3×4")!!))
        assertEquals("20", MathEngine.formatResult(MathEngine.evaluate("(2+3)×4")!!))
        assertEquals("12", MathEngine.formatResult(MathEngine.evaluate("√(144)")!!))
        assertEquals("120", MathEngine.formatResult(MathEngine.evaluate("5!")!!))
        assertEquals("0.5", MathEngine.formatResult(MathEngine.evaluate("sin(30)", useDegrees = true)!!))
        assertEquals("2", MathEngine.formatResult(MathEngine.evaluate("log(100)")!!))
        assertEquals("8", MathEngine.formatResult(MathEngine.evaluate("2^3")!!))
        assertNull(MathEngine.evaluate("5÷0"))
    }
}
