package bayern.kickner.kovexy

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Untrusted text for the log and the admin UI. */
class TextCleaningTest {
    /** Line and paragraph separators and characters outside the basic plane cannot forge a log line. */
    @Test
    fun logEscapingCoversWholeCodePoints(): Unit {
        assertEquals("a\\u2028b\\u2029c", escapeLogMessage("a b c"))
        assertEquals("x\\ue0041y", escapeLogMessage("x󠁁y"), "a tag character is one code point")
        assertEquals("smile 😀", escapeLogMessage("smile 😀"), "other characters stay")
    }

    /** Control characters become one space, formatting characters vanish, runs of spaces collapse, the ends are trimmed. */
    @Test
    fun cleanTextExamples(): Unit {
        assertEquals("a b", cleanText("a\nb", 100))
        assertEquals("a b", cleanText("a\t\r\n b", 100), "a run of control characters and spaces is one space")
        assertEquals("ab", cleanText("a\u200bb", 100), "zero width space")
        assertEquals("ab", cleanText("a\u202eb", 100), "right to left override")
        assertEquals("ab", cleanText("a\ufeffb", 100), "byte order mark")
        assertEquals("x", cleanText("\udb40\udc01x", 100), "a tag character outside the basic plane")
        assertEquals("a b", cleanText("  a    b  ", 100))
        assertEquals("smile \ud83d\ude00", cleanText("smile \ud83d\ude00", 100), "other characters stay")
        assertNull(cleanText("", 10))
        assertNull(cleanText(" \n\t\u200b ", 10), "nothing visible is left")
        assertNull(cleanText("abc", 0))
        assertEquals("ab", cleanText("ab cd", 3), "cut, then trimmed again")
        assertEquals("x".repeat(512), cleanText("x".repeat(2000), 512))
    }

    /** On any input the result keeps the promise of [cleanText]: short enough, trimmed, no control or format character. */
    @Test
    fun cleanTextKeepsItsPromiseOnAnyInput(): Unit {
        val random = Random(20261208)
        val alphabet = listOf(
            "a", "Z", "0", " ", "  ", "\t", "\n", "\r", "\u000B", "\u000C", "\u0000", "\u001b", "\u007f", "\u0085", "\u00a0",
            "\u2003", "\u200b", "\u200e", "\u202e", "\u2066", "\ufeff", "\ud83d\ude00", "\udb40\udc01", "\ud800", "\udc00", "\u3000", "<", "\"", "ä",
        )
        fun hidden(cp: Int) = Character.getType(cp).toByte().let { it == Character.CONTROL || it == Character.FORMAT }
        repeat(100_000) {
            val text = buildString { repeat(random.nextInt(0, 40)) { append(alphabet.random(random)) } }
            val max = random.nextInt(0, 30)
            val out = cleanText(text, max)
            val visible = text.codePoints().anyMatch { hidden(it).not() && Character.toChars(it).concatToString().isBlank().not() }
            if (max > 0 && visible) assertNotNull(out, "input ${text.map { it.code }} max $max")
            if (out == null) return@repeat
            assertTrue(out.length <= max, "too long: ${out.map { it.code }}")
            assertEquals(out.trim(), out, "not trimmed: ${out.map { it.code }}")
            assertTrue("  " !in out, "two spaces: ${out.map { it.code }}")
            assertTrue(out.codePoints().noneMatch { hidden(it) }, "control or format character left: ${out.map { it.code }}")
        }
    }

}
