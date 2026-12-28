package bayern.kickner.kovexy

import bayern.kickner.kovexy.access.isForeignInitiated
import bayern.kickner.kovexy.access.matchCommonExploit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Building blocks of the access checks: requests a foreign site sent, and exploit patterns on long input. */
class AccessChecksTest {
    @Test
    fun foreignInitiatedRequests() {
        assertFalse(isForeignInitiated("a.test", null, null, null), "A scanner sends none of the headers")
        assertFalse(isForeignInitiated("a.test", "none", null, null), "Typed into the address bar")
        assertFalse(isForeignInitiated("a.test", "same-origin", "https://a.test", "https://a.test/x"))
        assertTrue(isForeignInitiated("a.test", "cross-site", null, null))
        assertTrue(isForeignInitiated("a.test", "same-site", null, null), "Another subdomain may belong to somebody else")
        assertTrue(isForeignInitiated("a.test", null, null, "https://evil.example/page"))
        assertTrue(isForeignInitiated("a.test", null, "null", null), "Opaque origin, e.g. a sandboxed frame")
        assertTrue(isForeignInitiated("a.test", null, null, "::garbage::"))
    }

    @Test
    fun fileInjectionPatternsDoNotOverflowTheStack() {
        assertEquals("file injection", matchCommonExploit("a=" + "/a".repeat(8000), ""))
        assertEquals("file injection", matchCommonExploit("a=" + "../".repeat(5000), ""))
        assertNull(matchCommonExploit("a=b&c=d", ""))
    }
}
