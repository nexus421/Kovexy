package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.encodeRefusedByUri
import bayern.kickner.kovexy.proxy.stackTraceWithoutQuery
import java.net.URI
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

/**
 * Browsers send `|`, `{`, `}`, `^`, a backtick and a loose `%` in a query as they are. Jetty's client builds a
 * [java.net.URI], which refuses them, so Kovexy encodes exactly these and leaves the rest of the query alone.
 */
class QueryCharactersTest {
    private val backend = TestBackend()
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
              "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ]
            }
            """.trimIndent(),
        )
        runBlocking {
            repeat(100) {
                if (harness.kovexy.keyManager.certificateOf("a.test") != null) return@runBlocking
                delay(50)
            }
            error("No certificate for a.test")
        }
    }

    @AfterTest
    fun tearDown() {
        harness.close()
        backend.close()
    }

    /** The status Kovexy answers for [query] and the request target the backend saw. */
    private fun forwarded(query: String): Pair<Int, String?> = harness.https("a.test", "/echo?$query").let { response ->
        response.status to response.text.lines().firstOrNull { it.startsWith("uri=") }?.substringAfter('=')
    }

    @Test
    fun whatABrowserSendsRawReachesTheBackendEncoded(): Unit = runBlocking {
        val cases = mapOf(
            "a=1|2" to "a=1%7C2", "left={x}" to "left=%7Bx%7D", "a=^`" to "a=%5E%60",
            "s=100%" to "s=100%25", "s=5%&b=%zz&c=%4" to "s=5%25&b=%25zz&c=%254",
        )
        cases.forEach { (sent, expected) -> assertEquals(200 to "/echo?$expected", forwarded(sent), sent) }
    }

    @Test
    fun aValidQueryStaysByteForByte(): Unit = runBlocking {
        listOf("a=1%7C2", "a=%7c%25&b=%C3%A4", "a=b+c&d=e%20f", "x[]=1&x[]=2", "a='!*();:@,\$/?~-._", "url=https://b.test/?q=1", "=&&=", "a")
            .forEach { assertEquals(200 to "/echo?$it", forwarded(it), it) }
    }

    /** No character is left that makes the client throw, and what it accepts is not touched. */
    @Test
    fun everyCharacterIsAcceptedAfterwards(): Unit {
        fun accepted(query: String) = runCatching { URI("http://127.0.0.1/p?$query") }.isSuccess
        val texts = (0..0xFFFF).map { "a=${it.toChar()}b" } + listOf("%", "%%", "%4", "%%41", "%4G", "100%&x=%41%")
        texts.forEach { text ->
            val encoded = encodeRefusedByUri(text)
            assertTrue(accepted(encoded), "refused: ${text.map { it.code.toString(16) }}")
            if (accepted(text)) assertEquals(text, encoded)
        }
    }

    @Test
    fun aStackTraceForTheLogHoldsNoQuery(): Unit {
        val error = IllegalStateException("outer", IllegalArgumentException("Illegal character in query at index 9: http://127.0.0.1:1/reset?token=SECRET&left={x}"))
        val text = error.stackTraceWithoutQuery()
        assertFalse("SECRET" in text, text)
        assertTrue("http://127.0.0.1:1/reset" in text && "aStackTraceForTheLogHoldsNoQuery" in text, "path and frames stay: $text")
    }
}
