package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.host.ListeningSocket
import bayern.kickner.kovexy.web.listeningSource
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URLEncoder
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The list of listening ports in the form for a new backend, and taking one of them. */
class ListeningPortsWebTest {
    private val password = "test password 123"
    private val free = TestBackend(name = "free")
    private val used = TestBackend(name = "used")
    private lateinit var harness: Harness
    private val sourceBefore = listeningSource

    @BeforeTest
    fun setUp() {
        harness = Harness(
            """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
                 "backends": [ { "name": "app", "servers": [ { "address": "127.0.0.1:${used.port}" } ] } ] }""",
        )
    }

    @AfterTest
    fun tearDown() {
        listeningSource = sourceBefore
        harness.close()
        free.close()
        used.close()
    }

    private fun form(vararg fields: Pair<String, String>) =
        fields.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, Charsets.UTF_8)}=${URLEncoder.encode(v, Charsets.UTF_8)}" }.toByteArray()

    private val origin get() = "http://127.0.0.1:${harness.adminPort}"

    private fun login(): String = rawRequest(
        harness.adminPort, "127.0.0.1:${harness.adminPort}", "/login", method = "POST", body = form("password" to password),
        headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to origin),
    ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')

    private fun get(path: String, cookie: String) =
        rawRequest(harness.adminPort, "127.0.0.1:${harness.adminPort}", path, headers = listOf("Cookie" to cookie))

    private fun take(cookie: String, target: String) = rawRequest(
        harness.adminPort, "127.0.0.1:${harness.adminPort}", "/backends/new/take", method = "POST",
        body = form(
            "version" to harness.store.current.version, "name" to "web", "serverCount" to "2",
            "s0.address" to "", "s0.weight" to "1", "s0.max" to "0", "s1.address" to "", "s1.weight" to "1", "s1.max" to "0",
            "healthPath" to "/hc", "interval" to "30s", "timeout" to "5s", "expectStatus" to "200", "take" to target,
        ),
        headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to origin, "Cookie" to cookie),
    )

    @Test
    fun newBackendListsListeningPortsAndTakesOne(): Unit {
        listeningSource = {
            ResultOf2.Success(listOf(
                ListeningSocket("127.0.0.1", free.port, 1000), ListeningSocket("0.0.0.0", 22, 0),
                ListeningSocket("0.0.0.0", harness.ports.https, 0), ListeningSocket("127.0.0.1", used.port, 0),
            ))
        }
        val cookie = login()
        val page = get("/backends/new", cookie).text
        assertTrue(page.contains("value=\"127.0.0.1:${free.port}\""), "A free port can be taken")
        assertFalse(page.contains("127.0.0.1:22\""), "SSH is hidden")
        assertFalse(page.contains("127.0.0.1:${harness.ports.https}\""), "Kovexy's own ports are hidden")
        assertFalse(page.contains("value=\"127.0.0.1:${used.port}\""), "A used port has no take button")
        assertTrue(page.contains("in backend app"), "A used port names its backend")
        assertFalse(get("/backends/app", cookie).text.contains("Listening ports"), "Only when adding a backend")

        val taken = take(cookie, "127.0.0.1:${free.port}")
        assertEquals(200, taken.status, taken.text)
        assertTrue(taken.text.contains("value=\"web\""), "The typed name stays")
        assertTrue(taken.text.contains("value=\"/hc\""), "The typed health check stays")
        assertTrue(taken.text.contains("name=\"s0.address\" value=\"127.0.0.1:${free.port}\""), "The first empty row gets the address")
        assertFalse(Regex("name=\"s0\\.tls\"[^>]*checked").containsMatchIn(taken.text), "Plain HTTP leaves HTTPS off")
        assertTrue(taken.text.contains("HTTP 200"), "The probe result shows")
        assertEquals(listOf("app"), harness.kovexy.config.backends.map { it.name }, "Nothing was saved")
    }

    /** Enter in a field clicks the first submit button of the form, that must stay "Save backend", not a "Take". */
    @Test
    fun enterStillSaves(): Unit {
        listeningSource = { ResultOf2.Success(listOf(ListeningSocket("127.0.0.1", free.port, 1000))) }
        val form = get("/backends/new", login()).text.substringAfter("<form action=\"/backends/new\"")
        val firstSubmit = Regex("<button[^>]*type=\"submit\"[^>]*>[^<]*").find(form)!!.value
        assertFalse("formaction" in firstSubmit, firstSubmit)
        assertTrue(firstSubmit.endsWith("Save backend"), firstSubmit)
    }

    @Test
    fun takeRefusesAPortThatIsNotListed(): Unit {
        val accepted = AtomicInteger()
        ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { server ->
            thread(isDaemon = true) { while (true) { runCatching { server.accept().close() }.getOrNull() ?: break; accepted.incrementAndGet() } }
            listeningSource = { ResultOf2.Success(emptyList()) }
            val refused = take(login(), "127.0.0.1:${server.localPort}")
            assertEquals(400, refused.status)
            assertTrue(refused.text.contains("127.0.0.1:${server.localPort} is not listening (any more)"), refused.text)
            assertFalse(refused.text.contains("name=\"s0.address\" value=\"127.0.0.1:${server.localPort}\""), "Nothing is taken")
            Thread.sleep(200)
            assertEquals(0, accepted.get(), "No connection to a port that is not listed")
        }
    }

    @Test
    fun unreadableProcStillShowsTheForm(): Unit {
        listeningSource = { ResultOf2.Failure("/proc/net/tcp cannot be read") }
        val page = get("/backends/new", login())
        assertEquals(200, page.status)
        assertTrue(page.text.contains("Save backend"))
        assertTrue(page.text.contains("Listening ports cannot be read"), page.text)
    }
}
