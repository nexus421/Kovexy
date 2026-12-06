package bayern.kickner.kovexy

import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.tls.newEcKeyPair
import bayern.kickner.kovexy.tls.selfSigned
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.InetAddress
import java.net.ServerSocket
import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Backends with `tls`, reached through Jetty's client with [bayern.kickner.kovexy.proxy.HostCheckingTrustManager].
 * Before 06.12.2026 only the name check itself had a test, no request went through the proxy to an HTTPS backend. A
 * certificate signed by a CA of the system cannot be made in a test, so the trusted case stays with the unit test.
 */
class HttpsBackendTest {
    /** An HTTPS backend with a self-signed certificate, it answers with the head of the request it got. */
    private val server: ServerSocket = run {
        val pair = newEcKeyPair()
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null)
            setKeyEntry("k", pair.private, CharArray(0), arrayOf(selfSigned(pair, "backend-test")))
        }
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, CharArray(0)) }
        SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }.serverSocketFactory
            .createServerSocket(0, 50, InetAddress.getLoopbackAddress())
    }
    private lateinit var harness: Harness

    init {
        thread(isDaemon = true) {
            while (server.isClosed.not()) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching {
                        socket.use { s ->
                            val input = s.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                            val head = generateSequence { input.readLine()?.takeIf { it.isNotEmpty() } }.joinToString("\n")
                            val answer = "HTTP/1.1 200 OK\r\nContent-Length: ${head.length}\r\nConnection: close\r\n\r\n$head"
                            s.getOutputStream().apply { write(answer.toByteArray(Charsets.ISO_8859_1)); flush() }
                        }
                    }
                }
            }
        }
    }

    @BeforeTest
    fun setUp() {
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [
                { "name": "any", "address": "127.0.0.1:${server.localPort}", "tls": true, "skipCertVerify": true },
                { "name": "strict", "address": "127.0.0.1:${server.localPort}", "tls": true },
                { "name": "named", "address": "localhost:${server.localPort}", "tls": true }
              ],
              "domains": [ { "names": ["a.test"], "routes": [
                { "path": "/any", "target": { "type": "backend", "backend": "any" } },
                { "path": "/strict", "target": { "type": "backend", "backend": "strict" } },
                { "path": "/named", "target": { "type": "backend", "backend": "named" } }
              ] } ]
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
        server.close()
    }

    private suspend fun entry(path: String): AccessRecord {
        repeat(50) {
            harness.kovexy.accessLog.flush()
            harness.kovexy.accessLog.latest(domain = "a.test").firstOrNull { it.path == path }?.let { return it }
            delay(100)
        }
        error("No access log entry for $path")
    }

    @Test
    fun skipCertVerifyReachesASelfSignedBackendWithItsAddressAsHost(): Unit = runBlocking {
        val response = harness.https("a.test", "/any/x?q=1")
        assertEquals(200, response.status)
        val head = response.body.decodeToString().lines()
        assertEquals("GET /any/x?q=1 HTTP/1.1", head.first())
        // Like Caddy: an HTTPS backend gets its own address as Host, the visitor's name goes in X-Forwarded-Host
        assertTrue("Host: 127.0.0.1:${server.localPort}" in head, head.toString())
        assertTrue("X-Forwarded-Host: a.test" in head, head.toString())
        assertTrue(head.none { it.startsWith("Accept-Encoding", ignoreCase = true) }, head.toString())
    }

    @Test
    fun aCertificateNoCaSignedIsRefused(): Unit = runBlocking {
        for (path in listOf("/strict/x", "/named/x")) {
            assertEquals(502, harness.https("a.test", path).status, path)
            assertEquals("backend certificate refused", entry(path).reason, path)
        }
        // A setup problem, not an outage: the backends stay up
        assertTrue(harness.kovexy.backends.all().all { it.healthy })
    }
}
