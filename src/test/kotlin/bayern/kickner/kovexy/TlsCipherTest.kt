package bayern.kickner.kovexy

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The proxy port offers only AEAD cipher suites. Until 04.12.2026 TLS 1.2 also offered two CBC suites, which
 * testssl.sh reported as obsolete and potentially open to LUCKY13 (review of 03.12.2026, H1).
 */
class TlsCipherTest {
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        harness = Harness("""{ "admin": { "port": ADMIN_PORT }, "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "deny", "status": 403 } } ] } ] }""")
        runBlocking {
            repeat(100) {
                if (harness.kovexy.keyManager.certificateOf("a.test") != null) return@runBlocking
                delay(50)
            }
            error("No certificate for a.test")
        }
    }

    @AfterTest
    fun tearDown() = harness.close()

    /** The suite the proxy agrees on when the client offers only [suite] over [protocol], `null` if it refuses. */
    private fun handshake(protocol: String, suite: String): String? = runCatching {
        (trustAllContext.socketFactory.createSocket(Socket("127.0.0.1", harness.ports.https), "a.test", harness.ports.https, true) as SSLSocket).use { socket ->
            socket.enabledProtocols = arrayOf(protocol)
            socket.enabledCipherSuites = arrayOf(suite)
            socket.sslParameters = socket.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
            socket.startHandshake()
            socket.session.cipherSuite
        }
    }.getOrNull()

    @Test
    fun tls12RefusesCbcAndKeepsGcmAndChaCha(): Unit {
        listOf("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256").forEach { suite ->
            assertEquals(null, handshake("TLSv1.2", suite), "$suite must be refused")
        }
        listOf("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256").forEach { suite ->
            assertEquals(suite, handshake("TLSv1.2", suite))
        }
        assertTrue(handshake("TLSv1.3", "TLS_AES_256_GCM_SHA384") != null, "TLS 1.3 stays")
        assertTrue(handshake("TLSv1.3", "TLS_CHACHA20_POLY1305_SHA256") != null)
    }
}
