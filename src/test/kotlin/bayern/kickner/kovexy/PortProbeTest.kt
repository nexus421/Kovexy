package bayern.kickner.kovexy

import bayern.kickner.kovexy.host.PortProbe
import bayern.kickner.kovexy.host.probePort
import bayern.kickner.kovexy.host.titleOf
import bayern.kickner.kovexy.tls.newEcKeyPair
import bayern.kickner.kovexy.tls.selfSigned
import kotlinx.coroutines.runBlocking
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** Probing one port: HTTP, HTTPS with a self signed certificate, other protocols, silence. */
class PortProbeTest {
    /** A server on a free loopback port that runs [handle] for every connection, plain or with a self signed certificate. */
    private class RawServer(tls: Boolean = false, private val handle: (Socket) -> Unit) : AutoCloseable {
        private val server: ServerSocket = if (tls) tlsContext().serverSocketFactory.createServerSocket(0, 50, InetAddress.getLoopbackAddress())
        else ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        val port: Int get() = server.localPort

        init {
            thread(isDaemon = true) {
                while (server.isClosed.not()) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { runCatching { socket.use(handle) } }
                }
            }
        }

        override fun close() = server.close()

        companion object {
            fun tlsContext(): SSLContext {
                val pair = newEcKeyPair()
                val store = KeyStore.getInstance("PKCS12").apply {
                    load(null)
                    setKeyEntry("k", pair.private, CharArray(0), arrayOf(selfSigned(pair, "probe-test")))
                }
                val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, CharArray(0)) }
                return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
            }
        }
    }

    /** Reads the request head, then answers [response]. */
    private fun answer(response: String): (Socket) -> Unit = { socket ->
        val input = socket.getInputStream().bufferedReader()
        while (input.readLine().orEmpty().isNotEmpty()) continue
        socket.getOutputStream().apply { write(response.toByteArray()); flush() }
    }

    @Test
    fun plainHttpWithTitle(): Unit = runBlocking {
        val html = "<html><head><title>Gitea: Git</title></head></html>"
        RawServer(handle = answer("HTTP/1.1 200 OK\r\nServer: Gitea\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n$html")).use { server ->
            assertEquals(PortProbe.Http(tls = false, status = 200, title = "Gitea: Git", server = "Gitea", trustedCertificate = false), probePort("127.0.0.1", server.port))
        }
    }

    @Test
    fun selfSignedHttps(): Unit = runBlocking {
        RawServer(tls = true, handle = answer("HTTP/1.1 302 Found\r\nLocation: /login\r\nConnection: close\r\n\r\n")).use { server ->
            assertEquals(PortProbe.Http(tls = true, status = 302, title = null, server = null, trustedCertificate = false), probePort("127.0.0.1", server.port))
        }
    }

    @Test
    fun sshIsNoHttp(): Unit = runBlocking {
        RawServer { socket ->
            socket.getOutputStream().apply { write("SSH-2.0-OpenSSH_9.9\r\n".toByteArray()); flush() }
            socket.getInputStream().readAllBytes()
        }.use { server ->
            assertEquals(PortProbe.NoHttp, probePort("127.0.0.1", server.port))
        }
    }

    @Test
    fun silentServerEndsWithinTheTimeouts(): Unit = runBlocking {
        RawServer { socket -> socket.getInputStream().readAllBytes() }.use { server ->
            val took = measureTime { assertEquals(PortProbe.NoHttp, probePort("127.0.0.1", server.port, timeout = 500.milliseconds)) }
            assertTrue(took < 3.seconds, "took $took")
        }
    }

    /** The timeout counts for the whole connection, a server that sends a byte now and then cannot stretch it. */
    @Test
    fun drippingServerEndsWithinTheTimeout(): Unit = runBlocking {
        RawServer { socket ->
            val out = socket.getOutputStream()
            out.write("HTTP/1.1 200 OK\r\nX-Pad: ".toByteArray())
            repeat(25) { out.write('a'.code); out.flush(); Thread.sleep(200) }
        }.use { server ->
            val took = measureTime { probePort("127.0.0.1", server.port, timeout = 500.milliseconds) }
            assertTrue(took < 2.seconds, "took $took")
        }
    }

    /**
     * A TLS port that breaks the connection after the handshake (like one that wants a client certificate) and answers
     * plain text with an HTTP 400 (like nginx) must not pass as plain HTTP.
     */
    @Test
    fun brokenTlsAfterTheHandshakeIsNoPlainHttp(): Unit = runBlocking {
        val tls = RawServer.tlsContext()
        RawServer { socket ->
            val first = socket.getInputStream().read()
            if (first == 0x16) {
                val ssl = tls.socketFactory.createSocket(socket, java.io.ByteArrayInputStream(byteArrayOf(first.toByte())), true) as javax.net.ssl.SSLSocket
                ssl.startHandshake()
                socket.setSoLinger(true, 0)
                socket.close()
            } else answer("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")(socket)
        }.use { server ->
            val result = probePort("127.0.0.1", server.port)
            assertFalse(result is PortProbe.Http && result.tls.not(), "A TLS port is no plain HTTP: $result")
        }
    }

    @Test
    fun closedPortIsNoHttp(): Unit = runBlocking {
        assertEquals(PortProbe.NoHttp, probePort("127.0.0.1", freePort()))
    }

    @Test
    fun titleIsOneCleanLine(): Unit {
        assertEquals("A & B <c>", titleOf("<TITLE lang=\"en\">\n  A &amp; B\n &lt;c&gt; </TITLE>"))
        assertEquals(100, titleOf("<title>${"x".repeat(300)}</title>")!!.length)
        assertNull(titleOf("<html>no title</html>"))
        assertNull(titleOf("<title>   </title>"))
    }
}
