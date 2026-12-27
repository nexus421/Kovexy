package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.HealthCheckConfig
import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.config.LimitsConfig
import bayern.kickner.kovexy.notify.EventSink
import bayern.kickner.kovexy.proxy.Backend
import bayern.kickner.kovexy.proxy.BackendClients
import bayern.kickner.kovexy.proxy.BackendPool
import bayern.kickner.kovexy.proxy.HealthChecker
import bayern.kickner.kovexy.tls.newEcKeyPair
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** The active health check against raw backends: certificates, TLS versions, odd answers and what it sends. */
class HealthCheckTest {

    /** Stays open until the test is over, closing it would end every connection a check left behind. */
    private val clients = BackendClients.create(LimitsConfig())

    @AfterTest
    fun closeClients() = clients.close()

    /**
     * A backend that hands every request to [answer]. With [certificateName] it speaks TLS with a self-signed
     * certificate for that DNS name, limited to [protocols].
     */
    private class RawBackend(
        certificateName: String? = null,
        protocols: Array<String> = arrayOf("TLSv1.3", "TLSv1.2"),
        address: InetAddress = InetAddress.getByName("127.0.0.1"),
        private val answer: (Socket) -> Unit,
    ) : AutoCloseable {
        private val server: ServerSocket =
            if (certificateName == null) ServerSocket(0, 50, address)
            else (context(certificateName).serverSocketFactory.createServerSocket(0, 50, address) as SSLServerSocket).apply { enabledProtocols = protocols }

        /** The head of every request, line by line. */
        val heads = CopyOnWriteArrayList<List<String>>()

        /** Connections that carried a request, and those of them that Kovexy has not ended yet. */
        val connections = AtomicInteger()
        val open = AtomicInteger()
        val address = HostPort(address.hostAddress.let { if (':' in it) "::1" else it }, server.localPort)

        init {
            thread(isDaemon = true) {
                while (server.isClosed.not()) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { runCatching { socket.use(::serve) } }
                }
            }
        }

        private fun serve(socket: Socket) {
            val head = head(socket) ?: return
            connections.incrementAndGet()
            open.incrementAndGet()
            try {
                heads += head
                answer(socket)
                // Until Kovexy ends the connection, or resets it
                socket.getInputStream().copyTo(OutputStream.nullOutputStream())
            } finally {
                open.decrementAndGet()
            }
        }

        private fun head(socket: Socket): List<String>? {
            val bytes = StringBuilder()
            while (bytes.endsWith("\r\n\r\n").not()) {
                val b = socket.getInputStream().read()
                if (b < 0) return null
                bytes.append(b.toChar())
            }
            return bytes.toString().trimEnd().split("\r\n")
        }

        override fun close() = server.close()

        private fun context(name: String): SSLContext {
            val pair = newEcKeyPair()
            val subject = X500Name("CN=$name")
            val certificate = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(subject, BigInteger.ONE, Date(), Date(System.currentTimeMillis() + 3_600_000), subject, pair.public)
                    .addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, name)))
                    .build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private)),
            )
            val store = KeyStore.getInstance("PKCS12").apply {
                load(null)
                setKeyEntry("k", pair.private, CharArray(0), arrayOf(certificate))
            }
            val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, CharArray(0)) }
            return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
        }
    }

    /**
     * Checks [backend] until its state changes, at most [wait]. A backend that shall be found up starts as down, so
     * that the state only changes through a check.
     */
    private suspend fun check(
        backend: RawBackend,
        startsUp: Boolean = false,
        path: String = "/health",
        expectStatus: Int = 200,
        timeout: Duration = 5.seconds,
        wait: Duration = 8.seconds,
        skipCertVerify: Boolean? = null,
        clients: BackendClients = this.clients,
    ): Backend {
        val config = BackendConfig(
            "app", backend.address.toString(), tls = skipCertVerify != null, skipCertVerify = skipCertVerify == true,
            healthCheck = HealthCheckConfig(path, 1.seconds, timeout, expectStatus),
        )
        val pool = BackendPool().apply { reconcile(listOf(config)) }
        val state = pool.backend("app")!!
        if (startsUp.not()) state.markHealth(false, "not checked", 0, EventSink.NONE)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            HealthChecker(pool, { clients }, EventSink.NONE).start(scope)
            val end = System.nanoTime() + wait.inWholeNanoseconds
            while (state.healthy == startsUp && System.nanoTime() < end) delay(20)
        } finally {
            scope.coroutineContext.job.cancelAndJoin()
        }
        return state
    }

    private fun Socket.send(text: String) = getOutputStream().run {
        write(text.toByteArray(Charsets.ISO_8859_1))
        flush()
    }

    private fun Socket.ok() = send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    private suspend fun assertNothingOpen(backend: RawBackend) {
        repeat(100) {
            if (backend.open.get() == 0) return
            delay(20)
        }
        error("${backend.open.get()} connection(s) to the backend left open")
    }

    @Test
    fun skipCertVerifyAcceptsACertificateForAnotherName(): Unit = runBlocking {
        RawBackend("other.test") { it.ok() }.use { backend ->
            val state = check(backend, skipCertVerify = true)
            assertTrue(state.healthy, state.lastError)
        }
    }

    @Test
    fun aBackendThatOnlySpeaksTls13IsReached(): Unit = runBlocking {
        RawBackend("other.test", arrayOf("TLSv1.3")) { it.ok() }.use { backend ->
            val state = check(backend, skipCertVerify = true)
            assertTrue(state.healthy, state.lastError)
        }
    }

    @Test
    fun withoutSkipCertVerifyAnUntrustedCertificateIsRefused(): Unit = runBlocking {
        RawBackend("other.test") { it.ok() }.use { backend ->
            assertFalse(check(backend, startsUp = true, skipCertVerify = false).healthy)
            assertTrue(backend.heads.isEmpty(), "No request to a backend nobody vouches for")
        }
    }

    @Test
    fun endlessResponseHeadersEndTheCheck(): Unit = runBlocking {
        val sent = AtomicLong()
        val line = "X-Filler: ${"a".repeat(1000)}\r\n"
        RawBackend {
            it.send("HTTP/1.1 200 OK\r\n")
            while (true) {
                it.send(line)
                sent.addAndGet(line.length.toLong())
            }
        }.use { backend ->
            val state = check(backend, startsUp = true, timeout = 60.seconds)
            assertFalse(state.healthy, "Still reading after ${sent.get() / 1024} KiB of headers")
            assertNothingOpen(backend)
        }
    }

    @Test
    fun theStatusCountsBeforeTheBodyAndTheBodyIsNeverRead(): Unit = runBlocking {
        RawBackend { it.send("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nx") }.use { backend ->
            val state = check(backend, timeout = 60.seconds)
            assertTrue(state.healthy, state.lastError)
            assertNothingOpen(backend)
        }
    }

    @Test
    fun anInterimAnswerIsNotTheStatus(): Unit = runBlocking {
        RawBackend {
            it.send("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n")
            it.ok()
        }.use { backend ->
            val state = check(backend)
            assertTrue(state.healthy, state.lastError)
        }
    }

    @Test
    fun aRedirectIsTheStatusAndIsNotFollowed(): Unit = runBlocking {
        RawBackend { it.send("HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n") }.use { backend ->
            val state = check(backend, expectStatus = 302)
            assertTrue(state.healthy, state.lastError)
            assertTrue(backend.heads.all { it.first() == "GET /health HTTP/1.1" }, backend.heads.toString())
        }
    }

    /** An app behind a login may well answer 401 when it is fine. */
    @Test
    fun a401IsAStatusLikeAnyOther(): Unit = runBlocking {
        RawBackend { it.send("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n") }.use { backend ->
            val state = check(backend, expectStatus = 401)
            assertTrue(state.healthy, state.lastError)
        }
    }

    @Test
    fun aBackendThatNeverAnswersIsDownAfterTheTimeout(): Unit = runBlocking {
        RawBackend { }.use { backend ->
            val state = check(backend, startsUp = true, path = "/health?key=secret", timeout = 1.seconds)
            assertFalse(state.healthy)
            assertTrue(state.lastError!!.startsWith("health check failed: "), state.lastError)
            assertFalse("secret" in state.lastError!!, state.lastError)
            assertNothingOpen(backend)
        }
    }

    /** `limits.backendKeepAlive` is about idle connections and must not cut the timeout of a check short. */
    @Test
    fun aSlowBackendHasTheWholeTimeout(): Unit = runBlocking {
        RawBackend {
            Thread.sleep(2000)
            it.ok()
        }.use { backend ->
            val shortLived = BackendClients.create(LimitsConfig(backendKeepAlive = 1.seconds))
            val state = check(backend, timeout = 6.seconds, clients = shortLived)
            shortLived.close()
            assertTrue(state.healthy, state.lastError)
        }
    }

    /** The reason goes to the admin UI and into webhooks. Jetty puts a dump of its connection into some messages. */
    @Test
    fun theReasonIsReadable(): Unit = runBlocking {
        RawBackend { it.shutdownOutput() }.use { backend ->
            assertEquals("health check failed: connection closed", check(backend, startsUp = true).lastError)
        }
        RawBackend { it.send("SSH-2.0-OpenSSH_10.0\r\n\r\n") }.use { backend ->
            assertEquals("health check failed: HTTP protocol violation: bad response", check(backend, startsUp = true).lastError)
        }
    }

    @Test
    fun aWrongStatusNamesBothStatusCodes(): Unit = runBlocking {
        RawBackend { it.send("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n") }.use { backend ->
            assertEquals("health check answered 503, expected 200", check(backend, startsUp = true).lastError)
        }
    }

    @Test
    fun theRequestNamesTheBackendAndKovexy(): Unit = runBlocking {
        RawBackend { it.ok() }.use { backend ->
            check(backend)
            assertEquals(
                listOf("GET /health HTTP/1.1", "Connection: close", "Host: ${backend.address}", "User-Agent: Kovexy"),
                backend.heads.first().let { listOf(it.first()) + it.drop(1).sorted() },
            )
        }
    }

    @Test
    fun anIpv6BackendIsReached(): Unit = runBlocking {
        RawBackend(address = InetAddress.getByName("::1")) { it.ok() }.use { backend ->
            val state = check(backend)
            assertTrue(state.healthy, state.lastError)
            assertTrue("Host: [::1]:${backend.address.port}" in backend.heads.first(), backend.heads.first().toString())
        }
    }

    /** Kovexy stops, or the check is dropped: that says nothing about the backend and must not report it as down. */
    @Test
    fun aCheckThatIsStoppedLeavesTheStateAlone(): Unit = runBlocking {
        RawBackend { }.use { backend ->
            val state = check(backend, startsUp = true, timeout = 60.seconds, wait = 1.seconds)
            assertEquals(1, backend.connections.get(), "The check was running")
            assertTrue(state.healthy, state.lastError)
            assertNothingOpen(backend)
        }
    }

    /**
     * An idle connection the visitors' requests left open may just be closing, a check on it would report a backend as
     * down that is fine. It would also not notice a backend that takes no new connections.
     */
    @Test
    fun aCheckOpensItsOwnConnection(): Unit = runBlocking {
        RawBackend { it.ok() }.use { backend ->
            assertEquals(200, clients.httpFor(false, backend.address.host).newRequest("http://${backend.address}/visitor").send().status)
            val state = check(backend, wait = 3.seconds)
            assertTrue(state.healthy, state.lastError)
            assertEquals(2, backend.connections.get())
            delay(200)
            assertEquals(1, backend.open.get(), "The visitors' connection stays open for the next request")
        }
    }

    /** The path is only checked for its leading slash, so a check may be set up with anything behind it. */
    @Test
    fun anUnusualPathReachesTheBackendEncoded(): Unit = runBlocking {
        val expected = mapOf(
            "/health check" to "/health%20check",
            "/{id}" to "/%7Bid%7D",
            "/a[1]" to "/a%5B1%5D",
            "/größe" to "/gr%C3%B6%C3%9Fe",
            "/100%" to "/100%25",
            "/a%20b?c=%C3%BC" to "/a%20b?c=%C3%BC",
            "/a?q=b c" to "/a?q=b%20c",
            "/a?q={x}|\"y\"&l[]=1" to "/a?q=%7Bx%7D%7C%22y%22&l[]=1",
            "//a" to "//a",
            "//" to "//",
            "/a?" to "/a?",
            "/a?b?c" to "/a?b?c",
            "/a#b" to "/a",
        )
        val seen = expected.mapValues { (path, _) ->
            RawBackend { it.ok() }.use { backend ->
                val state = check(backend, path = path, wait = 2.seconds)
                backend.heads.firstOrNull()?.first()?.removeSurrounding("GET ", " HTTP/1.1") ?: "nothing: ${state.lastError}"
            }
        }
        assertEquals(expected, seen)
    }
}
