package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.LoginError
import bayern.kickner.kovexy.auth.LoginStart
import bayern.kickner.kovexy.auth.OidcClient
import bayern.kickner.kovexy.config.OidcConfig
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The calls to the identity provider share a few slots. When they are all taken, a login is told to wait: that is no
 * failed login of anybody, and a busy discovery must not block the discovery for later logins either.
 */
class OidcProviderSlotsTest {
    private lateinit var server: HttpServer
    private lateinit var issuer: String

    /** Calls of each endpoint that are waiting for [release]. */
    private val waitingTokens = AtomicInteger()
    private val waitingDiscoveries = AtomicInteger()

    /** Opened to let the waiting calls answer. */
    private var release = CountDownLatch(1)

    /** Whether the discovery endpoint waits for [release] too. */
    @Volatile
    private var slowDiscovery = false

    @BeforeTest
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        issuer = "http://localhost:${server.address.port}"
        server.createContext("/.well-known/openid-configuration") {
            if (slowDiscovery) {
                waitingDiscoveries.incrementAndGet()
                release.await(10, TimeUnit.SECONDS)
            }
            reply(it, """{"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token"}""")
        }
        server.createContext("/token") {
            waitingTokens.incrementAndGet()
            release.await(10, TimeUnit.SECONDS)
            reply(it, "not json")
        }
        server.start()
    }

    @AfterTest
    fun tearDown() {
        release.countDown()
        server.stop(0)
    }

    private fun reply(exchange: HttpExchange, body: String) {
        val bytes = body.toByteArray()
        exchange.responseHeaders.add("Content-Type", "application/json")
        exchange.sendResponseHeaders(200, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    private fun client() = OidcClient(OidcConfig(issuer = issuer, clientId = "kovexy", clientSecret = "secret"), "https://admin.example.com/auth/callback")

    private fun stateOf(start: LoginStart) = URLDecoder.decode(start.redirectUrl.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)

    private fun waitFor(counter: AtomicInteger, value: Int) {
        repeat(200) { if (counter.get() < value) Thread.sleep(25) }
        assertEquals(value, counter.get())
    }

    @Test
    fun fullSlotsMakeACallbackWaitInsteadOfFailing(): Unit {
        val client = client()
        val starts = List(5) { (client.startLogin() as ResultOf2.Success).value }
        // Two addresses take every slot with two token exchanges each, both are allowed per address
        val holders = listOf("a", "a", "b", "b").mapIndexed { i, key ->
            thread { client.finishLogin(starts[i].cookie, stateOf(starts[i]), "code-$i", null, null, key) }
        }
        waitFor(waitingTokens, OidcClient.MAX_CONCURRENT_PROVIDER_CALLS)
        val third = client.finishLogin(starts[4].cookie, stateOf(starts[4]), "code-4", null, null, "c")
        assertEquals(LoginError.Busy, (third as ResultOf2.Failure).value, "a busy provider is no failed login")
        release.countDown()
        holders.forEach { it.join() }
    }

    @Test
    fun aBusyDiscoveryDoesNotBlockTheNextLogin(): Unit {
        val client = client()
        slowDiscovery = true
        val holders = List(OidcClient.MAX_CONCURRENT_PROVIDER_CALLS) { thread { client.startLogin() } }
        waitFor(waitingDiscoveries, OidcClient.MAX_CONCURRENT_PROVIDER_CALLS)
        val busy = client.startLogin()
        assertEquals(LoginError.Busy, (busy as ResultOf2.Failure).value)
        slowDiscovery = false
        release.countDown()
        holders.forEach { it.join() }
        assertTrue(client.startLogin() is ResultOf2.Success, "the discovery is not marked as failed")
    }
}
