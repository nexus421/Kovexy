package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.LoginError
import bayern.kickner.kovexy.auth.LoginStart
import bayern.kickner.kovexy.auth.OidcClient
import bayern.kickner.kovexy.config.OidcConfig
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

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

    /** Whether the token or the discovery endpoint starts an answer and never goes on. */
    @Volatile
    private var hanging = false

    @Volatile
    private var hangingDiscovery = false

    @BeforeTest
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        issuer = "http://localhost:${server.address.port}"
        server.createContext("/.well-known/openid-configuration") {
            if (hangingDiscovery) return@createContext it.headOnly()
            if (slowDiscovery) {
                waitingDiscoveries.incrementAndGet()
                release.await(10, TimeUnit.SECONDS)
            }
            reply(it, """{"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token"}""")
        }
        server.createContext("/token") {
            waitingTokens.incrementAndGet()
            if (hanging) return@createContext it.headOnly()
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

    /** Status and headers, but nothing of the body they announce. */
    private fun HttpExchange.headOnly() {
        sendResponseHeaders(200, 100)
        responseBody.flush()
    }

    private fun client(timeout: Duration = 10.seconds) =
        OidcClient(OidcConfig(issuer = issuer, clientId = "kovexy", clientSecret = "secret"), "https://admin.example.com/auth/callback", timeout)

    private fun stateOf(start: LoginStart) = URLDecoder.decode(start.redirectUrl.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)

    private fun waitFor(counter: AtomicInteger, value: Int) {
        repeat(200) { if (counter.get() < value) Thread.sleep(25) }
        assertEquals(value, counter.get())
    }

    @Test
    fun fullSlotsMakeACallbackWaitInsteadOfFailing(): Unit = runBlocking {
        val client = client()
        val starts = List(5) { (client.startLogin() as ResultOf2.Success).value }
        // Two addresses take every slot with two token exchanges each, both are allowed per address
        val holders = listOf("a", "a", "b", "b").mapIndexed { i, key ->
            launch(Dispatchers.Default) { client.finishLogin(starts[i].cookie, stateOf(starts[i]), "code-$i", null, null, key) }
        }
        waitFor(waitingTokens, OidcClient.MAX_CONCURRENT_PROVIDER_CALLS)
        val third = client.finishLogin(starts[4].cookie, stateOf(starts[4]), "code-4", null, null, "c")
        assertEquals(LoginError.Busy, (third as ResultOf2.Failure).value, "a busy provider is no failed login")
        release.countDown()
        holders.joinAll()
    }

    @Test
    fun aBusyDiscoveryDoesNotBlockTheNextLogin(): Unit = runBlocking {
        val client = client()
        slowDiscovery = true
        val holders = List(OidcClient.MAX_CONCURRENT_PROVIDER_CALLS) { launch(Dispatchers.Default) { client.startLogin() } }
        waitFor(waitingDiscoveries, OidcClient.MAX_CONCURRENT_PROVIDER_CALLS)
        val busy = client.startLogin()
        assertEquals(LoginError.Busy, (busy as ResultOf2.Failure).value)
        slowDiscovery = false
        release.countDown()
        holders.joinAll()
        assertTrue(client.startLogin() is ResultOf2.Success, "the discovery is not marked as failed")
    }

    /** Four such logins blocked every other login for good, the JDK's time limit ends with the start of the answer. */
    @Test
    fun aProviderThatHangsMidAnswerFreesItsSlot(): Unit = runBlocking {
        val client = client(timeout = 1.seconds)
        val starts = List(5) { (client.startLogin() as ResultOf2.Success).value }
        hanging = true
        val results = listOf("a", "a", "b", "b").mapIndexed { i, key ->
            async(Dispatchers.Default) { client.finishLogin(starts[i].cookie, stateOf(starts[i]), "code-$i", null, null, key) }
        }
        val seen = withTimeoutOrNull(5.seconds) { results.awaitAll() }?.map { (it as ResultOf2.Failure).value }
        assertEquals(List(4) { LoginError.InvalidToken("localhost:${server.address.port}: no complete answer within 1s") }, seen)
        hanging = false
        release.countDown()
        val next = client.finishLogin(starts[4].cookie, stateOf(starts[4]), "code-4", null, null, "a")
        assertEquals(LoginError.InvalidToken("Token response is not valid JSON"), (next as ResultOf2.Failure).value, "the provider was asked")
    }

    @Test
    fun aDiscoveryThatHangsMidAnswerEnds(): Unit = runBlocking {
        hangingDiscovery = true
        val result = withTimeoutOrNull(5.seconds) { client(timeout = 1.seconds).startLogin() }
        assertEquals(LoginError.ProviderUnavailable("localhost:${server.address.port}: no complete answer within 1s"), (result as? ResultOf2.Failure)?.value)
    }

    /** Else anybody could keep the login closed: start a login, leave at once, repeat every 15 seconds. */
    @Test
    fun aVisitorWhoLeavesIsNoFailedDiscovery(): Unit = runBlocking {
        val client = client()
        slowDiscovery = true
        val visitor = launch(Dispatchers.Default) { client.startLogin() }
        waitFor(waitingDiscoveries, 1)
        withTimeout(2.seconds) { visitor.cancelAndJoin() }
        slowDiscovery = false
        release.countDown()
        val next = client.startLogin()
        assertTrue(next is ResultOf2.Success, "$next")
    }

    /** Else it would count for the lockout of the address and go out as a webhook. */
    @Test
    fun aVisitorWhoLeavesDuringTheTokenExchangeIsNoFailedLogin(): Unit = runBlocking {
        val client = client()
        val start = (client.startLogin() as ResultOf2.Success).value
        var result: Any? = null
        val visitor = launch(Dispatchers.Default) { result = client.finishLogin(start.cookie, stateOf(start), "code", null, null, "a") }
        waitFor(waitingTokens, 1)
        withTimeout(2.seconds) { visitor.cancelAndJoin() }
        assertEquals(null, result)
    }
}
