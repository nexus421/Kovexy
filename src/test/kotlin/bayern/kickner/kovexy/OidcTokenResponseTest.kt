package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.LoginError
import bayern.kickner.kovexy.auth.OidcClient
import bayern.kickner.kovexy.config.OidcConfig
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import java.net.InetSocketAddress
import java.net.URLDecoder
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A token response the client cannot read must not carry its tokens into the reason of the failed login, which goes
 * to the log. The JSON library's message would quote the whole response.
 */
class OidcTokenResponseTest {
    private lateinit var server: HttpServer
    private lateinit var issuer: String

    /** What the token endpoint answers. */
    @Volatile
    private var tokenResponse = ""

    @BeforeTest
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        issuer = "http://localhost:${server.address.port}"
        server.createContext("/.well-known/openid-configuration") {
            reply(it, """{"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token"}""")
        }
        server.createContext("/token") { reply(it, tokenResponse) }
        server.start()
    }

    @AfterTest
    fun tearDown() = server.stop(0)

    private fun reply(exchange: HttpExchange, body: String) {
        val bytes = body.toByteArray()
        exchange.responseHeaders.add("Content-Type", "application/json")
        exchange.sendResponseHeaders(200, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    /** Runs a login whose token endpoint answers [response] and returns why it failed. */
    private suspend fun failedLogin(response: String): LoginError {
        tokenResponse = response
        val client = OidcClient(OidcConfig(issuer = issuer, clientId = "kovexy", clientSecret = "secret"), "https://admin.example.com/auth/callback")
        val start = (client.startLogin() as ResultOf2.Success).value
        val state = URLDecoder.decode(start.redirectUrl.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)
        val result = client.finishLogin(start.cookie, state, "code-1", null, null)
        return (result as ResultOf2.Failure).value
    }

    @Test
    fun anUnreadableTokenResponseKeepsItsTokensOutOfTheReason(): Unit = runBlocking {
        listOf(
            """{"access_token":"SECRET-ACCESS-TOKEN","refresh_token":"SECRET-REFRESH-TOKEN","id_token":123}""",
            """{"access_token":"SECRET-ACCESS-TOKEN","refresh_token":"SECRET-REFRESH-TOKEN","id_token":"x""",
            """SECRET-ACCESS-TOKEN""",
        ).forEach { response ->
            val error = failedLogin(response)
            assertEquals(LoginError.InvalidToken("Token response is not valid JSON"), error, "for $response")
            assertTrue("SECRET" !in error.toString(), "No token in the reason: $error")
        }
    }

    /** A provider that sends without end must not fill the memory. */
    @Test
    fun aHugeAnswerIsCut(): Unit = runBlocking {
        val padding = " ".repeat(OidcClient.MAX_PROVIDER_ANSWER_BYTES)
        assertEquals(LoginError.InvalidToken("Token response is not valid JSON"), failedLogin("""{"id_token":"x"$padding}"""))
        assertTrue(failedLogin("""{"id_token":"x"}""") != LoginError.InvalidToken("Token response is not valid JSON"), "the same answer without padding is read")
    }
}
