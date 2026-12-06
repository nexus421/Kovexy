package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.LoginError
import bayern.kickner.kovexy.auth.OidcClient
import bayern.kickner.kovexy.auth.validateIdToken
import bayern.kickner.kovexy.config.OidcConfig
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A login with a wrong ID token or a tampered callback never gets through. The code checked all of this before, no
 * test proved it (review of 03.12.2026, T). Since 06.12.2026 `azp` must name this client whenever it is there, and
 * `iat` is required, as OpenID Connect Core says (H7).
 */
class OidcNegativeTest {
    private val now = 1_800_000_000L
    private val issuer = "https://idp.test"

    /** An unsigned ID token with good claims, [change] replaces or removes some (`null` removes). */
    private fun token(vararg change: Pair<String, Any?>): String {
        val claims = mutableMapOf<String, Any?>("iss" to issuer, "aud" to "kovexy", "exp" to now + 300, "iat" to now, "nonce" to "n-1", "sub" to "ada")
        change.forEach { (k, v) -> if (v == null) claims.remove(k) else claims[k] = v }
        fun json(v: Any?): String = when (v) {
            is String -> "\"$v\""
            is List<*> -> v.joinToString(",", "[", "]") { json(it) }
            else -> v.toString()
        }
        val payload = claims.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":" + json(v) }
        val b64 = Base64.getUrlEncoder().withoutPadding()
        return b64.encodeToString("{}".toByteArray()) + "." + b64.encodeToString(payload.toByteArray()) + "."
    }

    private fun check(token: String) = validateIdToken(token, issuer, "kovexy", "n-1", now)

    @Test
    fun aGoodTokenPasses(): Unit {
        assertTrue(check(token()) is ResultOf2.Success, check(token()).toString())
        assertTrue(check(token("azp" to "kovexy")) is ResultOf2.Success, "azp naming this client is fine")
        assertTrue(check(token("aud" to listOf("kovexy", "other"), "azp" to "kovexy")) is ResultOf2.Success)
    }

    @Test
    fun everyWrongClaimIsRefused(): Unit {
        mapOf(
            "another issuer" to token("iss" to "https://evil.test"),
            "no issuer" to token("iss" to null),
            "another audience" to token("aud" to "other"),
            "audience list without this client" to token("aud" to listOf("other", "third")),
            "several audiences, foreign azp" to token("aud" to listOf("kovexy", "other"), "azp" to "other"),
            "several audiences, no azp" to token("aud" to listOf("kovexy", "other")),
            "one audience, foreign azp" to token("azp" to "other"),
            "expired" to token("exp" to now - 120),
            "no exp" to token("exp" to null),
            "issued in the future" to token("iat" to now + 600),
            "no iat" to token("iat" to null),
            "wrong nonce" to token("nonce" to "n-2"),
            "no nonce" to token("nonce" to null),
            "no sub" to token("sub" to null),
            "empty sub" to token("sub" to ""),
            "no JWT" to "abc",
            "payload no JSON" to "e30.bm8tanNvbg.",
        ).forEach { (case, token) ->
            assertTrue(check(token) is ResultOf2.Failure, "$case must be refused: ${check(token)}")
        }
    }

    private lateinit var server: HttpServer
    private lateinit var client: OidcClient
    private var clock = now * 1000

    @BeforeTest
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val base = "http://localhost:${server.address.port}"
        server.createContext("/.well-known/openid-configuration") { ex ->
            val bytes = """{"issuer":"$base","authorization_endpoint":"$base/authorize","token_endpoint":"$base/token"}""".toByteArray()
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
        client = OidcClient(OidcConfig(issuer = base, clientId = "kovexy", clientSecret = "secret"), "https://admin.example.com/auth/callback", clock = { clock })
    }

    @AfterTest
    fun tearDown() = server.stop(0)

    private fun start(): Pair<String, String> {
        val start = (client.startLogin() as ResultOf2.Success).value
        return start.cookie to URLDecoder.decode(start.redirectUrl.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)
    }

    private fun finish(cookie: String?, state: String?, code: String? = "code-1", error: String? = null) =
        (client.finishLogin(cookie, state, code, error, null) as ResultOf2.Failure).value

    @Test
    fun aTamperedCallbackIsRefused(): Unit {
        val (cookie, state) = start()
        assertEquals(LoginError.StateMismatch, finish(cookie, state + "x"), "another state")
        assertEquals(LoginError.StateMismatch, finish(cookie, null), "no state")
        assertEquals(LoginError.UnknownAttempt, finish(null, state), "no login cookie")
        val (payload, signature) = cookie.split('.')
        val tampered = payload.dropLast(2) + (if (payload.takeLast(2) == "AA") "BB" else "AA") + "." + signature
        assertEquals(LoginError.UnknownAttempt, finish(tampered, state), "a changed login cookie")
        assertEquals(LoginError.UnknownAttempt, finish("$payload.${signature.reversed()}", state), "a changed signature")
        assertTrue(finish(cookie, state, error = "access_denied") is LoginError.Denied, "the provider refused")
        assertTrue(finish(cookie, state, code = null) is LoginError.InvalidToken, "no code")
    }

    @Test
    fun anOldLoginCookieIsRefused(): Unit {
        val (cookie, state) = start()
        clock += OidcClient.ATTEMPT_TTL.inWholeMilliseconds + 1000
        assertEquals(LoginError.UnknownAttempt, finish(cookie, state))
    }

    @Test
    fun aCookieOfAnotherKovexyIsRefused(): Unit {
        val other = OidcClient(OidcConfig(issuer = "http://localhost:${server.address.port}", clientId = "kovexy", clientSecret = "secret"), "https://admin.example.com/auth/callback", clock = { clock })
        val start = (other.startLogin() as ResultOf2.Success).value
        val state = URLDecoder.decode(start.redirectUrl.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)
        assertEquals(LoginError.UnknownAttempt, finish(start.cookie, state), "Each start signs with its own key")
    }
}
