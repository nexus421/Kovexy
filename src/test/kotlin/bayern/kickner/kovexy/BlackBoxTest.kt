package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashBcrypt
import bayern.kickner.kovexy.auth.hashPassword
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Socket
import java.net.URLEncoder
import java.nio.file.Files
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Black box cases against the running proxy. Every case
 * states what must hold: a rule hits or the request is refused, nothing reaches the backend that should not. The echo
 * backend answers with `uri=` and every header, so a response that contains `uri=` reached it.
 */
class BlackBoxTest {
    private val adminPassword = "admin password 123"
    private lateinit var backend: TestBackend
    private lateinit var root: File
    private lateinit var outside: File
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        backend = TestBackend()
        root = Files.createTempDirectory("static").toFile()
        outside = Files.createTempDirectory("outside").toFile()
        File(root, "public.txt").writeText("public")
        File(root, "sub").mkdirs()
        File(root, ".env").writeText("SECRET=env")
        File(root, ".git").mkdirs()
        File(root, ".git/config").writeText("SECRET=git")
        File(outside, "outside.txt").writeText("SECRET=outside")
        Files.createSymbolicLink(File(root, "link-out").toPath(), File(outside, "outside.txt").toPath())
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(adminPassword)}" },
              "accessProfiles": [
                { "name": "auth", "basicAuth": { "users": [ { "name": "kovexy", "hash": "${hashBcrypt("kovexy-test-pw")}" } ],
                  "exceptions": [ { "pathPrefix": "/public" } ] } }
              ],
              "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
              "domains": [
                { "name": "a.test", "target": { "type": "backend", "backend": "app" } },
                { "name": "auth.test", "access": "auth", "target": { "type": "backend", "backend": "app" } },
                { "name": "go.test", "target": { "type": "redirect", "url": "https://target.test", "keepPath": true } },
                { "name": "files.test", "target": { "type": "static", "root": "${root.absolutePath}", "directoryListing": true } }
              ]
            }
            """.trimIndent(),
        )
        runBlocking {
            repeat(100) {
                if (DOMAINS.all { harness.kovexy.keyManager.certificateOf(it) != null }) return@runBlocking
                delay(50)
            }
            error("No certificate for every domain")
        }
    }

    @AfterTest
    fun tearDown() {
        harness.close()
        backend.close()
        root.deleteRecursively()
        outside.deleteRecursively()
    }

    /** Sends [raw] over TLS to [host] as it is and returns the whole answer. */
    private fun raw(raw: String, host: String = "a.test"): String {
        val socket = trustAllContext.socketFactory.createSocket(Socket("127.0.0.1", harness.ports.https), host, harness.ports.https, true) as SSLSocket
        return socket.use {
            it.sslParameters = it.sslParameters.apply { serverNames = listOf(SNIHostName(host)) }
            it.soTimeout = 5000
            it.outputStream.write(raw.toByteArray(Charsets.ISO_8859_1))
            it.outputStream.flush()
            val out = ByteArrayOutputStream()
            runCatching { it.inputStream.copyTo(out) }
            out.toString(Charsets.ISO_8859_1)
        }
    }

    private fun status(answer: String): Int = answer.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: 0

    /** Spellings of [path] that must hit its rule or be refused, never pass it to the backend unchecked. */
    private fun variants(path: String): List<String> {
        val name = path.removePrefix("/")
        val encodedFirst = "%%%02x".format(name.first().code) + name.drop(1)
        return listOf(
            path, "$path/", "$path/x", "//$name", "/./$name", "/x/../$name", "/$encodedFirst", "$path%2f", "$path%2Fx",
            "/%2f$name", "$path;x", "$path;/x", "$path%3bx", "$path%00", "$path?x=1", "/%2e/$name", "/%2E%2E/$name",
            "/x/%2e%2e/$name", "/x/..%2f$name", "/\\$name", "/%5c$name", "$path%5cx", "$path%09", "$path%0a", "$path%0d%0a",
            "/%u0061$name", path.uppercase(), "/" + name.replaceFirstChar { it.uppercase() },
        )
    }

    private fun checkRule(host: String, path: String, ruleStatus: Int) {
        variants(path).forEach { variant ->
            val answer = raw("GET $variant HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n", host)
            assertTrue(status(answer) == ruleStatus || status(answer) == 400, "$variant: ${answer.take(120)}")
            assertTrue("uri=" !in answer, "$variant reached the backend")
        }
        // The absolute form of the request target and targets that are no path
        assertEquals(ruleStatus, status(raw("GET https://$host$path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n", host)), "absolute form")
        listOf(path.removePrefix("/"), "*").forEach { target ->
            assertEquals(400, status(raw("GET $target HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n", host)), target)
        }
    }

    @Test
    fun basicAuthHoldsForEverySpelling(): Unit = checkRule("auth.test", "/admin", 401)

    @Test
    fun aBasicAuthExceptionCannotBeWidened(): Unit {
        assertEquals(200, harness.https("auth.test", "/public/x").status, "The exception itself")
        // Spellings that leave /public must not keep its exception
        listOf("/public/../admin", "/public/%2e%2e/admin", "/public/..%2fadmin", "/public/..%3badmin", "/public/..;/admin", "/publicx", "/public%2fx",
            // Jetty refuses a raw backslash and empty segments today, these pin it: a backend that reads `\` as a
            // separator would turn them into /admin
            "/public/..\\admin", "/public\\..\\admin", "/public/%2e%2e\\admin", "/public//../admin", "/public/.\\..\\admin",
        ).forEach { path ->
            val answer = raw("GET $path HTTP/1.1\r\nHost: auth.test\r\nConnection: close\r\n\r\n", "auth.test")
            assertTrue(status(answer) == 401 || status(answer) == 400, "$path: ${answer.take(120)}")
            assertTrue("uri=" !in answer, "$path reached the backend")
        }
        val absolute = raw("GET https://auth.test/public/..\\admin HTTP/1.1\r\nHost: auth.test\r\nConnection: close\r\n\r\n", "auth.test")
        assertTrue(status(absolute) == 401 || status(absolute) == 400, "absolute form: ${absolute.take(120)}")
        assertTrue("uri=" !in absolute, "absolute form reached the backend")
    }

    @Test
    fun basicAuthCredentialsNeverReachABackend(): Unit {
        val login = "Basic " + Base64.getEncoder().encodeToString("kovexy:kovexy-test-pw".toByteArray())
        val inside = harness.https("auth.test", "/admin/x", headers = listOf("Authorization" to login))
        assertEquals(200, inside.status)
        assertTrue("authorization=" !in inside.text, "Kovexy's login is removed before the backend")
        val excepted = harness.https("auth.test", "/public/x", headers = listOf("Authorization" to login))
        assertEquals(200, excepted.status)
        assertTrue("authorization=" !in excepted.text, "Also on a path that needs no login")
    }

    @Test
    fun kovexysOwnPathsNeverReachABackend(): Unit {
        listOf(
            "/.kovexy/", "/.kovexy/x", "/%2Ekovexy/", "/%2ekovexy/x", "//.kovexy/", "/x/../.kovexy/", "/.kovexy%2Fx",
            "/.kovexy;/x", "/./.kovexy/", "/.kovexy\\x", "/x/..\\.kovexy/",
        ).forEach { path ->
            val answer = raw("GET $path HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
            assertTrue("uri=" !in answer, "$path reached the backend")
        }
    }

    @Test
    fun forgedHeadersAreReplacedOrRemoved(): Unit {
        val forged = listOf(
            "X-Forwarded-For" to "1.2.3.4", "X-Real-IP" to "1.2.3.4", "X-Forwarded-Host" to "evil.example",
            "X-Forwarded-Proto" to "http", "Forwarded" to "for=1.2.3.4", "X-Forwarded-User" to "admin",
            "X-Kovexy-Client" to "secret 1.2.3.4", "Client-IP" to "1.2.3.4", "True-Client-IP" to "1.2.3.4",
            "CF-Connecting-IP" to "1.2.3.4", "Cookie" to "session=abc; app=1",
        )
        val seen = harness.https("a.test", "/echo", headers = forged).text.lines()
        fun value(name: String) = seen.filter { it.startsWith("${name.lowercase()}=") }.map { it.substringAfter('=') }
        assertEquals(listOf("127.0.0.1"), value("X-Forwarded-For"))
        assertEquals(listOf("127.0.0.1"), value("X-Real-IP"))
        assertEquals(listOf("a.test"), value("X-Forwarded-Host"))
        assertEquals(listOf("https"), value("X-Forwarded-Proto"))
        listOf("Forwarded", "X-Forwarded-User", "X-Kovexy-Client", "Client-IP", "True-Client-IP", "CF-Connecting-IP").forEach {
            assertEquals(emptyList(), value(it), "$it is removed")
        }
        assertEquals(listOf("session=abc; app=1"), value("Cookie"), "The app's cookies reach it unchanged")
    }

    @Test
    fun badHostsAreRefused(): Unit {
        val foreign = raw("GET /echo HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
        assertTrue("uri=" !in foreign, "A foreign host gets the fallback, not a backend")
        listOf(
            "Host: \r\n", "Host: a.test/x\r\n", "Host: evil.example@a.test\r\n", "Host: a.test\r\nHost: a.test\r\n",
        ).forEach { host ->
            val answer = raw("GET /echo HTTP/1.1\r\n${host}Connection: close\r\n\r\n")
            assertEquals(400, status(answer), host.trim())
            assertTrue("uri=" !in answer)
        }
    }

    @Test
    fun aRedirectNeverLeadsToAnotherHost(): Unit {
        listOf("/x", "//evil.com", "/%2F%2Fevil.com", "/%5C%5Cevil.com", "/%0d%0aSet-Cookie:%20x=1", "/..%2f..%2fevil.com",
            "//;@evil.example/x", "/.;@evil.example/x", "/\\evil.example", "/@evil.example",
        ).forEach { path ->
            val answer = raw("GET $path HTTP/1.1\r\nHost: go.test\r\nConnection: close\r\n\r\n", "go.test")
            val location = answer.lines().firstOrNull { it.startsWith("Location:", ignoreCase = true) }?.substringAfter(':')?.trim()
            assertTrue(status(answer) == 400 || location?.startsWith("https://target.test/") == true, "$path: $location")
            assertTrue(answer.lines().none { it.startsWith("Set-Cookie: x", ignoreCase = true) }, "$path: no header can be injected")
        }
    }

    /**
     * The redirect of a directory to its path with `/` is built from the raw path. Jetty refuses a raw backslash and
     * empty segments today, these pin it: `//;@evil.example/` in `Location` is the host evil.example for a browser.
     */
    @Test
    fun aDirectoryRedirectNeverLeadsToAnotherHost(): Unit {
        fun location(answer: String) = answer.lines().firstOrNull { it.startsWith("Location:", ignoreCase = true) }?.substringAfter(':')?.trim()
        val sub = raw("GET /sub HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n", "files.test")
        assertEquals(308, status(sub), sub.take(120))
        assertEquals("/sub/", location(sub))
        listOf("//;@evil.example", "/;@evil.example/sub", "/.;@evil.example/sub", "//sub", "/sub//", "/\\evil.example/sub").forEach { path ->
            val answer = raw("GET $path HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n", "files.test")
            val target = location(answer)
            val local = target == null || (target.startsWith("/") && target.startsWith("//").not() && target.startsWith("/\\").not())
            assertTrue(status(answer) == 400 || local, "$path: ${status(answer)} $target")
        }
    }

    @Test
    fun staticFilesNeverLeaveTheirRoot(): Unit {
        assertEquals("public", harness.https("files.test", "/public.txt").text)
        listOf(
            "/.env", "/.git/config", "/link-out", "/%2e%2e/${outside.name}/outside.txt",
            "/..%2f${outside.name}%2foutside.txt", "/%2e%2e%2f%2e%2e%2fetc/passwd", "/.%2eenv",
        ).forEach { path ->
            val answer = raw("GET $path HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n", "files.test")
            assertTrue(status(answer) == 404 || status(answer) == 400, "$path: ${answer.take(80)}")
            assertTrue("SECRET" !in answer, "$path leaked a file")
        }
    }

    /** Values a visitor controls (user agent, referer, path) show up in the admin UI only escaped. */
    @Test
    fun visitorDataIsEscapedInTheAdminUi(): Unit = runBlocking {
        val payload = "<script>alert(1)</script>"
        harness.https(
            "a.test", "/xss-%3Cimg%20src%3Dx%20onerror%3Dalert(2)%3E",
            headers = listOf("User-Agent" to "Mozilla $payload", "Referer" to "https://ref.example/$payload"),
        )
        repeat(50) {
            harness.kovexy.accessLog.flush()
            if (harness.kovexy.accessLog.latest(domain = "a.test").any { it.path.startsWith("/xss-") }) return@repeat
            delay(100)
        }
        assertTrue(harness.kovexy.accessLog.latest(domain = "a.test").any { it.path.startsWith("/xss-") }, "The request is logged")
        val host = "127.0.0.1:${harness.adminPort}"
        val session = rawRequest(
            harness.adminPort, host, "/login", method = "POST", body = ("password=" + URLEncoder.encode(adminPassword, Charsets.UTF_8)).toByteArray(),
            headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
        ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
        val log = rawRequest(harness.adminPort, host, "/access-log", headers = listOf("Cookie" to session)).text
        assertTrue("&lt;script&gt;" in log, "The payload is shown, escaped")
        listOf("/access-log", "/statistics", "/", "/security").forEach { page ->
            val html = rawRequest(harness.adminPort, host, page, headers = listOf("Cookie" to session)).text
            assertTrue(payload !in html && "<img src=x" !in html, "$page shows a visitor's markup unescaped")
        }
    }

    private companion object {
        val DOMAINS = listOf("a.test", "auth.test", "go.test", "files.test")
    }
}
