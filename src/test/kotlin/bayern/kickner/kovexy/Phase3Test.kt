package bayern.kickner.kovexy

import bayern.kickner.kovexy.access.CaptchaService
import bayern.kickner.kovexy.access.GoogleVerifier
import bayern.kickner.kovexy.access.safeReturnPath
import bayern.kickner.kovexy.audit.configDiff
import bayern.kickner.kovexy.config.CaptchaConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RecaptchaVersion
import bayern.kickner.kovexy.config.validateConfig
import bayern.kickner.kovexy.proxy.refererWithoutQuery
import bayern.kickner.kovexy.stats.AccessLog
import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.stats.Storage
import bayern.kickner.kovexy.stats.TOP_LIST_SIZE
import bayern.kickner.kovexy.stats.TopKind
import bayern.kickner.kovexy.stats.histogramQuantile
import bayern.kickner.kovexy.stats.latencyBucket
import bayern.kickner.kovexy.stats.latencyHistograms
import bayern.kickner.kovexy.stats.topLists
import com.sun.net.httpserver.HttpServer
import io.ktor.websocket.close
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.InetSocketAddress
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Captcha building blocks without a server. */
class CaptchaUnitTest {
    @Test
    fun captchaPagesRender() {
        listOf("recaptcha2", "recaptcha3").forEach { provider ->
            val html = bayern.kickner.kovexy.site.captchaPage("tok", provider, "site-key")
            assertTrue(html.contains("kovexy-captcha") && html.contains("/.kovexy/captcha.js") && html.contains("site-key"), provider)
        }
        assertTrue(bayern.kickner.kovexy.proxy.CAPTCHA_POLICY.contains("https://www.gstatic.com/recaptcha/"))
    }

    @Test
    fun pageTokensAndReturnPaths() {
        var now = 0L
        val service = CaptchaService(clock = { now })
        val token = service.pageToken("p", "a.test", "/x?y=1")
        assertEquals(Triple("p", "a.test", "/x?y=1"), service.readPageToken(token))
        assertNull(service.readPageToken(token.substringBeforeLast('.') + "x." + token.substringAfterLast('.')), "A changed payload is refused")
        now += 11 * 60_000
        assertNull(service.readPageToken(token), "Expired")
        assertEquals("/", safeReturnPath("//evil.test/"))
        assertEquals("/", safeReturnPath("https://evil.test/"))
        assertEquals("/", safeReturnPath("/\\evil"))
        assertEquals("/ok?a=1", safeReturnPath("/ok?a=1"))
        val id = service.sessions.create("p|a.test", 1000)
        assertTrue(service.sessions.isValid(id, "p|a.test"))
        assertFalse(service.sessions.isValid(id, "p|b.test"), "A session counts for one domain only")
        now += 2000
        assertFalse(service.sessions.isValid(id, "p|a.test"))
    }

    @Test
    fun googleAnswersAreCheckedOnTheServer(): Unit = runBlocking {
        val received = CopyOnWriteArrayList<String>()
        var answer = """{"success": true, "score": 0.9, "hostname": "a.test", "action": "kovexy"}"""
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/siteverify") { ex ->
            received += ex.requestBody.readBytes().decodeToString()
            val bytes = answer.toByteArray()
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
        try {
            val verifier = GoogleVerifier("http://127.0.0.1:${server.address.port}/siteverify")
            val v2 = CaptchaConfig("domain", "the secret")
            val v3 = v2.copy(recaptchaVersion = RecaptchaVersion.V3, recaptchaScore = 0.5)
            assertTrue(verifier.verify(v2, "token-1", "203.0.113.7", "a.test"))
            assertTrue(received.last().contains("secret=the+secret") && received.last().contains("response=token-1") && received.last().contains("remoteip=203.0.113.7"), received.last())
            assertTrue(verifier.verify(v3, "token-2", "203.0.113.7", "a.test"))
            assertTrue(verifier.verify(v2, "token-2b", "203.0.113.7", "A.TEST"), "The hostname is compared without case")
            answer = """{"success": true, "score": 0.3, "hostname": "a.test", "action": "kovexy"}"""
            assertFalse(verifier.verify(v3, "token-3", "203.0.113.7", "a.test"), "v3 below the threshold")
            assertTrue(verifier.verify(v2, "token-4", "203.0.113.7", "a.test"), "v2 has no score")
            // Review of 03.12.2026, H5: a token solved on another site with the same key
            answer = """{"success": true, "score": 0.9, "hostname": "other.example", "action": "kovexy"}"""
            assertFalse(verifier.verify(v2, "token-7", "203.0.113.7", "a.test"), "solved on another site")
            answer = """{"success": true, "score": 0.9, "action": "kovexy"}"""
            assertFalse(verifier.verify(v2, "token-8", "203.0.113.7", "a.test"), "no hostname")
            answer = """{"success": true, "score": 0.9, "hostname": "a.test", "action": "login"}"""
            assertFalse(verifier.verify(v3, "token-9", "203.0.113.7", "a.test"), "v3 with another action")
            assertTrue(verifier.verify(v2, "token-10", "203.0.113.7", "a.test"), "v2 has no action")
            answer = """{"success": false}"""
            assertFalse(verifier.verify(v2, "token-5", "203.0.113.7", "a.test"))
            assertFalse(verifier.verify(v2, "", "203.0.113.7", "a.test"), "An empty answer never reaches Google")
            answer = "garbage"
            assertFalse(verifier.verify(v2, "token-6", "203.0.113.7", "a.test"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun validationOfPhase3Fields() {
        val base = KovexyConfig()
        val captcha = base.copy(accessProfiles = listOf(bayern.kickner.kovexy.config.AccessProfile("c", captcha = CaptchaConfig())))
        assertTrue(validateConfig(captcha).any { it.contains("siteKey") }, validateConfig(captcha).toString())
        val withDomain = captcha.copy(accessProfiles = listOf(bayern.kickner.kovexy.config.AccessProfile("c", captcha = CaptchaConfig("k", "s"))), domains = listOf(bayern.kickner.kovexy.config.DomainConfig(listOf("a.test"), access = "c")))
        assertTrue(validateConfig(withDomain).isEmpty(), "Every domain is HTTPS only, so a captcha profile is fine on any domain: ${validateConfig(withDomain)}")
    }

    @Test
    fun secretsOfPhase3StayOutOfTheAuditLog() {
        val admin = bayern.kickner.kovexy.config.AdminConfig()
        val old = KovexyConfig(
            admin = admin.copy(oidc = bayern.kickner.kovexy.config.OidcConfig(issuer = "http://localhost:1", clientId = "id", clientSecret = "old-admin-secret")),
            accessProfiles = listOf(bayern.kickner.kovexy.config.AccessProfile("c", captcha = CaptchaConfig("domain", "old-google-secret"))),
        )
        val new = old.copy(
            admin = old.admin.copy(oidc = old.admin.oidc!!.copy(clientSecret = "new-admin-secret")),
            accessProfiles = listOf(old.accessProfiles.first().copy(captcha = old.accessProfiles.first().captcha!!.copy(secretKey = "new-google-secret"))),
        )
        val diff = configDiff(old, new)
        listOf("old-admin-secret", "new-admin-secret", "old-google-secret", "new-google-secret").forEach { assertFalse(diff.contains(it), "No secret in the diff: $diff") }
        assertTrue(diff.contains("admin.oidc.clientSecret") && diff.contains("reCAPTCHA secret key in profile c"), diff)
    }
}

/** Extended statistics. */
class StatisticsPhase3Test {
    @Test
    fun topListsKeepTheHeavyHittersAndPercentilesWork(): Unit = runBlocking {
        val dir = Files.createTempDirectory("kovexy-stats").toFile()
        val storage = Storage(File(dir, "kovexy.db"))
        val log = AccessLog(storage)
        val now = System.currentTimeMillis()
        fun record(ip: String, duration: Long, status: Int = 200, reason: String = "") = log.record(
            AccessRecord(time = now, clientIp = ip, method = "GET", host = "a.test", path = "/p", status = status, bytesIn = 0, bytesOut = 0,
                durationMs = duration, domain = "a.test", route = "/", backend = "127.0.0.1:1", userAgent = "UA", reason = reason,
                referer = "https://ref.test/page", country = "DE")
        )
        repeat(TOP_LIST_SIZE + 50) { record("10.0.${it / 250}.${it % 250}", 5) }
        log.flush()
        repeat(500) { record("203.0.113.9", if (it < 450) 10 else 900, if (it % 100 == 0) 403 else 200, if (it % 100 == 0) "blocked list" else "") }
        log.flush()
        val tops = storage.topLists(log.dayStart(now), "a.test")
        assertEquals("203.0.113.9", tops.getValue(TopKind.IP).first().first, "A late heavy hitter still tops the full list")
        assertTrue(tops.getValue(TopKind.IP).first().second >= 500, "Space saving never counts too little")
        assertEquals("DE", tops.getValue(TopKind.COUNTRY).first().first)
        assertEquals("https://ref.test/page", tops.getValue(TopKind.REFERER).first().first)
        assertEquals(5L, tops.getValue(TopKind.BLOCK_REASON).first().second)
        val stored = storage.tx { exec("SELECT COUNT(*) FROM stats_top WHERE kind = 'IP'") { rs -> rs.next(); rs.getInt(1) } }
        assertEquals(TOP_LIST_SIZE, stored, "At most $TOP_LIST_SIZE entries per list and day")

        val histogram = storage.latencyHistograms(0, "a.test").values.single()
        assertEquals(10L, histogramQuantile(histogram, 0.5), "Median in the 10 ms bucket")
        assertEquals(1000L, histogramQuantile(histogram, 0.99), "99th percentile in the 1 s bucket")
        assertEquals(0, latencyBucket(0))
        val slow = LongArray(bayern.kickner.kovexy.stats.LATENCY_BOUNDS.size + 1).also { it[it.size - 1] = 3 }
        assertEquals("> 60 s", bayern.kickner.kovexy.stats.formatLatencyBound(histogramQuantile(slow, 0.5)))
        assertEquals("≤ 150 ms", bayern.kickner.kovexy.stats.formatLatencyBound(150))
        assertEquals("≤ 1.5 s", bayern.kickner.kovexy.stats.formatLatencyBound(1500))
        assertEquals("≤ 2 s", bayern.kickner.kovexy.stats.formatLatencyBound(2000))
        assertNull(histogramQuantile(LongArray(5), 0.5))

        log.applyRetention(kotlin.time.Duration.ZERO, kotlin.time.Duration.ZERO, now + 2 * 86_400_000L)
        assertTrue(storage.topLists(0, null)[TopKind.IP].isNullOrEmpty(), "Top IPs go with the access log")
        assertFalse(storage.topLists(0, null)[TopKind.PATH].isNullOrEmpty(), "Other lists stay")
        dir.deleteRecursively()
    }

    @Test
    fun ipv6VisitorsHaveNoBrackets(): Unit = runBlocking {
        assertEquals("::1", bayern.kickner.kovexy.config.plainAddress("[::1]"))
        assertEquals("127.0.0.1", bayern.kickner.kovexy.config.plainAddress("127.0.0.1"))
        TestBackend().use { backend ->
            val config = """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }"""
            Harness(config).use { h ->
                val socket = runCatching { trustAllContext.socketFactory.createSocket("::1", h.ports.https) }.getOrNull() ?: return@use
                socket.use { s ->
                    s.soTimeout = 10_000
                    s.getOutputStream().write("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n".toByteArray())
                    val text = s.getInputStream().readBytes().decodeToString()
                    assertTrue(text.contains("x-forwarded-for=0:0:0:0:0:0:0:1") || text.contains("x-forwarded-for=::1"), text)
                }
            }
        }
    }

    @Test
    fun refererLosesItsQuery() {
        assertEquals("https://a.test/x", refererWithoutQuery("https://a.test/x?token=secret#frag"))
        assertEquals("", refererWithoutQuery(null))
    }
}
