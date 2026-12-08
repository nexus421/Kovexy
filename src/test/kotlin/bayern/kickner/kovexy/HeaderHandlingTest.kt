package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.proxy.HOP_BY_HOP_HEADERS
import bayern.kickner.kovexy.proxy.HeaderList
import bayern.kickner.kovexy.proxy.setForwarded
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

/** Headers towards the backend: identity and address headers of visitors never pass, rules cannot touch Kovexy's own. */
class HeaderHandlingTest {
    @Test
    fun identityHeadersAreRemovedInEverySpelling() {
        val headers = HeaderList(listOf("X.Forwarded.User" to "admin", "x_forwarded-user" to "admin", "X+Forwarded+User" to "admin", "X-Other" to "ok"))
        headers.remove("X-Forwarded-User")
        assertEquals(listOf("X-Other" to "ok"), headers.entries)
    }

    /** No header that names the visitor's address passes forged. */
    @Test
    fun clientIpHeadersAreKovexysUnlessATrustedProxySentThem(): Unit {
        val forged = listOf(
            "X-Real-IP" to "10.9.9.9", "X_Real_IP" to "10.9.9.8", "Forwarded" to "for=10.9.9.9", "True-Client-IP" to "10.9.9.9",
            "CF-Connecting-IP" to "10.9.9.9", "X-Client-IP" to "10.9.9.9", "X-Cluster-Client-IP" to "10.9.9.9",
            "X-Forwarded-For" to "10.9.9.9", "X-Forwarded-Port" to "8443", "X-Forwarded-Ssl" to "on",
            // Client-IP is what PHP reads first as HTTP_CLIENT_IP
            "Client-IP" to "10.9.9.9", "Client_IP" to "10.9.9.8", "X-Originating-IP" to "10.9.9.9", "X-Remote-IP" to "10.9.9.9",
            "X-Remote-Addr" to "10.9.9.9", "Fastly-Client-IP" to "10.9.9.9", "X-Forwarded" to "for=10.9.9.9", "Forwarded-For" to "10.9.9.9",
        )
        val addressHeaders = listOf(
            "Forwarded", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP", "X-Cluster-Client-IP", "Client-IP", "Client_IP",
            "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "Fastly-Client-IP", "X-Forwarded", "Forwarded-For",
        )
        val direct = HeaderList(forged)
        direct.setForwarded("203.0.113.5", "203.0.113.5", "https", "a.test", trusted = false)
        assertEquals("203.0.113.5", direct["X-Forwarded-For"], "X-Forwarded-For is always Kovexy's")
        assertEquals(listOf("X-Real-IP" to "203.0.113.5"), direct.entries.filter { it.first.replace('_', '-').equals("X-Real-IP", ignoreCase = true) }, "X-Real-IP is the visitor, no other spelling stays")
        addressHeaders.forEach { assertNull(direct[it], "$it is removed") }
        assertEquals("on", direct["X-Forwarded-Ssl"], "Headers without an address still pass")
        assertNull(direct["X-Forwarded-Port"], "The port only from a trusted proxy")

        val viaProxy = HeaderList(forged)
        viaProxy.setForwarded("10.0.0.1", "198.51.100.7", "https", "a.test", trusted = true)
        assertEquals("198.51.100.7", viaProxy["X-Real-IP"], "X-Real-IP is the visitor Kovexy found behind the trusted proxy")
        assertEquals("10.9.9.9", viaProxy["CF-Connecting-IP"], "A trusted proxy's own headers stay")
        assertEquals("for=10.9.9.9", viaProxy["Forwarded"])
        assertEquals("8443", viaProxy["X-Forwarded-Port"], "A trusted proxy's port stays")
        addressHeaders.forEach { assertTrue(viaProxy[it] != null, "$it from a trusted proxy stays") }
    }

    /** Identity and path headers of forward auth tools and IIS never pass from a visitor. */
    @Test
    fun identityAndPathHeadersOfVisitorsNeverReachTheBackend(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "name": "a.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val names = listOf(
                    "Remote-User", "Remote-Email", "Remote-Groups", "Remote-Name", "X-Remote-User", "X-WEBAUTH-USER", "X-Forwarded-Groups",
                    "X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups", "X-Auth-Request-Preferred-Username",
                    "X-Forwarded-Prefix", "X-Forwarded-Port", "X-Forwarded-Server", "X-Original-URL", "X-Rewrite-URL",
                )
                val seen = h.https("a.test", "/", headers = names.map { it to "admin" }).text.lowercase()
                names.forEach { assertFalse("${it.lowercase()}=" in seen, "$it reached the backend") }
            }
        }
    }

    /**
     * A [HeaderList] keeps what each change promises through any mix of changes. It caches folded names per entry, the
     * cache must never fall out of step with the entries.
     */
    @Test
    fun headerListKeepsItsPromisesThroughAnyChanges(): Unit {
        val random = Random(20261208)
        val names = listOf(
            "Host", "host", "X-Forwarded-User", "x_forwarded_user", "X.Forwarded.User", "X-Forwarded-For", "Connection", "connection",
            "Upgrade", "Keep-Alive", "TE", "Cookie", "cookie", "C_ookie", "X-A", "x-a", "X_A", "Content-Length", "Proxy-Connection", "Trailer", "Ä-Header",
        )
        val values = listOf("a", "b", "close", "keep-alive, X-A", "Upgrade", "x=1; session=2; y=3", "session=1", " ; session=1 ;", "")
        fun fold(name: String) = name.filter { it.isLetterOrDigit() }.lowercase()
        fun withoutName(entries: List<Pair<String, String>>, name: String) = entries.filter { fold(it.first) != fold(name) }
        repeat(20_000) {
            val list = HeaderList(List(random.nextInt(0, 8)) { names.random(random) to values.random(random) })
            repeat(random.nextInt(1, 12)) {
                val before = list.entries.toList()
                val name = names.random(random)
                val value = values.random(random)
                val step = random.nextInt(6)
                val expected = when (step) {
                    0 -> before + (name to value).also { list.add(name, value) }
                    1 -> withoutName(before, name) + (name to value).also { list.set(name, value) }
                    2 -> withoutName(before, name).also { list.remove(name) }
                    3 -> {
                        val keepUpgrade = random.nextBoolean()
                        val named = before.filter { it.first.equals("Connection", ignoreCase = true) }
                            .flatMap { it.second.split(',') }.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
                        val kept = if (keepUpgrade) setOf("upgrade", "connection") else emptySet()
                        list.removeHopByHop(keepUpgrade)
                        before.filter { val lower = it.first.lowercase(); lower in kept || (lower !in HOP_BY_HOP_HEADERS && lower !in named) }
                    }
                    4 -> {
                        val cookies = before.filter { it.first.equals("Cookie", ignoreCase = true) }.map { it.second }
                        list.removeCookies(setOf("session"))
                        if (cookies.isEmpty()) before
                        else withoutName(before, "Cookie") + cookies.mapNotNull { header ->
                            header.split(';').map { it.trim() }.filter { it.isNotEmpty() && it.substringBefore('=').trim() != "session" }
                                .takeIf { it.isNotEmpty() }?.let { "Cookie" to it.joinToString("; ") }
                        }
                    }
                    else -> {
                        val action = HeaderAction.entries.random(random)
                        list.apply(listOf(HeaderRule(action, name, value)))
                        when (action) {
                            HeaderAction.ADD -> before + (name to value)
                            HeaderAction.SET -> withoutName(before, name) + (name to value)
                            HeaderAction.REMOVE -> withoutName(before, name)
                        }
                    }
                }
                assertEquals(expected, list.entries, "step $step with $name on $before")
                names.forEach { n ->
                    assertEquals(expected.filter { it.first.equals(n, ignoreCase = true) }.map { it.second }, list.all(n))
                    assertEquals(list.all(n).firstOrNull(), list[n])
                }
            }
        }
    }

}
