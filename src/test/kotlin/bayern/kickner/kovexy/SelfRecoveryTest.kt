package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import io.ktor.server.application.call
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.URLEncoder
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/** Receives webhook posts and keeps their bodies. */
class WebhookReceiver : AutoCloseable {
    val port = freePort()
    val bodies = CopyOnWriteArrayList<String>()
    private val server = embeddedServer(CIO, port = port, host = "127.0.0.1") {
        routing {
            post("/hook") {
                bodies += call.receiveText()
                call.respondText("ok")
            }
        }
    }.start(wait = false)

    /** The webhook entry for `kovexy.json`, every event selected. */
    val configEntry: String get() = """{ "name": "test", "url": "http://127.0.0.1:$port/hook" }"""

    /** Waits until a body contains [text]. */
    suspend fun awaitBody(text: String) {
        repeat(200) {
            if (bodies.any { it.contains(text) }) return
            delay(50)
        }
        error("No webhook with \"$text\", got $bodies")
    }

    override fun close() {
        server.stop(100, 1000)
    }
}

/** Kovexy comes back by itself: a broken database, a taken admin address, a rejected config file. */
class SelfRecoveryTest {
    @Test
    fun brokenDatabaseIsSetAsideAndTheProxyStarts(): Unit = runBlocking {
        WebhookReceiver().use { hooks ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "webhooks": [${hooks.configEntry}] }""",
                prepare = { dir -> File(dir, "kovexy.db").writeBytes(ByteArray(8192) { (it * 7 + 3).toByte() }) },
            ).use { harness ->
                // The proxy answers, with the default site
                assertTrue(rawRequest(harness.ports.http, "unknown.test").status in 200..599)
                val aside = harness.dataDir.listFiles().orEmpty().filter { it.name.startsWith("kovexy.db.broken-") }
                assertEquals(1, aside.size, "The broken file is kept next to the new one")
                assertEquals(8192L, aside.single().length())
                // The new database works
                harness.kovexy.audit.record(bayern.kickner.kovexy.audit.Actor.SYSTEM, bayern.kickner.kovexy.audit.AuditAction.CONFIG_CHANGED, "test")
                hooks.awaitBody("databaseReplaced")
            }
        }
    }

    @Test
    fun healthyDatabaseIsKept(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT } }""").use { harness ->
            assertTrue(harness.dataDir.listFiles().orEmpty().none { it.name.startsWith("kovexy.db.broken-") })
        }
    }

    @Test
    fun proxyRunsWhileTheAdminAddressIsTakenAndTheAdminUiFollowsLater(): Unit = runBlocking {
        WebhookReceiver().use { hooks ->
            val adminPort = freePort()
            val blocker = java.net.ServerSocket(adminPort, 50, java.net.InetAddress.getLoopbackAddress())
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "webhooks": [${hooks.configEntry}] }""",
                adminPort = adminPort,
                adminRetryInterval = 200.milliseconds,
            ).use { harness ->
                assertTrue(rawRequest(harness.ports.http, "unknown.test").status in 200..599, "The proxy answers without the admin UI")
                hooks.awaitBody("adminUnavailable")
                assertEquals(-1, harness.kovexy.server.adminPort)

                blocker.close()
                repeat(100) {
                    if (harness.kovexy.server.adminPort == adminPort) return@repeat
                    delay(50)
                }
                assertEquals(200, rawRequest(adminPort, "127.0.0.1:$adminPort", "/healthz").status, "The admin UI opens once the address is free")
                hooks.awaitBody("adminAvailable")
                assertEquals(1, hooks.bodies.count { it.contains("adminUnavailable") }, "Reported once, not on every retry")
            }
        }
    }

    @Test
    fun rejectedConfigFileShowsAWarningUntilItIsFixed(): Unit = runBlocking {
        val password = "test password 123"
        val config = """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }"""
        Harness(config).use { harness ->
            val origin = "http://127.0.0.1:${harness.adminPort}"
            val login = rawRequest(
                harness.adminPort, "127.0.0.1:${harness.adminPort}", "/login", method = "POST",
                body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to origin),
            )
            val cookie = login.headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            fun status() = rawRequest(harness.adminPort, "127.0.0.1:${harness.adminPort}", "/", headers = listOf("Cookie" to cookie)).text
            val warning = "would not start with this file"
            assertFalse(status().contains(warning))

            harness.writeConfigByHand("{ broken", expectApplied = false)
            assertTrue(status().contains(warning), "The status page warns about the rejected file")
            assertFalse(
                rawRequest(harness.adminPort, "127.0.0.1:${harness.adminPort}", "/login").text.contains(warning),
                "Not before the login",
            )

            // The same text as the running config: nothing to apply, but the file is fine again
            harness.writeConfigByHand(config, expectApplied = false)
            assertFalse(status().contains(warning), "The warning goes away once the file is valid again")
        }
    }
}
