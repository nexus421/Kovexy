package bayern.kickner.kovexy.proxy

import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.notify.EventSink
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import org.eclipse.jetty.http.HttpHeader
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

/** Time between two passive checks of a backend that is down, like Zoraxy. */
val PASSIVE_RECHECK_INTERVAL = 30.seconds

/** Time a passive check may take to connect. */
private val PASSIVE_CHECK_TIMEOUT = 5.seconds

/** Keeps the connections of active checks apart from those of the visitors' requests in Jetty's pool. */
private const val HEALTH_CHECK_TAG = "health-check"

/**
 * Checks backends:
 *
 * - **active** (Caddy) only for backends with `healthCheck.path`: a `GET` every `interval`, a status other than
 *   `expectStatus` or no answer within `timeout` marks it down, one good answer marks it up again,
 * - **passive** (Zoraxy) for everything: a connection error during a request marks the backend down (done by the
 *   proxy), a backend that is down and has no active check is tried with a TCP connect every
 *   [PASSIVE_RECHECK_INTERVAL] and marked up when it accepts.
 *
 * @param pool The backends.
 * @param clients HTTP clients for the active checks.
 * @param events Receives up and down events.
 * @param clock Unix milliseconds.
 */
class HealthChecker(
    private val pool: BackendPool,
    private val clients: () -> BackendClients,
    private val events: EventSink,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    /** Next due time per backend, by identity. */
    private val due = ConcurrentHashMap<Backend, Long>()
    private val running = ConcurrentHashMap.newKeySet<Backend>()

    /** Starts the check loop in [scope]. */
    fun start(scope: CoroutineScope): Job = scope.launch(Dispatchers.IO) {
        while (isActive) {
            val now = clock()
            val current = pool.all()
            due.keys.retainAll(current.toSet())
            current.forEach { server ->
                val check = server.config.healthCheck
                val active = check.path.isNotEmpty()
                if (active.not() && server.healthy) {
                    due.remove(server)
                    return@forEach
                }
                // A backend that just went down is tried again only after the passive interval
                val next = due[server] ?: if (active) null else ((server.changedAt ?: now) + PASSIVE_RECHECK_INTERVAL.inWholeMilliseconds).also { due[server] = it }
                if (next != null && now < next) return@forEach
                if (running.add(server).not()) return@forEach
                val interval = if (active) check.interval else PASSIVE_RECHECK_INTERVAL
                due[server] = now + interval.inWholeMilliseconds
                launch {
                    try {
                        if (active) activeCheck(server) else passiveCheck(server)
                    } finally {
                        running.remove(server)
                    }
                }
            }
            delay(1000)
        }
    }

    private suspend fun activeCheck(server: Backend) {
        val check = server.config.healthCheck
        val scheme = if (server.config.tls) "https" else "http"
        val result = runCatching {
            withTimeout(check.timeout) {
                clients().httpFor(server.config.skipCertVerify, server.address.host).statusOf("$scheme://${server.address}${requestTarget(check.path)}")
            }
        }
        // Kovexy is stopping, that says nothing about the backend
        currentCoroutineContext().ensureActive()
        val status = result.getOrNull()
        val up = status == check.expectStatus
        val reason = when {
            status != null -> "health check answered $status, expected ${check.expectStatus}"
            else -> "health check failed: ${result.exceptionOrNull()?.reason()}"
        }
        server.markHealth(up, reason, clock(), events)
    }

    private fun passiveCheck(server: Backend) {
        val up = canConnect(server.address)
        if (up) server.markHealth(true, null, clock(), events)
    }

    /** Tries a TCP connection within [PASSIVE_CHECK_TIMEOUT]. */
    private fun canConnect(address: HostPort): Boolean = runCatching {
        Socket().use { it.connect(InetSocketAddress(address.host, address.port), PASSIVE_CHECK_TIMEOUT.inWholeMilliseconds.toInt()) }
    }.isSuccess
}

/**
 * Status of a `GET` to [url], as soon as the response headers are there. The body is never read. The request gets a
 * connection of its own that ends with it: an idle one of the visitors' requests may just be closing, and a backend
 * that takes no new connections would go unnoticed.
 */
private suspend fun JettyHttpClient.statusOf(url: String): Int {
    val status = CompletableDeferred<Int>()
    // The caller's timeout ends the wait, not the idle limit of the client
    val request = newRequest(url).tag(HEALTH_CHECK_TAG).idleTimeout(0, TimeUnit.MILLISECONDS)
        .headers { it.put(HttpHeader.CONNECTION, "close").put(HttpHeader.USER_AGENT, "Kovexy") }
        .onResponseHeaders { status.complete(it.status) }
    return try {
        request.send { result -> result.failure?.let(status::completeExceptionally) }
        status.await()
    } finally {
        request.abort(CancellationException("The health check has its answer or gave up"))
    }
}

private val NOT_ASCII = "[^\\x00-\\x7F]+".toRegex()

/**
 * The configured [path] as it goes into the request line. Only its leading slash is validated, so everything a URI
 * must not carry is encoded. Escapes stay as they are, a fragment is never sent.
 */
private fun requestTarget(path: String): String {
    val encoded = NOT_ASCII.replace(encodeRefusedByUri(path.substringBefore('#'))) { URLEncoder.encode(it.value, Charsets.UTF_8) }
    val file = encoded.substringBefore('?')
    // A query may carry brackets, a path must not
    return file.replace("[", "%5B").replace("]", "%5D") + encoded.substring(file.length)
}
