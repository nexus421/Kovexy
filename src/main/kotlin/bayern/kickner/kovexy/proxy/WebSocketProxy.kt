package bayern.kickner.kovexy.proxy

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.cio.webSocketRawSession
import io.ktor.client.request.header
import io.ktor.client.request.url
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.RequestConnectionPoint
import io.ktor.util.AttributeKey
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.respond
import io.ktor.server.websocket.WebSocketUpgrade
import kotlinx.coroutines.cancel
import io.ktor.websocket.CloseReason
import io.ktor.websocket.Frame
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.close
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

private const val TAG = "WebSocketProxy"


/**
 * Largest WebSocket frame Kovexy relays from a backend to a visitor. A larger frame closes the connection (close code
 * 1009). Backends are chosen by the admin, apps send big frames mostly in this direction.
 */
const val MAX_WEBSOCKET_FRAME_BYTES = 16L * 1024 * 1024

/**
 * Largest WebSocket frame a visitor may send. The reader reserves the whole frame as soon as its header arrives, so
 * this bounds what a visitor can make Kovexy hold per WebSocket. A larger frame closes the connection.
 */
const val MAX_VISITOR_WEBSOCKET_FRAME_BYTES = 1L * 1024 * 1024

/**
 * Open WebSockets in total. One more gets 503. A WebSocket whose visitor stops reading holds about 5 MiB of an app's
 * frames, a few frames of up to [MAX_WEBSOCKET_FRAME_BYTES] with big ones, until [WEBSOCKET_WRITE_TIMEOUT] and a short
 * flush try end it. 128 of them can hold more than the heap for that time (decided, see docs/decisions.md).
 */
const val MAX_WEBSOCKETS = 128

/** IPv6 prefix for [MAX_WEBSOCKETS_PER_ADDRESS], wider than the /64 of bans: one attacker usually has a /56 or /48. */
const val WEBSOCKET_IPV6_PREFIX = 56

/** Open WebSockets of one visitor address (IPv6 per /56, a whole household or VPS). One more gets 503. */
const val MAX_WEBSOCKETS_PER_ADDRESS = 16

/**
 * How long writing one relayed frame to a side may take. A side that takes longer loses the WebSocket, like a stalled
 * HTTP/2 stream, instead of holding the other side's frames in memory. It counts per frame: a visitor who reads
 * steadily but too slowly for one big frame (16 MiB need about 4.5 Mbit/s) loses the WebSocket too.
 */
val WEBSOCKET_WRITE_TIMEOUT = 30.seconds

/** How long sending a close frame to one side may take when Kovexy closes a WebSocket, then it is cut. */
private val CLOSE_FRAME_TIMEOUT = 2.seconds

/** Frames a relayed WebSocket buffers per direction and side before reading pauses (backpressure). */
const val WEBSOCKET_QUEUE_FRAMES = 1

/** Marks the handshake request to a backend, so a refusal can be told apart from other errors. */
val WebSocketHandshakeKey = AttributeKey<Unit>("kovexy.websocket.handshake")

/**
 * The backend answered the WebSocket handshake with [status] instead of `101`. The visitor gets the same status, so
 * an app sees the real reason (for example 403 when not logged in).
 */
class WebSocketRefusedException(val status: HttpStatusCode) : Exception("Backend refused the WebSocket with $status")

/** Headers the WebSocket client creates itself for the handshake with the backend. */
private val HANDSHAKE_HEADERS = setOf(
    "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-accept", "host",
    "content-length", "content-type",
)

/**
 * What a relayed WebSocket was admitted for, so a later revocation can find it.
 *
 * @property clientKey The ban key of the visitor's address ([addressKey]), `null` if unknown.
 */
data class WebSocketTag(val clientKey: String?)

/**
 * The proxied WebSockets that are open, and the streamed HTTP responses that are being sent. After a config change the
 * WebSockets are closed, like Caddy does. Revocations outside the config (an address banned) close the
 * affected WebSockets and cut the affected responses through [closeWhere].
 */
class WebSocketRegistry {
    private class Open(val visitor: WebSocketSession, val backend: WebSocketSession, val job: Job, val tag: WebSocketTag)

    private val open = ConcurrentHashMap.newKeySet<Open>()

    /** Streamed HTTP responses that are being copied, so a ban ends them too. */
    private val streams = ConcurrentHashMap<Job, WebSocketTag>()

    /** Number of open WebSockets. */
    val count: Int get() = open.size

    /** How long writing one frame to a side may take, see [WEBSOCKET_WRITE_TIMEOUT]. */
    @Volatile
    internal var writeTimeout: Duration = WEBSOCKET_WRITE_TIMEOUT
        private set

    /**
     * Closes the TCP connection of a visitor, set by [ProxyServer]. Ending the WebSocket session is not enough: Ktor
     * waits for the visitor's next frame or the last write, and Jetty keeps the connection, the bytes buffered for it
     * and its place until its idle timeout of 60 minutes.
     */
    @Volatile
    internal var closeConnection: (RequestConnectionPoint) -> Unit = {}

    /** Shortens [writeTimeout], for tests. */
    internal fun writeTimeoutForTests(timeout: Duration) {
        writeTimeout = timeout
    }

    private val places = AddressSlots(MAX_WEBSOCKETS, MAX_WEBSOCKETS_PER_ADDRESS)

    /**
     * Takes one of the [MAX_WEBSOCKETS] places, and one of the [MAX_WEBSOCKETS_PER_ADDRESS] places of [key], before the
     * handshake, so parallel handshakes cannot get past the limits. `false` if one is full. Every `true` needs a
     * [release].
     */
    internal fun reserve(key: String?): Boolean = places.reserve(key)

    /** Gives back a place taken with [reserve]. */
    internal fun release(key: String?) = places.release(key)

    internal fun add(visitor: WebSocketSession, backend: WebSocketSession, job: Job, tag: WebSocketTag): Any =
        Open(visitor, backend, job, tag).also { open += it }

    internal fun remove(handle: Any) {
        open.remove(handle)
    }

    /** Runs [copy], the body of a streamed HTTP response, so that [closeWhere] can cancel it. */
    internal suspend fun stream(tag: WebSocketTag, copy: suspend () -> Unit) {
        val job = currentCoroutineContext()[Job]
        if (job != null) streams[job] = tag
        try {
            copy()
        } finally {
            if (job != null) streams.remove(job)
        }
    }

    /** Closes every open WebSocket after [delay] with `1001 Going Away` on both sides. */
    fun closeAll(scope: CoroutineScope, delay: Duration) =
        close(scope, open.toList(), delay, CloseReason(CloseReason.Codes.GOING_AWAY, "Kovexy configuration changed"), "after the config change")

    /**
     * Closes at once, with `1008 Policy Violation`, every open WebSocket [predicate] picks, and cancels the streamed
     * HTTP responses it picks (the visitor sees a cut off body).
     */
    fun closeWhere(scope: CoroutineScope, why: String, predicate: (WebSocketTag) -> Boolean) {
        val cut = streams.filterValues(predicate).keys
        cut.forEach { it.cancel() }
        if (cut.isNotEmpty()) staticLog(KLogger.Level.INFO, TAG) { "Cut ${cut.size} streamed response(s) $why" }
        close(scope, open.filter { predicate(it.tag) }, Duration.ZERO, CloseReason(CloseReason.Codes.VIOLATED_POLICY, why), why)
    }

    /**
     * Closes [sockets] after [delay], each on its own: a visitor that reads nothing cannot hold up the close of its own
     * WebSocket ([CLOSE_FRAME_TIMEOUT] for each close frame) nor of the others.
     */
    private fun close(scope: CoroutineScope, sockets: List<Open>, delay: Duration, reason: CloseReason, why: String) {
        if (sockets.isEmpty()) return
        scope.launch {
            delay(delay)
            sockets.map { ws ->
                launch {
                    withTimeoutOrNull(CLOSE_FRAME_TIMEOUT) { runCatching { ws.visitor.close(reason) } }
                    withTimeoutOrNull(CLOSE_FRAME_TIMEOUT) { runCatching { ws.backend.close(reason) } }
                    ws.job.cancel()
                    ws.visitor.cancel()
                    ws.backend.cancel()
                }
            }.joinAll()
            staticLog(KLogger.Level.INFO, TAG) { "Closed ${sockets.size} WebSocket(s) $why" }
        }
    }
}

/**
 * Bytes relayed in each direction.
 *
 * @property toBackend Payload bytes from the visitor to the backend.
 * @property toVisitor Payload bytes from the backend to the visitor.
 */
class WebSocketTraffic(val toBackend: AtomicLong = AtomicLong(), val toVisitor: AtomicLong = AtomicLong())

/**
 * Proxies a WebSocket. The handshake with the backend happens first, only when it succeeds the visitor's request
 * is upgraded, with the subprotocol the backend chose. Then frames are relayed unchanged in both directions,
 * pings and close frames included, until one side closes.
 *
 * There is no time limit for an active WebSocket. One without any traffic for 60 minutes is closed by Jetty (Ktor
 * sets that idle time for upgraded connections), so forgotten connections clean up after themselves. Apps that keep
 * a WebSocket open longer send their own pings, which pass through.
 *
 * @param url `ws://` or `wss://` URL of the backend.
 * @param headers Request headers for the backend, already cleaned and with `X-Forwarded-*`.
 * @param hostHeader `Host` for the backend.
 * @param tag What the WebSocket was admitted for, for a later revocation.
 * @throws WebSocketRefusedException if the backend answered the handshake with another status than `101`, nothing
 *   was sent to the visitor yet.
 * @throws Exception from connecting, for the caller to report the backend as failed.
 */
suspend fun ApplicationCall.proxyWebSocket(
    client: HttpClient,
    url: String,
    headers: HeaderList,
    hostHeader: String,
    registry: WebSocketRegistry,
    traffic: WebSocketTraffic,
    tag: WebSocketTag,
) {
    val backend = client.webSocketRawSession(HttpMethod.Get) {
        url(url)
        attributes.put(WebSocketHandshakeKey, Unit)
        header("Host", hostHeader)
        headers.entries.filter { it.first.lowercase() !in HANDSHAKE_HEADERS && it.first.lowercase() !in HOP_BY_HOP_HEADERS }
            .forEach { (name, value) -> header(name, value) }
    }
    val protocol = backend.call.response.headers["Sec-WebSocket-Protocol"]
    // If the visitor's upgrade fails, nothing else would close the backend session
    try {
        upgrade(protocol, backend, registry, traffic, tag)
    } catch (e: Throwable) {
        backend.cancel()
        throw e
    }
}

private suspend fun ApplicationCall.upgrade(protocol: String?, backend: WebSocketSession, registry: WebSocketRegistry, traffic: WebSocketTraffic, tag: WebSocketTag) {
    respond(WebSocketUpgrade(this, protocol) {
        val visitor = this
        coroutineScope {
            val relay = coroutineContext[Job]!!
            val handle = registry.add(visitor, backend, relay, tag)
            try {
                val down = async { pump(backend, visitor, traffic.toVisitor, registry.writeTimeout) }
                val up = async { pump(visitor, backend, traffic.toBackend, registry.writeTimeout) }
                // Whichever direction ends first ends the other. After a close frame the other side may answer with its own
                val (closeFrame, other) = kotlinx.coroutines.selects.select {
                    down.onAwait { it to up }
                    up.onAwait { it to down }
                }
                if (closeFrame) withTimeoutOrNull(CLOSE_FRAME_TIMEOUT) { other.join() }
                // A side that stopped reading would block a flush forever
                withTimeoutOrNull(5.seconds) { runCatching { backend.flush() } }
                withTimeoutOrNull(5.seconds) { runCatching { visitor.flush() } }
                down.cancel()
                up.cancel()
                runCatching { backend.outgoing.close() }
            } finally {
                registry.remove(handle)
                // Ending the session does not end the connection. A visitor that only listens would not notice that the
                // backend is gone, one that reads nothing would keep its connection, the frames buffered for it and its
                // place until Jetty's idle timeout of 60 minutes
                registry.closeConnection(request.local)
                runCatching { visitor.outgoing.close() }
                // Ends the backend connection even when its writer is stuck, its buffered frames are freed with it
                backend.cancel()
            }
        }
    })
}

/**
 * Relays frames from [from] to [to] until [from] closes or [to] takes longer than [writeTimeout] for one frame. A close
 * frame is forwarded and ends the relay. The frame goes on as it came, raw sessions read every frame into an array of
 * its own.
 *
 * @return Whether a close frame ended it, `false` if [from] went away without one or the relay failed.
 */
private suspend fun pump(from: WebSocketSession, to: WebSocketSession, counter: AtomicLong, writeTimeout: Duration): Boolean {
    var closeFrame = false
    runCatching {
        for (frame in from.incoming) {
            counter.addAndGet(frame.data.size.toLong())
            // Waits until the frame is written, so a side that does not read stops the relay from reading the
            // other side (backpressure down to TCP) instead of frames piling up in memory. A side that reads
            // nothing at all loses the WebSocket after the timeout.
            withTimeout(writeTimeout) {
                to.outgoing.send(frame)
                to.flush()
            }
            if (frame is Frame.Close) {
                closeFrame = true
                break
            }
        }
    }.onFailure { staticLog(KLogger.Level.DEBUG, TAG) { "WebSocket relay ended: ${it.message}" } }
    return closeFrame
}
