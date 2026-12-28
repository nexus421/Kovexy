package bayern.kickner.kovexy.proxy

import bayern.kickner.kovexy.quietly
import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.config.ADMIN_HOST
import bayern.kickner.kovexy.config.AdminConfig
import bayern.kickner.kovexy.access.addressKey
import bayern.kickner.kovexy.config.Cidr
import bayern.kickner.kovexy.config.LISTENER_HTTP
import bayern.kickner.kovexy.config.LISTENER_HTTPS
import bayern.kickner.kovexy.config.LimitsConfig
import bayern.kickner.kovexy.config.parseIpLiteral
import bayern.kickner.kovexy.randomToken
import bayern.kickner.kovexy.site.neutralPage
import bayern.kickner.kovexy.tls.CertificateBundle
import bayern.kickner.kovexy.tls.DynamicKeyManager
import bayern.kickner.kovexy.tls.FALLBACK_ALIAS
import io.ktor.http.RequestConnectionPoint
import io.ktor.server.application.Application
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.engine.sslConnector
import io.ktor.server.jetty.jakarta.Jetty
import io.ktor.server.jetty.jakarta.JettyApplicationEngine
import io.ktor.server.jetty.jakarta.JettyApplicationEngineBase
import org.eclipse.jetty.http.HttpHeader
import org.eclipse.jetty.http.HttpStatus
import org.eclipse.jetty.http2.HTTP2Connection
import org.eclipse.jetty.http2.HTTP2Stream
import org.eclipse.jetty.http2.api.Stream
import org.eclipse.jetty.http2.frames.HeadersFrame
import org.eclipse.jetty.http2.frames.PushPromiseFrame
import org.eclipse.jetty.http2.frames.ResetFrame
import org.eclipse.jetty.http2.server.AbstractHTTP2ServerConnectionFactory
import org.eclipse.jetty.io.Content
import org.eclipse.jetty.server.HttpConfiguration
import org.eclipse.jetty.server.Handler
import org.eclipse.jetty.server.HttpConnectionFactory
import org.eclipse.jetty.server.Request
import org.eclipse.jetty.server.Response
import org.eclipse.jetty.server.Server
import org.eclipse.jetty.server.ServerConnector
import org.eclipse.jetty.server.SslConnectionFactory
import org.eclipse.jetty.server.handler.ErrorHandler
import org.eclipse.jetty.util.Callback
import org.eclipse.jetty.util.Promise
import org.eclipse.jetty.util.component.LifeCycle
import org.eclipse.jetty.util.ssl.SslContextFactory
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.concurrent.TimeoutException
import java.util.function.Predicate
import javax.net.ssl.SSLContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

private const val TAG = "Server"

/**
 * Ports of the proxy listeners. Always 80 and 443 in a real deployment, tests and `devRun` pass others in code.
 *
 * @property http Plain HTTP port.
 * @property https TLS port.
 */
data class Ports(val http: Int = 80, val https: Int = 443)

/** Room for the headers Kovexy adds to a request or an answer, on top of the limit for what it takes. */
const val OWN_HEADER_BYTES = 8 * 1024

/**
 * Streams a visitor may open at once on one HTTP/2 connection, instead of Jetty's 128. Browsers use far fewer. Each
 * stream can hold a response the visitor does not read, see [MAX_FORWARDS_PER_ADDRESS].
 */
const val MAX_HTTP2_STREAMS = 32

/**
 * Time an HTTP/2 response may wait for a visitor who does not take its data (flow control window closed) before
 * Jetty cuts the stream. A stream that is only quiet, a backend thinking or a silent event stream, is not cut by this,
 * only after `limits.clientIdleTimeout` as before.
 */
val STALLED_STREAM_TIMEOUT: Duration = 30.seconds

/**
 * The Jetty server behind Ktor, with three kinds of connectors:
 *
 * - plain HTTP on [Ports.http] and TLS on [Ports.https], both on every interface,
 * - the admin UI on [ADMIN_HOST] and `admin.port`, plain HTTP, added after the start and moved while running when the
 *   config changes (Jetty's public `addConnector`/`removeConnector`, tested in the PoC).
 *
 * TLS uses the [DynamicKeyManager] through an own `SSLContext` set on Jetty's `SslContextFactory` via Ktor's hook
 * `configureServer` (variant `jetty-km`). Jetty's SNI host check is off like Caddy's `strict_sni_host`, unknown names
 * get the fallback certificate and the fallback.
 *
 * @param ports Proxy ports.
 * @param keyManager Certificates.
 * @param fallback The fallback certificate, Ktor's API needs a key store with one entry.
 * @param limits Initial limits.
 * @param module The Ktor module for every request.
 */
class ProxyServer(
    private val ports: Ports,
    private val keyManager: DynamicKeyManager,
    private val fallback: CertificateBundle,
    limits: LimitsConfig,
    private val module: Application.() -> Unit,
) {
    private lateinit var jetty: Server

    /** Closes HTTP/1.1 connections whose next request header does not come in time (Slowloris). */
    val headerDeadline = HeaderDeadline()
    private val engine: EmbeddedServer<JettyApplicationEngine, JettyApplicationEngineBase.Configuration>

    @Volatile
    private var admin: Pair<AdminConfig, ServerConnector>? = null

    /** `limits.clientIdleTimeout` in milliseconds, how long a quiet HTTP/2 stream may stay, see [WaitWithoutIdleTimeout]. */
    @Volatile
    private var quietLimit: Long = limits.clientIdleTimeout.inWholeMilliseconds

    /** Port the admin UI listens on, `-1` before it opened. */
    @Volatile
    var adminPort: Int = -1
        private set

    init {
        val password = randomToken(18).toCharArray()
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry(FALLBACK_ALIAS, fallback.key, password, fallback.chain)
        }
        val sslContext = SSLContext.getInstance("TLS").apply { init(arrayOf(keyManager), null, null) }
        engine = embeddedServer(Jetty, configure = {
            connector { port = ports.http }
            // Ktor's Netty engine overwrites the password array, Jetty does not, but copies cost nothing
            sslConnector(keyStore, FALLBACK_ALIAS, { password.copyOf() }, { password.copyOf() }) { port = ports.https }
            // Ktor would drop a stalled upload after this time without an answer, and Jetty then sends an empty 200. The
            // connectors get their timeout below, a stalled upload ends in WaitWithoutIdleTimeout
            idleTimeout = Duration.INFINITE
            httpConfiguration = {
                requestHeaderSize = limits.maxRequestHeaderBytes
                // Jetty's 16 KiB would answer 500 for headers the client towards the backend still takes
                maxResponseHeaderSize = BackendClients.MAX_BACKEND_RESPONSE_HEADER_BYTES + OWN_HEADER_BYTES
            }
            secureRequestCustomizer = { isSniHostCheck = false }
            configureServer = {
                jetty = this
                // Set before the start, like every other bean
                errorHandler = NeutralErrorHandler()
                // Ktor sets its handler right before Jetty starts, it is wrapped while Jetty is starting, before any
                // request (no bean is added to a running server)
                addEventListener(object : LifeCycle.Listener {
                    override fun lifeCycleStarting(event: LifeCycle) {
                        handler?.let {
                            // A request header must arrive in time (Slowloris)
                            if (it !is WaitWithoutIdleTimeout) handler = WaitWithoutIdleTimeout(headerDeadline.wrap(CutAnswers(it))) { quietLimit }
                        }
                    }
                })
                connectors.filterIsInstance<ServerConnector>().forEach { connector ->
                    // Every interface, IPv4 and IPv6, instead of Ktor's 0.0.0.0
                    connector.host = null
                    connector.idleTimeout = limits.clientIdleTimeout.inWholeMilliseconds
                    connector.connectionFactories.filterIsInstance<SslConnectionFactory>().forEach {
                        (it.sslContextFactory as SslContextFactory.Server).also { factory ->
                            factory.sslContext = sslContext
                            // Only AEAD suites (GCM, ChaCha20): TLS 1.2 also offered CBC, which scanners flag as
                            // obsolete (LUCKY13). No current client needs it. Added to
                            // Jetty's own exclusions, not replacing them
                            factory.addExcludeCipherSuites(".*_CBC_.*")
                        }
                    }
                    connector.connectionFactories.filterIsInstance<AbstractHTTP2ServerConnectionFactory>().forEach {
                        // Without extended CONNECT browsers open WebSockets over HTTP/1.1, which the proxy relays
                        it.isConnectProtocolEnabled = false
                        // A visitor who opens streams and never reads them holds memory and backend connections
                        it.maxConcurrentStreams = MAX_HTTP2_STREAMS
                        it.streamIdleTimeout = STALLED_STREAM_TIMEOUT.inWholeMilliseconds
                    }
                }
                // The gate exists from the start and only its values change later. Jetty's ConnectionLimit is not used:
                // it counts every connection object of an endpoint, and with TLS and ALPN those counts cancel out, so a
                // TLS connection counted as zero (measured on 18.11.2026)
                val proxyConnectors = connectors.filterIsInstance<ServerConnector>()
                gate = ConnectionGate(proxyConnectors).also { g ->
                    g.maxConnections = limits.maxConnections
                    g.acceptsPerSecond = limits.maxAcceptsPerSecond
                    g.maxPerAddress = limits.maxConnectionsPerAddress
                    proxyConnectors.forEach { it.addBean(g) }
                }
                // Before the start, every new connection on the proxy ports gets the header deadline
                proxyConnectors.forEach { it.addEventListener(headerDeadline) }
            }
        }, module = module)
    }

    /**
     * Starts the proxy connectors and the admin connector. Throws if a proxy port cannot be bound. An admin address
     * that cannot be bound does not stop the proxy (decided on 29.11.2026): the error is returned, the caller tries
     * again with [updateAdmin]. Later moves of the admin address that fail keep the old one.
     *
     * @return `null` when the admin UI is open, else why it is not.
     */
    fun start(adminConfig: AdminConfig, limits: LimitsConfig): String? {
        engine.start(wait = false)
        updateLimits(limits)
        runCatching { openProbe() }.onFailure { staticLog(KLogger.Level.ERROR, TAG) { "Cannot open the probe port on loopback: ${it.message}" } }
        return runCatching { openAdmin(adminConfig) }.exceptionOrNull()?.let {
            "Cannot open the admin UI on $ADMIN_HOST:${adminConfig.port}: ${it.message}"
        }
    }

    @Volatile
    private var probe: ServerConnector? = null

    /**
     * Port of the probe connector on `127.0.0.1`, picked by the operating system, `-1` if it did not open. It answers
     * every request with `ok` and nothing else, the systemd watchdog asks it whether Kovexy still answers. It has no
     * [ConnectionGate], so a flood on the proxy ports does not look like a hang.
     */
    val probePort: Int get() = probe?.localPort ?: -1

    private fun openProbe() {
        val connector = ServerConnector(jetty, HttpConnectionFactory(HttpConfiguration().apply {
            sendServerVersion = false
            sendDateHeader = false
        })).apply {
            host = "127.0.0.1"
            port = 0
        }
        jetty.addConnector(connector)
        try {
            connector.start()
        } catch (e: Exception) {
            jetty.removeConnector(connector)
            throw e
        }
        probe = connector
    }

    /** Whether the admin UI listens. */
    val adminOpen: Boolean get() = admin != null

    private lateinit var gate: ConnectionGate

    private fun proxyConnectors(): List<ServerConnector> = jetty.connectors.filterIsInstance<ServerConnector>().filter { it != admin?.second && it != probe }

    /** Closes the TCP connection of [point] on a proxy port, see [WebSocketRegistry.closeConnection]. */
    fun closeConnection(point: RequestConnectionPoint) {
        val remote = parseIpLiteral(point.remoteAddress) ?: return
        proxyConnectors().filter { it.localPort == point.localPort }.flatMap { it.connectedEndPoints }
            .firstOrNull { (it.remoteSocketAddress as? InetSocketAddress)?.let { a -> a.port == point.remotePort && a.address.address.contentEquals(remote) } == true }
            ?.close()
    }

    /** Stops everything. */
    fun stop() {
        engine.stop(1000, 5000)
        headerDeadline.close()
    }

    /** The listener name for a local port, `null` for the admin port. */
    fun listenerFor(port: Int): String? = when (port) {
        ports.http -> LISTENER_HTTP
        ports.https -> LISTENER_HTTPS
        else -> null
    }

    /** Port of the TLS listener. */
    val httpsPort: Int get() = ports.https

    /** Every port Kovexy itself listens on: both listeners, the admin UI and the watchdog probe, those that are open. */
    val ownPorts: Set<Int> get() = setOf(ports.http, ports.https, adminPort, probePort).filter { it >= 0 }.toSet()

    /**
     * Moves the admin connector when the port changed, or opens it when it is not open yet. The new one opens
     * before the old one closes, so a failed bind leaves the admin UI where it was. Only a failed move is logged here,
     * a failed first opening is reported by the caller.
     *
     * @return `null` on success, else the error.
     */
    @Synchronized
    fun updateAdmin(config: AdminConfig): String? {
        val current = admin
        if (current != null && current.first.port == config.port) {
            admin = config to current.second
            return null
        }
        return runCatching {
            openAdmin(config)
            current?.second?.let { old ->
                old.stop()
                jetty.removeConnector(old)
            }
        }.exceptionOrNull()?.let {
            val message = "Cannot open the admin UI on $ADMIN_HOST:${config.port}: ${it.message}"
            if (current != null) staticLog(KLogger.Level.ERROR, TAG) { "$message. It stays on port ${current.first.port}" }
            message
        }
    }

    private fun openAdmin(config: AdminConfig) {
        val connector = ServerConnector(jetty, HttpConnectionFactory(HttpConfiguration().apply {
            sendServerVersion = false
            sendDateHeader = false
        })).apply {
            host = ADMIN_HOST
            port = config.port
        }
        jetty.addConnector(connector)
        try {
            connector.start()
        } catch (e: Exception) {
            jetty.removeConnector(connector)
            throw e
        }
        admin = config to connector
        adminPort = connector.localPort
        staticLog(KLogger.Level.INFO, TAG) { "Admin UI on http://$ADMIN_HOST:${connector.localPort}" }
    }

    /** Applies new limits to the proxy connectors, for new connections and requests. */
    fun updateLimits(limits: LimitsConfig) {
        val connectors = proxyConnectors()
        quietLimit = limits.clientIdleTimeout.inWholeMilliseconds
        connectors.forEach { connector ->
            connector.idleTimeout = limits.clientIdleTimeout.inWholeMilliseconds
            connector.getConnectionFactory(HttpConnectionFactory::class.java)?.httpConfiguration?.requestHeaderSize = limits.maxRequestHeaderBytes
        }
        gate.maxConnections = limits.maxConnections
        gate.acceptsPerSecond = limits.maxAcceptsPerSecond
        gate.maxPerAddress = limits.maxConnectionsPerAddress
    }

    /** Addresses the per address limit does not apply to, from `trustedProxies`. */
    fun updateTrustedProxies(trusted: List<Cidr>) {
        gate.trusted = trusted
    }

    /** Sets the time after which a stalled HTTP/2 stream is cut ([STALLED_STREAM_TIMEOUT]), for new connections, for tests. */
    internal fun stalledStreamTimeoutForTests(timeout: Duration) {
        proxyConnectors().forEach { connector ->
            connector.connectionFactories.filterIsInstance<AbstractHTTP2ServerConnectionFactory>().forEach { it.streamIdleTimeout = timeout.inWholeMilliseconds }
        }
    }

    /** Turns the loopback exemption of the per address limit off, for tests. */
    internal fun limitLoopbackForTests() {
        gate.exemptLoopback = false
    }

    /** The active connection limit, `null` if unlimited, for tests. */
    internal val activeConnectionLimit: Int? get() = gate.maxConnections.takeIf { it > 0 }
}

/**
 * Limits connections on the proxy connectors, both values can change while running:
 *
 * - [maxConnections]: open connections in total (Jetty `connectedEndPoints`, one per TCP connection, TLS included).
 *   A new connection above the limit is closed at once, like Jetty's `ConnectionLimit` does.
 * - [acceptsPerSecond]: new connections per second, like Jetty's `AcceptRateLimit`. Above the rate the connectors stop
 *   accepting until the next second starts, waiting connections stay in the backlog of the operating system.
 * - [maxPerAddress]: open connections of one address (IPv6 per /56). Counted when a connection arrives by going
 *   through the open ones, a few thousand at most. Loopback and [trusted] proxies are not limited.
 *
 * `0` turns a limit off.
 *
 * @param connectors The proxy connectors.
 */
class ConnectionGate(private val connectors: List<org.eclipse.jetty.server.AbstractConnector>) : org.eclipse.jetty.io.SelectorManager.AcceptListener {
    /** Open connections in total, `0` is unlimited. */
    @Volatile
    var maxConnections: Int = 0

    /** Open connections of one address, `0` is unlimited. */
    @Volatile
    var maxPerAddress: Int = 0

    /** Peers the per address limit does not apply to. */
    @Volatile
    var trusted: List<Cidr> = emptyList()

    /** Whether loopback peers are exempt from the per address limit, only tests turn it off. */
    @Volatile
    internal var exemptLoopback = true

    /** New connections per second, `0` is off. */
    @Volatile
    var acceptsPerSecond: Int = 0
        set(value) {
            field = value
            if (value <= 0) resume()
        }

    private var second = 0L
    private var count = 0
    private var paused = false
    private val timer = java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "connection-gate").apply { isDaemon = true } }

    override fun onAccepting(channel: java.nio.channels.SelectableChannel) {
        val max = maxConnections
        if (max > 0 && connectors.sumOf { it.connectedEndPoints.size } >= max) {
            quietly { channel.close() }
            return
        }
        val perAddress = maxPerAddress
        if (perAddress > 0) {
            val peer = ((channel as? java.nio.channels.SocketChannel)?.remoteAddress as? java.net.InetSocketAddress)?.address
            if (peer != null && (exemptLoopback.not() || peer.isLoopbackAddress.not()) && trusted.none { it.contains(peer) }) {
                val key = connectionKey(peer)
                val open = connectors.sumOf { connector ->
                    connector.connectedEndPoints.count { endPoint -> (endPoint.remoteSocketAddress as? java.net.InetSocketAddress)?.address?.let(::connectionKey) == key }
                }
                if (open >= perAddress) {
                    quietly { channel.close() }
                    return
                }
            }
        }
        val rate = acceptsPerSecond
        if (rate <= 0) return
        synchronized(this) {
            val now = System.currentTimeMillis()
            if (now / 1000 != second) {
                second = now / 1000
                count = 0
            }
            count++
            if (count >= rate && paused.not()) {
                paused = true
                connectors.forEach { it.isAccepting = false }
                timer.schedule({ resume() }, 1000 - now % 1000, java.util.concurrent.TimeUnit.MILLISECONDS)
            }
        }
    }

    private fun resume() = synchronized(this) {
        if (paused) {
            paused = false
            connectors.forEach { it.isAccepting = true }
        }
    }
}

/**
 * The key [ConnectionGate] counts connections per: the address, IPv6 per /56 like WebSockets and forwards. A /56 is
 * what one customer or server usually gets, per /64 its 256 networks were 256 addresses and 40 of them filled
 * `maxConnections`.
 */
internal fun connectionKey(address: java.net.InetAddress): String = addressKey(address, WEBSOCKET_IPV6_PREFIX)

/**
 * Answers the errors Jetty handles itself, before Ktor sees the request (a broken request target like `/%`, a bad
 * header), with Kovexy's neutral page. Jetty's own page names the server and repeats the request.
 */
internal class NeutralErrorHandler : ErrorHandler() {
    override fun generateResponse(request: Request, response: Response, code: Int, message: String?, cause: Throwable?, callback: Callback) {
        response.headers.put(HttpHeader.CONTENT_TYPE, NEUTRAL_CONTENT_TYPE)
        response.write(true, ByteBuffer.wrap(page(code)), callback)
    }

    private fun page(code: Int): ByteArray =
        neutralPage(code, HttpStatus.getMessage(code), "This request cannot be answered.").toByteArray(Charsets.UTF_8)

    private companion object {
        const val NEUTRAL_CONTENT_TYPE = "text/html;charset=utf-8"
    }
}

/**
 * Keeps Jetty's idle timeout (`limits.clientIdleTimeout`) from ending a request while Kovexy waits for the answer to
 * start, for example for a backend that computes for minutes. Only `limits.backendResponseTimeout` limits that wait
 * (decided on 29.11.2026).
 *
 * Jetty asks the idle timeout listeners only when nothing is read from or written to the visitor. Ktor registers one
 * that fails the request with 500. It is asked only once the response has started (a body that stalls is cut as
 * before), until then the timeout is ignored and Jetty waits another idle period. A connection without a request, a
 * visitor that stops sending its headers and one that stops reading are still cut by Jetty as before. A visitor that
 * stops sending its body gets 408 after [quietLimit], see [OnlyAfterCommit.read].
 *
 * HTTP/2 streams time out after [STALLED_STREAM_TIMEOUT] already, so a write the visitor does not take is cut early
 * (Jetty fails a pending write without asking the listeners). A stream that is only quiet reaches the listeners after
 * every such period. It is passed on only once nothing was written to or read from it for
 * [quietLimit] milliseconds, as long as on HTTP/1.1 (at most one period later). The quiet time counts from the last
 * activity, so a heartbeat rarer than the period keeps the stream open. A write that begins in the moment the period
 * ends is not cut either, see [StallListener].
 */
internal class WaitWithoutIdleTimeout(handler: Handler, private val quietLimit: () -> Long) : Handler.Wrapper(handler) {
    override fun handle(request: Request, response: Response, callback: Callback): Boolean {
        val activity = Activity()
        http2Stream(request)?.let { it.listener = StallListener(it.listener, activity) }
        val tracked = TrackedResponse(request, response, activity)
        return super.handle(OnlyAfterCommit(request, tracked, quietLimit, activity), tracked, callback)
    }

    private fun http2Stream(request: Request): HTTP2Stream? =
        (request.connectionMetaData.connection as? HTTP2Connection)?.session?.getStream(request.id.toInt())

    /** The last read or write of one request. */
    internal class Activity {
        private var last: Long = now()

        @Synchronized
        fun touch() {
            last = now()
        }

        /** Whether nothing was read or written for [period] milliseconds. */
        @Synchronized
        fun quietFor(period: Long): Boolean = now() - last >= period

        /** Runs [block] if [quietFor] [period]. A read or write that begins meanwhile waits until [block] is done. */
        @Synchronized
        fun ifQuietFor(period: Long, block: () -> Unit): Boolean = quietFor(period).also { if (it) block() }

        private fun now(): Long = System.nanoTime() / 1_000_000
    }

    /**
     * Lets the idle timeout of an HTTP/2 stream through only if nothing was read or written for that long. Jetty fails
     * any pending write when the timeout fires, also one that began a moment before: a heartbeat every 30 seconds met the
     * timer again and again and lost the stream. A write the visitor does not take began at least one period ago and is
     * still cut. Everything else goes to [jetty] unchanged.
     */
    internal class StallListener(private val jetty: Stream.Listener, private val activity: Activity) : Stream.Listener {
        override fun onIdleTimeout(stream: Stream, x: TimeoutException, promise: Promise<Boolean>) {
            // false: not timed out, Jetty waits another period
            if (activity.ifQuietFor(stream.idleTimeout) { jetty.onIdleTimeout(stream, x, promise) }.not()) promise.succeeded(false)
        }

        // Kotlin's `by` leaves out Java's default methods, and these are all default methods
        override fun onNewStream(stream: Stream) = jetty.onNewStream(stream)
        override fun onHeaders(stream: Stream, frame: HeadersFrame) = jetty.onHeaders(stream, frame)
        override fun onHeaders(stream: Stream, frame: HeadersFrame, callback: Callback) = jetty.onHeaders(stream, frame, callback)
        override fun onPush(stream: Stream, frame: PushPromiseFrame): Stream.Listener? = jetty.onPush(stream, frame)
        override fun onDataAvailable(stream: Stream) = jetty.onDataAvailable(stream)
        override fun onDataAvailable(stream: Stream, immediate: Boolean) = jetty.onDataAvailable(stream, immediate)
        override fun onReset(stream: Stream, frame: ResetFrame, callback: Callback) = jetty.onReset(stream, frame, callback)
        override fun onFailure(stream: Stream, error: Int, reason: String?, failure: Throwable?, callback: Callback) =
            jetty.onFailure(stream, error, reason, failure, callback)
        override fun onClosed(stream: Stream) = jetty.onClosed(stream)
    }

    /** Notes every write as activity. */
    private class TrackedResponse(request: Request, response: Response, private val activity: Activity) : Response.Wrapper(request, response) {
        override fun write(last: Boolean, byteBuffer: java.nio.ByteBuffer?, callback: Callback) {
            activity.touch()
            super.write(last, byteBuffer, callback)
        }
    }

    /** Passes idle timeout listeners on with the condition that the [response] has started, and notes every read. */
    private class OnlyAfterCommit(
        request: Request,
        private val response: Response,
        private val quietLimit: () -> Long,
        private val activity: Activity,
    ) : Request.Wrapper(request) {
        private val http2 = request.connectionMetaData.httpVersion == org.eclipse.jetty.http.HttpVersion.HTTP_2

        /**
         * Ends a body that stalled for [quietLimit] with a timeout. Jetty reports the end of every idle period as a failure
         * that may be skipped, and Ktor skips it: without this the upload would stall for ever.
         */
        override fun read(): Content.Chunk? {
            val chunk = super.read()
            if (Content.Chunk.isFailure(chunk, false).not() || chunk?.failure !is TimeoutException) {
                if (chunk != null) activity.touch()
                return chunk
            }
            // Jetty's period began a moment before the last read, the second makes up for that
            return if (activity.quietFor(quietLimit() - 1000)) Content.Chunk.from(chunk.failure) else null
        }

        override fun addIdleTimeoutListener(onIdleTimeout: Predicate<TimeoutException>) {
            super.addIdleTimeoutListener { timeout -> response.isCommitted && quietLongEnough() && onIdleTimeout.test(timeout) }
        }

        /** Always on HTTP/1.1, whose idle period is the limit itself. On HTTP/2 once quiet for [quietLimit]. */
        private fun quietLongEnough(): Boolean = http2.not() || activity.quietFor(quietLimit())
    }
}
