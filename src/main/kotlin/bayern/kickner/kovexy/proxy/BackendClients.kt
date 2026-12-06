package bayern.kickner.kovexy.proxy

import bayern.kickner.kovexy.config.LimitsConfig
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.HttpResponseValidator
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.websocket.ChannelOverflow
import io.ktor.http.HttpStatusCode
import org.eclipse.jetty.client.ContinueProtocolHandler
import org.eclipse.jetty.client.EarlyHintsProtocolHandler
import org.eclipse.jetty.client.ProcessingProtocolHandler
import org.eclipse.jetty.client.transport.HttpClientTransportOverHTTP
import org.eclipse.jetty.http.HttpCookieStore
import org.eclipse.jetty.io.ArrayByteBufferPool
import org.eclipse.jetty.io.ClientConnector
import org.eclipse.jetty.util.ssl.SslContextFactory
import org.eclipse.jetty.util.thread.QueuedThreadPool
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import bayern.kickner.kovexy.config.parseIpLiteral
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.time.Duration.Companion.hours

/** Accepts every server certificate, only for backend servers with `skipCertVerify`. */
private object TrustAll : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

/** The JVM's default trust manager (the system CAs), the same one Ktor would pick. */
private val systemTrust: X509TrustManager by lazy {
    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
        .trustManagers.filterIsInstance<X509TrustManager>().first()
}

/**
 * Checks the chain against the system CAs and the server certificate against [host], the configured address of the
 * backend. Ktor's CIO client checks the name only loosely: a certificate without names of the matching kind passes,
 * and for an IP address it compares a reverse DNS name (audit run-2). Jetty's client gets no name check of its own
 * (`endpointIdentificationAlgorithm` is off), so this one decides for both. Here an IP address needs the same IP in the
 * certificate's subject alternative names, a name needs a matching DNS name. The common name is not used, like in
 * browsers.
 */
internal class HostCheckingTrustManager(private val host: String, private val trust: X509TrustManager = systemTrust) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = trust.checkClientTrusted(chain, authType)
    override fun getAcceptedIssuers(): Array<X509Certificate> = trust.acceptedIssuers

    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
        trust.checkServerTrusted(chain, authType)
        val certificate = chain.firstOrNull() ?: throw CertificateException("No server certificate")
        if (certificateMatchesHost(certificate, host).not()) throw CertificateException("Certificate does not belong to $host")
    }
}

/** Whether [certificate] names [host] in its subject alternative names: IP for an IP literal, DNS (with `*.`) otherwise. */
internal fun certificateMatchesHost(certificate: X509Certificate, host: String): Boolean {
    val names = runCatching { certificate.subjectAlternativeNames }.getOrNull().orEmpty()
    val ip = parseIpLiteral(host.removePrefix("[").removeSuffix("]"))
    if (ip != null) return names.any { it.size >= 2 && it[0] == 7 && (it[1] as? String)?.let(::parseIpLiteral)?.contentEquals(ip) == true }
    val name = host.lowercase().trimEnd('.')
    return names.any { it.size >= 2 && it[0] == 2 && (it[1] as? String)?.let { pattern -> dnsNameMatches(pattern.lowercase().trimEnd('.'), name) } == true }
}

/** RFC 6125 matching: exact, or `*.` as the whole leftmost label standing for exactly one label. */
private fun dnsNameMatches(pattern: String, name: String): Boolean {
    if (pattern.startsWith("*.").not()) return pattern == name
    val rest = pattern.removePrefix("*.")
    val first = name.substringBefore('.', "")
    return first.isNotEmpty() && '*' !in rest && name == "$first.$rest"
}

/** Jetty's HTTP client, named apart from Ktor's [HttpClient]. */
typealias JettyHttpClient = org.eclipse.jetty.client.HttpClient

/**
 * Clients for backend servers.
 *
 * - Plain HTTP requests go through Jetty's [JettyHttpClient] ([httpFor]). It keeps idle connections to a backend open
 *   for [LimitsConfig.backendKeepAlive] and uses them again, so a backend does not see one new connection per request.
 * - WebSockets and active health checks go through the Ktor client with the CIO engine ([forServer]). A WebSocket is
 *   one long connection anyway, a health check runs once a while, CIO opening a new connection each time costs nothing
 *   there. CIO has no pool without HTTP pipelining, which is why it no longer forwards plain HTTP (decided on
 *   04.12.2026).
 *
 * Servers with `skipCertVerify` share one client of each kind that accepts any certificate. Every other HTTPS server
 * host gets its own clients whose trust manager also checks the certificate against that host
 * ([HostCheckingTrustManager]). Plain HTTP servers use the clients of their host too, they simply never do TLS. No
 * client follows redirects, retries, decodes, keeps cookies, answers authentication challenges or adds content: what
 * the backend sends goes to the visitor as it is, like Jetty's own `ProxyHandler` configures its client.
 * All Jetty clients share one thread pool, one scheduler and one buffer pool, so many backend hosts do not start a
 * pool each.
 *
 * @property insecure Ktor client that accepts any certificate.
 * @property limits The limits the clients were built for.
 */
class BackendClients private constructor(val insecure: HttpClient, val limits: LimitsConfig) {
    private val strict = ConcurrentHashMap<String, HttpClient>()
    private val threads = QueuedThreadPool().apply {
        name = "backend-client"
        isDaemon = true
        start()
    }
    private val scheduler = ScheduledExecutorScheduler("backend-client-scheduler", true).apply { start() }
    private val buffers = ArrayByteBufferPool()
    private val httpInsecure = lazy { buildHttp(null) }
    private val httpStrict = ConcurrentHashMap<String, JettyHttpClient>()

    @Volatile
    private var closed = false

    /** The Ktor client for a WebSocket or health check to a server on [host] (its configured address, name or IP). */
    fun forServer(skipCertVerify: Boolean, host: String): HttpClient {
        if (skipCertVerify) return insecure
        val key = host.lowercase()
        return strict.computeIfAbsent(key) { build(limits, key) }.also { if (closed) it.close() }
    }

    /** The Jetty client that forwards plain HTTP to a server on [host], see [forServer]. */
    fun httpFor(skipCertVerify: Boolean, host: String): JettyHttpClient {
        if (skipCertVerify) return httpInsecure.value
        val key = host.lowercase()
        return httpStrict.computeIfAbsent(key) { buildHttp(key) }.also { if (closed) stopQuietly(it) }
    }

    /** Closes and forgets the per host clients of hosts not in [hosts]. */
    fun retainHosts(hosts: Set<String>) {
        val keep = hosts.map { it.lowercase() }.toSet()
        strict.keys.filter { it !in keep }.forEach { host -> strict.remove(host)?.close() }
        httpStrict.keys.filter { it !in keep }.forEach { host -> httpStrict.remove(host)?.let(::stopQuietly) }
    }

    /** Closes every client and the threads they share. */
    fun close() {
        closed = true
        insecure.close()
        strict.values.forEach { it.close() }
        if (httpInsecure.isInitialized()) stopQuietly(httpInsecure.value)
        httpStrict.values.forEach(::stopQuietly)
        runCatching { scheduler.stop() }
        runCatching { threads.stop() }
    }

    private fun stopQuietly(client: JettyHttpClient) {
        runCatching { client.stop() }
    }

    /** A started Jetty client, [host] `null` builds the one that accepts every certificate. */
    private fun buildHttp(host: String?): JettyHttpClient {
        val trust: X509TrustManager = if (host == null) TrustAll else HostCheckingTrustManager(host)
        val ssl = SslContextFactory.Client().apply {
            sslContext = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
            // The trust managers check the name, see HostCheckingTrustManager. SNI is the host of the URL, the
            // configured address, Jetty leaves it out for an IP address.
            endpointIdentificationAlgorithm = null
        }
        val connector = ClientConnector().apply {
            sslContextFactory = ssl
            executor = threads
            scheduler = this@BackendClients.scheduler
            byteBufferPool = buffers
            connectTimeout = Duration.ofMillis(limits.backendConnectTimeout.inWholeMilliseconds)
            idleTimeout = Duration.ofMillis(limits.backendKeepAlive.inWholeMilliseconds)
        }
        return JettyHttpClient(HttpClientTransportOverHTTP(connector)).apply {
            executor = threads
            scheduler = this@BackendClients.scheduler
            byteBufferPool = buffers
            isFollowRedirects = false
            // No User-Agent of its own: the backend gets the visitor's request
            userAgentField = null
            // The pool limit is the visitors' connection limit (limits.maxConnections), not this one, see POOL_CONNECTIONS
            maxConnectionsPerDestination = POOL_CONNECTIONS
            maxRequestsQueuedPerDestination = POOL_CONNECTIONS
            idleTimeout = limits.backendKeepAlive.inWholeMilliseconds
            connectTimeout = limits.backendConnectTimeout.inWholeMilliseconds
            // Unlimited by default: a backend sending endless header lines filled the heap (review of 03.12.2026)
            maxResponseHeadersSize = MAX_BACKEND_RESPONSE_HEADER_BYTES
            // Jetty keeps cookies by default and sent one visitor's Set-Cookie along with every later request to the
            // backend, also other visitors' (review of 06.12.2026, R38-1). Same as Jetty's own ProxyHandler
            httpCookieStore = HttpCookieStore.Empty()
            start()
            // Jetty's ProxyHandler again: only the interim answers are handled by the client, everything else reaches
            // the visitor as it is. The default authentication handlers buffered every 401 and 407 and failed above
            // 16 KiB (review of 06.12.2026, R38-2). Jetty adds its defaults on start, so this comes after it
            // No decoding either: start() fills an empty decoder list, cleared before it Jetty sent Accept-Encoding: gzip
            // with every request and unpacked gzip answers for the visitor (review of 06.12.2026, R39-1)
            contentDecoderFactories.clear()
            protocolHandlers.clear()
            protocolHandlers.put(ContinueProtocolHandler())
            protocolHandlers.put(ProcessingProtocolHandler())
            protocolHandlers.put(EarlyHintsProtocolHandler())
        }
    }

    companion object {
        /** The clients for [limits], the per host ones are created on first use. */
        fun create(limits: LimitsConfig): BackendClients = BackendClients(build(limits, null), limits)

        /**
         * Connections a client may open, in total and per backend address. Ktor's defaults (1000 and 100) let one
         * visitor with 100 slow requests make other domains wait for the pool, and a wait for the pool ended as connect
         * timeout and marked the backend down (audit run-2). The proxy ports already limit connections
         * (`limits.maxConnections`).
         */
        private const val POOL_CONNECTIONS = 100_000

        /** Most bytes of response headers from a backend, more gets 502. nginx allows 4 to 8 KiB by default. */
        const val MAX_BACKEND_RESPONSE_HEADER_BYTES = 64 * 1024

        /** [host] `null` builds the Ktor client that accepts every certificate. */
        private fun build(limits: LimitsConfig, host: String?): HttpClient = HttpClient(CIO) {
            followRedirects = false
            expectSuccess = false
            // Default transformers would turn bodies into strings or byte arrays, the proxy only streams them
            useDefaultTransformers = false
            install(WebSockets) {
                maxFrameSize = MAX_WEBSOCKET_FRAME_BYTES
                channels {
                    incoming = bounded(WEBSOCKET_QUEUE_FRAMES, ChannelOverflow.SUSPEND)
                    outgoing = bounded(WEBSOCKET_QUEUE_FRAMES, ChannelOverflow.SUSPEND)
                }
            }
            // A refused WebSocket handshake carries its status to the visitor, see WebSocketRefusedException
            HttpResponseValidator {
                validateResponse { response ->
                    if (response.call.request.attributes.contains(WebSocketHandshakeKey) && response.status != HttpStatusCode.SwitchingProtocols) {
                        throw WebSocketRefusedException(response.status)
                    }
                }
            }
            engine {
                // No total time limit: waiting for the response headers and the body are unlimited, like Caddy
                requestTimeout = 0
                maxConnectionsCount = POOL_CONNECTIONS
                endpoint.apply {
                    maxConnectionsPerRoute = POOL_CONNECTIONS
                    connectTimeout = limits.backendConnectTimeout.inWholeMilliseconds
                    connectAttempts = 1
                }
                https {
                    if (host == null) {
                        trustManager = TrustAll
                    } else {
                        trustManager = HostCheckingTrustManager(host)
                        // A name goes into SNI as configured. For an IP address Ktor keeps its own behavior, an IP is
                        // no valid SNI value
                        if (parseIpLiteral(host.removePrefix("[").removeSuffix("]")) == null) serverName = host
                    }
                }
            }
        }
    }
}

/**
 * Holds the current [BackendClients] and replaces them when the limits change. Replaced clients are closed after an
 * hour, so running transfers can finish.
 */
class BackendClientHolder(limits: LimitsConfig, private val scope: CoroutineScope) {
    @Volatile
    var current: BackendClients = BackendClients.create(limits)
        private set

    /** Rebuilds the clients if [limits] changed. */
    fun update(limits: LimitsConfig) {
        val old = current
        if (old.limits.backendConnectTimeout == limits.backendConnectTimeout && old.limits.backendKeepAlive == limits.backendKeepAlive) return
        current = BackendClients.create(limits)
        scope.launch {
            delay(1.hours)
            old.close()
        }
    }

    /** Closes the current clients. */
    fun close() = current.close()
}
