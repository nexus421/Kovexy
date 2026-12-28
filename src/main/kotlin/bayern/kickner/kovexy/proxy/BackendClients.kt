package bayern.kickner.kovexy.proxy

import bayern.kickner.kovexy.quietly
import bayern.kickner.kovexy.config.LimitsConfig
import org.eclipse.jetty.client.ContinueProtocolHandler
import org.eclipse.jetty.client.EarlyHintsProtocolHandler
import org.eclipse.jetty.client.ProcessingProtocolHandler
import org.eclipse.jetty.client.UpgradeProtocolHandler
import org.eclipse.jetty.client.transport.HttpClientTransportOverHTTP
import org.eclipse.jetty.http.HttpCookieStore
import org.eclipse.jetty.io.ArrayByteBufferPool
import org.eclipse.jetty.io.ClientConnector
import org.eclipse.jetty.util.ssl.SslContextFactory
import org.eclipse.jetty.util.thread.QueuedThreadPool
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler
import org.eclipse.jetty.websocket.core.WebSocketComponents
import org.eclipse.jetty.websocket.core.client.WebSocketCoreClient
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

/** The JVM's default trust manager (the system CAs). */
private val systemTrust: X509TrustManager by lazy {
    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
        .trustManagers.filterIsInstance<X509TrustManager>().first()
}

/**
 * Checks the chain against the system CAs and the server certificate against [host], the configured address of the
 * backend. Jetty's client gets no name check of its own (`endpointIdentificationAlgorithm` is off), so this one
 * decides. An IP address needs the same IP in the certificate's subject alternative names, a name needs a matching DNS
 * name. The common name is not used, like in browsers.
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

/** Jetty's HTTP client, named apart from Ktor's. */
typealias JettyHttpClient = org.eclipse.jetty.client.HttpClient

/**
 * Clients for backend servers, all of them Jetty's.
 *
 * - Plain HTTP requests and active health checks go through [httpFor]. It keeps idle connections to a backend open for
 *   [LimitsConfig.backendKeepAlive] and uses them again, so a backend does not see one new connection per request. Only
 *   a health check opens a connection of its own.
 * - WebSockets go through [webSocketFor], which sits on the same client: the same certificate check, TLS versions and
 *   limit for response headers. Every WebSocket has its own connection.
 *
 * Servers with `skipCertVerify` share one client that accepts any certificate. Every other server host gets its own
 * client whose trust manager also checks the certificate against that host ([HostCheckingTrustManager]). Plain HTTP
 * servers use the client of their host too, they simply never do TLS. No client follows redirects, retries, decodes,
 * keeps cookies, answers authentication challenges or adds content: what the backend sends goes to the visitor as it is,
 * like Jetty's own `ProxyHandler` configures its client. All clients share one thread pool, one scheduler and one
 * buffer pool, so many backend hosts do not start a pool each.
 *
 * @property limits The limits the clients were built for.
 */
class BackendClients private constructor(val limits: LimitsConfig) {
    /** A Jetty client and its WebSocket side, started and stopped together. */
    private inner class Client(val http: JettyHttpClient) {
        val webSocket = WebSocketCoreClient(http, webSockets).apply { start() }

        fun stopQuietly() {
            quietly { webSocket.stop() }
            quietly { http.stop() }
        }
    }

    private val threads = QueuedThreadPool().apply {
        name = "backend-client"
        isDaemon = true
        start()
    }
    private val scheduler = ScheduledExecutorScheduler("backend-client-scheduler", true).apply { start() }
    private val buffers = ArrayByteBufferPool()

    /** What Jetty's WebSocket clients share, with the threads and buffers of the others instead of its own. */
    private val webSockets = WebSocketComponents(null, null, buffers, null, null, threads).apply { start() }
    private val insecure = lazy { Client(buildHttp(null)) }
    private val strict = ConcurrentHashMap<String, Client>()

    @Volatile
    private var closed = false

    /** The client for plain HTTP and health checks to a server on [host] (its configured address, name or IP). */
    fun httpFor(skipCertVerify: Boolean, host: String): JettyHttpClient = clientFor(skipCertVerify, host).http

    private fun clientFor(skipCertVerify: Boolean, host: String): Client {
        if (skipCertVerify) return insecure.value
        val key = host.lowercase()
        return strict.computeIfAbsent(key) { Client(buildHttp(key)) }.also { if (closed) it.stopQuietly() }
    }

    /** Jetty's WebSocket client for a server on [host], over the client of [httpFor]. */
    fun webSocketFor(skipCertVerify: Boolean, host: String): WebSocketCoreClient = clientFor(skipCertVerify, host).webSocket

    /** Closes and forgets the per host clients of hosts not in [hosts]. */
    fun retainHosts(hosts: Set<String>) {
        val keep = hosts.map { it.lowercase() }.toSet()
        strict.keys.filter { it !in keep }.forEach { host -> strict.remove(host)?.stopQuietly() }
    }

    /** Closes every client and the threads they share. */
    fun close() {
        closed = true
        if (insecure.isInitialized()) insecure.value.stopQuietly()
        strict.values.forEach { it.stopQuietly() }
        quietly { webSockets.stop() }
        quietly { scheduler.stop() }
        quietly { threads.stop() }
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
            // Unlimited by default: a backend sending endless header lines filled the heap
            maxResponseHeadersSize = MAX_BACKEND_RESPONSE_HEADER_BYTES
            // Jetty's 8 KiB would refuse requests the proxy ports already let in, large cookies for example
            maxRequestHeadersSize = limits.maxRequestHeaderBytes + OWN_HEADER_BYTES
            // Jetty keeps cookies by default and sent one visitor's Set-Cookie along with every later request to the
            // backend, also other visitors'. Same as Jetty's own ProxyHandler
            httpCookieStore = HttpCookieStore.Empty()
            start()
            // Jetty's ProxyHandler again: only the interim answers and the switch to a WebSocket are handled by the
            // client, everything else reaches the visitor as it is. The default authentication handlers buffered every 401 and 407 and failed above
            // 16 KiB. Jetty adds its defaults on start, so this comes after it
            // No decoding either: start() fills an empty decoder list, cleared before it Jetty sent Accept-Encoding: gzip
            // with every request and unpacked gzip answers for the visitor
            contentDecoderFactories.clear()
            protocolHandlers.clear()
            protocolHandlers.put(ContinueProtocolHandler())
            protocolHandlers.put(ProcessingProtocolHandler())
            protocolHandlers.put(EarlyHintsProtocolHandler())
            protocolHandlers.put(UpgradeProtocolHandler())
        }
    }

    companion object {
        /** The clients for [limits], the per host ones are created on first use. */
        fun create(limits: LimitsConfig): BackendClients = BackendClients(limits)

        /**
         * Connections a client may open per backend address. Jetty's default (64) would let one visitor with 64 slow
         * requests make everybody else wait for the pool. The proxy ports already limit connections
         * (`limits.maxConnections`).
         */
        private const val POOL_CONNECTIONS = 100_000

        /** Most bytes of response headers from a backend, more gets 502. nginx allows 4 to 8 KiB by default. */
        const val MAX_BACKEND_RESPONSE_HEADER_BYTES = 64 * 1024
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
        if (old.limits.backendConnectTimeout == limits.backendConnectTimeout && old.limits.backendKeepAlive == limits.backendKeepAlive &&
            old.limits.maxRequestHeaderBytes == limits.maxRequestHeaderBytes
        ) return
        current = BackendClients.create(limits)
        scope.launch {
            delay(1.hours)
            old.close()
        }
    }

    /** Closes the current clients. */
    fun close() = current.close()
}
