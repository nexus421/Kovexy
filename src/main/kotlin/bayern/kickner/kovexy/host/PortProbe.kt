package bayern.kickner.kovexy.host

import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.proxy.certificateMatchesHost
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** Most bytes of an answer the probe reads. */
private const val MAX_PROBE_BYTES = 64 * 1024

/** Longest title and `Server` header the probe keeps. */
private const val MAX_PROBE_TEXT = 100

/** What answers on a port. */
sealed interface PortProbe {
    /**
     * An HTTP server.
     *
     * @property tls Whether it speaks HTTPS.
     * @property status The status of `GET /`, redirects are not followed.
     * @property title The page title, `null` without HTML or title.
     * @property server The `Server` header, `null` if there is none.
     * @property trustedCertificate Whether the certificate is trusted by the JDK and names the probed host, always
     *   `false` for plain HTTP.
     */
    data class Http(val tls: Boolean, val status: Int, val title: String?, val server: String?, val trustedCertificate: Boolean) : PortProbe

    /** Nothing answers, or not with HTTP or HTTPS. */
    data object NoHttp : PortProbe
}

/** Accepts every certificate, the probe only wants to know whether TLS is spoken and judges the chain itself. */
private object AcceptAll : X509ExtendedTrustManager() {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) = Unit
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) = Unit
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) = Unit
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) = Unit
    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

private val acceptAllContext: SSLContext by lazy { SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(AcceptAll), null) } }

private val systemTrust: X509TrustManager by lazy {
    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
        .trustManagers.filterIsInstance<X509TrustManager>().first()
}

/**
 * Asks [host]:[port] for `GET /`, first over TLS, then plain. TLS goes first because an HTTP server on a TLS port
 * (nginx) answers a plain request with an HTTP 400 and would pass as HTTP. The connect waits at most [timeout], the
 * request and answer of one connection together at most [timeout] too, at most [MAX_PROBE_BYTES] are read.
 */
suspend fun probePort(host: String, port: Int, timeout: Duration = 3.seconds): PortProbe = withContext(Dispatchers.IO) {
    val millis = timeout.inWholeMilliseconds.toInt().coerceAtLeast(1)
    val hostPort = HostPort(host, port).toString()
    runCatching { probeTls(host, port, hostPort, millis) }.getOrNull()
        ?: runCatching { connect(host, port, millis).use { exchange(it, hostPort, tls = false, trusted = false, deadline = deadlineIn(millis)) } }.getOrNull()
        ?: PortProbe.NoHttp
}

/** The TLS attempt: `null` if no handshake happens, [PortProbe.NoHttp] if TLS is spoken but not HTTP. */
private fun probeTls(host: String, port: Int, hostPort: String, millis: Int): PortProbe? {
    val plain = connect(host, port, millis)
    val deadline = deadlineIn(millis)
    val socket = runCatching { acceptAllContext.socketFactory.createSocket(plain, host, port, true) as SSLSocket }
        .getOrElse { plain.close(); throw it }
    socket.use {
        if (runCatching { socket.startHandshake() }.isFailure) return null
        val chain = socket.session.peerCertificates.filterIsInstance<X509Certificate>()
        val trusted = chain.isNotEmpty() &&
            runCatching { systemTrust.checkServerTrusted(chain.toTypedArray(), "UNKNOWN") }.isSuccess &&
            certificateMatchesHost(chain.first(), host)
        // TLS is spoken now: an error from here on must not lead to a plain attempt, nginx would answer that with 400
        return runCatching { exchange(socket, hostPort, tls = true, trusted = trusted, deadline = deadline) }.getOrNull() ?: PortProbe.NoHttp
    }
}

/** The [System.nanoTime] at which one connection has to be done, [millis] from now. */
private fun deadlineIn(millis: Int): Long = System.nanoTime() + millis * 1_000_000L

private fun connect(host: String, port: Int, millis: Int): Socket = Socket().apply {
    runCatching {
        connect(InetSocketAddress(host, port), millis)
        soTimeout = millis
    }.onFailure { close(); throw it }
}

/** Sends `GET /` and reads the answer, `null` if it does not start with an HTTP status line. */
private fun exchange(socket: Socket, hostPort: String, tls: Boolean, trusted: Boolean, deadline: Long): PortProbe.Http? {
    val request = "GET / HTTP/1.1\r\nHost: $hostPort\r\nUser-Agent: Kovexy\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    socket.getOutputStream().apply { write(request.toByteArray(Charsets.US_ASCII)); flush() }
    val bytes = readAnswer(socket, deadline)
    val text = String(bytes, Charsets.ISO_8859_1)
    val status = Regex("^HTTP/1\\.[01] (\\d{3})").find(text)?.groupValues?.get(1)?.toInt() ?: return null
    val headEnd = text.indexOf("\r\n\r\n").let { if (it < 0) text.length else it }
    val server = text.substring(0, headEnd).lineSequence().drop(1)
        .firstOrNull { it.substringBefore(':').trim().equals("Server", ignoreCase = true) }
        ?.substringAfter(':')?.trim()?.take(MAX_PROBE_TEXT)?.ifEmpty { null }
    val body = String(bytes.copyOfRange(minOf(headEnd + 4, bytes.size), bytes.size), Charsets.UTF_8)
    return PortProbe.Http(tls, status, titleOf(body), server, trusted)
}

/**
 * Reads until the server closes, [deadline] passes or [MAX_PROBE_BYTES] are in. Stops early when the answer does not
 * start like HTTP or the title is complete, so a server that keeps the connection open does not cost the timeout.
 */
private fun readAnswer(socket: Socket, deadline: Long): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    val input = socket.getInputStream()
    // The end of the title may be split across two reads, so the search looks back a few bytes
    val overlap = "</title>".length - 1
    try {
        while (out.size() < MAX_PROBE_BYTES) {
            val remaining = (deadline - System.nanoTime()) / 1_000_000
            if (remaining <= 0) break
            socket.soTimeout = remaining.toInt().coerceAtLeast(1)
            val n = input.read(buffer, 0, minOf(buffer.size, MAX_PROBE_BYTES - out.size()))
            if (n < 0) break
            val before = out.size()
            out.write(buffer, 0, n)
            val all = out.toByteArray()
            if (before < 5 && all.size >= 5 && String(all, 0, 5, Charsets.ISO_8859_1) != "HTTP/") break
            val from = maxOf(0, before - overlap)
            if (String(all, from, all.size - from, Charsets.ISO_8859_1).contains("</title>", ignoreCase = true)) break
        }
    } catch (_: SocketTimeoutException) {
        // What came until now is the answer
    }
    return out.toByteArray()
}

private val titlePattern = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
private val numericEntity = Regex("&#(x[0-9a-fA-F]+|\\d+);")

/** The first `<title>` of [html] as one line of at most [MAX_PROBE_TEXT] characters, `null` if there is none. */
internal fun titleOf(html: String): String? {
    val raw = titlePattern.find(html)?.groupValues?.get(1) ?: return null
    val decoded = numericEntity.replace(raw) { match ->
        val code = match.groupValues[1].let { if (it.startsWith("x")) it.drop(1).toIntOrNull(16) else it.toIntOrNull() }
        code?.takeIf { Character.isValidCodePoint(it) }?.let { String(Character.toChars(it)) } ?: match.value
    }
        .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&")
    return decoded.replace(Regex("\\s+"), " ").trim().take(MAX_PROBE_TEXT).ifEmpty { null }
}
