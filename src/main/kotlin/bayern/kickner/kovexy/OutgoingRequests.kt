package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.reason
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.request.header
import io.ktor.client.request.prepareRequest
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.readByteArray
import java.io.File
import java.io.IOException
import java.net.ConnectException
import java.net.URI
import java.net.UnknownHostException
import java.nio.channels.UnresolvedAddressException
import java.security.cert.CertificateException
import javax.net.ssl.SSLContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toJavaDuration

/** Time to connect, it counts for the limit of the whole request too. */
private val CONNECT_TIMEOUT = 10.seconds

/** Longest reason in an [OutgoingException]. */
private const val MAX_REASON_LENGTH = 200

/** Headers the client sets itself. Ktor would leave most of them out without a word. */
internal val REFUSED_HEADERS = setOf("connection", "content-length", "expect", "host", "upgrade")

private val direct: HttpClient by lazy { outgoingClient(followRedirects = false) }
private val downloads: HttpClient by lazy { outgoingClient(followRedirects = true) }

/**
 * A request of Kovexy itself to a server outside, for example a webhook. No data class: its text would carry secrets.
 *
 * @property url Absolute `http` or `https` URL.
 * @property headers They replace the defaults, `User-Agent: Kovexy` and for a [body] `Content-Type: application/json`.
 *   `Host`, `Connection`, `Content-Length`, `Expect` and `Upgrade` are refused.
 */
class OutgoingRequest(
    val url: String,
    val method: HttpMethod = HttpMethod.Get,
    val headers: Map<String, String> = emptyMap(),
    val body: String? = null,
)

/** The answer to an [OutgoingRequest], whatever its [status]. @property body Cut at the limit of the call. */
class OutgoingAnswer(val status: Int, val body: String)

/**
 * No usable answer. The message names host and reason, never path, query, headers or what the server sent, so it may go
 * to the log and the UI. For the same reason it has no cause.
 */
class OutgoingException(message: String) : IOException(message)

/**
 * Sends [request] and reads at most [maxBytes] of the answer, the rest is not waited for. With zero the status is
 * enough. Redirects are not followed, the target could be anywhere and [request] may carry a token.
 *
 * @param timeout For everything from connecting to the last byte. The JDK's own limit ends with the first one.
 * @throws OutgoingException if no complete answer came.
 */
suspend fun sendOutgoing(request: OutgoingRequest, maxBytes: Int, timeout: Duration = 10.seconds): OutgoingAnswer =
    direct.exchange(request, timeout) { response, _ ->
        val input = response.bodyAsChannel()
        val body = input.readBuffer(maxBytes.toLong()).readByteArray()
        if (body.size < maxBytes) input.throwIfBrokenOff()
        OutgoingAnswer(response.status.value, body.decodeToString())
    }

/**
 * Downloads [url] into [target] and follows redirects, but never from `https` to `http`. After a failure [target] may
 * hold a part of the file.
 *
 * @param timeout For everything from connecting to the last byte.
 * @param client Tests bring one that trusts their certificate.
 * @return The status. Only with 200 anything is written.
 * @throws OutgoingException if the file is larger than [maxBytes] or did not arrive completely.
 */
suspend fun downloadOutgoing(url: String, target: File, maxBytes: Long, timeout: Duration, client: HttpClient = downloads): Int =
    client.exchange(OutgoingRequest(url), timeout) { response, host ->
        if (response.status.value != 200) return@exchange response.status.value
        val input = response.bodyAsChannel()
        withContext(Dispatchers.IO) {
            target.outputStream().use { out ->
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = input.readAvailable(buffer)
                    if (n < 0) break
                    total += n
                    if (total > maxBytes) throw OutgoingException("$host: file larger than $maxBytes bytes")
                    out.write(buffer, 0, n)
                }
            }
        }
        input.throwIfBrokenOff()
        200
    }

/** Call it after the last read. An answer that broke off can look like a complete one, Ktor does not always throw. */
private fun ByteReadChannel.throwIfBrokenOff() {
    closedCause?.let { throw it }
}

/**
 * Ktor's client over the JDK's. Always HTTP/1.1, else the JDK asks every server without TLS for an upgrade to HTTP/2.
 *
 * @param tls `null` is the JDK's default: public CAs, and the name must match.
 */
internal fun outgoingClient(followRedirects: Boolean, tls: SSLContext? = null, connectTimeout: Duration = CONNECT_TIMEOUT): HttpClient = HttpClient(Java) {
    this.followRedirects = followRedirects
    engine {
        protocolVersion = java.net.http.HttpClient.Version.HTTP_1_1
        config {
            connectTimeout(connectTimeout.toJavaDuration())
            if (tls != null) sslContext(tls)
        }
    }
}

/** Sends [request] and hands the answer with a still unread body and the name of the host to [read]. */
private suspend fun <T : Any> HttpClient.exchange(request: OutgoingRequest, timeout: Duration, read: suspend (HttpResponse, host: String) -> T): T {
    val uri = runCatching { URI(request.url) }.getOrNull()
    // Ktor would send a text that is no URL to localhost
    if (uri?.host == null || uri.scheme !in setOf("http", "https")) throw OutgoingException("Not a http or https URL")
    val host = if (uri.port < 0) uri.host else "${uri.host}:${uri.port}"
    request.headers.keys.firstOrNull { it.lowercase() in REFUSED_HEADERS }?.let { throw OutgoingException("$host: header $it cannot be set") }
    val contentType = request.headers.entries.firstOrNull { it.key.equals(HttpHeaders.ContentType, ignoreCase = true) }?.value
    val result = runCatching {
        withTimeoutOrNull(timeout) {
            prepareRequest {
                method = request.method
                url(request.url.substringBefore('#').substringBefore('?'))
                // As one name without a value, Ktor would put parameters of the same name next to each other
                uri.rawQuery?.let { url.encodedParameters.appendAll(it, emptyList()) }
                if (request.headers.keys.none { it.equals(HttpHeaders.UserAgent, ignoreCase = true) }) header(HttpHeaders.UserAgent, "Kovexy")
                request.headers.filterKeys { it.equals(HttpHeaders.ContentType, ignoreCase = true).not() }.forEach { (name, value) -> header(name, value) }
                if (request.body != null) setBody(RequestBody(request.body.toByteArray(), contentType ?: "application/json"))
            }.execute { read(it, host) }
        }
    }
    currentCoroutineContext().ensureActive()
    val error = result.exceptionOrNull() ?: return result.getOrNull() ?: throw OutgoingException("$host: no complete answer within $timeout")
    throw error as? OutgoingException ?: OutgoingException("$host: ${error.withoutSecrets()}")
}

/** A body whose `Content-Type` is sent as it is written, Ktor refuses unusual ones in the headers of the request. */
private class RequestBody(private val body: ByteArray, contentType: String) : OutgoingContent.ByteArrayContent() {
    override val headers = headersOf(HttpHeaders.ContentType, contentType)
    override val contentLength = body.size.toLong()
    override fun bytes(): ByteArray = body
}

/** What went wrong, in words that cannot come from the request or the answer. The JDK and Ktor quote both. */
private fun Throwable.withoutSecrets(): String {
    val causes = generateSequence(this) { it.cause }.take(10).toList()
    return when {
        // The innermost error says it in words
        causes.any { it is CertificateException } -> "certificate refused (${cleanText(causes.last().message.orEmpty(), MAX_REASON_LENGTH) ?: "no reason given"})"
        causes.any { it is UnresolvedAddressException || it is UnknownHostException } -> "host not found"
        // Before the next line, Ktor makes it a ConnectException too
        causes.any { it is ConnectTimeoutException } -> "no connection in time"
        causes.any { it is ConnectException } -> "connection refused"
        this is IOException -> cleanText(reason().substringBefore('"').trimEnd(' ', ':'), MAX_REASON_LENGTH) ?: "connection failed"
        else -> "request failed (${this::class.simpleName})"
    }
}
