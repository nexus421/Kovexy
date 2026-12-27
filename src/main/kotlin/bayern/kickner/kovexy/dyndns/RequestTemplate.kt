package bayern.kickner.kovexy.dyndns

import bayern.kickner.kovexy.ResultOf2
import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.IPV4_PLACEHOLDER
import bayern.kickner.kovexy.config.IPV6_PLACEHOLDER
import bayern.kickner.kovexy.config.RequestMethod
import bayern.kickner.kovexy.config.contentType
import bayern.kickner.kovexy.config.uses
import bayern.kickner.kovexy.notify.jsonEscape
import bayern.kickner.kovexy.sha256Hex
import java.net.URLEncoder

/** Addresses of the documentation ranges for a preview before the first report. */
private const val SAMPLE_IPV4 = "203.0.113.7"
private const val SAMPLE_IPV6 = "2001:db8:1200::/56"

private val placeholder = """\{\{(ipv4|ipv6|token)}}""".toRegex()

/** A [DyndnsRequest] ready to be sent. No data class: its text would carry the token. */
class FilledRequest(val method: RequestMethod, val url: String, val headers: Map<String, String>, val body: String)

/**
 * Fills [request] with the addresses of [report] and its token. Values are percent encoded in the URL and escaped in the
 * body for its type, so whatever a token contains stays one value.
 *
 * @return the request, or why it cannot be filled: it uses an address the client did not report.
 */
fun fillRequest(request: DyndnsRequest, report: ClientReport): ResultOf2<FilledRequest, String> {
    if (report.ipv4 == null && request.uses(IPV4_PLACEHOLDER)) return ResultOf2.Failure("no IPv4 address reported")
    if (report.ipv6 == null && request.uses(IPV6_PLACEHOLDER)) return ResultOf2.Failure("no IPv6 address reported")
    return ResultOf2.Success(fill(request, report.plainIpv4, report.plainIpv6, request.token))
}

/**
 * What [fillRequest] would send, with `***` for the token. Before the first report with sample addresses. An address the
 * client did not report keeps its placeholder.
 */
fun previewRequest(request: DyndnsRequest, report: ClientReport?): FilledRequest =
    if (report == null) fill(request, SAMPLE_IPV4, SAMPLE_IPV6, "***") else fill(request, report.plainIpv4, report.plainIpv6, "***")

/** Tells two requests apart without keeping them: 16 hex digits over everything in [request], the token included. */
fun requestTag(request: FilledRequest): String {
    val parts = listOf(request.method.name, request.url, request.body) + request.headers.flatMap { listOf(it.key, it.value) }
    return sha256Hex(parts.joinToString("") { "${it.length}:$it" }).take(16)
}

/** [ClientReport.ipv4] without its prefix length. */
val ClientReport.plainIpv4: String? get() = ipv4?.substringBefore('/')

/** [ClientReport.ipv6], a single host without its prefix length. */
val ClientReport.plainIpv6: String? get() = ipv6?.removeSuffix("/128")

private fun fill(request: DyndnsRequest, ipv4: String?, ipv6: String?, token: String): FilledRequest {
    // In one go, a token may look like a placeholder itself
    fun String.filled(escape: (String) -> String): String = placeholder.replace(this) { match ->
        val value = when (match.value) {
            IPV4_PLACEHOLDER -> ipv4
            IPV6_PLACEHOLDER -> ipv6
            else -> token
        }
        value?.let(escape) ?: match.value
    }
    val type = request.contentType().lowercase()
    val forBody: (String) -> String = when {
        "json" in type -> ::jsonEscape
        "x-www-form-urlencoded" in type -> ::percentEncode
        else -> { text -> text }
    }
    return FilledRequest(request.method, request.url.filled(::percentEncode), request.headers.mapValues { it.value.filled { text -> text } }, request.body.filled(forBody))
}

/** [text] as one value of a URL, a space as `%20`: a `+` would only mean one in the query. */
internal fun percentEncode(text: String): String = URLEncoder.encode(text, Charsets.UTF_8).replace("+", "%20")
