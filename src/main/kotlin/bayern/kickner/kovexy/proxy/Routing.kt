package bayern.kickner.kovexy.proxy

import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.Cidr
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.DomainConfig
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Everything the proxy needs from one config version, built once per change and swapped in one step. Requests that
 * already run keep the version they started with.
 *
 * @property config The config.
 * @property trustedProxies Parsed [KovexyConfig.trustedProxies].
 */
class RoutingTable(val config: KovexyConfig) {
    /** Domain name to domain, only enabled domains. */
    private val byDomain: Map<String, DomainConfig> = config.domains.filter { it.enabled }.associateBy { it.name }

    val trustedProxies: List<Cidr> = config.trustedProxies.mapNotNull(Cidr::parse)

    private val profiles: Map<String, AccessProfile> = config.accessProfiles.associateBy { it.name }

    /** The access profile named [name]. */
    fun profile(name: String): AccessProfile? = profiles[name]

    /** The domain for [domain], `null` if none serves it. */
    fun domain(domain: String): DomainConfig? = byDomain[domain]

    /** The access profile of [domain], `null` without a domain or a profile. */
    fun profileFor(domain: String): AccessProfile? = byDomain[domain]?.access?.let { profiles[it] }

    /** Every domain that needs a certificate: domains of enabled domains. */
    fun tlsDomains(): Set<String> = byDomain.keys
}

/**
 * Whether [rawPath] can be checked at all: it starts with `/`, has a valid percent encoding, no NUL and no encoded
 * `;`, `/` or `\` (`%3B`, `%2F`, `%5C`). Requests with another path get 400, matching them on the raw text would let
 * them pass rules they should hit.
 *
 * Backends read an encoded separator in two ways: some decode first and then cut at `;` or split at `/`, others keep
 * it as part of the name. Whichever way Kovexy chose, a rule could be skipped for backends of the other kind.
 * `/admin/..%3B/../x` was checked as `/x` while the backend served `/admin/x`.
 *
 * A `..` segment in any spelling (`..`, `%2e%2e`, `..;x`) is refused too. Kovexy resolves it for its rules but
 * forwards the raw path, so a backend that routes before resolving could see a protected prefix the rules did not
 * check. Browsers and curl resolve dot segments themselves. Dots inside a name and single `.` segments
 * stay allowed, a `.` cannot lead out of a protected path.
 */
fun isValidPath(rawPath: String): Boolean {
    // `OPTIONS *` and other request targets that are no path would become a broken backend URL
    if (rawPath.startsWith("/").not()) return false
    if (ENCODED_SEPARATOR.containsMatchIn(rawPath)) return false
    val decoded = runCatching { decodePath(rawPath) }.getOrNull() ?: return false
    if ('\u0000' in decoded) return false
    // No encoded `/` is left, so the decoded segments are the raw ones
    return decoded.split('/').none { it.substringBefore(';') == ".." }
}

/** A percent-encoded `;`, `/` or `\` in a raw path, see [isValidPath]. */
private val ENCODED_SEPARATOR = Regex("%(3[bB]|2[fF]|5[cC])")

private fun decodePath(rawPath: String): String = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8)

/**
 * The request path as rules see it: percent-decoded, path parameters (`;x`) dropped, `.` and `..` segments resolved,
 * repeated slashes collapsed. Matching on the decoded and cleaned path means `/a/../admin`, `//admin`, `/%61dmin` and
 * `/admin;x` all hit a rule for `/admin`, like Tomcat and Spring read them. The request still goes to the backend
 * with its original path. Call [isValidPath] first, an invalid encoding is matched on the raw text here.
 */
fun normalizePath(rawPath: String): String {
    val decoded = runCatching { decodePath(rawPath) }.getOrDefault(rawPath)
    val out = ArrayList<String>()
    decoded.split('/').map { it.substringBefore(';') }.forEach { segment ->
        when (segment) {
            "", "." -> Unit
            ".." -> if (out.isNotEmpty()) out.removeAt(out.size - 1)
            else -> out += segment
        }
    }
    val trailing = decoded.length > 1 && decoded.endsWith("/") && out.isNotEmpty()
    return "/" + out.joinToString("/") + if (trailing) "/" else ""
}

/** Characters a path segment may carry unencoded (RFC 3986 unreserved, sub-delims, `:` and `@`). */
private const val PATH_SAFE = "-._~!$&'()*+,;=:@"

/** Percent-encodes every segment of a decoded [path], `/` stays. `?`, `#` and `%` are always encoded. */
fun encodePath(path: String): String = path.split('/').joinToString("/") { segment ->
    buildString {
        segment.toByteArray(StandardCharsets.UTF_8).forEach { byte ->
            val c = byte.toInt() and 0xff
            if (c < 0x80 && (c.toChar().isLetterOrDigit() || c.toChar() in PATH_SAFE)) append(c.toChar())
            else append('%').append("%02X".format(c))
        }
    }
}
