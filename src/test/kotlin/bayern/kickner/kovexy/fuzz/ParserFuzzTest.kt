package bayern.kickner.kovexy.fuzz

import bayern.kickner.kovexy.cleanText
import bayern.kickner.kovexy.config.Cidr
import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.config.MatchType
import bayern.kickner.kovexy.config.RouteConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.domainOfHostHeader
import bayern.kickner.kovexy.config.parseConfig
import bayern.kickner.kovexy.config.parseIpLiteral
import bayern.kickner.kovexy.proxy.encodePath
import bayern.kickner.kovexy.proxy.isKovexyBasicCredential
import bayern.kickner.kovexy.proxy.isValidPath
import bayern.kickner.kovexy.proxy.normalizePath
import bayern.kickner.kovexy.proxy.stripPrefix
import bayern.kickner.kovexy.proxy.visitorIp
import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import java.net.InetAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Fuzz tests for the parsers on the proxy path, with Jazzer.
 *
 * A normal `./gradlew test` runs them in regression mode: only the inputs in the resources directory
 * `src/test/resources/bayern/kickner/kovexy/fuzz/ParserFuzzTestInputs/<method>` plus an empty input, fast. Real fuzzing
 * runs one test at a time: `JAZZER_FUZZ=1 ./gradlew test --tests 'bayern.kickner.kovexy.fuzz.ParserFuzzTest.normalizedPath'`.
 * A finding is saved as input file in that directory and from then on part of the regression run.
 *
 * Each test checks that nothing throws and that an invariant holds.
 */
class ParserFuzzTest {

    /** A normalized path starts with `/`, has no empty, `.` or `..` segment and no `;` parameters. */
    @FuzzTest(maxDuration = "2m")
    fun normalizedPath(data: FuzzedDataProvider) {
        val raw = data.consumeRemainingAsString()
        if (isValidPath(raw).not()) return
        val path = normalizePath(raw)
        check(path.startsWith("/")) { "no leading slash: $path" }
        val segments = path.removePrefix("/").removeSuffix("/").split('/')
        if (path != "/") segments.forEach { segment ->
            check(segment.isNotEmpty() && segment != "." && segment != "..") { "bad segment in $path from $raw" }
        }
    }

    /** Decoding an encoded path gives the path back, so a backend never decodes something Kovexy did not see. */
    @FuzzTest(maxDuration = "2m")
    fun encodeRoundTrip(data: FuzzedDataProvider) {
        val path = data.consumeRemainingAsString()
        val encoded = encodePath(path)
        check(encoded.none { it == '?' || it == '#' || it.code < 0x21 || it.code > 0x7e }) { "unsafe char in $encoded" }
        val decoded = URLDecoder.decode(encoded.replace("+", "%2B"), StandardCharsets.UTF_8)
        check(decoded == path) { "round trip broke: $path -> $encoded -> $decoded" }
    }

    /**
     * The path for the backend after removing a route prefix starts with `/`, and its decoded and normalized form
     * lies below what the rules saw: the backend cannot be led outside the route.
     */
    @FuzzTest(maxDuration = "2m")
    fun strippedPrefix(data: FuzzedDataProvider) {
        val prefix = "/" + data.consumeString(12).filter { it.isLetterOrDigit() }.ifEmpty { "api" }
        // Jetty answers a request target with raw bytes outside printable ASCII with 400 (checked on 03.12.2026), so
        // only those reach Kovexy. Non-ASCII arrives percent-encoded.
        val raw = data.consumeRemainingAsString()
        if (raw.any { it.code !in 0x21..0x7e }) return
        if (isValidPath(raw).not()) return
        val normalized = normalizePath(raw)
        if (normalized != prefix && normalized.startsWith("$prefix/").not()) return
        val route = RouteConfig(prefix, match = MatchType.PREFIX, stripPrefix = true, target = Target.Backend("b"))
        val forwarded = stripPrefix(route, raw, normalized)
        check(forwarded.startsWith("/")) { "no leading slash: $forwarded" }
        val seenByBackend = normalizePath(forwarded)
        // Already decoded once, decoding it again here would turn a literal `%a1` into a different character
        val below = normalized.removePrefix(prefix).ifEmpty { "/" }
        check(seenByBackend == below) { "backend sees $seenByBackend, rules saw $below (raw $raw)" }
    }

    /** IP literals parse to 4 or 16 bytes or to nothing, never through DNS, never with an exception. */
    @FuzzTest(maxDuration = "2m")
    fun ipLiteral(data: FuzzedDataProvider) {
        val text = data.consumeRemainingAsString()
        val bytes = parseIpLiteral(text) ?: return
        check(bytes.size == 4 || bytes.size == 16) { "odd size ${bytes.size} for $text" }
    }

    /** A parsed range contains the address it was written with. */
    @FuzzTest(maxDuration = "2m")
    fun cidr(data: FuzzedDataProvider) {
        val text = data.consumeRemainingAsString()
        val cidr = Cidr.parse(text) ?: return
        val address = parseIpLiteral(text.substringBefore('/')) ?: error("range without address: $text")
        check(cidr.contains(InetAddress.getByAddress(address))) { "$text does not contain its own address" }
    }

    /** The domain of a Host header has no port and is lower case. */
    @FuzzTest(maxDuration = "2m")
    fun hostHeader(data: FuzzedDataProvider) {
        val host = data.consumeRemainingAsString()
        val domain = domainOfHostHeader(host) ?: return
        check(domain == domain.lowercase()) { "not lower case: $domain" }
        if (domain.startsWith("[").not()) check(':' !in domain) { "port left in $domain from $host" }
        HostPort.parse(host)
    }

    /** The visitor address is the peer or a valid IP from `X-Forwarded-For`, never garbage. */
    @FuzzTest(maxDuration = "2m")
    fun forwardedFor(data: FuzzedDataProvider) {
        val peer = if (data.consumeBoolean()) "10.0.0.1" else "203.0.113.9"
        val header = data.consumeRemainingAsString()
        val ip = visitorIp(peer, listOf(header), listOfNotNull(Cidr.parse("10.0.0.0/8")))
        check(ip == peer || parseIpLiteral(ip) != null) { "visitor $ip from $header" }
        if (peer == "203.0.113.9") check(ip == peer) { "untrusted peer believed: $header" }
    }

    /** The config parser answers every input with a result, never with an exception. */
    @FuzzTest(maxDuration = "2m")
    fun config(data: FuzzedDataProvider) {
        parseConfig(data.consumeRemainingAsString())
    }

    /** Basic Auth parsing and text cleaning never throw. */
    @FuzzTest(maxDuration = "2m")
    fun basicAuthAndText(data: FuzzedDataProvider) {
        val text = data.consumeRemainingAsString()
        isKovexyBasicCredential(text, emptyList())
        isKovexyBasicCredential("Basic $text", emptyList())
        cleanText(text, 512)?.let { check(it.length <= 512) { "too long: ${it.length}" } }
    }
}
