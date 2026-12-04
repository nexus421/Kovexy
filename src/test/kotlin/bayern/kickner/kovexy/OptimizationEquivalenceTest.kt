package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.parseIpLiteral
import bayern.kickner.kovexy.proxy.HOP_BY_HOP_HEADERS
import bayern.kickner.kovexy.proxy.HeaderList
import java.net.InetAddress
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * The performance changes of 04.12.2026 must not change any result: the old implementations are copied here and
 * compared with the new ones on many random inputs.
 */
class OptimizationEquivalenceTest {
    private val random = Random(20261204)

    // ---- cleanText, old version with three regex replacements
    private val oldWhitespace = "\\s+".toRegex()
    private val oldControl = "\\p{Cc}".toRegex()
    private val oldFormat = "\\p{Cf}".toRegex()
    private fun oldCleanText(raw: String, max: Int): String? =
        raw.replace(oldControl, " ").replace(oldFormat, "").replace(oldWhitespace, " ").trim().take(max).trim().ifEmpty { null }

    private val textAlphabet: List<String> = listOf(
        "a", "Z", "0", " ", "  ", "\t", "\n", "\r", "\u000B", "\u000C", "\u0000", "\u001b", "\u007f", "\u0085", "\u00a0",
        "\u2003", "\u200b", "\u200e", "\u202e", "\u2066", "\ufeff", "\ud83d\ude00", "\udb40\udc01", "\ud800", "\udc00", "\u3000", "<", "\"", "ä",
    )

    @Test
    fun cleanTextUnchanged(): Unit {
        repeat(200_000) {
            val text = buildString { repeat(random.nextInt(0, 40)) { append(textAlphabet.random(random)) } }
            val max = random.nextInt(0, 30)
            assertEquals(oldCleanText(text, max), cleanText(text, max), "input ${text.map { it.code }} max $max")
        }
        listOf("Mozilla/5.0 (X11; Linux x86_64)", "", "   ", "a\u0000b", "x".repeat(2000)).forEach { text ->
            assertEquals(oldCleanText(text, 512), cleanText(text, 512))
        }
    }

    // ---- parseIpLiteral, old version with regex and InetAddress for everything
    private val oldV4 = """\d{1,3}(\.\d{1,3}){3}""".toRegex()
    private val oldV6 = """[0-9a-fA-F:.]+""".toRegex()
    private fun oldParse(text: String): ByteArray? {
        val plain = text.removePrefix("[").removeSuffix("]")
        val isV4 = oldV4.matches(plain) && plain.split('.').all { it.toInt() in 0..255 }
        val isV6 = ':' in plain && oldV6.matches(plain)
        if (isV4.not() && isV6.not()) return null
        return runCatching { InetAddress.getByName(plain).address }.getOrNull()
    }

    @Test
    fun parseIpLiteralUnchanged(): Unit {
        val samples = mutableListOf<String>()
        repeat(100_000) {
            // Dotted quads around the edges, also with leading zeros (the JDK reads them as decimal, without DNS)
            val parts = List(random.nextInt(2, 6)) {
                val n = listOf(random.nextInt(0, 10), random.nextInt(10, 100), random.nextInt(100, 300), 255, 256, 0).random(random).toString()
                if (random.nextInt(8) == 0) "0".repeat(random.nextInt(1, 4)) + n else n
            }
            var s = parts.joinToString(".")
            if (random.nextInt(10) == 0) s = "[$s]"
            if (random.nextInt(20) == 0) s += listOf(".", "x", " ", "-1").random(random)
            samples += s
        }
        repeat(20_000) {
            samples += buildString { repeat(random.nextInt(0, 18)) { append("0123456789.:abcdefx[] -+".random(random)) } }
        }
        samples += listOf("1.2.3.4", "0.0.0.0", "255.255.255.255", "::1", "[::1]", "2001:db8::1", "::ffff:1.2.3.4", "1.2.3", "1.2.3.4.5", "", ".", "1..2.3", "300.1.1.1")
        samples.forEach { s ->
            val expected = oldParse(s)
            val actual = parseIpLiteral(s)
            if (expected == null) assertEquals(null, actual, "input '$s'") else assertContentEquals(expected, actual, "input '$s'")
        }
    }

    // ---- HeaderList, old version copied
    private val names = listOf(
        "Host", "host", "X-Forwarded-User", "x_forwarded_user", "X.Forwarded.User", "X-Forwarded-For", "Connection", "connection",
        "Upgrade", "Keep-Alive", "TE", "Cookie", "cookie", "X-A", "x-a", "X_A", "Content-Length", "Proxy-Connection", "Trailer", "X-Real-IP", "Ä-Header",
    )
    private val values = listOf("a", "b", "close", "keep-alive, X-A", "Upgrade", "x=1; __Host-kovexy-captcha=2; y=3", "__Host-kovexy-captcha=1", "")

    @Test
    fun headerListUnchanged(): Unit {
        repeat(20_000) {
            val start = List(random.nextInt(0, 8)) { names.random(random) to values.random(random) }
            val old = OldHeaderList(start)
            val new = HeaderList(start)
            repeat(random.nextInt(1, 12)) {
                val name = names.random(random)
                val value = values.random(random)
                when (random.nextInt(8)) {
                    0 -> { old.add(name, value); new.add(name, value) }
                    1 -> { old.set(name, value); new.set(name, value) }
                    2, 3 -> { old.remove(name); new.remove(name) }
                    4 -> { val keep = random.nextBoolean(); old.removeHopByHop(keep); new.removeHopByHop(keep) }
                    5 -> { val cookies = setOf("__Host-kovexy-captcha"); old.removeCookies(cookies); new.removeCookies(cookies) }
                    6 -> {
                        val rules = List(random.nextInt(0, 4)) { HeaderRule(action = HeaderAction.entries.random(random), name = names.random(random), value = values.random(random)) }
                        old.apply(rules); new.apply(rules)
                    }
                    else -> {
                        assertEquals(old[name], new[name])
                        assertEquals(old.all(name), new.all(name))
                    }
                }
                assertEquals(old.entries, new.entries, "after operations on $start")
            }
        }
    }
}

private class OldHeaderList(entries: List<Pair<String, String>> = emptyList()) {
    private val items = entries.toMutableList()

    /** Every name and value in order. */
    val entries: List<Pair<String, String>> get() = items

    /** All values of [name]. */
    fun all(name: String): List<String> = items.filter { it.first.equals(name, ignoreCase = true) }.map { it.second }

    /** The first value of [name]. */
    operator fun get(name: String): String? = items.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second

    /**
     * Removes every value of [name], also under spellings that differ only in other characters than letters and digits.
     * CGI style servers (WSGI, Rack, PHP) turn every such character into `_`, so they read `X_Forwarded_User` and
     * `X.Forwarded.User` as `X-Forwarded-User`. A visitor must not get around the removal that way (audit run-1 and 2).
     */
    fun remove(name: String) {
        val key = foldName(name)
        items.removeAll { foldName(it.first) == key }
    }

    private fun foldName(name: String): String = name.filter { it.isLetterOrDigit() }.lowercase()

    /** Replaces every value of [name] with [value]. */
    fun set(name: String, value: String) {
        remove(name)
        items += name to value
    }

    /** Adds a value to [name]. */
    fun add(name: String, value: String) {
        items += name to value
    }

    /**
     * Removes the cookies [names] from every `Cookie` header and drops a header that ends up empty. The other cookies
     * keep their order and spelling.
     */
    fun removeCookies(names: Set<String>) {
        val values = all("Cookie")
        if (values.isEmpty()) return
        remove("Cookie")
        values.forEach { value ->
            val kept = value.split(';').map { it.trim() }.filter { it.isNotEmpty() && it.substringBefore('=').trim() !in names }
            if (kept.isNotEmpty()) add("Cookie", kept.joinToString("; "))
        }
    }

    /** Applies the rules of a route in order. */
    fun apply(rules: List<HeaderRule>) {
        rules.forEach { rule ->
            when (rule.action) {
                HeaderAction.SET -> set(rule.name, rule.value)
                HeaderAction.ADD -> add(rule.name, rule.value)
                HeaderAction.REMOVE -> remove(rule.name)
            }
        }
    }

    /**
     * Removes the hop-by-hop headers and every header the `Connection` header names.
     *
     * @param keepUpgrade Keeps `Upgrade` and `Connection` for a WebSocket handshake.
     */
    fun removeHopByHop(keepUpgrade: Boolean = false) {
        val named = all("Connection").flatMap { it.split(',') }.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
        val keep = if (keepUpgrade) setOf("upgrade", "connection") else emptySet()
        items.removeAll { (name, _) ->
            val lower = name.lowercase()
            lower !in keep && (lower in HOP_BY_HOP_HEADERS || lower in named)
        }
    }
}

