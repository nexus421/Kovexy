package bayern.kickner.kovexy.proxy

import bayern.kickner.kovexy.config.Cidr
import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.parseIpLiteral
import java.net.InetAddress

/**
 * Hop-by-hop headers, they describe one connection and are never forwarded (RFC 9110 and Caddy). `Upgrade` only
 * passes as part of a WebSocket handshake, which the WebSocket proxy builds itself.
 */
val HOP_BY_HOP_HEADERS: Set<String> = setOf(
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade",
)

/** The headers Kovexy sets itself towards the backend. */
const val X_FORWARDED_FOR = "X-Forwarded-For"
const val X_FORWARDED_PROTO = "X-Forwarded-Proto"
const val X_FORWARDED_HOST = "X-Forwarded-Host"
const val X_REAL_IP = "X-Real-IP"

/**
 * An ordered, case-insensitive header list that keeps repeated headers and the original spelling of names.
 */
class HeaderList(entries: List<Pair<String, String>> = emptyList()) {
    private val items = entries.toMutableList()

    /**
     * The folded name ([foldName]) of each entry in [items], same index, computed on first need. Folding allocates two
     * strings per name, and a request removes about twenty names, each compared with every entry. Without the cache that
     * was the most expensive part of the header handling (JFR profile of 04.12.2026).
     */
    private val folds = ArrayList<String?>(items.size).apply { repeat(items.size) { add(null) } }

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
        val key = foldedQuery(name)
        var i = items.size - 1
        while (i >= 0) {
            if (foldAt(i) == key) {
                items.removeAt(i)
                folds.removeAt(i)
            }
            i--
        }
    }

    private fun foldAt(index: Int): String = folds[index] ?: foldName(items[index].first).also { folds[index] = it }

    /** Replaces every value of [name] with [value]. */
    fun set(name: String, value: String) {
        remove(name)
        add(name, value)
    }

    /** Adds a value to [name]. */
    fun add(name: String, value: String) {
        items += name to value
        folds += null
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
        var i = items.size - 1
        while (i >= 0) {
            val lower = items[i].first.lowercase()
            if (lower !in keep && (lower in HOP_BY_HOP_HEADERS || lower in named)) {
                items.removeAt(i)
                folds.removeAt(i)
            }
            i--
        }
    }

    private companion object {
        /** Folded query names, the callers pass constants and names from the config, so the set stays small. */
        private val foldedQueries = java.util.concurrent.ConcurrentHashMap<String, String>()

        fun foldedQuery(name: String): String = foldedQueries[name] ?: foldName(name).also { if (foldedQueries.size < 1000) foldedQueries[name] = it }
    }
}

/** A header name reduced to its letters and digits in lower case, see [HeaderList.remove]. */
internal fun foldName(name: String): String = name.filter { it.isLetterOrDigit() }.lowercase()

/**
 * Whether the client address belongs to a trusted proxy, whose `X-Forwarded-*` headers are believed.
 */
fun isTrusted(clientIp: String, trusted: List<Cidr>): Boolean {
    if (trusted.isEmpty()) return false
    val bytes = parseIpLiteral(clientIp) ?: return false
    val address = InetAddress.getByAddress(bytes)
    return trusted.any { it.contains(address) }
}

/**
 * Headers some apps read the visitor's address from instead of `X-Forwarded-For` (Vaultwarden reads `X-Real-IP` by
 * default, many PHP apps `Client-IP` as `HTTP_CLIENT_IP` before anything else). Kovexy sets none of them itself apart
 * from `X-Real-IP`, so from a peer that is no trusted proxy each one is forged. The second half was added on
 * 04.12.2026 (review of 03.12.2026, B3), `Client-IP` passed before.
 */
val CLIENT_IP_HEADERS = listOf(
    "Forwarded", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP", "X-Cluster-Client-IP",
    "Client-IP", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "Fastly-Client-IP", "X-Forwarded", "Forwarded-For",
)

/**
 * Headers a proxy in front sets about the path, port and server, some apps build links or route by them (Spring's
 * `X-Forwarded-Prefix`, IIS's `X-Original-URL`). Like [CLIENT_IP_HEADERS] they only pass from a trusted proxy (audit
 * run 3, H-7).
 */
val PROXY_PATH_HEADERS = listOf("X-Forwarded-Prefix", "X-Forwarded-Port", "X-Forwarded-Server", "X-Original-URL", "X-Rewrite-URL")

/**
 * Sets the headers that name the visitor. `X-Forwarded-*` like Caddy: from a trusted proxy the incoming values stay and
 * the client address is appended to `X-Forwarded-For`, from anybody else incoming values are replaced, so a client
 * cannot fake its address or the scheme. `X-Real-IP` is always [visitor]. The [CLIENT_IP_HEADERS] stay only from a
 * trusted proxy (decided on 30.11.2026, before they passed unchanged like in Caddy), the [PROXY_PATH_HEADERS] too. The
 * other `X-Forwarded-*` pass.
 *
 * @param clientIp Address of the direct peer.
 * @param visitor The real visitor address ([visitorIp]), the peer itself unless that is a trusted proxy.
 * @param scheme `http` or `https` of the incoming connection.
 * @param host The `Host` the client asked for.
 * @param trusted Whether the peer is a trusted proxy.
 */
fun HeaderList.setForwarded(clientIp: String, visitor: String, scheme: String, host: String, trusted: Boolean) {
    set(X_REAL_IP, visitor)
    if (trusted.not()) (CLIENT_IP_HEADERS + PROXY_PATH_HEADERS).forEach(::remove)
    if (trusted) {
        val prior = all(X_FORWARDED_FOR).joinToString(", ").ifBlank { null }
        set(X_FORWARDED_FOR, if (prior == null) clientIp else "$prior, $clientIp")
        if (get(X_FORWARDED_PROTO) == null) set(X_FORWARDED_PROTO, scheme)
        if (get(X_FORWARDED_HOST) == null) set(X_FORWARDED_HOST, host)
    } else {
        set(X_FORWARDED_FOR, clientIp)
        set(X_FORWARDED_PROTO, scheme)
        set(X_FORWARDED_HOST, host)
    }
}

/**
 * The real visitor address: the direct peer, or the last address in `X-Forwarded-For` that is not a trusted proxy
 * when the peer is one.
 */
fun visitorIp(peer: String, forwardedFor: List<String>, trusted: List<Cidr>): String {
    if (isTrusted(peer, trusted).not()) return peer
    val chain = forwardedFor.flatMap { it.split(',') }.map { it.trim() }.filter { it.isNotEmpty() }
    return chain.lastOrNull { isTrusted(it, trusted).not() && parseIpLiteral(it) != null } ?: peer
}

/**
 * Headers that name the logged in user towards an app (the convention of oauth2-proxy and forward auth). Kovexy sets
 * none of them, so every one a visitor sends is forged and removed from the request, an app that trusts them behind
 * Kovexy must not be fooled.
 */
val IDENTITY_HEADERS = listOf(
    "X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Preferred-Username", "X-Forwarded-Groups",
    // Authelia, Authentik and other forward auth tools, Gitea and Grafana (audit run 3, H-6)
    "Remote-User", "Remote-Email", "Remote-Groups", "Remote-Name", "X-Remote-User", "X-WEBAUTH-USER",
    "X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups", "X-Auth-Request-Preferred-Username",
)
