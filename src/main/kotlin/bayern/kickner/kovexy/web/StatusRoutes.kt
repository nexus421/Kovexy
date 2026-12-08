package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.formatDate
import bayern.kickner.kovexy.formatTimestamp
import bayern.kickner.kovexy.access.BlockKind
import bayern.kickner.kovexy.audit.SecurityEventType
import bayern.kickner.kovexy.stats.AccessLogTable
import bayern.kickner.kovexy.stats.TopKind
import bayern.kickner.kovexy.stats.topLists
import bayern.kickner.kovexy.stats.FALLBACK_KEY
import bayern.kickner.kovexy.stats.statistics
import bayern.kickner.kovexy.stats.trafficSince
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.sse.sse
import io.ktor.sse.ServerSentEvent
import kotlinx.coroutines.delay
import kotlinx.html.FlowContent
import kotlinx.html.a
import kotlinx.html.div
import kotlinx.html.p
import kotlinx.html.span
import kotlinx.html.stream.createHTML
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.greaterEq
import org.jetbrains.exposed.v1.jdbc.selectAll
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/** Interval of the live updates of the status page. */
private val LIVE_INTERVAL = 5.seconds

/** The domain card counts the current hour and this many full hours before it, so about the last 24 hours. */
private val TRAFFIC_HOURS_BACK = 23.hours

/** Certificates that expire within this time are shown as warning. */
private val EXPIRY_WARNING = 14.days

/** The status page with live updates over SSE. */
fun Route.statusRoutes(kovexy: Kovexy) {
    get("/") {
        call.page("Status", call.session, Nav.STATUS, htmx = true) {
            pageHeader("Status", t("Overview of domains, backends and certificates. Updates every {0} seconds.", LIVE_INTERVAL.inWholeSeconds))
            div {
                attributes["hx-ext"] = "sse"
                attributes["sse-connect"] = "/status/events"
                attributes["sse-swap"] = "status"
                attributes["hx-swap"] = "innerHTML"
                statusContent(kovexy)
            }
        }
    }

    sse("/status/events") {
        val token = call.attributes[SessionTokenKey]
        // Logout, expiry or "end all other sessions" also end an open stream
        while (true) {
            delay(LIVE_INTERVAL)
            if (kovexy.sessions.get(token, touch = false) == null) break
            val html = createHTML(prettyPrint = false).div { statusContent(kovexy) }
            send(ServerSentEvent(data = html, event = "status"))
        }
    }
}

/** Everything the status page shows, rendered for the page and for every live update. */
private fun FlowContent.statusContent(kovexy: Kovexy) {
    val config = kovexy.config
    val now = kovexy.clock()
    val today = kovexy.accessLog.dayStart(now)
    val todayRows = kovexy.storage.statistics(hourly = false, from = today)
    val requestsToday = todayRows.sumOf { it.requests }
    val errorsToday = todayRows.sumOf { it.status5xx }
    val blockedToday = todayRows.sumOf { it.blocked }
    val backends = kovexy.backends.all()
    val certs = kovexy.certificates.status().filter { it.wanted }
    // Country allow lists fail closed, without data they only let allowIps and allowLocal in
    val countryProfiles = config.accessProfiles.filter { it.allowCountries.isNotEmpty() }.map { it.name }
    if (kovexy.geo.loaded.not() && countryProfiles.isNotEmpty()) {
        notice("error", t("No country data is loaded. The access profiles {0} allow countries and let only their allowed IPs and the own network (allowLocal) in until it is. See Access.", countryProfiles.joinToString(", ")))
    }

    // Four tiles that answer "is everything fine?", each with its reason, the details are one click away
    div("stats-grid four") {
        backendTile(backends.map { it.name to it.healthy })
        certificateTile(certs.map { CertState(it.domain, it.notAfter, it.lastError != null) }, now)
        errorTile(errorsToday, requestsToday)
        stat(requestsToday.toString(), "Requests today", "/statistics", note = t("{0} of them blocked", blockedToday))
    }

    card("Domains", "gap-top") {
        // Enabled domains only, a disabled one has neither certificate nor traffic
        val domains = config.domains.withIndex().filter { it.value.enabled }.sortedBy { it.value.name }
        if (domains.isEmpty()) p("muted") { +t("No domain yet.") }
        else div("table-wrap") {
            val certByDomain = certs.associateBy { it.domain }
            val traffic = kovexy.storage.trafficSince(kovexy.accessLog.hourStart(now) - TRAFFIC_HOURS_BACK.inWholeMilliseconds)
            table("stack-mobile") {
                thead {
                    tr {
                        th { +t("Domain") }; th { +t("Certificate") }; th { +t("Valid until") }
                        th(classes = "num") { +t("Incoming (24 h)") }; th(classes = "num") { +t("Forwarded (24 h)") }
                    }
                }
                tbody {
                    domains.forEach { (i, domain) ->
                        val cert = certByDomain[domain.name]
                        val counts = traffic[domain.name]
                        tr {
                            td { attributes["data-label"] = t("Domain"); a(href = "/domains/$i") { +domain.name } }
                            td {
                                attributes["data-label"] = t("Certificate")
                                if (cert == null) +"-" else certificatePill(cert, now)
                            }
                            td("nowrap") { attributes["data-label"] = t("Valid until"); +(cert?.notAfter?.let(::formatDate) ?: "-") }
                            td("num") { attributes["data-label"] = t("Incoming (24 h)"); +(counts?.requests ?: 0).toString() }
                            td("num") { attributes["data-label"] = t("Forwarded (24 h)"); +(counts?.forwarded ?: 0).toString() }
                        }
                    }
                }
            }
        }
    }

    card("Backends", "gap-top") {
        if (backends.isEmpty()) p("muted") { +t("No backends yet.") }
        else div("table-wrap") {
            table("stack-mobile") {
                thead { tr { th { +t("Backend") }; th { +t("Address") }; th { +t("State") } } }
                tbody {
                    backends.forEach { backend ->
                        tr {
                            td { attributes["data-label"] = t("Backend"); a(href = "/backends/${urlPart(backend.name)}") { +backend.name } }
                            td { attributes["data-label"] = t("Address"); +backend.address.toString() }
                            td {
                                attributes["data-label"] = t("State")
                                if (backend.healthy) pill("ok", "up") else pill("error", "down")
                                backend.lastError?.let { span("muted small") { +" $it" } }
                            }
                        }
                    }
                }
            }
        }
        // A moment value, only worth a line while there are any
        when (val open = kovexy.webSockets.count) {
            0 -> Unit
            1 -> p("muted small") { +t("1 WebSocket is open.") }
            else -> p("muted small") { +t("{0} WebSockets are open.", open) }
        }
    }
    card("Blocked today", "gap-top") {
        val reasons = kovexy.storage.topLists(today, null, 20)[TopKind.BLOCK_KIND].orEmpty()
        if (reasons.isEmpty()) p("muted") { +t("Nothing was blocked today.") }
        else table("top-list") {
            tbody {
                reasons.forEach { (key, count) ->
                    tr {
                        td("top-key") {
                            // Who it was (address, domain, path) is in the security events of the same kind
                            val events = securityEventsOf(key)
                            if (events == null) +blockLabel(key) else a(href = "/security?type=${events.name}") { +blockLabel(key) }
                        }
                        td("num") { +count.toString() }
                    }
                }
            }
        }
    }

    card("Latest errors", "gap-top") {
        val latest = kovexy.storage.tx {
            AccessLogTable.selectAll().where { AccessLogTable.status greaterEq 500 }
                .orderBy(AccessLogTable.id, SortOrder.DESC).limit(8)
                .map { Triple(it[AccessLogTable.time], "${it[AccessLogTable.status]} ${it[AccessLogTable.method]} ${it[AccessLogTable.host]}${it[AccessLogTable.path]}", it[AccessLogTable.reason]) }
        }
        if (latest.isEmpty()) p("muted") { +t("No 5xx answers in the access log.") }
        else div("table-wrap") {
            table("stack-mobile") {
                thead { tr { th { +t("Time") }; th { +t("Request") }; th { +t("Reason") } } }
                tbody {
                    latest.forEach { (time, request, reason) ->
                        tr {
                            td("nowrap") { attributes["data-label"] = t("Time"); +formatTimestamp(time) }
                            td { attributes["data-label"] = t("Request"); span("break") { +request } }
                            td { attributes["data-label"] = t("Reason"); +reason }
                        }
                    }
                }
            }
        }
    }
    p("muted small") {
        +t("Running since {0}.", formatTimestamp(kovexy.startedAt))
        lostNote(kovexy.accessLog.dropped.get(), " 1 access log record was dropped because the database could not keep up.", " {0} access log records were dropped because the database could not keep up.")
        lostNote(kovexy.accessLog.failed.get(), " 1 access log record was lost because writing to the database failed.", " {0} access log records were lost because writing to the database failed.")
        lostNote(kovexy.security.dropped.get(), " 1 security event was dropped because the database could not keep up.", " {0} security events were dropped because the database could not keep up.")
        lostNote(kovexy.security.failed.get(), " 1 security event was lost because writing to the database failed.", " {0} security events were lost because writing to the database failed.")
    }
}

/** Appends [one] or [many] when [count] entries were lost since the start, nothing when none were. */
private fun FlowContent.lostNote(count: Long, one: String, many: String) {
    if (count == 1L) +t(one)
    else if (count > 1) +t(many, count)
}

/** The state of a certificate as pill. */
fun FlowContent.certificatePill(cert: bayern.kickner.kovexy.tls.CertificateStatus, now: Long) {
    when {
        cert.gaveUp -> pill("error", "gave up")
        cert.lastError != null && cert.notAfter == null -> pill("error", "failing")
        cert.lastError != null -> pill("warn", "renewal failing")
        cert.notAfter == null -> pill("warn", "pending")
        cert.notAfter < now -> pill("error", "expired")
        cert.notAfter - now < EXPIRY_WARNING.inWholeMilliseconds -> pill("warn", "expires soon")
        else -> pill("ok", "valid")
    }
}

/** Display name of a stored [BlockKind] name, the name itself for one that does not exist any more. */
fun blockLabel(key: String): String = t(BlockKind.entries.firstOrNull { it.name == key }?.label ?: key)

/** Display name of a statistics site key. */
fun domainLabel(key: String): String = if (key == FALLBACK_KEY) t("Fallback") else key

/** Encodes a name for a URL path segment. */
fun urlPart(name: String): String = java.net.URLEncoder.encode(name, Charsets.UTF_8).replace("+", "%20")

/** The kind of security event Kovexy records for every request blocked as [blockKind], `null` if there is none. */
private fun securityEventsOf(blockKind: String): SecurityEventType? = when (BlockKind.entries.firstOrNull { it.name == blockKind }) {
    BlockKind.RATE_LIMIT -> SecurityEventType.RATE_LIMITED
    BlockKind.EXPLOIT -> SecurityEventType.EXPLOIT_BLOCKED
    BlockKind.AI_CRAWLER -> SecurityEventType.AI_BOT_BLOCKED
    BlockKind.METHOD -> SecurityEventType.METHOD_DENIED
    else -> null
}

/** A certificate as the status tile rates it. */
internal data class CertState(val domain: String, val notAfter: Long?, val failing: Boolean)

/** Backends: red as soon as one is down. */
internal fun FlowContent.backendTile(backends: List<Pair<String, Boolean>>) {
    val down = backends.filter { it.second.not() }.map { it.first }
    val (level, note) = when {
        backends.isEmpty() -> null to t("No backends yet.")
        down.isEmpty() -> StatLevel.OK to t("All reachable.")
        else -> StatLevel.ERROR to t("Down: {0}", down.joinToString(", "))
    }
    stat("${backends.size - down.size} / ${backends.size}", "Backends up", "/backends", note, level)
}

/**
 * Certificates: red when one expired or its issuing fails, yellow when one expires within 14 days or is still being
 * issued. The value counts the certificates that work now, a failed renewal does not end a certificate before it expires.
 */
internal fun FlowContent.certificateTile(certs: List<CertState>, now: Long) {
    val valid = certs.count { it.notAfter != null && it.notAfter > now }
    val expired = certs.filter { it.notAfter != null && it.notAfter <= now }
    val failing = certs.filter { it.failing && it !in expired }
    val pending = certs.filter { it.failing.not() && it.notAfter == null }
    val expiring = certs.filter { it.failing.not() && it.notAfter != null && it.notAfter > now && it.notAfter - now < EXPIRY_WARNING.inWholeMilliseconds }.sortedBy { it.notAfter }
    val (level, note) = when {
        certs.isEmpty() -> null to t("No certificates yet.")
        expired.isNotEmpty() -> StatLevel.ERROR to t("Expired: {0}", expired.joinToString(", ") { it.domain })
        failing.isNotEmpty() -> StatLevel.ERROR to t("Failing: {0}", failing.joinToString(", ") { it.domain })
        expiring.isNotEmpty() -> StatLevel.WARN to expiring.first().let { t("{0} expires in {1} days", it.domain, (it.notAfter!! - now) / 86_400_000L) }
        pending.isNotEmpty() -> StatLevel.WARN to t("Being issued: {0}", pending.joinToString(", ") { it.domain })
        else -> StatLevel.OK to t("All valid.")
    }
    stat("$valid / ${certs.size}", "Certificates valid", "/certificates", note, level)
}

/** Share of server errors from which the tile turns red, in percent of the requests of the day. */
private const val ERROR_SHARE_RED_PERCENT = 1.0

/** Server errors: green without any, yellow with some, red from [ERROR_SHARE_RED_PERCENT] of the requests. */
internal fun FlowContent.errorTile(errors: Long, requests: Long, label: String = "Server errors today (5xx)", href: String = "/access-log?status=5") {
    val (level, note) = when {
        errors == 0L -> StatLevel.OK to t("No server errors.")
        requests > 0 && errors * 100.0 / requests >= ERROR_SHARE_RED_PERCENT -> StatLevel.ERROR to t("{0} of {1} requests", errors, requests)
        else -> StatLevel.WARN to t("{0} of {1} requests", errors, requests)
    }
    stat(errors.toString(), label, href, note, level)
}
