package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.formatTimestamp
import bayern.kickner.kovexy.stats.sumHistograms
import bayern.kickner.kovexy.stats.StatsRow
import bayern.kickner.kovexy.stats.TOP_KEY_NO_USER_AGENT
import bayern.kickner.kovexy.stats.TOP_KEY_UNKNOWN_COUNTRY
import bayern.kickner.kovexy.stats.TOP_LIST_SIZE
import bayern.kickner.kovexy.stats.TopKind
import bayern.kickner.kovexy.stats.histogramQuantile
import bayern.kickner.kovexy.stats.formatLatencyBound
import bayern.kickner.kovexy.stats.LATENCY_BOUNDS
import bayern.kickner.kovexy.stats.latencyHistograms
import bayern.kickner.kovexy.stats.statistics
import bayern.kickner.kovexy.stats.topLists
import io.ktor.http.ContentType
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.html.FormMethod
import kotlinx.html.div
import kotlinx.html.form
import kotlinx.html.img
import kotlinx.html.p
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr
import java.time.Instant
import java.time.ZoneId
import java.util.Locale

/** Time ranges of the statistics page. */
private enum class Range(val key: String, val label: String, val hourly: Boolean, val buckets: Int) {
    DAY("24h", "Last 24 hours", true, 24),
    WEEK("7d", "Last 7 days", true, 24 * 7),
    MONTH("30d", "Last 30 days", false, 30),
    YEAR("365d", "Last 365 days", false, 365),
}

/** Every domain key with statistics plus the configured domains. */
private fun Kovexy.statsDomains(): List<String> = (config.domains.map { it.names.first() } +
    storage.tx { exec("SELECT DISTINCT site FROM stats_daily") { rs -> buildList { while (rs.next()) add(rs.getString(1)) } } }.orEmpty())
    .distinct().sortedWith(compareBy({ it.isEmpty() }, { it }))

/** Statistics per domain and time range, charts as server-side SVG. */
fun Route.statisticsRoutes(kovexy: Kovexy) {
    get("/statistics") {
        val range = Range.entries.firstOrNull { it.key == call.request.queryParameters["range"] } ?: Range.DAY
        val domains = kovexy.statsDomains()
        val domain = call.request.queryParameters["domain"]?.takeIf { it in domains }
        val (buckets, rows) = kovexy.loadRange(range, domain)
        val query = "range=${range.key}" + (domain?.let { "&domain=${urlPart(it)}" } ?: "")
        val own = call.ownAddress
        call.page("Statistics", call.session, Nav.STATISTICS) {
            pageHeader("Statistics", t("Requests, status codes, traffic and response times. Hourly values are kept {0}, daily values forever.", kovexy.config.retention.hourlyStats))
            card {
                form(action = "/statistics", method = FormMethod.get, classes = "filters") {
                    selectField("Domain", "domain", domain ?: "*", listOf("*" to "All domains") + domains.map { it to domainLabel(it) }, autosubmit = true, help = "stats.domain")
                    selectField("Range", "range", range.key, Range.entries.map { it.key to it.label }, autosubmit = true, help = "stats.range")
                    submit("Show", "")
                }
            }
            val totals = rows.values.flatten()
            val requests = totals.sumOf { it.requests }
            val histogram = sumHistograms(kovexy.storage.latencyHistograms(buckets.first(), domain).values)
            card("Per domain", "gap-top") {
                val perDomain = totals.groupBy { it.domain }
                if (perDomain.isEmpty()) p("muted") { +t("No requests in this range.") }
                else div("table-wrap") {
                    table("stack-mobile") {
                        thead { tr { th { +t("Domain") }; th(classes = "num") { +t("Requests") }; th(classes = "num") { +t("2xx") }; th(classes = "num") { +t("3xx") }; th(classes = "num") { +t("4xx") }; th(classes = "num") { +t("5xx") }; th(classes = "num") { +t("Blocked") }; th(classes = "num") { +t("Sent") }; th(classes = "num") { +t("Mean") }; th(classes = "num") { +t("Max") } } }
                        tbody {
                            perDomain.entries.sortedByDescending { e -> e.value.sumOf { it.requests } }.forEach { (key, list) ->
                                val requests = list.sumOf { it.requests }
                                tr {
                                    td { attributes["data-label"] = t("Domain"); +domainLabel(key) }
                                    td("num") { attributes["data-label"] = t("Requests"); +requests.toString() }
                                    td("num") { attributes["data-label"] = t("2xx"); +list.sumOf { it.status2xx }.toString() }
                                    td("num") { attributes["data-label"] = t("3xx"); +list.sumOf { it.status3xx }.toString() }
                                    td("num") { attributes["data-label"] = t("4xx"); +list.sumOf { it.status4xx }.toString() }
                                    td("num") { attributes["data-label"] = t("5xx"); +list.sumOf { it.status5xx }.toString() }
                                    td("num") { attributes["data-label"] = t("Blocked"); +list.sumOf { it.blocked }.toString() }
                                    td("num") { attributes["data-label"] = t("Sent"); +bytes(list.sumOf { it.bytesOut }) }
                                    td("num") { attributes["data-label"] = t("Mean"); +t("{0} ms", if (requests == 0L) 0 else list.sumOf { it.durationSum } / requests) }
                                    td("num") { attributes["data-label"] = t("Max"); +t("{0} ms", list.maxOfOrNull { it.durationMax } ?: 0) }
                                }
                            }
                        }
                    }
                }
            }
            // The four numbers that matter, the rest is one click away
            div("stats-grid four gap-top") {
                stat(requests.toString(), "Requests", note = "Every request Kovexy answered.")
                stat(totals.sumOf { it.blocked }.toString(), "Blocked", note = "Stopped by an access profile or a ban.")
                // The access log with the same domain, it has no time range
                errorTile(totals.sumOf { it.status5xx }, requests, "Server errors (5xx)", "/access-log?status=5" + (domain?.let { "&domain=${urlPart(it)}" } ?: ""))
                stat(formatLatencyBound(histogramQuantile(histogram, 0.5)), "Median", note = "Half of the requests were faster.")
            }
            div("gap-top") {
                fold("More numbers", "4xx, HTTPS redirects, traffic, mean, 95th and 99th percentile") {
                    div("stats-grid") {
                        stat(totals.sumOf { it.status4xx }.toString(), "4xx answers", note = "Client errors, for example 404 not found or 403 blocked.")
                        stat(totals.sumOf { it.redirected }.toString(), "HTTPS redirects", note = "Visitors who came over http and were sent to https.")
                        stat(bytes(totals.sumOf { it.bytesOut }), "Sent", note = "Data sent to visitors.")
                        stat(bytes(totals.sumOf { it.bytesIn }), "Received", note = "Data visitors sent, for example uploads.")
                        stat(if (requests == 0L) "-" else "${totals.sumOf { it.durationSum } / requests} ms", "Mean response time", note = "Average time until the answer was complete.")
                        stat(formatLatencyBound(histogramQuantile(histogram, 0.95)), "95th percentile", note = "95 of 100 requests were faster.")
                        stat(formatLatencyBound(histogramQuantile(histogram, 0.99)), "99th percentile", note = "99 of 100 requests were faster.")
                    }
                }
            }
            card("Requests by status", "gap-top") { chart("/statistics/chart.svg?metric=requests&$query", t("Requests per {0} by status class", t(if (range.hourly) "hour" else "day"))) }
            card("Blocked requests", "gap-top") {
                chart("/statistics/chart.svg?metric=blocked&$query", t("Requests Kovexy blocked per {0}", t(if (range.hourly) "hour" else "day")))
                p("muted small") { +t("Bans, block and allow lists, exploit filter, AI crawlers, trap paths, rate limits, methods, captcha, failed Basic Auth and malformed requests. The reasons are in the top list \"Blocked by\".") }
            }
            card("Response time", "gap-top") { chart("/statistics/chart.svg?metric=duration&$query", "Mean and highest response time") }
            card("Response time percentiles", "gap-top") {
                chart("/statistics/chart.svg?metric=percentiles&$query", "Median, 95th and 99th percentile of the response time")
                p("muted small") { +t("Values are the upper bound of a bucket: ≤ 150 ms means between 100 and 150 ms. Times above 60 s show as 60 s in the chart. Kept as long as the hourly values.") }
            }
            card("Traffic", "gap-top") { chart("/statistics/chart.svg?metric=traffic&$query", "Bytes received and sent") }
            val tops = kovexy.storage.topLists(kovexy.accessLog.dayStart(buckets.first()), domain)
            div("gap-top") { fold("Top lists", "IPs, countries, paths, user agents, referers, methods, blocks") {
                p("muted small") {
                    +t("Counted per day, whole days from {0} on. Each list keeps the {1} most frequent entries per domain and day, rare entries may be missing.", formatTimestamp(kovexy.accessLog.dayStart(buckets.first())), TOP_LIST_SIZE)
                }
            div("top-grid") {
                TopKind.entries.forEach { kind ->
                    card(kind.label) {
                        topKindNote(kind)?.let { p("muted small") { +t(it) } }
                        val entries = tops[kind].orEmpty()
                        if (entries.isEmpty()) p("muted") { +t("None.") }
                        else table("top-list") {
                            tbody {
                                entries.forEach { (key, count) ->
                                    tr {
                                        td("top-key") {
                                            +topKeyLabel(kind, key)
                                            if (kind == TopKind.IP && isOwnAddress(own, key)) pill("me", "you")
                                        }
                                        td("num") { +count.toString() }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            } }
            p("muted small gap-top") { +t("As of {0}. New requests show up within a few seconds.", formatTimestamp(kovexy.clock())) }
        }
    }

    get("/statistics/chart.svg") {
        val params = call.request.queryParameters
        val range = Range.entries.firstOrNull { it.key == params["range"] } ?: Range.DAY
        val domain = params["domain"]?.takeIf { it in kovexy.statsDomains() }
        val (buckets, rows) = kovexy.loadRange(range, domain)
        fun sum(selector: (StatsRow) -> Long) = buckets.map { b -> rows[b].orEmpty().sumOf(selector).toDouble() }
        val svg = when (params["metric"]) {
            "duration" -> chartSvg(buckets, listOf(
                Series("Mean", "avg", buckets.map { b -> rows[b].orEmpty().let { l -> val r = l.sumOf { it.requests }; if (r == 0L) 0.0 else l.sumOf { it.durationSum }.toDouble() / r } }),
                Series("Highest", "max", buckets.map { b -> rows[b].orEmpty().maxOfOrNull { it.durationMax }?.toDouble() ?: 0.0 }),
            ), stacked = false, hourly = range.hourly, unit = "ms")
            "percentiles" -> {
                val histograms = kovexy.storage.latencyHistograms(buckets.first(), domain)
                val perBucket = buckets.mapIndexed { i, start ->
                    val end = buckets.getOrNull(i + 1) ?: Long.MAX_VALUE
                    sumHistograms(histograms.filterKeys { it in start until end }.values)
                }
                // Above the last bound the chart shows the last bound, the line stays readable
                fun q(value: Double) = perBucket.map { (histogramQuantile(it, value) ?: 0L).coerceAtMost(LATENCY_BOUNDS.last()).toDouble() }
                chartSvg(buckets, listOf(Series("Median", "p50", q(0.5)), Series("95th percentile", "p95", q(0.95)), Series("99th percentile", "p99", q(0.99))), stacked = false, hourly = range.hourly, unit = "ms")
            }
            "blocked" -> chartSvg(buckets, listOf(Series("Blocked", "blk", sum { it.blocked })), stacked = true, hourly = range.hourly)
            "traffic" -> chartSvg(buckets, listOf(Series("Received", "in", sum { it.bytesIn }), Series("Sent", "out", sum { it.bytesOut })), stacked = true, hourly = range.hourly, unit = "B")
            else -> chartSvg(buckets, listOf(
                Series("2xx", "s2", sum { it.status2xx }), Series("3xx", "s3", sum { it.status3xx }),
                Series("4xx", "s4", sum { it.status4xx }), Series("5xx", "s5", sum { it.status5xx }),
            ), stacked = true, hourly = range.hourly)
        }
        call.respondText(svg, ContentType.Image.SVG)
    }
}

/** Buckets of [range] ending now and the rows per bucket. */
private fun Kovexy.loadRange(range: Range, domain: String?): Pair<List<Long>, Map<Long, List<StatsRow>>> {
    val now = clock()
    val buckets = if (range.hourly) {
        val current = accessLog.hourStart(now)
        (range.buckets - 1 downTo 0).map { current - it * 3_600_000L }
    } else {
        val zone = ZoneId.systemDefault()
        val today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
        (range.buckets - 1 downTo 0).map { today.minusDays(it.toLong()).atStartOfDay(zone).toInstant().toEpochMilli() }
    }
    val rows = storage.statistics(range.hourly, buckets.first(), domain?.let { listOf(it) }).groupBy { it.bucket }
    return buckets to rows
}

private fun kotlinx.html.FlowContent.chart(src: String, alt: String) = img(alt = alt, src = src, classes = "chart")

/** Bytes as text with binary units. */
fun bytes(value: Long): String = when {
    value >= 1L shl 30 -> String.format(Locale.ROOT, "%.1f GiB", value / (1L shl 30).toDouble())
    value >= 1L shl 20 -> String.format(Locale.ROOT, "%.1f MiB", value / (1L shl 20).toDouble())
    value >= 1L shl 10 -> String.format(Locale.ROOT, "%.1f KiB", value / (1L shl 10).toDouble())
    else -> "$value B"
}

/** How a top list shows [key]: block kinds by their label, the placeholders for no country and no user agent translated. */
private fun topKeyLabel(kind: TopKind, key: String): String = when {
    kind == TopKind.BLOCK_KIND -> blockLabel(key)
    kind == TopKind.COUNTRY && key == TOP_KEY_UNKNOWN_COUNTRY -> t("unknown")
    kind == TopKind.USER_AGENT && key == TOP_KEY_NO_USER_AGENT -> t("none")
    else -> key
}

/** One line above the top lists that overlap, so it is clear what each one counts. */
private fun topKindNote(kind: TopKind): String? = when (kind) {
    TopKind.BLOCK_KIND -> "Which protection rule stopped the request."
    TopKind.BLOCK_REASON -> "Requests Kovexy refused or could not forward (4xx or 5xx), with the reason, for example no route or backend unreachable. Blocked requests count here too, errors a backend answers itself do not."
    else -> null
}
