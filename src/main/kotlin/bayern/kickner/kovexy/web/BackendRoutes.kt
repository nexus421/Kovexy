package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.config.Fallback
import bayern.kickner.kovexy.config.HealthCheckConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.BackendServerConfig
import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.ResultOf2
import bayern.kickner.kovexy.host.ListeningSocket
import bayern.kickner.kovexy.host.PortProbe
import bayern.kickner.kovexy.host.PortRow
import bayern.kickner.kovexy.host.portRows
import bayern.kickner.kovexy.host.probePort
import bayern.kickner.kovexy.host.readListeningSockets
import bayern.kickner.kovexy.host.userNames
import kotlinx.html.ButtonType
import kotlinx.html.button
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.server.application.ApplicationCall
import bayern.kickner.kovexy.receiveForm
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.html.FlowContent
import kotlinx.html.FormMethod
import kotlinx.html.InputType
import kotlinx.html.a
import kotlinx.html.checkBoxInput
import kotlinx.html.div
import kotlinx.html.fieldSet
import kotlinx.html.form
import kotlinx.html.hiddenInput
import kotlinx.html.input
import kotlinx.html.legend
import kotlinx.html.p
import kotlinx.html.span
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr
import kotlin.time.Duration

/** Empty server rows below the existing ones in the form. */
private const val EMPTY_SERVER_ROWS = 2

/** SSH is never a backend, its port is left out of the listening ports. */
private const val SSH_PORT = 22

/** Where the backend form gets the listening sockets of the host from, only tests replace it. */
@Volatile
internal var listeningSource: () -> ResultOf2<List<ListeningSocket>, String> = { readListeningSockets() }

/** The listening ports the form for a new backend offers, without Kovexy's own ports and SSH. */
private fun Kovexy.listeningRows(): ResultOf2<List<PortRow>, String> = when (val sockets = listeningSource()) {
    is ResultOf2.Success -> ResultOf2.Success(portRows(sockets.value, server.ownPorts + SSH_PORT, config.backends, userNames()))
    is ResultOf2.Failure -> sockets
}

/** Backends with their servers. */
fun Route.backendRoutes(kovexy: Kovexy) {
    get("/backends") {
        call.page("Backends", call.session, Nav.BACKENDS) {
            pageHeader("Backends", "The servers behind the proxy, with load balancing and health checks.") {
                linkButton("/backends/new", "Add backend", "primary")
            }
            val groups = kovexy.backends.all()
            card {
                if (groups.isEmpty()) p("muted") { +t("No backends yet.") }
                else div("table-wrap") {
                    table("stack-mobile") {
                        thead { tr { th { +t("Backend") }; th { +t("Servers") }; th { +t("Health check") }; th { } } }
                        tbody {
                            groups.forEach { group ->
                                tr {
                                    td { attributes["data-label"] = t("Backend"); a(href = "/backends/${urlPart(group.config.name)}") { +group.config.name } }
                                    td {
                                        attributes["data-label"] = t("Servers")
                                        group.servers.forEach { server ->
                                            div {
                                                if (server.healthy) pill("ok", "up") else pill("error", "down")
                                                +" ${server.address}"
                                                span("muted small") {
                                                    +t(" weight {0}", server.config.weight)
                                                    if (server.config.weight == 0) +" (backup)"
                                                    if (server.config.tls) +", https"
                                                }
                                            }
                                        }
                                    }
                                    td {
                                        attributes["data-label"] = t("Health check")
                                        val check = group.config.healthCheck
                                        +(if (check.path.isEmpty()) "passive only" else t("GET {0} every {1}", check.path, check.interval))
                                    }
                                    td("actions") { linkButton("/backends/${urlPart(group.config.name)}", "Edit", "sm") }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    get("/backends/new") { call.backendForm(kovexy, null, BackendConfig("", emptyList()), emptyList(), null, kovexy.listeningRows()) }

    // Takes a listening port into the form: probes it, fills the first empty row and shows the form again, nothing is saved
    post("/backends/new/take") {
        val params = call.receiveForm()
        val (group, parseProblems) = backendFromForm(params)
        val target = params["take"].orEmpty()
        val rows = kovexy.listeningRows()
        // Only a port that listens now and no backend uses, the probe is no tool to reach anything else
        val row = (rows as? ResultOf2.Success)?.value?.firstOrNull { it.target == target && it.usedBy == null }
        val address = row?.let { HostPort.parse(it.target) }
            ?: return@post call.backendForm(kovexy, null, group, parseProblems + t("{0} is not listening (any more)", target), params["version"], rows)
        val probe = probePort(address.host, address.port)
        val tls = probe is PortProbe.Http && probe.tls
        val servers = if (group.servers.any { it.address == target }) group.servers.map { if (it.address == target) it.copy(tls = tls) else it }
        else group.servers + BackendServerConfig(target, tls = tls)
        call.backendForm(kovexy, null, group.copy(servers = servers), parseProblems, params["version"], rows, target to probe)
    }

    post("/backends/new") {
        val params = call.receiveForm()
        val (group, parseProblems) = backendFromForm(params)
        val problems = parseProblems.ifEmpty { call.saveConfig(params["version"]) { it.copy(backends = it.backends + group) } }
        if (problems == null) return@post call.respondRedirect("/backends?done=backend-saved")
        call.backendForm(kovexy, null, group, problems, params["version"], kovexy.listeningRows())
    }

    get("/backends/{name}") {
        val name = call.parameters["name"]!!
        val group = kovexy.config.backends.firstOrNull { it.name == name } ?: return@get call.notFoundBackend()
        call.backendForm(kovexy, name, group, emptyList(), null)
    }

    post("/backends/{name}") {
        val name = call.parameters["name"]!!
        if (kovexy.config.backends.none { it.name == name }) return@post call.notFoundBackend()
        val params = call.receiveForm()
        val (group, parseProblems) = backendFromForm(params)
        val problems = parseProblems.ifEmpty {
            call.saveConfig(params["version"]) { c ->
                c.copy(backends = c.backends.map { if (it.name == name) group else it }).renameBackend(name, group.name)
            }
        }
        if (problems == null) return@post call.respondRedirect("/backends?done=backend-saved")
        call.backendForm(kovexy, name, group, problems, params["version"])
    }

    post("/backends/{name}/delete") {
        val name = call.parameters["name"]!!
        val group = kovexy.config.backends.firstOrNull { it.name == name } ?: return@post call.notFoundBackend()
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) { c -> c.copy(backends = c.backends.filter { it.name != name }) }
        if (problems == null) return@post call.respondRedirect("/backends?done=backend-deleted")
        call.backendForm(kovexy, name, group, problems, params["version"])
    }
}

private suspend fun ApplicationCall.notFoundBackend() =
    errorPage(HttpStatusCode.NotFound, "Backend not found", "This backend does not exist (any more).")

/** Points every target that uses [old] to [new], so renaming a backend keeps the domains working. */
private fun KovexyConfig.renameBackend(old: String, new: String): KovexyConfig {
    if (old == new) return this
    return copy(
        domains = domains.map { domain ->
            domain.copy(routes = domain.routes.map { route ->
                val target = route.target
                if (target is Target.Backend && target.backend == old) route.copy(target = Target.Backend(new)) else route
            })
        },
        fallback = (fallback as? Fallback.Backend)?.takeIf { it.backend == old }?.let { Fallback.Backend(new) } ?: fallback,
    )
}

private fun backendFromForm(params: Parameters): Pair<BackendConfig, List<String>> {
    val problems = mutableListOf<String>()
    val count = params["serverCount"]?.toIntOrNull()?.coerceIn(0, 200) ?: 0
    val servers = (0 until count).mapNotNull { k ->
        val address = params["s$k.address"].orEmpty().trim()
        if (address.isEmpty()) return@mapNotNull null
        BackendServerConfig(
            address = address,
            tls = params["s$k.tls"] != null,
            skipCertVerify = params["s$k.skip"] != null,
            weight = params["s$k.weight"]?.trim()?.toIntOrNull() ?: run { problems += "Weight of $address must be a number"; 1 },
            maxConnections = params["s$k.max"]?.trim()?.ifEmpty { "0" }?.toIntOrNull() ?: run { problems += "Max connections of $address must be a number"; 0 },
        )
    }
    val interval = parseDuration("Health check interval", params["interval"], problems)
    val timeout = parseDuration("Health check timeout", params["timeout"], problems)
    val group = BackendConfig(
        name = params["name"].orEmpty().trim(),
        servers = servers,
        stickySession = params["sticky"] != null,
        healthCheck = HealthCheckConfig(
            path = params["healthPath"].orEmpty().trim(),
            interval = interval ?: HealthCheckConfig().interval,
            timeout = timeout ?: HealthCheckConfig().timeout,
            expectStatus = params["expectStatus"]?.trim()?.toIntOrNull() ?: run { problems += "Expected status must be a number"; 200 },
        ),
    )
    return group to problems
}

/** Parses a duration typed in a form, e.g. `30s`, reporting a problem if it is not one. */
fun parseDuration(label: String, text: String?, problems: MutableList<String>): Duration? {
    val value = text?.trim().orEmpty()
    return runCatching { Duration.parse(value) }.getOrElse {
        problems += "$label \"$value\" is no duration, use for example 30s, 5m, 12h or 90d"
        null
    }
}

/**
 * The form for a backend. [ports] is the list of listening ports, only for a new backend (`null` on the edit page),
 * [probe] the port just taken with what answers there.
 */
private suspend fun ApplicationCall.backendForm(
    kovexy: Kovexy,
    name: String?,
    group: BackendConfig,
    problems: List<String>,
    posted: String?,
    ports: ResultOf2<List<PortRow>, String>? = null,
    probe: Pair<String, PortProbe>? = null,
) {
    val version = posted ?: kovexy.configStore.current.version
    val title = if (name == null) "Add backend" else t("Backend {0}", name)
    val rows = group.servers + List(EMPTY_SERVER_ROWS) { BackendServerConfig("") }
    val action = if (name == null) "/backends/new" else "/backends/${urlPart(name)}"
    page(title, session, Nav.BACKENDS, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader(title) { linkButton("/backends", "All backends", "ghost") }
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        card {
            form(action = action, method = FormMethod.post, classes = "form") {
                versionField(version)
                textField("Name", "name", group.name, help = "backend.name", hint = t("Routes refer to the backend by this name. Renaming updates them."))
                fieldSet {
                    attributes["id"] = "servers"
                    legend { +t("Servers"); helpButton("servers", "Servers") }
                    probe?.let { (target, result) -> probeResult(target, result) }
                    p("muted small") {
                        +t("Requests are spread by weight at random. Weight 0 makes a backup server that only gets requests when no other server is up. ")
                        +"Empty rows are ignored, clear the address to remove a server."
                    }
                    hiddenInput(name = "serverCount") { value = rows.size.toString() }
                    div("table-wrap") {
                        table("stack-mobile server-table") {
                            thead { tr { th { +t("Address") }; th { +t("Weight") }; th { +t("Max connections") }; th { +t("HTTPS") }; th { +t("Any certificate") } } }
                            tbody {
                                rows.forEachIndexed { k, server ->
                                    tr {
                                        td {
                                            attributes["data-label"] = t("Address")
                                            input(InputType.text, name = "s$k.address") {
                                                value = server.address
                                                placeholder = "127.0.0.1:8080"
                                                attributes["aria-label"] = t("Address")
                                            }
                                        }
                                        td { attributes["data-label"] = t("Weight"); input(InputType.number, name = "s$k.weight") { value = server.weight.toString(); min = "0"; attributes["aria-label"] = t("Weight") } }
                                        td { attributes["data-label"] = t("Max connections"); input(InputType.number, name = "s$k.max") { value = server.maxConnections.toString(); min = "0"; attributes["aria-label"] = t("Max connections, 0 is unlimited") } }
                                        td { attributes["data-label"] = t("HTTPS"); checkBoxInput(name = "s$k.tls") { checked = server.tls; attributes["aria-label"] = t("HTTPS") } }
                                        td { attributes["data-label"] = t("Any certificate"); checkBoxInput(name = "s$k.skip") { checked = server.skipCertVerify; attributes["aria-label"] = t("Accept any certificate") } }
                                    }
                                }
                            }
                        }
                    }
                }
                checkField("Sticky sessions", "sticky", group.stickySession, "a cookie sends a visitor to the same server again")
                fold("Active health check", if (group.healthCheck.path.isEmpty()) "passive only" else group.healthCheck.path, open = group.healthCheck.path.isNotEmpty() || problems.isNotEmpty()) {
                    p("muted small") { +t("Without a path servers are only checked passively: a connection error marks a server down, it is tried again every 30 seconds.") }
                    div("grid-2") {
                        textField("Path", "healthPath", group.healthCheck.path, placeholder = "/health", required = false)
                        textField("Expected status", "expectStatus", group.healthCheck.expectStatus.toString(), type = InputType.number)
                        textField("Interval", "interval", group.healthCheck.interval.toString())
                        textField("Timeout", "timeout", group.healthCheck.timeout.toString())
                    }
                }
                div("btn-row sticky-save") { submit("Save backend") }
                // After Save: Enter in a field clicks the first submit button, that must stay Save and never a Take
                if (ports != null) listeningPorts(ports, open = probe != null)
            }
        }
        if (name != null) card("Delete backend", "danger gap-top") {
            p("muted") { +t("Only possible while no domain and not the fallback use it.") }
            postButton("$action/delete", "Delete backend", "danger", confirm = t("Delete this backend?"), hidden = mapOf("version" to version))
        }
    }
}

/** The listening ports of the host, each with a button that takes it into the form, or the backend that uses it. */
private fun FlowContent.listeningPorts(ports: ResultOf2<List<PortRow>, String>, open: Boolean) {
    val state = when (ports) {
        is ResultOf2.Success -> t("{0} found", ports.value.size)
        is ResultOf2.Failure -> "unknown"
    }
    fold("Listening ports on this host", state, open = open) {
        p("muted small") {
            +t("Ports of Kovexy and SSH are hidden. Containers show up when Incus forwards their port to the host (proxy device). Take checks what answers on the port and fills the first empty row, nothing is saved.")
        }
        when (ports) {
            is ResultOf2.Failure -> notice("warn", t("Listening ports cannot be read: {0}", ports.value))
            is ResultOf2.Success -> if (ports.value.isEmpty()) p("muted") { +t("No other port listens on this host.") } else div("table-wrap") {
                table("stack-mobile") {
                    thead { tr { th { +t("Address") }; th { +t("User") }; th { } } }
                    tbody {
                        ports.value.forEach { row ->
                            tr {
                                td { attributes["data-label"] = t("Address"); +row.target }
                                td { attributes["data-label"] = t("User"); +row.user }
                                td {
                                    if (row.usedBy != null) span("muted") { +t("in backend {0}", row.usedBy) }
                                    else button(type = ButtonType.submit, classes = "btn sm") {
                                        name = "take"
                                        value = row.target
                                        formAction = "/backends/new/take#servers"
                                        attributes["formnovalidate"] = "formnovalidate"
                                        +t("Take")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/** What answered on [target] when it was taken into the form. */
private fun FlowContent.probeResult(target: String, result: PortProbe) = when (result) {
    is PortProbe.Http -> div("notice " + if (result.tls && result.trustedCertificate.not()) "warn" else "success") {
        div {
            +(if (result.tls) t("HTTPS {0}", result.status) else t("HTTP {0}", result.status))
            +" $target"
            (result.title ?: result.server)?.let { +": $it" }
            if (result.tls && result.trustedCertificate.not()) p {
                +t("The certificate is self signed or does not name this address. Requests fail until you tick Any certificate, only do that for a server on this host.")
            }
        }
    }
    PortProbe.NoHttp -> notice("warn", t("{0} does not answer with HTTP or HTTPS.", target))
}
