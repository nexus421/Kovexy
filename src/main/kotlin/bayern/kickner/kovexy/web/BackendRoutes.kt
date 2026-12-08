package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.config.Fallback
import bayern.kickner.kovexy.config.HealthCheckConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.BackendConfig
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
import kotlinx.html.form
import kotlinx.html.input
import kotlinx.html.p
import kotlinx.html.span
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr
import kotlin.time.Duration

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

/** Backends, each one server behind the proxy. */
fun Route.backendRoutes(kovexy: Kovexy) {
    get("/backends") {
        call.page("Backends", call.session, Nav.BACKENDS) {
            pageHeader("Backends", "The servers behind the proxy, with health checks.") {
                linkButton("/backends/new", "Add backend", "primary", icon = Icon.ADD)
            }
            val backends = kovexy.backends.all()
            card {
                if (backends.isEmpty()) p("muted") { +t("No backends yet.") }
                else div("table-wrap") {
                    table("stack-mobile") {
                        thead { tr { th { +t("Backend") }; th { +t("Address") }; th { +t("Health check") }; th { } } }
                        tbody {
                            backends.forEach { backend ->
                                tr {
                                    td { attributes["data-label"] = t("Backend"); a(href = "/backends/${urlPart(backend.name)}") { +backend.name } }
                                    td {
                                        attributes["data-label"] = t("Address")
                                        if (backend.healthy) pill("ok", "up") else pill("error", "down")
                                        +" ${backend.address}"
                                        if (backend.config.tls) span("muted small") { +", https" }
                                    }
                                    td {
                                        attributes["data-label"] = t("Health check")
                                        val check = backend.config.healthCheck
                                        +(if (check.path.isEmpty()) t("passive only") else t("GET {0} every {1}", check.path, check.interval))
                                    }
                                    td("actions") { linkButton("/backends/${urlPart(backend.name)}", "Edit", "sm", icon = Icon.EDIT) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    get("/backends/new") { call.backendForm(kovexy, null, BackendConfig("", ""), emptyList(), null, kovexy.listeningRows()) }

    // Takes a listening port into the form: probes it, fills the address and shows the form again, nothing is saved
    post("/backends/new/take") {
        val params = call.receiveForm()
        val (backend, parseProblems) = backendFromForm(params)
        val target = params["take"].orEmpty()
        val rows = kovexy.listeningRows()
        // Only a port that listens now and no backend uses, the probe is no tool to reach anything else
        val row = (rows as? ResultOf2.Success)?.value?.firstOrNull { it.target == target && it.usedBy == null }
        val address = row?.let { HostPort.parse(it.target) }
            ?: return@post call.backendForm(kovexy, null, backend, parseProblems + t("{0} is not listening (any more)", target), params["version"], rows)
        val probe = probePort(address.host, address.port)
        val tls = probe is PortProbe.Http && probe.tls
        call.backendForm(kovexy, null, backend.copy(address = target, tls = tls), parseProblems, params["version"], rows, target to probe)
    }

    post("/backends/new") {
        val params = call.receiveForm()
        val (backend, parseProblems) = backendFromForm(params)
        val problems = parseProblems.ifEmpty { call.saveConfig(params["version"]) { it.copy(backends = it.backends + backend) } }
        if (problems == null) return@post call.respondRedirect("/backends?done=backend-saved")
        call.backendForm(kovexy, null, backend, problems, params["version"], kovexy.listeningRows())
    }

    get("/backends/{name}") {
        val name = call.parameters["name"]!!
        val backend = kovexy.config.backends.firstOrNull { it.name == name } ?: return@get call.notFoundBackend()
        call.backendForm(kovexy, name, backend, emptyList(), null)
    }

    post("/backends/{name}") {
        val name = call.parameters["name"]!!
        if (kovexy.config.backends.none { it.name == name }) return@post call.notFoundBackend()
        val params = call.receiveForm()
        val (backend, parseProblems) = backendFromForm(params)
        val problems = parseProblems.ifEmpty {
            call.saveConfig(params["version"]) { c ->
                c.copy(backends = c.backends.map { if (it.name == name) backend else it }).renameBackend(name, backend.name)
            }
        }
        if (problems == null) return@post call.respondRedirect("/backends?done=backend-saved")
        call.backendForm(kovexy, name, backend, problems, params["version"])
    }

    post("/backends/{name}/delete") {
        val name = call.parameters["name"]!!
        val backend = kovexy.config.backends.firstOrNull { it.name == name } ?: return@post call.notFoundBackend()
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) { c -> c.copy(backends = c.backends.filter { it.name != name }) }
        if (problems == null) return@post call.respondRedirect("/backends?done=backend-deleted")
        call.backendForm(kovexy, name, backend, problems, params["version"])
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
    val interval = parseDuration("Health check interval", params["interval"], problems)
    val timeout = parseDuration("Health check timeout", params["timeout"], problems)
    val backend = BackendConfig(
        name = params["name"].orEmpty().trim(),
        address = params["address"].orEmpty().trim(),
        tls = params["tls"] != null,
        skipCertVerify = params["skipCertVerify"] != null,
        healthCheck = HealthCheckConfig(
            path = params["healthPath"].orEmpty().trim(),
            interval = interval ?: HealthCheckConfig().interval,
            timeout = timeout ?: HealthCheckConfig().timeout,
            expectStatus = params["expectStatus"]?.trim()?.toIntOrNull() ?: run { problems += "Expected status must be a number"; 200 },
        ),
    )
    return backend to problems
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
    backend: BackendConfig,
    problems: List<String>,
    posted: String?,
    ports: ResultOf2<List<PortRow>, String>? = null,
    probe: Pair<String, PortProbe>? = null,
) {
    val version = posted ?: kovexy.configStore.current.version
    val title = if (name == null) "Add backend" else t("Backend {0}", name)
    val action = if (name == null) "/backends/new" else "/backends/${urlPart(name)}"
    page(title, session, Nav.BACKENDS, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader(title) { linkButton("/backends", "All backends", "ghost") }
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        card {
            form(action = action, method = FormMethod.post, classes = "form") {
                versionField(version)
                textField("Name", "name", backend.name, help = "backend.name", hint = t("Routes refer to the backend by this name. Renaming updates them."))
                probe?.let { (target, result) -> probeResult(target, result) }
                textField("Address", "address", backend.address, placeholder = "127.0.0.1:8080", help = "backend.address", hint = t("host:port, IPv6 as [address]:port."))
                checkField("HTTPS", "tls", backend.tls, "Kovexy speaks TLS to the backend", help = "backend.tls")
                checkField("Accept any certificate", "skipCertVerify", backend.skipCertVerify, "for example a self-signed one, only on a network you trust", help = "backend.skipCertVerify")
                fold("Active health check", if (backend.healthCheck.path.isEmpty()) "passive only" else backend.healthCheck.path, open = backend.healthCheck.path.isNotEmpty() || problems.isNotEmpty()) {
                    p("muted small") { +t("Without a path the backend is only checked passively: a connection error marks it down, it is tried again every 30 seconds. Requests go to the backend either way, the state is shown on the status page and sent as webhook.") }
                    div("grid-2") {
                        textField("Path", "healthPath", backend.healthCheck.path, placeholder = "/health", required = false)
                        textField("Expected status", "expectStatus", backend.healthCheck.expectStatus.toString(), type = InputType.number)
                        textField("Interval", "interval", backend.healthCheck.interval.toString())
                        textField("Timeout", "timeout", backend.healthCheck.timeout.toString())
                    }
                }
                div("btn-row sticky-save") { submit("Save backend") }
                // After Save: Enter in a field clicks the first submit button, that must stay Save and never a Take
                if (ports != null) listeningPorts(ports, open = probe != null)
            }
        }
        if (name != null) card("Delete backend", "danger gap-top") {
            p("muted") { +t("Only possible while no domain and not the fallback use it.") }
            postButton("$action/delete", "Delete backend", "danger", confirm = t("Delete this backend?"), hidden = mapOf("version" to version), icon = Icon.DELETE)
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
            +t("Ports of Kovexy and SSH are hidden. Containers show up when Incus forwards their port to the host (proxy device). Take checks what answers on the port and fills in the address, nothing is saved.")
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
    is PortProbe.Http -> {
        val kind = if (result.tls && result.trustedCertificate.not()) "warn" else "success"
        div("notice $kind") {
            icon(noticeIcon(kind))
            div {
                +(if (result.tls) t("HTTPS {0}", result.status) else t("HTTP {0}", result.status))
                +" $target"
                (result.title ?: result.server)?.let { +": $it" }
                if (result.tls && result.trustedCertificate.not()) p {
                    +t("The certificate is self signed or does not name this address. Requests fail until you tick Any certificate, only do that for a server on this host.")
                }
            }
        }
    }
    PortProbe.NoHttp -> notice("warn", t("{0} does not answer with HTTP or HTTPS.", target))
}
